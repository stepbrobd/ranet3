// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

// This test speaks to a real kernel. It refuses to run anywhere but inside a
// network namespace it created itself and proved empty, because the code under
// test writes routes and addresses, and the machine running the suite is
// usually on the mesh it is being written for.
func TestNetlinkPlatformInNetworkNamespace(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real netlink path needs root on linux")
	}
	netnstest.EnterEmpty(t)

	conn, err := dialNetlink()
	if err != nil {
		t.Fatalf("dial rtnetlink: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	const device = "ranettest0"
	createTUN(t, device)
	tun, err := conn.link(0, device)
	if err != nil {
		t.Fatalf("look up %s: %v", device, err)
	}
	setLinkFlags(t, conn, tun.index, unix.IFF_UP)

	tbl, rt := platformFor(device)
	opened, err := newPlatform(tbl, rt)
	if err != nil {
		t.Fatalf("open the netlink platform: %v", err)
	}
	t.Cleanup(func() { _ = opened.Close() })
	plat := opened.(*netlinkPlatform)

	if routes, err := plat.Routes(); err != nil || len(routes) != 0 {
		t.Fatalf("a fresh table holds %v (err %v)", routes, err)
	}

	// an address of each family on the tun, which reads back as assigned
	local4, local6 := prefix("10.99.0.1/32"), prefix("3fff:a:1::1/128")
	for _, address := range []netip.Prefix{local4, local6} {
		if err := plat.AddAddr(address); err != nil {
			t.Fatalf("assign %s: %v", address, err)
		}
	}
	assigned, err := plat.Addrs()
	if err != nil {
		t.Fatalf("list addresses: %v", err)
	}
	for _, address := range []netip.Prefix{local4, local6} {
		if !slices.Contains(assigned, address) {
			t.Fatalf("%s is missing from %v", address, assigned)
		}
	}

	// IPv6 carries the kernel's own default metric explicitly, so a dump
	// reports back exactly the route that was installed.
	want := []Route{
		{Destination: prefix("10.0.0.0/8")},
		{Destination: prefix("::/0"), Source: prefix("3fff:a:1::/48"), Metric: defaultIPv6Metric},
		{Destination: prefix("3fff:a::/36"), Metric: defaultIPv6Metric},
	}
	slices.SortFunc(want, compareRoutes)
	for _, route := range want {
		if err := plat.AddRoute(route); err != nil {
			if route.Source.IsValid() && (errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP)) {
				t.Fatalf("source-specific route %s rejected, is CONFIG_IPV6_SUBTREES set: %v", route, err)
			}
			t.Fatalf("install %s: %v", route, err)
		}
	}
	if got, err := plat.Routes(); err != nil || !slices.Equal(got, want) {
		t.Fatalf("table holds %v, want %v (err %v)", got, want, err)
	}

	// an exclusive install must report a collision even if the route is ours,
	// so a race after the dump cannot be counted as a successful addition
	for _, route := range want {
		if err := plat.AddRoute(route); !errors.Is(err, errRouteSkipped) {
			t.Fatalf("reinstall %s: got %v, want the route reported as not installed", route, err)
		}
	}
	if got, _ := plat.Routes(); !slices.Equal(got, want) {
		t.Fatalf("a repeated install changed the table to %v", got)
	}

	// Ownership: neither another protocol in this table nor this protocol in
	// another table may show up in a dump, because anything that does is on
	// the delete list at withdrawal.
	other := &netlinkPlatform{
		table: Table{ID: DefaultTable, Proto: DefaultProtocol + 1}, rt: Runtime{Interface: device},
		index: plat.index, conn: plat.conn,
	}
	elsewhere := &netlinkPlatform{
		table: Table{ID: DefaultTable + 1, Proto: DefaultProtocol}, rt: Runtime{Interface: device},
		index: plat.index, conn: plat.conn,
	}
	foreign := Route{Destination: prefix("198.51.100.0/24")}
	aside := Route{Destination: prefix("203.0.113.0/24")}
	if err := other.AddRoute(foreign); err != nil {
		t.Fatalf("install a foreign route: %v", err)
	}
	if err := elsewhere.AddRoute(aside); err != nil {
		t.Fatalf("install a route in another table: %v", err)
	}
	if got, _ := plat.Routes(); !slices.Equal(got, want) {
		t.Fatalf("dump picked up routes of other owners: %v", got)
	}
	// the kernel filters the dumps itself
	// the other protocol's route reaches only the census
	// the other table's route reaches neither dump
	recorder := &replyRecorder{netlinkConn: plat.conn}
	filtered := &netlinkPlatform{table: plat.table, rt: plat.rt, index: plat.index, conn: recorder}
	if got, err := filtered.Routes(); err != nil || !slices.Equal(got, want) {
		t.Fatalf("the filtered dump read %v (err %v), want %v", got, err, want)
	}
	if len(recorder.replies) != len(want) {
		t.Errorf("the dump carried %d routes for the %d of ours", len(recorder.replies), len(want))
	}
	recorder.replies = nil
	if writers, err := filtered.foreignWriters(); err != nil || !slices.Equal(writers, []string{protocolLabel(DefaultProtocol + 1)}) {
		t.Errorf("the census read %v (err %v), want the other protocol in this table alone", writers, err)
	}
	if len(recorder.replies) != len(want)+1 {
		t.Errorf("the census dump carried %d routes, want the %d in this table", len(recorder.replies), len(want)+1)
	}

	// A notification for this table has to reach the monitor, because the reconcile
	// loop has nothing else to tell it that somebody edited the table. The route
	// goes in through the test's own socket, another writer's, since a route the
	// platform's socket writes wakes nothing, and a monitor that takes what the
	// platform's takes but joins the route groups alone hears the route's
	// notification and none of the tun's addresses, one of which can arrive late.
	wakes := reconcilerWakes(uint32(plat.table.ID), plat.table.Proto, plat.index, plat.conn.(*nlConn).socket.Pid(), nil)
	routeWatch, err := openMonitor("route-monitor-test", unix.RTMGRP_IPV4_ROUTE|unix.RTMGRP_IPV6_ROUTE, wakes)
	if err != nil {
		t.Fatalf("open a monitor as the platform's: %v", err)
	}
	t.Cleanup(func() { _ = routeWatch.Close() })
	written := Route{Destination: prefix("192.0.2.0/24")}
	if _, err := conn.execute(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK, plat.routeMessage(written, false)); err != nil {
		t.Fatalf("install a route to wake the monitor: %v", err)
	}
	select {
	case <-routeWatch.signal:
	case <-time.After(waitBudget):
		t.Fatal("no route notification arrived")
	}
	if _, err := conn.execute(unix.RTM_DELROUTE, unix.NLM_F_ACK, plat.routeMessage(written, true)); err != nil {
		t.Fatalf("remove the route: %v", err)
	}

	// A delete removes exactly one route and is idempotent, so a reconcile
	// that races the kernel does not fail on the second attempt.
	victim := Route{Destination: prefix("3fff:a::/36"), Metric: defaultIPv6Metric}
	for range 2 {
		if err := plat.DelRoute(victim); err != nil {
			t.Fatalf("remove %s: %v", victim, err)
		}
	}
	remaining := slices.DeleteFunc(slices.Clone(want), func(route Route) bool { return route == victim })
	if got, _ := plat.Routes(); !slices.Equal(got, remaining) {
		t.Fatalf("table holds %v, want %v", got, remaining)
	}

	for _, route := range remaining {
		if err := plat.DelRoute(route); err != nil {
			t.Fatalf("remove %s: %v", route, err)
		}
	}
	if got, _ := plat.Routes(); len(got) != 0 {
		t.Fatalf("table still holds %v", got)
	}
	if got, _ := other.Routes(); !slices.Equal(got, []Route{foreign}) {
		t.Fatalf("the foreign route did not survive, table holds %v", got)
	}
	if got, _ := elsewhere.Routes(); !slices.Equal(got, []Route{aside}) {
		t.Fatalf("the other table did not survive, it holds %v", got)
	}

	if err := plat.DelAddr(local4); err != nil {
		t.Fatalf("remove %s: %v", local4, err)
	}
	if assigned, _ := plat.Addrs(); slices.Contains(assigned, local4) {
		t.Fatalf("%s survived removal: %v", local4, assigned)
	}
}

func TestNetlinkReportsOccupiedRoute(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real netlink path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	conn, err := dialNetlink()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	// the namespace's own loopback needs no optional link driver
	const device = "lo"
	lo, err := conn.link(0, device)
	if err != nil {
		t.Fatal(err)
	}
	setLinkFlags(t, conn, lo.index, unix.IFF_UP)
	tbl, rt := platformFor(device)
	opened, err := newPlatform(tbl, rt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = opened.Close() })
	plat := opened.(*netlinkPlatform)
	tbl.Proto++
	foreign := &netlinkPlatform{table: tbl, rt: rt, index: lo.index, conn: conn}
	announced := Route{Destination: prefix("198.51.100.0/24")}
	if err := foreign.AddRoute(announced); err != nil {
		t.Fatal(err)
	}
	for attempt := range 2 {
		if err := plat.AddRoute(announced); !errors.Is(err, errRouteSkipped) {
			t.Errorf("attempt %d reported %v, want the foreign route reported as not installed", attempt, err)
		}
	}
	if got, err := plat.Routes(); err != nil || len(got) != 0 {
		t.Fatalf("refused route appeared owned: %v, error %v", got, err)
	}
	if got, err := foreign.Routes(); err != nil || !slices.Equal(got, []Route{announced}) {
		t.Fatalf("foreign route changed: %v, error %v", got, err)
	}
}

// a reload against a real kernel, the tun's addresses IPv4 alone
// a new overlay moves the rule that sends it to the table
// then the tun is renumbered
// each takes the one pass that follows it
func TestNetlinkReloadRenumbersTheTunAndMovesTheRules(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real netlink path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	conn, err := dialNetlink()
	if err != nil {
		t.Fatalf("dial rtnetlink: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	const device = "ranetreload0"
	createTUN(t, device)
	tun, err := conn.link(0, device)
	if err != nil {
		t.Fatal(err)
	}
	setLinkFlags(t, conn, tun.index, unix.IFF_UP)

	first, second, third := prefix("10.99.0.1/32"), prefix("10.99.0.2/32"), prefix("10.99.0.3/32")
	before, after := []schema.Prefix{schema.MustPrefix("203.0.113.0/24")}, []schema.Prefix{schema.MustPrefix("198.51.100.0/24")}
	mesh := netstack.NewRouteTable()
	mesh.Set(netip.Prefix{}, prefix("10.0.0.0/8"), nil)
	r, err := New(Table{Addresses: prefixes(first, second)}, Runtime{Interface: device, Overlay: before}, mesh)
	if err != nil {
		t.Fatalf("start the reconciler: %v", err)
	}
	t.Cleanup(func() { _ = r.plat.Close() })
	plat := r.plat.(*netlinkPlatform)
	step := func(next Table, overlay []schema.Prefix) {
		t.Helper()
		if err := r.SetTable(next, overlay, nil); err != nil {
			t.Fatalf("the reload was refused: %v", err)
		}
		if !r.adopt() {
			t.Fatal("an accepted reload handed the loop nothing")
		}
		if err := r.reconcile(); err != nil {
			t.Fatalf("the pass after the reload: %v", err)
		}
	}
	// a dump of a family this kernel lacks answers with the other one's entries, so each is read as a set
	holds := func(step string, addresses []netip.Prefix, route Route, overlay []schema.Prefix) {
		t.Helper()
		assigned, err := plat.Addrs()
		if err != nil {
			t.Fatalf("%s: list addresses: %v", step, err)
		}
		routes, err := plat.Routes()
		if err != nil {
			t.Fatalf("%s: list routes: %v", step, err)
		}
		rules, err := plat.Rules()
		if err != nil {
			t.Fatalf("%s: list rules: %v", step, err)
		}
		got := slices.Compact(slices.SortedFunc(slices.Values(slices.DeleteFunc(assigned, func(p netip.Prefix) bool { return !p.Addr().Is4() })), comparePrefixes))
		if want := slices.SortedFunc(slices.Values(addresses), comparePrefixes); !slices.Equal(got, want) {
			t.Errorf("%s: the tun carries %v, want %v", step, got, want)
		}
		routes = slices.DeleteFunc(routes, func(route Route) bool { return route.Metric == holdMetric })
		if got := slices.Compact(slices.SortedFunc(slices.Values(routes), compareRoutes)); !slices.Equal(got, []Route{route}) {
			t.Errorf("%s: the table holds %v beside the holds, want %s", step, got, route)
		}
		if got, want := slices.Compact(sortedByText(rules)), sortedByText(derivedRules(DefaultTable, overlay, nil, exitView{})); !slices.Equal(got, want) {
			t.Errorf("%s: the rules are %v, want %v", step, got, want)
		}
	}
	if err := r.reconcile(); err != nil {
		t.Fatalf("the first pass: %v", err)
	}
	holds("the first pass", []netip.Prefix{first, second}, Route{Destination: prefix("10.0.0.0/8")}, before)

	step(Table{Addresses: prefixes(first, second)}, after)
	holds("a new overlay", []netip.Prefix{first, second}, Route{Destination: prefix("10.0.0.0/8")}, after)

	step(Table{Addresses: prefixes(second, third)}, after)
	holds("a renumbered tun", []netip.Prefix{second, third}, Route{Destination: prefix("10.0.0.0/8")}, after)

	if err := r.withdraw(nil); err != nil {
		t.Fatalf("withdraw: %v", err)
	}
	if assigned, _ := plat.Addrs(); slices.ContainsFunc(assigned, func(p netip.Prefix) bool { return p.Addr().Is4() }) {
		t.Errorf("the withdrawal left %v on the tun", assigned)
	}
	if routes, _ := plat.Routes(); len(routes) != 0 {
		t.Errorf("the withdrawal left %v in the table", routes)
	}
	if rules, _ := plat.Rules(); len(rules) != 0 {
		t.Errorf("the withdrawal left %v", rules)
	}
}

// a route the mesh carries for exactly an overlay prefix goes in at the
// kernel's default priority beside the overlay's hold of it, and a lookup
// inside the prefix takes the route, in each family
func TestNetlinkRouteOfAnOverlayPrefixWinsOverItsHold(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real netlink path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	conn, err := dialNetlink()
	if err != nil {
		t.Fatalf("dial rtnetlink: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	const device = "ranethold0"
	createTUN(t, device)
	tun, err := conn.link(0, device)
	if err != nil {
		t.Fatal(err)
	}
	setLinkFlags(t, conn, tun.index, unix.IFF_UP)

	overlay := []schema.Prefix{schema.MustPrefix("192.0.2.0/24"), schema.MustPrefix("2001:db8:1::/48")}
	mesh := netstack.NewRouteTable()
	for _, entry := range overlay {
		mesh.Set(netip.Prefix{}, entry.Prefix, nil)
	}
	r, err := New(Table{Addresses: prefixes(prefix("198.51.100.1/32"), prefix("2001:db8:a::1/128"))}, Runtime{Interface: device, Overlay: overlay}, mesh)
	if err != nil {
		t.Fatalf("start the reconciler: %v", err)
	}
	t.Cleanup(func() { _ = r.plat.Close() })
	if err := r.reconcile(); err != nil {
		t.Fatalf("the first pass: %v", err)
	}
	routes, err := r.plat.Routes()
	if err != nil {
		t.Fatal(err)
	}
	want := []Route{
		{Destination: prefix("192.0.2.0/24")},
		{Destination: prefix("192.0.2.0/24"), Metric: ^uint32(0), Unreachable: true},
		{Destination: prefix("2001:db8:1::/48"), Metric: 1024},
		{Destination: prefix("2001:db8:1::/48"), Metric: ^uint32(0), Unreachable: true},
	}
	slices.SortFunc(want, compareRoutes)
	if !slices.Equal(routes, want) {
		t.Fatalf("the table holds %v, want %v", routes, want)
	}
	for _, entry := range overlay {
		inside := entry.Addr().Next()
		got, err := RouteGet(netip.Addr{}, inside, "")
		if err != nil || got.Prefix != entry.Prefix || got.Table != DefaultTable || got.Type != "unicast" || !slices.Equal(got.NextHops, []NextHop{{Device: device}}) {
			t.Errorf("a lookup of %s answered %+v (err %v), want the route of %s out of %s", inside, got, err, entry, device)
		}
	}
	if err := r.withdraw(nil); err != nil {
		t.Fatalf("withdraw: %v", err)
	}
}

// a reload renumbering the tun's only IPv4 address leaves another writer's IPv4 routes out of the tun in place
// linux flushes every IPv4 route out of a device that loses its last IPv4 address, so the new address goes on before the old one comes off
// a new prefix length goes on beside the old one, since linux keys an IPv4 address by its length as well
// a new address within the subnet goes on as a secondary, which the tun promotes once the primary comes off
// an IPv6 address given another length is replaced in place, since linux keys it by address alone
// the pass after the reload then moves only what the reload changed
func TestNetlinkReloadRenumberingTheOnlyAddressKeepsAnotherWritersRoutes(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real netlink path needs root on linux")
	}
	first, second := prefix("10.99.0.1/32"), prefix("10.99.0.2/32")
	subnet, renumbered := prefix("10.99.0.1/24"), prefix("10.99.0.2/24")
	host6, subnet6 := prefix("3fff:a::1/128"), prefix("3fff:a::1/64")
	for name, renumber := range map[string]struct {
		start, next    Table
		want           netip.Prefix
		added, removed string
		// promote_secondaries is off on the tun before the reconciler starts
		noPromotion bool
	}{
		"another address":       {Table{Addresses: prefixes(first)}, Table{Addresses: prefixes(second)}, second, "0", "0", false},
		"another prefix length": {Table{Addresses: prefixes(first)}, Table{Addresses: prefixes(subnet)}, subnet, "0", "0", false},
		"within the subnet with promote_secondaries off": {
			Table{Addresses: prefixes(subnet)}, Table{Addresses: prefixes(renumbered)}, renumbered, "0", "0", true},
		"another IPv6 prefix length": {Table{Addresses: prefixes(host6)}, Table{Addresses: prefixes(subnet6)}, subnet6, "0", "0", false},
	} {
		t.Run(name, func(t *testing.T) {
			netnstest.EnterEmpty(t)
			conn, err := dialNetlink()
			if err != nil {
				t.Fatalf("dial rtnetlink: %v", err)
			}
			t.Cleanup(func() { _ = conn.Close() })
			const device = "ranetrenumber0"
			createTUN(t, device)
			tun, err := conn.link(0, device)
			if err != nil {
				t.Fatal(err)
			}
			setLinkFlags(t, conn, tun.index, unix.IFF_UP)
			if renumber.noPromotion {
				if err := os.WriteFile("/proc/sys/net/ipv4/conf/"+device+"/promote_secondaries", []byte("0"), 0); err != nil {
					t.Fatal(err)
				}
			}
			meshRoute, foreign := prefix("10.0.0.0/8"), []Route{{Destination: prefix("192.0.2.0/24")}, {Destination: prefix("198.51.100.0/24")}}
			if renumber.want.Addr().Is6() {
				// linux gives an IPv6 route without a metric 1024
				meshRoute, foreign = prefix("3fff:b::/48"), []Route{{Destination: prefix("2001:db8:1::/48"), Metric: 1024}, {Destination: prefix("2001:db8:2::/48"), Metric: 1024}}
			}
			mesh := netstack.NewRouteTable()
			mesh.Set(netip.Prefix{}, meshRoute, nil)
			bus := events.New()
			r, err := New(renumber.start, Runtime{Interface: device, Events: bus}, mesh)
			if err != nil {
				t.Fatalf("start the reconciler: %v", err)
			}
			t.Cleanup(func() { _ = r.plat.Close() })
			if err := r.reconcile(); err != nil {
				t.Fatalf("the first pass: %v", err)
			}
			// one in the reconciler's table under another protocol, and one in main as networkd writes it
			others := []struct {
				writer *netlinkPlatform
				route  Route
			}{
				{&netlinkPlatform{table: Table{ID: DefaultTable, Proto: 99}, rt: r.rt, index: tun.index, conn: conn}, foreign[0]},
				{&netlinkPlatform{table: Table{ID: schema.TableMain, Proto: protocolStatic}, rt: r.rt, index: tun.index, conn: conn}, foreign[1]},
			}
			for _, other := range others {
				if err := other.writer.AddRoute(other.route); err != nil {
					t.Fatalf("another writer in %s: %v", other.writer.where(other.writer.table), err)
				}
			}

			reload(t, r, renumber.next)
			for _, other := range others {
				if got, err := other.writer.Routes(); err != nil || !slices.Equal(got, []Route{other.route}) {
					t.Errorf("another writer in %s holds %v after the reload (err %v), want %s", other.writer.where(other.writer.table), got, err, other.route)
				}
			}
			assigned, err := r.plat.Addrs()
			if err != nil {
				t.Fatal(err)
			}
			if got := slices.DeleteFunc(assigned, func(p netip.Prefix) bool {
				return p.Addr().Is4() != renumber.want.Addr().Is4() || p.Addr().IsLinkLocalUnicast()
			}); !slices.Equal(got, []netip.Prefix{renumber.want}) {
				t.Errorf("the tun carries %v after the reload, want %s", got, renumber.want)
			}
			passes := bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "kernel.pass" }, 0)
			if len(passes) == 0 {
				t.Fatal("no pass was recorded")
			}
			if got := passes[len(passes)-1].Attrs; got["added"] != renumber.added || got["removed"] != renumber.removed {
				t.Errorf("the pass after the reload was recorded with added=%s removed=%s, want added=%s removed=%s", got["added"], got["removed"], renumber.added, renumber.removed)
			}
		})
	}
}

// dumpedAddresses is how many addresses a test dumps while another address comes and goes, more than one datagram of a dump holds
// interruptedDumps is how many dumps it takes
// churnBiteDumps is how many dumps a test takes at most waiting for its churn to interrupt one
const dumpedAddresses, interruptedDumps, churnBiteDumps = 512, 100, 1000

// an address dump that another address coming and going keeps interrupting comes back whole, with no reply the kernel flagged, or as
// netlink.ErrDumpInterrupted, and never as a table that may miss or repeat an entry
func TestAddressDumpUnderChurnIsWholeOrRefused(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real netlink path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	conn, err := dialNetlink()
	if err != nil {
		t.Fatalf("dial rtnetlink: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	const dumpedName, churnName = "ranetdump0", "ranetchurn0"
	createTUN(t, dumpedName)
	createTUN(t, churnName)
	dumped, err := conn.link(0, dumpedName)
	if err != nil {
		t.Fatal(err)
	}
	churned, err := conn.link(0, churnName)
	if err != nil {
		t.Fatal(err)
	}
	setLinkFlags(t, conn, dumped.index, unix.IFF_UP)
	setLinkFlags(t, conn, churned.index, unix.IFF_UP)
	addDumpedAddresses(t, conn, dumped.index)
	churnAddress(t, churned.index, prefix("192.0.2.1/32"))

	body := make([]byte, unix.SizeofIfAddrmsg)
	body[0] = unix.AF_INET
	awaitInterruptedDump(t, conn, unix.RTM_GETADDR, body)
	refused := 0
	for range interruptedDumps {
		replies, err := conn.execute(unix.RTM_GETADDR, unix.NLM_F_DUMP, body)
		if errors.Is(err, netlink.ErrDumpInterrupted) {
			refused++
			continue
		}
		if err != nil {
			t.Fatalf("dump the addresses: %v", err)
		}
		held := 0
		for _, reply := range replies {
			if reply.Flags&unix.NLM_F_DUMP_INTR != 0 {
				t.Fatal("a dump came back with a reply the kernel flagged as interrupted")
			}
			if reply.Kind == unix.RTM_NEWADDR && len(reply.Data) >= unix.SizeofIfAddrmsg && binary.NativeEndian.Uint32(reply.Data[4:]) == dumped.index {
				held++
			}
		}
		if held != dumpedAddresses {
			t.Fatalf("a dump that came back whole holds %d of the %d addresses", held, dumpedAddresses)
		}
	}
	if refused == 0 {
		t.Fatalf("none of %d dumps was interrupted, so the churn proved nothing", interruptedDumps)
	}
	t.Logf("%d of %d dumps were interrupted", refused, interruptedDumps)
}

// the reconciler reads the tun's addresses whole every time while another device's addresses keep changing, since its dumps name
// the tun and the kernel never flags a dump of one device interrupted
func TestNetlinkReadsTheTunsAddressesWhileAnotherDeviceChurns(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real netlink path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	conn, err := dialNetlink()
	if err != nil {
		t.Fatalf("dial rtnetlink: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	const device, churnName = "ranetaddrs0", "ranetchurn0"
	createTUN(t, device)
	tun, err := conn.link(0, device)
	if err != nil {
		t.Fatal(err)
	}
	if err := createLink(conn, churnName, "dummy"); err != nil {
		t.Fatalf("create the dummy %s: %v", churnName, err)
	}
	churned, err := conn.link(0, churnName)
	if err != nil {
		t.Fatal(err)
	}
	setLinkFlags(t, conn, tun.index, unix.IFF_UP)
	setLinkFlags(t, conn, churned.index, unix.IFF_UP)
	plat := &netlinkPlatform{index: tun.index, conn: conn}
	held := []netip.Prefix{prefix("192.0.2.1/32"), prefix("2001:db8::1/128")}
	for _, address := range held {
		if err := plat.AddAddr(address); err != nil {
			t.Fatalf("assign %s: %v", address, err)
		}
	}
	addDumpedAddresses(t, conn, churned.index)
	churnAddress(t, churned.index, prefix("192.0.2.100/32"))

	for read := range interruptedDumps {
		addresses, err := plat.Addrs()
		if err != nil {
			t.Fatalf("read %d of the tun's addresses failed: %v", read+1, err)
		}
		for _, address := range held {
			if !slices.Contains(addresses, address) {
				t.Fatalf("read %d of the tun's addresses holds %v, not %s", read+1, addresses, address)
			}
		}
	}
}

// the kernel ends a dump naming a tun it no longer holds on ENODEV, which the reconciler reads as a tun holding no address, so
// its withdraw after the tun closed releases nothing and returns no error
func TestNetlinkReadsATunTheKernelNoLongerHoldsAsEmpty(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real netlink path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	conn, err := dialNetlink()
	if err != nil {
		t.Fatalf("dial rtnetlink: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	const device = "ranetclosed0"
	createTUN(t, device)
	tun, err := conn.link(0, device)
	if err != nil {
		t.Fatal(err)
	}
	setLinkFlags(t, conn, tun.index, unix.IFF_UP)
	plat := &netlinkPlatform{index: tun.index, conn: conn}
	if err := plat.AddAddr(prefix("192.0.2.1/32")); err != nil {
		t.Fatalf("assign 192.0.2.1/32: %v", err)
	}
	body := make([]byte, unix.SizeofIfInfomsg)
	binary.NativeEndian.PutUint32(body[4:], tun.index)
	if _, err := conn.execute(unix.RTM_DELLINK, unix.NLM_F_ACK, body); err != nil {
		t.Fatalf("delete %s: %v", device, err)
	}
	if addresses, err := plat.Addrs(); err != nil || len(addresses) != 0 {
		t.Errorf("the read of a tun the kernel no longer holds is %v and %v, want no addresses and no error", addresses, err)
	}
}

// addDumpedAddresses puts dumpedAddresses IPv4 host addresses on the device of index
func addDumpedAddresses(t *testing.T, conn *nlConn, index uint32) {
	t.Helper()
	add := uint16(unix.NLM_F_CREATE | unix.NLM_F_EXCL | unix.NLM_F_ACK)
	for i := range dumpedAddresses {
		block := [4]byte{198, 51, 100, byte(i)}
		if i >= 256 {
			block = [4]byte{203, 0, 113, byte(i)}
		}
		if _, err := conn.execute(unix.RTM_NEWADDR, add, hostAddrMessage(index, netip.PrefixFrom(netip.AddrFrom4(block), 32))); err != nil {
			t.Fatalf("address %d: %v", i, err)
		}
	}
}

// churnAddress adds address to the device of index and takes it off again, without a pause, until the test ends
func churnAddress(t *testing.T, index uint32, address netip.Prefix) {
	t.Helper()
	add := uint16(unix.NLM_F_CREATE | unix.NLM_F_EXCL | unix.NLM_F_ACK)
	message := hostAddrMessage(index, address)
	churn(t, func(conn *nlConn) {
		_, _ = conn.execute(unix.RTM_NEWADDR, add, message)
		_, _ = conn.execute(unix.RTM_DELADDR, unix.NLM_F_ACK, message)
	})
}

// churn runs step over a socket of its own, again and again without a pause, until the test ends
func churn(t *testing.T, step func(conn *nlConn)) {
	t.Helper()
	conn, err := dialNetlink()
	if err != nil {
		t.Fatal(err)
	}
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		defer func() { _ = conn.Close() }()
		for {
			select {
			case <-stop:
				return
			default:
			}
			step(conn)
		}
	}()
	t.Cleanup(func() {
		close(stop)
		<-stopped
	})
}

// awaitInterruptedDump takes dumps of kind with body until the kernel flags every ask of one as interrupted, at most churnBiteDumps
// of them, so a test counts only once its churn bites
func awaitInterruptedDump(t *testing.T, conn *nlConn, kind uint16, body []byte) {
	t.Helper()
	for range churnBiteDumps {
		_, err := conn.execute(kind, unix.NLM_F_DUMP, body)
		if errors.Is(err, netlink.ErrDumpInterrupted) {
			return
		}
		if err != nil {
			t.Fatalf("dump: %v", err)
		}
	}
	t.Fatalf("the churn interrupted every ask of none of %d dumps, so it proved nothing", churnBiteDumps)
}

func createTUN(t *testing.T, name string) int {
	t.Helper()
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Skipf("no /dev/net/tun: %v", err)
	}
	// the device lives as long as the descriptor, so it outlives the test by
	// nothing at all.
	t.Cleanup(func() { _ = unix.Close(fd) })
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		t.Fatalf("build an ifreq for %s: %v", name, err)
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		t.Fatalf("create tun %s: %v", name, err)
	}
	return fd
}

func setLinkFlags(t testing.TB, conn *nlConn, index uint32, flags uint32) {
	t.Helper()
	body := make([]byte, unix.SizeofIfInfomsg)
	binary.NativeEndian.PutUint32(body[4:], index)
	binary.NativeEndian.PutUint32(body[8:], flags)
	binary.NativeEndian.PutUint32(body[12:], flags)
	if _, err := conn.execute(unix.RTM_NEWLINK, unix.NLM_F_ACK, body); err != nil {
		t.Fatalf("set flags on link %d: %v", index, err)
	}
}

// createLink is test scaffolding, not part of the reconciler: the daemon never
// creates a link through netlink.
func createLink(conn *nlConn, name, kind string) error {
	info := netlink.PutAttrString(nil, unix.IFLA_INFO_KIND, kind)
	body := make([]byte, unix.SizeofIfInfomsg)
	body = netlink.PutAttrString(body, unix.IFLA_IFNAME, name)
	body = netlink.PutAttr(body, unix.IFLA_LINKINFO, info)
	flags := uint16(unix.NLM_F_CREATE | unix.NLM_F_EXCL | unix.NLM_F_ACK)
	_, err := conn.execute(unix.RTM_NEWLINK, flags, body)
	return err
}

// replyRecorder keeps every reply a request drew, the messages the kernel sent before any decoding filtered them
type replyRecorder struct {
	netlinkConn
	replies []netlink.Message
}

func (r *replyRecorder) execute(kind, flags uint16, body []byte) ([]netlink.Message, error) {
	replies, err := r.netlinkConn.execute(kind, flags, body)
	r.replies = append(r.replies, replies...)
	return replies, err
}

// The RFC 8966 section 3.5.4 hold has to reach the kernel as a route that
// answers with an error, naming no output device, and has to come back from a
// dump the same way or every pass would delete and reinstall it.
func TestNetlinkHoldsRetractedPrefix(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real netlink path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	conn, err := dialNetlink()
	if err != nil {
		t.Fatalf("dial rtnetlink: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	const device = "ranethold0"
	createTUN(t, device)
	tun, err := conn.link(0, device)
	if err != nil {
		t.Fatal(err)
	}
	setLinkFlags(t, conn, tun.index, unix.IFF_UP)
	plat := &netlinkPlatform{
		table: Table{ID: DefaultTable, Proto: DefaultProtocol}, rt: Runtime{Interface: device},
		index: tun.index,
		conn:  conn,
	}

	// An explicit metric, the way the reconciler always sets one: a zero
	// RTA_PRIORITY makes the kernel substitute its own default, 1024 for
	// IPv6, and the dump would then never match what was asked for.
	held := Route{Destination: prefix("2001:db8:1::/48"), Unreachable: true, Metric: defaultIPv6Metric}
	if err := plat.AddRoute(held); err != nil {
		t.Fatalf("install the hold: %v", err)
	}
	got, err := plat.Routes()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []Route{held}) {
		t.Fatalf("the table holds %v, want %v", got, []Route{held})
	}
	// It converges, so a pass does not delete and reinstall it forever.
	if add, del := diffRoutes([]Route{held}, got, nil); len(add) != 0 || len(del) != 0 {
		t.Fatalf("an installed hold did not converge: add %v, delete %v", add, del)
	}
	if err := plat.DelRoute(held); err != nil {
		t.Fatalf("withdraw the hold: %v", err)
	}
	if got, err := plat.Routes(); err != nil || len(got) != 0 {
		t.Fatalf("the hold outlived its withdrawal: %v, error %v", got, err)
	}
}

// The policy engine against a real kernel, beside the rule tests of
// rules_netlink_linux_test.go and monitor_linux_test.go. An encoder alone
// proves the bytes and not that the kernel takes them: FRA_PROTOCOL is the
// whole ownership story and a kernel that ignored it would hand back none of
// this reconciler's rules, which it would never withdraw.
func TestNetlinkRulesInNetworkNamespace(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real netlink path needs root on linux")
	}
	netnstest.EnterEmpty(t)

	conn, err := dialNetlink()
	if err != nil {
		t.Fatalf("dial rtnetlink: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	const device = "ranettest0"
	createTUN(t, device)
	tbl, rt := platformFor(device)
	opened, err := newPlatform(tbl, rt)
	if err != nil {
		t.Fatalf("open the netlink platform: %v", err)
	}
	t.Cleanup(func() { _ = opened.Close() })
	plat := opened.(*netlinkPlatform)

	// The kernel's own three rules carry no FRA_PROTOCOL of ours, so a fresh
	// namespace reads back empty however many rules it holds.
	if rules, err := plat.Rules(); err != nil || len(rules) != 0 {
		t.Fatalf("a fresh namespace reads back %v (err %v), want none of ours", rules, err)
	}

	want := []Rule{
		{Family: FamilyIPv4, To: schema.MustPrefix("203.0.113.0/24"), Table: DefaultTable, Priority: 100},
		{Family: FamilyIPv6, From: schema.MustPrefix("3fff:b::/48"), Table: DefaultTable, Priority: 150},
		{Family: FamilyIPv4, FWMark: 0x72, Table: 254, Priority: 40},
		{Family: FamilyIPv6, FWMark: 0x72, Table: 254, Priority: 40},
		// one on a device that exists and one on a device that does not yet, which the kernel holds detached
		{Family: FamilyIPv6, IIF: device, Table: 254, Priority: 60},
		{Family: FamilyIPv4, IIF: device + "e", Table: 254, Priority: 60},
	}
	for _, rule := range want {
		if err := plat.AddRule(rule); err != nil {
			t.Fatalf("install %s: %v", rule, err)
		}
	}
	got, err := plat.Rules()
	if err != nil {
		t.Fatalf("list rules: %v", err)
	}
	slices.SortFunc(got, func(a, b Rule) int { return strings.Compare(a.String(), b.String()) })
	sorted := slices.Clone(want)
	slices.SortFunc(sorted, func(a, b Rule) int { return strings.Compare(a.String(), b.String()) })
	if !slices.Equal(got, sorted) {
		t.Fatalf("the kernel holds %v, want %v", got, sorted)
	}

	// A rule written by somebody else is invisible here, which is the property
	// the whole delete path rests on.
	foreign := plat.ruleMessage(Rule{Family: FamilyIPv4, To: schema.MustPrefix("192.0.2.0/24"), Table: DefaultTable, Priority: 101})
	foreign = replaceProtocol(t, foreign, unix.RTPROT_STATIC)
	if _, err := conn.execute(unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK, foreign); err != nil {
		t.Fatalf("install another writer's rule: %v", err)
	}
	after, err := plat.Rules()
	if err != nil {
		t.Fatalf("list rules: %v", err)
	}
	if len(after) != len(want) {
		t.Fatalf("another writer's rule reads back as ours: %v", after)
	}

	for _, rule := range want {
		if err := plat.DelRule(rule); err != nil {
			t.Fatalf("delete %s: %v", rule, err)
		}
		// A second delete is success, as it has to be for a pass racing its
		// own notification.
		if err := plat.DelRule(rule); err != nil {
			t.Fatalf("deleting %s twice: %v", rule, err)
		}
	}
	if rules, err := plat.Rules(); err != nil || len(rules) != 0 {
		t.Fatalf("after withdrawal the kernel holds %v (err %v)", rules, err)
	}
}

// retryNetlink injects failures before touching the kernel and counts
// successful writes separately from attempts at an occupied route key.
type retryNetlink struct {
	*netlinkPlatform
	foreign                         *netlinkPlatform
	contested, other                Route
	failDump, failAdd, inserted     atomic.Bool
	attempts, contestedAdds, landed atomic.Int64
}

func (p *retryNetlink) Routes() ([]Route, error) {
	if p.failDump.CompareAndSwap(true, false) {
		return nil, errors.New("scripted route dump failure")
	}
	return p.netlinkPlatform.Routes()
}

func (p *retryNetlink) AddRoute(r Route) error {
	p.attempts.Add(1)
	if r == p.contested {
		p.contestedAdds.Add(1)
		if p.inserted.CompareAndSwap(false, true) {
			if err := p.foreign.AddRoute(r); err != nil {
				return fmt.Errorf("foreign route: %w", err)
			}
		}
	}
	if r == p.other && p.failAdd.CompareAndSwap(true, false) {
		return errors.New("scripted route add failure")
	}
	err := p.netlinkPlatform.AddRoute(r)
	if err == nil {
		p.landed.Add(1)
	}
	return err
}

func (p *retryNetlink) DelRoute(r Route) error {
	err := p.netlinkPlatform.DelRoute(r)
	if err == nil {
		p.landed.Add(1)
	}
	return err
}

func (p *retryNetlink) AddRule(r Rule) error {
	err := p.netlinkPlatform.AddRule(r)
	if err == nil {
		p.landed.Add(1)
	}
	return err
}

func (p *retryNetlink) DelRule(r Rule) error {
	err := p.netlinkPlatform.DelRule(r)
	if err == nil {
		p.landed.Add(1)
	}
	return err
}

// The independent protocol writer takes one exclusive key after the owned
// dump. A route-dump failure and a separate failed add each cause a retry.
// Neither lets the pass withdraw the foreign route or rule.
func TestNetlinkReconcileRetryLeavesForeignRouteAndRule(t *testing.T) {
	netnstest.RunIsolated(t, func(t *testing.T) {
		const device = "ranetorder0"
		owned := rootRulePlatform(t, device)
		setLinkFlags(t, owned.conn.(*nlConn), owned.index, unix.IFF_UP)
		conn, err := dialNetlink()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		foreign := &netlinkPlatform{
			table: Table{ID: DefaultTable, Proto: DefaultProtocol + 1},
			rt:    Runtime{Interface: device}, index: owned.index, conn: conn,
		}
		rule := Rule{Family: FamilyIPv4, Priority: 7000, action: actionUnreachable}
		if err := foreign.AddRule(rule); err != nil {
			t.Fatal(err)
		}
		overlay := downOverlay
		for _, down := range downRules(overlay) {
			if err := owned.AddRule(down); err != nil {
				t.Fatal(err)
			}
		}
		stale := Route{Destination: prefix("198.51.100.0/25")}
		contested := Route{Destination: prefix("198.51.100.128/25")}
		other := Route{Destination: prefix("203.0.113.0/25")}
		if err := owned.AddRoute(stale); err != nil {
			t.Fatal(err)
		}
		platform := &retryNetlink{
			netlinkPlatform: owned, foreign: foreign, contested: contested, other: other,
		}
		platform.failDump.Store(true)
		platform.failAdd.Store(true)
		source := netstack.NewRouteTable()
		source.Set(netip.Prefix{}, contested.Destination, nil)
		source.Set(netip.Prefix{}, other.Destination, nil)
		tbl := (Table{Reconcile: schema.Duration(time.Minute)}).Normalized()
		reconciler := newReconciler(tbl, Runtime{Interface: device, Overlay: overlay}, nil, source, platform)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- reconciler.Run(ctx) }()
		running := true
		t.Cleanup(func() {
			if running {
				cancel()
				<-done
			}
		})
		waitFor(t, func() bool {
			stats := reconciler.Stats()
			return !stats.At.IsZero() && stats.Err == "" && stats.Skipped == 1 &&
				!platform.failDump.Load() && !platform.failAdd.Load() && platform.inserted.Load()
		})
		routes, err := owned.Routes()
		if err != nil || !slices.Contains(routes, other) || slices.Contains(routes, contested) || slices.Contains(routes, stale) {
			t.Fatalf("owned routes %v, err %v", routes, err)
		}
		for _, hold := range overlay {
			if !slices.ContainsFunc(routes, func(r Route) bool {
				return r.Destination == hold.Prefix && r.Unreachable
			}) {
				t.Errorf("missing owned overlay hold %s: %v", hold, routes)
			}
		}
		ownRules, err := owned.Rules()
		if err != nil {
			t.Fatal(err)
		}
		for _, down := range downRules(overlay) {
			if slices.Contains(ownRules, down) {
				t.Errorf("down rule released without staged replacement: %s", down)
			}
		}
		for _, hold := range overlay {
			if !slices.ContainsFunc(ownRules, func(r Rule) bool {
				return r.Priority == 5110 && r.To.Prefix == hold.Prefix
			}) {
				t.Errorf("missing staged overlay lookup %s: %v", hold, ownRules)
			}
		}
		if got, err := foreign.Routes(); err != nil || !slices.Contains(got, contested) {
			t.Fatalf("foreign route %v, err %v", got, err)
		}
		if got, err := foreign.Rules(); err != nil || !slices.Contains(got, rule) {
			t.Fatalf("foreign rule %v, err %v", got, err)
		}
		before, attempts, at := platform.landed.Load(), platform.contestedAdds.Load(), reconciler.Stats().At
		reconciler.network <- struct{}{}
		waitFor(t, func() bool { return reconciler.Stats().At.After(at) })
		if platform.landed.Load() != before || reconciler.Stats().Skipped != 1 ||
			platform.contestedAdds.Load() != attempts+1 {
			t.Errorf("settled pass landed %d writes, retried %d occupied routes and skipped %d",
				platform.landed.Load()-before, platform.contestedAdds.Load()-attempts, reconciler.Stats().Skipped)
		}
		cancel()
		running = false
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if got, err := foreign.Routes(); err != nil || !slices.Contains(got, contested) {
			t.Fatalf("foreign route after cleanup %v, err %v", got, err)
		}
		if got, err := foreign.Rules(); err != nil || !slices.Contains(got, rule) {
			t.Fatalf("foreign rule after cleanup %v, err %v", got, err)
		}
	})
}
