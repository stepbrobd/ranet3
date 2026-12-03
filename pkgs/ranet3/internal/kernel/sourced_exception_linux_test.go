// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/nftables"
	"ranet3.com/pkgs/ranet3/schema"
)

// A cached /128 under a short main route must not override the refusal of an
// installed protected destination when no eligible peer route exists.
func TestSourcedMainCachedExceptionInsideProtectedPrefix(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real netlink path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	conn, err := dialNetlink()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	fd := takenTUN(t, "up0")
	if err := createLink(conn, "mesh0", "dummy"); err != nil {
		t.Fatal(err)
	}
	index := map[string]uint32{}
	for _, name := range []string{"up0", "mesh0"} {
		link, err := conn.link(0, name)
		if err != nil {
			t.Fatal(err)
		}
		setLinkFlags(t, conn, link.index, unix.IFF_UP)
		index[name] = link.index
	}
	writeBatchSysctl(t, "ipv6/conf/all/forwarding", "1")
	local, router := addr("2001:db8:1::2"), addr("2001:db8:1::1")
	writeBatchAddress(t, conn, index["up0"], prefix("2001:db8:1::2/64"))
	writeBatchAddress(t, conn, index["mesh0"], prefix("3fff::1/128"))
	writeBatchRoute(t, conn, unix.RT_TABLE_MAIN, prefix("::/0"), batchHop{index: index["up0"], gateway: router})

	protected := schema.MustPrefix("2001:db8:ffff::/96")
	excepted, plain := addr("2001:db8:ffff::10"), addr("2001:db8:ffff::20")
	echo := takenICMPv6(local, excepted, []byte{128, 0, 0, 0, 0, 1, 0, 1})
	tooBig := append([]byte{2, 0, 0, 0}, binary.BigEndian.AppendUint32(nil, 1280)...)
	var cached MatchedRoute
	for deadline := time.Now().Add(takenWait); !cached.Exception && time.Now().Before(deadline); time.Sleep(takenPoll) {
		if _, err := unix.Write(fd, takenICMPv6(router, local, append(tooBig, echo...))); err != nil {
			t.Fatal(err)
		}
		cached, err = RouteGet(netip.Addr{}, excepted, "")
		if err != nil {
			t.Fatal(err)
		}
	}
	if !cached.Exception || cached.Table != unix.RT_TABLE_MAIN || cached.Prefix.Bits() >= protected.Bits() {
		t.Fatalf("no cached exception beneath a short main route inside %s: %+v", protected, cached)
	}

	p := &netlinkPlatform{conn: conn, table: Table{Proto: 99}}
	source := prefix("3fff::/20")
	installed, err := p.sourcedMain([]schema.Prefix{protected})
	if err != nil {
		t.Fatal(err)
	}
	sources := map[netip.Prefix]struct{}{source: {}}
	for _, rule := range append(sourcedStandingRules([]schema.Prefix{protected}, sources),
		sourcedForwardedMainRules([]schema.Prefix{protected}, sources, installed)...) {
		if err := p.AddRule(rule); err != nil {
			t.Fatalf("install protected destination rule: %v", err)
		}
	}
	from := addr("3fff::2")
	if winner, found := sourcedMainWinner(installed, from, excepted); found {
		t.Fatalf("unexpected installed main winner inside %s: %+v", protected, winner)
	}

	for _, target := range []netip.Addr{plain, excepted} {
		route, err := RouteGet(from, target, "mesh0")
		if errors.Is(err, unix.ENETUNREACH) {
			t.Logf("protected destination %s refused: %+v", target, route)
			continue
		}
		rules, dumpErr := DumpRules()
		if dumpErr != nil {
			t.Fatal(dumpErr)
		}
		t.Errorf("protected destination %s took %+v, error %v, rule %+v, want unreachable", target, route, err, TakeRule(rules, from, target, "mesh0", route, err))
	}

	child := prefix("2001:db8:ffff::1000:0/112")
	writeBatchRoute(t, conn, unix.RT_TABLE_MAIN, child, batchHop{index: index["up0"], gateway: router})
	forwarded := Rule{Family: FamilyIPv6, Priority: prioritySourcedMain, To: schema.PrefixFrom(child),
		From: schema.PrefixFrom(source), Table: schema.TableMain, suppress: SuppressUpTo(child.Bits() - 1)}
	if err := p.AddRule(forwarded); err != nil {
		t.Fatal(err)
	}
	if route, err := RouteGet(from, child.Addr(), "mesh0"); err != nil ||
		route.Table != unix.RT_TABLE_MAIN || route.Prefix != child {
		t.Errorf("installed main child did not win: %+v, %v", route, err)
	}
	if route, err := RouteGet(from, excepted, "mesh0"); !errors.Is(err, unix.ENETUNREACH) {
		t.Errorf("cached exception escaped another installed child: %+v, %v", route, err)
	}

	main := p.sourcedRouteView(schema.TableMain)
	body := main.routeMessage(Route{Destination: child}, true)
	body[5] = unix.RTPROT_STATIC
	if _, err := conn.execute(unix.RTM_DELROUTE, unix.NLM_F_ACK, body); err != nil {
		t.Fatalf("withdraw installed main child: %v", err)
	}
	r := &Reconciler{table: Table{Proto: 99, Sourced: &Sourced{To: []schema.Prefix{protected}},
		ownAnnounced: []netip.Prefix{source}}}
	if err := p.standSourced(r, passNetwork{}); err != nil {
		t.Fatal(err)
	}
	rules, err := p.SourcedRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, held := range rules {
		if sourcedExactShape(held, forwarded, p.table.Proto) {
			t.Fatalf("withdrawn main child still admitted after the next sourced pass: %s", forwarded)
		}
	}
	if route, err := RouteGet(from, child.Addr(), "mesh0"); !errors.Is(err, unix.ENETUNREACH) {
		t.Errorf("withdrawn main child still delivered from protected source: %+v, %v", route, err)
	}
}

type sourcedPMTULab struct {
	conn          *nlConn
	p             *netlinkPlatform
	fd, mesh, lan int
	index         map[string]uint32
	local, router netip.Addr
}

func openSourcedPMTULab(t *testing.T) sourcedPMTULab {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("the real netlink path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	conn, err := dialNetlink()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	fd := takenTUN(t, "up0")
	mesh := takenTUN(t, "mesh0")
	lan := takenTUN(t, "lan0")
	index := make(map[string]uint32, 3)
	for _, name := range []string{"up0", "mesh0", "lan0"} {
		link, err := conn.link(0, name)
		if err != nil {
			t.Fatal(err)
		}
		setLinkFlags(t, conn, link.index, unix.IFF_UP)
		index[name] = link.index
	}
	writeBatchSysctl(t, "ipv6/conf/all/forwarding", "1")
	writeBatchAddress(t, conn, index["up0"], prefix("2001:db8:1::2/64"))
	writeBatchAddress(t, conn, index["mesh0"], prefix("3fff::1/128"))
	writeBatchAddress(t, conn, index["lan0"], prefix("2001:db8:2::1/64"))
	router := addr("2001:db8:1::1")
	writeBatchRoute(t, conn, unix.RT_TABLE_MAIN, prefix("::/0"), batchHop{index: index["up0"], gateway: router})
	// the route monitor a fallback watch wakes is open before any watch and
	// closed after the last one, as newPlatform and Close keep it
	p := &netlinkPlatform{conn: conn, table: Table{Proto: 99}}
	monitor, err := newRouteMonitor(uint32(p.table.ID), p.table.Proto, p.index, conn.socket.Pid(), &p.sourced)
	if err != nil {
		t.Fatal(err)
	}
	p.monitor = monitor
	t.Cleanup(func() {
		_ = p.unwatchFallback()
		_ = monitor.Close()
	})
	return sourcedPMTULab{conn: conn, p: p,
		fd: fd, mesh: mesh, lan: lan, index: index, local: addr("2001:db8:1::2"), router: router}
}

func (lab sourcedPMTULab) cacheDefaultPMTU(t *testing.T, target, from netip.Addr, ingress string) {
	t.Helper()
	echo := takenICMPv6(from, target, []byte{128, 0, 0, 0, 0, 1, 0, 1})
	tooBig := append([]byte{2, 0, 0, 0}, binary.BigEndian.AppendUint32(nil, 1280)...)
	var route MatchedRoute
	var err error
	for deadline := time.Now().Add(takenWait); !route.Exception && time.Now().Before(deadline); time.Sleep(takenPoll) {
		if _, err := unix.Write(lab.fd, takenICMPv6(lab.router, from, append(tooBig, echo...))); err != nil {
			t.Fatal(err)
		}
		route, err = RouteGet(from, target, ingress)
		if err != nil {
			t.Fatal(err)
		}
	}
	if !route.Exception || route.Table != unix.RT_TABLE_MAIN || route.Prefix.Bits() != 0 {
		t.Fatalf("no cached /128 under the main default for %s: %+v", from, route)
	}
}

func (lab sourcedPMTULab) protect(t *testing.T, protected schema.Prefix, sources ...netip.Prefix) {
	t.Helper()
	r := &Reconciler{table: Table{Proto: 99, Sourced: &Sourced{To: []schema.Prefix{protected}},
		ownAnnounced: sources}, rt: Runtime{Interface: "mesh0"}}
	network := passNetwork{network: NetworkState{IPv6: NetworkFamily{
		Default: DefaultRoute{Interface: "up0"},
		Links:   []Link{{Name: "lan0", Prefixes: []netip.Prefix{prefix("2001:db8:2::1/64")}}},
	}}}
	if err := lab.p.standSourced(r, network); err != nil {
		t.Fatal(err)
	}
}

// sourcedCheckCount is the packets the check's line spec counted
func sourcedCheckCount(t *testing.T, spec string) uint64 {
	t.Helper()
	conn, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	rules, err := nftables.TableRules(conn, unix.NFPROTO_INET, nftables.Table)
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range rules {
		if rule.Chain == sourcedCheck.Name && rule.Spec == spec {
			return rule.Packets
		}
	}
	return 0
}

func TestSourcedWithdrawnMainChildDoesNotForwardThroughCachedDefaultException(t *testing.T) {
	lab := openSourcedPMTULab(t)
	protected := schema.MustPrefix("2001:db8:ffff::/96")
	child := prefix("2001:db8:ffff::/112")
	target, from := addr("2001:db8:ffff::10"), addr("2001:db8:2::5")
	lab.cacheDefaultPMTU(t, target, lab.local, "")
	lab.protect(t, protected, prefix("2001:db8:2::/64"))
	writeBatchRoute(t, lab.conn, unix.RT_TABLE_MAIN, child, batchHop{index: lab.index["up0"], gateway: lab.router})
	for _, rule := range sourcedForwardedMainRules([]schema.Prefix{protected},
		map[netip.Prefix]struct{}{prefix("2001:db8:2::/64"): {}}, []sourcedMainRoute{{to: child}}) {
		if err := lab.p.AddRule(rule); err != nil {
			t.Fatal(err)
		}
	}
	if route, err := RouteGet(from, target, "lan0"); err != nil || route.Table != unix.RT_TABLE_MAIN || route.Prefix != child {
		t.Fatalf("installed main child did not deliver the forwarded packet: %+v, %v", route, err)
	}
	main := lab.p.sourcedRouteView(schema.TableMain)
	body := main.routeMessage(Route{Destination: child}, true)
	body[5] = unix.RTPROT_STATIC
	if _, err := lab.conn.execute(unix.RTM_DELROUTE, unix.NLM_F_ACK, body); err != nil {
		t.Fatal(err)
	}
	if route, err := RouteGet(addr("3fff::2"), target, "mesh0"); err != nil ||
		!route.Exception || route.Table != unix.RT_TABLE_MAIN || route.Prefix.Bits() != 0 {
		t.Fatalf("main default lost its cached exception after child withdrawal: %+v, %v", route, err)
	}
	if route, err := RouteGet(from, target, "lan0"); err != nil || route.Table != unix.RT_TABLE_MAIN || !route.Exception {
		t.Fatalf("cached default did not survive the main withdrawal: %+v, %v", route, err)
	}
	before := sourcedCheckCount(t, sourcedDrop)
	if _, err := unix.Write(lab.lan, routedDatagram(from, target)); err != nil {
		t.Fatal(err)
	}
	if routedCaptured(t, lab.fd, from, target) {
		t.Error("withdrawn main child forwarded through a cached default exception to the router")
	}
	if got := sourcedCheckCount(t, sourcedDrop); got != before+1 {
		t.Errorf("withdrawn main child forwarded through a cached default exception: drops %d, want %d", got, before+1)
	}
}

// A reply from a protected destination arriving on the tun toward a source
// no route attaches leaves by a clone of main's default cached for it, whose
// next hop is the uplink's router, and the reverse pair's check refuses it
func TestSourcedFilterRefusesReplyThroughCachedDefaultException(t *testing.T) {
	lab := openSourcedPMTULab(t)
	from, target := addr("2001:db8:ffff::10"), addr("2001:db8:5::5")
	lab.cacheDefaultPMTU(t, target, lab.local, "")
	lab.protect(t, schema.MustPrefix("2001:db8:ffff::/96"), prefix("2001:db8:5::/64"))
	if route, err := RouteGet(from, target, "mesh0"); err != nil || route.Table != unix.RT_TABLE_MAIN || !route.Exception {
		t.Fatalf("the reply did not take the cached default: %+v, %v", route, err)
	}
	before := sourcedCheckCount(t, sourcedDrop)
	if _, err := unix.Write(lab.mesh, routedDatagram(from, target)); err != nil {
		t.Fatal(err)
	}
	if routedCaptured(t, lab.fd, from, target) {
		t.Error("a protected reply reached the router through the cached default exception")
	}
	if got := sourcedCheckCount(t, sourcedDrop); got != before+1 {
		t.Errorf("a protected reply escaped through the cached default exception: drops %d, want %d", got, before+1)
	}
}
