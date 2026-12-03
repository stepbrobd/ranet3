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
