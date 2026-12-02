// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"net/netip"
	"slices"
	"syscall"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/netstack"
)

func sourcedDeliveryPlatform(t *testing.T) (*Reconciler, *netlinkPlatform) {
	t.Helper()
	p := rootRulePlatform(t, "tun7")
	setLinkFlags(t, p.conn.(*nlConn), p.index, syscall.IFF_UP)
	r, _, _ := sourcedMirrorHarness(t)
	p.retable(r.table)
	r.use(p)
	r.sourcedSources = map[netip.Prefix]struct{}{prefix("2001:db8:40::/48"): {}}
	t.Cleanup(func() {
		if _, err := p.withdrawSourcedAdmission(r); err != nil {
			t.Errorf("withdraw admission: %v", err)
		}
		if err := p.clearSourcedStanding(); err != nil {
			t.Errorf("withdraw standing rules: %v", err)
		}
	})
	return r, p
}

func sourcedDeliveryPair(t *testing.T, r *Reconciler, p *netlinkPlatform, source netip.Prefix) {
	t.Helper()
	r.sourcedSources = map[netip.Prefix]struct{}{source: {}}
	for _, rule := range append(sourcedStandingRules(r.table.Sourced.To, r.sourcedSources),
		sourcedPeerRule(r.table.Sourced.To[0], source, r.table.Sourced.ID)) {
		if err := p.AddRule(rule); err != nil {
			t.Fatalf("install protected pair: %v", err)
		}
	}
}

func sourcedDeliveryLookup(t *testing.T, r *Reconciler, source netip.Prefix) {
	t.Helper()
	destination := r.table.Sourced.To[0].Addr().Next()
	answer, err := RouteGet(source.Addr().Next(), destination, "")
	if err != nil {
		t.Fatalf("eligible destination-first winner was refused: %v", err)
	}
	if answer.Table != uint32(r.table.Sourced.ID) || len(answer.NextHops) != 1 || answer.NextHops[0].Device != "tun7" {
		t.Fatal("eligible destination-first winner did not reach the protected tunnel")
	}
}

func TestSourcedDeliveryPlainSiblingUsesDestinationFirstKernelLookup(t *testing.T) {
	r, p := sourcedDeliveryPlatform(t)
	supported := prefix("2001:db8:40::/48")
	specific := prefix("2001:db8:40:1::/64")
	destination := r.table.Sourced.To[0].Prefix
	wanted := []Route{
		{Destination: destination, Metric: defaultIPv6Metric},
		{Destination: destination, Source: specific, Metric: defaultIPv6Metric},
	}
	if err := p.mirrorSourced(r, wanted); err != nil {
		t.Fatal(err)
	}
	sourcedDeliveryPair(t, r, p, supported)
	// this source matches the plain peer but not its sourced sibling
	sourcedDeliveryLookup(t, r, prefix("2001:db8:40:2::/64"))
}

func TestSourcedDeliveryDeletingEitherSiblingKeepsRemainingKernelWinner(t *testing.T) {
	for _, victim := range []int{0, 1} {
		t.Run([]string{"first", "last"}[victim], func(t *testing.T) {
			r, p := sourcedDeliveryPlatform(t)
			sources := []netip.Prefix{prefix("2001:db8:40:1::/64"), prefix("2001:db8:40:2::/64")}
			destination := r.table.Sourced.To[0].Prefix
			child := netip.PrefixFrom(lastAddress(destination), destination.Bits()+1).Masked()
			wanted := []Route{
				{Destination: destination, Source: sources[0], Metric: defaultIPv6Metric},
				{Destination: destination, Source: sources[1], Metric: defaultIPv6Metric},
				{Destination: child, Metric: defaultIPv6Metric},
			}
			if err := p.mirrorSourced(r, wanted); err != nil {
				t.Fatal(err)
			}
			sourcedDeliveryPair(t, r, p, prefix("2001:db8:40::/48"))
			sourcedDeliveryLookup(t, r, sources[1-victim])
			wanted = slices.Delete(wanted, victim, victim+1)
			if err := p.retireSourced(r, wanted, false); err != nil {
				t.Fatal(err)
			}
			if err := p.mirrorSourced(r, wanted); err != nil {
				t.Fatal(err)
			}
			if err := p.AddRule(sourcedPeerRule(r.table.Sourced.To[0], prefix("2001:db8:40::/48"), r.table.Sourced.ID)); err != nil {
				t.Fatal(err)
			}
			sourcedDeliveryLookup(t, r, sources[1-victim])
		})
	}
}

func TestSourcedDeliveryForeignMirrorWithdrawsRunningPair(t *testing.T) {
	r, p := sourcedDeliveryPlatform(t)
	source := prefix("2001:db8:40::/48")
	sourcedDeliveryPair(t, r, p, source)
	foreign := p.sourcedRouteView(r.table.Sourced.ID)
	foreign.table.Proto++
	route := Route{Destination: r.table.Sourced.To[0].Prefix, Metric: defaultIPv6Metric}
	if err := foreign.AddRoute(route); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := foreign.DelRoute(route); err != nil {
			t.Errorf("withdraw fixture's foreign route: %v", err)
		}
	})
	if err := p.retireSourced(r, nil, false); err == nil {
		t.Fatal("foreign occupancy was accepted")
	}
	rules, err := p.SourcedRules()
	if err != nil {
		t.Fatal(err)
	}
	peer := sourcedPeerRule(r.table.Sourced.To[0], source, r.table.Sourced.ID)
	guard := sourcedGuardRule(r.table.Sourced.To[0], source)
	armed := slices.ContainsFunc(rules, func(held DumpedRule) bool { return sourcedExactShape(held, peer, r.table.Proto) })
	guarded := slices.ContainsFunc(rules, func(held DumpedRule) bool { return sourcedExactShape(held, guard, r.table.Proto) })
	if armed && !guarded {
		t.Fatal("foreign mirror occupancy left positive admission unguarded")
	}
	if routes, err := foreign.Routes(); err != nil || !slices.Contains(routes, route) {
		t.Fatal("foreign mirror occupant was changed")
	}
}

func TestSourcedDeliveryProjectsGatewayOutsideOrdinaryTable(t *testing.T) {
	r, p := sourcedDeliveryPlatform(t)
	source := prefix("2001:db8:40::/48")
	destination := r.table.Sourced.To[0].Prefix
	mesh := netstack.NewRouteTable()
	mesh.Set(source, destination, &netstack.Peer{ID: "gateway"})
	r.src = mesh
	r.table.ownAnnounced = []netip.Prefix{source}
	p.retable(r.table)
	if err := r.reconcile(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := r.withdraw(nil); err != nil {
			t.Errorf("withdraw ordinary policy: %v", err)
		}
	})
	ordinary, err := p.Routes()
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(ordinary, func(route Route) bool {
		return route.Destination == destination && route.Source.IsValid()
	}) {
		t.Fatal("gateway route escaped into ordinary forwarding")
	}
	sourcedDeliveryLookup(t, r, source)
	if _, err := RouteGet(source.Addr().Next(), destination.Addr().Next(), r.rt.Interface); err == nil {
		t.Fatal("unmarked tunnel ingress gained a sourced forwarding path")
	}
}

func TestSourcedDeliveryUnreadableKernelLookupWithdrawsAdmission(t *testing.T) {
	r, p, conn := sourcedMirrorHarness(t)
	conn.up = true
	conn.unreadLookups = true
	source := prefix("2001:db8:40::/48")
	destination := r.table.Sourced.To[0].Prefix
	mesh := netstack.NewRouteTable()
	mesh.Set(source, destination, &netstack.Peer{ID: "gateway"})
	r.src = mesh
	r.sourcedSources = map[netip.Prefix]struct{}{source: {}}
	wanted := []Route{{Destination: destination, Source: source, Metric: defaultIPv6Metric}}
	if err := p.mirrorSourced(r, wanted); err != nil {
		t.Fatal(err)
	}
	main := Rule{Family: FamilyIPv6, Priority: priorityMain, Table: 254, suppress: SuppressUpTo(0)}
	view := sourcedRuleView{p: p}
	for _, rule := range append(sourcedStandingRules(r.table.Sourced.To, r.sourcedSources), main) {
		if err := view.add(rule); err != nil {
			t.Fatal(err)
		}
	}
	// the fixture has route dumps but no answer to a packet lookup
	if err := p.armSourced(r, wanted); err == nil {
		t.Fatal("admission trusted dumps without a successful kernel packet lookup")
	}
	if err := view.read(); err != nil {
		t.Fatal(err)
	}
	peer := sourcedPeerRule(r.table.Sourced.To[0], source, r.table.Sourced.ID)
	if view.has(peer) && !view.has(sourcedGuardRule(peer.To, source)) {
		t.Fatal("unreadable kernel lookup left admission unguarded")
	}
}
