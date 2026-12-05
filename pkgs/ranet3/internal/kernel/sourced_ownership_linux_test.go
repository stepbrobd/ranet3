// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestSourcedMirrorDistinguishesRouteAttributesWithoutDeleting(t *testing.T) {
	cases := []struct {
		name   string
		change func([]byte) []byte
	}{
		{"gateway", func(b []byte) []byte {
			return netlink.PutAttr(b, unix.RTA_GATEWAY, netlink.AddressBytes(netip.MustParseAddr("2001:db8::1")))
		}},
		{"preferred source", func(b []byte) []byte {
			return netlink.PutAttr(b, unix.RTA_PREFSRC, netlink.AddressBytes(netip.MustParseAddr("2001:db8::2")))
		}},
		{"unknown attribute", func(b []byte) []byte { return netlink.PutAttr(b, 0x1234, []byte{1}) }},
		{"route flags", func(b []byte) []byte { b[8] = 1; return b }},
		{"nondefault preference", func(b []byte) []byte { return netlink.PutAttr(b, unix.RTA_PREF, []byte{1}) }},
		{"expiring cache", func(b []byte) []byte {
			cache := make([]byte, 32)
			binary.NativeEndian.PutUint32(cache[8:], 10)
			return netlink.PutAttr(b, unix.RTA_CACHEINFO, cache)
		}},
		{"duplicate metric", func(b []byte) []byte { return netlink.PutAttrU32(b, unix.RTA_PRIORITY, 1024) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, plat, conn := sourcedMirrorHarness(t)
			destination := r.table.Sourced.To[0].Prefix
			route := Route{Destination: destination, Metric: routeMetric(destination, false)}
			body := conn.view.routeMessage(route, false)
			conn.mirror = []netlink.Message{{Kind: unix.RTM_NEWROUTE, Data: tc.change(body)}}
			ours, foreign, err := plat.SourcedRoutes(201)
			if err != nil || foreign != 1 || len(ours) != 0 {
				t.Fatalf("route with %s counted as owned: routes %v foreign %d error %v", tc.name, ours, foreign, err)
			}
			if err := plat.preflightSourcedOccupancy(r.table, r.rt.Interface); err == nil {
				t.Fatal("preflight accepted distinguishable mirror occupant")
			}
			if err := plat.mirrorSourced(r, nil); err == nil || len(conn.writes) != 0 {
				t.Fatalf("mirror changed foreign occupant: error %v writes %v", err, conn.writes)
			}
		})
	}
}

// routes decodes the fake second table in order
func (c *sourcedMirrorConn) routes() []Route {
	c.mu.Lock()
	defer c.mu.Unlock()
	routes := make([]Route, 0, len(c.mirror))
	for _, message := range c.mirror {
		route, _ := c.view.decodeRoute(message)
		routes = append(routes, route)
	}
	return routes
}

// stand places routes in the mirror's exact shape, as another writer of the
// same protocol on the same tun would
func (c *sourcedMirrorConn) stand(routes ...Route) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, route := range routes {
		c.mirror = append(c.mirror, netlink.Message{Kind: unix.RTM_NEWROUTE, Data: c.view.routeMessage(route, false)})
	}
}

func TestSourcedMirrorRefusesOutOfScopeRouteWithoutDeleting(t *testing.T) {
	r, plat, conn := sourcedMirrorHarness(t)
	named := r.table.Sourced.To[0].Prefix
	foreign := []Route{
		{Destination: netip.MustParsePrefix("fd5e:db8:10:3::/96"), Metric: 1024},
		{Destination: netip.MustParsePrefix("fd5e:db8:10:3::/64"), Metric: 1024},
	}
	conn.stand(foreign...)
	ours, count, err := plat.SourcedRoutes(201)
	if err != nil || len(ours) != 0 || count != len(foreign) {
		t.Fatalf("out-of-scope routes counted as owned: ours %v foreign %d error %v", ours, count, err)
	}
	if err := plat.preflightSourcedOccupancy(r.table, r.rt.Interface); err == nil {
		t.Fatal("preflight accepted out-of-scope routes")
	}
	if err := plat.mirrorSourced(r, nil); err == nil || len(conn.writes) != 0 || !slices.Equal(conn.routes(), foreign) {
		t.Fatalf("start changed out-of-scope routes: error %v writes %v table %v", err, conn.writes, conn.routes())
	}
	conn.stand(Route{Destination: named, Metric: 1024})
	if _, err := plat.withdrawSourcedAdmission(r); err != nil || !slices.Equal(conn.routes(), foreign) {
		t.Fatalf("stop deleted out-of-scope routes or kept its own: error %v table %v", err, conn.routes())
	}
}

func TestSourcedMirrorAcceptsExactRouteWithKernelMetadata(t *testing.T) {
	r, plat, conn := sourcedMirrorHarness(t)
	destination := r.table.Sourced.To[0].Prefix
	peer := Route{Destination: destination, Source: netip.MustParsePrefix("fd5e:db8:10:1::/64"),
		Metric: routeMetric(destination, false)}
	hold := Route{Destination: destination, Metric: routeMetric(destination, true), Unreachable: true}
	peerBody := conn.view.routeMessage(peer, false)
	peerBody = netlink.PutAttr(peerBody, unix.RTA_CACHEINFO, make([]byte, 32))
	peerBody = netlink.PutAttr(peerBody, unix.RTA_PREF, []byte{0})
	holdBody := netlink.PutAttrU32(conn.view.routeMessage(hold, false), unix.RTA_OIF, 1)
	conn.mirror = []netlink.Message{{Kind: unix.RTM_NEWROUTE, Data: peerBody},
		{Kind: unix.RTM_NEWROUTE, Data: holdBody}}
	ours, foreign, err := plat.SourcedRoutes(201)
	if err != nil || foreign != 0 || !slices.Contains(ours, peer) || !slices.Contains(ours, hold) || len(ours) != 2 {
		t.Fatalf("canonical sourced mirror lost ownership: routes %v foreign %d error %v", ours, foreign, err)
	}
}

func TestSourcedRetiringPairGuardsForeignOnlyRuleUntilBothViewsResolve(t *testing.T) {
	r, plat, conn := sourcedMirrorHarness(t)
	source := netip.MustParsePrefix("fd5e:db8:10:1::/64")
	peer := sourcedPeerRule(r.table.Sourced.To[0], source, 201)
	guard := sourcedGuardRule(peer.To, source)
	foreign := netlink.Message{Kind: unix.RTM_NEWRULE,
		Data: netlink.PutAttr(plat.ruleMessage(peer), unix.FRA_IP_PROTO, []byte{unix.IPPROTO_UDP})}
	conn.rules = []netlink.Message{foreign}
	for sweep := range 2 {
		if err := plat.retireSourced(r, nil, true); err != nil {
			t.Fatalf("sweep %d: %v", sweep, err)
		}
		if err := plat.releaseSourcedGuards(r); err != nil {
			t.Fatalf("sweep %d: %v", sweep, err)
		}
		all, err := plat.SourcedRules()
		if err != nil || len(all) != 2 || all[0].Unread != SelectorIPProto ||
			!slices.ContainsFunc(all, func(rule DumpedRule) bool { return sourcedExactShape(rule, guard, r.table.Proto) }) {
			t.Fatalf("sweep %d lost foreign-only guard: %v, %v", sweep, all, err)
		}
	}
	conn.rules = slices.Delete(conn.rules, 0, 1)
	if err := plat.releaseSourcedGuards(r); err != nil || len(conn.rules) != 0 {
		t.Fatalf("resolved pair retained guard: %v, rules %v", err, conn.rules)
	}
}

func TestSourcedReloadRetiresPreviousNamedPairEvenWithoutOwnedPeer(t *testing.T) {
	r, plat, conn := sourcedMirrorHarness(t)
	old := r.table
	r.reloadPrevious = &accepted{table: old}
	next := old
	next.Sourced = &Sourced{To: []schema.Prefix{schema.MustPrefix("fd5e:db8:10:3::/96")}, ID: 201}
	r.table = next
	plat.retable(next)
	source := netip.MustParsePrefix("fd5e:db8:10:1::/64")
	peer := sourcedPeerRule(old.Sourced.To[0], source, 201)
	conn.rules = []netlink.Message{{Kind: unix.RTM_NEWRULE,
		Data: netlink.PutAttr(plat.ruleMessage(peer), unix.FRA_IP_PROTO, []byte{unix.IPPROTO_UDP})}}
	if err := plat.retireSourced(r, nil, true); err != nil {
		t.Fatal(err)
	}
	guard := sourcedGuardRule(peer.To, source)
	all, err := plat.SourcedRules()
	if err != nil || len(all) != 2 || all[0].Unread != SelectorIPProto ||
		!slices.ContainsFunc(all, func(rule DumpedRule) bool { return sourcedExactShape(rule, guard, r.table.Proto) }) {
		t.Fatalf("old pair lost its guard during destination move: %v, %v", all, err)
	}
}

func TestSourcedReloadRefusesForeignRouteAtNamedDestination(t *testing.T) {
	r, _, conn, stop := sourcedTransactionHarness(t)
	defer stop()
	keyed := r.Table()
	next := keyed
	next.Sourced = &Sourced{To: []schema.Prefix{schema.MustPrefix("fd5e:db8:10:3::/96")}, ID: 201}
	keyless := keyed
	keyless.Sourced = nil
	overlay := []schema.Prefix{schema.MustPrefix("fd5e:db8:10::/48")}
	owned := conn.routes()
	// one route equal to and one overlapping the destination the reload names
	foreign := []Route{
		{Destination: next.Sourced.To[0].Prefix, Metric: 1024},
		{Destination: netip.MustParsePrefix("fd5e:db8:10:3::/64"), Metric: 1024},
	}
	conn.stand(foreign...)
	if err := r.SetTable(next, overlay, nil); err == nil || !reflect.DeepEqual(r.Table(), keyed) ||
		!slices.Equal(conn.routes(), append(slices.Clone(owned), foreign...)) {
		t.Fatalf("reload adopted routes at its new destination: error %v table %v", err, conn.routes())
	}
	conn.mu.Lock()
	conn.mirror = conn.mirror[:len(owned)]
	conn.mu.Unlock()
	if err := r.SetTable(keyless, overlay, nil); err != nil || len(conn.routes()) != 0 {
		t.Fatalf("key removal: error %v table %v", err, conn.routes())
	}
	// a destination the removal withdrew is no longer named
	removed := Route{Destination: keyed.Sourced.To[0].Prefix, Metric: 1024}
	conn.stand(removed)
	if err := r.SetTable(keyed, overlay, nil); err == nil || !reflect.DeepEqual(r.Table(), keyless) ||
		!slices.Equal(conn.routes(), []Route{removed}) {
		t.Fatalf("enable adopted a route at a withdrawn destination: error %v table %v", err, conn.routes())
	}
}

func TestSourcedMirrorRetiresEarlierKeyAfterRetable(t *testing.T) {
	r, plat, conn := sourcedMirrorHarness(t)
	first := r.table
	second := first
	second.Sourced = &Sourced{To: []schema.Prefix{schema.MustPrefix("fd5e:db8:10:3::/96")}, ID: 201}
	desired := []Route{
		{Destination: first.Sourced.To[0].Prefix, Metric: 1024},
		{Destination: second.Sourced.To[0].Prefix, Metric: 1024},
	}
	retable := func(table Table) {
		r.table = table
		plat.retable(table)
	}
	// a lost acknowledgment leaves part of the second key's mirror behind
	retable(second)
	conn.failAckOnce = true
	if err := plat.mirrorSourced(r, desired); !errors.Is(err, unix.ENOBUFS) || len(conn.routes()) != 1 {
		t.Fatalf("partial mirror: error %v table %v", err, conn.routes())
	}
	for _, table := range []Table{first, second} {
		retable(table)
		named := table.Sourced.To[0].Prefix
		err := plat.mirrorSourced(r, desired)
		routes := conn.routes()
		if err != nil || len(routes) == 0 ||
			slices.ContainsFunc(routes, func(route Route) bool { return !route.Destination.Overlaps(named) }) {
			t.Fatalf("retable to %s kept an earlier key's entries: error %v table %v", named, err, routes)
		}
	}
	// once retired, the first key's destination is foreign again
	conn.stand(Route{Destination: first.Sourced.To[0].Prefix, Metric: 1024})
	held, writes := conn.routes(), len(conn.writes)
	if err := plat.mirrorSourced(r, desired); err == nil || len(conn.writes) != writes || !slices.Equal(conn.routes(), held) {
		t.Fatalf("retired destination's route changed: error %v table %v", err, conn.routes())
	}
}
