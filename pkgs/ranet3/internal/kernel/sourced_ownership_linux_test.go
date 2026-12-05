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
	check := func(t *testing.T, body func(*netlinkPlatform, Route) []byte) {
		r, plat, conn := sourcedMirrorHarness(t)
		conn.mirror = []netlink.Message{{Kind: unix.RTM_NEWROUTE, Data: body(&conn.view, sourcedEntry(r.table.Sourced.To[0].Prefix))}}
		ours, foreign, err := plat.SourcedRoutes(201)
		if err != nil || foreign != 1 || len(ours) != 0 {
			t.Fatalf("route counted as owned: routes %v foreign %d error %v", ours, foreign, err)
		}
		if err := plat.preflightSourcedOccupancy(r.table, r.rt.Interface); err == nil {
			t.Fatal("preflight accepted distinguishable mirror occupant")
		}
		if err := plat.mirrorSourced(r, nil); err == nil || len(conn.writes) != 0 {
			t.Fatalf("mirror changed foreign occupant: error %v writes %v", err, conn.writes)
		}
		if _, err := plat.withdrawSourcedAdmission(r); err != nil || len(conn.mirror) != 1 {
			t.Fatalf("stop deleted foreign occupant: error %v table %v", err, conn.mirror)
		}
	}
	wire := []struct {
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
		{"protocol", func(b []byte) []byte { b[5]++; return b }},
		{"table", func(b []byte) []byte { b[4]++; return b }},
		{"output interface", func(b []byte) []byte {
			for at := unix.SizeofRtMsg; at < len(b); at += netlink.AttrAlign(int(binary.NativeEndian.Uint16(b[at:]))) {
				if binary.NativeEndian.Uint16(b[at+2:]) == unix.RTA_OIF {
					binary.NativeEndian.PutUint32(b[at+4:], 9)
				}
			}
			return b
		}},
	}
	for _, tc := range wire {
		t.Run(tc.name, func(t *testing.T) {
			check(t, func(view *netlinkPlatform, route Route) []byte { return tc.change(view.routeMessage(route, false)) })
		})
	}
	// each differs from a mirror entry in one field the projection sets
	fields := []struct {
		name   string
		change func(Route) Route
	}{
		{"no source", func(r Route) Route { r.Source = netip.Prefix{}; return r }},
		{"metric", func(r Route) Route { r.Metric--; return r }},
		{"unreachable at a unicast metric", func(r Route) Route { r.Unreachable = true; return r }},
		{"throw at a unicast metric", func(r Route) Route { r.Throw = true; return r }},
		{"source-less hold beside the anchor metric", func(r Route) Route {
			r.Source, r.Metric, r.Unreachable = netip.Prefix{}, holdMetric, true
			return r
		}},
		{"throw at the anchor metric", func(r Route) Route {
			anchor := sourcedAnchor(r.Destination)
			anchor.Unreachable, anchor.Throw = false, true
			return anchor
		}},
	}
	for _, tc := range fields {
		t.Run(tc.name, func(t *testing.T) {
			check(t, func(view *netlinkPlatform, route Route) []byte { return view.routeMessage(tc.change(route), false) })
		})
	}
}

func TestSourcedMirrorWritesOnlyRoutesItOwns(t *testing.T) {
	r, plat, _ := sourcedMirrorHarness(t)
	destination := r.table.Sourced.To[0].Prefix
	odd := Route{Destination: netip.PrefixFrom(destination.Addr(), destination.Bits()+1), Metric: defaultIPv6Metric - 1}
	if err := plat.mirrorSourced(r, []Route{{Destination: destination, Metric: defaultIPv6Metric}, odd}); err != nil {
		t.Fatal(err)
	}
	held, foreign, err := plat.SourcedRoutes(201)
	if err != nil || foreign != 0 || len(held) == 0 || slices.ContainsFunc(held, func(route Route) bool {
		return route.Destination == odd.Destination
	}) {
		t.Fatalf("mirror wrote a route it cannot own: routes %v foreign %d error %v", held, foreign, err)
	}
}

// sourcedEntry is a unicast route exactly as the mirror writes one, a wildcard
// source clipped to its first root at the kernel metric
func sourcedEntry(destination netip.Prefix) Route {
	return Route{Destination: destination, Source: sourcedSourceRoots[0], Metric: defaultIPv6Metric}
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
		sourcedEntry(prefix("fd5e:db8:10:3::/96")),
		sourcedEntry(prefix("fd5e:db8:10:3::/64")),
		// these meet the named destination, but the mirror never writes them
		sourcedEntry(prefix("::/0")),
		sourcedEntry(prefix("fd00::/8")),
		{Destination: named, Metric: defaultIPv6Metric},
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
	conn.stand(sourcedEntry(named))
	if _, err := plat.withdrawSourcedAdmission(r); err != nil || !slices.Equal(conn.routes(), foreign) {
		t.Fatalf("stop deleted out-of-scope routes or kept its own: error %v table %v", err, conn.routes())
	}
}

func TestSourcedMirrorAcceptsExactRouteWithKernelMetadata(t *testing.T) {
	r, plat, conn := sourcedMirrorHarness(t)
	destination := r.table.Sourced.To[0].Prefix
	peer := Route{Destination: destination, Source: netip.MustParsePrefix("fd5e:db8:10:1::/64"),
		Metric: routeMetric(destination, false)}
	hold := Route{Destination: destination, Source: sourcedSourceRoots[1], Metric: routeMetric(destination, true), Unreachable: true}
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
	for _, foreign := range [][]Route{
		// one route equal to and one overlapping the destination the reload names
		{sourcedEntry(next.Sourced.To[0].Prefix), sourcedEntry(prefix("fd5e:db8:10:3::/64"))},
		// these meet both destinations, but the mirror never writes them
		{sourcedEntry(prefix("::/0")), sourcedEntry(prefix("fd00::/8"))},
		{{Destination: keyed.Sourced.To[0].Prefix, Metric: defaultIPv6Metric}},
	} {
		conn.stand(foreign...)
		if err := r.SetTable(next, overlay, nil); err == nil || !reflect.DeepEqual(r.Table(), keyed) ||
			!slices.Equal(conn.routes(), append(slices.Clone(owned), foreign...)) {
			t.Fatalf("reload adopted foreign routes %v: error %v table %v", foreign, err, conn.routes())
		}
		conn.mu.Lock()
		conn.mirror = conn.mirror[:len(owned)]
		conn.mu.Unlock()
	}
	if err := r.SetTable(keyless, overlay, nil); err != nil || len(conn.routes()) != 0 {
		t.Fatalf("key removal: error %v table %v", err, conn.routes())
	}
	// a destination the removal withdrew is no longer named
	removed := sourcedEntry(keyed.Sourced.To[0].Prefix)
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
	conn.stand(sourcedEntry(first.Sourced.To[0].Prefix))
	held, writes := conn.routes(), len(conn.writes)
	if err := plat.mirrorSourced(r, desired); err == nil || len(conn.writes) != writes || !slices.Equal(conn.routes(), held) {
		t.Fatalf("retired destination's route changed: error %v table %v", err, conn.routes())
	}
}

func TestSourcedNoOpKeySwitchRetiresOldDestination(t *testing.T) {
	r, _, conn, stop := sourcedTransactionHarness(t)
	defer stop()
	overlay := []schema.Prefix{schema.MustPrefix("fd5e:db8:10::/48")}
	table := r.Table()
	var mirror []Route
	// neither destination has a mesh route, so the second switch leaves the mirror as it is
	for _, destination := range []string{"fd5e:db8:10:4::/96", "fd5e:db8:10:5::/96"} {
		table.Sourced = &Sourced{To: []schema.Prefix{schema.MustPrefix(destination)}, ID: 201}
		if err := r.SetTable(table, overlay, nil); err != nil {
			t.Fatalf("switch to %s: %v", destination, err)
		}
		if routes := conn.routes(); mirror != nil && !slices.Equal(routes, mirror) {
			t.Fatalf("switch to %s changed the mirror: %v", destination, routes)
		} else {
			mirror = routes
		}
	}
	old := sourcedEntry(prefix("fd5e:db8:10:4::/96"))
	conn.stand(old)
	before := r.Stats().At
	select {
	case r.network <- struct{}{}:
	default:
	}
	waitSyntheticSourcedPass(t, r, before)
	if !slices.Equal(conn.routes(), append(slices.Clone(mirror), old)) || r.Stats().Err == "" {
		t.Fatalf("pass after a no-op switch deleted a route at the old destination: table %v error %q", conn.routes(), r.Stats().Err)
	}
}
