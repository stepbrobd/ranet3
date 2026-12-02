// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

type sourcedAddressFailureConn struct{ netlinkConn }

func (c *sourcedAddressFailureConn) execute(kind, flags uint16, body []byte) ([]netlink.Message, error) {
	if kind == unix.RTM_GETADDR {
		return nil, unix.EIO
	}
	return c.netlinkConn.execute(kind, flags, body)
}

func TestSourcedDeliveryAddressReadFailureWithdrawsRunningPair(t *testing.T) {
	r, p := sourcedDeliveryPlatform(t)
	source := prefix("2001:db8:40::/48")
	r.table.Addresses = []schema.Prefix{schema.PrefixFrom(netip.PrefixFrom(source.Addr().Next(), 128))}
	r.addresses = r.table.Assigned(nil)
	r.table.ownAnnounced = []netip.Prefix{source}
	mesh := netstack.NewRouteTable()
	mesh.Set(source, r.table.Sourced.To[0].Prefix, &netstack.Peer{ID: "gateway"})
	r.src = mesh
	if err := r.reconcile(); err != nil {
		t.Fatal(err)
	}
	sourcedDeliveryLookup(t, r, source)
	base := p.conn
	p.conn = &sourcedAddressFailureConn{netlinkConn: base}
	defer func() { p.conn = base }()
	if err := r.reconcile(); !errors.Is(err, unix.EIO) {
		t.Fatalf("address read failure was not reported: %v", err)
	}
	rules, err := p.SourcedRules()
	if err != nil {
		t.Fatal(err)
	}
	peer := sourcedPeerRule(r.table.Sourced.To[0], source, r.table.Sourced.ID)
	if slices.ContainsFunc(rules, func(rule DumpedRule) bool { return sourcedExactShape(rule, peer, r.table.Proto) }) &&
		!sourcedShadowed(rules, peer, r.table.Proto) {
		t.Fatal("an unreadable pass retained unguarded positive admission")
	}
	status, ok := r.SourcedStatus()
	if !ok || status.State != "failing" || slices.ContainsFunc(status.Answers, func(answer SourcedAnswer) bool { return answer.Kind == "tunnel" }) {
		t.Fatal("an unreadable pass still reported tunnel selection")
	}
}

func TestSourcedOrdinaryRetainsSourceOnDefaultCountingRoutes(t *testing.T) {
	r, _, _ := sourcedMirrorHarness(t)
	r.capture = true
	r.table.Sourced = nil
	source, broad := prefix("2001:db8:40::/48"), prefix("8000::/1")
	mesh := netstack.NewRouteTable()
	mesh.Set(source, broad, &netstack.Peer{ID: "gateway"})
	routes := r.desired(mesh.Snapshot(), passNetwork{})
	if !slices.ContainsFunc(routes, func(route Route) bool { return route.Destination == broad && route.Source == source }) {
		t.Fatal("Form N changed source-specific default capture")
	}
}

type sourcedRuleFailureConn struct {
	netlinkConn
	failRead, failAfterPeer  bool
	failAfterGuard           bool
	guardWrites, ruleDeletes int
}

func (c *sourcedRuleFailureConn) execute(kind, flags uint16, body []byte) ([]netlink.Message, error) {
	if kind == unix.RTM_GETRULE && c.failRead {
		return nil, unix.EIO
	}
	if kind == unix.RTM_DELRULE {
		c.ruleDeletes++
	}
	replies, err := c.netlinkConn.execute(kind, flags, body)
	if err == nil && kind == unix.RTM_DELRULE && c.failAfterGuard {
		if rule, ok := decodeDumpedRule(netlink.Message{Data: body}); ok && rule.Priority == prioritySourcedGuard {
			c.failRead = true
		}
	}
	if kind == unix.RTM_NEWRULE {
		if rule, ok := decodeDumpedRule(netlink.Message{Data: body}); ok {
			if rule.Priority == prioritySourcedPeer && c.failAfterPeer {
				c.failRead = true
			}
			if rule.Priority == prioritySourcedGuard {
				c.guardWrites++
			}
		}
	}
	return replies, err
}

func TestSourcedDeliveryUnreadableRulesGuardRunningAndUnconfirmedPairs(t *testing.T) {
	for _, failure := range []string{"reconcile", "withdrawal", "admission-readback", "adopted", "guard-delete-readback"} {
		t.Run(failure, func(t *testing.T) {
			r, p := sourcedDeliveryPlatform(t)
			guardRelease := failure == "guard-delete-readback"
			var source netip.Prefix
			for candidate := range r.sourcedSources {
				source = candidate
				break
			}
			r.table.ownAnnounced = []netip.Prefix{source}
			mesh := netstack.NewRouteTable()
			mesh.Set(source, r.table.Sourced.To[0].Prefix, &netstack.Peer{ID: "gateway"})
			r.src = mesh
			if failure != "admission-readback" {
				if err := r.reconcile(); err != nil {
					t.Fatal(err)
				}
				sourcedDeliveryLookup(t, r, source)
			}
			if failure == "adopted" {
				opened, err := newPlatform(r.table, r.rt)
				if err != nil {
					t.Fatal(err)
				}
				defer opened.Close()
				p = opened.(*netlinkPlatform)
				r.use(p)
			}
			if guardRelease {
				view := sourcedRuleView{p: p}
				if err := view.add(sourcedGuardRule(r.table.Sourced.To[0], source)); err != nil {
					t.Fatal(err)
				}
			}
			base := p.conn
			fault := &sourcedRuleFailureConn{
				netlinkConn:    base,
				failRead:       failure != "admission-readback" && !guardRelease,
				failAfterPeer:  failure == "admission-readback",
				failAfterGuard: guardRelease,
			}
			p.conn = fault
			defer func() { p.conn = base }()
			attempt := func() error {
				if failure == "withdrawal" {
					return r.withdraw(errStopped)
				}
				return r.reconcile()
			}
			if err := attempt(); !errors.Is(err, unix.EIO) {
				t.Fatalf("rule read failure was not reported: %v", err)
			}
			if _, err := RouteGet(source.Addr().Next(), r.table.Sourced.To[0].Addr().Next(), ""); !errors.Is(err, unix.ENETUNREACH) {
				t.Fatalf("an admitted pair survived unreadable rules: %v", err)
			}
			if status, ok := r.SourcedStatus(); !ok || status.State != "failing" {
				t.Fatal("an unreadable admission pass did not report failure")
			}
			var persistentErr error
			if guardRelease {
				persistentErr = r.withdraw(errStopped)
			} else {
				persistentErr = attempt()
			}
			if !errors.Is(persistentErr, unix.EIO) {
				t.Fatalf("persistent rule read failure was not reported: %v", persistentErr)
			}
			wantDeletes := 0
			if guardRelease {
				wantDeletes = 1
			}
			if fault.guardWrites != 1 || fault.ruleDeletes != wantDeletes {
				t.Fatal("unreadable rules caused repeated guard writes or blind deletion")
			}
			if _, err := RouteGet(source.Addr().Next(), r.table.Sourced.To[0].Addr().Next(), ""); !errors.Is(err, unix.ENETUNREACH) {
				t.Fatalf("a persistent read failure exposed the admitted pair: %v", err)
			}
			status, ok := r.SourcedStatus()
			if !ok || status.State != "failing" || slices.ContainsFunc(status.Answers, func(answer SourcedAnswer) bool { return answer.Kind == "tunnel" }) {
				t.Fatal("guarded unreadable admission still reported tunnel selection")
			}
			p.conn = base
			rules, err := p.SourcedRules()
			if err != nil {
				t.Fatal(err)
			}
			view := sourcedRuleView{p: p, rules: rules}
			peer := sourcedPeerRule(r.table.Sourced.To[0], source, r.table.Sourced.ID)
			if !view.has(peer) || !view.has(sourcedGuardRule(peer.To, source)) {
				t.Fatal("the recorded peer was not kept inert behind its exact guard")
			}
			if err := r.reconcile(); err != nil {
				t.Fatalf("read recovery did not restore admission: %v", err)
			}
			sourcedDeliveryLookup(t, r, source)
		})
	}
}

func TestSourcedDeliveryDefaultSourceCollisionKeepsVerdict(t *testing.T) {
	for _, held := range []bool{false, true} {
		t.Run(map[bool]string{false: "peer", true: "hold"}[held], func(t *testing.T) {
			r, p := sourcedDeliveryPlatform(t)
			destination := r.table.Sourced.To[0].Prefix
			r.table.Sourced = nil
			p.retable(r.table)
			mesh := netstack.NewRouteTable()
			plain, explicit := learned, netstack.Unreachable
			if !held {
				plain, explicit = explicit, plain
			}
			mesh.Set(netip.Prefix{}, destination, plain)
			mesh.Set(netip.PrefixFrom(netip.IPv6Unspecified(), 0), destination, explicit)
			r.src = mesh
			if err := r.reconcile(); err != nil {
				t.Fatal(err)
			}
			want := Route{Destination: destination, Metric: routeMetric(destination, held), Unreachable: held}
			routes, err := p.Routes()
			if err != nil || !slices.Equal(routes, []Route{want}) {
				t.Fatalf("wildcard collision installed %v, want %v: %v", routes, want, err)
			}
			answer, err := RouteGet(steeredSource, destination.Addr().Next(), "")
			if held {
				if !errors.Is(err, unix.EHOSTUNREACH) {
					t.Fatalf("the explicit wildcard hold was bypassed: %v", err)
				}
			} else if err != nil || answer.Table != uint32(r.table.ID) || len(answer.NextHops) != 1 || answer.NextHops[0].Device != r.rt.Interface {
				t.Fatalf("the explicit wildcard peer did not reach the tunnel: %v", err)
			}
		})
	}
}
