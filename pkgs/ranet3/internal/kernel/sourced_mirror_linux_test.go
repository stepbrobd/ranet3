// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

type sourcedMirrorConn struct {
	*fakeNetlink
	mu            sync.Mutex
	mirror        []netlink.Message
	main          []netlink.Message
	mainReads     int
	failMain      bool
	failMainOnce  bool
	unreadLookups bool
	rules         []netlink.Message
	writes        []netlink.Message
	reads         int
	failAck       bool
	failAckOnce   bool
	up            bool
	view          netlinkPlatform
}

func (c *sourcedMirrorConn) link(index uint32, name string) (linkInfo, error) {
	info := linkInfo{index: index, name: "tun7"}
	if index == 1 || name == "lo" {
		info.index, info.name = 1, "lo"
	}
	if c.up {
		info.flags = unix.IFF_UP
	}
	return info, nil
}

func (c *sourcedMirrorConn) execute(kind, flags uint16, body []byte) ([]netlink.Message, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err := c.fakeNetlink.execute(kind, flags, body)
	if err != nil {
		return nil, err
	}
	switch kind {
	case unix.RTM_GETRULE:
		return c.rules, nil
	case unix.RTM_NEWRULE:
		c.rules = append(c.rules, netlink.Message{Kind: kind, Data: slices.Clone(body)})
		return nil, nil
	case unix.RTM_DELRULE:
		target, ok := decodeDumpedRule(netlink.Message{Kind: kind, Data: body})
		if !ok {
			return nil, unix.EINVAL
		}
		for i, held := range c.rules {
			rule, ok := decodeDumpedRule(held)
			if ok && sourcedDeleteEquivalent(rule, target) {
				c.rules = slices.Delete(c.rules, i, i+1)
				break
			}
		}
		return nil, nil
	}
	if kind == unix.RTM_GETROUTE {
		if flags&unix.NLM_F_DUMP == 0 {
			return c.packetLookup(body)
		}
		message := netlink.Message{Data: body}
		for attr, value := range message.Attributes(unix.SizeofRtMsg) {
			if attr != unix.RTA_TABLE || len(value) != 4 || body[0] != unix.AF_INET6 {
				continue
			}
			switch binary.NativeEndian.Uint32(value) {
			case 201:
				c.reads++
				return c.mirror, nil
			case uint32(schema.TableMain):
				c.mainReads++
				if c.failMain || c.failMainOnce {
					c.failMainOnce = false
					return nil, unix.EIO
				}
				return c.main, nil
			}
		}
		return nil, nil
	}
	if body[4] != 201 {
		return nil, nil
	}
	switch kind {
	case unix.RTM_NEWROUTE:
		write := netlink.Message{Kind: kind, Data: slices.Clone(body)}
		c.writes = append(c.writes, write)
		c.mirror = append(c.mirror, write)
		if c.failAck || c.failAckOnce {
			c.failAckOnce = false
			return nil, unix.ENOBUFS
		}
	case unix.RTM_DELROUTE:
		for i, held := range c.mirror {
			route, ok := c.view.decodeRoute(held)
			if ok && slices.Equal(c.view.routeMessage(route, true), body) {
				c.mirror = slices.Delete(c.mirror, i, i+1)
				break
			}
		}
	}
	return nil, nil
}

func sourcedMirrorHarness(t *testing.T) (*Reconciler, *netlinkPlatform, *sourcedMirrorConn) {
	t.Helper()
	plat, fake := writePlatform(t)
	conn := &sourcedMirrorConn{fakeNetlink: fake}
	plat.conn = conn
	plat.sourcedFilterApply = func(string, []netip.Prefix, []netip.Prefix) error { return nil }
	table := plat.table
	table.Sourced = &Sourced{To: []schema.Prefix{schema.MustPrefix("fd5e:db8:10:2::/96")}, ID: 201}
	plat.retable(table)
	conn.view = plat.sourcedRouteView(201)
	plat.sourcedFilterClear = func() error { return nil }
	plat.sourcedFilterRead = func() SourcedFilter { return SourcedFilter{State: "held"} }
	return newReconciler(table, Runtime{Interface: "tun7"}, nil, netstack.NewRouteTable(), plat), plat, conn
}

// SourcedReadbackForTest stages only fake netlink observations for an external status reader.
func SourcedReadbackForTest(t *testing.T) (*Reconciler, func(fail, ingress bool) error) {
	t.Helper()
	r, plat, conn := sourcedMirrorHarness(t)
	for _, rule := range sourcedStandingRules(r.table.Sourced.To, map[netip.Prefix]struct{}{}) {
		conn.rules = append(conn.rules, netlink.Message{Kind: unix.RTM_NEWRULE, Data: plat.ruleMessage(rule)})
	}
	return r, func(fail, ingress bool) error {
		conn.failMain = fail
		if ingress {
			conn.rules = append(conn.rules, netlink.Message{Kind: unix.RTM_NEWRULE,
				Data: plat.ruleMessage(sourcedIngressRule(r.rt.Interface))})
		}
		err := r.observeSourced(nil)
		if err != nil {
			r.sourcedFailure(err)
		}
		return err
	}
}

func TestSourcedReadbackCachesOnlyTheLastVerifiedRuleCount(t *testing.T) {
	r, read := SourcedReadbackForTest(t)
	if err := read(false, false); err != nil {
		t.Fatalf("first fake-backed readback: %v", err)
	}
	previous, ok := r.SourcedStatus()
	if !ok || previous.Rules == 0 || previous.State == "failing" {
		t.Fatalf("first readback has no verified rules: %+v, present %t", previous, ok)
	}
	err := read(true, false)
	failed, ok := r.SourcedStatus()
	if err == nil || !ok || failed.Rules != previous.Rules || failed.State != "failing" ||
		failed.Error != err.Error() || len(failed.Answers) == 0 || failed.Answers[0].Kind != "unknown" {
		t.Fatalf("failed readback lost cached count or error: %v, %+v", err, failed)
	}
	if err := read(false, true); err != nil {
		t.Fatalf("recovered fake-backed readback: %v", err)
	}
	recovered, ok := r.SourcedStatus()
	if !ok || recovered.Rules == 0 || recovered.State == "failing" || recovered.Error != "" {
		t.Fatalf("recovered readback is not current: %+v", recovered)
	}

	first, firstRead := SourcedReadbackForTest(t)
	err = firstRead(true, false)
	zero, ok := first.SourcedStatus()
	if err == nil || !ok || zero.Rules != 0 || zero.State != "failing" ||
		zero.Error != err.Error() || len(zero.Answers) == 0 || zero.Answers[0].Kind != "unknown" {
		t.Fatalf("first failed readback claimed a current count: %v, %+v", err, zero)
	}
}

// A filter read that fails or finds no chains leaves the policy failing with
// every answer unknown, and a held read gives the answers back
func TestSourcedFilterReadFailureReportsUnknownAnswers(t *testing.T) {
	r, read := SourcedReadbackForTest(t)
	plat := r.plat.(*netlinkPlatform)
	for _, filter := range []SourcedFilter{{State: "unknown", Error: "read sourced chains: input/output error"}, {State: "absent"}} {
		plat.sourcedFilterRead = func() SourcedFilter { return filter }
		if err := read(false, false); err != nil {
			t.Fatal(err)
		}
		status, ok := r.SourcedStatus()
		if !ok || status.State != "failing" || status.Filter != filter || len(status.Answers) == 0 ||
			slices.ContainsFunc(status.Answers, func(answer SourcedAnswer) bool { return answer.Kind != "unknown" || answer.MainPrefix.IsValid() }) {
			t.Fatalf("a filter read %s reported known answers: %+v", filter.State, status)
		}
	}
	held := SourcedFilter{State: "held", Lines: 4, Refused: 2}
	plat.sourcedFilterRead = func() SourcedFilter { return held }
	if err := read(false, false); err != nil {
		t.Fatal(err)
	}
	if status, _ := r.SourcedStatus(); status.State == "failing" || status.Filter != held || status.Answers[0].Kind == "unknown" {
		t.Fatalf("a held filter read did not give the answers back: %+v", status)
	}
}

func mirrorFixture() (wanted []Route, original []Route) {
	broad := netip.MustParsePrefix("fd5e:db8:10::/48")
	child := netip.MustParsePrefix("fd5e:db8:10:2::2000:0/112")
	peer := Route{Destination: broad, Metric: defaultIPv6Metric}
	hold := Route{Destination: child, Source: netip.MustParsePrefix("fd5e:db8:10:1::/64"), Metric: holdMetric, Unreachable: true}
	throw := Route{Destination: broad, Source: netip.MustParsePrefix("fd5e:db8:11::/48"), Metric: holdMetric, Throw: true}
	return []Route{hold, throw, peer}, []Route{
		{Destination: netip.MustParsePrefix("::/0"), Metric: 1},
		{Destination: broad, Metric: 2, Cover: true},
		peer, hold, throw,
		{Destination: netip.MustParsePrefix("fd5e:db8:12::/48"), Metric: 3},
	}
}

func TestSourcedMirrorRefusesForeignBeforeWrites(t *testing.T) {
	r, plat, conn := sourcedMirrorHarness(t)
	want, original := mirrorFixture()
	view := plat.sourcedRouteView(201)
	foreign := view.routeMessage(want[0], false)
	foreign[5] = unix.RTPROT_BOOT
	conn.mirror = []netlink.Message{{Kind: unix.RTM_NEWROUTE, Data: foreign}}
	if err := plat.mirrorSourced(r, original); err == nil || len(conn.writes) != 0 {
		t.Fatalf("foreign table object did not prevent mirror writes: %v, writes %v", err, conn.writes)
	}
}

func TestSourcedMirrorLostAckRereadsAndRefusesAdmission(t *testing.T) {
	r, plat, conn := sourcedMirrorHarness(t)
	want, original := mirrorFixture()
	r.sourcedSources = map[netip.Prefix]struct{}{want[0].Source: {}}
	conn.failAck = true
	if err := plat.mirrorSourced(r, original); !errors.Is(err, unix.ENOBUFS) || conn.reads < 2 || len(conn.writes) != 1 {
		t.Fatalf("lost acknowledgement was not reread and reported: %v, dumps %d, writes %d", err, conn.reads, len(conn.writes))
	}
}

func TestSourcedAdmissionWaitsForTargetTunAndFullMirror(t *testing.T) {
	r, plat, conn := sourcedMirrorHarness(t)
	source := netip.MustParsePrefix("fd5e:db8:10:1::/64")
	r.sourcedSources = map[netip.Prefix]struct{}{source: {}}
	_, original := mirrorFixture()
	if err := plat.armSourced(r, original); err == nil || len(conn.rules) != 0 {
		t.Fatalf("missing 5410 permitted ingress: %v, rules %v", err, conn.rules)
	}
	main := Rule{Family: FamilyIPv6, Priority: priorityMain, Table: schema.TableMain, suppress: SuppressUpTo(0)}
	conn.rules = []netlink.Message{{Kind: unix.RTM_NEWRULE, Data: plat.ruleMessage(main)}}
	if err := plat.armSourced(r, original); err != nil || len(conn.rules) != 1 {
		t.Fatalf("a down tun gained a sourced skip: %v, rules %v", err, conn.rules)
	}
	conn.up = true
	if err := plat.armSourced(r, original); err == nil || len(conn.rules) != 2 {
		t.Fatalf("missing 201 entries permitted pair admission: %v, rules %v", err, conn.rules)
	}
	sourcedFixtureMesh(r, original)
	view := sourcedRuleView{p: plat}
	for _, rule := range sourcedStandingRules(r.table.Sourced.To, r.sourcedSources) {
		if err := view.add(rule); err != nil {
			t.Fatal(err)
		}
	}
	if err := plat.mirrorSourced(r, original); err != nil {
		t.Fatal(err)
	}
	if err := view.remove(sourcedIngressRule(r.rt.Interface)); err != nil {
		t.Fatal(err)
	}
	conn.sent = nil
	if err := plat.armSourced(r, original); err != nil {
		t.Fatal(err)
	}
	peer := sourcedPeerRule(r.table.Sourced.To[0], source, 201)
	all, err := plat.SourcedRules()
	if err != nil || !slices.ContainsFunc(all, func(held DumpedRule) bool {
		return sourcedExactShape(held, sourcedIngressRule(r.rt.Interface), r.table.Proto)
	}) || !slices.ContainsFunc(all, func(held DumpedRule) bool {
		return sourcedExactShape(held, peer, r.table.Proto)
	}) {
		t.Fatalf("5399 and eligible 5403 not read back: %v, %v", all, err)
	}
	ingressAt, peerAt := -1, -1
	for i, sent := range conn.sent {
		if sent.kind != unix.RTM_NEWRULE {
			continue
		}
		held, ok := decodeDumpedRule(netlink.Message{Kind: sent.kind, Data: sent.body})
		if ok && ingressAt < 0 && sourcedExactShape(held, sourcedIngressRule(r.rt.Interface), r.table.Proto) {
			ingressAt = i
		}
		if ok && peerAt < 0 && sourcedExactShape(held, peer, r.table.Proto) {
			peerAt = i
		}
	}
	if ingressAt < 0 || peerAt <= ingressAt {
		t.Fatalf("positive admission preceded the tun bypass: ingress %d, peer %d", ingressAt, peerAt)
	}
}

func TestSourcedWithdrawalGuardsForeignFirstMatchUntilItLeaves(t *testing.T) {
	r, plat, conn := sourcedMirrorHarness(t)
	source := netip.MustParsePrefix("fd5e:db8:10:1::/64")
	peer := sourcedPeerRule(r.table.Sourced.To[0], source, 201)
	ingress := sourcedIngressRule(r.rt.Interface)
	conn.rules = []netlink.Message{
		{Kind: unix.RTM_NEWRULE, Data: plat.ruleMessage(ingress)},
		{Kind: unix.RTM_NEWRULE, Data: netlink.PutAttr(plat.ruleMessage(peer), unix.FRA_IP_PROTO, []byte{unix.IPPROTO_UDP})},
		{Kind: unix.RTM_NEWRULE, Data: plat.ruleMessage(peer)},
	}
	safe, err := plat.withdrawSourcedAdmission(r)
	if !safe || err == nil {
		t.Fatalf("ambiguous peer did not leave a guarded withdrawal debt: safe %v, error %v", safe, err)
	}
	all, err := plat.SourcedRules()
	guard := sourcedGuardRule(peer.To, source)
	if err != nil || len(all) != 3 || all[0].Unread != SelectorIPProto ||
		!slices.ContainsFunc(all, func(rule DumpedRule) bool { return sourcedExactShape(rule, peer, r.table.Proto) }) ||
		!slices.ContainsFunc(all, func(rule DumpedRule) bool { return sourcedExactShape(rule, guard, r.table.Proto) }) {
		t.Fatalf("first-match obstacle lost or unguarded: %v, %v", all, err)
	}
	for _, sent := range conn.sent {
		if sent.kind != unix.RTM_DELRULE {
			continue
		}
		dump, _ := decodeDumpedRule(netlink.Message{Kind: sent.kind, Data: sent.body})
		if dump.Priority == prioritySourcedPeer {
			t.Fatal("deleted a foreign first-match rule")
		}
	}
	conn.rules = slices.Delete(conn.rules, 0, 1)
	safe, err = plat.withdrawSourcedAdmission(r)
	if !safe || err != nil || len(conn.rules) != 0 {
		t.Fatalf("guard did not leave after the foreign selector: safe %v, error %v, rules %v", safe, err, conn.rules)
	}
}

func TestSourcedWithdrawalDoesNotDrop5410BehindForeignIngress(t *testing.T) {
	r, plat, conn := sourcedMirrorHarness(t)
	ingress := sourcedIngressRule(r.rt.Interface)
	conn.rules = []netlink.Message{
		{Kind: unix.RTM_NEWRULE, Data: netlink.PutAttr(plat.ruleMessage(ingress), unix.FRA_IP_PROTO, []byte{unix.IPPROTO_UDP})},
		{Kind: unix.RTM_NEWRULE, Data: plat.ruleMessage(ingress)},
	}
	safe, err := plat.withdrawSourcedAdmission(r)
	if safe || err == nil || len(conn.sent) != 1 || conn.sent[0].kind != unix.RTM_GETRULE {
		t.Fatalf("ambiguous 5399 allowed ordinary withdrawal: safe %v, error %v, writes %v", safe, err, conn.sent)
	}
	if err := r.withdraw(nil); err == nil || len(conn.sent) != 2 || conn.sent[1].kind != unix.RTM_GETRULE {
		t.Fatalf("ordinary 5410 changed behind a foreign 5399: %v, writes %v", err, conn.sent)
	}
}

func TestSourcedWithdrawalKeepsGuardAcrossSweepsWhileOnlyForeignRemains(t *testing.T) {
	r, plat, conn := sourcedMirrorHarness(t)
	source := netip.MustParsePrefix("fd5e:db8:10:1::/64")
	peer := sourcedPeerRule(r.table.Sourced.To[0], source, 201)
	guard := sourcedGuardRule(peer.To, source)
	conn.rules = []netlink.Message{
		{Kind: unix.RTM_NEWRULE, Data: plat.ruleMessage(peer)},
		{Kind: unix.RTM_NEWRULE, Data: netlink.PutAttr(plat.ruleMessage(peer), unix.FRA_IP_PROTO, []byte{unix.IPPROTO_UDP})},
	}
	for sweep := range 2 {
		safe, err := plat.withdrawSourcedAdmission(r)
		all, readErr := plat.SourcedRules()
		if !safe || err == nil || readErr != nil || len(all) != 2 || all[0].Unread != SelectorIPProto ||
			!slices.ContainsFunc(all, func(rule DumpedRule) bool { return sourcedExactShape(rule, guard, r.table.Proto) }) {
			t.Fatalf("sweep %d dropped foreign selector or its guard: safe %v, error %v, rules %v, read %v", sweep, safe, err, all, readErr)
		}
	}
	conn.rules = slices.Delete(conn.rules, 0, 1)
	safe, err := plat.withdrawSourcedAdmission(r)
	if !safe || err != nil || len(conn.rules) != 0 {
		t.Fatalf("guard stayed after its foreign selector left: safe %v, error %v, rules %v", safe, err, conn.rules)
	}
}

func TestSourcedReplacementDisarmsBeforeRemovingWholeMirror(t *testing.T) {
	r, plat, conn := sourcedMirrorHarness(t)
	source := netip.MustParsePrefix("fd5e:db8:10:1::/64")
	r.sourcedSources = map[netip.Prefix]struct{}{source: {}}
	conn.up = true
	main := Rule{Family: FamilyIPv6, Priority: priorityMain, Table: schema.TableMain, suppress: SuppressUpTo(0)}
	conn.rules = []netlink.Message{{Kind: unix.RTM_NEWRULE, Data: plat.ruleMessage(main)}}
	_, original := mirrorFixture()
	sourcedFixtureMesh(r, original)
	view := sourcedRuleView{p: plat}
	for _, rule := range sourcedStandingRules(r.table.Sourced.To, r.sourcedSources) {
		if err := view.add(rule); err != nil {
			t.Fatal(err)
		}
	}
	if err := plat.mirrorSourced(r, original); err != nil {
		t.Fatal(err)
	}
	if err := plat.armSourced(r, original); err != nil {
		t.Fatal(err)
	}
	traceStart := len(conn.sent)
	changed := slices.Clone(original)
	for i := range changed {
		if changed[i].Throw {
			changed[i].Throw, changed[i].Unreachable = false, true
		}
	}
	if err := plat.retireSourced(r, changed, false); err != nil {
		t.Fatal(err)
	}
	peer := sourcedPeerRule(r.table.Sourced.To[0], source, 201)
	all, err := plat.SourcedRules()
	if err != nil || slices.ContainsFunc(all, func(rule DumpedRule) bool { return sourcedExactShape(rule, peer, r.table.Proto) }) {
		t.Fatalf("old pair remained live during mirror replacement: %v, %v", all, err)
	}
	if err := plat.mirrorSourced(r, changed); err != nil {
		t.Fatal(err)
	}
	if err := plat.armSourced(r, changed); err != nil {
		t.Fatal(err)
	}
	all, err = plat.SourcedRules()
	if err != nil || !slices.ContainsFunc(all, func(rule DumpedRule) bool { return sourcedExactShape(rule, peer, r.table.Proto) }) {
		t.Fatalf("pair was not rearmed after full mirror readback: %v, %v", all, err)
	}
	peerDelete, mirrorDelete := -1, -1
	for i, sent := range conn.sent[traceStart:] {
		wire := netlink.Message{Kind: sent.kind, Data: sent.body}
		if sent.kind == unix.RTM_DELRULE {
			if held, ok := decodeDumpedRule(wire); ok && sourcedExactShape(held, peer, r.table.Proto) {
				peerDelete = i
			}
		}
		if sent.kind == unix.RTM_DELROUTE && notificationTable(wire) == uint32(r.table.Sourced.ID) && mirrorDelete < 0 {
			mirrorDelete = i
		}
	}
	if peerDelete < 0 || mirrorDelete <= peerDelete {
		t.Fatalf("mirror deletion preceded pair withdrawal: peer %d, mirror %d", peerDelete, mirrorDelete)
	}
}

func TestSourcedDisableKeepsForeignFirstMatchAndRetiresOldSources(t *testing.T) {
	r, plat, conn := sourcedMirrorHarness(t)
	source := netip.MustParsePrefix("fd5e:db8:10:1::/64")
	standing := sourcedStandingRules(r.table.Sourced.To, map[netip.Prefix]struct{}{source: {}})
	for _, rule := range standing {
		conn.rules = append(conn.rules, netlink.Message{Kind: unix.RTM_NEWRULE, Data: plat.ruleMessage(rule)})
	}
	refusal := standing[len(standing)-1]
	foreign := netlink.Message{Kind: unix.RTM_NEWRULE,
		Data: netlink.PutAttr(plat.ruleMessage(refusal), unix.FRA_IP_PROTO, []byte{unix.IPPROTO_UDP})}
	conn.rules = slices.Insert(conn.rules, 0, foreign)
	if err := plat.clearSourcedStanding(); err == nil || len(conn.rules) != 2 {
		t.Fatalf("disable removed a foreign first-match refusal or did not retire other owned rules: %v, held %v", err, conn.rules)
	}
	all, err := plat.SourcedRules()
	if err != nil || all[0].Unread != SelectorIPProto ||
		!slices.ContainsFunc(all, func(rule DumpedRule) bool { return sourcedExactShape(rule, refusal, r.table.Proto) }) {
		t.Fatalf("foreign selector was touched while F was retained: %v, %v", all, err)
	}
	conn.rules = slices.Delete(conn.rules, 0, 1)
	if err := plat.clearSourcedStanding(); err != nil || len(conn.rules) != 0 {
		t.Fatalf("old source refusal was not retired after X left: %v, held %v", err, conn.rules)
	}
	guard := sourcedGuardRule(refusal.To, source)
	conn.rules = []netlink.Message{
		{Kind: unix.RTM_NEWRULE, Data: plat.ruleMessage(guard)},
		{Kind: unix.RTM_NEWRULE, Data: plat.ruleMessage(refusal)},
	}
	if err := plat.clearSourcedStanding(); err == nil || len(conn.rules) != 2 {
		t.Fatalf("disable removed standing protection while a pair guard remains: %v, held %v", err, conn.rules)
	}
}

func TestSourcedRunningGuardStaysForXAndReleasesAfterTwoRuleViews(t *testing.T) {
	r, plat, conn := sourcedMirrorHarness(t)
	source := netip.MustParsePrefix("fd5e:db8:10:1::/64")
	r.sourcedSources = map[netip.Prefix]struct{}{source: {}}
	conn.up = true
	peer := sourcedPeerRule(r.table.Sourced.To[0], source, 201)
	guard := sourcedGuardRule(peer.To, source)
	main := Rule{Family: FamilyIPv6, Priority: priorityMain, Table: schema.TableMain, suppress: SuppressUpTo(0)}
	conn.rules = []netlink.Message{
		{Kind: unix.RTM_NEWRULE, Data: plat.ruleMessage(main)},
		{Kind: unix.RTM_NEWRULE, Data: netlink.PutAttr(plat.ruleMessage(peer), unix.FRA_IP_PROTO, []byte{unix.IPPROTO_UDP})},
		{Kind: unix.RTM_NEWRULE, Data: plat.ruleMessage(guard)},
	}
	_, desired := mirrorFixture()
	sourcedFixtureMesh(r, desired)
	view := sourcedRuleView{p: plat}
	for _, rule := range sourcedStandingRules(r.table.Sourced.To, r.sourcedSources) {
		if err := view.add(rule); err != nil {
			t.Fatal(err)
		}
	}
	if err := plat.mirrorSourced(r, desired); err != nil {
		t.Fatal(err)
	}
	if err := plat.armSourced(r, desired); err == nil {
		t.Fatal("foreign pair occupancy admitted a peer")
	}
	if err := plat.releaseSourcedGuards(r); err != nil {
		t.Fatal(err)
	}
	all, err := plat.SourcedRules()
	if err != nil || !slices.ContainsFunc(all, func(rule DumpedRule) bool { return sourcedExactShape(rule, guard, r.table.Proto) }) {
		t.Fatalf("guard left while a foreign pair selector still stood: %v, %v", all, err)
	}
	conn.rules = slices.Delete(conn.rules, 1, 2)
	if err := plat.armSourced(r, desired); err != nil {
		t.Fatal(err)
	}
	if err := plat.releaseSourcedGuards(r); err != nil {
		t.Fatal(err)
	}
	all, err = plat.SourcedRules()
	if err != nil || slices.ContainsFunc(all, func(rule DumpedRule) bool { return sourcedExactShape(rule, guard, r.table.Proto) }) ||
		!slices.ContainsFunc(all, func(rule DumpedRule) bool { return sourcedExactShape(rule, peer, r.table.Proto) }) {
		t.Fatalf("eligible peer was not admitted after X left: %v, %v", all, err)
	}
}

func TestSourcedPassRetiresObsoleteDestinationsAndSources(t *testing.T) {
	r, plat, conn := sourcedMirrorHarness(t)
	old := r.table.Sourced.To[0]
	next := schema.MustPrefix("fd5e:db8:10:3::/96")
	source := netip.MustParsePrefix("fd5e:db8:10:1::/64")
	prior := sourcedStandingRules([]schema.Prefix{old}, map[netip.Prefix]struct{}{source: {}})
	current := sourcedStandingRules([]schema.Prefix{next}, nil)
	for _, rule := range append(prior, current...) {
		conn.rules = append(conn.rules, netlink.Message{Kind: unix.RTM_NEWRULE, Data: plat.ruleMessage(rule)})
	}
	r.table.Sourced = &Sourced{To: []schema.Prefix{next}, ID: 201}
	plat.retable(r.table)
	if err := plat.retireSourcedStanding(r); err != nil {
		t.Fatal(err)
	}
	all, err := plat.SourcedRules()
	if err != nil || len(all) != len(current) {
		t.Fatalf("old destination/source rules stayed active: %v, error %v", all, err)
	}
	for _, rule := range current {
		if !slices.ContainsFunc(all, func(held DumpedRule) bool { return sourcedExactShape(held, rule, r.table.Proto) }) {
			t.Fatalf("new standing protection was deleted: %s, held %v", rule, all)
		}
	}
}

func TestSourcedEffectiveMainUsesAnyOriginAndSignalsOnlyChangedAnswers(t *testing.T) {
	r, plat, conn := sourcedMirrorHarness(t)
	destination := r.table.Sourced.To[0]
	office := netip.MustParsePrefix("fd5e:db8:10:1::/64")
	r.sourcedSources = map[netip.Prefix]struct{}{office: {}}
	for _, rule := range sourcedStandingRules(r.table.Sourced.To, r.sourcedSources) {
		conn.rules = append(conn.rules, netlink.Message{Kind: unix.RTM_NEWRULE, Data: plat.ruleMessage(rule)})
	}
	main := plat.sourcedRouteView(schema.TableMain)
	addMain := func(prefix string, protocol uint8) {
		body := main.routeMessage(Route{Destination: netip.MustParsePrefix(prefix), Metric: 42}, false)
		body[5] = protocol
		conn.main = append(conn.main, netlink.Message{Kind: unix.RTM_NEWROUTE, Data: body})
	}
	addMain("fd5e:db8:10:2::/80", unix.RTPROT_KERNEL) // n-1 cannot escape the suppressor
	addMain("fd5e:db8:10:2::1000:0/112", unix.RTPROT_RA)
	for _, rule := range sourcedForwardedMainRules(r.table.Sourced.To, r.sourcedSources,
		[]sourcedMainRoute{{to: netip.MustParsePrefix("fd5e:db8:10:2::1000:0/112"), kind: unix.RTN_UNICAST}}) {
		conn.rules = append(conn.rules, netlink.Message{Kind: unix.RTM_NEWRULE, Data: plat.ruleMessage(rule)})
	}
	if err := r.observeSourced(nil); err != nil {
		t.Fatal(err)
	}
	changed := r.SourcedChanges()
	select {
	case <-changed:
	default:
		t.Fatal("first kernel answer produced no change")
	}
	status, ok := r.SourcedStatus()
	child := netip.MustParsePrefix("fd5e:db8:10:2::1000:0/112")
	sections := sourcedSections(destination.Prefix, []netip.Prefix{child})
	if !ok || status.Named != 1 || status.Supported != 1 || status.Pairs != 1 || status.Rules != 4 ||
		len(status.Answers) != len(sections) {
		t.Fatalf("effective destination partition missing: %+v", status)
	}
	for i, section := range sections {
		answer := status.Answers[i]
		if answer.To != section || answer.From.IsValid() {
			t.Fatalf("false whole-destination or source answer: %+v", status)
		}
		if section == child {
			if answer.Kind != "main" || answer.MainPrefix != child || answer.MainProtocol != unix.RTPROT_RA {
				t.Fatalf("RA winner missing from child: %+v", answer)
			}
		} else if answer.Kind != "refused" || answer.MainPrefix.IsValid() {
			t.Fatalf("suppressed n-1 route escaped into sibling: %+v", answer)
		}
	}
	if err := r.observeSourced(nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-changed:
		t.Fatal("identical readback emitted a second kernel change")
	default:
	}
	addMain(destination.String(), unix.RTPROT_KERNEL)
	for _, rule := range sourcedForwardedMainRules(r.table.Sourced.To, r.sourcedSources,
		[]sourcedMainRoute{{to: destination.Prefix, kind: unix.RTN_UNICAST}}) {
		conn.rules = append(conn.rules, netlink.Message{Kind: unix.RTM_NEWRULE, Data: plat.ruleMessage(rule)})
	}
	if err := r.observeSourced(nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-changed:
	default:
		t.Fatal("new n-exact connected winner did not signal")
	}
	status, ok = r.SourcedStatus()
	if !ok || len(status.Answers) != len(sections) ||
		!slices.ContainsFunc(status.Answers, func(answer SourcedAnswer) bool {
			return answer.Kind == "main" && answer.MainPrefix == destination.Prefix &&
				answer.MainProtocol == unix.RTPROT_KERNEL && answer.To != destination.Prefix
		}) || !slices.ContainsFunc(status.Answers, func(answer SourcedAnswer) bool {
		return answer.Kind == "main" && answer.MainPrefix == child && answer.MainProtocol == unix.RTPROT_RA
	}) {
		t.Fatalf("connected n-exact winner displaced a more specific route: %+v", status)
	}
	status.Answers[0].Kind = "corrupt"
	again, _ := r.SourcedStatus()
	if again.Answers[0].Kind != "main" {
		t.Fatal("a reader mutated the published kernel answer")
	}
}

func TestSourcedEffectiveHeldChildOverridesEligibleBroadPeer(t *testing.T) {
	r, plat, conn := sourcedMirrorHarness(t)
	destination := r.table.Sourced.To[0]
	source := netip.MustParsePrefix("fd5e:db8:10:1::/64")
	child := netip.MustParsePrefix("fd5e:db8:10:2::2000:0/112")
	r.sourcedSources = map[netip.Prefix]struct{}{source: {}}
	for _, rule := range append(sourcedStandingRules(r.table.Sourced.To, r.sourcedSources),
		sourcedIngressRule(r.rt.Interface), sourcedPeerRule(destination, source, 201),
		Rule{Family: FamilyIPv6, Priority: priorityMain, Table: schema.TableMain}) {
		conn.rules = append(conn.rules, netlink.Message{Kind: unix.RTM_NEWRULE, Data: plat.ruleMessage(rule)})
	}
	peer := Route{Destination: destination.Prefix, Source: sourcedSourceRoots[1], Metric: routeMetric(destination.Prefix, false)}
	hold := Route{Destination: child, Source: sourcedSourceRoots[1], Metric: routeMetric(child, true), Unreachable: true}
	for _, route := range []Route{peer, hold} {
		conn.mirror = append(conn.mirror, netlink.Message{Kind: unix.RTM_NEWROUTE, Data: conn.view.routeMessage(route, false)})
	}
	mesh := netstack.NewRouteTable()
	mesh.Set(netip.Prefix{}, destination.Prefix, &netstack.Peer{ID: "remote"})
	mesh.Set(netip.Prefix{}, child, netstack.Unreachable)
	r.src = mesh
	if err := r.observeSourced([]Route{peer, hold}); err != nil {
		t.Fatal(err)
	}
	status, ok := r.SourcedStatus()
	sections := sourcedSections(destination.Prefix, []netip.Prefix{child})
	if !ok || len(status.Answers) != 1+len(sections) ||
		status.Answers[0].Kind != "refused" || status.Answers[0].To != destination.Prefix ||
		!slices.ContainsFunc(status.Answers, func(answer SourcedAnswer) bool {
			return answer.Kind == "tunnel" && answer.From == source && answer.To != destination.Prefix
		}) || !slices.ContainsFunc(status.Answers, func(answer SourcedAnswer) bool {
		return answer.Kind == "refused" && answer.From == source && answer.To == child
	}) {
		t.Fatalf("coarse eligible pair swallowed a held child: %+v", status)
	}
	initialRules := status.Rules
	if conn.mainReads != 1 {
		t.Fatalf("one sourced pass made %d main dumps, not one", conn.mainReads)
	}
	conn.mirror = conn.mirror[:1] // the current hold has not yet reached 201
	if err := r.observeSourced([]Route{peer, hold}); err == nil {
		t.Fatal("a missing refusal retained positive admission")
	} else {
		r.sourcedFailure(err)
	}
	status, _ = r.SourcedStatus()
	if status.State != "failing" || !slices.ContainsFunc(status.Answers, func(answer SourcedAnswer) bool {
		return answer.Kind == "unknown"
	}) {
		t.Fatalf("unmirrored hold reported settled packet carriage: %+v", status)
	}
	conn.mirror = append(conn.mirror, netlink.Message{Kind: unix.RTM_NEWROUTE, Data: conn.view.routeMessage(hold, false)})
	view := sourcedRuleView{p: plat}
	if err := view.add(sourcedPeerRule(r.table.Sourced.To[0], source, 201)); err != nil {
		t.Fatal(err)
	}
	r.sourcedLimited = true
	if err := r.observeSourced([]Route{peer, hold}); err != nil {
		t.Fatal(err)
	}
	status, _ = r.SourcedStatus()
	if status.State != "limited" || !status.Limited || status.Rules != initialRules {
		t.Fatalf("link growth did not expose the retained rule count and limit: %+v", status)
	}
	conn.failMain = true
	err := r.observeSourced([]Route{peer, hold})
	if !errors.Is(err, unix.EIO) {
		t.Fatalf("main dump failure was swallowed: %v", err)
	}
	r.sourcedFailure(err)
	status, _ = r.SourcedStatus()
	if status.State != "failing" || !strings.Contains(status.Error, "main routes") ||
		len(status.Answers) != 1 || status.Answers[0].Kind != "unknown" {
		t.Fatalf("failed main listing fabricated a known answer: %+v", status)
	}
}

func TestSourcedMainThrowContinuesIntoProtectedAdmission(t *testing.T) {
	r, _, _ := sourcedMirrorHarness(t)
	destination := r.table.Sourced.To[0]
	source := netip.MustParsePrefix("fd5e:db8:10:1::/64")
	child := netip.MustParsePrefix("fd5e:db8:10:2::1000:0/112")
	r.sourcedSources = map[netip.Prefix]struct{}{source: {}}
	var rules []DumpedRule
	for _, rule := range append(sourcedStandingRules(r.table.Sourced.To, r.sourcedSources),
		sourcedPeerRule(destination, source, 201)) {
		rules = append(rules, sourcedExpectedDump(rule, r.table.Proto))
	}
	peer := Route{Destination: destination.Prefix, Metric: routeMetric(destination.Prefix, false)}
	mesh := netstack.NewRouteTable()
	mesh.Set(netip.Prefix{}, destination.Prefix, &netstack.Peer{ID: "synthetic"})
	r.src = mesh
	main := []sourcedMainRoute{{to: child, protocol: unix.RTPROT_RA, kind: unix.RTN_THROW}}
	answer := sourcedAnswerAt(r, destination, source.Addr(), child.Addr(), main, []Route{peer}, []Route{peer}, rules, true, true)
	if answer.Kind != "tunnel" || !answer.Protection || answer.MainPrefix.IsValid() {
		t.Fatalf("main throw was incorrectly terminal: %+v", answer)
	}
	rules = append(rules, sourcedExpectedDump(sourcedGuardRule(destination, source), r.table.Proto))
	answer = sourcedAnswerAt(r, destination, source.Addr(), child.Addr(), main, []Route{peer}, []Route{peer}, rules, true, true)
	if answer.Kind != "refused" || !answer.Protection || answer.MainPrefix.IsValid() {
		t.Fatalf("throw bypassed retiring-pair guard: %+v", answer)
	}
	main[0].kind = unix.RTN_UNREACHABLE
	rules = append(rules, sourcedExpectedDump(Rule{Family: FamilyIPv6, Priority: prioritySourcedMain,
		To: schema.PrefixFrom(child), From: schema.PrefixFrom(source), Table: schema.TableMain,
		suppress: SuppressUpTo(child.Bits() - 1)}, r.table.Proto))
	answer = sourcedAnswerAt(r, destination, source.Addr(), child.Addr(), main, []Route{peer}, []Route{peer}, rules, true, true)
	if answer.Kind != "refused" || answer.MainPrefix != child || answer.MainProtocol != unix.RTPROT_RA {
		t.Fatalf("terminal main refusal continued past its winning route: %+v", answer)
	}
}

func TestAbsentSourcedKeyDoesNotDumpMainOrAllocateSourcedState(t *testing.T) {
	plat, fake := writePlatform(t)
	conn := &sourcedMirrorConn{fakeNetlink: fake}
	plat.conn = conn
	r := newReconciler(plat.table, Runtime{Interface: "tun7"}, nil, netstack.NewRouteTable(), plat)
	if r.SourcedChanges() != nil {
		t.Fatal("a keyless node allocated a sourced signal")
	}
	allocations := testing.AllocsPerRun(100, func() {
		if err := r.observeSourced(nil); err != nil {
			panic(err)
		}
	})
	_, present := r.SourcedStatus()
	if allocations != 0 || conn.mainReads != 0 || present {
		t.Fatalf("a keyless node observed sourced policy: allocations %.1f, main dumps %d, state %v",
			allocations, conn.mainReads, present)
	}
}
