// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

// rootRulePlatform is a netlink platform on a fresh tun in a namespace this
// test made and proved empty
func rootRulePlatform(t *testing.T, device string) *netlinkPlatform {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("the real netlink path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	conn, err := dialNetlink()
	if err != nil {
		t.Fatalf("dial rtnetlink: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	createTUN(t, device)
	tbl, rt := platformFor(device)
	opened, err := newPlatform(tbl, rt)
	if err != nil {
		t.Fatalf("open the netlink platform: %v", err)
	}
	t.Cleanup(func() { _ = opened.Close() })
	return opened.(*netlinkPlatform)
}

func sortedByText(rules []Rule) []Rule {
	out := slices.Clone(rules)
	slices.SortFunc(out, func(a, b Rule) int { return strings.Compare(a.String(), b.String()) })
	return out
}

// Each action and the suppress length reach a real kernel and read back as
// written through RTM_GETRULE, in both families, and a delete takes the rule
// it names and not another at the same priority that differs from it only by
// its mask, or by a suppress length the rule deleted carries.
func TestNetlinkRuleActionsReadBackAndDeleteExactly(t *testing.T) {
	plat := rootRulePlatform(t, "ranetrule0")
	var want []Rule
	for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
		overlay, floor := schema.MustPrefix("192.0.2.0/24"), 7
		if family == FamilyIPv6 {
			overlay, floor = schema.MustPrefix("3fff::/20"), 15
		}
		want = append(want,
			Rule{Family: family, action: actionNop, Priority: 5190},
			Rule{Family: family, FWMark: 0x72, action: actionGoto, target: 5190, Priority: 5100},
			Rule{Family: family, To: overlay, Table: DefaultTable, Priority: 5110},
			Rule{Family: family, Table: 254, suppress: SuppressUpTo(0), Priority: 5410},
			Rule{Family: family, Table: DefaultTable, suppress: SuppressUpTo(floor), Priority: 5420},
		)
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
	if !slices.Equal(sortedByText(got), sortedByText(want)) {
		t.Fatalf("the kernel holds\n%v\nwant\n%v", sortedByText(got), sortedByText(want))
	}

	// each pair is added plain first, so the kernel lists the plain one ahead
	// at the priority, the one a delete that left the other's selector out takes
	plain := Rule{Family: FamilyIPv4, Table: DefaultTable, Priority: 5500}
	suppressing := plain
	suppressing.suppress = SuppressUpTo(7)
	exact := Rule{Family: FamilyIPv6, FWMark: 0x72, Table: 254, Priority: 5600}
	masked := exact
	masked.FWMask = 0xffff
	for _, rule := range []Rule{plain, suppressing, exact, masked} {
		if err := plat.AddRule(rule); err != nil {
			t.Fatalf("install %s: %v", rule, err)
		}
	}
	for _, rule := range []Rule{suppressing, masked} {
		if err := plat.DelRule(rule); err != nil {
			t.Fatalf("delete %s: %v", rule, err)
		}
	}
	got, err = plat.Rules()
	if err != nil {
		t.Fatalf("list rules: %v", err)
	}
	left := sortedByText(append(slices.Clone(want), plain, exact))
	if !slices.Equal(sortedByText(got), left) {
		t.Fatalf("after deleting %s and %s the kernel holds\n%v\nwant\n%v", suppressing, masked, sortedByText(got), left)
	}

	for _, rule := range append(want, plain, exact) {
		if err := plat.DelRule(rule); err != nil {
			t.Fatalf("delete %s: %v", rule, err)
		}
	}
	if got, err := plat.Rules(); err != nil || len(got) != 0 {
		t.Fatalf("after withdrawal the kernel holds %v (err %v)", got, err)
	}
}

func TestNetlinkZeroMarkTunRuleReadsBackAndWithdraws(t *testing.T) {
	plat := rootRulePlatform(t, "ranetzero0")
	main := Rule{Family: FamilyIPv6, Table: schema.TableMain, suppress: SuppressUpTo(0), Priority: 5410}
	skip := Rule{Family: FamilyIPv6, IIF: "ranetzero0", FWMask: ^uint32(0), action: actionGoto, target: 5410, Priority: 5399}
	for _, rule := range []Rule{main, skip} {
		if err := plat.AddRule(rule); err != nil {
			t.Fatalf("install %s: %v", rule, err)
		}
	}
	want := []DumpedRule{
		{Family: FamilyIPv6, Priority: main.Priority, Action: "lookup", Table: uint32(main.Table),
			Suppress: main.suppress, Protocol: plat.table.Proto},
		{Family: FamilyIPv6, Priority: skip.Priority, Action: "goto", Goto: skip.target,
			IIF: skip.IIF, FWMask: skip.FWMask, Protocol: plat.table.Proto},
	}
	all, err := DumpRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range want {
		if !slices.Contains(all, rule) {
			t.Fatalf("the kernel did not hold the exact rule %+v: %v", rule, all)
		}
	}
	for _, rule := range []Rule{skip, main} {
		if err := plat.DelRule(rule); err != nil {
			t.Fatalf("delete %s: %v", rule, err)
		}
	}
	all, err = DumpRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, held := range all {
		if held.Family == FamilyIPv6 && held.Protocol == plat.table.Proto &&
			(held.Priority == skip.Priority || held.Priority == main.Priority) {
			t.Fatalf("withdrawal left an owned rule: %+v", held)
		}
	}
}

func TestNetlinkSourcedInitialOccupancyRefusesForeignAndAdoptsOwn(t *testing.T) {
	const device = "ranetsource0"
	plat := rootRulePlatform(t, device)
	destination := schema.MustPrefix("fd5e:db8:10:2::/96")
	table := plat.table
	table.Sourced = &Sourced{To: []schema.Prefix{destination}, ID: 201}
	standing := sourcedStandingRules(table.Sourced.To, nil)[0]
	if err := plat.AddRule(standing); err != nil {
		t.Fatalf("seed an owned main exception: %v", err)
	}
	t.Cleanup(func() { _ = plat.DelRule(standing) })
	foreign := foreignTable(plat.conn.(*nlConn), 201, plat.index)
	route := Route{Destination: destination.Prefix, Throw: true}
	if err := foreign.AddRoute(route); err != nil {
		t.Fatalf("seed a foreign mirror occupant: %v", err)
	}
	t.Cleanup(func() { _ = foreign.DelRoute(route) })
	opened, err := newPlatform(table, Runtime{Interface: device})
	if err == nil {
		_ = opened.Close()
		t.Fatal("a foreign route in table 201 was accepted before the first write")
	}
	if err := foreign.DelRoute(route); err != nil {
		t.Fatalf("remove the foreign occupant: %v", err)
	}
	if err := plat.AddSourcedRoute(201, route); err != nil {
		t.Fatalf("seed an exact mirror: %v", err)
	}
	t.Cleanup(func() { _ = plat.DelSourcedRoute(201, route) })
	opened, err = newPlatform(table, Runtime{Interface: device})
	if err != nil {
		t.Fatalf("an exact rule and an exact mirror were not adopted: %v", err)
	}
	if err := opened.Close(); err != nil {
		t.Fatal(err)
	}
}

type recordingPolicyConn struct {
	netlinkConn
	writes []netlink.Message
}

func (c *recordingPolicyConn) execute(kind, flags uint16, body []byte) ([]netlink.Message, error) {
	switch kind {
	case unix.RTM_NEWRULE, unix.RTM_DELRULE, unix.RTM_NEWROUTE, unix.RTM_DELROUTE, unix.RTM_NEWADDR, unix.RTM_DELADDR:
		c.writes = append(c.writes, netlink.Message{Kind: kind, Data: slices.Clone(body)})
	}
	return c.netlinkConn.execute(kind, flags, body)
}

func TestNetlinkSourcedPassEstablishesStandingBeforeOrdinaryRules(t *testing.T) {
	const device = "ranetstand0"
	plat := rootRulePlatform(t, device)
	recorder := &recordingPolicyConn{netlinkConn: plat.conn}
	plat.conn = recorder
	destination := schema.MustPrefix("fd5e:db8:10:2::/96")
	table, runtime := platformFor(device)
	table.Sourced = &Sourced{To: []schema.Prefix{destination}, ID: 201}
	plat.retable(table)
	reconciler := newReconciler(table, runtime, nil, netstack.NewRouteTable(), plat)
	if err := reconciler.reconcile(); err != nil {
		t.Fatalf("the first pass could not establish protection: %v", err)
	}
	if len(recorder.writes) < 2 {
		t.Fatalf("no standing rule writes before the ordinary pass: %v", recorder.writes)
	}
	for index, priority := range []uint32{prioritySourcedRefused, prioritySourcedMain} {
		write := recorder.writes[index]
		dump, ok := decodeDumpedRule(write)
		if !ok || write.Kind != unix.RTM_NEWRULE || dump.Priority != priority {
			t.Fatalf("kernel write %d was not standing priority %d: %+v", index, priority, write)
		}
	}
	all, err := plat.SourcedRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range sourcedStandingRules(table.Sourced.To, nil) {
		if !slices.ContainsFunc(all, func(held DumpedRule) bool { return sourcedExactShape(held, rule, table.Proto) }) {
			t.Fatalf("the standing rule did not read back: %s; held %v", rule, all)
		}
		if err := plat.DelRule(rule); err != nil {
			t.Fatalf("clean up the standing rule %s: %v", rule, err)
		}
	}
	if err := reconciler.withdraw(nil); err != nil {
		t.Fatalf("clean up the ordinary rules: %v", err)
	}
}

func TestNetlinkSourcedPassMirrorsWholeEntriesAndRefusalsFirst(t *testing.T) {
	const device = "ranetmirror0"
	plat := rootRulePlatform(t, device)
	setLinkFlags(t, plat.conn.(*nlConn), plat.index, unix.IFF_UP)
	recorder := &recordingPolicyConn{netlinkConn: plat.conn}
	plat.conn = recorder
	destination := schema.MustPrefix("fd5e:db8:10:2::/96")
	broad := netip.MustParsePrefix("fd5e:db8:10::/48")
	child := netip.MustParsePrefix("fd5e:db8:10:2::2000:0/112")
	source := netip.MustParsePrefix("fd5e:db8:10:1::/64")
	otherSource := netip.MustParsePrefix("fd5e:db8:11::/48")
	table, runtime := platformFor(device)
	table.Sourced = &Sourced{To: []schema.Prefix{destination}, ID: 201}
	table.ownAnnounced = []netip.Prefix{source}
	plat.retable(table)
	routes := netstack.NewRouteTable()
	routes.Set(netip.Prefix{}, broad, &netstack.Peer{ID: "gateway"})
	routes.Set(source, child, netstack.Unreachable)
	routes.Set(otherSource, broad, netstack.Local)
	reconciler := newReconciler(table, runtime, nil, routes, plat)
	if err := reconciler.reconcile(); err != nil {
		t.Fatalf("the pass did not mirror the desired routes: %v", err)
	}
	held, foreign, err := plat.SourcedRoutes(201)
	if err != nil || foreign != 0 || slices.ContainsFunc(held, func(route Route) bool {
		return route.Cover || route.Destination.Bits() == 0 || route.Source.Bits() <= 0
	}) {
		t.Fatalf("unsafe sourced projection: foreign %d, error %v", foreign, err)
	}
	answer, err := RouteGet(source.Addr().Next(), lastAddress(destination.Prefix), "")
	if err != nil || answer.Table != 201 || answer.Type != "unicast" {
		t.Fatalf("supported source outside the held child lost delivery: %+v, %v", answer, err)
	}
	answer, err = RouteGet(source.Addr().Next(), child.Addr().Next(), "")
	if err == nil && answer.Type == "unicast" {
		t.Fatal("the held child gained a forwarding path")
	}
	ingress := sourcedIngressRule(device)
	peer := sourcedPeerRule(destination, source, 201)
	all, err := plat.SourcedRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []Rule{ingress, peer} {
		if !slices.ContainsFunc(all, func(held DumpedRule) bool { return sourcedExactShape(held, rule, table.Proto) }) {
			t.Fatalf("sourced admission did not read back: %s, held %v", rule, all)
		}
	}
	ordinaryMain, skip, lastMirror, admitted := -1, -1, -1, -1
	for index, wire := range recorder.writes {
		if wire.Kind == unix.RTM_NEWROUTE && notificationTable(wire) == 201 {
			lastMirror = index
		}
		if wire.Kind != unix.RTM_NEWRULE {
			continue
		}
		dump, ok := decodeDumpedRule(wire)
		if !ok {
			t.Fatalf("unreadable rule write: %+v", wire)
		}
		switch dump.Priority {
		case priorityMain:
			if dump.Family == FamilyIPv6 {
				ordinaryMain = index
			}
		case prioritySourcedTun:
			skip = index
		case prioritySourcedPeer:
			admitted = index
		}
	}
	if ordinaryMain < 0 || ordinaryMain >= skip || lastMirror >= admitted || skip >= admitted {
		t.Fatalf("unsafe 5410/5399/201/5403 order: main %d, skip %d, mirror %d, admission %d", ordinaryMain, skip, lastMirror, admitted)
	}
	if err := reconciler.withdraw(nil); err != nil {
		t.Fatalf("withdraw sourced and ordinary policy: %v", err)
	}
	remaining, foreign, err := plat.SourcedRoutes(201)
	if err != nil || foreign != 0 || len(remaining) != 0 {
		t.Fatalf("201 remained after withdrawal: %v, foreign %d, error %v", remaining, foreign, err)
	}
	all, err = plat.SourcedRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []Rule{ingress, peer} {
		if slices.ContainsFunc(all, func(held DumpedRule) bool { return sourcedExactShape(held, rule, table.Proto) }) {
			t.Fatalf("admission remained after withdrawal: %s, held %v", rule, all)
		}
	}
	delSkip, delPeer, delMirror, delMain := -1, -1, -1, -1
	for index, wire := range recorder.writes {
		if wire.Kind == unix.RTM_DELROUTE && notificationTable(wire) == 201 && delMirror < 0 {
			delMirror = index
		}
		if wire.Kind != unix.RTM_DELRULE {
			continue
		}
		dump, ok := decodeDumpedRule(wire)
		if !ok {
			t.Fatalf("unreadable rule delete: %+v", wire)
		}
		switch dump.Priority {
		case prioritySourcedTun:
			delSkip = index
		case prioritySourcedPeer:
			delPeer = index
		case priorityMain:
			if dump.Family == FamilyIPv6 {
				delMain = index
			}
		}
	}
	if delSkip < 0 || delSkip >= delMain || delPeer < 0 || delPeer >= delMirror {
		t.Fatalf("unsafe withdrawal order: 5399 %d, 5410 %d, 5403 %d, 201 %d", delSkip, delMain, delPeer, delMirror)
	}
	reconciler.DropHold()
	if err := reconciler.withdraw(errStopped); err != nil {
		t.Fatalf("disable did not withdraw standing protection: %v", err)
	}
	all, err = plat.SourcedRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range sourcedStandingRules(table.Sourced.To, map[netip.Prefix]struct{}{source: {}}) {
		if slices.ContainsFunc(all, func(held DumpedRule) bool { return sourcedExactShape(held, rule, table.Proto) }) {
			t.Fatalf("disabled policy left standing rule %s: %v", rule, all)
		}
	}
}

// The actual kernel, not the desired route set, supplies a foreign-protocol
// n+ main winner. Withdrawing that route removes the exception on the next pass.
func TestNetlinkSourcedEffectiveMainRouteReportsKernelProtocol(t *testing.T) {
	const device = "ranetmain0"
	plat := rootRulePlatform(t, device)
	setLinkFlags(t, plat.conn.(*nlConn), plat.index, unix.IFF_UP)
	destination := schema.MustPrefix("fd5e:db8:10:2::/96")
	child := netip.MustParsePrefix("fd5e:db8:10:2::1000:0/112")
	table, runtime := platformFor(device)
	table.Sourced = &Sourced{To: []schema.Prefix{destination}, ID: 201}
	plat.retable(table)
	reconciler := newReconciler(table, runtime, nil, netstack.NewRouteTable(), plat)
	changed := reconciler.SourcedChanges()
	readChange := func(what string) {
		select {
		case <-changed:
		case <-time.After(3 * time.Second):
			t.Fatalf("%s did not change the kernel answer", what)
		}
	}
	if err := reconciler.reconcile(); err != nil {
		t.Fatal(err)
	}
	readChange("initial refusal")
	main := plat.sourcedRouteView(schema.TableMain)
	body := main.routeMessage(Route{Destination: child, Metric: 42}, false)
	body[5] = unix.RTPROT_RA
	if _, err := plat.conn.execute(unix.RTM_NEWROUTE, unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_EXCL, body); err != nil {
		t.Fatalf("add a main-table foreign-protocol route: %v", err)
	}
	if err := reconciler.reconcile(); err != nil {
		t.Fatal(err)
	}
	status, ok := reconciler.SourcedStatus()
	if !ok || len(status.Answers) != 17 {
		t.Fatalf("the main child did not partition the destination: %+v", status)
	}
	// A /112 leaves one sibling at each length from /97 through /112.
	var refused [113]bool
	var childSeen bool
	for i, answer := range status.Answers {
		if !answer.To.IsValid() || answer.To != answer.To.Masked() ||
			!destination.Prefix.Contains(answer.To.Addr()) ||
			answer.To.Bits() < destination.Prefix.Bits() || answer.From.IsValid() {
			t.Fatalf("an answer escaped the destination or selected a source: %+v", status)
		}
		for _, earlier := range status.Answers[:i] {
			if answer.To.Overlaps(earlier.To) {
				t.Fatalf("the effective answers overlap: %+v", status)
			}
		}
		if answer.To == child {
			if childSeen || answer.Kind != "main" || answer.MainPrefix != child ||
				answer.MainProtocol != unix.RTPROT_RA {
				t.Fatalf("the child did not name the kernel's winning route: %+v", status)
			}
			childSeen = true
			continue
		}
		bits := answer.To.Bits()
		if answer.Kind != "refused" || answer.To.Overlaps(child) ||
			bits <= destination.Prefix.Bits() || bits > child.Bits() || refused[bits] {
			t.Fatalf("the complement was not refused exactly once: %+v", status)
		}
		refused[bits] = true
	}
	if !childSeen {
		t.Fatalf("the main child is missing: %+v", status)
	}
	for bits := destination.Prefix.Bits() + 1; bits <= child.Bits(); bits++ {
		if !refused[bits] {
			t.Fatalf("the refused complement omitted /%d: %+v", bits, status)
		}
	}
	readChange("main winner")
	if _, err := plat.conn.execute(unix.RTM_DELROUTE, unix.NLM_F_ACK, body); err != nil {
		t.Fatalf("delete the main route this test installed: %v", err)
	}
	if err := reconciler.reconcile(); err != nil {
		t.Fatal(err)
	}
	status, _ = reconciler.SourcedStatus()
	if len(status.Answers) != 1 || status.Answers[0].Kind != "refused" {
		t.Fatalf("the withdrawn main exception remained in the answer: %+v", status)
	}
	readChange("main withdrawal")
	reconciler.DropHold()
	if err := reconciler.withdraw(errStopped); err != nil {
		t.Fatalf("remove the sourced test policy: %v", err)
	}
}

func TestNetlinkConvergesAfterWildcardRuleDelete(t *testing.T) {
	const device = "ranetprune0"
	plat := rootRulePlatform(t, device)
	wanted := Rule{Family: FamilyIPv4, Table: DefaultTable, Priority: 5500, IIF: device}
	unwanted := wanted
	unwanted.IIF = ""
	for _, rule := range []Rule{wanted, unwanted} {
		if err := plat.AddRule(rule); err != nil {
			t.Fatalf("seed %s: %v", rule, err)
		}
	}
	r := &Reconciler{rules: plat}
	v := &ruleView{r: r}
	v.list()
	if v.broken || !slices.Equal(v.rules, []Rule{wanted, unwanted}) {
		t.Fatalf("initial rules are %v, want the IIF rule first and the broad rule second", v.rules)
	}
	r.converge(v, []Rule{wanted})
	got, err := plat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []Rule{wanted}) {
		t.Errorf("the kernel holds %v after convergence, want only %v", got, wanted)
	}
}

// countingRules is a netlink platform that counts the rules written through it
type countingRules struct {
	*netlinkPlatform
	writes int
}

func (c *countingRules) AddRule(rule Rule) error {
	c.writes++
	return c.netlinkPlatform.AddRule(rule)
}

func (c *countingRules) DelRule(rule Rule) error {
	c.writes++
	return c.netlinkPlatform.DelRule(rule)
}

// A pass installs the derived rules in a real kernel, which reads them back as
// derived, so the next pass writes none, and the withdrawal takes them all.
func TestNetlinkPassConvergesOnTheDerivedRules(t *testing.T) {
	const device = "ranetderived0"
	plat := &countingRules{netlinkPlatform: rootRulePlatform(t, device)}
	tbl, rt := platformFor(device)
	rt.Overlay = []schema.Prefix{schema.MustPrefix("3fff::/20"), schema.MustPrefix("203.0.113.0/24")}
	routes := netstack.NewRouteTable()
	routes.Set(netip.Prefix{}, prefix("3fff:1::/48"), netstack.Local)
	routes.Set(netip.Prefix{}, prefix("192.0.2.0/24"), netstack.Local)
	routes.Set(netip.Prefix{}, prefix("203.0.113.5/32"), netstack.Assigned)
	reconciler := newReconciler(tbl.Normalized(), rt, nil, routes, plat)
	if err := reconciler.reconcile(); err != nil {
		t.Fatal(err)
	}
	want := derivedRules(DefaultTable, rt.Overlay, []netip.Prefix{prefix("3fff:1::/48"), prefix("192.0.2.0/24"), prefix("203.0.113.5/32")}, exitView{})
	got, err := plat.Rules()
	if err != nil {
		t.Fatalf("list rules: %v", err)
	}
	if !slices.Equal(sortedByText(got), sortedByText(want)) {
		t.Fatalf("the kernel holds\n%v\nwant\n%v", sortedByText(got), sortedByText(want))
	}
	writes := plat.writes
	if err := reconciler.reconcile(); err != nil {
		t.Fatal(err)
	}
	if plat.writes != writes {
		t.Errorf("a second pass wrote %d rules", plat.writes-writes)
	}
	if err := reconciler.withdraw(nil); err != nil {
		t.Fatal(err)
	}
	if got, err := plat.Rules(); err != nil || len(got) != 0 {
		t.Fatalf("after withdrawal the kernel holds %v (err %v)", got, err)
	}
}

// The mirror's rows of routing.md's table reach a real kernel and read back as the
// pass wanted them: this node's own prefix outside the overlay as a throw,
// inside it as the hold, and the overlay's holds. The next pass moves none.
func TestNetlinkMirrorReadsBackTheThrowAndTheOverlayHolds(t *testing.T) {
	const device = "ranetmirror0"
	plat := rootRulePlatform(t, device)
	tbl, rt := platformFor(device)
	rt.Overlay = []schema.Prefix{schema.MustPrefix("3fff::/20"), schema.MustPrefix("198.18.0.0/15")}
	routes := netstack.NewRouteTable()
	routes.Set(netip.Prefix{}, prefix("3fff:1::/48"), netstack.Local)
	routes.Set(netip.Prefix{}, prefix("192.0.2.0/24"), netstack.Local)
	routes.Set(netip.Prefix{}, prefix("2001:db8:1::/48"), netstack.Local)
	reconciler := newReconciler(tbl.Normalized(), rt, nil, routes, plat)
	if err := reconciler.reconcile(); err != nil {
		t.Fatal(err)
	}
	want := []Route{
		{Destination: prefix("3fff:1::/48"), Metric: holdMetric, Unreachable: true},
		{Destination: prefix("192.0.2.0/24"), Metric: holdMetric, Throw: true},
		{Destination: prefix("2001:db8:1::/48"), Metric: holdMetric, Throw: true},
		{Destination: prefix("3fff::/20"), Metric: holdMetric, Unreachable: true},
		{Destination: prefix("198.18.0.0/15"), Metric: holdMetric, Unreachable: true},
	}
	slices.SortFunc(want, compareRoutes)
	got, err := plat.Routes()
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(got, compareRoutes)
	if !slices.Equal(got, want) {
		t.Fatalf("the table holds\n%v\nwant\n%v", got, want)
	}
	if err := reconciler.reconcile(); err != nil {
		t.Fatal(err)
	}
	if stats := reconciler.Stats(); stats.Added != 0 || stats.Removed != 0 {
		t.Errorf("a second pass added %d routes and removed %d", stats.Added, stats.Removed)
	}
	if err := reconciler.withdraw(nil); err != nil {
		t.Fatal(err)
	}
	if got, err := plat.Routes(); err != nil || len(got) != 0 {
		t.Fatalf("after withdrawal the table holds %v (err %v)", got, err)
	}
}

// A throw route of either family reaches a real kernel at the hold's metric
// and reads back as itself, the IPv6 one dumped with lo as its device.
func TestNetlinkThrowRouteReadsBack(t *testing.T) {
	plat := rootRulePlatform(t, "ranetthrow0")
	want := []Route{
		{Destination: prefix("203.0.113.128/25"), Throw: true, Metric: holdMetric},
		{Destination: prefix("2001:db8:c:8000::/49"), Throw: true, Metric: holdMetric},
	}
	for _, route := range want {
		if err := plat.AddRoute(route); err != nil {
			t.Fatalf("install %s: %v", route, err)
		}
	}
	got, err := plat.Routes()
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(got, compareRoutes)
	if !slices.Equal(got, want) {
		t.Fatalf("the table holds %v, want %v", got, want)
	}
	for _, route := range want {
		if err := plat.DelRoute(route); err != nil {
			t.Fatalf("withdraw %s: %v", route, err)
		}
	}
	if got, err := plat.Routes(); err != nil || len(got) != 0 {
		t.Fatalf("the throw routes outlived their withdrawal: %v, error %v", got, err)
	}
}

// otherRule is a rule of another program's protocol, written with action, and
// with no priority where pref is false, so the kernel gives it one
type otherRule struct {
	rule   Rule
	action uint8
	pref   bool
}

// writeOtherRule adds or deletes rule as kind says
func writeOtherRule(t *testing.T, conn *nlConn, kind uint16, other otherRule) {
	t.Helper()
	full := (&netlinkPlatform{table: Table{Proto: unix.RTPROT_BOOT}}).ruleMessage(other.rule)
	body := slices.Clone(full[:sizeofFibRuleHdr])
	body[7] = other.action
	for attr, value := range (netlink.Message{Data: full}).Attributes(sizeofFibRuleHdr) {
		if attr == unix.FRA_PRIORITY && !other.pref || attr == unix.FRA_TABLE && other.action != unix.FR_ACT_TO_TBL {
			continue
		}
		body = netlink.PutAttr(body, attr, value)
	}
	flags := uint16(unix.NLM_F_ACK)
	if kind == unix.RTM_NEWRULE {
		flags |= unix.NLM_F_CREATE | unix.NLM_F_EXCL
	}
	if _, err := conn.execute(kind, flags, body); err != nil {
		t.Fatalf("write %s as action %d: %v", other.rule, other.action, err)
	}
}

// foreignTable is a platform writing another program's routes into table id out
// of the device of index
func foreignTable(conn *nlConn, id schema.TableID, index uint32) *netlinkPlatform {
	return &netlinkPlatform{table: Table{ID: id, Proto: unix.RTPROT_BOOT}, index: index, conn: conn}
}

// A pass finds taken exactly what another program's rules ahead of the mesh's
// take, as the kernel answers each lookup in both families.
func TestNetlinkLookupsReportAnotherProgramsRuleAhead(t *testing.T) {
	const device, uplink, other = "ranetahead0", "ranetup0", "ranetother0"
	plat := rootRulePlatform(t, device)
	conn, err := dialNetlink()
	if err != nil {
		t.Fatalf("dial rtnetlink: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	setLinkFlags(t, conn, plat.index, unix.IFF_UP)
	indexes := map[string]uint32{}
	for _, name := range []string{uplink, other} {
		if err := createLink(conn, name, "dummy"); err != nil {
			t.Fatalf("create the dummy %s: %v", name, err)
		}
		link, err := conn.link(0, name)
		if err != nil {
			t.Fatal(err)
		}
		setLinkFlags(t, conn, link.index, unix.IFF_UP)
		indexes[name] = link.index
	}
	defaults := []Route{{Destination: prefix("0.0.0.0/0")}, {Destination: prefix("::/0"), Metric: defaultIPv6Metric}}
	for _, route := range defaults {
		if err := foreignTable(conn, schema.TableMain, indexes[uplink]).AddRoute(route); err != nil {
			t.Fatalf("install main's %s: %v", route, err)
		}
	}

	tbl, rt := platformFor(device)
	tbl.Addresses = prefixes(prefix("192.0.2.1/32"), prefix("3fff::1/128"))
	tbl = tbl.Normalized()
	rt.Overlay = prefixes(prefix("192.0.2.0/24"), prefix("3fff::/20"))
	peers := []Send{{Destination: addr("203.0.113.70")}, {Destination: addr("2001:db8:400::7")}}
	sends := peers
	rt.Sends = func() []Send { return sends }
	routes := netstack.NewRouteTable()
	for _, live := range []string{"192.0.2.5/32", "3fff:0:5::5/128", "203.0.113.64/26", "2001:db8:400::/48"} {
		routes.Set(netip.Prefix{}, prefix(live), nil)
	}
	addresses, err := resolveAddresses(tbl, nil)
	if err != nil {
		t.Fatal(err)
	}
	reconciler := newReconciler(tbl, rt, addresses, routes, plat)

	pass := func(arm string) []string {
		t.Helper()
		err := reconciler.reconcile()
		stats := reconciler.Stats()
		lookups := stats.Lookups
		t.Logf("%s: %+v", arm, lookups)
		if len(lookups) != 2+len(sends) {
			t.Errorf("%s: the pass asked %+v, want both holds and every live send", arm, lookups)
		}
		var taken []string
		for _, lookup := range lookups {
			if !lookup.Taken {
				continue
			}
			what := fmt.Sprintf("%s %s", lookup.Family, lookup.Address)
			if lookup.Source.IsValid() {
				what += " from " + lookup.Source.String()
			}
			if lookup.Interface != "" {
				what += " oif " + lookup.Interface
			}
			taken = append(taken, what+" "+lookup.Answer)
		}
		failed := len(taken) > 0
		if (err != nil) != failed || (stats.Err != "") != failed || err != nil && !strings.Contains(err.Error(), "kernel: lookup of ") {
			t.Errorf("%s: pass error %v and recorded error %q, want taken %v", arm, err, stats.Err, failed)
		}
		return taken
	}
	expect := func(arm string, want ...string) {
		t.Helper()
		if got := pass(arm); !slices.Equal(got, want) {
			t.Errorf("%s: taken %q, want %q", arm, got, want)
		}
	}
	both := func(rule func(family Family, overlay schema.Prefix) otherRule) []otherRule {
		return []otherRule{rule(FamilyIPv4, schema.MustPrefix("192.0.2.0/24")), rule(FamilyIPv6, schema.MustPrefix("3fff::/20"))}
	}
	add := func(rules []otherRule) {
		t.Helper()
		for _, rule := range rules {
			writeOtherRule(t, conn, unix.RTM_NEWRULE, rule)
		}
	}
	del := func(rules []otherRule) {
		t.Helper()
		for _, rule := range rules {
			writeOtherRule(t, conn, unix.RTM_DELRULE, rule)
		}
	}
	route := func(kind uint16, id schema.TableID, routes ...Route) {
		t.Helper()
		table := foreignTable(conn, id, indexes[other])
		for _, route := range routes {
			write := table.AddRoute
			if kind == unix.RTM_DELROUTE {
				write = table.DelRoute
			}
			if err := write(route); err != nil {
				t.Fatalf("write %s in table %d: %v", route, id, err)
			}
		}
	}
	// priorities is where the kernel put the rules of protocol boot, by family
	priorities := func() []string {
		t.Helper()
		dumped, err := DumpRules()
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, rule := range dumped {
			if rule.Protocol == unix.RTPROT_BOOT {
				out = append(out, fmt.Sprintf("%s %d", rule.Family, rule.Priority))
			}
		}
		return out
	}
	const (
		held4  = "ipv4 192.0.2.2 "
		held6  = "ipv6 3fff::2 "
		mesh4  = "ipv4 203.0.113.70 table 200 dev " + device
		mesh6  = "ipv6 2001:db8:400::7 table 200 dev " + device
		other4 = " dev " + other
	)

	// the hold refuses the overlay's lookup and main answers the marked one
	expect("P0")

	wg := both(func(family Family, _ schema.Prefix) otherRule {
		return otherRule{rule: Rule{Family: family, invert: true, FWMark: 51820, Table: 51820}, action: unix.FR_ACT_TO_TBL}
	})
	wg = append(wg, both(func(family Family, _ schema.Prefix) otherRule {
		return otherRule{rule: Rule{Family: family, Table: schema.TableMain, suppress: SuppressUpTo(0)}, action: unix.FR_ACT_TO_TBL}
	})...)
	route(unix.RTM_NEWROUTE, 51820, defaults...)
	add(wg)
	if got, want := priorities(), []string{"ipv4 5098", "ipv4 5099", "ipv6 5098", "ipv6 5099"}; !slices.Equal(slices.Sorted(slices.Values(got)), want) {
		t.Errorf("W: wg-quick's rules landed at %v, want %v", got, want)
	}
	expect("W", held4+"table 51820"+other4, held6+"table 51820"+other4)
	del(wg)

	held, err := plat.Rules()
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range held {
		if err := plat.DelRule(rule); err != nil {
			t.Fatal(err)
		}
	}
	add(wg)
	if got, want := priorities(), []string{"ipv4 32764", "ipv4 32765", "ipv6 32764", "ipv6 32765"}; !slices.Equal(slices.Sorted(slices.Values(got)), want) {
		t.Errorf("W0: wg-quick's rules landed at %v, want %v", got, want)
	}
	expect("W0")
	del(wg)
	route(unix.RTM_DELROUTE, 51820, defaults...)

	tailscale := func(base uint32) []otherRule {
		var rules []otherRule
		for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
			marked := Rule{Family: family, FWMark: 0x80000, FWMask: 0xff0000}
			main, fallback, unreachable := marked, marked, marked
			main.Priority, main.Table = base+10, schema.TableMain
			fallback.Priority, fallback.Table = base+30, schema.TableDefault
			unreachable.Priority = base + 50
			rules = append(rules,
				otherRule{rule: main, action: unix.FR_ACT_TO_TBL, pref: true},
				otherRule{rule: fallback, action: unix.FR_ACT_TO_TBL, pref: true},
				otherRule{rule: unreachable, action: unix.FR_ACT_UNREACHABLE, pref: true},
				otherRule{rule: Rule{Family: family, Priority: base + 70, Table: 52}, action: unix.FR_ACT_TO_TBL, pref: true},
			)
		}
		return rules
	}
	tailnet := []Route{{Destination: prefix("100.64.0.0/10")}, {Destination: prefix("fd7a:115c:a1e0::/48"), Metric: defaultIPv6Metric}}
	route(unix.RTM_NEWROUTE, 52, tailnet...)
	add(tailscale(1300))
	expect("T1300 (a)")
	route(unix.RTM_DELROUTE, 52, tailnet...)
	route(unix.RTM_NEWROUTE, 52, defaults...)
	expect("T1300 (b)", held4+"table 52"+other4, held6+"table 52"+other4)
	del(tailscale(1300))
	add(tailscale(5200))
	expect("T5200")
	del(tailscale(5200))
	route(unix.RTM_DELROUTE, 52, defaults...)

	gotoAt := func(priority, target uint32) []otherRule {
		return both(func(family Family, _ schema.Prefix) otherRule {
			return otherRule{rule: Rule{Family: family, Priority: priority, action: actionGoto, target: target}, action: unix.FR_ACT_GOTO, pref: true}
		})
	}
	refusing := func(action uint8) []otherRule {
		return both(func(family Family, overlay schema.Prefix) otherRule {
			return otherRule{rule: Rule{Family: family, Priority: 5050, To: overlay}, action: action, pref: true}
		})
	}
	for _, arm := range []struct {
		name  string
		rules []otherRule
		want  []string
	}{
		// past 5110 alone the lookup still ends at 5420 in the mesh's table
		{"G", gotoAt(1000, priorityOverlayEnd), nil},
		{"G-g", slices.Concat(gotoAt(1000, priorityOverlayEnd), gotoAt(5300, priorityMeshEnd)), []string{held4 + "table main dev " + uplink, held6 + "table main dev " + uplink}},
		{"M", gotoAt(5300, priorityMesh), []string{mesh4, mesh6}},
		{"E prohibit", refusing(unix.FR_ACT_PROHIBIT), []string{held4 + "a refusal (permission denied)", held6 + "a refusal (permission denied)"}},
		{"E unreachable", refusing(unix.FR_ACT_UNREACHABLE), []string{held4 + "a refusal (network is unreachable)", held6 + "a refusal (network is unreachable)"}},
		{"E blackhole", refusing(unix.FR_ACT_BLACKHOLE), []string{held4 + "a refusal (invalid argument)", held6 + "a refusal (invalid argument)"}},
	} {
		add(arm.rules)
		expect(arm.name, arm.want...)
		del(arm.rules)
	}

	// with a default in the mesh's table, which 5420 suppresses, a goto to 5420
	// sends only the endpoints a longer route of it holds into the tun
	sends = []Send{{Destination: addr("198.51.100.77")}, {Destination: addr("203.0.113.70")}, {Destination: addr("2001:db8:a::77")}, {Destination: addr("2001:db8:400::7")}}
	for _, route := range defaults {
		routes.Set(netip.Prefix{}, route.Destination, nil)
	}
	add(gotoAt(5300, priorityMesh))
	expect("X1", mesh4, mesh6)
	del(gotoAt(5300, priorityMesh))

	// with nothing longer than the defaults in the mesh's table, a lookup of it
	// for the mark sends every endpoint into the tun
	for _, live := range []string{"203.0.113.64/26", "2001:db8:400::/48"} {
		routes.Remove(netip.Prefix{}, prefix(live))
	}
	marked := both(func(family Family, _ schema.Prefix) otherRule {
		return otherRule{rule: Rule{Family: family, Priority: 5050, FWMark: schema.UnderlayMark, Table: tbl.ID}, action: unix.FR_ACT_TO_TBL, pref: true}
	})
	add(marked)
	byDefault := " table 200 dev " + device
	expect("X5", "ipv4 198.51.100.77"+byDefault, "ipv4 203.0.113.70"+byDefault, "ipv6 2001:db8:a::77"+byDefault, "ipv6 2001:db8:400::7"+byDefault)
	del(marked)
	for _, route := range defaults {
		routes.Remove(netip.Prefix{}, route.Destination)
	}

	// a goto to 5410 meets main first, which answers the endpoints it holds an
	// on-link route for out of the uplink and passes the rest on to 5420
	lan := []Route{{Destination: prefix("198.51.100.0/24")}, {Destination: prefix("2001:db8:a::/64"), Metric: defaultIPv6Metric}}
	for _, route := range lan {
		if err := foreignTable(conn, schema.TableMain, indexes[uplink]).AddRoute(route); err != nil {
			t.Fatalf("install main's %s: %v", route, err)
		}
	}
	for _, live := range []string{"198.51.100.64/26", "203.0.113.64/26", "2001:db8:a::/48", "2001:db8:400::/48"} {
		routes.Set(netip.Prefix{}, prefix(live), nil)
	}
	expect("X4 without the goto")
	add(gotoAt(5300, priorityMain))
	expect("X4", mesh4, mesh6)
	del(gotoAt(5300, priorityMain))
	for _, live := range []string{"198.51.100.64/26", "2001:db8:a::/48"} {
		routes.Remove(netip.Prefix{}, prefix(live))
	}
	for _, route := range lan {
		if err := foreignTable(conn, schema.TableMain, indexes[uplink]).DelRoute(route); err != nil {
			t.Fatalf("delete main's %s: %v", route, err)
		}
	}
	sends = peers

	holds := []Route{
		{Destination: prefix("192.0.2.0/24"), Unreachable: true, Metric: holdMetric},
		{Destination: prefix("3fff::/20"), Unreachable: true, Metric: holdMetric},
	}
	route(unix.RTM_NEWROUTE, 300, holds...)
	lookups := both(func(family Family, overlay schema.Prefix) otherRule {
		return otherRule{rule: Rule{Family: family, Priority: 5050, To: overlay, Table: 300}, action: unix.FR_ACT_TO_TBL, pref: true}
	})
	add(lookups)
	// another program's unreachable route refuses the packet as the hold does
	expect("E 300")
	del(lookups)
	route(unix.RTM_DELROUTE, 300, holds...)

	// a send carries the address and interface its peer's datagram reached, or a pair's bound source, and is asked with
	// them: another program's table 300 holds a default into the tun, and each arm's rule reaches it for some sends alone
	sources := []netip.Prefix{prefix("198.51.100.10/32"), prefix("2001:db8:a::10/128")}
	for _, source := range sources {
		writeBatchAddress(t, conn, indexes[uplink], source)
	}
	intoTun := foreignTable(conn, 300, plat.index)
	for _, route := range defaults {
		if err := intoTun.AddRoute(route); err != nil {
			t.Fatalf("install table 300's %s: %v", route, err)
		}
	}
	devices := map[string]uint32{device: plat.index, uplink: indexes[uplink], other: indexes[other]}
	pin4 := Send{Destination: addr("203.0.113.70"), Source: sources[0].Addr(), Interface: int(indexes[uplink])}
	pin6 := Send{Destination: addr("2001:db8:400::7"), Source: sources[1].Addr(), Interface: int(indexes[uplink])}
	bare4, bare6 := Send{Destination: pin4.Destination}, Send{Destination: pin6.Destination}
	byTun := " table 300 dev " + device
	leaves := func(arm string, send Send, pair bool, want string, refusal unix.Errno) {
		t.Helper()
		marker := fmt.Appendf(nil, "%s %v %v %d %v", arm, send.Destination, send.Source, send.Interface, pair)
		left, err := leftBy(t, devices, marker, func() error { return sendUnderlay(send, pair, marker) })
		t.Logf("%s: %+v sent with pair %v left by %q, answered %v", arm, send, pair, left, err)
		switch {
		case refusal != 0 && !errors.Is(err, refusal):
			t.Errorf("%s: %+v sent with pair %v answered %v, want %v", arm, send, pair, err, refusal)
		case refusal == 0 && err != nil:
			t.Errorf("%s: %+v sent with pair %v answered %v", arm, send, pair, err)
		case left != want:
			t.Errorf("%s: %+v sent with pair %v left by %q, want %q", arm, send, pair, left, want)
		}
	}
	fromRule := func(source netip.Prefix) otherRule {
		family := FamilyIPv4
		if source.Addr().Is6() {
			family = FamilyIPv6
		}
		return otherRule{rule: Rule{Family: family, Priority: 5050, From: schema.PrefixFrom(source), Table: 300}, action: unix.FR_ACT_TO_TBL, pref: true}
	}

	// IPv4 counts only a next hop out of a pinned send's interface, so the rule taking the marked lookup into the tun
	// takes the bare send alone
	marked4 := []otherRule{{rule: Rule{Family: FamilyIPv4, Priority: 5050, FWMark: schema.UnderlayMark, Table: 300}, action: unix.FR_ACT_TO_TBL, pref: true}}
	add(marked4)
	sends = []Send{pin4, bare4}
	expect("S1", "ipv4 203.0.113.70"+byTun)
	leaves("S1", pin4, false, uplink, 0)
	leaves("S1", pin4, true, uplink, 0)
	leaves("S1", bare4, false, device, 0)
	del(marked4)

	// IPv6 takes a pinned send's interface beside its source as a preference, so a rule selecting by the source takes
	// the pinned send into the tun and leaves the bare one to main
	from6 := []otherRule{fromRule(sources[1])}
	add(from6)
	sends = []Send{pin6, bare6}
	expect("S2", "ipv6 2001:db8:400::7 from 2001:db8:a::10 oif "+uplink+byTun)
	leaves("S2", pin6, false, device, 0)
	leaves("S2", pin6, true, device, 0)
	leaves("S2", bare6, false, uplink, 0)

	// a pinned IPv6 send naming an interface no link holds is refused before its route is looked up, and its lookup
	// is answered the same refusal rather than the route its source alone would take
	if err := createLink(conn, "ranetgone0", "dummy"); err != nil {
		t.Fatalf("create the dummy ranetgone0: %v", err)
	}
	gone, err := conn.link(0, "ranetgone0")
	if err != nil {
		t.Fatal(err)
	}
	gonePair := Send{Destination: pin6.Destination, Source: pin6.Source, Interface: int(gone.index), Pair: true}
	pairSocket, err := underlaySocket(gonePair, true)
	if err != nil {
		t.Fatalf("open a pair out of ranetgone0: %v", err)
	}
	defer unix.Close(pairSocket)
	body := make([]byte, unix.SizeofIfInfomsg)
	binary.NativeEndian.PutUint32(body[4:], gone.index)
	if _, err := conn.execute(unix.RTM_DELLINK, unix.NLM_F_ACK, body); err != nil {
		t.Fatalf("delete ranetgone0: %v", err)
	}
	gone6 := Send{Destination: pin6.Destination, Source: pin6.Source, Interface: int(gone.index)}
	sends = []Send{gone6}
	expect("S2 gone")
	if lookups := reconciler.Stats().Lookups; !slices.ContainsFunc(lookups, func(lookup Lookup) bool {
		return lookup.Underlay() && lookup.Interface == fmt.Sprint(gone.index) && lookup.Answer == "a refusal (no such device)"
	}) {
		t.Errorf("S2 gone: the pass published %+v, want the send out of interface %d refused with ENODEV", lookups, gone.index)
	}
	leaves("S2 gone", gone6, false, "", unix.ENODEV)

	// an IPv6 pair names its interface by IPV6_UNICAST_IF, which outlives the link, so its socket goes on sending by
	// its source's route, and its lookup is asked as that send routes
	sends = []Send{gonePair}
	expect("S2 gone pair", fmt.Sprintf("ipv6 2001:db8:400::7 from 2001:db8:a::10 oif %d%s", gone.index, byTun))
	marker := []byte("S2 gone pair")
	left, err := leftBy(t, devices, marker, func() error { _, err := unix.Write(pairSocket, marker); return err })
	t.Logf("S2 gone pair: %+v left by %q, answered %v", gonePair, left, err)
	if err != nil || left != device {
		t.Errorf("S2 gone pair: %+v left by %q and answered %v, want %q", gonePair, left, err, device)
	}
	del(from6)

	// a pair bound to the source its route picked carries that source and no interface, which a rule selecting by the
	// source meets in both families
	from := []otherRule{fromRule(sources[0]), fromRule(sources[1])}
	add(from)
	bound4, bound6 := Send{Destination: pin4.Destination, Source: pin4.Source}, Send{Destination: pin6.Destination, Source: pin6.Source}
	sends = []Send{bound4, bare4, bound6, bare6}
	expect("S3", "ipv4 203.0.113.70 from 198.51.100.10"+byTun, "ipv6 2001:db8:400::7 from 2001:db8:a::10"+byTun)
	for _, send := range []Send{bound4, bound6} {
		leaves("S3", send, true, device, 0)
	}
	for _, send := range []Send{bare4, bare6} {
		leaves("S3", send, false, uplink, 0)
	}
	del(from)

	for _, route := range defaults {
		if err := intoTun.DelRoute(route); err != nil {
			t.Fatalf("delete table 300's %s: %v", route, err)
		}
	}
	for _, source := range sources {
		if _, err := conn.execute(unix.RTM_DELADDR, unix.NLM_F_ACK, (&netlinkPlatform{index: indexes[uplink]}).addrMessage(source)); err != nil {
			t.Fatalf("remove %s: %v", source, err)
		}
	}
	sends = peers

	expect("P0 again")
	if err := reconciler.withdraw(nil); err != nil {
		t.Fatal(err)
	}

	// with prefixes assigned, main answers the rest of each out of the tun: the
	// overlay's lookup asks outside them where the hold has room, and the
	// underlay's that leaves through the tun is taken whatever table answers
	tbl.Addresses = prefixes(prefix("192.0.2.1/24"), prefix("3fff::1/64"))
	if addresses, err = resolveAddresses(tbl, nil); err != nil {
		t.Fatal(err)
	}
	sends = []Send{{Destination: addr("192.0.2.5")}, {Destination: addr("3fff::5")}}
	routes.Set(netip.Prefix{}, prefix("3fff::5/128"), nil)
	reconciler = newReconciler(tbl, rt, addresses, routes, plat)
	onTun := " table main dev " + device
	expect("X2", "ipv4 192.0.2.5"+onTun, "ipv6 3fff::5"+onTun)
	route(unix.RTM_NEWROUTE, 51820, defaults...)
	add(wg)
	expect("X2 under wg-quick", "ipv6 3fff:0:0:1:: table 51820"+other4, "ipv4 192.0.2.5"+onTun, "ipv6 3fff::5"+onTun)
	del(wg)
	route(unix.RTM_DELROUTE, 51820, defaults...)
	if err := reconciler.withdraw(nil); err != nil {
		t.Fatal(err)
	}
}

// underlayPort is the port the arms' datagrams go to, which nothing listens on
const underlayPort = 4500

const leftByWait = 200 * time.Millisecond

func underlaySockaddr(address netip.Addr, port int) unix.Sockaddr {
	if address.Is4() {
		return &unix.SockaddrInet4{Addr: address.As4(), Port: port}
	}
	return &unix.SockaddrInet6{Addr: address.As16(), Port: port}
}

// underlaySocket opens the socket transport's sends to send's destination leave on, under the underlay's mark: where
// pair says, bound to send's source, held to its interface as leaveBy holds a pinned pair, and connected, and else
// bound to no address
func underlaySocket(send Send, pair bool) (int, error) {
	family := unix.AF_INET6
	if send.Destination.Is4() {
		family = unix.AF_INET
	}
	fd, err := unix.Socket(family, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	if err := connectUnderlay(fd, family, send, pair); err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func connectUnderlay(fd, family int, send Send, pair bool) error {
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, int(schema.UnderlayMark)); err != nil || !pair {
		return err
	}
	if err := unix.Bind(fd, underlaySockaddr(send.Source, 0)); err != nil {
		return err
	}
	var err error
	switch {
	case send.Interface == 0:
	case family == unix.AF_INET:
		err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_BINDTOIFINDEX, send.Interface)
	default:
		var order [4]byte
		binary.BigEndian.PutUint32(order[:], uint32(send.Interface))
		err = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_IF, int(int32(binary.NativeEndian.Uint32(order[:]))))
	}
	if err != nil {
		return err
	}
	return unix.Connect(fd, underlaySockaddr(send.Destination, underlayPort))
}

// sendUnderlay sends marker to send's destination as transport's sockets send it, from underlaySocket's socket, and
// where pair does not say, naming the source and interface in the control message a pin carries
func sendUnderlay(send Send, pair bool, marker []byte) error {
	fd, err := underlaySocket(send, pair)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if pair {
		_, err = unix.Write(fd, marker)
		return err
	}
	var control []byte
	switch {
	case !send.Source.IsValid():
	case send.Destination.Is4():
		control = (&ipv4.ControlMessage{Src: send.Source.AsSlice(), IfIndex: send.Interface}).Marshal()
	default:
		control = (&ipv6.ControlMessage{Src: send.Source.AsSlice(), IfIndex: send.Interface}).Marshal()
	}
	return unix.Sendmsg(fd, marker, control, underlaySockaddr(send.Destination, underlayPort), 0)
}

func leftBy(t *testing.T, devices map[string]uint32, marker []byte, send func() error) (string, error) {
	t.Helper()
	all := binary.NativeEndian.Uint16(binary.BigEndian.AppendUint16(nil, unix.ETH_P_ALL))
	taps := map[string]int{}
	for name, index := range devices {
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(all))
		if err != nil {
			t.Fatalf("open a packet socket: %v", err)
		}
		defer unix.Close(fd)
		if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: all, Ifindex: int(index)}); err != nil {
			t.Fatalf("bind a packet socket to %s: %v", name, err)
		}
		wait := unix.NsecToTimeval(leftByWait.Nanoseconds())
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &wait); err != nil {
			t.Fatal(err)
		}
		taps[name] = fd
	}
	sendErr := send()
	var left []string
	buf := make([]byte, 65536)
	for _, name := range slices.Sorted(maps.Keys(taps)) {
		for {
			n, _, err := unix.Recvfrom(taps[name], buf, 0)
			if err != nil {
				break
			}
			if bytes.Contains(buf[:n], marker) {
				left = append(left, name)
				break
			}
		}
	}
	return strings.Join(left, " "), sendErr
}
