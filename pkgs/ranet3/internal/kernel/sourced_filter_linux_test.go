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
	"ranet3.com/pkgs/ranet3/internal/nftables"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestSourcedFilterFailurePreventsPolicyAdmission(t *testing.T) {
	r, p, conn := sourcedStandingHarness(t)
	p.sourcedFilterApply = func(string, []netip.Prefix, []netip.Prefix) error { return unix.EIO }
	if err := r.reconcile(); !errors.Is(err, unix.EIO) {
		t.Fatalf("failed forward refusal was not returned: %v", err)
	}
	for _, sent := range conn.sent {
		switch sent.kind {
		case unix.RTM_NEWRULE:
			rule, ok := decodeDumpedRule(netlink.Message{Kind: sent.kind, Data: sent.body})
			if !ok || rule.Priority != prioritySourcedRefused {
				t.Fatalf("admission rule written after filter failure: %+v", rule)
			}
		case unix.RTM_NEWROUTE, unix.RTM_NEWADDR:
			t.Fatalf("ordinary kernel object written after filter failure: kind %d", sent.kind)
		}
	}
}

func TestSourcedFilterFailureKeepsNewSourceRefused(t *testing.T) {
	r, p, _ := sourcedStandingHarness(t)
	network := NetworkState{IPv6: NetworkFamily{Links: []Link{
		{Name: "lan0", Prefixes: []netip.Prefix{prefix("2001:db8:2::1/64")}},
	}}}
	r.rt.Network = func() NetworkState { return network }
	if err := r.reconcile(); err != nil {
		t.Fatal(err)
	}

	newSource := prefix("2001:db8:3::/64")
	network.IPv6.Links = append(network.IPv6.Links, Link{
		Name: "lan1", Prefixes: []netip.Prefix{newSource},
	})
	p.sourcedFilterApply = func(string, []netip.Prefix, []netip.Prefix) error { return unix.EIO }
	if err := r.reconcile(); !errors.Is(err, unix.EIO) {
		t.Fatalf("failed forward refusal was not returned: %v", err)
	}
	rules, err := p.SourcedRules()
	if err != nil {
		t.Fatal(err)
	}
	refusal := Rule{Family: FamilyIPv6, To: r.table.Sourced.To[0], From: schema.PrefixFrom(newSource),
		Priority: prioritySourcedRefused, action: actionUnreachable}
	if !slices.ContainsFunc(rules, func(held DumpedRule) bool {
		return sourcedExactShape(held, refusal, p.table.Proto)
	}) {
		t.Fatalf("new source refusal did not read back: %s", refusal)
	}
	for _, held := range rules {
		if held.Priority == prioritySourcedMain && held.From == newSource {
			t.Fatalf("new source received main exception after filter failure: %+v", held)
		}
	}
}

func TestAbsentSourcedKeyLeavesNoNftObjects(t *testing.T) {
	lab := openSourcedPMTULab(t)
	r := newReconciler(lab.p.table, Runtime{Interface: "mesh0"}, nil, netstack.NewRouteTable(), lab.p)
	reads := 0
	lab.p.sourcedFilterRead = func() SourcedFilter {
		reads++
		return SourcedFilter{State: "absent"}
	}
	if err := lab.p.standSourced(r, passNetwork{}); err != nil {
		t.Fatal(err)
	}
	if err := r.observeSourced(nil); err != nil {
		t.Fatal(err)
	}
	if reads != 0 {
		t.Fatalf("keyless observation made %d sourced nft reads", reads)
	}
	conn, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	tables, err := nftables.Tables(conn, nftables.Table)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := tables[unix.NFPROTO_INET]; exists {
		chains, err := nftables.TableChains(conn, unix.NFPROTO_INET, nftables.Table)
		t.Fatalf("keyless pass created an nft table with chains %v: %v", chains, err)
	}
}

func TestSourcedFilterStaysUntilSourcedPolicyIsDisarmed(t *testing.T) {
	lab := openSourcedPMTULab(t)
	protected := schema.MustPrefix("2001:db8:ffff::/96")
	lab.protect(t, protected, prefix("2001:db8:2::/64"))
	guard := sourcedGuardRule(protected, prefix("2001:db8:2::/64"))
	if err := lab.p.AddRule(guard); err != nil {
		t.Fatal(err)
	}
	if err := lab.p.clearSourcedStanding(); err == nil {
		t.Fatal("a remaining pair guard allowed the forward refusal to leave")
	}
	conn, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	chains, err := nftables.TableChains(conn, unix.NFPROTO_INET, nftables.Table)
	for _, chain := range sourcedContents.Chains {
		if err != nil || !slices.Contains(chains, chain.Name) {
			t.Fatalf("forward refusal's chain %s left after failed disarm: %v, %v", chain.Name, chains, err)
		}
	}
	if err := lab.p.DelRule(guard); err != nil {
		t.Fatal(err)
	}
	if err := lab.p.clearSourcedStanding(); err != nil {
		t.Fatal(err)
	}
	chains, err = nftables.TableChains(conn, unix.NFPROTO_INET, nftables.Table)
	for _, chain := range sourcedContents.Chains {
		if err != nil || slices.Contains(chains, chain.Name) {
			t.Fatalf("forward refusal's chain %s survived complete disarm: %v, %v", chain.Name, chains, err)
		}
	}
}

func TestSourcedOutputLeavesAfterRules(t *testing.T) {
	lab := openSourcedPMTULab(t)
	protected := schema.MustPrefix("2001:db8:ffff::/96")
	target := addr("2001:db8:ffff::10")
	lab.protect(t, protected, prefix("2001:db8:2::/64"))
	if err := lab.p.AddRule(Rule{Family: FamilyIPv6, Priority: 5000, To: protected, Table: schema.TableMain}); err != nil {
		t.Fatal(err)
	}
	lab.p.sourcedFilterClear = func() error {
		rules, err := lab.p.SourcedRules()
		if err != nil {
			t.Fatal(err)
		}
		if slices.ContainsFunc(rules, func(rule DumpedRule) bool {
			return rule.Protocol == lab.p.table.Proto && sourcedPriority(rule.Priority)
		}) {
			t.Fatal("host output chain cleared while sourced rules remain")
		}
		conn, err := nftables.Dial()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		chains, err := nftables.TableChains(conn, unix.NFPROTO_INET, nftables.Table)
		if err != nil || !slices.Contains(chains, sourcedOutput.Name) {
			t.Fatalf("host output chain left before policy rules: %v, %v", chains, err)
		}
		before := sourcedCheckCount(t, sourcedDrop)
		hostSend(t, netip.Addr{}, 0, target)
		if capturedTo(t, lab.fd, target) || sourcedCheckCount(t, sourcedDrop) != before+1 {
			t.Fatal("host output escaped before its last chain left")
		}
		return lab.p.clearSourcedFilter()
	}
	if err := lab.p.clearSourcedStanding(); err != nil {
		t.Fatal(err)
	}
	conn, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	chains, err := nftables.TableChains(conn, unix.NFPROTO_INET, nftables.Table)
	if err != nil || slices.Contains(chains, sourcedOutput.Name) {
		t.Fatalf("host output chain survived complete disarm: %v, %v", chains, err)
	}
}

// sourcedIngressLink is a tun named ing0 holding 2001:db8:3::1/64, where a
// protected source's packets arrive
func (lab sourcedPMTULab) sourcedIngressLink(t *testing.T) int {
	t.Helper()
	ingress := takenTUN(t, "ing0")
	link, err := lab.conn.link(0, "ing0")
	if err != nil {
		t.Fatal(err)
	}
	setLinkFlags(t, lab.conn, link.index, unix.IFF_UP)
	writeBatchAddress(t, lab.conn, link.index, prefix("2001:db8:3::1/64"))
	return ingress
}

func TestSourcedFilterDeliversProtectedPairToAttachedDestination(t *testing.T) {
	lab := openSourcedPMTULab(t)
	ingress := lab.sourcedIngressLink(t)
	protected := schema.MustPrefix("2001:db8:2::/64")
	from, target := addr("2001:db8:3::5"), addr("2001:db8:2::5")
	lab.protect(t, protected, prefix("2001:db8:3::/64"))
	if route, err := RouteGet(from, target, "ing0"); err != nil || route.Table != unix.RT_TABLE_MAIN ||
		len(route.NextHops) != 1 || route.NextHops[0].Device != "lan0" {
		t.Fatalf("installed main route did not select the local link: %+v, %v", route, err)
	}
	refused, direct := sourcedCheckCount(t, sourcedDrop), sourcedCheckCount(t, sourcedDirectSpec)
	if _, err := unix.Write(ingress, routedDatagram(from, target)); err != nil {
		t.Fatal(err)
	}
	if !routedCaptured(t, lab.lan, from, target) {
		t.Error("protected pair was not delivered to its attached destination")
	}
	if got := sourcedCheckCount(t, sourcedDrop); got != refused {
		t.Errorf("direct delivery was refused: drops %d, want %d", got, refused)
	}
	if got := sourcedCheckCount(t, sourcedDirectSpec); got != direct+1 {
		t.Errorf("direct delivery was not counted: %d, want %d", got, direct+1)
	}
}

func TestSourcedFilterRefusesInstalledMainRouteThroughRouter(t *testing.T) {
	lab := openSourcedPMTULab(t)
	ingress := lab.sourcedIngressLink(t)
	from := addr("2001:db8:3::5")
	protected := schema.MustPrefix("2001:db8::/32")
	child := prefix("2001:db8:ffff::/112")
	target := addr("2001:db8:ffff::10")
	writeBatchRoute(t, lab.conn, unix.RT_TABLE_MAIN, child, batchHop{index: lab.index["up0"], gateway: lab.router})
	lab.protect(t, protected, prefix("2001:db8:3::/64"))
	for _, rule := range sourcedForwardedMainRules([]schema.Prefix{protected},
		map[netip.Prefix]struct{}{prefix("2001:db8:3::/64"): {}}, []sourcedMainRoute{{to: child}}) {
		if err := lab.p.AddRule(rule); err != nil {
			t.Fatal(err)
		}
	}
	if route, err := RouteGet(from, target, "ing0"); err != nil || route.Table != unix.RT_TABLE_MAIN ||
		len(route.NextHops) != 1 || route.NextHops[0].Device != "up0" {
		t.Fatalf("installed main exception did not select the uplink: %+v, %v", route, err)
	}
	before := sourcedCheckCount(t, sourcedDrop)
	if _, err := unix.Write(ingress, routedDatagram(from, target)); err != nil {
		t.Fatal(err)
	}
	if routedCaptured(t, lab.fd, from, target) {
		t.Error("installed main route forwarded a protected pair to its router")
	}
	if got := sourcedCheckCount(t, sourcedDrop); got != before+1 {
		t.Errorf("installed main route through a router was not refused: drops %d, want %d", got, before+1)
	}
}

// A router inside the protected destination, the uplink's here, is a next
// hop inside it that is not the packet's destination: a packet the default
// takes is refused, and one to the attached part of the destination beside
// it is delivered
func TestSourcedFilterRefusesOnlyPacketsTakingRouterInsideDestination(t *testing.T) {
	lab := openSourcedPMTULab(t)
	ingress := lab.sourcedIngressLink(t)
	protected := schema.MustPrefix("2001:db8::/32")
	if !protected.Contains(lab.router) {
		t.Fatalf("the router %s is outside %s", lab.router, protected)
	}
	from := addr("2001:db8:3::5")
	lab.protect(t, protected, prefix("2001:db8:3::/64"))
	// an earlier lookup of main for the source, so the default reaches the filter past the pair's refusal
	if err := lab.p.AddRule(Rule{Family: FamilyIPv6, Priority: 5000, From: schema.PrefixFrom(prefix("2001:db8:3::/64")), Table: schema.TableMain}); err != nil {
		t.Fatal(err)
	}
	routed, attached := addr("2001:db8:aaaa::1"), addr("2001:db8:2::5")
	if route, err := RouteGet(from, routed, "ing0"); err != nil || len(route.NextHops) != 1 || route.NextHops[0].Gateway != lab.router {
		t.Fatalf("the default did not take the packet: %+v, %v", route, err)
	}
	refused, direct := sourcedCheckCount(t, sourcedDrop), sourcedCheckCount(t, sourcedDirectSpec)
	if _, err := unix.Write(ingress, routedDatagram(from, routed)); err != nil {
		t.Fatal(err)
	}
	if routedCaptured(t, lab.fd, from, routed) {
		t.Error("a protected pair reached a router inside its destination")
	}
	if _, err := unix.Write(ingress, routedDatagram(from, attached)); err != nil {
		t.Fatal(err)
	}
	if !routedCaptured(t, lab.lan, from, attached) {
		t.Error("the attached part of the destination beside the router lost its delivery")
	}
	if got := sourcedCheckCount(t, sourcedDrop); got != refused+1 {
		t.Errorf("drops %d, want %d", got, refused+1)
	}
	if got := sourcedCheckCount(t, sourcedDirectSpec); got != direct+1 {
		t.Errorf("direct deliveries %d, want %d", got, direct+1)
	}
}

// sharedLink is a Site B on lan0: the supported source 2001:db8:5::/64,
// reached through table 300 by an earlier test-only lookup, and the
// destination 2001:db8:ffff::/96 protected, the routes of table 300 being
// the case's, through the router's address
func sharedLink(t *testing.T, router netip.Addr, routes func(t *testing.T, lab sourcedPMTULab, router netip.Addr)) sourcedPMTULab {
	t.Helper()
	lab := openSourcedPMTULab(t)
	lab.protect(t, schema.MustPrefix("2001:db8:ffff::/96"), prefix("2001:db8:5::/64"))
	if !router.IsLinkLocalUnicast() {
		writeBatchRoute(t, lab.conn, 300, netip.PrefixFrom(router, 128), batchHop{index: lab.index["lan0"]})
	}
	routes(t, lab, router)
	if err := lab.p.AddRule(Rule{Family: FamilyIPv6, Priority: 5000, To: schema.MustPrefix("2001:db8:5::/64"), Table: 300}); err != nil {
		t.Fatal(err)
	}
	return lab
}

// sharedLinkCases is the three ways lan0 reaches the source: attached beside
// a default through a router, by that default alone, and through the router
var sharedLinkCases = []struct {
	name   string
	direct bool
	routes func(t *testing.T, lab sourcedPMTULab, router netip.Addr)
}{
	{"attached beside a default", true, func(t *testing.T, lab sourcedPMTULab, router netip.Addr) {
		writeBatchRoute(t, lab.conn, 300, prefix("2001:db8:5::/64"), batchHop{index: lab.index["lan0"]})
		writeBatchRoute(t, lab.conn, 300, prefix("::/0"), batchHop{index: lab.index["lan0"], gateway: router})
	}},
	{"the default alone", false, func(t *testing.T, lab sourcedPMTULab, router netip.Addr) {
		writeBatchRoute(t, lab.conn, 300, prefix("::/0"), batchHop{index: lab.index["lan0"], gateway: router})
	}},
	{"through the router", false, func(t *testing.T, lab sourcedPMTULab, router netip.Addr) {
		writeBatchRoute(t, lab.conn, 300, prefix("2001:db8:5::/64"), batchHop{index: lab.index["lan0"], gateway: router})
	}},
}

// sharedRouters is a link-local router and one inside the source
var sharedRouters = []netip.Addr{addr("fe80::1"), addr("2001:db8:5::fe")}

func TestSourcedFilterDeliversReplyOnlyDirectlyOnSharedLink(t *testing.T) {
	for _, router := range sharedRouters {
		for _, c := range sharedLinkCases {
			t.Run(router.String()+" "+c.name, func(t *testing.T) {
				lab := sharedLink(t, router, c.routes)
				from, target := addr("2001:db8:ffff::10"), addr("2001:db8:5::5")
				refused := sourcedCheckCount(t, sourcedDrop)
				if _, err := unix.Write(lab.mesh, routedDatagram(from, target)); err != nil {
					t.Fatal(err)
				}
				if got := routedCaptured(t, lab.lan, from, target); got != c.direct {
					t.Errorf("the reply left by lan0 %v, want %v", got, c.direct)
				}
				want := refused
				if !c.direct {
					want++
				}
				if got := sourcedCheckCount(t, sourcedDrop); got != want {
					t.Errorf("drops %d, want %d", got, want)
				}
			})
		}
	}
}

func TestSourcedFilterLeavesUnprotectedTunIngressOrdinary(t *testing.T) {
	for _, router := range sharedRouters {
		for _, c := range sharedLinkCases {
			t.Run(router.String()+" "+c.name, func(t *testing.T) {
				lab := sharedLink(t, router, c.routes)
				from, target := addr("2001:db8:a::23"), addr("2001:db8:5::5")
				refused := sourcedCheckCount(t, sourcedDrop)
				if _, err := unix.Write(lab.mesh, routedUDP(from, target, 51432, 443)); err != nil {
					t.Fatal(err)
				}
				if !routedCaptured(t, lab.lan, from, target) {
					t.Error("unprotected tun ingress did not leave by lan0")
				}
				if got := sourcedCheckCount(t, sourcedDrop); got != refused {
					t.Errorf("unprotected tun ingress was refused: drops %d, want %d", got, refused)
				}
			})
		}
	}
}

// A protected packet the check meets before any route is chosen, at
// prerouting in a table of the test's own, has no next hop and no output
// device, so no line passes it and the last line drops it
func TestSourcedCheckDropsProtectedPacketWithoutRoute(t *testing.T) {
	lab := openSourcedPMTULab(t)
	ingress := lab.sourcedIngressLink(t)
	const table = "check"
	s := sourcedFilter{to: []netip.Prefix{prefix("2001:db8:2::/64")}, from: []netip.Prefix{prefix("2001:db8:3::/64")}, tun: "mesh0"}
	pre := nftables.Chain{Table: table, Name: "pre", Type: "filter", Hook: unix.NF_INET_PRE_ROUTING}
	check := sourcedCheck
	check.Table = table
	lines := s.lines(table)
	requests := []nftables.Request{nftables.NewTable(unix.NFPROTO_INET, table), pre.Create(unix.NFPROTO_INET), check.Create(unix.NFPROTO_INET)}
	requests, err := sourcedRequests(requests, []nftables.Chain{check, pre}, [][]sourcedLine{lines[1], lines[0]})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.Batch(requests); err != nil {
		t.Fatal(err)
	}
	from, target := addr("2001:db8:3::5"), addr("2001:db8:2::5")
	if _, err := unix.Write(ingress, routedDatagram(from, target)); err != nil {
		t.Fatal(err)
	}
	if routedCaptured(t, lab.lan, from, target) {
		t.Error("a protected packet with no route passed the check")
	}
	rules, err := nftables.TableRules(conn, unix.NFPROTO_INET, table)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]uint64{}
	for _, rule := range rules {
		counts[rule.Spec] = rule.Packets
	}
	if counts[sourcedDrop] != 1 || counts[sourcedDirectSpec] != 0 {
		t.Errorf("the check counted %d drops and %d direct deliveries, want 1 and 0", counts[sourcedDrop], counts[sourcedDirectSpec])
	}
}

// The direct line's set takes no added key and no flush while the line holds
// it, so no writer can make it pass unequal bytes
func TestSourcedCheckSetRefusesElementChangesWhileBound(t *testing.T) {
	lab := openSourcedPMTULab(t)
	lab.protect(t, schema.MustPrefix("2001:db8:ffff::/96"), prefix("2001:db8:2::/64"))
	conn, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	rules, err := nftables.TableRules(conn, unix.NFPROTO_INET, nftables.Table)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(rules, func(rule nftables.Installed) bool { return rule.Spec == sourcedDirectSpec })
	if i < 0 {
		t.Fatal("no direct line")
	}
	direct := sourcedDirect(nftables.Table)
	names := nftables.LookupSets(rules[i].Expressions)
	if len(names) != len(direct.sets) {
		t.Fatalf("the direct line looks up %v, where %d sets were written", names, len(direct.sets))
	}
	// the first lookup reads the last byte, at index 3 of each half
	set := direct.sets[0].Set
	set.Name = names[0]
	unequal := make([]byte, 8)
	unequal[3], unequal[7] = 1, 2
	added, err := set.Fill(unix.NFPROTO_INET, []nftables.Interval{nftables.Key(unequal)})
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Batch(added); err == nil {
		t.Error("the bound set took an added key")
	}
	if err := conn.Batch([]nftables.Request{set.Flush(unix.NFPROTO_INET)}); err == nil {
		t.Error("the bound set took a flush")
	}
	for j, name := range names {
		held := direct.sets[j].Set
		held.Name = name
		if fault, err := held.ElementFault(conn, unix.NFPROTO_INET, direct.sets[j].keys); fault != "" || err != nil {
			t.Errorf("the bound set %s changed: %s, %v", name, fault, err)
		}
	}
}

func TestSourcedFilterSurvivesFailedPasses(t *testing.T) {
	for _, failure := range []struct {
		name string
		conn func(netlinkConn) netlinkConn
	}{
		{"rule read", func(conn netlinkConn) netlinkConn { return failingSourcedRuleReads{conn} }},
		{"route read", func(conn netlinkConn) netlinkConn { return failingRouteReads{conn} }},
	} {
		t.Run(failure.name, func(t *testing.T) {
			lab := openRoutedLab(t)
			destination := schema.MustPrefix("2001:db8:ffff::/96")
			r := newReconciler(Table{Proto: 99, Sourced: &Sourced{To: []schema.Prefix{destination}},
				ownAnnounced: lab.sources}, Runtime{Interface: "mesh0"}, nil, netstack.NewRouteTable(), lab.p)
			for _, target := range []schema.Prefix{destination, schema.MustPrefix("2001:db8:5::/64")} {
				if err := lab.p.AddRule(Rule{Family: FamilyIPv6, Priority: 5000, To: target, Table: schema.TableMain}); err != nil {
					t.Fatal(err)
				}
			}
			original := lab.p.conn
			lab.p.conn = failure.conn(original)
			err := lab.p.standSourced(r, passNetwork{})
			lab.p.conn = original
			if !errors.Is(err, unix.EIO) {
				t.Fatalf("failed pass returned %v", err)
			}
			r.sourcedFailure(err)
			target, reply := addr("2001:db8:ffff::1000:5"), addr("2001:db8:5::5")
			from := addr("2001:db8:3::5")
			before := sourcedCheckCount(t, sourcedDrop)
			if _, err := unix.Write(lab.ingress, routedDatagram(from, target)); err != nil {
				t.Fatal(err)
			}
			hostSend(t, netip.Addr{}, 0, target)
			if _, err := unix.Write(lab.mesh, routedDatagram(addr("2001:db8:ffff::10"), reply)); err != nil {
				t.Fatal(err)
			}
			if capturedTo(t, lab.lan, target) || capturedTo(t, lab.lan, reply) {
				t.Error("failed pass exposed protected delivery")
			}
			if got := sourcedCheckCount(t, sourcedDrop); got != before+3 {
				t.Errorf("failed pass dropped %d packets, want %d", got-before, 3)
			}
			status, ok := r.SourcedStatus()
			if !ok || status.State != "failing" || status.Filter.State != "held" ||
				len(status.Answers) != 1 || status.Answers[0].Kind != "unknown" {
				t.Errorf("failed pass claimed settled policy: %+v", status)
			}
		})
	}
}

type failingSourcedRuleReads struct{ netlinkConn }

func (c failingSourcedRuleReads) execute(kind, flags uint16, body []byte) ([]netlink.Message, error) {
	if kind == unix.RTM_GETRULE {
		return nil, unix.EIO
	}
	return c.netlinkConn.execute(kind, flags, body)
}

func TestSourcedFilterSurvivesRestart(t *testing.T) {
	lab := openRoutedLab(t)
	target := addr("2001:db8:ffff::1000:5")
	hostSend(t, netip.Addr{}, 0, target)
	before := sourcedCheckCount(t, sourcedDrop)
	if before != 1 {
		t.Fatalf("initial protection counted %d packets, want 1", before)
	}
	if err := lab.p.Close(); err != nil {
		t.Fatal(err)
	}
	conn, err := dialNetlink()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	p := &netlinkPlatform{conn: conn, table: Table{Proto: 99}, rt: Runtime{Interface: "mesh0"}, index: lab.index["mesh0"]}
	destination := schema.MustPrefix("2001:db8:ffff::/96")
	r := newReconciler(Table{Proto: 99, Sourced: &Sourced{To: []schema.Prefix{destination}},
		ownAnnounced: lab.sources}, Runtime{Interface: "mesh0"}, nil, netstack.NewRouteTable(), p)
	network := passNetwork{network: NetworkState{IPv6: NetworkFamily{
		Default: DefaultRoute{Interface: "up0"},
		Links:   []Link{{Name: "lan0", Prefixes: []netip.Prefix{prefix("2001:db8:2::1/64")}}},
	}}}
	if err := p.standSourced(r, network); err != nil {
		t.Fatal(err)
	}
	if state := p.readSourcedFilter(); state.State != "held" || state.Refused != before {
		t.Fatalf("restart did not adopt the existing filter and counters: %+v", state)
	}
	hostSend(t, netip.Addr{}, 0, target)
	if capturedTo(t, lab.lan, target) || sourcedCheckCount(t, sourcedDrop) != before+1 {
		t.Fatal("host output escaped the adopted filter")
	}
}

func TestSourcedFilterLeavesKernelExitEgressOrdinary(t *testing.T) {
	lab := openSourcedPMTULab(t)
	lab.protect(t, schema.MustPrefix("2001:db8:ffff::/96"), prefix("2001:db8:2::/64"))
	from, target := addr("3fff::5"), addr("2001:db8:aaaa::5")
	if route, err := RouteGet(from, target, "mesh0"); err != nil ||
		len(route.NextHops) != 1 || route.NextHops[0].Device != "up0" {
		t.Fatalf("kernel exit packet did not select the uplink: %+v, %v", route, err)
	}
	const table = "exitnat"
	post := nftables.Chain{Table: table, Name: "post", Type: "nat", Hook: unix.NF_INET_POST_ROUTING, Priority: 99}
	rule, err := post.Rule(unix.NFPROTO_INET, "mesh exit masquerade",
		slices.Concat(nftables.NFProto(unix.NFPROTO_IPV6),
			nftables.MetaCompare(unix.NFT_META_IIFNAME, unix.NFT_CMP_EQ, "mesh0"),
			nftables.MetaCompare(unix.NFT_META_OIFNAME, unix.NFT_CMP_EQ, "up0"),
			[][]byte{nftables.Expression("masq", nil)}))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.Batch([]nftables.Request{nftables.NewTable(unix.NFPROTO_INET, table), post.Create(unix.NFPROTO_INET), rule}); err != nil {
		t.Fatal(err)
	}
	before := sourcedCheckCount(t, sourcedDrop)
	if _, err := unix.Write(lab.mesh, routedDatagram(from, target)); err != nil {
		t.Fatal(err)
	}
	if !routedCaptured(t, lab.fd, lab.local, target) {
		t.Error("keyed sourced filter blocked translated kernel exit egress")
	}
	if got := sourcedCheckCount(t, sourcedDrop); got != before {
		t.Errorf("kernel exit packet counted as a sourced refusal: %d to %d", before, got)
	}
}

func TestSourcedAndFallbackForwardChainsCoexistThroughRewrites(t *testing.T) {
	lab := openSourcedPMTULab(t)
	sets := fallbackSample
	sets.tun = "mesh0"
	sets.from6 = []netip.Prefix{prefix("2001:db8:2::/64")}
	sets.lan6 = []netip.Prefix{prefix("2001:db8:ffff::/96")}
	sets.forwarded = nil
	if err := lab.p.writeFallback(sets, false); err != nil {
		t.Fatal(err)
	}
	protected := schema.MustPrefix("2001:db8:ffff::/96")
	lab.protect(t, protected, prefix("2001:db8:2::/64"))
	child := prefix("2001:db8:ffff::/112")
	writeBatchRoute(t, lab.conn, unix.RT_TABLE_MAIN, child, batchHop{index: lab.index["up0"], gateway: lab.router})
	for _, rule := range sourcedForwardedMainRules([]schema.Prefix{protected},
		map[netip.Prefix]struct{}{prefix("2001:db8:2::/64"): {}}, []sourcedMainRoute{{to: child}}) {
		if err := lab.p.AddRule(rule); err != nil {
			t.Fatal(err)
		}
	}
	check := func() {
		t.Helper()
		conn, err := nftables.Dial()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		chains, err := nftables.TableChains(conn, unix.NFPROTO_INET, nftables.Table)
		if err != nil || !slices.Contains(chains, sourcedChain.Name) || !slices.Contains(chains, sourcedCheck.Name) || !slices.Contains(chains, fallbackRouted.Name) {
			t.Fatalf("forward chains did not coexist: %v, %v", chains, err)
		}
		from := addr("2001:db8:2::5")
		target := addr("2001:db8:ffff::10")
		before := sourcedCheckCount(t, sourcedDrop)
		if _, err := unix.Write(lab.lan, routedDatagram(from, target)); err != nil {
			t.Fatal(err)
		}
		if got := sourcedCheckCount(t, sourcedDrop); got != before+1 {
			t.Errorf("sourced chain did not refuse uplink delivery: %d, want %d", got, before+1)
		}
		previous, err := lab.p.readFallback(sets)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := unix.Write(lab.lan, routedDatagram(from, addr("2001:db8:aaaa::1"))); err != nil {
			t.Fatal(err)
		}
		after, err := lab.p.readFallback(sets)
		if err != nil || after.dropped != previous.dropped+1 {
			t.Errorf("fallback routed chain did not refuse other destination: %d to %d, %v", previous.dropped, after.dropped, err)
		}
	}
	check()
	if err := lab.p.writeFallback(sets, true); err != nil {
		t.Fatal(err)
	}
	check()
	if err := lab.p.standSourcedFilter("mesh0", []netip.Prefix{protected.Prefix}, []netip.Prefix{prefix("2001:db8:2::/64")}); err != nil {
		t.Fatal(err)
	}
	check()
}
