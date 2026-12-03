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

	"ranet3.com/pkgs/ranet3/internal/nftables"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestSourcedFilterFailurePreventsPolicyAdmission(t *testing.T) {
	r, p, conn := sourcedStandingHarness(t)
	p.sourcedFilterApply = func(string, []netip.Prefix, []netip.Prefix) error { return unix.EIO }
	if err := r.reconcile(); !errors.Is(err, unix.EIO) {
		t.Fatalf("failed forward refusal was not returned: %v", err)
	}
	if conn.writes.Load() != 0 {
		t.Fatal("sourced or ordinary rules were admitted without the forward refusal")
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
	if err != nil || !slices.Contains(chains, sourcedChain.Name) {
		t.Fatalf("forward refusal left after failed disarm: %v, %v", chains, err)
	}
	if err := lab.p.DelRule(guard); err != nil {
		t.Fatal(err)
	}
	if err := lab.p.clearSourcedStanding(); err != nil {
		t.Fatal(err)
	}
	chains, err = nftables.TableChains(conn, unix.NFPROTO_INET, nftables.Table)
	if err != nil || slices.Contains(chains, sourcedChain.Name) {
		t.Fatalf("forward refusal survived complete disarm: %v, %v", chains, err)
	}
}

func TestSourcedFilterRefusesProtectedLocalRoute(t *testing.T) {
	lab := openSourcedPMTULab(t)
	ingress := takenTUN(t, "ing0")
	link, err := lab.conn.link(0, "ing0")
	if err != nil {
		t.Fatal(err)
	}
	setLinkFlags(t, lab.conn, link.index, unix.IFF_UP)
	writeBatchAddress(t, lab.conn, link.index, prefix("2001:db8:3::1/64"))
	protected := schema.MustPrefix("2001:db8:2::/64")
	from, target := addr("2001:db8:3::5"), addr("2001:db8:2::5")
	lab.protect(t, protected, prefix("2001:db8:3::/64"))
	if route, err := RouteGet(from, target, "ing0"); err != nil || route.Table != unix.RT_TABLE_MAIN ||
		len(route.NextHops) != 1 || route.NextHops[0].Device != "lan0" {
		t.Fatalf("installed main route did not select the local link: %+v, %v", route, err)
	}
	spec := "ip6 saddr 2001:db8:3::/64 ip6 daddr 2001:db8:2::/64 oifname != mesh0 drop"
	before := sourcedForwardDrops(t, spec)
	if _, err := unix.Write(ingress, routedDatagram(from, target)); err != nil {
		t.Fatal(err)
	}
	if routedCaptured(t, lab.lan, from, target) {
		t.Error("protected local route accepted a sourced packet")
	}
	if got := sourcedForwardDrops(t, spec); got != before+1 {
		t.Errorf("protected local route was not refused: %d, want %d", got, before+1)
	}
}

func TestSourcedFilterRefusesInstalledMainRouteOnEveryDefaultLink(t *testing.T) {
	lab := openSourcedPMTULab(t)
	ingress := takenTUN(t, "ing0")
	link, err := lab.conn.link(0, "ing0")
	if err != nil {
		t.Fatal(err)
	}
	setLinkFlags(t, lab.conn, link.index, unix.IFF_UP)
	writeBatchAddress(t, lab.conn, link.index, prefix("2001:db8:3::1/64"))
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
	spec := "ip6 saddr 2001:db8:3::/64 ip6 daddr 2001:db8::/32 oifname != mesh0 drop"
	before := sourcedForwardDrops(t, spec)
	if _, err := unix.Write(ingress, routedDatagram(from, target)); err != nil {
		t.Fatal(err)
	}
	if got := sourcedForwardDrops(t, spec); got != before+1 {
		t.Errorf("installed main route forwarded through the uplink: drops %d, want %d", got, before+1)
	}
	localTarget := addr("2001:db8:2::5")
	writeBatchRoute(t, lab.conn, unix.RT_TABLE_MAIN, prefix("0.0.0.0/0"), batchHop{index: lab.index["lan0"]})
	if err := lab.p.standSourcedFilter("mesh0", []netip.Prefix{protected.Prefix}, []netip.Prefix{prefix("2001:db8:3::/64")}); err != nil {
		t.Fatal(err)
	}
	before = sourcedForwardDrops(t, spec)
	if _, err := unix.Write(ingress, routedDatagram(from, localTarget)); err != nil {
		t.Fatal(err)
	}
	if routedCaptured(t, lab.lan, from, localTarget) {
		t.Error("secondary default link accepted a sourced packet")
	}
	if got := sourcedForwardDrops(t, spec); got != before+1 {
		t.Errorf("secondary default link did not refuse protected destination: %d, want %d", got, before+1)
	}
}

func TestSourcedFilterRefusesNewDefaultLinkBeforeRewrite(t *testing.T) {
	lab := openSourcedPMTULab(t)
	ingress := takenTUN(t, "ing0")
	link, err := lab.conn.link(0, "ing0")
	if err != nil {
		t.Fatal(err)
	}
	setLinkFlags(t, lab.conn, link.index, unix.IFF_UP)
	writeBatchAddress(t, lab.conn, link.index, prefix("2001:db8:3::1/64"))
	protected := schema.MustPrefix("2001:db8::/32")
	from, target := addr("2001:db8:3::5"), addr("2001:db8:2::5")
	lab.protect(t, protected, prefix("2001:db8:3::/64"))
	spec := "ip6 saddr 2001:db8:3::/64 ip6 daddr 2001:db8::/32 oifname != mesh0 drop"
	before := sourcedForwardDrops(t, spec)
	if _, err := unix.Write(ingress, routedDatagram(from, target)); err != nil {
		t.Fatal(err)
	}
	if routedCaptured(t, lab.lan, from, target) || sourcedForwardDrops(t, spec) != before+1 {
		t.Fatal("protected local route was not refused before the default change")
	}
	writeBatchRoute(t, lab.conn, unix.RT_TABLE_MAIN, prefix("0.0.0.0/0"), batchHop{index: lab.index["lan0"]})
	before = sourcedForwardDrops(t, spec)
	if _, err := unix.Write(ingress, routedDatagram(from, target)); err != nil {
		t.Fatal(err)
	}
	if routedCaptured(t, lab.lan, from, target) {
		t.Error("new default link accepted a sourced packet before the rewrite")
	}
	if got := sourcedForwardDrops(t, spec); got != before+1 {
		t.Errorf("new default link did not refuse the protected destination: %d, want %d", got, before+1)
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
		if err != nil || !slices.Contains(chains, sourcedChain.Name) || !slices.Contains(chains, fallbackRouted.Name) {
			t.Fatalf("forward chains did not coexist: %v, %v", chains, err)
		}
		from := addr("2001:db8:2::5")
		target := addr("2001:db8:ffff::10")
		spec := "ip6 saddr 2001:db8:2::/64 ip6 daddr 2001:db8:ffff::/96 oifname != mesh0 drop"
		before := sourcedForwardDrops(t, spec)
		if _, err := unix.Write(lab.lan, routedDatagram(from, target)); err != nil {
			t.Fatal(err)
		}
		if got := sourcedForwardDrops(t, spec); got != before+1 {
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
