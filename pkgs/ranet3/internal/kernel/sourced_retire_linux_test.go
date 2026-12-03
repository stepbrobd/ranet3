// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/nftables"
	"ranet3.com/pkgs/ranet3/schema"
)

// sourcedFilterSpecs is the comment of every line of the filter's chains
func sourcedFilterSpecs(t *testing.T) []string {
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
	var specs []string
	for _, rule := range rules {
		if slices.ContainsFunc(sourcedContents.Chains, func(chain nftables.Chain) bool { return chain.Name == rule.Chain }) {
			specs = append(specs, rule.Spec)
		}
	}
	return specs
}

// retiringLab protects two destinations from one source, then reloads with
// the first alone, which stands that pass's refusal ahead of the retirement
func retiringLab(t *testing.T) (sourcedPMTULab, *Reconciler, passNetwork) {
	t.Helper()
	lab := openSourcedPMTULab(t)
	r := &Reconciler{table: Table{Proto: 99, Sourced: &Sourced{To: []schema.Prefix{schema.MustPrefix("2001:db8:ffff::/96"), schema.MustPrefix("2001:db8:eeee::/96")}},
		ownAnnounced: []netip.Prefix{prefix("2001:db8:5::/64")}}, rt: Runtime{Interface: "mesh0"}}
	network := passNetwork{network: NetworkState{IPv6: NetworkFamily{Default: DefaultRoute{Interface: "up0"}}}}
	if err := lab.p.standSourced(r, network); err != nil {
		t.Fatal(err)
	}
	r.table.Sourced = &Sourced{To: r.table.Sourced.To[:1]}
	if err := lab.p.standSourced(r, network); err != nil {
		t.Fatal(err)
	}
	return lab, r, network
}

const removedPair = "ip6 saddr 2001:db8:5::/64 ip6 daddr 2001:db8:eeee::/96 goto sourcedcheck"

func TestSourcedFilterRetiresRemovedDestinationAfterItsRulesReadBackGone(t *testing.T) {
	lab, r, _ := retiringLab(t)
	if !slices.Contains(sourcedFilterSpecs(t), removedPair) {
		t.Fatal("the removed destination lost its lines while its refusal stood")
	}
	if err := lab.p.retireSourcedStanding(r); err != nil {
		t.Fatal(err)
	}
	rules, err := lab.p.SourcedRules()
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(rules, func(held DumpedRule) bool { return held.To == prefix("2001:db8:eeee::/96") }) {
		t.Fatal("the removed destination's rules did not retire")
	}
	if specs := sourcedFilterSpecs(t); slices.Contains(specs, removedPair) || !slices.Contains(specs, "ip6 saddr 2001:db8:5::/64 ip6 daddr 2001:db8:ffff::/96 goto sourcedcheck") {
		t.Errorf("the filter did not follow the retirement: %v", specs)
	}
}

func TestSourcedFilterKeepsRemovedDestinationWhileItsGuardStands(t *testing.T) {
	lab, r, _ := retiringLab(t)
	guard := sourcedGuardRule(schema.MustPrefix("2001:db8:eeee::/96"), prefix("2001:db8:5::/64"))
	if err := lab.p.AddRule(guard); err != nil {
		t.Fatal(err)
	}
	if err := lab.p.retireSourcedStanding(r); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(sourcedFilterSpecs(t), removedPair) {
		t.Error("the removed destination lost its lines while its guard stood")
	}
}
