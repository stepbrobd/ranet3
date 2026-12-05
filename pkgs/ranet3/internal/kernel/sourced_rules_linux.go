// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"cmp"
	"iter"
	"maps"
	"net/netip"
	"slices"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/schema"
)

// sourcedStandingRules keeps host output's main lookup and the refusal for
// each protected destination. Forwarded main admission is limited to installed
// main routes, since a cached exception can satisfy a prefix suppressor alone.
func sourcedStandingRules(destinations []schema.Prefix, networks map[netip.Prefix]struct{}) []Rule {
	sources := slices.SortedFunc(maps.Keys(networks), comparePrefixes)
	rules := make([]Rule, 0, len(destinations)*(2+len(sources)))
	for _, destination := range destinations {
		main := Rule{Family: FamilyIPv6, To: destination, IIF: linuxLoopback, Table: schema.TableMain,
			Priority: prioritySourcedMain, suppress: SuppressUpTo(destination.Bits() - 1)}
		refused := Rule{Family: FamilyIPv6, To: destination, IIF: linuxLoopback,
			Priority: prioritySourcedRefused, action: actionUnreachable}
		rules = append(rules, main, refused)
		for _, prefix := range sources {
			refused.IIF, refused.From = "", schema.PrefixFrom(prefix)
			rules = append(rules, refused)
		}
	}
	slices.SortStableFunc(rules, func(a, b Rule) int { return cmp.Compare(a.Priority, b.Priority) })
	return rules
}

func sourcedForwardedMainRules(destinations []schema.Prefix, networks map[netip.Prefix]struct{}, installed []sourcedMainRoute) []Rule {
	var rules []Rule
	for _, destination := range destinations {
		for _, route := range installed {
			if route.kind == unix.RTN_THROW || !destination.Prefix.Contains(route.to.Addr()) ||
				route.to.Bits() < destination.Bits() {
				continue
			}
			for source := range networks {
				from := source
				if route.from.IsValid() {
					if !route.from.Overlaps(source) {
						continue
					}
					if route.from.Bits() > source.Bits() {
						from = route.from
					}
				}
				rule := Rule{Family: FamilyIPv6, To: schema.PrefixFrom(route.to), From: schema.PrefixFrom(from),
					Table: schema.TableMain, Priority: prioritySourcedMain, suppress: SuppressUpTo(route.to.Bits() - 1)}
				if !slices.Contains(rules, rule) {
					rules = append(rules, rule)
				}
			}
		}
	}
	slices.SortFunc(rules, func(a, b Rule) int {
		if order := comparePrefixes(a.To.Prefix, b.To.Prefix); order != 0 {
			return order
		}
		return comparePrefixes(a.From.Prefix, b.From.Prefix)
	})
	return rules
}

func sourcedIngressRule(tun string) Rule {
	return Rule{Family: FamilyIPv6, Priority: prioritySourcedTun, IIF: tun, FWMask: ^uint32(0), action: actionGoto, target: priorityMain}
}

func sourcedPeerRule(to schema.Prefix, from netip.Prefix, table schema.TableID) Rule {
	return Rule{Family: FamilyIPv6, Priority: prioritySourcedPeer, To: to, From: schema.PrefixFrom(from), Table: table}
}

func sourcedGuardRule(to schema.Prefix, from netip.Prefix) Rule {
	return Rule{Family: FamilyIPv6, Priority: prioritySourcedGuard, To: to, From: schema.PrefixFrom(from), action: actionUnreachable}
}

// sourcedPeerRules arms a coarse pair only where some nondefault mesh peer
// entry overlaps the destination and the supported source. Its table lookup
// still tests the whole original entries, so a held child or source is never
// authorized by the existence of a peer elsewhere in the pair.
func sourcedPeerRules(destinations []schema.Prefix, networks map[netip.Prefix]struct{}, desired []Route, overlay []schema.Prefix, table schema.TableID) []Rule {
	var peers []Rule
	for _, destination := range destinations {
		for source := range networks {
			for _, route := range desired {
				if !sourcedCopied(route, overlay) || route.Unreachable || route.Throw ||
					!route.Destination.Overlaps(destination.Prefix) {
					continue
				}
				if route.Source.IsValid() && !route.Source.Overlaps(source) {
					continue
				}
				peers = append(peers, sourcedPeerRule(destination, source, table))
				break
			}
		}
	}
	slices.SortFunc(peers, func(a, b Rule) int {
		if order := comparePrefixes(a.To.Prefix, b.To.Prefix); order != 0 {
			return order
		}
		return comparePrefixes(a.From.Prefix, b.From.Prefix)
	})
	return peers
}

// sourcedWritable reports whether the mirror can hold an entry at destination.
// Defaults and other prefixes that capture the machine never enter it.
func sourcedWritable(destination netip.Prefix, overlay []schema.Prefix) bool {
	return destination.IsValid() && destination.Addr().Is6() && !schema.CapturesTheMachine(destination, overlay)
}

// sourcedCopied reports whether the mirror copies a desired route: no cover
// member, a destination it can hold, and the metric routeMetric gives the
// route's type, which every route the reconciler desires carries.
func sourcedCopied(route Route, overlay []schema.Prefix) bool {
	return !route.Cover && sourcedWritable(route.Destination, overlay) &&
		route.Metric == routeMetric(route.Destination, route.Unreachable || route.Throw)
}

// sourcedMirrors preserves each whole nondefault original entry, even when
// only a part of it intersects a named destination. The table's later lookup
// must still see broader peer, hold and source-specific entries as written.
// Defaults and their derived cover members authorize no pair.
func sourcedMirrors(destinations []schema.Prefix, desired []Route, overlay []schema.Prefix) iter.Seq[Route] {
	return func(yield func(Route) bool) {
		for _, route := range desired {
			if !sourcedCopied(route, overlay) {
				continue
			}
			for _, destination := range destinations {
				if route.Destination.Overlaps(destination.Prefix) {
					if !yield(route) {
						return
					}
					break
				}
			}
		}
	}
}

// sourcedExpectedDump is the full shape of one rule we request. Matching a
// protocol byte and priority alone is insufficient for a sourced delete:
// fib_rules can delete an unread-selector lookalike ahead of our rule.
func sourcedExpectedDump(rule Rule, proto uint8) DumpedRule {
	mask := rule.FWMask
	if rule.FWMark != 0 && mask == 0 {
		mask = ^uint32(0)
	}
	dumped := DumpedRule{
		Family: rule.Family, Priority: rule.Priority,
		To: rule.To.Prefix, From: rule.From.Prefix, IIF: rule.IIF, OIF: rule.oif,
		FWMark: rule.FWMark, FWMask: mask, L3mdev: rule.l3mdev, Invert: rule.invert,
		Action: rule.action.String(), Suppress: rule.suppress, Protocol: proto,
	}
	switch rule.action {
	case actionLookup:
		dumped.Table = uint32(rule.Table)
	case actionGoto:
		dumped.Goto = rule.target
	}
	return dumped
}

func sourcedExactShape(held DumpedRule, rule Rule, proto uint8) bool {
	return held == sourcedExpectedDump(rule, proto)
}

// sourcedShadowed reports that an earlier rule can be selected by a delete
// naming the requested rule. A full-shape read of the requested rule ends the
// search: Linux deletes the first matching rule at a priority. Extra unread
// selectors, inversion and suppression do not establish separate ownership.
func sourcedShadowed(all []DumpedRule, wanted Rule, proto uint8) bool {
	expected := sourcedExpectedDump(wanted, proto)
	for _, held := range all {
		if held == expected {
			return false
		}
		if sourcedDeleteEquivalent(held, expected) {
			return true
		}
	}
	return false
}

func sourcedDeleteEquivalent(held, expected DumpedRule) bool {
	return held.Family == expected.Family && held.Priority == expected.Priority &&
		held.To == expected.To && held.From == expected.From &&
		held.IIF == expected.IIF && held.Protocol == expected.Protocol &&
		held.FWMark == expected.FWMark && held.FWMask == expected.FWMask &&
		held.Action == expected.Action && held.Table == expected.Table && held.Goto == expected.Goto
}

func sourcedAmbiguous(all []DumpedRule, wanted Rule, proto uint8) bool {
	expected := sourcedExpectedDump(wanted, proto)
	for _, held := range all {
		if held != expected && sourcedDeleteEquivalent(held, expected) {
			return true
		}
	}
	return false
}
