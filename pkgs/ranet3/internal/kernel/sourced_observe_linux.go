// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

// sourcedSections partitions one prefix at every finer selector boundary.
// A sample address in each section has the same membership in every cut.
func sourcedSections(base netip.Prefix, cuts []netip.Prefix) []netip.Prefix {
	sections := []netip.Prefix{base}
	for _, cut := range cuts {
		if !cut.IsValid() || cut.Bits() <= base.Bits() || !base.Contains(cut.Addr()) {
			continue
		}
		for i, section := range sections {
			if section.Bits() >= cut.Bits() || !section.Contains(cut.Addr()) {
				continue
			}
			sections = slices.Delete(sections, i, i+1)
			for section.Bits() < cut.Bits() {
				bits := section.Bits()
				address := section.Addr().As16()
				address[bits/8] |= byte(0x80 >> (bits % 8))
				right := netip.PrefixFrom(netip.AddrFrom16(address), bits+1)
				left := netip.PrefixFrom(section.Addr(), bits+1)
				if right.Contains(cut.Addr()) {
					sections = append(sections, left)
					section = right
				} else {
					sections = append(sections, right)
					section = left
				}
			}
			sections = append(sections, section)
			break
		}
	}
	slices.SortFunc(sections, comparePrefixes)
	return sections
}

func sourcedReadRule(rules []DumpedRule, proto uint8, table schema.TableID, priority uint32, destination schema.Prefix, source, target netip.Addr) bool {
	return slices.ContainsFunc(rules, func(held DumpedRule) bool {
		if held.Priority != priority || held.To != destination.Prefix &&
			(priority != prioritySourcedMain || !held.To.IsValid() || !destination.Prefix.Contains(held.To.Addr()) || !held.To.Contains(target)) {
			return false
		}
		switch priority {
		case prioritySourcedMain, prioritySourcedRefused:
			rule, owned := sourcedStandingOwnedRule(held, proto)
			return owned && rule.Priority == priority && (held.From.IsValid() && held.From.Contains(source) || !source.IsValid() && rule.IIF == linuxLoopback)
		case prioritySourcedGuard, prioritySourcedPeer:
			if !source.IsValid() || !held.From.IsValid() || !held.From.Contains(source) {
				return false
			}
			if priority == prioritySourcedGuard {
				return sourcedExactShape(held, sourcedGuardRule(destination, held.From), proto)
			}
			return sourcedExactShape(held, sourcedPeerRule(destination, held.From, table), proto)
		}
		return false
	})
}

func sourcedMirrorWinner(routes []Route, source, target netip.Addr) (Route, bool) {
	var best Route
	found := false
	for _, route := range routes {
		if !route.Destination.Contains(target) || route.Source.IsValid() && !route.Source.Contains(source) {
			continue
		}
		if !found || route.Destination.Bits() > best.Destination.Bits() ||
			route.Destination.Bits() == best.Destination.Bits() &&
				(route.Source.Bits() > best.Source.Bits() || route.Source.Bits() == best.Source.Bits() && route.Metric < best.Metric) {
			best, found = route, true
		}
	}
	return best, found
}

func sourcedSameAnswer(a, b SourcedAnswer) bool {
	return a.Kind == b.Kind && a.MainPrefix == b.MainPrefix &&
		a.MainProtocol == b.MainProtocol && a.Protection == b.Protection
}

func sourcedAnswerAt(r *Reconciler, destination schema.Prefix, source, target netip.Addr,
	main []sourcedMainRoute, mirror, desired []Route, rules []DumpedRule, ingress, mainTarget bool) SourcedAnswer {
	answer := SourcedAnswer{To: destination.Prefix, Kind: "unknown"}
	if source.IsValid() {
		answer.From = netip.PrefixFrom(source, 128)
	}
	mainRule := sourcedReadRule(rules, r.table.Proto, r.table.Sourced.ID, prioritySourcedMain, destination, source, target)
	refusal := sourcedReadRule(rules, r.table.Proto, r.table.Sourced.ID, prioritySourcedRefused, destination, source, target)
	guard := sourcedReadRule(rules, r.table.Proto, r.table.Sourced.ID, prioritySourcedGuard, destination, source, target)
	answer.Protection = refusal || guard
	if mainRule {
		if winner, ok := sourcedMainWinner(main, source, target); ok {
			switch winner.kind {
			case unix.RTN_UNICAST, unix.RTN_LOCAL:
				answer.MainPrefix, answer.MainProtocol = winner.to, winner.protocol
				answer.Kind = "main"
				// the check drops a packet a router takes on, forwarded and the host's own alike
				if winner.gatewayed {
					answer.Kind = "refused"
				}
				return answer
			case unix.RTN_THROW:
				// A throw continues at the next rule, not at main's route.
			default:
				answer.MainPrefix, answer.MainProtocol = winner.to, winner.protocol
				answer.Kind = "refused"
				return answer
			}
		}
	}
	if guard {
		answer.Kind = "refused"
		return answer
	}
	if !refusal {
		return answer
	}
	if source.IsValid() && ingress && mainTarget && sourcedReadRule(rules, r.table.Proto, r.table.Sourced.ID, prioritySourcedPeer, destination, source, target) {
		peer, verdict, match := r.src.Resolve(source, target)
		if verdict == netstack.RoutePeer && peer != nil && match.Bits > 0 && !match.Counted {
			if route, ok := sourcedMirrorWinner(mirror, source, target); ok && !route.Unreachable && !route.Throw {
				answer.Kind = "tunnel"
				return answer
			}
		}
	}
	if wanted, ok := sourcedMirrorWinner(desired, source, target); ok && wanted.Unreachable {
		if held, exists := sourcedMirrorWinner(mirror, source, target); !exists || !held.Unreachable {
			answer.Kind = "pending"
			return answer
		}
	}
	answer.Kind = "refused"
	return answer
}

type sourcedEarlierTable struct {
	destinations []netip.Prefix
	known        bool
}

// Only an empty lookup for the whole section proves the rule falls through.
func (p *netlinkPlatform) sourcedEarlierTable(id uint32) sourcedEarlierTable {
	view := p.sourcedRouteView(schema.TableID(id))
	replies, err := view.dumpTable(unix.AF_INET6, 0)
	if err != nil {
		return sourcedEarlierTable{}
	}
	table := sourcedEarlierTable{known: true}
	for _, reply := range replies {
		if reply.Kind != unix.RTM_NEWROUTE || len(reply.Data) < unix.SizeofRtMsg ||
			reply.Data[0] != unix.AF_INET6 || reply.Data[1] > 128 {
			return sourcedEarlierTable{}
		}
		heldID := uint32(reply.Data[4])
		var destination netip.Addr
		for kind, value := range reply.Attributes(unix.SizeofRtMsg) {
			switch kind {
			case unix.RTA_TABLE:
				if len(value) != 4 {
					return sourcedEarlierTable{}
				}
				heldID = binary.NativeEndian.Uint32(value)
			case unix.RTA_DST:
				destination, _ = addressFromBytes(value)
				if !destination.Is6() {
					return sourcedEarlierTable{}
				}
			}
		}
		if heldID != id || reply.Data[7] == unix.RTN_THROW {
			continue
		}
		if reply.Data[1] == 0 {
			destination = unspecified(unix.AF_INET6)
		} else if !destination.Is6() {
			return sourcedEarlierTable{}
		}
		table.destinations = append(table.destinations,
			netip.PrefixFrom(destination, int(reply.Data[1])).Masked())
	}
	return table
}

// An earlier rule may select only part of a route-derived section.
func (p *netlinkPlatform) confirmSourcedWinner(r *Reconciler, rules []DumpedRule, tables *map[uint32]sourcedEarlierTable, source, target netip.Prefix, answer SourcedAnswer) SourcedAnswer {
	if answer.Kind != "tunnel" && answer.Kind != "main" {
		return answer
	}
	for _, rule := range rules {
		if rule.Family != FamilyIPv6 || rule.Priority >= prioritySourcedMain ||
			rule.Action == actionNop.String() ||
			!rule.Invert && rule.FWMark != 0 ||
			rule.Priority == 0 && rule.Table == uint32(schema.TableLocal) &&
				rule.IIF == "" && rule.OIF == "" && rule.FWMark == 0 && rule.Unread == 0 ||
			sourcedExactShape(rule, sourcedIngressRule(r.rt.Interface), r.table.Proto) {
			continue
		}
		if !rule.Invert && (rule.To.IsValid() && !rule.To.Overlaps(target) ||
			rule.From.IsValid() && source.IsValid() && !rule.From.Overlaps(source)) {
			continue
		}
		if rule.Action == actionLookup.String() && rule.Table != 0 && !rule.L3mdev {
			table, ok := (*tables)[rule.Table]
			if !ok {
				table = p.sourcedEarlierTable(rule.Table)
				if *tables == nil {
					*tables = make(map[uint32]sourcedEarlierTable)
				}
				(*tables)[rule.Table] = table
			}
			if table.known && !slices.ContainsFunc(table.destinations, func(route netip.Prefix) bool {
				return route.Overlaps(target)
			}) {
				continue
			}
		}
		answer.Kind = "unknown"
		answer.MainPrefix = netip.Prefix{}
		answer.MainProtocol = 0
		return answer
	}
	return answer
}

func (p *netlinkPlatform) sourcedObserved(r *Reconciler, desired []Route) (status SourcedStatus, err error) {
	defer func() {
		if err != nil {
			err = errors.Join(err, p.disarmSourcedPeers(r))
		}
	}()
	status = SourcedStatus{Named: len(r.table.Sourced.To), Supported: len(r.sourcedSources),
		Pairs: len(r.table.Sourced.To) * len(r.sourcedSources), Limited: r.sourcedLimited, State: "active"}
	if r.sourcedLimited {
		status.State = "limited"
	}
	if !r.enabled.Load() {
		status.State = "withdrawn"
	}
	rules, err := p.SourcedRules()
	if err != nil {
		return status, fmt.Errorf("kernel: read sourced admission for effective answers: %w", err)
	}
	for _, held := range rules {
		if held.Family == FamilyIPv6 && sourcedPriority(held.Priority) && sourcedOccupiedShape(held, r.table, r.rt.Interface) {
			status.Rules++
		}
	}
	mirror, foreign, err := p.SourcedRoutes(r.table.Sourced.ID)
	if err != nil {
		return status, fmt.Errorf("kernel: read sourced mirror for effective answers: %w", err)
	}
	if foreign != 0 {
		return status, fmt.Errorf("kernel: sourced mirror has %d foreign routes; effective answers unknown", foreign)
	}
	main, err := p.sourcedMain(r.table.Sourced.To)
	if err != nil {
		return status, err
	}
	ordinary, err := p.Rules()
	if err != nil {
		return status, fmt.Errorf("kernel: read main admission for effective answers: %w", err)
	}
	mainTarget := slices.ContainsFunc(ordinary, func(rule Rule) bool { return rule.Family == FamilyIPv6 && rule.Priority == priorityMain })
	ingress := slices.ContainsFunc(rules, func(held DumpedRule) bool {
		return sourcedExactShape(held, sourcedIngressRule(r.rt.Interface), r.table.Proto)
	})
	var arrivals []string
	if slices.ContainsFunc(rules, func(rule DumpedRule) bool {
		return rule.Family == FamilyIPv6 && rule.Priority == prioritySourcedPeer && rule.Protocol == p.table.Proto
	}) {
		arrivals, err = p.sourcedProbeArrivals()
		if err != nil {
			return status, err
		}
	}
	var reads [sourcedProbeBatch]RouteRead
	var expected [sourcedProbeBatch]SourcedAnswer
	used := 0
	probe := func(read RouteRead, answer SourcedAnswer) error {
		reads[used], expected[used] = read, answer
		used++
		if used == len(reads) {
			err := p.verifySourcedProbes(r, reads[:used], expected[:used])
			used = 0
			return err
		}
		return nil
	}
	sources := slices.SortedFunc(maps.Keys(r.sourcedSources), comparePrefixes)
	var earlier map[uint32]sourcedEarlierTable
	for _, destination := range r.table.Sourced.To {
		var destinationCuts, sourceCuts []netip.Prefix
		for _, rule := range rules {
			if rule.Family != FamilyIPv6 || rule.Priority >= prioritySourcedMain ||
				rule.To.IsValid() && !destination.Prefix.Overlaps(rule.To) {
				continue
			}
			if rule.To.IsValid() {
				destinationCuts = append(destinationCuts, rule.To)
			}
			if rule.From.IsValid() {
				sourceCuts = append(sourceCuts, rule.From)
			}
		}
		for _, route := range main {
			if destination.Prefix.Overlaps(route.to) {
				destinationCuts = append(destinationCuts, route.to)
			}
			if route.from.IsValid() {
				sourceCuts = append(sourceCuts, route.from)
			}
		}
		for _, list := range [][]Route{mirror, desired} {
			for _, route := range list {
				if destination.Prefix.Overlaps(route.Destination) {
					destinationCuts = append(destinationCuts, route.Destination)
					if route.Source.IsValid() {
						sourceCuts = append(sourceCuts, route.Source)
					}
				}
			}
		}
		sections := sourcedSections(destination.Prefix, destinationCuts)
		hosts := make([]SourcedAnswer, len(sections))
		uniform := true
		for i, section := range sections {
			host := p.confirmSourcedWinner(r, rules, &earlier, netip.Prefix{}, section,
				sourcedAnswerAt(r, destination, netip.Addr{}, section.Addr(), main, mirror, desired, rules, ingress, mainTarget))
			host.To = section
			hosts[i] = host
			if i > 0 && !sourcedSameAnswer(host, hosts[0]) {
				uniform = false
			}
		}
		if uniform {
			answer := hosts[0]
			answer.To = destination.Prefix
			status.Answers = append(status.Answers, answer)
		} else {
			status.Answers = append(status.Answers, hosts...)
		}
		var sourceAnswers []SourcedAnswer
		if len(sources) != 0 {
			sourceAnswers = make([]SourcedAnswer, len(sections))
		}
		for _, supported := range sources {
			for _, part := range sourcedSections(supported, sourceCuts) {
				sourceUniform, inherited := true, true
				for i, section := range sections {
					answer := p.confirmSourcedWinner(r, rules, &earlier, part, section,
						sourcedAnswerAt(r, destination, part.Addr(), section.Addr(), main, mirror, desired, rules, ingress, mainTarget))
					if answer.Kind != "unknown" && sourcedReadRule(rules, r.table.Proto, r.table.Sourced.ID, prioritySourcedPeer, destination, part.Addr(), section.Addr()) {
						for _, arrival := range arrivals {
							if err := probe(RouteRead{Source: part.Addr(), Destination: section.Addr(), IIF: arrival}, answer); err != nil {
								return status, err
							}
						}
					}
					answer.To, answer.From = section, part
					sourceAnswers[i] = answer
					if i > 0 && !sourcedSameAnswer(answer, sourceAnswers[0]) {
						sourceUniform = false
					}
					if !sourcedSameAnswer(answer, hosts[i]) {
						inherited = false
					}
				}
				if inherited {
					continue
				}
				if sourceUniform {
					answer := sourceAnswers[0]
					answer.To = destination.Prefix
					status.Answers = append(status.Answers, answer)
					continue
				}
				status.Answers = append(status.Answers, sourceAnswers...)
			}
		}
	}
	if err := p.verifySourcedProbes(r, reads[:used], expected[:used]); err != nil {
		return status, err
	}
	p.sourcedVerified = true
	if slices.ContainsFunc(status.Answers, func(answer SourcedAnswer) bool { return answer.Kind == "pending" }) {
		status.State = "pending"
	}
	if slices.ContainsFunc(status.Answers, func(answer SourcedAnswer) bool { return answer.Kind == "unknown" }) {
		status.State = "failing"
		status.Error = "effective kernel winner could not be verified"
	}
	status.Filter = p.sourcedFilterObserved()
	if status.Filter.State != "held" {
		status.State = "failing"
		status.Error = "sourced forward refusal reads " + status.Filter.State
		for i, answer := range status.Answers {
			status.Answers[i] = SourcedAnswer{To: answer.To, From: answer.From, Kind: "unknown"}
		}
	}
	return status, nil
}
