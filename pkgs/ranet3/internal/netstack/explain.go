// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"net/netip"
	"slices"

	"ranet3.com/pkgs/ranet3/internal/packet"
	"ranet3.com/pkgs/ranet3/srv6"
)

// Explanation names the mesh's action on one packet, as a trace's record of the packet names it
type Explanation struct {
	Decision TraceDecision
	// Reason names why the packet is answered or dropped, as TraceRecord.Reason does, empty for any other decision
	Reason string
	// Answer names the ICMP error the packet is answered with, as TraceRecord.Answer does
	Answer string
	// Next is the ID of the peer whose session the packet is held to, for a forward, and for an answer or a drop about its size past that session, empty for any other
	// MTU is the largest packet that session carries, the bytes Policy puts in front of the packet among them
	Next string
	MTU  int
	// Policy is the policy that steers a read to the first segment of its path, the steering table's own, which a caller reads and never writes, nil for a packet none steers
	Policy *srv6.Policy
	// Path is Policy being cap.exit via's path rather than a cap.segment steer entry
	Path bool
	// Match is the entry the table matched for the packet's destination as it arrived, the zero Match where the walk ended before the table
	Match Match
}

// ExplainSegment names what the segment of this node at dst asks of src, the outer source of a packet a session delivers, before the decision sees it, false for a mapped source or where no segment of this node is at dst
// the Explanation is the drop of a source it refuses, as its record names it, and zero for one it admits
// End then acts on the next segment, and End.DT46 on the inner packet, which an egress segment checks against its allow list and one delivering to the mesh hands to the decision whatever cap.transit says
func (m *Mesh) ExplainSegment(src, dst netip.Addr) (srv6.Admission, Explanation, bool) {
	if mappedAddress(src) {
		return srv6.Admission{}, Explanation{}, false
	}
	admission, ok := m.segmentTable.Load().Admit(dst, src)
	var e Explanation
	if ok && admission.Err != nil {
		e = e.decided(segmentSite(nil, TraceDrop, segmentReason(admission.Err), dst))
	}
	return admission, e, ok
}

// Explain names decide's action on raw, one packet a session delivers that no SID of this node takes
// it calls decide's checks in decide's order, on the table, the overlay, cap.transit and the readiness as they are now
// and spends no ICMP token, moves no counter, takes no forward batch, writes nothing and leaves raw as it is
// a packet to a SID of this node from a non-mapped source meets ExplainSegment's segment instead, so raw is never the inner packet an End.DT46 grants transit to, and a forward here needs cap.transit
func (m *Mesh) Explain(raw []byte) Explanation {
	var e Explanation
	frame := raw
	raw, version := packet.Payload(raw)
	if version == 0 {
		site := sessionSite(nil, TraceDrop, transitInvalid)
		// as decide answers an IPv6 packet whose Payload Length does not describe its octets
		if lengthAnswered(frame) {
			site = sessionSite(nil, TraceAnswer, transitInvalid).answered(answerParameter, TraceNoAnswer)
		}
		return e.decided(site)
	}
	src, dst := addressesOf(raw, version)
	if mappedAddress(src) {
		return e.decided(sessionSite(nil, TraceDrop, transitMartian))
	}
	if nativeGroup(dst) {
		return e.decided(sessionSite(nil, TraceDrop, transitSessionMulticast))
	}
	if invalid := martianDestination(dst); packet.InvalidSource(src) || invalid {
		site := sessionSite(nil, TraceDrop, transitMartian)
		if linkLocalUnicast(src) && !invalid {
			site = sessionSite(nil, TraceAnswer, transitMartian).answered(answerBeyondScope, TraceNoAnswer)
		}
		return e.decided(site)
	}
	peer, verdict, match := m.Routes.Resolve(src, dst)
	if verdict == RouteLocal && match.Counted && m.inOverlay(dst) {
		verdict = RouteNone
	}
	e.Match = match
	if version == 4 && !packet.HeaderValid(raw) {
		return e.decided(sessionSite(nil, TraceDrop, transitInvalid))
	}
	if verdict == RoutePeer && m.ownOverlaySource(src, dst) {
		return e.decided(sessionSite(nil, TraceDrop, transitMartian))
	}
	switch verdict {
	case RouteLocal:
		if match.Counted && match.Egress && version == 4 && hasOptions(raw) {
			switch reason, _, ok := m.judgeOptions(slices.Clone(raw)); {
			case reason == transitInvalid:
				return e.decided(sessionSite(nil, TraceAnswer, reason).answered(answerParameter, TraceNoAnswer))
			case !ok:
				return e.decided(sessionSite(nil, TraceDrop, reason))
			}
		}
		if match.Counted {
			var check egressCheck
			if reason, ok := m.egresses(&check, src, dst, version, match); !ok {
				return e.decided(sessionSite(nil, TraceDrop, reason))
			}
			if match.Egress {
				return e.decided(sessionSite(nil, TraceEgress, transitDelivered))
			}
		}
		return e.decided(sessionSite(nil, TraceDeliver, transitDelivered))
	case RouteNone, RouteHeld:
		return e.decided(sessionSite(nil, TraceAnswer, unroutedReason(verdict)).answered(m.unreachable(verdict, match, dst), TraceNoAnswer))
	}
	if !m.transitOn.Load() {
		return e.decided(sessionSite(nil, TraceAnswer, transitRefused).answered(answerProhibited, TraceNoAnswer))
	}
	if hopLimit(raw, version) <= 1 {
		return e.decided(sessionSite(nil, TraceAnswer, transitExpired).answered(answerExpired, TraceNoAnswer))
	}
	if version == 4 && hasOptions(raw) {
		// judged on a copy, which the options' processing stamps
		switch reason, _, ok := m.judgeOptions(slices.Clone(raw)); {
		case reason == transitInvalid:
			return e.decided(sessionSite(nil, TraceAnswer, reason).answered(answerParameter, TraceNoAnswer))
		case !ok:
			return e.decided(sessionSite(nil, TraceDrop, reason))
		}
	}
	return e.sized(sessionSite(nil, TraceForward, transitForwarded), raw, nil, peer)
}

// ExplainRead names classify's action on raw, one packet read off the tun
// it calls classify's checks in classify's order, on the table, the overlay, this node's segments and the steering as they are now
// the checks of its source looked up afresh rather than kept from an earlier read
// and as Explain spends, moves, writes and changes nothing
func (m *Mesh) ExplainRead(raw []byte) Explanation {
	var e Explanation
	src, dst, nextHeader, ok := addrsOf(raw)
	if !ok {
		return e.decided(readSite(TraceDrop, transitInvalid))
	}
	if group(dst) {
		return e.decided(readSite(TraceDrop, transitMulticast))
	}
	peer, verdict, match := m.Routes.Resolve(src, dst)
	e.Match = match
	held := verdict == RouteLocal && m.holdsAddress(dst)
	refused := martian(src, dst)
	fromLink := !held && linkLocalUnicast(src) && !martianDestination(dst)
	skipUnowned := refused && !held
	steering := m.steerTable.Load()
	// as classify tests it
	alongPath, leaves := false, match.Counted
	if steering.Default() != nil {
		alongPath, leaves = m.takesPath(steering, verdict, match, dst)
	}
	var kept keptAnswers
	if reason, dropped := m.edgeCheck(&kept, m.segmentTable.Load(), raw, nextHeader, src, dst, leaves, skipUnowned); dropped {
		return e.decided(readSite(TraceDrop, reason))
	}
	if skipUnowned && !fromLink {
		return e.decided(readSite(TraceDrop, transitMartian))
	}
	if fromLink {
		return e.decided(readSite(TraceAnswer, transitMartian).answered(answerBeyondScope, TraceNoAnswer))
	}
	site, header := readSite(TraceForward, transitForwarded), []byte(nil)
	// as in classify, no steer claims a refused read
	if refused {
		steering = nil
	}
	if policy, path := m.steerPolicy(steering, src, dst, alongPath); policy != nil {
		e.Policy, e.Path = policy, path
		steered, err := srv6.AppendEncapsulated(nil, raw, policy.Source, policy.Path)
		if err != nil {
			site = readSite(TraceDrop, transitTooBig)
			return e.decided(site)
		}
		header = steered[:len(steered)-len(raw)]
		outer, first, _, _ := addrsOf(steered)
		var firstMatch Match
		if peer, verdict, firstMatch = m.Routes.Resolve(outer, first); firstUnrouted(path, verdict, firstMatch) {
			verdict, match = RouteNone, Match{}
		}
	}
	switch verdict {
	case RouteLocal, RouteNone, RouteHeld:
		switch {
		// as in classify, verdict is the steered one here
		case verdict == RouteLocal && held:
			return e.decided(readSite(TraceDeliver, transitDelivered))
		case verdict == RouteLocal && namesNoHost(dst, match.Bits):
			return e.decided(readSite(TraceDrop, transitLooped))
		}
		return e.decided(readSite(TraceAnswer, unroutedReason(verdict)).answered(m.unreachable(verdict, match, dst), TraceNoAnswer))
	}
	return e.sized(site, raw, header, peer)
}

// sized is e for raw held to the session to peer behind header, the bytes a policy put in front of it, as forwardOne and tooBig hold it
// site is the packet's forward, which a packet past that session's MTU meets as IPv4 without DF cut into fragments, or answered otherwise
func (e Explanation) sized(site traceSite, raw, header []byte, peer *Peer) Explanation {
	e.Next, e.MTU = peer.ID, peer.MTU()
	switch {
	case len(header)+len(raw) <= e.MTU:
	case unfragmentable(raw, raw[0]>>4):
		site = site.answered(answerTooBig, TraceNoAnswer)
		site.reason = transitTooBig
	default:
		// the cut refuses an option list that does not describe itself at the octet at fault, which forwardOptions refuses first in a session's packet
		if _, fault, ok := packet.AppendFragments(nil, header, raw, e.MTU-len(header)); fault != 0 {
			site = site.answered(answerParameter, TraceNoAnswer)
			site.reason = transitInvalid
		} else if !ok {
			site.decision, site.reason = TraceDrop, transitTooBig
		}
	}
	return e.decided(site)
}

// decided is e with the decision site names, as a record of the packet names it
func (e Explanation) decided(site traceSite) Explanation {
	var h traceHold
	r := h.build(&site, 0)
	e.Decision, e.Reason, e.Answer = r.Decision, r.Reason, r.Answer
	return e
}
