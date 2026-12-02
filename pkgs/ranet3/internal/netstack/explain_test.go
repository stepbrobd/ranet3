// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"bytes"
	"net/netip"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/packet"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

// explainCase is one arm of the decision or of the checks, the mesh it runs on, a packet that takes it and what the walk says of it
type explainCase struct {
	name string
	mesh func(t *testing.T) *Mesh
	raw  []byte
	want Explanation
}

// explainNode is a tracedNode, its own default advertised, IPv4 ready and IPv6 not
func explainNode(t *testing.T) *Mesh { n, _ := tracedNode(t); return n.m }

// explainPlain is a transit node with no default
func explainPlain(t *testing.T) *Mesh { return newTransitNode(t, tracedMTU).m }

// explainOff is explainNode with cap.transit off
func explainOff(t *testing.T) *Mesh {
	m := explainNode(t)
	m.SetTransit(false)
	return m
}

// explainLeaf is a tracedLeaf, under an exit's default
func explainLeaf(t *testing.T) *Mesh { m, _ := tracedLeaf(t); return m }

// ownPrefix is a prefix of this node's own in each family, wider than a host, whose base and IPv4 all-ones addresses name no host
var ownPrefix = map[int]netip.Prefix{4: segPrefix("192.0.2.128/25"), 6: segPrefix("3fff:0:0:80::/64")}

// explainOwnPrefix is explainLeaf with ownPrefix this node's own
func explainOwnPrefix(t *testing.T) *Mesh {
	m := explainLeaf(t)
	setOwnPrefix(m)
	return m
}

// setOwnPrefix gives m ownPrefix as entries of its own
func setOwnPrefix(m *Mesh) {
	for _, prefix := range ownPrefix {
		m.Routes.Set(netip.Prefix{}, prefix, Local)
	}
}

// explainBare is an edgeMesh, with no default
func explainBare(t *testing.T) *Mesh { m, _ := edgeMesh(t); return m }

// explainOwnedOnly is explainLeaf opened ownedOnly
func explainOwnedOnly(t *testing.T) *Mesh {
	m := explainLeaf(t)
	m.ownedOnly = true
	return m
}

// explainSegment is the one segment the walk's steered cases are steered through
var explainSegment = segAddr("3fff:1::1")

// steerOwn has m steer what this node's own IPv6 address sends through explainSegment
func steerOwn(t *testing.T, m *Mesh) *Mesh {
	t.Helper()
	steering, err := srv6.NewSteerTable([]srv6.Steer{{From: schema.PrefixFrom(hostPrefix(transitOwn[6])), Via: []schema.Addr{schema.AddrFrom(explainSegment)}}}, schema.MustAddr("3fff:b:0:100::1"))
	if err != nil {
		t.Fatal(err)
	}
	m.SetSteering(steering)
	return m
}

// explainSteered is explainLeaf steering its own IPv6 address through explainSegment, which it routes to a peer other than the destination's
func explainSteered(t *testing.T) *Mesh {
	m := explainLeaf(t)
	segment := (&recordingPeer{}).peer(t, "segment")
	segment.SetMTU(tracedMTU)
	m.Routes.Set(netip.Prefix{}, segPrefix("3fff:1::/64"), segment)
	return steerOwn(t, m)
}

// explainStranded is explainBare steering the same with no route to explainSegment
func explainStranded(t *testing.T) *Mesh { return steerOwn(t, explainBare(t)) }

// pathOwn has m hold cap.exit via's path through explainSegment alone
func pathOwn(t *testing.T, m *Mesh) *Mesh {
	t.Helper()
	steering, err := (*srv6.SteerTable)(nil).WithDefault(segAddr("3fff:b:0:100::1"), []netip.Addr{explainSegment})
	if err != nil {
		t.Fatal(err)
	}
	m.SetSteering(steering)
	return m
}

// explainPath is explainSteered's leaf along cap.exit via's path through explainSegment in place of the steer entry, the segment's /128 routed in place of its /64
func explainPath(t *testing.T) *Mesh {
	m := explainLeaf(t)
	segment := (&recordingPeer{}).peer(t, "segment")
	segment.SetMTU(tracedMTU)
	m.Routes.Set(netip.Prefix{}, netip.PrefixFrom(explainSegment, 128), segment)
	return pathOwn(t, m)
}

// explainPathStranded is explainBare along the same path with no route to explainSegment
func explainPathStranded(t *testing.T) *Mesh { return pathOwn(t, explainBare(t)) }

// explainPathOverDefault is explainLeaf along the same path, the exit's default its only route to explainSegment
func explainPathOverDefault(t *testing.T) *Mesh { return pathOwn(t, explainLeaf(t)) }

// explainPathOverSubnet is explainSteered's leaf along the same path in place of the steer entry, the segment's /64 beside the exit's default,
// and no /128 of the segment
func explainPathOverSubnet(t *testing.T) *Mesh {
	m := explainLeaf(t)
	m.Routes.Set(netip.Prefix{}, segPrefix("3fff:1::/64"), (&recordingPeer{}).peer(t, "subnet"))
	return pathOwn(t, m)
}

func explainedDrop(reason string, match Match) Explanation {
	return Explanation{Decision: TraceDrop, Reason: reason, Match: match}
}

func explainedAnswer(reason, answer string, match Match) Explanation {
	return Explanation{Decision: TraceAnswer, Reason: reason, Answer: answer, Match: match}
}

func heldTo(e Explanation, next string, mtu int) Explanation {
	e.Next, e.MTU = next, mtu
	return e
}

// sessionCases are the arms of decide, in its order
var sessionCases = func() []explainCase {
	far, own := Match{Bits: 32}, Match{Bits: 32}
	far6 := Match{Bits: 128}
	exit := Match{Counted: true, Egress: true}
	looseRoute := []byte{131, 7, 4, 192, 0, 2, 3, 0}
	badChecksum := udpPacket(transitSender[4], transitFar[4], 100, false)
	badChecksum[10] ^= 0xff
	badEgressHeader := withOptions(udpPacket(transitSender[4], transitNowhere[4], 100, false), []byte{7, 7, 4, 0, 0, 0, 0, 0})
	badEgressHeader[10] ^= 0xff
	badOwnChecksum := udpPacket(transitSender[4], transitOwn[4], 100, false)
	badOwnChecksum[10] ^= 0xff
	return []explainCase{
		{"not one IP packet", explainNode, udpPacket(transitSender[4], transitFar[4], 100, false)[:60], explainedDrop("invalid", Match{})},
		{"an IPv6 group", explainNode, udpPacket(transitSender[6], segAddr("ff02::fb"), 100, false), explainedDrop("session_multicast", Match{})},
		{"an IPv4 group", explainNode, udpPacket(transitSender[4], segAddr("224.0.0.251"), 100, false), explainedDrop("session_multicast", Match{})},
		{"the limited broadcast", explainNode, udpPacket(segAddr("0.0.0.0"), segAddr("255.255.255.255"), 100, false), explainedDrop("session_multicast", Match{})},
		{"IPv6 link-local", explainNode, udpPacket(transitSender[6], segAddr("fe80::1"), 100, false), explainedDrop("martian", Match{})},
		{"IPv6 link-local from a link-local source", explainNode, udpPacket(segAddr("fe80::9"), segAddr("fe80::1"), 100, false), explainedDrop("martian", Match{})},
		{"a martian destination", explainNode, udpPacket(transitSender[4], segAddr("127.0.0.1"), 100, false), explainedDrop("martian", Match{})},
		{"a martian source", explainNode, udpPacket(segAddr("::1"), transitFar[6], 100, false), explainedDrop("martian", Match{})},
		{"an IPv4 link-local source", explainNode, udpPacket(segAddr("169.254.0.9"), transitFar[4], 100, false), explainedDrop("martian", Match{})},
		{"an IPv6 link-local source", explainNode, udpPacket(segAddr("fe80::9"), transitFar[6], 100, false), explainedAnswer("martian", "beyond_scope", Match{})},
		{"an IPv4 header failing its checksum", explainNode, badChecksum, explainedDrop("invalid", far)},
		{"this node's own with a bad IPv4 checksum", explainNode, badOwnChecksum, explainedDrop("invalid", own)},
		{"this node's own", explainNode, udpPacket(transitSender[4], transitOwn[4], 100, false), Explanation{Decision: TraceDeliver, Match: own}},
		{"an egress", explainNode, udpPacket(transitSender[4], transitNowhere[4], 100, false), Explanation{Decision: TraceEgress, Match: exit}},
		{"an egress with a source route", explainNode, withOptions(udpPacket(transitSender[4], transitNowhere[4], 100, false), looseRoute), explainedDrop("source_route", exit)},
		{"an egress with malformed options", explainNode, withOptions(udpPacket(transitSender[4], transitNowhere[4], 100, false), []byte{7, 9, 4, 0}), explainedAnswer("invalid", "parameter", exit)},
		{"an egress with malformed options before readiness", func(t *testing.T) *Mesh {
			m := explainNode(t)
			m.SetAdvertisedReady(false, false)
			return m
		}, withOptions(udpPacket(transitSender[4], transitNowhere[4], 100, false), []byte{7, 9, 4, 0}), explainedAnswer("invalid", "parameter", exit)},
		{"an egress with a bad checksum and Record Route", explainNode, badEgressHeader, explainedDrop("invalid", exit)},
		{"an egress with Record Route", explainNode, withOptions(udpPacket(transitSender[4], transitNowhere[4], 100, false), []byte{7, 7, 4, 0, 0, 0, 0, 0}), Explanation{Decision: TraceEgress, Match: exit}},
		{"a family not ready", explainNode, udpPacket(transitSender[6], transitNowhere[6], 100, false), explainedDrop("not_ready", exit)},
		{"an unrouted source", explainNode, udpPacket(transitStranger[4], transitNowhere[4], 100, false), explainedDrop("unrouted_source", exit)},
		{"an overlay address no node announces", explainNode, udpPacket(transitSender[4], transitUnrouted[4], 100, false), explainedAnswer("no_route", "host_unreachable", exit)},
		{"no route", explainPlain, udpPacket(transitSender[6], transitUnrouted[6], 100, false), explainedAnswer("no_route", "no_route", Match{})},
		{"a hold", explainNode, udpPacket(transitSender[4], transitHeldHost[4], 100, false), explainedAnswer("held", "host_unreachable", Match{Bits: 32})},
		{"transit off", explainOff, udpPacket(transitSender[6], transitFar[6], 100, false), explainedAnswer("refused", "prohibited", far6)},
		{"an expired packet", explainNode, withTTL(udpPacket(transitSender[4], transitFar[4], 100, false), 1), explainedAnswer("expired", "expired", far)},
		{"a source route", explainNode, withOptions(udpPacket(transitSender[4], transitFar[4], 100, false), looseRoute), explainedDrop("source_route", far)},
		{"options that do not read", explainNode, withOptions(udpPacket(transitSender[4], transitFar[4], 100, false), []byte{7, 9, 4, 0}), explainedAnswer("invalid", "parameter", far)},
		{"a forward", explainNode, withTTL(udpPacket(transitSender[6], transitFar[6], 100, false), 2), heldTo(Explanation{Decision: TraceForward, Match: far6}, "out", tracedMTU)},
		{"a forward with Record Route", explainNode, withOptions(udpPacket(transitSender[4], transitFar[4], 100, false), []byte{7, 7, 4, 0, 0, 0, 0, 0}), heldTo(Explanation{Decision: TraceForward, Match: far}, "out", tracedMTU)},
		{"a forward cut into fragments", explainNode, udpPacket(transitSender[4], transitFar[4], tracedMTU+100, false), heldTo(Explanation{Decision: TraceForward, Match: far}, "out", tracedMTU)},
		{"IPv4 too big with DF", explainNode, udpPacket(transitSender[4], transitFar[4], tracedMTU+1, true), heldTo(explainedAnswer("too_big", "too_big", far), "out", tracedMTU)},
		{"IPv6 too big", explainNode, udpPacket(transitSender[6], transitFar[6], tracedMTU+1, false), heldTo(explainedAnswer("too_big", "too_big", far6), "out", tracedMTU)},
		{"IPv6 at the session's MTU", explainNode, udpPacket(transitSender[6], transitFar[6], tracedMTU, false), heldTo(Explanation{Decision: TraceForward, Match: far6}, "out", tracedMTU)},
	}
}()

// readCases are the arms of classify, in its order
var readCases = func() []explainCase {
	far4, far6 := Match{Bits: 32}, Match{Bits: 128}
	exit := Match{Counted: true}
	steered := heldTo(Explanation{Decision: TraceForward, Policy: steeredBy, Match: far6}, "segment", tracedMTU)
	steeredTooBig := steered
	steeredTooBig.Decision, steeredTooBig.Reason, steeredTooBig.Answer = TraceAnswer, "too_big", "too_big"
	// an IPv4 read past its session's MTU without DF whose header fails its checksum, which the cut refuses with no octet at fault
	unsound := udpPacket(transitOwn[4], transitFar[4], tracedMTU+100, false)
	unsound[10] ^= 0xff
	return []explainCase{
		{"not one IP packet", explainLeaf, []byte{0x45, 0, 0, 10, 0, 0, 0, 0, 64, 17}, explainedDrop("invalid", Match{})},
		{"a group", explainLeaf, udpPacket(transitOwn[6], segAddr("ff02::1"), 100, false), explainedDrop("multicast", Match{})},
		{"the limited broadcast", explainLeaf, udpPacket(transitOwn[4], segAddr("255.255.255.255"), 100, false), explainedDrop("multicast", Match{})},
		{"a group from a link-local source", explainLeaf, udpPacket(segAddr("fe80::9"), segAddr("ff02::2"), 100, false), explainedDrop("multicast", Match{})},
		{"a forged source", explainLeaf, udpPacket(transitSender[6], transitFar[6], 100, false), explainedDrop("forged", far6)},
		{"a routing header", explainLeaf, withRouting(udpPacket(transitOwn[6], transitFar[6], 100, false), 4), explainedDrop("routing_header", far6)},
		{"this node's SID", explainLeaf, udpPacket(transitOwn[6], edgeOwnSID, 100, false), explainedDrop("sid", exit)},
		{"an unowned source toward a default", explainLeaf, udpPacket(edgeLAN[4], edgeInternet[4], 100, false), explainedDrop("unowned_source", exit)},
		{"an unowned source toward another node", explainLeaf, udpPacket(edgeLAN[4], transitFar[4], 100, false), heldTo(Explanation{Decision: TraceForward, Match: far4}, "peer", tracedMTU)},
		{"an unowned source toward another node, ownedOnly", explainOwnedOnly, udpPacket(edgeLAN[4], transitFar[4], 100, false), explainedDrop("unowned_source", far4)},
		{"a carried packet carrying another", explainLeaf, encapsulated(transitOwn[6], edgeOtherSID, encapsulated(transitOwn[4], transitFar[4], udpPacket(transitOwn[6], transitFar[6], 100, false))), explainedDrop("nested", Match{Bits: 64})},
		{"a routing header from a link-local source", explainLeaf, withRouting(udpPacket(segAddr("fe80::9"), transitFar[6], 100, false), 4), explainedDrop("routing_header", far6)},
		{"a link-local destination", explainLeaf, udpPacket(transitOwn[6], segAddr("fe80::9"), 100, false), explainedDrop("martian", exit)},
		{"a link-local destination from an unowned source, ownedOnly", explainOwnedOnly, udpPacket(edgeLAN[6], segAddr("fe80::9"), 100, false), explainedDrop("martian", exit)},
		{"a link-local source", explainLeaf, udpPacket(segAddr("fe80::9"), transitFar[6], 100, false), explainedAnswer("martian", "beyond_scope", far6)},
		{"an address the tun holds from a link-local source", explainLeaf, udpPacket(segAddr("fe80::9"), edgeHeld[6], 100, false), Explanation{Decision: TraceDeliver, Match: Match{Bits: 128}}},
		{"this node's own", explainLeaf, udpPacket(transitOwn[4], edgeAssigned[4], 100, false), explainedAnswer("looped", "address_unreachable", Match{Bits: 32})},
		{"the base of a prefix of this node's own", explainOwnPrefix, udpPacket(transitOwn[6], ownPrefix[6].Addr(), 100, false), explainedDrop("looped", Match{Bits: 64})},
		{"the all-ones host of a prefix of this node's own", explainOwnPrefix, udpPacket(transitOwn[4], segAddr("192.0.2.255"), 100, false), explainedDrop("looped", Match{Bits: 25})},
		{"an address the tun holds", explainLeaf, udpPacket(transitOwn[6], edgeHeld[6], 100, false), Explanation{Decision: TraceDeliver, Match: Match{Bits: 128}}},
		{"a hold", explainLeaf, udpPacket(transitOwn[4], transitHeldHost[4], 100, false), explainedAnswer("held", "host_unreachable", Match{Bits: 32})},
		{"no route", explainBare, udpPacket(transitOwn[6], transitUnrouted[6], 100, false), explainedAnswer("no_route", "no_route", Match{})},
		{"a forward", explainLeaf, udpPacket(transitOwn[4], transitFar[4], 100, false), heldTo(Explanation{Decision: TraceForward, Match: far4}, "peer", tracedMTU)},
		{"a forward cut into fragments", explainLeaf, udpPacket(transitOwn[4], transitFar[4], tracedMTU+100, false), heldTo(Explanation{Decision: TraceForward, Match: far4}, "peer", tracedMTU)},
		{"a cut refused at its options", explainLeaf, withOptions(udpPacket(transitOwn[4], transitFar[4], tracedMTU+100, false), []byte{7, 9, 4, 0}), heldTo(explainedAnswer("invalid", "parameter", far4), "peer", tracedMTU)},
		{"a cut refused with no fault", explainLeaf, unsound, heldTo(explainedDrop("too_big", far4), "peer", tracedMTU)},
		{"IPv4 too big with DF", explainLeaf, udpPacket(transitOwn[4], transitFar[4], tracedMTU+1, true), heldTo(explainedAnswer("too_big", "too_big", far4), "peer", tracedMTU)},
		{"IPv6 too big", explainLeaf, udpPacket(transitOwn[6], transitFar[6], tracedMTU+1, false), heldTo(explainedAnswer("too_big", "too_big", far6), "peer", tracedMTU)},
		{"a steer", explainSteered, udpPacket(transitOwn[6], transitFar[6], 100, false), steered},
		{"a steer past the session's MTU", explainSteered, udpPacket(transitOwn[6], transitFar[6], tracedMTU-srv6.Overhead(1)+1, false), steeredTooBig},
		{"a steer the encapsulation refuses", explainSteered, udpPacket(transitOwn[6], transitFar[6], 65535, false), Explanation{Decision: TraceDrop, Reason: "too_big", Policy: steeredBy, Match: far6}},
		{"a steer with no route to its segment", explainStranded, udpPacket(transitOwn[6], transitFar[6], 100, false), Explanation{Decision: TraceAnswer, Reason: "no_route", Answer: "no_route", Policy: steeredBy, Match: far6}},
		{"a steer with no route to its segment, to an address the tun holds", func(t *testing.T) *Mesh { m := explainStranded(t); holdOwn(m); return m }, udpPacket(transitOwn[6], edgeHeld[6], 100, false), Explanation{Decision: TraceAnswer, Reason: "no_route", Answer: "no_route", Policy: steeredBy, Match: Match{Bits: 128}}},
		{"along the exit path", explainPath, udpPacket(transitOwn[6], edgeInternet[6], 100, false), heldTo(Explanation{Decision: TraceForward, Policy: pathBy, Path: true, Match: exit}, "segment", tracedMTU)},
		{"along the exit path with no route to its segment", explainPathStranded, udpPacket(transitOwn[6], edgeInternet[6], 100, false), Explanation{Decision: TraceAnswer, Reason: "no_route", Answer: "no_route", Policy: pathBy, Path: true}},
		{"along the exit path with only an exit's default to its segment", explainPathOverDefault, udpPacket(transitOwn[6], edgeInternet[6], 100, false), Explanation{Decision: TraceAnswer, Reason: "no_route", Answer: "no_route", Policy: pathBy, Path: true, Match: exit}},
		{"along the exit path with only another node's subnet to its segment", explainPathOverSubnet, udpPacket(transitOwn[6], edgeInternet[6], 100, false), Explanation{Decision: TraceAnswer, Reason: "no_route", Answer: "no_route", Policy: pathBy, Path: true, Match: exit}},
		{"an unowned source along the exit path", explainPathStranded, udpPacket(edgeLAN[6], edgeInternet[6], 100, false), explainedDrop("unowned_source", Match{})},
	}
}()

// each arm of decide is explained with its decision, reason, answer, the session it is held to and the table's match
func TestExplainNamesEachArmOfTheDecision(t *testing.T) {
	for _, c := range sessionCases {
		t.Run(c.name, func(t *testing.T) {
			if got := c.mesh(t).Explain(bytes.Clone(c.raw)); got != c.want {
				t.Errorf("got %+v, want %+v", got, c.want)
			}
		})
	}
}

// steeredBy stands in a read case's want for the policy of the steering table its mesh holds, which steers the case's packet
// and pathBy for that table's cap.exit via path
var steeredBy, pathBy = &srv6.Policy{}, &srv6.Policy{}

// each arm of classify is explained with its decision, reason, answer, the session it is held to and the table's match
// and a steered read with the steering table's policy for its addresses, which names its first segment and the bytes it puts in front
func TestExplainReadNamesEachArmOfTheChecks(t *testing.T) {
	for _, c := range readCases {
		t.Run(c.name, func(t *testing.T) {
			m := c.mesh(t)
			got := m.ExplainRead(bytes.Clone(c.raw))
			var policy *srv6.Policy
			switch c.want.Policy {
			case steeredBy:
				src, dst, _ := packet.Addrs(c.raw)
				policy = m.Steering().Lookup(src, dst)
			case pathBy:
				policy = m.Steering().Default()
			}
			if got.Policy != policy || policy != nil && (policy.Path[0] != explainSegment || policy.Overhead() != srv6.Overhead(1)) {
				t.Errorf("steered by %v, want %v through %s", got.Policy, policy, explainSegment)
			}
			if got.Policy = c.want.Policy; got != c.want {
				t.Errorf("got %+v, want %+v", got, c.want)
			}
		})
	}
}

// the segments ExplainSegment's cases are addressed to: an End, an End.DT46 delivering to the mesh, and one delivering to egress what transitSender alone sends
var explainEnd, explainDT46, explainEgress = segAddr("3fff:5::10"), transitSID, segAddr("3fff:5::20")

// explainListed is an address outside the overlay that the egress segment's allow list holds
var explainListed = segAddr("2001:db8:77::7")

// explainAllow admits the ordinary sender and one address outside overlay
var explainAllow = []schema.Prefix{schema.PrefixFrom(hostPrefix(transitSender[6])), schema.PrefixFrom(hostPrefix(explainListed))}

// explainSegments is a tracedNode holding those three segments with the given allow list and overlay, ready to egress either family through them
// an empty overlay installs no segments, since a SID requires an IPv6 overlay to admit outer sources
func explainSegments(t testing.TB, allow, overlay []schema.Prefix) (*transitNode, *TraceFeed) {
	t.Helper()
	n, feed := tracedNode(t)
	n.m.SetOverlay(overlay)
	n.m.SetEgressReady(true, true)
	if len(overlay) == 0 {
		return n, feed
	}
	table, err := srv6.NewLocalTable([]srv6.Segment{
		{SID: schema.AddrFrom(explainEnd), Behavior: srv6.BehaviorEnd},
		{SID: schema.AddrFrom(explainDT46), Behavior: srv6.BehaviorEndDT46},
		{SID: schema.AddrFrom(explainEgress), Behavior: srv6.BehaviorEndDT46, Deliver: srv6.DeliverEgress, Allow: allow},
	}, overlay)
	if err != nil {
		t.Fatal(err)
	}
	n.m.SetSegments(table)
	return n, feed
}

// segmentCase is a source of a packet to the segment of explainSegments at sid, whether the overlay and the allow list admit it, and what ExplainSegment says of it
type segmentCase struct {
	name             string
	src, sid         netip.Addr
	overlay, allowed bool
	want             Explanation
}

// segmentCases are a source for each answer a segment gives, the overlay asked first
var segmentCases = func() []segmentCase {
	refused := Explanation{Decision: TraceDrop, Reason: "refused"}
	return []segmentCase{
		{"End from the overlay", transitSender[6], explainEnd, true, false, Explanation{}},
		{"End from outside the overlay", transitStranger[6], explainEnd, false, false, refused},
		{"End.DT46 to the mesh from the overlay", transitFar[6], explainDT46, true, false, Explanation{}},
		{"End.DT46 to the mesh from outside the overlay", transitStranger[6], explainDT46, false, false, refused},
		{"egress from its allow list", transitSender[6], explainEgress, true, true, Explanation{}},
		{"egress from the overlay outside its allow list", transitFar[6], explainEgress, true, false, refused},
		{"egress from outside the overlay", transitStranger[6], explainEgress, false, false, refused},
		{"egress from its allow list outside the overlay", explainListed, explainEgress, false, false, refused},
	}
}()

// each segment admits the overlay's sources, and an egress segment those of its allow list among them alone
// and a refusal is named as the segment's drop
func TestExplainSegmentNamesWhatTheSegmentAsks(t *testing.T) {
	for _, c := range segmentCases {
		t.Run(c.name, func(t *testing.T) {
			n, _ := explainSegments(t, explainAllow, transitOverlay)
			admission, got, ok := n.m.ExplainSegment(c.src, c.sid)
			if !ok || admission.Segment.SID.Addr != c.sid || admission.Overlay != c.overlay || admission.Allowed != c.allowed {
				t.Errorf("the segment at %s answers %+v, %v", c.sid, admission, ok)
			}
			if got != c.want {
				t.Errorf("got %+v, want %+v", got, c.want)
			}
		})
	}
	n, _ := explainSegments(t, explainAllow, transitOverlay)
	if admission, _, ok := n.m.ExplainSegment(transitSender[6], transitFar[6]); ok {
		t.Errorf("an address no segment is at answers %+v", admission)
	}
}

// explainCases are the cases of a walk and the walk, which spends nothing
var explainCases = []struct {
	explain func(*Mesh, []byte) Explanation
	cases   []explainCase
}{{(*Mesh).Explain, sessionCases}, {(*Mesh).ExplainRead, readCases}}

// the walk spends no ICMP token, moves no counter, the answers sent among them, writes nothing to the tun, records nothing and leaves the packet as it was
// over more of each case than one source's bucket holds, and the segment's step does the same over each of its cases
func TestExplainSpendsAndChangesNothing(t *testing.T) {
	for _, set := range explainCases {
		for _, c := range set.cases {
			t.Run(c.name, func(t *testing.T) {
				m := c.mesh(t)
				feed := openTrace(t, m, TraceFilter{}, 0, control.TraceRateMax)
				raw := bytes.Clone(c.raw)
				for range icmpSourceBurst + 1 {
					set.explain(m, raw)
				}
				if !bytes.Equal(raw, c.raw) {
					t.Errorf("the walk rewrote the packet to %x", raw)
				}
				spentNothing(t, m, feed)
			})
		}
	}
	for _, c := range segmentCases {
		t.Run(c.name, func(t *testing.T) {
			n, feed := explainSegments(t, explainAllow, transitOverlay)
			for range icmpSourceBurst + 1 {
				n.m.ExplainSegment(c.src, c.sid)
			}
			spentNothing(t, n.m, feed)
		})
	}
}

// spentNothing fails t where m counted, withheld or sent an answer, clamped, wrote to its tun or recorded on feed
func spentNothing(t *testing.T, m *Mesh, feed *TraceFeed) {
	t.Helper()
	if got := m.TransitCounters(); got != (TransitCounters{}) {
		t.Errorf("the walk counted %+v", got)
	}
	if got := m.SegmentCounters(); got != (SegmentCounters{}) {
		t.Errorf("the walk counted %+v", got)
	}
	if bySource, byNode := m.ICMPWithheld(); bySource+byNode != 0 || m.TooBigAnswered() != 0 || m.MSSClamped() != 0 {
		t.Errorf("the walk withheld %d and %d answers, answered %d about a size and clamped %d", bySource, byNode, m.TooBigAnswered(), m.MSSClamped())
	}
	if records := queued(feed); len(records) != 0 {
		t.Errorf("the walk was traced as %+v", records)
	}
	if dev, ok := m.dev.(*scriptedDevice); ok {
		if writes := tunWrites(&dev.recordingDevice); len(writes) != 0 {
			t.Errorf("the walk wrote %d batches to the tun", len(writes))
		}
	}
}

// a read from an IPv6 link-local source to an address the tun holds that a steer claims goes back into the tun, never inside the steer's outer packet onto a session
func TestTunReadFromALinkLocalSourceToAHeldAddressIsWrittenBackWhereASteerClaimsIt(t *testing.T) {
	m := explainLeaf(t)
	m.Routes.Set(netip.Prefix{}, segPrefix("3fff:1::/64"), (&recordingPeer{}).peer(t, "segment"))
	linkLocal := segAddr("fe80::9")
	steering, err := srv6.NewSteerTable([]srv6.Steer{{From: schema.PrefixFrom(hostPrefix(linkLocal)), Via: []schema.Addr{schema.AddrFrom(explainSegment)}}}, schema.MustAddr("3fff:b:0:100::1"))
	if err != nil {
		t.Fatal(err)
	}
	m.SetSteering(steering)
	holdOwn(m)
	if got := fateOf(m, udpPacket(linkLocal, edgeHeld[6], 100, false)); got != (readFate{counted: TransitCounters{Delivered: 1}}) {
		t.Errorf("the read went to %q and counted %+v, want it written back", got.to, got.counted)
	}
}

// a read to an address the tun holds steered to a segment with no route is answered no_route by classify, not written back, since verdict there is the steered one
func TestTunReadToAHeldAddressSteeredToNoRouteIsNotWrittenBack(t *testing.T) {
	m := explainStranded(t)
	holdOwn(m)
	if got := fateOf(m, udpPacket(transitOwn[6], edgeHeld[6], 100, false)); got != (readFate{counted: TransitCounters{NoRoute: 1}}) {
		t.Errorf("the read went to %q and counted %+v, want no peer and no route", got.to, got.counted)
	}
}
