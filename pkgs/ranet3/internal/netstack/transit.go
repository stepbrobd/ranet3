// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"cmp"
	"encoding/binary"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/esp"
	"ranet3.com/pkgs/ranet3/internal/packet"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

// transitReason names the decision's outcome for one packet, or an answer it sent about one
type transitReason uint8

const (
	// transitForwarded counts packets handed to the next peer's send, one cut into fragments once
	transitForwarded transitReason = iota
	// transitDelivered counts packets written to the tun, for this node's own destinations, and those handed to the exit through a prefix cap.egress advertises that counts as a default
	// and the reads off the tun written back into it to an address the tun holds
	transitDelivered
	transitExpired
	transitNoRoute
	// transitHeld counts packets inside a prefix held unreachable, RFC 8966 section 3.5.4
	transitHeld
	// transitRefused counts packets for another node while cap.transit is off
	transitRefused
	// transitInvalid counts a frame holding no whole IP packet, a read off the tun that is not exactly one, an IPv4 header failing RFC 1812 section 5.2.2's checks, IPv4 options RFC 791 cannot read
	// and a read off the tun whose extension headers srv6.WalkEdge cannot finish, or the header of whose carried packet cannot be read
	transitInvalid
	// transitMartian counts mapped sources before nativeGroup and other sources or destinations no router forwards after it, IPv6 link-local ones among them
	// reads off the tun from or to an address no router forwards that the tun does not hold, and next segments End would send on that are a group or that no router forwards
	transitMartian
	// transitSourceRoute counts IPv4 packets carrying a loose or strict source route
	transitSourceRoute
	// transitUnroutedSource counts packets that would egress through an entry counting as a default from a source the mesh routes no reply to
	transitUnroutedSource
	// transitNotReady counts packets that would egress through a prefix cap.egress advertises while their family's translation is not ready
	transitNotReady
	// transitTooBig counts packets larger than the session to their next hop, answered or past cutting
	transitTooBig
	// transitSessionMulticast counts packets from non-mapped sources to a multicast destination or the limited broadcast, an egress segment's inner packets among them, which the mesh routes none of and hands neither to the tun nor to the exit
	transitSessionMulticast
	// transitMulticast counts reads off the tun to a multicast destination or the limited broadcast, which the mesh routes none of
	transitMulticast
	// transitForged counts reads off the tun from a source the mesh routes to another node or holds through an entry that does not count as a default, or one inside the overlay this node does not own
	transitForged
	// transitRoutingHeader counts reads off the tun carrying a routing header of a type the mesh's edge refuses
	transitRoutingHeader
	// transitOwnSID counts reads off the tun to a SID of this node's, which acts only on what a session delivers
	transitOwnSID
	// transitUnownedSource counts reads off the tun from a source this node does not own through an entry counting as a default, or along cap.exit via's path toward no entry, which would leave the mesh through an exit
	// and under the mesh's ownedOnly toward every destination, but for a read classify drops or answers as one no router forwards, whose carried packet still meets the check
	transitUnownedSource
	// transitNested counts IPv6 reads off the tun whose carried packet carries another, past the one level the checks open
	transitNested
	// transitLooped counts reads off the tun to a destination of this node's own that the tun does not hold, which the mesh could only hand back to the host
	transitLooped
	transitAnswered
	// transitUnsent counts the answers due that no way back carries
	transitUnsent
	transitReasonCount
)

// transitReasonNames name each reason in the drop report, its event and a trace record, each drop from transitExpired to transitLooped as control.TransitDropReasons labels it
var transitReasonNames = func() (names [transitReasonCount]string) {
	names[transitForwarded], names[transitDelivered], names[transitAnswered], names[transitUnsent] = "forwarded", "delivered", "answered", "unsent"
	for i, reason := range control.TransitDropReasons {
		names[transitExpired+transitReason(i)] = reason.Label
	}
	return names
}()

// the drops run from transitExpired to transitLooped in control.TransitDropReasons' order, so the two lists are one length
var _ [len(control.TransitDropReasons)]struct{} = [transitLooped - transitExpired + 1]struct{}{}

// transitState is the decision's state, embedded in Mesh
type transitState struct {
	// transitOn is cap.transit, set once at start since a reload changing it is refused
	transitOn atomic.Bool
	// overlay is the overlay, which a reload may move, nil on a node that writes none
	overlay atomic.Pointer[[]schema.Prefix]
	// tunAddresses are the addresses the tun holds, which a reload may move, nil for none
	tunAddresses atomic.Pointer[[]netip.Addr]
	// transitCounts counts each reason since startup
	transitCounts [transitReasonCount]atomic.Uint64
	// transitReport spaces the drop reports, its next claimed by the one report of each interval
	transitReport reportedCount

	// forwardFree holds the batches a session's delivery fills with the packets it forwards
	forwardFree chan *outboundBatch
	// submitMu orders a forward batch's submission against Close closing the job queue
	// closing is set under it once nothing more may be submitted
	submitMu sync.RWMutex
	closing  bool
}

// SetTransit sets whether this node forwards packets between sessions, cap.transit
// with it off a packet for another node is answered administratively prohibited, but for one an End.DT46 of this node delivers to the mesh
func (m *Mesh) SetTransit(on bool) { m.transitOn.Store(on) }

// SetOverlay sets the overlay as written, the mesh's own address space, nil for none
// an IPv4 packet no route reaches inside it is answered host unreachable, since other hosts of the overlay may be reachable
// and every entry of the table is flagged again for whether it counts as a default with it
// calls never overlap, the client making them from New and then under reloadMu
// two at once could leave one call's overlay in place with the other's flags on the table's entries
func (m *Mesh) SetOverlay(overlay []schema.Prefix) {
	// in place before the table's generation moves, so no source's answer is kept under the new generation from the old overlay
	if overlay == nil {
		m.overlay.Store(nil)
	} else {
		m.overlay.Store(&overlay)
	}
	m.Routes.SetOverlay(overlay)
}

// SetTunAddresses sets the addresses the tun holds, none for nil, the ones cap.table assigns, which the reconciler's next pass puts on the tun
// a read the table answers as this node's own goes back into the tun where the set holds its destination, for the host's kernel to take as its own
// any other such read is dropped, since the mesh could only hand it back to the host
func (m *Mesh) SetTunAddresses(addresses []netip.Addr) {
	m.tunAddresses.Store(&addresses)
}

// holdsAddress reports whether the tun holds address
func (m *Mesh) holdsAddress(address netip.Addr) bool {
	held := m.tunAddresses.Load()
	return held != nil && slices.Contains(*held, address)
}

// SetEgressPrefixes sets the prefixes cap.egress advertises, which flags this node's own entries for them
// a packet egressing through one that counts as a default waits on the readiness SetAdvertisedReady gives its family
func (m *Mesh) SetEgressPrefixes(advertised []netip.Prefix) { m.Routes.SetEgress(advertised) }

// inOverlay reports whether address lies inside the overlay
func (m *Mesh) inOverlay(address netip.Addr) bool {
	overlay := m.overlay.Load()
	if overlay == nil {
		return false
	}
	for _, prefix := range *overlay {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

// TransitCounters counts the forwarding decision's outcomes since startup, those of the checks of a read off the tun, and an egress segment's drops of an inner packet from a mapped source or to a multicast destination or the limited broadcast that its allow list let through, but a Not-ECT one that arrived under an outer CE
type TransitCounters struct {
	// Forwarded counts the packets the decision handed to the next peer's send, one cut into fragments once
	// Delivered the ones written to the tun or handed to the exit, and the reads off the tun written back into it to an address the tun holds
	Forwarded, Delivered uint64
	// Expired, NoRoute, Held, Refused, Invalid, Martian, SourceRoute, UnroutedSource, NotReady, TooBig and SessionMulticast count the packets a session delivered that were dropped, by reason
	// SessionMulticast those from non-mapped sources to a multicast destination or the limited broadcast, an egress segment's inner packets among them
	// NoRoute, Held, Invalid and TooBig count the reads off the tun dropped for them as well
	Expired, NoRoute, Held, Refused, Invalid, Martian, SourceRoute, UnroutedSource, NotReady, TooBig, SessionMulticast uint64
	// Multicast, Forged, RoutingHeader, SID, UnownedSource, Nested and Looped count the reads off the tun that were dropped, by reason, Multicast those to a multicast destination or the limited broadcast
	// and Looped those to a destination of this node's own that the tun does not hold
	Multicast, Forged, RoutingHeader, SID, UnownedSource, Nested, Looped uint64
	// Answered, Unanswered and Unsent count the ICMP errors about dropped packets and reads, about an egress segment's inner packets of a family not ready and about the packets the userspace exit answers itself
	// Answered counts the errors sent, and Unanswered the errors this node does not send for want of an address it may send them from
	// one with no address of its family to come from, counted before the rules that keep an error from answering a packet and before the rate limits
	// Unsent counts the answers due that no way back carries
	Answered, Unanswered, Unsent uint64
}

func (m *Mesh) TransitCounters() TransitCounters {
	count := func(reason transitReason) uint64 { return m.transitCounts[reason].Load() }
	return TransitCounters{
		Forwarded:        count(transitForwarded),
		Delivered:        count(transitDelivered),
		Expired:          count(transitExpired),
		NoRoute:          count(transitNoRoute),
		Held:             count(transitHeld),
		Refused:          count(transitRefused),
		Invalid:          count(transitInvalid),
		Martian:          count(transitMartian),
		SourceRoute:      count(transitSourceRoute),
		UnroutedSource:   count(transitUnroutedSource),
		NotReady:         count(transitNotReady),
		TooBig:           count(transitTooBig),
		SessionMulticast: count(transitSessionMulticast),
		Multicast:        count(transitMulticast),
		Forged:           count(transitForged),
		RoutingHeader:    count(transitRoutingHeader),
		SID:              count(transitOwnSID),
		UnownedSource:    count(transitUnownedSource),
		Nested:           count(transitNested),
		Looped:           count(transitLooped),
		Answered:         count(transitAnswered),
		Unanswered:       m.unanswered.Load(),
		Unsent:           count(transitUnsent),
	}
}

// transitTally is one batch's counts, added to the mesh's once the batch is decided
// so the emitters of several sessions share no counter per packet
type transitTally struct {
	counts [transitReasonCount]uint32
	// nonzero is any count taken, so addTally passes over a batch with none, as most reads off the tun are
	nonzero bool
}

// add is the only way a count is taken, so nonzero misses none
func (t *transitTally) add(reason transitReason) {
	t.counts[reason]++
	t.nonzero = true
}

func (m *Mesh) addTally(tally *transitTally) {
	if !tally.nonzero {
		return
	}
	for reason, n := range tally.counts {
		if n != 0 {
			m.transitCounts[reason].Add(uint64(n))
		}
	}
}

// dropTransit counts a packet from src to dst dropped for reason in tally, and reports it
func (m *Mesh) dropTransit(tally *transitTally, reason transitReason, src, dst netip.Addr) {
	tally.add(reason)
	m.reportTransitDrop(reason, src, dst)
}

// reportTransitDrop writes a line and records netstack.transit.dropped for a packet from src to dst dropped for reason
// at most once a reportInterval, the counters keeping the exact count
func (m *Mesh) reportTransitDrop(reason transitReason, src, dst netip.Addr) {
	if !m.transitReport.claim(int64(time.Since(m.segmentsStarted)), m.transitReport.next.Load()) {
		return
	}
	name := transitReasonNames[reason]
	slog.Warn("netstack transit dropped a packet", "interface", m.Name, "reason", name, "src", src, "dst", dst)
	if m.events != nil {
		m.events("netstack.transit.dropped", "", slog.String("reason", name), slog.String("src", src.String()), slog.String("dst", dst.String()))
	}
}

// group is a multicast destination or the limited broadcast, none of which the mesh routes, RFC 4291 section 2.7 and RFC 1812 section 5.3.5.1
// a session's packet to one reaches no tun, since the mesh links a host to every node of every organization, and the host's responders would take it from any of them
func group(destination netip.Addr) bool {
	return destination.IsMulticast() || destination == packet.LimitedBroadcast
}

// nativeGroup is a group the decision drops whatever the table holds and whatever the source, never an IPv4-mapped one, which the decision counts a martian
func nativeGroup(destination netip.Addr) bool {
	return group(destination) && !mappedAddress(destination)
}

// linkLocalUnicast is an IPv6 address inside fe80::/10, which an IPv4-mapped address never is
// RFC 4291 section 2.5.6 has a router forward no packet from or to one to another link, and each session is a link of its own, the tun another
func linkLocalUnicast(address netip.Addr) bool {
	return address.Is6() && !address.Is4In6() && address.IsLinkLocalUnicast()
}

// mappedAddress is the IPv4-mapped IPv6 form of RFC 4291 section 2.5.5.2, which RFC 6890 section 2.2.3 admits as neither source nor destination
func mappedAddress(address netip.Addr) bool {
	return address.Is4In6()
}

// mappedAddressBytes tests the same form in an IPv6 address's first 12 octets, without building an address or copying its bytes
// the caller supplies at least 12 octets, and an IPv4 packet's source is not this form
func mappedAddressBytes(address []byte) bool {
	return binary.LittleEndian.Uint64(address[:8]) == 0 && binary.LittleEndian.Uint32(address[8:12]) == 0xffff0000
}

// metadata destinations are host-local services that a mesh packet must not reach through an exit
var metadataDestinations = [2]netip.Addr{
	netip.MustParseAddr("fd00:ec2::254"),
	netip.MustParseAddr("fd20:ce::254"),
}

// martianDestination also refuses IPv4-mapped addresses and host-local IPv6 metadata services
func martianDestination(destination netip.Addr) bool {
	return packet.InvalidDestination(destination) || mappedAddress(destination) ||
		destination == metadataDestinations[0] || destination == metadataDestinations[1]
}

func addressesOf(raw []byte, version byte) (netip.Addr, netip.Addr) {
	if version == 4 {
		return netip.AddrFrom4([4]byte(raw[12:16])), netip.AddrFrom4([4]byte(raw[16:20]))
	}
	return netip.AddrFrom16([16]byte(raw[8:24])), netip.AddrFrom16([16]byte(raw[24:40]))
}

func hopLimit(raw []byte, version byte) byte {
	if version == 4 {
		return raw[8]
	}
	return raw[7]
}

// payloadLengthInIPv6 is the octet of the IPv6 header's Payload Length, RFC 8200 section 3
const payloadLengthInIPv6 = 4

// lengthAnswered reports raw, a frame packet.Payload found no packet in, as an IPv6 header whose Payload Length does not describe the octets behind it
// from a source and to a destination the decision answers a packet of, neither a group nor a martian
func lengthAnswered(raw []byte) bool {
	if len(raw) < 40 || raw[0]>>4 != 6 {
		return false
	}
	src, dst := addressesOf(raw, 6)
	return !nativeGroup(dst) && !martian(src, dst)
}

// hasOptions reports an IPv4 header longer than its fixed 20 bytes, the one kind ForwardOptions has work for
// it inlines, so a packet without options pays one comparison and no clock read
func hasOptions(raw []byte) bool { return raw[0]&0x0f > 5 }

// ownOverlaySource reports a host address this node owns that cannot arrive on a session for forwarding to a peer
func (m *Mesh) ownOverlaySource(src, dst netip.Addr) bool {
	if !m.inOverlay(src) {
		return false
	}
	_, verdict, match := m.replyRoute(src, dst)
	return verdict == RouteLocal && !match.Counted && match.Bits == src.BitLen()
}

// decide runs the forwarding decision over frames, in the order they came, each a packet a session delivered that no segment of this node took or an inner packet an End.DT46 delivering to the mesh took out of its outer header
// granted marks the inner packets, which go on whatever cap.transit says, nil where there are none
// from is the peer of the session they came through, nil for frames of no session, and hold covers their storage as DeliverInboundBatch's does
// it returns the frames for the tun in the order they came, filtered in place, and hands egress the ones through a prefix cap.egress advertises that counts as a default
// the frame, mapped-source, group and martian checks run first, then the table, RFC 1812 section 5.2.2's header check and the checks past it, for IPv6 as for IPv4
// a link-scoped destination is one of the martians
// each check comes before any answer, so a malformed packet draws none but the Payload Length answer of the first
func (m *Mesh) decide(frames [][]byte, granted []bool, from *Peer, hold Hold) [][]byte {
	trace := m.tracer.Load()
	transit := m.transitOn.Load()
	var tally transitTally
	var egressed [][]byte
	defer func() {
		egressed = m.readyEgress(egressed, true, func(raw []byte) {
			tally.counts[transitDelivered]--
			src, dst := addressesOf(raw, raw[0]>>4)
			m.dropTransit(&tally, transitNotReady, src, dst)
			if trace != nil {
				trace.session(from, TraceDrop, transitNotReady, raw)
			}
		})
		m.addTally(&tally)
		m.egress(egressed, hold)
	}()
	out := frames[:0]
	var b *outboundBatch
	var egress egressCheck
	var held traceHold
	// drawn keeps the draw and fate of the answer a traced forward drew, which its record reads
	var drawn answerDraw
	for i, frame := range frames {
		// trimmed to the length its header declares, so what follows the packet in its frame is neither forwarded nor quoted
		raw, version := packet.Payload(frame[TUNHeadroom:])
		if version == 0 {
			// RFC 1812 section 5.2.2 has a router answer a truncated IPv4 packet with a parameter problem, which ip_rcv_core does not
			m.dropTransit(&tally, transitInvalid, netip.Addr{}, netip.Addr{})
			// an IPv6 packet whose Payload Length does not describe its octets is answered with code 0 at that field, RFC 4443 section 3.4
			if offending := frame[TUNHeadroom:]; lengthAnswered(offending) {
				if trace != nil {
					trace.answered(m, from, transitInvalid, answerParameter, payloadLengthInIPv6, offending, 6)
				} else {
					m.answer(offending, 6, answerParameter, payloadLengthInIPv6)
				}
				continue
			}
			if trace != nil {
				trace.session(from, TraceDrop, transitInvalid, frame[TUNHeadroom:])
			}
			continue
		}
		frame = frame[:TUNHeadroom+len(raw)]
		src, dst := addressesOf(raw, version)
		if mappedAddress(src) {
			// counters and trace keep every refusal, but reporting needs no clock read for each mapped packet in a batch
			if tally.counts[transitMartian] == 0 {
				m.reportTransitDrop(transitMartian, src, dst)
			}
			tally.add(transitMartian)
			if trace != nil {
				trace.session(from, TraceDrop, transitMartian, raw)
			}
			continue
		}
		// before the source checks, so a group is answered for no source
		if nativeGroup(dst) {
			m.dropTransit(&tally, transitSessionMulticast, src, dst)
			if trace != nil {
				trace.session(from, TraceDrop, transitSessionMulticast, raw)
			}
			continue
		}
		if invalid := martianDestination(dst); packet.InvalidSource(src) || invalid {
			m.dropTransit(&tally, transitMartian, src, dst)
			// RFC 4443 section 3.1 code 2, on the session it came from, the one link its source can be on
			// RFC 3927 section 7 has no answer for an IPv4 link-local source, and an End.DT46's inner packet has no arrival zone to answer it in, since its outer packet came on a session from a peer that need not be on its source's link
			if linkLocalUnicast(src) && !invalid && (granted == nil || !granted[i]) {
				if trace != nil {
					trace.beyondScope(m, from, raw)
				} else {
					m.answerBeyondScope(raw, from, (*Mesh).takeICMPToken)
				}
				continue
			}
			if trace != nil {
				trace.session(from, TraceDrop, transitMartian, raw)
			}
			continue
		}
		peer, verdict, match := m.Routes.Resolve(src, dst)
		// an overlay address no node announces reaches an entry counting as a default, which would egress it
		if verdict == RouteLocal && match.Counted && m.inOverlay(dst) {
			verdict = RouteNone
		}
		// a local header must pass before TUN GRO can replace its bad checksum
		if version == 4 && !packet.HeaderValid(raw) {
			m.dropTransit(&tally, transitInvalid, src, dst)
			if trace != nil {
				trace.session(from, TraceDrop, transitInvalid, raw)
			}
			continue
		}
		if verdict == RoutePeer && m.ownOverlaySource(src, dst) {
			m.dropTransit(&tally, transitMartian, src, dst)
			if trace != nil {
				trace.session(from, TraceDrop, transitMartian, raw)
			}
			continue
		}
		switch verdict {
		case RouteLocal:
			if match.Counted && match.Egress && version == 4 && hasOptions(raw) {
				if reason, pointer, ok := m.judgeOptions(raw); !ok {
					m.dropTransit(&tally, reason, src, dst)
					if reason == transitInvalid {
						if trace != nil {
							trace.answered(m, from, reason, answerParameter, pointer, raw, version)
						} else {
							m.answer(raw, version, answerParameter, pointer)
						}
					} else if trace != nil {
						trace.session(from, TraceDrop, reason, raw)
					}
					continue
				}
			}
			// egress through an entry counting as a default leaves only from a source the mesh routes
			// and through a prefix cap.egress advertises only while its family's translation is ready
			if match.Counted {
				if reason, ok := m.egresses(&egress, src, dst, version, match); !ok {
					m.dropTransit(&tally, reason, src, dst)
					if trace != nil {
						trace.session(from, TraceDrop, reason, raw)
					}
					continue
				}
			}
			// a counted announcement of cap.route has no translator behind it, so only cap.egress's are handed to egress
			if match.Counted && match.Egress {
				if trace != nil {
					trace.session(from, TraceEgress, transitDelivered, raw)
				}
				if egressed == nil {
					egressed = make([][]byte, 0, len(frames)-i)
				}
				egressed = append(egressed, frame)
				tally.add(transitDelivered)
				continue
			}
			if trace != nil {
				trace.session(from, TraceDeliver, transitDelivered, raw)
			}
			out = append(out, frame)
			tally.add(transitDelivered)
			continue
		case RouteNone, RouteHeld:
			reason := unroutedReason(verdict)
			m.dropTransit(&tally, reason, src, dst)
			if kind := m.unreachable(verdict, match, dst); trace != nil {
				trace.answered(m, from, reason, kind, 0, raw, version)
			} else {
				m.answer(raw, version, kind, 0)
			}
			continue
		}
		if !transit && (granted == nil || !granted[i]) {
			m.dropTransit(&tally, transitRefused, src, dst)
			if trace != nil {
				trace.answered(m, from, transitRefused, answerProhibited, 0, raw, version)
			} else {
				m.answer(raw, version, answerProhibited, 0)
			}
			continue
		}
		// RFC 8200 section 3 and RFC 1812 section 5.3.1, before the size, so an expired packet is answered as expired
		if hopLimit(raw, version) <= 1 {
			m.dropTransit(&tally, transitExpired, src, dst)
			if trace != nil {
				trace.answered(m, from, transitExpired, answerExpired, 0, raw, version)
			} else {
				m.answer(raw, version, answerExpired, 0)
			}
			continue
		}
		// held as it arrived, before the options are stamped, the hop limit taken down or the MSS clamped
		// and its draw cleared, since a forward that draws no answer has none
		// draw is nil for an untraced forward, and declared here, since one declared before the loop is a value the loop carries, which every packet pays to keep
		var draw *answerDraw
		if trace != nil {
			drawn, draw = answerDraw{}, &drawn
			trace.holdForward(&held, from, peer, raw)
		}
		if version == 4 && hasOptions(raw) {
			if reason, ok := m.forwardOptions(raw, draw); !ok {
				m.dropTransit(&tally, reason, src, dst)
				if trace != nil {
					trace.releaseOptions(&held, from, reason, drawn.fate)
				}
				continue
			}
		}
		if b == nil {
			if b = m.takeForwardBatch(); b == nil {
				return out
			}
			b.from = from
			// a worker seals the batch's packets after this call returns, and reset releases the hold
			if hold != nil {
				hold.Retain()
				b.hold = hold
			}
		}
		reason, fragments := m.forwardOne(b, raw, version, peer, draw)
		if reason != transitForwarded {
			m.dropTransit(&tally, reason, src, dst)
		} else {
			tally.add(transitForwarded)
		}
		if trace != nil {
			trace.releaseForward(&held, from, peer, reason, fragments, drawn.fate)
		}
		if b.n == len(b.packets) {
			m.submitForward(b)
			b = nil
		}
	}
	if b != nil {
		m.submitForward(b)
	}
	return out
}

// unreachable is the answer to a packet no route reaches, verdict and match being what the table answered for it, or to a read off the tun the table answers as this node's own that the tun does not hold, RouteLocal
// that read over IPv6 gets RFC 4443 section 3.1 code 3, the code for a reason no other code fits, since an entry matches it, and over IPv4 under an entry that does not count as a default host unreachable
// any other over IPv6 gets code 0, and over IPv4 RFC 1812 section 5.2.7.1's last rule
// host unreachable where other hosts of the destination's network may be reachable, inside a hold that does not count as a default or inside the overlay
// network unreachable where no network of hosts holds it, under an entry counting as a default or none
func (m *Mesh) unreachable(verdict Verdict, match Match, destination netip.Addr) answerKind {
	switch {
	case verdict == RouteLocal && (destination.Is6() || !match.Counted):
		return answerAddressUnreachable
	case destination.Is4() && (verdict == RouteHeld && !match.Counted || m.inOverlay(destination)):
		return answerHostUnreachable
	}
	return answerNoRoute
}

// namesNoHost reports whether destination, which the table matched with an entry of bits, is that entry's base address or an IPv4 entry's all-ones host
// the base names no host, RFC 1812 section 4.2.2.11, and over IPv6 it is the Subnet-Router anycast address, RFC 4291 section 2.6.1, which RFC 4443 section 2.2 (b) bars as an error's source
// the all-ones host is the directed broadcast, which RFC 1812 section 4.2.2.11 bars as a source and section 4.3.2.7 lets no error answer
// a /31 and a /127 have neither, their two addresses being hosts, RFC 3021 and RFC 6164, and a /32 and a /128 are their one host
func namesNoHost(destination netip.Addr, bits int) bool {
	if bits >= destination.BitLen()-1 {
		return false
	}
	if netip.PrefixFrom(destination, bits).Masked().Addr() == destination {
		return true
	}
	if !destination.Is4() {
		return false
	}
	address := destination.As4()
	host := uint32(1)<<(32-bits) - 1
	return (uint32(address[0])<<24|uint32(address[1])<<16|uint32(address[2])<<8|uint32(address[3]))&host == host
}

// unroutedReason is the reason for a packet no route reaches, verdict being RouteNone or RouteHeld, or for a read off the tun the table answers as this node's own that the tun does not hold, RouteLocal
func unroutedReason(verdict Verdict) transitReason {
	switch verdict {
	case RouteHeld:
		return transitHeld
	case RouteLocal:
		return transitLooped
	}
	return transitNoRoute
}

// egressCheck keeps one batch's egress lookups
// each pair's answers for the batch, and the readiness words read once
type egressCheck struct {
	pairs      [egressPairs][2]netip.Addr
	answers    [egressPairs]egressAnswer
	kept       int
	ready      uint32
	advertised uint32
	readyRead  bool
}

// egressAnswer holds the mesh's answers for a packet's pair of addresses
// routed is whether it routes a reply, and forMesh, which only an egress segment asks, whether it routes the destination itself or holds it in the overlay
type egressAnswer struct{ routed, forMesh bool }

// pairAnswer is the mesh's egressAnswer for a packet from source to destination, its forMesh asked where segment says
// a batch asks its check one way throughout, so a kept answer holds what each of its packets asks
// a route announced from a source prefix decides each answer, so they are kept per pair rather than per source or destination
// a reply's route reaches a peer, a hold or this node's own entry, its LAN or an address of its own
// and the destination's entries counting as a default are passed over, so a destination only this node's default or another exit's covers egresses
// unless the overlay holds it, which no node that writes it egresses
// where no node announces it, an exit with an overlay whose table selects its own entry counting as a default answers it as no route, and a node whose table selects that exit's entry routes it there
// an exit with no overlay written has none, so its decision egresses such an address as any destination outside the mesh
func (m *Mesh) pairAnswer(check *egressCheck, source, destination netip.Addr, segment bool) egressAnswer {
	for i := range check.kept {
		// the compiler compares a netip.Addr inline and a [2]netip.Addr through a call to memequal
		if check.pairs[i][0] == source && check.pairs[i][1] == destination {
			return check.answers[i]
		}
	}
	_, verdict, match := m.replyRoute(source, destination)
	routed := !match.Counted && (verdict == RoutePeer || verdict == RouteHeld || verdict == RouteLocal)
	answer := egressAnswer{routed: routed}
	if segment {
		_, verdict, match = m.Routes.Resolve(source, destination)
		answer.forMesh = !match.Counted && verdict != RouteNone || m.inOverlay(destination)
	}
	if check.kept < egressPairs {
		check.pairs[check.kept], check.answers[check.kept] = [2]netip.Addr{source, destination}, answer
		check.kept++
	}
	return answer
}

// replyRoute resolves the route a reply to a packet from source to destination takes, from destination to source
// so a route announced from a source prefix covers source only where that prefix covers destination, RFC 9079 section 4
func (m *Mesh) replyRoute(source, destination netip.Addr) (*Peer, Verdict, Match) {
	return m.Routes.Resolve(destination, source)
}

// readyFor reports the translation of family, an srv6 next header, ready, for the egress segments or for an advertised prefix as advertised says
// both words are read once a batch
func (m *Mesh) readyFor(check *egressCheck, family uint8, advertised bool) bool {
	if !check.readyRead {
		check.ready, check.advertised, check.readyRead = m.egressReady.Load(), m.advertisedReady.Load(), true
	}
	word := check.ready
	if advertised {
		word = check.advertised
	}
	return word&egressReadyFor(family) != 0
}

// egresses reports whether a packet of version from source to destination egresses through match, an entry of this node's counting as a default, and the reason it does not
// a packet the mesh routes no reply to is dropped with no answer, since nothing routes one back
// and a prefix cap.egress advertises waits on its family's readiness, which a counted cap.route announcement has none of
func (m *Mesh) egresses(check *egressCheck, source, destination netip.Addr, version byte, match Match) (transitReason, bool) {
	if !m.pairAnswer(check, source, destination, false).routed {
		return transitUnroutedSource, false
	}
	family := uint8(srv6.NextHeaderIPv6)
	if version == 4 {
		family = srv6.NextHeaderIPv4
	}
	if match.Egress && !m.readyFor(check, family, true) {
		return transitNotReady, false
	}
	return transitDelivered, true
}

// forwardOptions processes the options of raw, an IPv4 header HeaderValid passed that carries some, as RFC 1812 sections 5.3.13.4 to 5.3.13.6 have a router forwarding it
// it reports false with the reason for a packet it drops, a source route, or options RFC 791 cannot read, which are answered parameter problem, the answer's fate kept in draw, nil for none
func (m *Mesh) forwardOptions(raw []byte, draw *answerDraw) (transitReason, bool) {
	reason, pointer, ok := m.judgeOptions(raw)
	if reason == transitInvalid {
		m.answerForward(raw, 4, answerParameter, pointer, draw)
	}
	return reason, ok
}

// judgeOptions is forwardOptions' processing of raw's options, sending nothing: the reason, false for a packet the router does not forward
// and the pointer of the parameter problem that answers options RFC 791 cannot read, whose reason is transitInvalid
// Record Route and Timestamp record the IPv4 router-id, or 192.0.0.8 on a node holding none, the address errorSource answers IPv4 from
func (m *Mesh) judgeOptions(raw []byte) (transitReason, int, bool) {
	address, _ := m.errorSource(false)
	verdict, pointer := packet.ForwardOptions(raw, address, m.ownAddress, time.Now())
	switch verdict {
	case packet.OptionsSourceRouted:
		return transitSourceRoute, 0, false
	case packet.OptionsMalformed:
		return transitInvalid, pointer, false
	}
	return transitForwarded, 0, true
}

// ownAddress reports an address this node holds as a host route of its own, the prespecified address a timestamp option stamps at
func (m *Mesh) ownAddress(address netip.Addr) bool {
	_, verdict, match := m.Routes.Resolve(netip.Addr{}, address)
	return verdict == RouteLocal && match.Bits == address.BitLen()
}

// forwardOne puts raw, one packet of version, into b for peer, and reports what became of it
// a packet larger than peer's session is answered over IPv6 and with DF, quoting it as it arrived, and cut into fragments otherwise, or dropped with no answer if AppendFragments refuses it
// anything else has its hop limit or TTL taken down and its MSS clamped to peer's session
// it reports the fragments it cut the packet into, and keeps the fate of the answer it sent in draw, nil for none
func (m *Mesh) forwardOne(b *outboundBatch, raw []byte, version byte, peer *Peer, draw *answerDraw) (reason transitReason, fragments int) {
	share, seen := b.shares[peer]
	if !seen {
		share.mtu = peer.MTU()
		b.peerOrder = append(b.peerOrder, peer)
	}
	nextHeader := byte(esp.NextHeaderIPv6)
	if version == 4 {
		nextHeader = esp.NextHeaderIPv4
	}
	reason = transitForwarded
	switch {
	case len(raw) > share.mtu && unfragmentable(raw, version):
		m.answerForward(raw, version, answerTooBig, share.mtu, draw)
		reason = transitTooBig
	case len(raw) > share.mtu:
		packet.DecrementTTL(raw)
		// forwardOptions read every option list that reaches here, framed as the cut frames it, so a refusal names no octet at fault
		count, bytes, _ := b.cut.add(peer, nextHeader, nil, raw, share.mtu)
		if count == 0 {
			reason = transitTooBig
		}
		fragments = count
		share.count += count
		share.bytes += bytes
	default:
		if version == 4 {
			packet.DecrementTTL(raw)
		} else {
			raw[7]--
		}
		m.ClampMSS(raw, share.mtu)
		b.packets[b.n], b.peers[b.n], b.headers[b.n] = raw, peer, nextHeader
		b.n++
		share.count++
		share.bytes += len(raw)
	}
	b.shares[peer] = share
	return reason, fragments
}

// unfragmentable is raw, a packet of version, being one a router answers rather than cuts into fragments where it is too big for the next link
// RFC 8200 section 4.5 lets only the source fragment, and DF is RFC 791 section 3.1's
func unfragmentable(raw []byte, version byte) bool { return version == 6 || raw[6]&0x40 != 0 }

// takeForwardBatch is a batch to fill with forwarded packets
// it waits while every one is in flight, which holds back the delivery of the one session waiting, and is nil once the mesh closes
func (m *Mesh) takeForwardBatch() *outboundBatch {
	if m.forwardFree == nil {
		return nil
	}
	select {
	case b := <-m.forwardFree:
		return b
	case <-m.closed:
		return nil
	}
}

// submitForward reserves each peer's share of b in the order the session delivered it, which keeps each flow's order, and hands b to the workers that seal it
// once Close has begun to close the job queue it gives b back instead
func (m *Mesh) submitForward(b *outboundBatch) {
	m.submitMu.RLock()
	defer m.submitMu.RUnlock()
	if m.closing {
		b.reset()
		b.free <- b
		return
	}
	m.dispatchOutbound(b)
}

// answerKind is the ICMP error the decision answers a packet with
type answerKind uint8

const (
	// answerNoRoute is RFC 4443 section 3.1 code 0, and RFC 1812 section 5.2.7.1 network unreachable
	answerNoRoute answerKind = iota
	// answerHostUnreachable is RFC 1812 section 5.2.7.1 host unreachable, and code 0 over IPv6
	answerHostUnreachable
	// answerProhibited is RFC 4443 section 3.1 code 1, and RFC 1812 section 5.2.7.1 code 13
	answerProhibited
	// answerExpired is time exceeded, RFC 4443 section 3.3 and RFC 1812 section 5.3.1
	answerExpired
	// answerParameter is a parameter problem, its pointer naming the octet at fault, of code 0 over IPv6, RFC 4443 section 3.4
	answerParameter
	// answerTooBig is packet too big, RFC 4443 section 3.2, and fragmentation needed, RFC 1191 section 4, carrying the next hop's MTU
	answerTooBig
	// answerBeyondScope is RFC 4443 section 3.1 code 2, which answerBeyondScope sends rather than buildAnswer
	answerBeyondScope
	// answerAddressUnreachable is RFC 4443 section 3.1 code 3, and RFC 1812 section 5.2.7.1 host unreachable
	answerAddressUnreachable
	// answerNone is the kind reported beside TraceNoAnswer, where no error is due, which no record or counter reads
	answerNone
)

// buildAnswer is the answer of kind to raw, one packet of version, from source, nil where none is built
// value is the next hop's MTU for a too-big answer and the pointer of a parameter problem
// an IPv4 answer carries ttl, and none is built under a ttl of 0
// allow is the builder's, called once raw is a packet an error may answer and before anything is built
func buildAnswer(raw []byte, version byte, kind answerKind, value int, source netip.Addr, ttl uint8, allow func() bool, route netip.Prefix) []byte {
	if version == 6 {
		switch kind {
		case answerNoRoute, answerHostUnreachable:
			return srv6.NoRoute(raw, source, allow)
		case answerProhibited:
			return srv6.Prohibited(raw, source, allow)
		case answerExpired:
			return srv6.TimeExceeded(raw, source, allow)
		case answerTooBig:
			return srv6.PacketTooBig(raw, source, value, allow)
		case answerParameter:
			return srv6.ParameterProblem(raw, source, &srv6.Refusal{Code: 0, Pointer: value}, allow)
		case answerAddressUnreachable:
			return srv6.Unreachable(raw, source, srv6.DefaultHopLimit, 3, allow)
		}
		return nil
	}
	switch kind {
	case answerNoRoute:
		return packet.NetUnreachable(raw, source, ttl, allow, route)
	case answerHostUnreachable, answerAddressUnreachable:
		return packet.HostUnreachable(raw, source, ttl, allow, route)
	case answerProhibited:
		return packet.Prohibited(raw, source, ttl, allow, route)
	case answerExpired:
		return packet.TimeExceeded(raw, source, ttl, allow, route)
	case answerParameter:
		return packet.ParameterProblem(raw, source, ttl, value, allow, route)
	case answerTooBig:
		return packet.FragmentationNeeded(raw, source, ttl, value, allow, route)
	}
	return nil
}

// takeAnswer is an answer's draw on the ICMP limits for a packet from sender, false where they withhold it, as takeICMPToken draws
// an untraced answer takes (*Mesh).takeICMPToken itself, and a traced one an answerDraw's take
type takeAnswer func(m *Mesh, sender netip.Addr) bool

// allowAnswer is the draw an answer to a packet from sender makes through take, on sender's bucket and the node's cap, and on neither for the zero Addr
func (m *Mesh) allowAnswer(take takeAnswer, sender netip.Addr) func() bool {
	return func() bool { return take(m, sender) }
}

// answerDraw holds what a traced answer's draw on the ICMP limits met, and for a traced forward the fate its answer met, which the forward's record reads
type answerDraw struct {
	withheld bool
	fate     TraceOutcome
}

// take is takeICMPToken, noting a draw the limits withheld
func (d *answerDraw) take(m *Mesh, sender netip.Addr) bool {
	allowed := m.takeICMPToken(sender)
	d.withheld = !allowed
	return allowed
}

// met is the fate of an answer that drew through d and reported fate, which a refused draw turns from not answerable to withheld
// a builder draws last of its checks, so one that drew and was allowed built its answer
func (d *answerDraw) met(fate TraceOutcome) TraceOutcome {
	if fate == TraceNotAnswerable && d.withheld {
		return TraceWithheld
	}
	return fate
}

// answer sends the ICMP error of kind about raw, one packet of version a session delivered that this node does not forward, for a packet no trace records
// value is the next hop's MTU for a too-big answer and the pointer of a parameter problem
func (m *Mesh) answer(raw []byte, version byte, kind answerKind, value int) {
	m.answerTaking(raw, version, kind, value, (*Mesh).takeICMPToken)
}

// answerDrawn is answer for a traced packet, drawing through draw, and reports the fate the record reads
func (m *Mesh) answerDrawn(raw []byte, version byte, kind answerKind, value int, draw *answerDraw) TraceOutcome {
	return draw.met(m.answerTaking(raw, version, kind, value, draw.take))
}

// answerForward is answer for a packet decide forwards, drawing through draw and keeping its fate there where a trace records the packet, draw nil otherwise
func (m *Mesh) answerForward(raw []byte, version byte, kind answerKind, value int, draw *answerDraw) {
	if draw == nil {
		m.answer(raw, version, kind, value)
		return
	}
	draw.fate = m.answerDrawn(raw, version, kind, value, draw)
}

// answerPrefix is the destination prefix matched for an IPv4 packet, if any
func (m *Mesh) answerPrefix(raw []byte) netip.Prefix {
	if len(raw) < 20 || raw[0]>>4 != 4 {
		return netip.Prefix{}
	}
	src, dst := addressesOf(raw, 4)
	_, verdict, match := m.Routes.Resolve(src, dst)
	if verdict != RouteNone {
		return netip.PrefixFrom(dst, match.Bits).Masked()
	}
	return netip.Prefix{}
}

// answerTaking is answer, drawing through take for an answer a way back may carry, and on no limit for one to a source only a counted default reaches
// it reports the answer's fate, TraceNotAnswerable where none is due or built, a draw the limits withheld among them
func (m *Mesh) answerTaking(raw []byte, version byte, kind answerKind, value int, take takeAnswer) TraceOutcome {
	src, dst := addressesOf(raw, version)
	route := m.answerPrefix(raw)
	// packet too big and fragmentation needed draw on no limit, as answerTooBig's do
	sender := src
	if kind == answerTooBig {
		sender = netip.Addr{}
	}
	allow := m.allowAnswer(take, sender)
	// an answer to a packet this host or a network behind it sent goes into the tun, from the answered packet's destination
	// the one source every reverse path check of the host takes
	// the host drops an IPv4 packet from an address of its own, fib_validate_source
	// and a strict chain one from an address it routes out of another link, nft_fib_ipv6.c, which the router-id and a SID can both be
	// a source only an entry counting as a default reaches is no network behind this host, and the mesh routes no answer to it
	// so an answer it is due goes unsent, and none is built
	if _, verdict, match := m.replyRoute(src, dst); verdict == RouteLocal {
		if match.Counted {
			var due dueAnswer
			buildAnswer(raw, version, kind, value, dst, m.AnswerTTL(), due.refuse, route)
			return m.unsentIfDue(due)
		}
		out := buildAnswer(raw, version, kind, value, dst, m.AnswerTTL(), allow, route)
		if out == nil {
			return TraceNotAnswerable
		}
		m.writeHostPacket(out)
		m.noteAnswered(kind)
		return TraceSent
	}
	source, ok := m.answerSource(version, kind, dst)
	if !ok {
		return TraceUnanswered
	}
	out := buildAnswer(raw, version, kind, value, source, m.AnswerTTL(), allow, route)
	switch {
	case out == nil:
		return TraceNotAnswerable
	case !m.sendAnswer(out):
		return m.noteUnsent()
	}
	m.noteAnswered(kind)
	return TraceSent
}

// answerSource is where an answer to a packet from a session comes from, which goes back through the mesh
// a session is an unnumbered link, so it is the router-id of the packet's family, RFC 1812 section 4.3.2.4
// a time exceeded, a destination unreachable or a parameter problem falls back as errorSource says, and may go unanswered
// a too-big answer over IPv6 falls back to a SID as errorSource does, an address of this node RFC 4443 section 2.2 (b) asks for
// and with neither, over either family, to the packet's destination, since path MTU discovery needs the answer more than its source
func (m *Mesh) answerSource(version byte, kind answerKind, destination netip.Addr) (netip.Addr, bool) {
	if kind != answerTooBig {
		return m.errorSource(version == 6)
	}
	sources := m.AnswerSources()
	if version == 6 {
		return cmp.Or(sources.Router6, sources.SID, destination), true
	}
	return cmp.Or(sources.Router4, destination), true
}

func (m *Mesh) noteAnswered(kind answerKind) {
	m.transitCounts[transitAnswered].Add(1)
	if kind == answerTooBig {
		m.tooBigAnswered.Add(1)
	}
}

// noteUnsent counts an answer due that no way back carries
func (m *Mesh) noteUnsent() TraceOutcome {
	m.transitCounts[transitUnsent].Add(1)
	return TraceUnsent
}

// dueAnswer is the draw of an answer no way back carries, which notes that the builder found one due and refuses it, so none is built
type dueAnswer bool

func (d *dueAnswer) refuse() bool {
	*d = true
	return false
}

// take is refuse as an answer's draw on the ICMP limits
func (d *dueAnswer) take(*Mesh, netip.Addr) bool { return d.refuse() }

// unsentIfDue is the fate of an answer that drew through due, unsent where its builder found one due
func (m *Mesh) unsentIfDue(due dueAnswer) TraceOutcome {
	if !due {
		return TraceNotAnswerable
	}
	return m.noteUnsent()
}

// answerBeyondScope answers raw, an IPv6 packet from a link-local source to a wider destination, RFC 4443 section 3.1 code 2, drawing through take, and reports the answer's fate as answerTaking does
// it goes back on the session the packet came through, the one link its source can be on, and nowhere for a packet of no session, whose answer draws on no limit
func (m *Mesh) answerBeyondScope(raw []byte, from *Peer, take takeAnswer) TraceOutcome {
	source, ok := m.errorSource(true)
	if !ok {
		return TraceUnanswered
	}
	if from == nil {
		var due dueAnswer
		srv6.BeyondScope(raw, source, due.refuse)
		return m.unsentIfDue(due)
	}
	sender, _ := addressesOf(raw, 6)
	out := srv6.BeyondScope(raw, source, m.allowAnswer(take, sender))
	switch {
	case out == nil:
		return TraceNotAnswerable
	case !m.sendThrough(from, out, esp.NextHeaderIPv6):
		return m.noteUnsent()
	}
	m.noteAnswered(answerBeyondScope)
	return TraceSent
}
