// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

package babel

import (
	"log/slog"
	"net/netip"
	"time"
)

// handlePacketLocked reads one packet from src, n's address, and returns what the packet is answered with and the nonce of every Ack it carries
// a packet that does not decode leaves n as it was, its address too
// RFC 8966 section 4.2 has one with a wrong magic or version silently ignored, and one whose header or body runs past the packet's end, or with a TLV that runs past the body's end, cannot be framed
// the caller reports the nonces once s.mu is released
func (s *Speaker) handlePacketLocked(n *neighborState, src netip.Addr, raw []byte, now time.Time) (actions []sendAction, acked []uint16) {
	tlvs, err := DecodePacket(raw)
	if err != nil {
		s.malformedLocked(src, err, now)
		return nil, nil
	}
	n.addr = src
	recvTS := uint32(now.UnixMicro())
	var helloTxTS uint32
	var haveHelloTS bool
	// RFC 9616 associates Hello and IHU within a packet regardless of order.
	for _, t := range tlvs {
		if t.Type == TLVHello {
			if h, err := DecodeHello(t.Body); err == nil && h.HasTS {
				helloTxTS, haveHelloTS = h.TxTS, true
				break
			}
		}
	}

	var prefixDec PrefixDecoder
	var routerID [8]byte
	var haveRouterID bool
	// haveIPv4NextHop is the packet's next-hop parser state for the IPv4
	// family, RFC 8966 section 4.5. There is no IPv6 counterpart because every
	// babel packet here is sent from an IPv6 link-local address, which is the
	// next hop an IPv6 prefix falls back to.
	var haveIPv4NextHop bool
	linkChanged, cameUp := false, false
	for _, t := range tlvs {
		switch t.Type {
		case TLVHello:
			h, err := DecodeHello(t.Body)
			if err != nil {
				continue
			}
			// An unscheduled Hello, which RFC 8966 section 3.4.1 permits a node
			// to send "for any reason", carries no interval and so promises
			// nothing about the next one. Marking the neighbor up while no
			// scheduled promise is outstanding makes it up and immediately down
			// again, which costs a pair of log lines and a full reselection per
			// Hello. A promise that has lapsed is no promise: reading only
			// whether one was ever made takes every later unscheduled Hello.
			if h.Interval == 0 && !freshNeighborDeadline(neighborHoldNow(), n.helloHoldExpiry()) {
				continue
			}
			if n.alive && !n.isAlive(now) {
				// The late Hello reports the missed hold without taking down a
				// neighbor whose receive path is about to renew it.
				s.events.Emit("babel.neighbor.timeout", n.peer.ID)
			}
			if !n.alive {
				slog.Info("babel neighbor up", "peer", n.peer.ID)
				s.events.Emit("babel.neighbor.up", n.peer.ID)
				s.events.Emit("babel.request.sent", n.peer.ID)
				cameUp = true
			}
			n.alive = true
			// An unscheduled Hello cannot extend the last scheduled promise.
			if h.Interval != 0 {
				if h.Unicast {
					n.unicastHelloTime = now
					n.unicastHelloHold = neighborHoldNow()
					n.unicastHelloInterval = time.Duration(h.Interval) * 10 * time.Millisecond
				} else {
					n.lastHelloTime = now
					n.lastHelloHold = neighborHoldNow()
					n.helloInterval = time.Duration(h.Interval) * 10 * time.Millisecond
					// Appendix A.1 resets the timer to 1.5 times the advertised
					// interval, the margin absorbing jitter, and this node's own
					// deadTimeout already carries that shape.
					n.nextHelloDue = now.Add(n.helloInterval + n.helloInterval/2)
				}
			}
			// Only the kind this tree sends has a history, which is the kind
			// Appendix A.2.2 reads. An unscheduled Hello still counts as one
			// that arrived: it carries a sequence number and the sender
			// incremented its counter for it.
			if !h.Unicast && !n.multicastHistory.record(h.Seqno) {
				// Appendix A.1: past the window the sender has probably
				// rebooted and lost its counter, so the vector no longer
				// describes the link and is started again from this Hello.
				n.multicastHistory = helloHistory{}
				n.multicastHistory.record(h.Seqno)
			}
			if h.HasTS {
				n.theirHelloTxTS, n.theirHelloRxTS, n.haveTheirHello = h.TxTS, recvTS, true
			}
			linkChanged = true

		case TLVIHU:
			ihu, addr, err := DecodeIHU(t.Body)
			if err != nil {
				continue
			}
			if addr != nil {
				address, ok := netip.AddrFromSlice(addr)
				if !ok || address != s.linkLocal {
					continue
				}
			}
			if ihu.Interval == 0 {
				// RFC 8966 section 4.6.6 on the same field the hold is
				// computed from: "An upper bound, expressed in centiseconds,
				// on the time after which the sending node will send a new
				// IHU", and "this MUST NOT be 0." Honoring a zero puts ihuExpiry at
				// now, which takes the link cost to infinity and unselects
				// every route through this neighbor in this same call, so one
				// eight-byte TLV retracts everything it carries. PrefixDecoder
				// refuses the identical rule on the Update TLV.
				continue
			}
			n.reportedCost, n.haveReportedCost = ihu.RxCost, true
			n.ihuExpiry = now.Add(deadTimeout(time.Duration(ihu.Interval) * 10 * time.Millisecond))
			n.ihuHoldExpiry = neighborHoldNow() + deadTimeout(time.Duration(ihu.Interval)*10*time.Millisecond)
			// A new Hello can overtake the reply to an older one. RFC 9616
			// bounds timestamp ages. It does not require the latest local Hello.
			if ihu.HasTS && haveHelloTS &&
				validTimestampGap(microDelta(recvTS, ihu.OriginTS)) && validTimestampGap(microDelta(helloTxTS, ihu.ReceiveTS)) {
				rtt := microDelta(recvTS, ihu.OriginTS) - microDelta(helloTxTS, ihu.ReceiveTS)
				if rtt > 0 {
					if n.haveRTT {
						n.measuredRTT = (836*n.measuredRTT + 164*rtt) / 1000
					} else {
						n.measuredRTT, n.haveRTT = rtt, true
					}
					n.rttExpiry = n.ihuExpiry
				}
			}
			linkChanged = true

		case TLVNextHop:
			// Kept as parser state and not as a destination: these are
			// point-to-point ESP tunnels, so the next hop toward a prefix a
			// neighbor announces is that neighbor. What the TLV decides here
			// is whether an IPv4 prefix has a next hop at all.
			// Section 4.6.8: "This TLV sets up the next hop for subsequent
			// Update TLVs even if it is otherwise ignored due to an unknown
			// mandatory sub-TLV", so the state follows the address rather than
			// the decision to ignore.
			//
			// Matched on the encoding, which is the address family section
			// 4.6.9 pairs an Update with. See DecodeNextHop.
			if _, ae, _, err := DecodeNextHop(t.Body); err == nil && ae == AEIPv4 {
				haveIPv4NextHop = true
			}

		case TLVRouterID:
			// The parser state is set even when the TLV is ignored, which the
			// second result reports. Only a malformed TLV leaves it alone.
			// An id of all zeroes or all ones names no router, so the Updates
			// after it have none to take, as after no Router-Id at all.
			if id, _, err := DecodeRouterID(t.Body); err == nil {
				routerID, haveRouterID = id, ValidRouterID(id)
			}

		case TLVUpdate:
			u, err := prefixDec.Decode(t.Body)
			if err != nil {
				if ignored, ok := s.badUpdateLog.due(now, refusalLogInterval); ok {
					slog.Warn("babel bad update", "peer", n.peer.ID, "err", err, "ignored_since_last", ignored)
				}
				continue
			}
			if u.HasRouterID {
				routerID, haveRouterID = u.RouterID, ValidRouterID(u.RouterID)
			}
			if u.Ignore {
				continue // compression state still follows the ignored Update
			}
			if u.AE == AEWildcard {
				s.routes.retractNeighbor(n, now)
				continue
			}
			// RFC 8966 section 4.6.9: the next hop "is taken from the last
			// preceding Next Hop TLV with a matching address family ... if no
			// such TLV exists, it is taken from the network-layer source
			// address of this packet if it belongs to the same address family
			// as the prefix being announced", and "otherwise, this Update MUST be
			// ignored." Every packet here is IPv6, so a plain AE 1 prefix has
			// neither. RFC 9229's AE 4 is the spelling that does, and the one
			// this node sends.
			//
			// A retraction is exempt, by the same section: "If the metric
			// field is FFFF hexadecimal, this TLV specifies a retraction. In
			// that case, the router-id, next hop, and seqno are not used."
			// RFC 9229 section 2.1 says so for this link in as many words, and
			// dropping one holds the withdrawn prefix until it expires while
			// this node keeps advertising it onward.
			if u.AE == AEIPv4 && !haveIPv4NextHop && u.Metric != MetricInfinity {
				continue
			}
			addr, ok := netip.AddrFromSlice(u.Prefix)
			if !ok {
				continue
			}
			dest := netip.PrefixFrom(addr.Unmap(), u.Plen).Masked()
			// A v4-mapped address under AE 2 unmaps to IPv4 while its prefix
			// length still counts IPv6 bits, so the pair names no route. Such
			// an entry would be re-advertised as a malformed Update.
			if !dest.IsValid() || (u.SourcePrefix.IsValid() && u.SourcePrefix.Addr().Is4() != dest.Addr().Is4()) {
				continue
			}
			key := routeKey{source: u.SourcePrefix, dest: dest}
			// RFC 8966 Appendix E has a stub that "always prefers the direct
			// route to a directly attached prefix to a route learnt over the
			// Babel protocol, even when the prefixes are the same", and this
			// node treats every key it holds as its own the same way.
			// a host address of this node's is delivered whatever the source, as the host's kernel delivers it
			// so no neighbor's route to it from a source takes its packets by RFC 9079 section 4's order
			owned := s.ownsLocked(key)
			if !owned && dest.IsSingleIP() && s.ownsHostLocked(dest) {
				continue
			}
			if !haveRouterID && u.Metric != MetricInfinity {
				continue
			}
			adv := advertisement{routerID: routerID, seqno: u.Seqno, metric: u.Metric}
			if u.Metric == MetricInfinity || routerID == s.routerID {
				// RFC 8966 section 4.6.9: of a retraction "the router-id, next
				// hop, and seqno are not used", and one can arrive with no
				// router-id in the packet's parser state (section 4.5). An
				// update under this node's own router-id says the neighbor's
				// route is this node's own. Either takes out whatever this
				// neighbor last advertised, so the entry keeps its origin.
				adv.metric = MetricInfinity
				if route := s.routes.route(n, key); route != nil {
					adv.routerID, adv.seqno = route.routerID, route.seqno
				}
			}
			hold := deadTimeout(time.Duration(u.Interval) * 10 * time.Millisecond)
			if owned {
				s.routes.offer(n, key, adv, hold, now)
				continue
			}
			s.routes.update(n, key, adv, hold, now)

		case TLVAckReq:
			if nonce, err := DecodeAckReq(t.Body); err == nil && n.addr.IsValid() {
				actions = append(actions, sendAction{neighbor: n, dest: n.addr, priority: priorityRequest, tlvs: []RawTLV{EncodeAck(nonce)}})
			}

		case TLVAck:
			if nonce, err := DecodeAck(t.Body); err == nil {
				acked = append(acked, nonce)
			}

		case TLVRouteRequest:
			if request, err := DecodeRouteRequest(t.Body); err == nil {
				actions = append(actions, s.routeReply(n, request, now)...)
			}

		case TLVSeqnoRequest:
			if request, err := DecodeSeqnoRequest(t.Body); err == nil {
				actions = append(actions, s.seqnoReply(n, request, now)...)
			}
		}
	}
	if cameUp {
		// after the loop, so a returning neighbor reads as alive and the IHU echoes this Hello's timestamps
		actions = append(actions, s.helloAction(n, now))
		// the dump sent at session start may have preceded this node's session
		actions = append(actions, sendAction{neighbor: n, dest: n.destination(), priority: priorityRequest,
			tlvs: []RawTLV{EncodeRouteRequest(RouteRequest{AE: AEWildcard})}})
	}
	if linkChanged {
		s.routes.recomputeNeighbor(n, now)
	}
	// Requests are a direct consequence of what this packet said, so they leave
	// with its replies. Triggered updates are aggregated by Run instead.
	return append(actions, s.starvedActions(now)...), acked
}

// routeReply implements RFC 8966 section 3.8.1.1: a wildcard request gets a
// full dump, and any other request gets an update or an explicit retraction.
//
// The same section says a full dump SHOULD be rate-limited, and on a transit
// node it has to be: the dump is the whole learned table, one packet holds
// hundreds of wildcard requests, and each would draw its own copy, the table
// walked under the lock the whole protocol runs under. One dump per update
// interval is all a neighbor can use, since the periodic update carries the
// same thing.
func (s *Speaker) routeReply(n *neighborState, request RouteRequest, now time.Time) []sendAction {
	var tlvs []RawTLV
	var rollback []tlvUndo
	if request.AE == AEWildcard {
		if !n.lastFullDump.IsZero() && now.Sub(n.lastFullDump) < s.update {
			return nil
		}
		// Taken now, so the requests of one packet draw one dump between
		// them, and not given back if the packets are dropped. The cost this
		// limits is the table walk under the lock, which has already happened
		// by then, so refunding it would turn off the limit exactly while this
		// node is too congested to deliver: every later request would walk the
		// table again, under the lock that also carries hellos and retractions.
		// The prefixes are owed back through dumpFor, which is the other half:
		// the allowance is spent whether or not the answer went out.
		n.lastFullDump = now
		tlvs, rollback = s.dumpFor(n, s.advertisableKeys(), now)
	} else {
		key := routeKey{source: request.SourcePrefix, dest: request.Prefix}
		advertised, spent := s.advertiseTo(n, key, true, now)
		tlvs = advertised
		if len(tlvs) > 0 {
			rollback = []tlvUndo{{key: key, spent: spent}}
		}
	}
	if len(tlvs) == 0 {
		return nil
	}
	return []sendAction{{neighbor: n, dest: n.destination(), priority: priorityRequest, tlvs: tlvs, rollback: rollback}}
}

// seqnoReply implements RFC 8966 section 3.8.1.2: satisfy the request from a
// locally originated prefix or from the selected route, and otherwise forward
// it one hop along a route toward the origin.
func (s *Speaker) seqnoReply(n *neighborState, request SeqnoRequest, now time.Time) []sendAction {
	key := routeKey{source: request.SourcePrefix, dest: request.Prefix}
	if request.RouterID == s.routerID && s.seqnoRequestedLocked(n, key, request.Seqno) {
		return nil // the triggered update the raise owes the prefix answers it
	}
	if _, local := s.originate[key]; local {
		advertised, spent := s.advertiseTo(n, key, true, now)
		return sendTLVs(n, key, advertised, spent)
	}
	if entry := s.routes.entries[key]; entry != nil {
		// Split horizon keeps us from answering the neighbor we learned the
		// route from. Forwarding the request onwards is the useful reply.
		if sel := entry.selected; sel.neighbor != nil && sel.neighbor != n &&
			(sel.routerID != request.RouterID || !seqnoGT(request.Seqno, sel.seqno)) {
			advertised, spent := s.advertiseTo(n, key, true, now)
			return sendTLVs(n, key, advertised, spent)
		}
	}
	// no other node can raise this node's sequence number, and the section forwards only while "the node is advertising the prefix", which a node without transit never does for a learned one
	if s.noTransit || request.RouterID == s.routerID || request.HopCount < 2 {
		return nil
	}
	// RFC 8966 section 4.1.3: "A router-id MUST NOT consist of either all
	// binary zeroes ... or all binary ones", and a forwarded request carries it
	if !ValidRouterID(request.RouterID) {
		return nil
	}
	target := s.forwardTarget(key, n)
	if target == nil {
		return nil
	}
	action, ok := s.seqnoRequestAction(target, n.peer.ID, key, request.RouterID, request.Seqno, request.HopCount-1, now)
	if !ok {
		return nil // a recent request for the same source is still outstanding
	}
	return []sendAction{action}
}

// forwardTarget picks the single neighbor a seqno request is forwarded to,
// RFC 8966 section 3.8.1.2: the next hop of a feasible route if there is one,
// otherwise of an unfeasible one, and never the requester.
func (s *Speaker) forwardTarget(key routeKey, from *neighborState) *neighborState {
	entry := s.routes.entries[key]
	if entry == nil {
		return nil
	}
	if sel := entry.selected.neighbor; sel != nil && sel != from {
		return sel
	}
	var feasible, unfeasible *neighborState
	for n, route := range entry.routes {
		if n == from || route.rxMetric == MetricInfinity {
			continue
		}
		// Break ties by peer ID: a request must not follow map iteration order.
		if s.routes.feasible(key, route.advertised(), n.peer.ID) {
			if feasible == nil || n.peer.ID < feasible.peer.ID {
				feasible = n
			}
		} else if unfeasible == nil || n.peer.ID < unfeasible.peer.ID {
			unfeasible = n
		}
	}
	if feasible != nil {
		return feasible
	}
	return unfeasible
}

func sendTLVs(n *neighborState, key routeKey, tlvs []RawTLV, spent bool) []sendAction {
	if len(tlvs) == 0 {
		return nil
	}
	return []sendAction{{neighbor: n, dest: n.destination(), priority: priorityRequest,
		tlvs: tlvs, rollback: []tlvUndo{{key: key, spent: spent}}}}
}

func validTimestampGap(gap time.Duration) bool {
	return gap >= 0 && gap <= rttTimestampHorizon
}
