// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

package babel

import (
	"net/netip"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// Each authenticated ESP tunnel is a point-to-point Babel link. Speaker.mu
// protects this state, its registration, and all routes learned through it.
type neighborState struct {
	peer *netstack.Peer
	// identity is who the session's IKE_AUTH proved the peer to be, and extra the amount cap.babel cost.extra charges it
	identity             identity.Identity
	extra                uint16
	addr                 netip.Addr
	alive                bool
	helloTimedOut        bool
	lastHelloTime        time.Time
	lastHelloHold        time.Duration
	helloInterval        time.Duration
	unicastHelloTime     time.Time
	unicastHelloHold     time.Duration
	unicastHelloInterval time.Duration

	// multicastHistory is the Hello history of RFC 8966 Appendix A.1 for the
	// kind of Hello this tree sends, which Appendix A.2.2 reads the reception
	// probability off. nextHelloDue is when the next one is expected, so a
	// Hello that never arrives becomes a zero in the vector rather than
	// nothing at all: without the timer half, a link that goes quiet keeps
	// whatever quality its last Hello gave it until the neighbor expires.
	multicastHistory helloHistory
	nextHelloDue     time.Time

	// RFC 9616 timestamps: echo their latest Hello in our IHU. Their reply
	// may refer to an older local Hello, so local transmit history is unneeded.
	theirHelloTxTS uint32
	theirHelloRxTS uint32
	haveTheirHello bool
	sentHello      bool
	// helloSeqno is this node's Hello counter toward one neighbor. RFC 8966
	// section 4.6.5: "Every time a Hello is sent, the corresponding seqno
	// counter MUST be incremented." Each peer is its own point-to-point link
	// here, so each carries its own counter. A counter shared across
	// neighbors would repeat a seqno to a neighbor that draws an extra Hello
	// between two intervals.
	helloSeqno uint16
	// owed holds the prefixes this neighbor still needs a triggered update
	// for, RFC 8966 section 3.7.2. It is per neighbor rather than one set for
	// the speaker, because a packet is dropped per neighbor, and a shared set
	// put back would resend the triggered update to every neighbor for as long
	// as one is congested. Bounded by the route table, like advertised.
	owed map[routeKey]struct{}
	// nextTriggered is the earliest the next triggered update to this neighbor goes, see triggeredActions
	nextTriggered time.Time

	reportedCost     uint16
	haveReportedCost bool
	ihuExpiry        time.Time
	ihuHoldExpiry    time.Duration
	measuredRTT      time.Duration
	haveRTT          bool
	// rttExpiry is when a measurement that stopped arriving stops being used.
	// It takes the value of ihuExpiry, but only on an IHU that carried a
	// usable sample, so the two part company as soon as a neighbor keeps
	// sending IHUs without timestamps. deadlineLocked carries both for that
	// reason.
	//
	// The RFC 9616 timestamps are read off a wall clock, so a step makes
	// validTimestampGap reject every sample from then on, and without this the
	// neighbor would keep the last cost it computed for the life of the
	// session, which nothing can correct.
	rttExpiry time.Time

	// lastFullDump is when this neighbor was last answered with the whole
	// table, which rate-limits the answer to a wildcard route request.
	lastFullDump time.Time

	// advertised holds the prefixes this neighbor was last told were reachable
	// through us. A prefix that leaves the set is retracted explicitly rather
	// than left to expire, which matters most for split horizon: the neighbor
	// we now route through must stop routing back.
	advertised map[routeKey]struct{}

	// reassembly is this session's Babel packets that arrive in fragments, see receiveFragment
	reassembly reassembly
}

// destination is the neighbor's link-local address once it has spoken, and the
// Babel multicast group before that. Each ESP tunnel carries exactly one peer,
// so both reach the same node.
func (n *neighborState) destination() netip.Addr {
	if n.addr.IsValid() {
		return n.addr
	}
	return multicastGroup
}

func deadTimeout(interval time.Duration) time.Duration { return interval * holdHalves / 2 }

var neighborHoldNow = bootTime

func freshNeighborDeadline(now, deadline time.Duration) bool {
	return now < deadline
}

func (n *neighborState) helloExpiry() time.Time {
	var deadline time.Time
	if n.helloInterval > 0 {
		deadline = n.lastHelloTime.Add(deadTimeout(n.helloInterval))
	}
	if n.unicastHelloInterval > 0 {
		unicast := n.unicastHelloTime.Add(deadTimeout(n.unicastHelloInterval))
		if unicast.After(deadline) {
			deadline = unicast
		}
	}
	return deadline // either Hello class can keep the link alive
}

func (n *neighborState) helloHoldExpiry() time.Duration {
	var deadline time.Duration
	if n.helloInterval > 0 {
		deadline = n.lastHelloHold + deadTimeout(n.helloInterval)
	}
	if n.unicastHelloInterval > 0 {
		deadline = max(deadline, n.unicastHelloHold+deadTimeout(n.unicastHelloInterval))
	}
	return deadline
}

func (n *neighborState) isAlive(_ time.Time) bool {
	return n.alive && freshNeighborDeadline(neighborHoldNow(), n.helloHoldExpiry())
}

// forgetLink drops what this node learned about a neighbor's Hello stream, the
// flush of RFC 8966 Appendix A.1. It runs when liveness declares the neighbor
// down, because the timer half advanced the expected seqno in lockstep with
// the peer's counter: the first Hello back is in sequence, so the reboot reset
// on the receive path never fires and the link returns costed by its outage.
// It clears the scheduled promise too, so a later unscheduled Hello reads as
// the promiseless packet it is rather than as one still covered.
func (n *neighborState) forgetLink() {
	n.multicastHistory = helloHistory{}
	n.nextHelloDue = time.Time{}
	n.lastHelloTime, n.helloInterval = time.Time{}, 0
	n.lastHelloHold = 0
	n.unicastHelloTime, n.unicastHelloInterval = time.Time{}, 0
	n.unicastHelloHold = 0
}

// linkCost is C(A,B) of RFC 8966 section 3.4.3, the cost this node puts on the
// link for its own metric computation. It is the rxcost the neighbor reports
// plus this node's own round-trip penalty, which RFC 9616 section 4.2 feeds to
// exactly that computation, plus the neighbor's cost.extra amount. The penalty
// is not in what this node advertises: both ends measure the same round trip,
// so adding it at both would count it twice, and BIRD does not add it there
// either.
//
// It is at least 1 for a neighbor reporting an rxcost of zero, since section
// 3.4.3 has the cost "strictly positive", and M(c, m) of section 3.5.2 is then
// strictly monotonic, without which persistent routing loops are possible.
func (n *neighborState) linkCost(_ time.Time, cost CostParams) uint16 {
	now := neighborHoldNow()
	if !n.alive || !freshNeighborDeadline(now, n.helloHoldExpiry()) ||
		!n.haveReportedCost || !freshNeighborDeadline(now, n.ihuHoldExpiry) {
		return MetricInfinity
	}
	return max(1, addExtra(saturatingAdd(
		cost.linkQualityCost(&n.multicastHistory, n.reportedCost),
		cost.RTTPenalty(n.measuredRTT, n.haveRTT)), n.extra))
}
