// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package ike

import (
	"encoding/binary"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

type crossingModelSA uint8

const (
	crossingNone crossingModelSA = iota
	crossingOriginal
	crossingA
	crossingB
)

type crossingModelPhase uint8

const (
	crossingIdle crossingModelPhase = iota
	crossingRequestQueued
	crossingRequestSent
	crossingResponseSeen
	crossingDecidedWin
	crossingDecidedLose
	crossingDeleteQueued
	crossingDeleteSent
	crossingFinished
	crossingClosed
)

type crossingModelChain uint8

const (
	crossingNoChain crossingModelChain = iota
	crossingChainOpen
	crossingChainComplete
	crossingChainAbandoned
)

type crossingModelKind uint8

const (
	crossingNoRequest crossingModelKind = iota
	crossingRekey
	crossingFollowup
	crossingDeleteRequest
	crossingNext
)

type crossingModelAnswer uint8

const (
	crossingNoAnswer crossingModelAnswer = iota
	crossingCandidate
	crossingTemporary
	crossingEmptyDelete
	crossingOpenFollowup
)

type crossingModelDeadline uint8

const (
	crossingUnset crossingModelDeadline = iota
	crossingLifetime
	crossingReturnRetention
)

type crossingModelStage uint8

const (
	crossingNoMessage crossingModelStage = iota
	crossingRequestOnWire
	crossingAnswerMade
	crossingAnswerKept
	crossingAnswerLost
)

type crossingModelPending struct {
	kind  crossingModelKind
	sa    crossingModelSA
	mid   uint8
	sends uint8
}

type crossingModelReply struct {
	kind crossingModelAnswer
	mid  uint8
}

type crossingModelRecord struct {
	sa, replacement crossingModelSA
	mid             uint8
	bucket          uint8
}

type crossingModelEnd struct {
	current, old, collision, crossing, childOwner crossingModelSA
	phase                                         crossingModelPhase
	localChain, peerChain                         crossingModelChain
	registered, retired                           uint8
	localMID, peerMID                             [4]uint8
	last                                          [4]crossingModelReply
	recovery                                      crossingModelRecord
	hold                                          [4]uint8
	expired                                       [4]bool
	deadline                                      crossingModelDeadline
	peerCandidateExpired                          bool
	decisionHadCandidate                          bool
	decisionChoice                                crossingModelSA
	pending                                       crossingModelPending
	deleteTarget                                  crossingModelSA
	nextQueued, nextUsed                          bool
}

type crossingModelMessage struct {
	stage  crossingModelStage
	kind   crossingModelKind
	sa     crossingModelSA
	mid    uint8
	answer crossingModelAnswer
	sends  uint8
}

type crossingModel struct {
	end              [2]crossingModelEnd
	wire             [2]crossingModelMessage
	lowest           crossingModelSA
	chained          bool
	lifetime         bool
	earlyLifetime    bool
	requestFaultUsed bool
	answerFaultUsed  bool
	deleteFaultUsed  bool
}

type crossingModelAction uint8

const (
	crossingStart crossingModelAction = iota
	crossingQueueNext
	crossingSendRequest
	crossingDeliverRequest
	crossingKeepAnswer
	crossingDropRequest
	crossingDropAnswer
	crossingDeliverAnswer
	crossingRetryRequest
	crossingExhaustRequest
	crossingOpenChainFollowup
	crossingFinishFollowup
	crossingDecide
	crossingQueueDelete
	crossingSendDelete
	crossingDeliverDelete
	crossingDropDeleteAnswer
	crossingDeliverDeleteAnswer
	crossingRetryDelete
	crossingExhaustDelete
	crossingRetainOld
	crossingReleaseSPI
	crossingAdvanceDeadline
	crossingSweepUndated
	crossingExpireRetained
	crossingDispatchNext
)

func crossingModelOwn(end int) crossingModelSA   { return crossingModelSA(end + int(crossingA)) }
func crossingModelPeer(end int) crossingModelSA  { return crossingModelOwn(1 - end) }
func crossingModelMask(sa crossingModelSA) uint8 { return 1 << sa }

func newCrossingModel(lowest crossingModelSA, chained, lifetime, earlyLifetime bool) crossingModel {
	m := crossingModel{lowest: lowest, chained: chained, lifetime: lifetime, earlyLifetime: earlyLifetime}
	for end := range m.end {
		m.end[end] = crossingModelEnd{current: crossingOriginal, childOwner: crossingOriginal, registered: crossingModelMask(crossingOriginal)}
	}
	return m
}

func (m crossingModel) survivor(end int) crossingModelSA {
	e := m.end[end]
	if e.collision != crossingNone && m.lowest == crossingModelOwn(end) {
		return crossingModelPeer(end)
	}
	return crossingModelOwn(end)
}

func (e *crossingModelEnd) close() {
	e.retired |= e.registered
	e.registered = 0
	e.current, e.old, e.collision, e.crossing, e.childOwner = crossingNone, crossingNone, crossingNone, crossingNone, crossingNone
	e.pending = crossingModelPending{}
	e.nextQueued = false
	e.phase = crossingClosed
}

func (m crossingModel) step(end int, action crossingModelAction) (crossingModel, bool) {
	next := m
	e, peer, wire := &next.end[end], &next.end[1-end], &next.wire[end]
	own := crossingModelOwn(end)
	switch action {
	case crossingStart:
		if e.phase != crossingIdle || e.current != crossingOriginal {
			return m, false
		}
		e.phase = crossingRequestQueued
	case crossingQueueNext:
		if e.phase == crossingIdle || e.phase == crossingClosed || e.nextUsed {
			return m, false
		}
		e.nextQueued, e.nextUsed = true, true
	case crossingSendRequest:
		if e.phase != crossingRequestQueued || wire.stage != crossingNoMessage {
			return m, false
		}
		e.pending = crossingModelPending{kind: crossingRekey, sa: crossingOriginal, mid: e.localMID[crossingOriginal], sends: 1}
		e.localMID[crossingOriginal]++
		*wire = crossingModelMessage{stage: crossingRequestOnWire, kind: crossingRekey, sa: crossingOriginal, mid: e.pending.mid, sends: 1}
		e.phase = crossingRequestSent
	case crossingDropRequest:
		if wire.stage != crossingRequestOnWire || wire.kind != crossingRekey || next.requestFaultUsed {
			return m, false
		}
		next.requestFaultUsed = true
		wire.stage = crossingAnswerLost
	case crossingDeliverRequest:
		if wire.stage != crossingRequestOnWire || wire.kind != crossingRekey || peer.registered&crossingModelMask(crossingOriginal) == 0 {
			return m, false
		}
		wire.stage, wire.answer = crossingAnswerMade, crossingCandidate
		switch {
		case peer.current != crossingOriginal || peer.peerChain == crossingChainOpen:
			wire.answer = crossingTemporary
		case next.chained:
			wire.answer, peer.peerChain = crossingOpenFollowup, crossingChainOpen
		default:
			peer.registered |= crossingModelMask(own)
			if peer.phase > crossingIdle && peer.phase < crossingFinished {
				peer.collision, peer.crossing = own, own
				peer.hold[own] = 1
				if next.lifetime {
					peer.deadline = crossingLifetime
				}
			} else {
				peer.old, peer.current, peer.childOwner = crossingOriginal, own, own
				peer.hold[crossingOriginal] = 1
			}
		}
	case crossingKeepAnswer:
		if wire.stage != crossingAnswerMade || peer.phase == crossingClosed {
			return m, false
		}
		wire.stage = crossingAnswerKept
		peer.last[wire.sa] = crossingModelReply{wire.answer, wire.mid}
		peer.peerMID[wire.sa] = wire.mid + 1
		if peer.old == wire.sa && wire.kind == crossingRekey {
			peer.recovery = crossingModelRecord{sa: wire.sa, replacement: peer.current, mid: wire.mid, bucket: 1}
		}
	case crossingDropAnswer:
		if wire.stage != crossingAnswerKept || next.answerFaultUsed || wire.kind != crossingRekey {
			return m, false
		}
		next.answerFaultUsed, wire.stage = true, crossingAnswerLost
	case crossingDeliverAnswer:
		if wire.stage != crossingAnswerKept || e.pending.kind != wire.kind || e.pending.sa != wire.sa || e.pending.mid != wire.mid || e.phase == crossingClosed || e.retired&crossingModelMask(wire.sa) != 0 {
			return m, false
		}
		switch wire.answer {
		case crossingCandidate:
			e.registered |= crossingModelMask(own)
			e.phase = crossingResponseSeen
		case crossingOpenFollowup:
			e.localChain, e.phase = crossingChainOpen, crossingResponseSeen
		case crossingTemporary:
			if e.collision != crossingNone && e.crossing == e.collision {
				e.old, e.current, e.childOwner = crossingOriginal, e.collision, e.collision
				e.collision = crossingNone
				e.hold[crossingOriginal] = 1
			}
			e.phase = crossingFinished
		default:
			return m, false
		}
		e.pending = crossingModelPending{}
		*wire = crossingModelMessage{}
	case crossingRetryRequest:
		if e.pending.kind != crossingRekey || e.pending.sends >= 2 || wire.stage == crossingAnswerKept || wire.stage == crossingAnswerMade && peer.phase != crossingClosed {
			return m, false
		}
		e.pending.sends++
		wire.sends++
		if peer.phase == crossingClosed || peer.registered&crossingModelMask(wire.sa) == 0 {
			wire.stage = crossingAnswerLost
		} else if peer.last[wire.sa].kind != crossingNoAnswer && peer.last[wire.sa].mid == wire.mid {
			wire.answer, wire.stage = peer.last[wire.sa].kind, crossingAnswerKept
		} else {
			wire.stage = crossingRequestOnWire
		}
	case crossingExhaustRequest:
		if e.pending.kind != crossingRekey || e.pending.sends != 2 || wire.stage == crossingAnswerKept || wire.stage == crossingAnswerMade && peer.registered&crossingModelMask(wire.sa) != 0 {
			return m, false
		}
		e.close()
		*wire = crossingModelMessage{}
	case crossingOpenChainFollowup:
		if e.localChain != crossingChainOpen || e.phase != crossingResponseSeen || wire.stage != crossingNoMessage {
			return m, false
		}
		e.pending = crossingModelPending{kind: crossingFollowup, sa: crossingOriginal, mid: e.localMID[crossingOriginal], sends: 1}
		e.localMID[crossingOriginal]++
		*wire = crossingModelMessage{stage: crossingRequestOnWire, kind: crossingFollowup, sa: crossingOriginal, mid: e.pending.mid, sends: 1}
	case crossingFinishFollowup:
		if e.localChain != crossingChainOpen || e.phase != crossingResponseSeen || e.pending.kind != crossingFollowup || wire.kind != crossingFollowup || wire.stage != crossingRequestOnWire || peer.peerChain != crossingChainOpen || peer.current != crossingOriginal {
			return m, false
		}
		e.localChain, peer.peerChain = crossingChainComplete, crossingChainComplete
		peer.peerMID[crossingOriginal]++
		e.pending = crossingModelPending{}
		*wire = crossingModelMessage{}
		e.registered |= crossingModelMask(own)
		peer.registered |= crossingModelMask(own)
		if peer.phase > crossingIdle && peer.phase < crossingFinished {
			peer.collision, peer.crossing = own, own
			peer.hold[own] = 1
			if next.lifetime {
				peer.deadline = crossingLifetime
			}
		} else {
			peer.old, peer.current, peer.childOwner = crossingOriginal, own, own
			peer.hold[crossingOriginal] = 1
		}
	case crossingDecide:
		if e.phase != crossingResponseSeen || next.chained && e.localChain != crossingChainComplete {
			return m, false
		}
		e.decisionHadCandidate = e.collision != crossingNone
		if e.peerCandidateExpired {
			// an expired peer candidate cannot win a crossing
			e.decisionChoice, e.collision, e.deleteTarget = crossingNone, own, own
			e.hold[own] = 1
			e.phase = crossingDecidedLose
			break
		}
		winner := next.survivor(end)
		e.decisionChoice = winner
		if winner == own {
			e.old, e.current, e.childOwner = crossingOriginal, own, own
			e.hold[crossingOriginal] = 1
			e.phase, e.deleteTarget = crossingDecidedWin, crossingOriginal
		} else {
			e.old, e.current, e.childOwner, e.collision = crossingOriginal, winner, winner, own
			e.hold[crossingOriginal], e.hold[own] = 1, 1
			e.phase, e.deleteTarget = crossingDecidedLose, own
		}
		if e.old == crossingOriginal && e.last[crossingOriginal].kind != crossingNoAnswer {
			e.recovery = crossingModelRecord{sa: crossingOriginal, replacement: winner, mid: e.last[crossingOriginal].mid, bucket: 1}
		}
	case crossingQueueDelete:
		if e.phase != crossingDecidedWin && e.phase != crossingDecidedLose {
			return m, false
		}
		e.pending = crossingModelPending{kind: crossingDeleteRequest, sa: e.deleteTarget}
		e.phase = crossingDeleteQueued
	case crossingSendDelete:
		if e.phase != crossingDeleteQueued || wire.stage != crossingNoMessage {
			return m, false
		}
		e.pending.mid, e.pending.sends = e.localMID[e.pending.sa], 1
		e.localMID[e.pending.sa]++
		*wire = crossingModelMessage{stage: crossingRequestOnWire, kind: crossingDeleteRequest, sa: e.pending.sa, mid: e.pending.mid, sends: 1}
		e.phase = crossingDeleteSent
	case crossingDeliverDelete:
		if wire.kind != crossingDeleteRequest || wire.stage != crossingRequestOnWire || peer.registered&crossingModelMask(wire.sa) == 0 {
			return m, false
		}
		wire.stage, wire.answer = crossingAnswerKept, crossingEmptyDelete
		peer.last[wire.sa] = crossingModelReply{crossingEmptyDelete, wire.mid}
		peer.peerMID[wire.sa] = wire.mid + 1
		if peer.old == wire.sa {
			peer.old = crossingNone
		} else if peer.collision == wire.sa {
			peer.collision = crossingNone
		} else if peer.current == wire.sa {
			if peer.collision != crossingNone && peer.phase < crossingFinished {
				peer.current, peer.childOwner, peer.collision = peer.collision, peer.collision, crossingNone
				peer.phase, peer.pending = crossingFinished, crossingModelPending{}
				next.wire[1-end] = crossingModelMessage{}
			} else {
				peer.close()
				next.wire[1-end] = crossingModelMessage{}
			}
		}
		if wire.sa != peer.current && wire.sa != peer.old && wire.sa != peer.collision {
			peer.retired |= crossingModelMask(wire.sa)
			peer.registered &^= crossingModelMask(wire.sa)
		}
	case crossingDropDeleteAnswer:
		if wire.kind != crossingDeleteRequest || wire.stage != crossingAnswerKept || next.deleteFaultUsed {
			return m, false
		}
		next.deleteFaultUsed, wire.stage = true, crossingAnswerLost
	case crossingDeliverDeleteAnswer:
		if wire.kind != crossingDeleteRequest || wire.stage != crossingAnswerKept || e.pending.kind != crossingDeleteRequest || wire.sa != e.pending.sa || wire.mid != e.pending.mid {
			return m, false
		}
		if e.old == wire.sa {
			e.old = crossingNone
		} else if e.collision == wire.sa {
			e.collision = crossingNone
		}
		if e.current != wire.sa {
			e.retired |= crossingModelMask(wire.sa)
			e.registered &^= crossingModelMask(wire.sa)
		}
		if e.peerCandidateExpired && wire.sa == own {
			e.close()
		} else {
			e.pending, e.phase = crossingModelPending{}, crossingFinished
		}
		*wire = crossingModelMessage{}
	case crossingRetryDelete:
		if wire.kind != crossingDeleteRequest || e.pending.kind != crossingDeleteRequest || e.pending.sends != 1 || wire.stage == crossingAnswerKept {
			return m, false
		}
		e.pending.sends, wire.sends = 2, 2
		if peer.registered&crossingModelMask(wire.sa) != 0 {
			wire.stage = crossingRequestOnWire
		}
	case crossingExhaustDelete:
		if wire.kind != crossingDeleteRequest || e.pending.sends != 2 || wire.stage == crossingAnswerKept || wire.stage == crossingRequestOnWire && peer.registered&crossingModelMask(wire.sa) != 0 {
			return m, false
		}
		if e.collision == wire.sa {
			e.collision = crossingNone
			e.retired |= crossingModelMask(wire.sa)
			e.registered &^= crossingModelMask(wire.sa)
		}
		if e.peerCandidateExpired && wire.sa == own {
			e.close()
		} else {
			e.pending, e.phase = crossingModelPending{}, crossingFinished
		}
		*wire = crossingModelMessage{}
	case crossingRetainOld:
		if e.old == crossingNone || e.hold[e.old] != 0 {
			return m, false
		}
		e.hold[e.old] = 1
	case crossingReleaseSPI:
		for sa := crossingOriginal; sa <= crossingB; sa++ {
			if e.registered&crossingModelMask(sa) == 0 || sa == e.current || sa == e.old || sa == e.collision || sa == own && e.phase == crossingResponseSeen {
				continue
			}
			e.registered &^= crossingModelMask(sa)
			return next, true
		}
		return m, false
	case crossingSweepUndated:
		if next.lifetime || e.phase >= crossingFinished || e.crossing == crossingNone || e.collision != e.crossing || e.deadline != crossingUnset {
			return m, false
		}
	case crossingAdvanceDeadline:
		for sa := crossingOriginal; sa <= crossingB; sa++ {
			if e.hold[sa] == 1 {
				e.hold[sa] = 2
				return next, true
			}
		}
		if e.recovery.bucket == 1 {
			e.recovery.bucket = 2
			return next, true
		}
		return m, false
	case crossingExpireRetained:
		for sa := crossingOriginal; sa <= crossingB; sa++ {
			if e.hold[sa] != 2 || sa != e.old && sa != e.collision || e.crossing == sa && e.deadline == crossingUnset || e.recovery.sa == sa && e.recovery.bucket == 1 || sa == e.old && e.pending.kind == crossingDeleteRequest && !next.lifetime {
				continue
			}
			if sa == e.old {
				e.old = crossingNone
			} else {
				e.collision = crossingNone
				if e.crossing == sa {
					e.peerCandidateExpired = true
				}
			}
			e.expired[sa] = true
			e.retired |= crossingModelMask(sa)
			e.registered &^= crossingModelMask(sa)
			return next, true
		}
		return m, false
	case crossingDispatchNext:
		if e.phase != crossingFinished || !e.nextQueued {
			return m, false
		}
		e.nextQueued = false
		e.localMID[e.current]++
	default:
		return m, false
	}
	if e.phase == crossingFinished && e.crossing != crossingNone {
		if e.collision == e.crossing && (e.deadline == crossingUnset || e.deadline == crossingLifetime && !next.earlyLifetime) {
			e.deadline = crossingReturnRetention
		}
		e.crossing = crossingNone
	}
	return next, true
}

func crossingDeadlineSnapshot(t *testing.T, e *ikeCrossingEnd) (*ikeContext, *ikeContext, *ikeContext, time.Time, uint32, uint32) {
	t.Helper()
	synctest.Wait()
	e.s.stateMu.RLock()
	current, old, candidate, crossing, by := e.s.current, e.s.old, e.s.collision, e.s.crossing, e.s.collisionBy
	peerMID := e.old.nextPeerMID
	e.s.stateMu.RUnlock()
	e.old.localMIDMu.Lock()
	localMID := e.old.nextLocalMID
	e.old.localMIDMu.Unlock()
	if crossing != nil && crossing != candidate && candidate != nil {
		t.Fatal("crossing does not name its retained candidate")
	}
	return current, old, candidate, by, localMID, peerMID
}

func TestCrossingPeerCandidateDeadlineStartsAtItsLifetime(t *testing.T) {
	for _, lifetime := range []time.Duration{0, 2 * time.Second} {
		t.Run(fmt.Sprint(lifetime), bubble.Run(func(t *testing.T) {
			c := newIKECrossingAfter(t, false, 0, func(c *ikeCrossing) {
				c.a.s.timing.IKERekeyInterval = lifetime
				c.b.s.timing.IKERekeyInterval = lifetime
			})
			toA := c.answer(t, c.a, c.b)
			toB := c.answer(t, c.b, c.a)
			for _, e := range []*ikeCrossingEnd{c.a, c.b} {
				current, old, candidate, by, localMID, peerMID := crossingDeadlineSnapshot(t, e)
				if current != e.old || old != nil || candidate == nil || localMID != 0 || peerMID != 0 {
					t.Fatalf("candidate placement changed old or its message IDs: current %p old %p candidate %p local %d peer %d", current, old, candidate, localMID, peerMID)
				}
				if lifetime == 0 && !by.IsZero() || lifetime != 0 && !by.Equal(candidate.established.Add(lifetime)) {
					t.Fatalf("candidate placement deadline %v, candidate lifetime %v", by, candidate.established.Add(lifetime))
				}
				if err := e.other.RegisterIKE(candidate.spiI); err == nil {
					e.other.UnregisterIKE(candidate.spiI)
					t.Fatal("peer candidate was not routed while local rekey was outstanding")
				}
			}
			var pairs [4]crossingObservedPair
			if lifetime == 0 {
				m := crossingModelSeed(t, crossingA, false, false, false, ikeCrossingRequestsFirst)
				pairs = [4]crossingObservedPair{
					{}, {c.a.old.spiI, c.a.old.spiR},
					{binary.BigEndian.Uint64(offerOf(t, c.a.pending.inner)[0].SPI), c.b.s.collision.spiR},
					{binary.BigEndian.Uint64(offerOf(t, c.b.pending.inner)[0].SPI), c.a.s.collision.spiR},
				}
				for sweep := range 2 {
					if sweep == 1 {
						time.Sleep(retainedContextDeadline + pastRetentionBy)
					}
					for side, end := range [2]*ikeCrossingEnd{c.a, c.b} {
						next, ok := m.step(side, crossingSweepUndated)
						if !ok {
							t.Fatalf("end %d cannot sweep its undated peer candidate", side)
						}
						m = next
						end.s.expireRetainedContexts(time.Now())
						current, old, candidate, by, _, _ := crossingDeadlineSnapshot(t, end)
						if current != end.old || old != nil || candidate == nil ||
							candidate.spiI != pairs[crossingModelPeer(side)].spiI || !by.IsZero() {
							t.Fatalf("end %d swept its undated peer candidate: current %p old %p candidate %p deadline %v",
								side, current, old, candidate, by)
						}
					}
				}
			}
			c.takes(t, c.a, toA)
			c.takes(t, c.b, toB)
			c.finish(t)
			if lifetime == 0 {
				c.keepOne(t, pairs[crossingB].spiI, pairs[crossingA].spiI, pairs[crossingB].spiI)
			}
		}))
	}
}

func TestCrossingPeerCandidateDeadlineDoesNotGrowAtReturn(t *testing.T) {
	for _, lifetime := range []time.Duration{0, 2 * time.Second, 2 * retainedContextDeadline} {
		t.Run(fmt.Sprint(lifetime), bubble.Run(func(t *testing.T) {
			c := newIKECrossingAfter(t, false, 2, func(c *ikeCrossing) {
				c.a.s.timing.IKERekeyInterval = lifetime
				c.b.s.timing.IKERekeyInterval = lifetime
			})
			toA := c.answer(t, c.a, c.b)
			toB := c.answer(t, c.b, c.a)
			_, _, candidate, before, _, _ := crossingDeadlineSnapshot(t, c.a)
			m := crossingModelSeed(t, crossingB, false, lifetime > 0, lifetime == 2*time.Second, ikeCrossingRequestsFirst)
			for _, action := range []crossingModelAction{crossingDeliverAnswer, crossingDecide, crossingQueueDelete, crossingSendDelete} {
				next, ok := m.step(0, action)
				if !ok {
					t.Fatalf("reference transition %d did not follow the crossing", action)
				}
				m = next
			}
			c.takes(t, c.a, toA)
			if c.a.pending == nil {
				t.Fatal("old-SA Delete was not queued")
			}
			returned := time.Now()
			deletion := c.answer(t, c.a, c.b)
			for _, action := range []crossingModelAction{crossingDeliverDelete, crossingDeliverDeleteAnswer} {
				next, ok := m.step(0, action)
				if !ok {
					t.Fatalf("reference transition %d did not finish the old-SA Delete", action)
				}
				m = next
			}
			c.takes(t, c.a, deletion)
			_, _, kept, after, _, _ := crossingDeadlineSnapshot(t, c.a)
			if kept != candidate {
				t.Fatal("peer candidate was not held after local rekey returned")
			}
			want := returned.Add(retainedContextDeadline)
			if lifetime > 0 && candidate.established.Add(lifetime).Before(want) {
				want = candidate.established.Add(lifetime)
			}
			if !after.Equal(want) || !before.IsZero() && after.After(before) {
				t.Fatalf("candidate deadline after return %v, want %v, placement bound %v", after, want, before)
			}
			deadlineKind := crossingReturnRetention
			if lifetime == 2*time.Second {
				deadlineKind = crossingLifetime
			}
			if m.end[0].collision != crossingB || m.end[0].deadline != deadlineKind {
				t.Fatalf("reference candidate at return %d with deadline kind %d, want %d/%d",
					m.end[0].collision, m.end[0].deadline, crossingB, deadlineKind)
			}
			if !c.b.ended {
				c.takes(t, c.b, toB)
			}
			c.finish(t)
		}))
	}
}

func TestCrossingExpiredPeerCandidatesCloseWithoutAdoption(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		c := newIKECrossingAfter(t, false, 0, func(c *ikeCrossing) {
			c.a.s.timing.IKERekeyInterval = 2 * time.Second
			c.b.s.timing.IKERekeyInterval = 2 * time.Second
		})
		toA := c.answer(t, c.a, c.b)
		toB := c.answer(t, c.b, c.a)
		m := crossingModelSeed(t, crossingA, false, true, true, ikeCrossingRequestsFirst)
		offers := [4]uint64{0, c.a.old.spiI, binary.BigEndian.Uint64(offerOf(t, c.a.pending.inner)[0].SPI), binary.BigEndian.Uint64(offerOf(t, c.b.pending.inner)[0].SPI)}
		for side, e := range []*ikeCrossingEnd{c.a, c.b} {
			_, _, candidate, by, _, _ := crossingDeadlineSnapshot(t, e)
			if candidate == nil || candidate.spiI != offers[m.end[side].collision] || by.IsZero() {
				t.Fatalf("end %d did not place the peer candidate selected by the reference transition", side)
			}
		}
		time.Sleep(3 * time.Second)
		for _, e := range []*ikeCrossingEnd{c.a, c.b} {
			e.s.expireRetainedContexts(time.Now())
			side := 0
			if e == c.b {
				side = 1
			}
			var enabled bool
			m, enabled = m.step(side, crossingAdvanceDeadline)
			if !enabled {
				t.Fatal("peer-candidate lifetime did not advance")
			}
			m, enabled = m.step(side, crossingExpireRetained)
			if !enabled || !m.end[side].peerCandidateExpired || m.end[side].collision != crossingNone {
				t.Fatal("reference transition did not drop the expired peer candidate")
			}
			current, old, candidate, _, localMID, peerMID := crossingDeadlineSnapshot(t, e)
			if current != e.old || old != nil || candidate != nil || localMID != 0 || peerMID != 0 {
				t.Fatalf("expired peer candidate remained usable before the local answer: current %p old %p candidate %p local %d peer %d", current, old, candidate, localMID, peerMID)
			}
			e.s.stateMu.RLock()
			nonceRecorded := e.s.localRekey != nil && len(e.s.localRekey.peerNonce) != 0
			e.s.stateMu.RUnlock()
			if !nonceRecorded {
				t.Fatal("peer nonce history was lost with the expired candidate")
			}
			if err := e.other.RegisterIKE(offers[crossingModelPeer(side)]); err != nil {
				t.Fatalf("expired peer candidate remains routed: %v", err)
			}
			e.other.UnregisterIKE(offers[crossingModelPeer(side)])
		}
		c.takes(t, c.a, toA)
		c.takes(t, c.b, toB)
		c.finish(t)
		for side, e := range []*ikeCrossingEnd{c.a, c.b} {
			var enabled bool
			m, enabled = m.step(side, crossingDeliverAnswer)
			if !enabled {
				t.Fatal("held answer no longer matches the reference rekey request")
			}
			m, enabled = m.step(side, crossingDecide)
			if !enabled || m.end[side].decisionHadCandidate || m.end[side].decisionChoice != crossingNone ||
				m.end[side].current != crossingOriginal || m.end[side].collision != crossingModelOwn(side) {
				t.Fatal("expired crossing selected a current candidate instead of deleting its own")
			}
			if !e.ended {
				t.Fatal("the local rekey did not return after deleting its candidate")
			}
			if ended, ok := errors.AsType[*saEnding](e.outcome); !ok || ended.reason != "collision expired" {
				t.Fatalf("the expired crossing did not fail closed: %v", e.outcome)
			}
			if got := e.s.currentContext(); got != e.old {
				t.Fatalf("end %d adopted an abandoned candidate instead of keeping the old SA until close", side)
			}
			if e.s.mux.IsClosed() {
				t.Fatal("the fixture closed the mux before checking candidate SPI release")
			}
			for _, spi := range offers[crossingA:] {
				if err := e.other.RegisterIKE(spi); err != nil {
					t.Errorf("end %d retained an abandoned candidate SPI %016x: %v", side, spi, err)
				} else {
					e.other.UnregisterIKE(spi)
				}
			}
		}
		for side, e := range []*ikeCrossingEnd{c.a, c.b} {
			for _, action := range []crossingModelAction{crossingQueueDelete, crossingSendDelete, crossingRetryDelete, crossingExhaustDelete} {
				var enabled bool
				m, enabled = m.step(side, action)
				if !enabled {
					t.Fatalf("end %d cannot complete the expired candidate's Delete transition %d", side, action)
				}
				if err := m.check(); err != nil {
					t.Fatal(err)
				}
			}
			// the fixture owns the rekeys, so mirror Run's close after checking their saEnding results
			e.s.mux.Close()
			if !e.s.mux.IsClosed() || m.end[side].phase != crossingClosed {
				t.Fatalf("end %d remained open after its expired crossing", side)
			}
		}
		if a, b := c.a.s.currentContext(), c.b.s.currentContext(); a.spiI != b.spiI || a.spiR != b.spiR {
			t.Fatalf("expired crossing left different current SPIs before closure: %016x:%016x and %016x:%016x", a.spiI, a.spiR, b.spiI, b.spiR)
		}
	})(t)
}

func (m crossingModel) check() error {
	for side := range m.end {
		e := m.end[side]
		if e.phase != crossingClosed && (e.current == crossingNone || e.childOwner != e.current || e.registered&crossingModelMask(e.current) == 0) {
			return fmt.Errorf("end %d has no routed current Child SA owner: %+v", side, e)
		}
		if e.registered&e.retired != 0 || e.retired&crossingModelMask(e.current) != 0 && e.phase != crossingClosed {
			return fmt.Errorf("end %d resurrected a retired SPI: %+v", side, e)
		}
		for _, sa := range []crossingModelSA{e.old, e.collision} {
			if sa != crossingNone && (sa == e.current || e.retired&crossingModelMask(sa) != 0 || e.registered&crossingModelMask(sa) == 0) {
				return fmt.Errorf("end %d lost or duplicated a retained SA: %+v", side, e)
			}
		}
		if e.peerCandidateExpired && e.crossing != crossingNone && e.collision == e.crossing {
			return fmt.Errorf("end %d restored an expired peer candidate", side)
		}
		if e.crossing != crossingNone && e.collision == e.crossing && (m.lifetime && e.deadline == crossingUnset || !m.lifetime && e.deadline != crossingUnset) {
			return fmt.Errorf("end %d placed the crossing candidate with the wrong deadline", side)
		}
		for sa := crossingOriginal; sa <= crossingB; sa++ {
			if e.localMID[sa] > 3 || e.peerMID[sa] > 3 {
				return fmt.Errorf("end %d exceeded the bounded Message ID on SA %d: local %d peer %d", side, sa, e.localMID[sa], e.peerMID[sa])
			}
			if e.expired[sa] && e.registered&crossingModelMask(sa) != 0 {
				return fmt.Errorf("end %d restored expired SA %d to the routing table", side, sa)
			}
		}
		w := m.wire[side]
		if w.stage != crossingNoMessage && e.pending.kind != w.kind || w.stage != crossingNoMessage && (e.pending.mid != w.mid || e.pending.sa != w.sa) {
			return fmt.Errorf("end %d matched the wrong SA, Message ID or request kind: %+v %+v", side, e.pending, w)
		}
	}
	return nil
}

func crossingModelSeed(t *testing.T, lowest crossingModelSA, chained, lifetime, earlyLifetime bool, order int) crossingModel {
	t.Helper()
	m := newCrossingModel(lowest, chained, lifetime, earlyLifetime)
	apply := func(side int, actions ...crossingModelAction) {
		for _, action := range actions {
			next, enabled := m.step(side, action)
			if !enabled {
				t.Fatalf("order %d cannot perform transition %d on end %d: %+v", order, action, side, m)
			}
			m = next
			if err := m.check(); err != nil {
				t.Fatal(err)
			}
		}
	}
	for side := range m.end {
		apply(side, crossingStart, crossingSendRequest)
	}
	switch order {
	case ikeCrossingRequestsFirst:
		for side := range m.end {
			apply(side, crossingDeliverRequest, crossingKeepAnswer)
		}
		if chained {
			for side := range m.end {
				apply(side, crossingDeliverAnswer, crossingOpenChainFollowup)
			}
			for side := range m.end {
				apply(side, crossingFinishFollowup)
			}
		}
	case ikeCrossingAnswerFirst, ikeCrossingAnswerDuringCheck:
		apply(0, crossingDeliverRequest, crossingKeepAnswer, crossingDeliverAnswer)
		if chained {
			apply(0, crossingOpenChainFollowup, crossingFinishFollowup)
		}
		apply(0, crossingDecide, crossingQueueDelete)
		apply(1, crossingDeliverRequest, crossingKeepAnswer)
	case ikeCrossingRequestLost:
		apply(0, crossingDropRequest)
		apply(1, crossingDeliverRequest, crossingKeepAnswer, crossingDeliverAnswer)
		if chained {
			apply(1, crossingOpenChainFollowup, crossingFinishFollowup)
		}
		apply(1, crossingDecide, crossingQueueDelete)
	default:
		t.Fatalf("unknown crossing order %d", order)
	}
	return m
}

var crossingModelActions = [...]crossingModelAction{
	crossingQueueNext, crossingDeliverAnswer, crossingDropAnswer, crossingRetryRequest,
	crossingExhaustRequest, crossingOpenChainFollowup, crossingFinishFollowup,
	crossingDecide, crossingQueueDelete, crossingSendDelete, crossingDeliverDelete,
	crossingDropDeleteAnswer, crossingDeliverDeleteAnswer, crossingRetryDelete,
	crossingExhaustDelete, crossingReleaseSPI, crossingAdvanceDeadline,
	crossingExpireRetained, crossingDispatchNext,
}

func crossingExploreCandidateBounds(t *testing.T) {
	explored := make(map[crossingModel]bool)
	for _, chained := range []bool{false, true} {
		for order := range ikeCrossingOrders {
			for lowest := range 4 {
				for _, lifetime := range []bool{false, true} {
					for _, early := range []bool{false, true} {
						if !lifetime && early {
							continue
						}
						name := fmt.Sprintf("chain=%t/order=%d/lowest=%d/lifetime=%t/early=%t", chained, order, lowest, lifetime, early)
						t.Run(name, func(t *testing.T) {
							lowestSA := crossingB
							if lowest < 2 {
								lowestSA = crossingA
							}
							initial := crossingModelSeed(t, lowestSA, chained, lifetime, early, order)
							if explored[initial] {
								return
							}
							explored[initial] = true
							states := []crossingModel{initial}
							seen := map[crossingModel]int{initial: 0}
							edges := make([][]int, 1)
							for i := 0; i < len(states); i++ {
								state := states[i]
								for side := range state.end {
									for _, action := range crossingModelActions {
										next, enabled := state.step(side, action)
										if !enabled {
											continue
										}
										if err := next.check(); err != nil {
											t.Fatalf("state %d, end %d, action %d: %v", i, side, action, err)
										}
										for checkedSide := range state.end {
											if state.end[checkedSide].retired&^next.end[checkedSide].retired != 0 {
												t.Fatalf("state %d, end %d, action %d resurrected a retired SPI", i, side, action)
											}
										}
										j, ok := seen[next]
										if !ok {
											j = len(states)
											seen[next] = j
											states = append(states, next)
											edges = append(edges, nil)
										}
										edges[i] = append(edges[i], j)
									}
								}
								if len(edges[i]) == 0 {
									for side := range state.end {
										e := state.end[side]
										if e.phase != crossingClosed && e.collision != crossingNone && e.hold[e.collision] == 2 && e.deadline != crossingUnset {
											t.Fatalf("terminal state %d blocks end %d: %+v", i, side, e)
										}
									}
								}
							}
							crossingModelCheckComponents(t, states, edges)
						})
					}
				}
			}
		}
	}
}

func crossingModelCheckComponents(t *testing.T, states []crossingModel, edges [][]int) {
	t.Helper()
	index := make([]int, len(states))
	low := make([]int, len(states))
	onStack := make([]bool, len(states))
	stack := make([]int, 0, len(states))
	nextIndex := 0
	var visit func(int)
	visit = func(i int) {
		nextIndex++
		index[i], low[i] = nextIndex, nextIndex
		stack, onStack[i] = append(stack, i), true
		for _, j := range edges[i] {
			if index[j] == 0 {
				visit(j)
				low[i] = min(low[i], low[j])
			} else if onStack[j] {
				low[i] = min(low[i], index[j])
			}
		}
		if low[i] != index[i] {
			return
		}
		size, pending := 0, false
		for {
			j := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			onStack[j] = false
			size++
			for side := range states[j].end {
				e := states[j].end[side]
				pending = pending || e.phase != crossingClosed && e.collision != crossingNone && e.hold[e.collision] == 2 && e.deadline != crossingUnset
			}
			if j == i {
				break
			}
		}
		if size > 1 && pending {
			t.Fatalf("%d-state cycle can retain a candidate past its bound at state %d", size, i)
		}
	}
	for i := range states {
		if index[i] == 0 {
			visit(i)
		}
	}
}

type crossingObservedPair struct {
	spiI, spiR uint64
}

func crossingPairOf(t *testing.T, ctx *ikeContext, pairs [4]crossingObservedPair) crossingModelSA {
	t.Helper()
	if ctx == nil {
		return crossingNone
	}
	for sa := crossingOriginal; sa <= crossingB; sa++ {
		if ctx.spiI == pairs[sa].spiI && ctx.spiR == pairs[sa].spiR {
			return sa
		}
	}
	t.Fatalf("IKE SA %016x:%016x is not a candidate in the crossing", ctx.spiI, ctx.spiR)
	return crossingNone
}

func crossingCompareSession(t *testing.T, c *ikeCrossing, m crossingModel, pairs [4]crossingObservedPair, lifetime time.Duration) {
	t.Helper()
	synctest.Wait()
	for side, end := range [2]*ikeCrossingEnd{c.a, c.b} {
		end.s.stateMu.RLock()
		current, old, collision, record := end.s.current, end.s.old, end.s.collision, end.s.recovery
		deadline := end.s.collisionBy
		peerMID := end.old.nextPeerMID
		keptAnswer := end.old.lastPeer.response != nil
		end.s.stateMu.RUnlock()
		want := m.end[side]
		if want.phase == crossingClosed {
			if !end.s.mux.IsClosed() {
				t.Fatalf("end %d has not closed after the reference retired its IKE SAs", side)
			}
			for sa := crossingOriginal; sa <= crossingB; sa++ {
				if err := end.other.RegisterIKE(pairs[sa].spiI); err != nil {
					t.Fatalf("end %d still routes closed SA %d: %v", side, sa, err)
				}
				end.other.UnregisterIKE(pairs[sa].spiI)
			}
			continue
		}
		gotCurrent := crossingPairOf(t, current, pairs)
		gotOld := crossingPairOf(t, old, pairs)
		gotCollision := crossingPairOf(t, collision, pairs)
		if gotCurrent != want.current || gotOld != want.old || gotCollision != want.collision {
			t.Fatalf("end %d current/old/collision %d/%d/%d, reference transition expects %d/%d/%d",
				side, gotCurrent, gotOld, gotCollision, want.current, want.old, want.collision)
		}
		if peerMID != uint32(want.peerMID[crossingOriginal]) || keptAnswer != (want.last[crossingOriginal].kind != crossingNoAnswer) {
			t.Fatalf("end %d peer Message ID %d, answer kept %t, want %d/%t", side, peerMID, keptAnswer,
				want.peerMID[crossingOriginal], want.last[crossingOriginal].kind != crossingNoAnswer)
		}
		if (record.replaced != nil) != (want.recovery.sa != crossingNone) ||
			record.replaced != nil && (record.replaced != end.old || record.mid != uint32(want.recovery.mid)) {
			t.Fatalf("end %d old-SA recovery record does not match the crossing transition", side)
		}
		if want.crossing != crossingNone && want.collision == want.crossing {
			switch want.deadline {
			case crossingUnset:
				if !deadline.IsZero() {
					t.Fatalf("end %d undated crossing candidate has deadline %v", side, deadline)
				}
			case crossingLifetime:
				if collision == nil || !deadline.Equal(collision.established.Add(lifetime)) {
					t.Fatalf("end %d crossing candidate deadline %v, want its lifetime", side, deadline)
				}
			}
		}
		for sa := crossingOriginal; sa <= crossingB; sa++ {
			err := end.other.RegisterIKE(pairs[sa].spiI)
			registered := err != nil
			if err == nil {
				end.other.UnregisterIKE(pairs[sa].spiI)
			}
			if registered != (want.registered&crossingModelMask(sa) != 0) {
				t.Fatalf("end %d SPI %016x registered %t, crossing transition expects %t", side, pairs[sa].spiI, registered, want.registered&crossingModelMask(sa) != 0)
			}
		}
	}
}

func TestCrossingCandidatePrefixesMatchSurvivorOrClosedSessions(t *testing.T) {
	for lowest := range 4 {
		for first := range 2 {
			t.Run(fmt.Sprintf("lowest=%d/first=%d", lowest, first), bubble.Run(func(t *testing.T) {
				const lifetime = 2 * time.Second
				c := newIKECrossingAfter(t, false, lowest, func(c *ikeCrossing) {
					c.a.s.timing.IKERekeyInterval = lifetime
					c.b.s.timing.IKERekeyInterval = lifetime
				})
				rawA, atB := c.sealed(t, c.a, c.b)
				toA := c.deliver(t, c.b, atB, rawA)
				rawB, atA := c.sealed(t, c.b, c.a)
				toB := c.deliver(t, c.a, atA, rawB)
				if toA == nil || toB == nil {
					t.Fatal("a crossing rekey received no answer")
				}
				lowestSA := crossingB
				if lowest < 2 {
					lowestSA = crossingA
				}
				m := crossingModelSeed(t, lowestSA, false, true, true, ikeCrossingRequestsFirst)
				pairs := [4]crossingObservedPair{
					{}, {c.a.old.spiI, c.a.old.spiR},
					{binary.BigEndian.Uint64(offerOf(t, c.a.pending.inner)[0].SPI), c.b.s.collision.spiR},
					{binary.BigEndian.Uint64(offerOf(t, c.b.pending.inner)[0].SPI), c.a.s.collision.spiR},
				}
				crossingCompareSession(t, c, m, pairs, lifetime)
				time.Sleep(3 * time.Second)
				for side, end := range [2]*ikeCrossingEnd{c.a, c.b} {
					end.s.expireRetainedContexts(time.Now())
					var ok bool
					m, ok = m.step(side, crossingAdvanceDeadline)
					if !ok {
						t.Fatal("candidate lifetime did not advance")
					}
					m, ok = m.step(side, crossingExpireRetained)
					if !ok {
						t.Fatal("peer candidate did not expire")
					}
					crossingCompareSession(t, c, m, pairs, lifetime)
				}
				ends := [2]*ikeCrossingEnd{c.a, c.b}
				answers := [2][]RawPayload{toA, toB}
				for _, side := range [2]int{first, 1 - first} {
					c.takes(t, ends[side], answers[side])
					var ok bool
					m, ok = m.step(side, crossingDeliverAnswer)
					if !ok {
						t.Fatal("saved answer did not match the pending reference rekey")
					}
					m, ok = m.step(side, crossingDecide)
					if !ok || m.end[side].decisionChoice != crossingNone || m.end[side].current != crossingOriginal {
						t.Fatal("expired candidate selected a survivor instead of deleting its own")
					}
					m, ok = m.step(side, crossingQueueDelete)
					if !ok {
						t.Fatal("expired candidate Delete could not be queued")
					}
					m, ok = m.step(side, crossingSendDelete)
					if !ok {
						t.Fatal("expired candidate Delete could not be sent")
					}
					crossingCompareSession(t, c, m, pairs, lifetime)
				}
				c.finish(t)
				for _, side := range [2]int{first, 1 - first} {
					if ended, ok := errors.AsType[*saEnding](ends[side].outcome); !ok || ended.reason != "collision expired" {
						t.Fatalf("end %d retained the expired crossing: %v", side, ends[side].outcome)
					}
					if got := ends[side].s.currentContext(); got != ends[side].old {
						t.Fatalf("end %d adopted an abandoned candidate", side)
					}
					for _, action := range []crossingModelAction{crossingRetryDelete, crossingExhaustDelete} {
						var ok bool
						m, ok = m.step(side, action)
						if !ok {
							t.Fatalf("end %d cannot finish expired candidate Delete transition %d", side, action)
						}
					}
				}
				for _, end := range ends {
					end.s.mux.Close()
				}
				crossingCompareSession(t, c, m, pairs, lifetime)
				if m.end[0].phase != crossingClosed || m.end[1].phase != crossingClosed {
					t.Fatal("expired crossing left a reference session open")
				}

				// the same nonce and answer order without expiry must still map every prefix to the shared survivor
				survivor := newIKECrossingAfter(t, false, lowest, func(c *ikeCrossing) {
					c.a.s.timing.IKERekeyInterval = lifetime
					c.b.s.timing.IKERekeyInterval = lifetime
				})
				rawSurvivorA, atSurvivorB := survivor.sealed(t, survivor.a, survivor.b)
				toSurvivorA := survivor.deliver(t, survivor.b, atSurvivorB, rawSurvivorA)
				rawSurvivorB, atSurvivorA := survivor.sealed(t, survivor.b, survivor.a)
				toSurvivorB := survivor.deliver(t, survivor.a, atSurvivorA, rawSurvivorB)
				toSurvivor := [2][]RawPayload{toSurvivorA, toSurvivorB}
				normal := crossingModelSeed(t, lowestSA, false, true, true, ikeCrossingRequestsFirst)
				survivorPairs := [4]crossingObservedPair{
					{}, {survivor.a.old.spiI, survivor.a.old.spiR},
					{binary.BigEndian.Uint64(offerOf(t, survivor.a.pending.inner)[0].SPI), survivor.b.s.collision.spiR},
					{binary.BigEndian.Uint64(offerOf(t, survivor.b.pending.inner)[0].SPI), survivor.a.s.collision.spiR},
				}
				chosen := normal.survivor(0)
				crossingCompareSession(t, survivor, normal, survivorPairs, lifetime)
				survivorEnds := [2]*ikeCrossingEnd{survivor.a, survivor.b}
				for _, side := range [2]int{first, 1 - first} {
					survivor.takes(t, survivorEnds[side], toSurvivor[side])
					var ok bool
					normal, ok = normal.step(side, crossingDeliverAnswer)
					if !ok {
						t.Fatal("surviving answer did not match the pending reference rekey")
					}
					normal, ok = normal.step(side, crossingDecide)
					if !ok || normal.end[side].decisionChoice != chosen {
						t.Fatalf("end %d did not choose the shared survivor", side)
					}
					crossingCompareSession(t, survivor, normal, survivorPairs, lifetime)
				}
				survivor.finish(t)
				survivor.keepOne(t, survivorPairs[chosen].spiI, survivorPairs[crossingA].spiI, survivorPairs[crossingB].spiI)
			}))
		}
	}
	crossingExploreCandidateBounds(t)
}
