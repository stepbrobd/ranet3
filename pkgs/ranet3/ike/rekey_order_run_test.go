// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux

package ike

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

func TestRunAnswersBeforePeerRekeyAtMessageZeroConverges(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		c := startCrossing(t, false, crossingLosses{toInitiator: true, staleRequests: true, initiatorRequestHeld: true})

		c.path.mu.Lock()
		if len(c.path.held) == 0 || !c.path.held[0].fromInitiator {
			c.path.mu.Unlock()
			t.Fatalf("the path held %d requests, want a nonempty hold led by the initiator", len(c.path.held))
		}
		held := c.path.held[0]
		c.path.mu.Unlock()

		header, err := decodeHeader(held.raw[NonESPMarkerLen:])
		if err != nil {
			t.Fatal(err)
		}
		if header.ExchangeType != CREATE_CHILD_SA || header.IsResponse() || header.MessageID != 0 {
			t.Fatalf("the first held request is exchange %d response %v at Message ID %d, want CREATE_CHILD_SA request 0", header.ExchangeType, header.IsResponse(), header.MessageID)
		}
		if got := c.initiator.nextPeerMessageID(c.crossed); got != 1 {
			t.Fatalf("the responder's request advanced the crossed SA to Message ID %d, want 1", got)
		}

		c.refused(t)
		// the responder replaced the crossed SA before the initiator's request 0 reached it, refused that request there, and keeps the refusal for the initiator's resends past the SA's retention
		c.responder.stateMu.RLock()
		old, record := c.responder.old, c.responder.recovery
		var retained time.Time
		if old != nil {
			retained = old.replacedAt.Add(retainedContextDeadline)
		}
		c.responder.stateMu.RUnlock()
		if old == nil || old.spiI != c.crossed.spiI || record.replaced != old || record.mid != 0 || record.replacement == nil || record.replacement.spiI != c.candidates[1] ||
			!record.until.After(retained) || !c.responder.servesRepeat(old, 0) {
			t.Fatalf("the responder keeps no record of its refusal of request 0 on the crossed SA %016x past its retention, its record is at Message ID %d until %v", c.crossed.spiI, record.mid, record.until)
		}
		c.path.loseAnswers(false, false)
		c.path.loseStaleRequests(false)
		time.Sleep(crossingSettled)
		synctest.Wait()
		c.converged(t)
	})(t)
}

func TestRunDeletesExpiredCrossingCandidates(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		responderEvents := &recorder{}
		h := newResponderHarness(t, nil, responderEvents.record)
		path := &crossingPath{}
		cfg := h.peerConfig()
		cfg.RemotePort = path.listen(t, h.remotePort)
		cfg.IKERekeyInterval, cfg.RekeyMargin = crossingExpiryLifetime, crossingExpiryMargin
		initiatorEvents := &recorder{}
		cfg.Events = initiatorEvents.record
		initiator, responder := dialPaused(t, h, cfg)
		path.responderSession.Store(responder)
		responder.timing = cfg.RekeyTiming
		ends := [2]*Session{initiator, responder}
		old := initiator.currentContext()
		draws := [2]*crossingDraws{{}, {}}
		for i, s := range ends {
			draws[i].arm(crossingNonce(byte(i+1)), crossingNonce(byte(i+3)))
			s.ikeRekeyNonce = draws[i].draw
		}
		path.holdRekeys(true)
		path.holdAnswers()
		runs := [2]<-chan error{runSession(t, initiator), runSession(t, responder)}
		time.Sleep(2 * crossingStep)
		synctest.Wait()
		path.holdRekeys(false)
		synctest.Wait()

		var expiry time.Time
		var candidates [2]uint64
		for i, s := range ends {
			s.stateMu.RLock()
			collision, by, local := s.collision, s.collisionBy, s.localRekey
			s.stateMu.RUnlock()
			if collision == nil || collision.ownDelete || local == nil || local.old.spiI != old.spiI || by.IsZero() {
				t.Fatalf("end %d did not retain the peer's candidate through its local rekey", i)
			}
			candidates[i] = local.spiI
			if by.After(expiry) {
				expiry = by
			}
		}
		time.Sleep(time.Until(expiry.Add(time.Nanosecond)))
		synctest.Wait()
		path.mu.Lock()
		heldAnswers := path.answers[0] != nil && path.answers[1] != nil
		path.mu.Unlock()
		if !heldAnswers {
			t.Fatal("the path did not hold both rekey answers through candidate expiry")
		}
		for i, s := range ends {
			s.stateMu.RLock()
			collision, local := s.collision, s.localRekey
			s.stateMu.RUnlock()
			if collision != nil || local == nil || s.Mux().IsClosed() {
				t.Fatalf("end %d lost its pending rekey or session before the held answer arrived", i)
			}
		}

		path.releaseAnswers()
		for i, run := range runs {
			err := endedWithin(t, run, fmt.Sprintf("end %d after expired crossing", i))
			ending, ok := errors.AsType[*saEnding](err)
			if !ok || ending.reason != "collision expired" {
				t.Errorf("end %d returned %v, want the expired crossing to end the session", i, err)
			}
			if !ends[i].Mux().IsClosed() {
				t.Errorf("end %d kept its session open after the expired crossing", i)
			}
		}
		assertRunCandidateDeleted(t, initiatorEvents, candidates[0])
		assertRunCandidateDeleted(t, responderEvents, candidates[1])
	})(t)
}

func assertRunCandidateDeleted(t *testing.T, events *recorder, spi uint64) {
	t.Helper()
	want := fmt.Sprintf("spi=%016x", spi)
	for _, line := range events.recorded() {
		if strings.HasPrefix(line, "ike.sa.retired ") && strings.Contains(line, want) && strings.Contains(line, "replaced=collision") &&
			(strings.Contains(line, "reason=answered") || strings.Contains(line, "reason=unanswered")) {
			return
		}
	}
	t.Errorf("candidate %016x was not retired after its Delete", spi)
}
