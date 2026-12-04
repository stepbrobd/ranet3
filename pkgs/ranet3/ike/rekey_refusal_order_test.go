// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

func TestResponderRefusalOrderDoesNotTakeEarlierCrossingLoser(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		c := startCrossing(t, false, crossingLosses{toInitiator: true, toResponder: true})
		c.mustHoldCrossing(t)
		c.path.mu.Lock()
		c.path.lostCandidateSPI = c.candidates[0]
		c.path.mu.Unlock()
		c.path.loseAnswers(false, false)
		c.converged(t)

		c.responder.stateMu.RLock()
		earlier := c.responder.collision
		c.responder.stateMu.RUnlock()
		if earlier == nil || earlier.ownDelete || earlier.spiI != c.candidates[0] {
			t.Fatal("the responder does not hold the initiator's earlier crossing loser")
		}

		old := c.responder.currentContext()
		if same, ends := crossingCurrent(c.initiator, c.responder); !same {
			t.Fatalf("before the next rekeys %s", ends)
		}
		c.path.loseStaleRequests(true)
		c.path.holdRekeys(true)
		aDone, bDone := make(chan error, 1), make(chan error, 1)
		go func() { aDone <- c.initiator.RekeyIKE() }()
		go func() { bDone <- c.responder.RekeyIKE() }()

		deadline := time.Now().Add(crossingDecidedWithin)
		var candidateSPI uint64
		for {
			c.initiator.stateMu.RLock()
			aLocal := c.initiator.localRekey
			c.initiator.stateMu.RUnlock()
			c.responder.stateMu.RLock()
			bLocal := c.responder.localRekey
			c.responder.stateMu.RUnlock()
			if aLocal != nil && aLocal.old == c.initiator.currentContext() && bLocal != nil && bLocal.old == old {
				candidateSPI = bLocal.spiI
				break
			}
			if !time.Now().Before(deadline) {
				t.Fatal("both ends did not start rekeying the current SA")
			}
			time.Sleep(crossingStep)
		}

		c.path.holdAnswers()
		c.path.holdRekeysFrom(true, false)
		deadline = time.Now().Add(crossingDecidedWithin)
		for {
			c.path.mu.Lock()
			ready := c.path.answers[0] != nil && len(c.path.held) != 0
			c.path.mu.Unlock()
			if ready {
				c.responder.stateMu.RLock()
				collision, crossing, by := c.responder.collision, c.responder.crossing, c.responder.collisionBy
				local := c.responder.localRekey
				c.responder.stateMu.RUnlock()
				if collision != earlier || crossing == earlier || local == nil || local.peerNonce != nil || !by.After(time.Now().Add(crossingStep)) {
					t.Fatal("the earlier candidate was not held outside the current crossing when the responder's answer arrived")
				}
				break
			}
			if !time.Now().Before(deadline) {
				t.Fatal("the initiator did not answer the responder's rekey while its own request was held")
			}
			time.Sleep(crossingStep)
		}
		c.path.releaseAnswer(true)
		deadline = time.Now().Add(crossingDecidedWithin)
		for {
			c.path.mu.Lock()
			held := len(c.path.held) != 0
			c.path.mu.Unlock()
			if current := c.responder.currentContext(); held && current.spiI != old.spiI {
				if current.spiI != candidateSPI {
					t.Fatalf("the responder decided on stale SPI %016x, want its new candidate %016x", current.spiI, candidateSPI)
				}
				break
			}
			if !time.Now().Before(deadline) {
				t.Fatal("the responder did not decide before the initiator's pending rekey arrived")
			}
			time.Sleep(crossingStep)
		}
		c.path.releaseAnswers()

		c.path.holdRekeysFrom(false, false)
		select {
		case err := <-aDone:
			if err != nil {
				t.Fatalf("the initiator's rekey ended with %v after the responder refused it", err)
			}
		case <-time.After(crossingDecidedWithin):
			t.Fatal("the initiator did not take the responder's refusal")
		}
		if got := c.initiator.currentContext().spiI; got != candidateSPI {
			t.Fatalf("the initiator is current on %016x after the refusal, want the responder's %016x", got, candidateSPI)
		}

		c.path.loseStaleRequests(false)
		select {
		case err := <-bDone:
			if err != nil {
				t.Fatalf("the responder's rekey ended with %v", err)
			}
		case <-time.After(crossingDecidedWithin):
			t.Fatal("the responder's Delete did not complete after the refusal")
		}

		retiredCount := func(spi uint64) int {
			count := 0
			for _, attrs := range recordedOf(c.responderEvents, "ike.sa.retired") {
				if strings.Contains(attrs, fmt.Sprintf("spi=%016x", spi)) {
					count++
				}
			}
			return count
		}
		if got := retiredCount(candidateSPI); got != 0 {
			t.Errorf("the responder retired its new candidate %016x %d times, want no second Delete", candidateSPI, got)
		}
		if got := retiredCount(old.spiI); got != 1 {
			t.Errorf("the responder retired the replaced SA %016x %d times, want one Delete", old.spiI, got)
		}

		time.Sleep(crossingSettled)
		synctest.Wait()
		if same, ends := crossingCurrent(c.initiator, c.responder); !same {
			t.Errorf("after the refusal and Delete %s", ends)
		}
		for name, s := range map[string]*Session{"initiator": c.initiator, "responder": c.responder} {
			current, old := s.contexts()
			if current.spiI != candidateSPI || old != nil {
				t.Errorf("the %s holds current %016x and old %v, want only %016x", name, current.spiI, old, candidateSPI)
			}
			s.stateMu.RLock()
			collision, crossing := s.collision, s.crossing
			s.stateMu.RUnlock()
			if collision != nil {
				t.Errorf("the %s still holds candidate %016x after the retention", name, collision.spiI)
			}
			if crossing != nil {
				t.Errorf("the %s still holds crossing candidate %016x after the retention", name, crossing.spiI)
			}
		}
		stillRunning(t, c.runs[0])
		stillRunning(t, c.runs[1])
	})(t)
}

func TestRefusedIKERekeyDoesNotAdoptEarlierCollision(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		mux, _ := lifecycleMuxes(t)
		now := time.Now()
		old := &ikeContext{spiI: 11, spiR: 12, established: now}
		earlier := &ikeContext{spiI: 21, spiR: 22, established: now}
		crossing := &ikeContext{spiI: 31, spiR: 32, established: now}
		local := &ikeRekey{old: old, peerNonce: []byte{1}}
		s := &Session{mux: mux, current: old, collision: earlier, crossing: crossing, localRekey: local}

		err := s.refusedIKERekey(local, refusal("IKE SA rekey", notifyAnswer(N_TEMPORARY_FAILURE)))
		if !rejectedWith(err, N_TEMPORARY_FAILURE) {
			t.Fatalf("the refusal ended with %v, want TEMPORARY_FAILURE", err)
		}
		if s.current != old || s.collision != earlier || s.old != nil || s.localRekey != nil {
			t.Fatal("the refusal adopted an earlier crossing loser")
		}
	})(t)
}

// a rekey of this end's that loses to the peer's open chain while the collision slot holds an earlier crossing's candidate outside the crossing waits for the chain's IKE_FOLLOWUP_KE and takes no stale candidate
// handleIKERekey refuses a peer's rekey while the collision slot holds an SA, so the test places that candidate once the chain is open, the one state where the decision's check of the crossing slot changes the outcome
// RFC 9370 section 2.2.4: "if additional key exchanges are negotiated in the CREATE_CHILD_SA exchange in which the smallest nonce is used, then, because there is nothing to delete yet, the initiator of this exchange just stops the rekeying process, and it MUST NOT initiate the IKE_FOLLOWUP_KE exchange."
func TestLostRekeyBesidePeerChainDoesNotAdoptEarlierCollision(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		// this end's Ni is the lowest of the four nonces, so the peer's chain wins
		ni, nr, peerNi, peerNr := bytes.Repeat([]byte{1}, nonceLen), bytes.Repeat([]byte{6}, nonceLen), bytes.Repeat([]byte{4}, nonceLen), bytes.Repeat([]byte{5}, nonceLen)
		s, _ := initiatingSession(t, chainSuite, chainLists)
		drawsInTurn(s, ni, peerNr)
		old := s.current
		done := rekeying(s)
		create := requested(t, s, done, CREATE_CHILD_SA)
		peer, request := newPeerRekey(t, hybridOffer, peerNi)
		if answer := peer.rekey(t, s.handleIKERekey, old, request); peer.link == nil {
			t.Fatalf("the peer's rekey drew %v, want its chain opened", payloadTypes(answer))
		}
		earlier := chainContext(t, chainSuite)
		s.stateMu.Lock()
		s.retainCollisionLocked(earlier)
		crossing, kind, local := s.crossing, s.chainKindLocked(), s.localRekey
		s.stateMu.Unlock()
		if crossing != nil || kind != "ike" || local == nil || local.peerNonce != nil {
			t.Fatal("the earlier candidate is not held outside the crossing beside the peer's open chain")
		}

		answer, _ := answerRekey(t, create.inner, 0, []byte("link1"), nr)
		create.result <- requestResult{inner: answer}
		noRequest(t, s, done, "lost to the peer's open chain beside an earlier candidate")
		s.stateMu.RLock()
		current, collision := s.current, s.collision
		s.stateMu.RUnlock()
		if current != old || collision != earlier {
			t.Fatalf("the lost rekey left the old SA current %v and the earlier candidate held %v, want both, adopted it %v", current == old, collision == earlier, current == earlier)
		}

		if last, err := peer.followup(t, s, old, ML_KEM_768, peer.link); err != nil || findType(last, PayloadKE) == nil {
			t.Fatalf("the peer's IKE_FOLLOWUP_KE drew %v, %v, want KEr", payloadTypes(last), err)
		}
		if err := ended(t, s, done); err != nil {
			t.Fatalf("the lost rekey ended with %v once the peer's chain made its SA", err)
		}
		if current, _ := s.contexts(); current.spiI != peer.spiI || current.spiR != peer.spiR || !sameKeys(current, peer.keys(t, old, chainSuite)) {
			t.Fatal("the session is not current on the SA of the peer's chain, which won")
		}
	})(t)
}
