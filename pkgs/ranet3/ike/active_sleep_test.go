// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

func TestActiveExpiresAcrossSuspend(t *testing.T) {
	now := 42 * time.Second
	s := &Session{
		started:     time.Now(),
		dpdEvery:    defaultDPDInterval,
		activeClock: func() time.Duration { return now },
	}
	s.noteActive()
	if !s.Active() {
		t.Fatal("a fresh peer proof reads inactive")
	}
	now += activeDPDIntervals*s.dpdEvery + time.Second
	if s.Active() {
		t.Fatal("a peer silent beyond the active window during suspend still reads active")
	}
	if idle := s.Idle(); idle >= activeDPDIntervals*s.dpdEvery {
		t.Fatalf("Idle advanced with the injected suspend: %s", idle)
	}
}

func TestLatestTrafficProof(t *testing.T) {
	for _, test := range []struct {
		name        string
		first, last time.Duration
		interleaved bool
	}{
		{"before-consumption", 42 * time.Second, 51 * time.Second, false},
		{"across-suspend", 42 * time.Second, 73 * time.Second, false},
		{"interleaved-across-suspend", 42 * time.Second, 73 * time.Second, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			boot := test.first
			s := &Session{started: time.Now(), dpdEvery: defaultDPDInterval}
			if test.interleaved {
				nested := false
				s.activeClock = func() time.Duration {
					if !nested {
						nested = true
						s.NoteTraffic()
						return test.first
					}
					return test.last
				}
				s.NoteTraffic()
			} else {
				s.activeClock = func() time.Duration { return boot }
				s.NoteTraffic()
				boot = test.last
				s.NoteTraffic()
			}
			proof := s.trafficSeen.Swap(nil)
			if proof == nil || proof.boot != test.last {
				t.Fatalf("pending ESP proof = %v, want boot time %s", proof, test.last)
			}
			s.noteActiveAt(proof.mono, proof.boot)
			s.activeClock = func() time.Duration { return test.last + activeDPDIntervals*s.dpdEvery - time.Second }
			if !s.Active() {
				t.Error("session expired before the last ESP proof's active window")
			}
		})
	}
}

func TestNoteTrafficReadsBootBeforeMono(t *testing.T) {
	s := &Session{started: time.Now().Add(-time.Hour)}
	s.activeClock = func() time.Duration {
		s.started = time.Now().Add(-time.Second)
		return 42 * time.Second
	}
	s.NoteTraffic()
	proof := s.trafficSeen.Swap(nil)
	if proof == nil || proof.boot != 42*time.Second || proof.mono >= 2*time.Second {
		t.Fatalf("proof at clock boundary = %v, want boot time 42s and new monotonic offset", proof)
	}
}

func TestPendingTrafficDoesNotRenewAcrossSuspend(t *testing.T) {
	bubble.Run(func(t *testing.T) { testRunAfterSuspendedProof(t, true) })(t)
}

func TestRunDoesNotRenewEstablishedProofAcrossSuspend(t *testing.T) {
	bubble.Run(func(t *testing.T) { testRunAfterSuspendedProof(t, false) })(t)
}

func testRunAfterSuspendedProof(t *testing.T, traffic bool) {
	t.Helper()
	h := newResponderHarness(t, nil)
	s, peer := dialPaused(t, h, h.peerConfig())
	t.Cleanup(func() {
		s.Mux().Close()
		peer.Mux().Close()
	})
	boot := s.activeTime()
	s.activeClock = func() time.Duration { return boot }
	s.noteEstablished()
	if traffic {
		s.NoteTraffic()
	}
	boot += activeDPDIntervals*s.dpdEvery + time.Second
	runSession(t, s)
	synctest.Wait()
	if s.Active() {
		t.Error("Run renewed a proof received before suspend")
	}
}
