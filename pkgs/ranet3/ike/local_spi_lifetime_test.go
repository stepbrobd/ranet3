// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"context"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

func assertLocalSPI(t *testing.T, s *Session, spi *localIKESPI, want bool) {
	t.Helper()
	if spi == nil {
		t.Fatal("IKE SA has no local SPI reservation")
	}
	s.localSPIMu.Lock()
	owned := false
	for _, held := range s.localSPIs {
		if held == spi {
			owned = true
			break
		}
	}
	s.localSPIMu.Unlock()
	localIKESPIs.Lock()
	reserved := localIKESPIs.held[spi.value] == spi
	localIKESPIs.Unlock()
	if owned != want || reserved != want {
		t.Errorf("local SPI %d owned=%v reserved=%v, want both %v", spi.value, owned, reserved, want)
	}
}

func TestIKERekeysKeepOneLocalSPIPerEnd(t *testing.T) {
	bubble.Run(testIKERekeysKeepOneLocalSPIPerEnd)(t)
}

func testIKERekeysKeepOneLocalSPIPerEnd(t *testing.T) {
	h := newResponderHarness(t, nil)
	initiator, err := h.dial(t)
	if err != nil {
		t.Fatal(err)
	}
	responder := <-h.sessions
	runs := make(chan error, 2)
	go func() { runs <- initiator.Run(context.Background()) }()
	go func() { runs <- responder.Run(context.Background()) }()
	t.Cleanup(func() {
		_ = initiator.Mux().Close()
		_ = responder.Mux().Close()
		<-runs
		<-runs
		for _, session := range []*Session{initiator, responder} {
			session.stateMu.RLock()
			current := session.current
			session.stateMu.RUnlock()
			assertLocalSPI(t, session, current.localSPI, false)
		}
	})
	for i := range 4 {
		s := initiator
		if i%2 != 0 {
			s = responder
		}
		time.Sleep(1100 * time.Millisecond)
		if err := s.RekeyIKE(); err != nil {
			t.Fatalf("IKE rekey %d: %v", i, err)
		}
		for _, session := range []*Session{initiator, responder} {
			session.stateMu.RLock()
			current := session.current
			session.stateMu.RUnlock()
			assertLocalSPI(t, session, current.localSPI, true)
			session.localSPIMu.Lock()
			owned := len(session.localSPIs)
			session.localSPIMu.Unlock()
			if owned != 1 {
				t.Errorf("after IKE rekey %d a session owns %d reservations, want 1", i, owned)
			}
		}
	}
}

func TestRefusedPeerIKESAPlacementReleasesLocalSPI(t *testing.T) {
	mux, _ := lifecycleMuxes(t)
	current := &ikeContext{spiI: 101}
	replaced := &ikeContext{spiI: 102}
	reservation := reserveIKESPI(nil)
	made := &ikeContext{spiI: 103, localSPI: reservation}
	s := newSession(mux, nil, current, RekeyTiming{}, nil, false, nil)
	s.ownIKESPI(reservation)
	assertLocalSPI(t, s, reservation, true)
	s.stateMu.Lock()
	placed := s.placePeerIKELocked(replaced, made, nil, nil, false)
	s.stateMu.Unlock()
	if placed {
		t.Fatal("a peer IKE SA was placed after its predecessor left the current slot")
	}
	assertLocalSPI(t, s, reservation, false)
}

func TestDisplacedIKESAReleasesLocalSPI(t *testing.T) {
	mux, other := lifecycleMuxes(t)
	reservation := reserveIKESPI(nil)
	displaced := &ikeContext{spiI: reservation.value, localSPI: reservation}
	s := newSession(mux, nil, &ikeContext{spiI: 105}, RekeyTiming{}, nil, false, nil)
	s.ownIKESPI(reservation)
	if err := mux.RegisterIKE(displaced.spiI); err != nil {
		t.Fatal(err)
	}
	assertLocalSPI(t, s, reservation, true)
	s.stateMu.Lock()
	s.releaseDisplacedLocked(displaced, false)
	s.stateMu.Unlock()
	assertLocalSPI(t, s, reservation, false)
	if err := other.RegisterIKE(displaced.spiI); err != nil {
		t.Errorf("displaced IKE SA still routes SPI %d: %v", displaced.spiI, err)
	}
}

func TestFailedPeerIKEFollowupInstallReleasesLocalSPI(t *testing.T) {
	mux, other := lifecycleMuxes(t)
	old := chainContext(t, classicalSuite)
	s := newSession(mux, nil, old, RekeyTiming{}, nil, false, nil)
	reservation := reserveIKESPI(nil)
	made := &peerIKE{suite: classicalSuite, spiI: randUint64Nonzero(), spiR: reservation.value, localSPI: reservation}
	s.ownIKESPI(reservation)
	if err := other.RegisterIKE(made.spiI); err != nil {
		t.Fatal(err)
	}
	assertLocalSPI(t, s, reservation, true)
	if _, err := made.install(s, old, bytes.Repeat([]byte{3}, 32), nil, bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)); err == nil {
		t.Fatal("an IKE follow-up installed a peer SPI another mux owns")
	}
	assertLocalSPI(t, s, reservation, false)
}

func TestRefusedPeerIKERekeyChainReleasesLocalSPI(t *testing.T) {
	s, _ := initiatingSession(t, chainSuite, chainLists)
	old := s.current
	_, request := newPeerRekey(t, hybridOffer, bytes.Repeat([]byte{1}, 32))
	s.ikeRekeyNonce = func(n []byte) error {
		copy(n, bytes.Repeat([]byte{2}, len(n)))
		s.stateMu.Lock()
		s.current = &ikeContext{spiI: old.spiI + 1}
		s.stateMu.Unlock()
		return nil
	}
	if _, err := s.handleIKERekey(old, 0, request); err != nil {
		t.Fatal(err)
	}
	s.localSPIMu.Lock()
	owned := len(s.localSPIs)
	s.localSPIMu.Unlock()
	if owned != 0 {
		t.Errorf("refused IKE rekey chain left %d owned reservations, want 0", owned)
	}
}
