// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"errors"
	"testing"
	"time"
)

func reserveFixedIKESPI(t *testing.T, value uint64) *localIKESPI {
	t.Helper()
	draws := 0
	return reserveIKESPI(func() uint64 {
		draws++
		if draws > 1 {
			t.Fatalf("local SPI %d was already reserved", value)
		}
		return value
	})
}

func TestClosedSessionsReleaseLocalIKESPIsWithoutRun(t *testing.T) {
	h := newResponderHarness(t, nil)
	initiator, err := h.dial(t)
	if err != nil {
		t.Fatal(err)
	}
	responder := <-h.sessions
	initiatorSPI := initiator.current.localSPI
	responderSPI := responder.current.localSPI
	assertLocalSPI(t, initiator, initiatorSPI, true)
	assertLocalSPI(t, responder, responderSPI, true)
	if err := h.initiator.Close(); err != nil {
		t.Fatal(err)
	}
	if err := responder.Mux().Close(); err != nil {
		t.Fatal(err)
	}
	assertLocalSPI(t, initiator, initiatorSPI, false)
	assertLocalSPI(t, responder, responderSPI, false)
}

func TestRetiringIKEContextReleasesOnlyItsLocalSPI(t *testing.T) {
	mux, _ := lifecycleMuxes(t)
	current := &ikeContext{spiI: 1101, localSPI: reserveIKESPI(nil)}
	retired := &ikeContext{spiI: 1102, localSPI: reserveIKESPI(nil)}
	s := newSession(mux, nil, current, RekeyTiming{}, nil, false, nil)
	s.ownIKESPI(current.localSPI)
	s.ownIKESPI(retired.localSPI)
	s.old = retired
	assertLocalSPI(t, s, current.localSPI, true)
	assertLocalSPI(t, s, retired.localSPI, true)
	if !s.retire(retired, retiredAnswered, "") {
		t.Fatal("retiring a replaced IKE SA ended its replacement")
	}
	assertLocalSPI(t, s, retired.localSPI, false)
	assertLocalSPI(t, s, current.localSPI, true)
	_ = mux.Close()
	assertLocalSPI(t, s, current.localSPI, false)
}

func TestFailedIKERekeysReleaseLocalSPIsWhileSessionLives(t *testing.T) {
	mux, _ := lifecycleMuxes(t)
	old := &ikeContext{suite: SASuite{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 128, PRFID: PRF_HMAC_SHA2_256, DHGroup: DH_CURVE25519},
		spiI: 1103, spiR: 1104}
	s := seamed(&Session{mux: mux, current: old, requests: make(chan *localRequest, 1), suites: func() Suites { return classicalLists }})
	for range 3 {
		done := make(chan error, 1)
		go func() { done <- s.RekeyIKE() }()
		var reservation *localIKESPI
		select {
		case request := <-s.requests:
			s.localSPIMu.Lock()
			if len(s.localSPIs) == 1 {
				reservation = s.localSPIs[0]
			}
			s.localSPIMu.Unlock()
			if reservation == nil {
				t.Fatal("the rekey request has no local SPI reservation")
			}
			assertLocalSPI(t, s, reservation, true)
			request.result <- requestResult{err: errors.New("peer refused rekey")}
		case <-time.After(answerBudget):
			t.Fatal("the rekey did not send a request")
		}
		if err := <-done; err == nil {
			t.Fatal("the refused rekey returned success")
		}
		assertLocalSPI(t, s, reservation, false)
	}
}

func TestDroppedIKERekeyChainReleasesLocalSPI(t *testing.T) {
	reservation := reserveIKESPI(nil)
	s := &Session{peerChain: &followupChain{made: &peerIKE{localSPI: reservation}, done: make(chan struct{})}}
	s.ownIKESPI(reservation)
	assertLocalSPI(t, s, reservation, true)
	s.dropChain(superseded)
	assertLocalSPI(t, s, reservation, false)
}
