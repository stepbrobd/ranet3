// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"errors"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

func TestRunEndingBehindAnUnansweredDeleteOfAReplacedIKESASendsIKEDeletePayload(t *testing.T) {
	bubble.Run(testRunEndingBehindAnUnansweredDeleteOfAReplacedIKESASendsIKEDeletePayload)(t)
}

func testRunEndingBehindAnUnansweredDeleteOfAReplacedIKESASendsIKEDeletePayload(t *testing.T) {
	p := newCollisionPeer(t, time.Now())
	s := p.session
	s.dpdEvery = noDPD
	s.childFailed = make(chan error, 1)
	run := runSession(t, s)
	go func() { _ = s.RekeyIKE() }()
	rekey, newSPI := p.answerOwnRekey()
	p.nextPast(rekey, "the Delete of the old SA", INFORMATIONAL, false)
	newSA := s.currentContext()
	if newSA.spiI != newSPI {
		t.Fatalf("the session is current on %016x, want %016x", newSA.spiI, newSPI)
	}

	failure := errors.New("the dataplane refused the Child SA")
	s.ChildFailed(failure)
	var inner []RawPayload
	for {
		message, raw, ok := p.read("the Delete on the new SA")
		if !ok {
			t.FailNow()
		}
		header := message.Header
		if header.SPIInitiator != newSPI || header.SPIResponder != newSA.spiR || header.ExchangeType != INFORMATIONAL || header.IsResponse() {
			continue
		}
		var err error
		inner, err = DecryptMessage(newSA.suite, newSA.skei, raw, message)
		if err != nil {
			t.Fatalf("decrypt the Delete on the new SA: %v", err)
		}
		break
	}

	var deletes []RawPayload
	for _, payload := range inner {
		if payload.Type == PayloadD {
			deletes = append(deletes, payload)
		}
	}
	if len(deletes) != 1 {
		t.Fatalf("the INFORMATIONAL on the new SA contains %d Delete payloads, want one", len(deletes))
	}
	deletion, err := DecodeDelete(deletes[0].Body)
	if err != nil || deletion.Protocol != ProtoIKE || len(deletion.SPIs) != 0 {
		t.Fatalf("the INFORMATIONAL on the new SA contains Delete %#v, %v, want an IKE Delete", deletion, err)
	}
	if err := endedWithin(t, run, "failed"); !errors.Is(err, failure) {
		t.Errorf("the session ended with %v, want %v", err, failure)
	}
}
