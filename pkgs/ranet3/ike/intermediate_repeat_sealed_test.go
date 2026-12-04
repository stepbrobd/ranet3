// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

func TestResponderSilencesSealedDifferentIntermediateRepeat(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		h := newResponderHarness(t, nil)
		h.lists.Store(&Suites{kex: []kexEntry{entry768}})
		s, refused := openScripted(t, h, ikeOffer(addkeOf(TransADDKE1, ML_KEM_768)), true)
		if s == nil {
			t.Fatalf("the responder refused the offer with notify %d", refused)
		}

		exchangeKey := s.model.keys[1]
		request, _ := s.intermediate(1, ML_KEM_768)
		_, key := modelKEM(t, ML_KEM_768)
		header := Header{SPIInitiator: s.spiI, SPIResponder: s.spiR, ExchangeType: IKE_INTERMEDIATE, Flags: FlagInitiator, MessageID: 1}
		changed, err := EncryptMessage(modelSuite, exchangeKey, header, nil, []RawPayload{{Type: PayloadKE, Body: EncodeKE(ML_KEM_768, key)}})
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(request, changed) {
			t.Fatal("the second IKE_INTERMEDIATE request is bitwise identical to the first")
		}
		if err := s.mux.SendIKE(changed); err != nil {
			t.Fatal(err)
		}
		if !s.silent() {
			t.Fatal("a sealed IKE_INTERMEDIATE with a different request at the same Message ID drew an answer")
		}
		if header, _ := s.authenticate(2, 2); header.ExchangeType != IKE_AUTH || !header.IsResponse() || header.MessageID != 2 {
			t.Fatalf("the responder answered exchange %d at Message ID %d, want IKE_AUTH at 2", header.ExchangeType, header.MessageID)
		}
		s.accepted(2, ML_KEM_768)
	})(t)
}
