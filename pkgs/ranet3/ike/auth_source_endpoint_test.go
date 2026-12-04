// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"testing"
	"time"
)

func TestResponderRejectsBadAuthFromAlternateSource(t *testing.T) {
	refused := &recorder{}
	h := childRefusedHarness(t, refused.record)
	halfOpens := make(chan *Session, 1)
	h.responder.createdHalfOpen = func(s *Session, _ *IKEKeys) {
		halfOpens <- s
	}

	original := childRefusedMux(t, h)
	held, message1, nr := initHalfOpen(t, original, nil)
	var halfOpen *Session
	select {
	case halfOpen = <-halfOpens:
	case <-time.After(answerBudget):
		t.Fatal("responder did not create its half-open session")
	}
	originalEndpoint := halfOpen.Mux().Endpoint()

	moved, err := listenHub(t).NewMux(net.ParseIP("127.0.0.1"), h.remotePort)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { moved.Close() })
	if err := moved.RegisterIKE(held.spiI); err != nil {
		t.Fatal(err)
	}
	if originalEndpoint.AddrPort().Port() == uint16(moved.LocalAddr().(*net.UDPAddr).Port) {
		t.Fatal("alternate source reused the original source port")
	}

	_, badKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	header := Header{SPIInitiator: held.spiI, SPIResponder: held.spiR, ExchangeType: IKE_AUTH, Flags: FlagInitiator, MessageID: 1}
	payloads := ikeAuthPayloads(badKey, held, message1, nr, espProposal([]byte{0, 0, 0, 9}), "testorg/client:2", "testorg/server:1")
	request, err := EncryptMessage(held.suite, held.skei, header, nil, payloads)
	if err != nil {
		t.Fatal(err)
	}
	if err := moved.SendIKE(request); err != nil {
		t.Fatal(err)
	}

	answer, inner, _ := responderMessage(t, moved, held)
	if answer.ExchangeType != IKE_AUTH || !answer.IsResponse() || answer.MessageID != 1 || !notified(inner, N_AUTHENTICATION_FAILED, nil) {
		t.Fatalf("the alternate-source IKE_AUTH drew exchange %d response %v at Message ID %d carrying %v, want AUTHENTICATION_FAILED at 1",
			answer.ExchangeType, answer.IsResponse(), answer.MessageID, inner)
	}
	awaitHandshakeEnd(t, h, refused, held.spiI)
	if !halfOpen.Mux().IsClosed() {
		t.Error("the responder kept the refused session mux open")
	}
	select {
	case session := <-h.sessions:
		_ = session.Mux().Close()
		t.Fatal("the responder exposed a session after refusing AUTH")
	default:
	}
}
