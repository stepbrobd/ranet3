// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"syscall"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/transport"
)

func TestInitiatorClosingAfterAuthAnswersMovedDeleteToSource(t *testing.T) {
	origin, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	movedIP := net.IPv4(127, 0, 0, 1)
	if runtime.GOOS == "linux" {
		movedIP = net.IPv4(127, 0, 0, 2)
	}
	moved, err := net.ListenUDP("udp4", &net.UDPAddr{IP: movedIP})
	if err != nil {
		t.Fatal(err)
	}
	defer moved.Close()

	hub, err := transport.NewHub(0, transport.Runtime{
		Prepare: func(string, netip.AddrPort, syscall.RawConn) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	mux, err := hub.NewMux(net.IPv4(127, 0, 0, 1), origin.LocalAddr().(*net.UDPAddr).Port)
	if err != nil {
		t.Fatal(err)
	}
	held := &ikeContext{
		suite:        SASuite{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 128, PRFID: PRF_HMAC_SHA2_256},
		spiI:         0x0102030405060708,
		spiR:         0x1112131415161718,
		nextLocalMID: 2,
		skei:         make([]byte, 20),
		sker:         make([]byte, 20),
	}
	if err := mux.RegisterIKE(held.spiI); err != nil {
		t.Fatal(err)
	}
	initiator := seamed(&Session{mux: mux, current: held})
	originEndpoint := mux.Endpoint().AddrPort()

	done := make(chan error, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		done <- initiator.deleteAuthenticatedIKE()
	}()
	defer func() {
		_ = hub.Close()
		<-finished
	}()

	if err := origin.SetReadDeadline(time.Now().Add(answerBudget)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, _, err := origin.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("the initiator sent no Delete: %v", err)
	}
	if n <= 4 {
		t.Fatalf("the initiator sent a short IKE datagram of %d bytes", n)
	}
	requestRaw := buf[4:n]
	request, err := DecodeMessage(requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	requestInner, err := DecryptMessage(held.suite, held.skei, requestRaw, request)
	if err != nil {
		t.Fatal(err)
	}
	if request.Header.ExchangeType != INFORMATIONAL || request.Header.IsResponse() || !deletesIKE(requestInner) {
		t.Fatalf("the initiator sent exchange %d response %v carrying %v, want its IKE Delete", request.Header.ExchangeType, request.Header.IsResponse(), requestInner)
	}

	if err := moved.SetReadDeadline(time.Now().Add(answerBudget)); err != nil {
		t.Fatal(err)
	}
	header := Header{SPIInitiator: held.spiI, SPIResponder: held.spiR, ExchangeType: INFORMATIONAL, MessageID: 0}
	crossing, err := EncryptMessage(held.suite, held.sker, header, nil, deleteIKEPayloads())
	if err != nil {
		t.Fatal(err)
	}
	destination := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: hub.LocalAddr().(*net.UDPAddr).Port}
	if _, err := moved.WriteToUDP(withNonESPMarker(crossing), destination); err != nil {
		t.Fatal(err)
	}

	n, _, err = moved.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("the crossing Delete answer did not reach its source: %v", err)
	}
	if n <= 4 {
		t.Fatalf("the crossing Delete answer was a short IKE datagram of %d bytes", n)
	}
	answerRaw := buf[4:n]
	answer, err := DecodeMessage(answerRaw)
	if err != nil {
		t.Fatal(err)
	}
	answerInner, err := DecryptMessage(held.suite, held.skei, answerRaw, answer)
	if err != nil {
		t.Fatal(err)
	}
	if answer.Header.ExchangeType != INFORMATIONAL || !answer.Header.IsResponse() || answer.Header.MessageID != 0 || len(answerInner) != 0 {
		t.Fatalf("the crossing Delete drew exchange %d response %v Message ID %d carrying %v, want an empty answer at 0", answer.Header.ExchangeType, answer.Header.IsResponse(), answer.Header.MessageID, answerInner)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the crossing Delete did not settle the local Delete: %v", err)
		}
	case <-time.After(answerBudget):
		t.Fatal("the local Delete did not settle on the crossing request")
	}
	if got := mux.Endpoint().AddrPort(); got != originEndpoint {
		t.Error("the answer moved the session endpoint")
	}
	if err := origin.SetReadDeadline(time.Now().Add(quietPeriod)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := origin.ReadFromUDP(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the old destination received a datagram, read error %v", err)
	}
}
