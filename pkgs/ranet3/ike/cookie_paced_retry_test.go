// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"net"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

func TestResponderAcceptsIssuedCookieWithSpentStatelessErrorLimit(t *testing.T) {
	bubble.Run(testResponderAcceptsIssuedCookieWithSpentStatelessErrorLimit)(t)
}

func testResponderAcceptsIssuedCookieWithSpentStatelessErrorLimit(t *testing.T) {
	hub := listenHub(t)
	endpoint, peer := observedPeerFrom(t, hub, 0x5151, net.IPv4(127, 0, 0, 1))
	nonce := bytes.Repeat([]byte{7}, 32)
	const spi = 1
	r := &Responder{cfg: ResponderConfig{Hub: hub}, halfOpen: cookieThreshold, cookieRotated: time.Now()}

	required, err := r.admit(&Message{}, nonce, spi, endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if !required {
		t.Fatal("an unverified request under pressure did not receive a cookie challenge")
	}
	if err := peer.SetReadDeadline(time.Now().Add(answerBudget)); err != nil {
		t.Fatal(err)
	}
	var buf [2048]byte
	n, _, err := peer.ReadFromUDP(buf[:])
	if err != nil || n <= 4 {
		t.Fatalf("cookie challenge has %d bytes: %v", n, err)
	}
	cookie := firstTestNotify(t, buf[4:n])
	if cookie.Type != N_COOKIE {
		t.Fatalf("challenge notify is %d, want COOKIE", cookie.Type)
	}

	spendStatelessErrors(t)
	retry := &Message{Payloads: []RawPayload{
		{Type: PayloadN, Body: EncodeNotify(cookie)},
	}}
	required, err = r.admit(retry, nonce, spi, endpoint)
	if err != nil {
		t.Fatalf("valid cookie retry with the stateless error limit spent: %v", err)
	}
	if required {
		t.Fatal("a valid cookie retry was refused with the stateless error limit spent")
	}

	r.mu.Lock()
	halfOpen, fromSource := r.halfOpen, r.halfOpenBySource[endpoint.AddrPort().Addr()]
	r.mu.Unlock()
	if halfOpen != cookieThreshold+1 || fromSource != 1 {
		t.Fatalf("valid retry reserved %d total and %d for its source, want %d and 1", halfOpen, fromSource, cookieThreshold+1)
	}
}
