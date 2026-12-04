// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"errors"
	"fmt"
	"net"
	"syscall"
	"testing"
)

func TestHubRefusesIPv6PortAndClosesIPv4Socket(t *testing.T) {
	held, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		if errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EPROTONOSUPPORT) || errors.Is(err, syscall.EADDRNOTAVAIL) {
			t.Skip("IPv6 loopback is unavailable")
		}
		t.Fatal(err)
	}
	defer held.Close()

	port := held.LocalAddr().(*net.UDPAddr).Port
	addr := fmt.Sprintf(":%d", port)
	v4, err := net.ListenPacket("udp4", addr)
	if err != nil {
		t.Fatalf("IPv4 bind failed while IPv6 held port %d: %v", port, err)
	}
	if err := v4.Close(); err != nil {
		t.Fatal(err)
	}

	hub, err := NewHub(uint16(port), Runtime{Prepare: testPrepare()})
	if err == nil {
		hub.Close()
		t.Fatalf("hub bound port %d while IPv6 socket held it", port)
	}
	if !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("hub refusal for port %d was not EADDRINUSE: %v", port, err)
	}

	fresh, err := net.ListenPacket("udp4", addr)
	if err != nil {
		t.Fatalf("IPv4 port remained bound after IPv6 bind refusal: %v", err)
	}
	if err := fresh.Close(); err != nil {
		t.Fatal(err)
	}
}
