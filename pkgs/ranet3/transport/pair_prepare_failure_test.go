// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package transport

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
)

func TestPairPrepareFailureRefusesPairSocket(t *testing.T) {
	refusal := errors.New("refused by the test")
	var destination netip.AddrPort
	preparedDestination := false
	prepare := func(network string, to netip.AddrPort, _ syscall.RawConn) error {
		if network == "udp4" && to == destination && to.IsValid() {
			preparedDestination = true
			return refusal
		}
		return nil
	}
	hub, err := NewHub(0, Runtime{Prepare: prepare})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hub.Close() })
	peer := listenPeer(t, "udp4", "127.0.0.1")
	remote := peer.LocalAddr().(*net.UDPAddr).AddrPort()
	destination = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	if got := pairsHeld(hub); got != 0 {
		t.Fatalf("the hub registered %d pairs before a destination was prepared", got)
	}

	socket, _, err := hub.pairs.connector.connectPair(pairKey{local: destination.Addr(), remote: destination})
	if socket != nil {
		t.Cleanup(func() { _ = socket.Close() })
	}
	if !preparedDestination {
		t.Fatal("the pair socket Prepare did not see its destination")
	}
	if err == nil {
		if socket == nil {
			t.Fatal("the pair connected without returning a socket")
		}
		endpoint, parseErr := hub.bind.ParseEndpoint(destination.String())
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		sent, _, sendErr := socket.transmit([][]byte{[]byte("unprepared pair")}, endpoint)
		if sent > 0 && sendErr == nil {
			t.Fatalf("a pair sent %d datagrams after Prepare refused its destination", sent)
		}
		t.Fatalf("a pair connected after Prepare refused its destination: sent %d datagrams with %v", sent, sendErr)
	}
	if !errors.Is(err, refusal) {
		t.Fatalf("a pair whose Prepare refused its destination answered %v, want the refusal", err)
	}
	if socket != nil {
		t.Fatal("a pair whose Prepare refused its destination returned a socket")
	}
	if got := pairsHeld(hub); got != 0 {
		t.Fatalf("a refused pair connection registered %d pairs", got)
	}
}
