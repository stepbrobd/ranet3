// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux

package transport

import (
	"net"
	"sync"
	"testing"
	"time"
)

type pairCapBarrier struct {
	pairConnector
	started chan struct{}
	release <-chan struct{}
}

func (c *pairCapBarrier) connectPair(key pairKey) (pairSocket, receiveFunc, error) {
	c.started <- struct{}{}
	<-c.release
	return c.pairConnector.connectPair(key)
}

func TestPairCapCountsOpeningConnectors(t *testing.T) {
	hub, peer, _ := pairHub(t, "udp4", "127.0.0.1")
	fake := fakePairs(hub)
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseAll := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(releaseAll)
	connector := &pairCapBarrier{
		pairConnector: fake,
		started:       make(chan struct{}, pairCap+1),
		release:       release,
	}
	hub.pairs.connector = connector

	pairs := make([]*pair, 0, pairCap+1)
	peerAddr := peer.LocalAddr().(*net.UDPAddr)
	for i := range pairCap {
		port := i + 1
		ip := net.IPv4(127, 0, 0, 1)
		if port == peerAddr.Port {
			ip = net.IPv4(127, 0, 0, 2)
		}
		mux, err := hub.NewMux(ip, port)
		if err != nil {
			t.Fatal(err)
		}
		p := mux.pairFor(mux.Endpoint())
		pairs = append(pairs, p)
		hub.carry(p, pairThreshold)
	}
	overflow, err := hub.NewMux(peerAddr.IP, peerAddr.Port)
	if err != nil {
		t.Fatal(err)
	}
	overflowPair := overflow.pairFor(overflow.Endpoint())
	pairs = append(pairs, overflowPair)
	hub.carry(overflowPair, pairThreshold)

	timer := time.NewTimer(arrivalBudget)
	defer timer.Stop()
	for range pairCap {
		select {
		case <-connector.started:
		case <-timer.C:
			t.Fatal("pair connectors did not reach the barrier")
		}
	}
	if got := openSockets(hub); got != pairCap {
		t.Fatalf("the table counts %d sockets while %d connectors are held, want %d", got, pairCap, pairCap)
	}
	if !overflowPair.held.Load() || opening(hub, overflowPair) || overflowPair.socket.Load() != nil {
		t.Fatal("the pair past the cap started a connector")
	}

	marker := []byte("shared socket while connectors are held")
	if err := overflow.SendESP(marker); err != nil {
		t.Fatal(err)
	}
	if from := readFrom(t, peer, marker); from.Port() != hub.port {
		t.Fatalf("the shared socket sent from port %d, want %d", from.Port(), hub.port)
	}

	releaseAll()
	opened := false
	for deadline := time.Now().Add(arrivalBudget); time.Now().Before(deadline); time.Sleep(pairPoll) {
		opened = true
		for _, p := range pairs[:pairCap] {
			if p.socket.Load() == nil {
				opened = false
				break
			}
		}
		if opened {
			break
		}
	}
	if !opened {
		t.Fatal("the held connectors did not finish opening")
	}
	if got := len(fake.connected()); got != pairCap {
		t.Fatalf("%d connectors opened, want %d", got, pairCap)
	}
	if got := openSockets(hub); got != pairCap {
		t.Fatalf("the table counts %d sockets after the connectors opened, want %d", got, pairCap)
	}
	if overflowPair.socket.Load() != nil {
		t.Fatal("the pair past the cap holds a connected socket")
	}
}
