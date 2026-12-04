// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package transport

import (
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestPairReadStopsAtRepeatedICMPBeforeQueuedData(t *testing.T) {
	reads := 0
	queued := []byte("queued datagram")
	receive := retryICMP(func(_ *blockPool, bufs [][]byte, sizes []int, _ []Endpoint, _ []receiveRecord, _ *refusals) (int, error) {
		reads++
		if reads <= 2 {
			return 0, unix.ECONNREFUSED
		}
		bufs[0], sizes[0] = queued, len(queued)
		return 1, nil
	})
	bufs := make([][]byte, 1)
	n, err := receive(new(blockPool), bufs, make([]int, 1), make([]Endpoint, 1), make([]receiveRecord, 1), new(refusals))
	if n != 0 || !errors.Is(err, unix.ECONNREFUSED) || reads != 2 || bufs[0] != nil {
		t.Fatalf("the reader made %d reads and returned %d datagrams, %v before dropping the pair", reads, n, err)
	}
}

func TestPairReadDropsOnContinuousICMP(t *testing.T) {
	hub, _, mux := pairHub(t, "udp4", "127.0.0.1")
	fakePairs(hub)
	p := openNow(mux)
	socket := p.socket.Load()
	if socket == nil {
		t.Fatal("the pair opened no socket")
	}
	stop := make(chan struct{})
	done := make(chan error, 1)
	go hub.receiveLoop(retryICMP(func(*blockPool, [][]byte, []int, []Endpoint, []receiveRecord, *refusals) (int, error) {
		select {
		case <-stop:
			return 0, unix.EBADF
		default:
			return 0, unix.ECONNREFUSED
		}
	}), func(err error) {
		hub.dropPair(p, socket, err)
		done <- err
	})
	select {
	case err := <-done:
		close(stop)
		if !errors.Is(err, unix.ECONNREFUSED) || holdsSocket(hub, p) || hub.PairFallbacks() != 1 {
			t.Fatalf("continuous ICMP reports ended with %v, socket held %v, fallbacks %d", err, holdsSocket(hub, p), hub.PairFallbacks())
		}
	case <-time.After(arrivalBudget):
		close(stop)
		<-done
		t.Fatal("continuous ICMP reports starved the pair-drop recovery")
	}
}
