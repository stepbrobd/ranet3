// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/transport"
)

// receivedSPI is the SPI the datagrams receivedBatches reads carry
const receivedSPI = 0x1000

// receivedBatches is count batches of one datagram each read off a memory hub, which a test hands the emitter as a worker would, each datagram's fifth byte its index
// a datagram past them is read too, so every block the batches lie in is one the reader read past, which a release puts back in the pool and the memory hub overwrites
func receivedBatches(t *testing.T, count int) []*transport.Received {
	t.Helper()
	network := transport.NewMemoryNetwork()
	hub, err := network.NewHub()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hub.Close() })
	loopback := net.IPv4(127, 0, 0, 1)
	sender, err := network.ListenUDP(loopback)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sender.Close() })
	mux, err := hub.NewMux(loopback, sender.LocalAddr().(*net.UDPAddr).Port)
	if err != nil {
		t.Fatal(err)
	}
	if err := mux.RegisterESP(receivedSPI); err != nil {
		t.Fatal(err)
	}
	destination := &net.UDPAddr{IP: loopback, Port: hub.LocalAddr().(*net.UDPAddr).Port}
	batches := make([]*transport.Received, 0, count)
	for i := range count + 1 {
		datagram := binary.BigEndian.AppendUint32(nil, receivedSPI)
		if _, err := sender.WriteToUDP(append(datagram, byte(i), 0, 0, 0), destination); err != nil {
			t.Fatal(err)
		}
		batch, err := mux.RecvESPBatchConcurrent()
		if err != nil {
			t.Fatal(err)
		}
		batches = append(batches, batch)
	}
	batches[count].Release()
	return batches[:count]
}

const (
	receiveShutdownWait = time.Second
	receiveEmitterWait  = 20 * time.Millisecond
)

type failingReceiveMux struct {
	batches    []*transport.Received
	next       atomic.Uint32
	secondDone chan struct{}
	closed     chan struct{}
	closeOnce  sync.Once
	err        error
}

func (m *failingReceiveMux) RecvESPBatchConcurrent() (*transport.Received, error) {
	switch m.next.Add(1) {
	case 1:
		return m.batches[0], nil
	case 2:
		return m.batches[1], nil
	case 3:
		select {
		case <-m.secondDone:
			return nil, m.err
		case <-m.closed:
			return nil, transport.ErrClosed
		}
	default:
		<-m.closed
		return nil, transport.ErrClosed
	}
}

func (m *failingReceiveMux) Close() error {
	m.closeOnce.Do(func() { close(m.closed) })
	return nil
}

func TestReceiveErrorClosesWorkersAfterOutOfOrderCompletion(t *testing.T) {
	batches := receivedBatches(t, 2)
	raw := [2][]byte{batches[0].Packets()[0], batches[1].Packets()[0]}
	shutdownErr := errors.New("receive failed")
	mux := &failingReceiveMux{
		batches: batches, secondDone: make(chan struct{}),
		closed: make(chan struct{}), err: shutdownErr,
	}
	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	emitterStarted := make(chan struct{})
	releaseEmitter := make(chan struct{})
	var release, unblockEmitter sync.Once
	done := make(chan error, 1)
	finished := make(chan struct{})
	var returned, emittedAfterReturn atomic.Bool
	var emitted atomic.Int32
	emittedIDs := make(chan error, 2)
	ticketErrors := [2]error{errors.New("ticket 0"), errors.New("ticket 1")}
	t.Cleanup(func() {
		release.Do(func() { close(releaseFirst) })
		unblockEmitter.Do(func() { close(releaseEmitter) })
		_ = mux.Close()
		select {
		case <-finished:
		case <-time.After(receiveShutdownWait):
			t.Error("receive workers did not end during cleanup")
		}
	})
	go func() {
		err := receiveESP(mux, 2, func(packets [][]byte, results []inboundDecrypted) []inboundDecrypted {
			if packets[0][4] == 0 {
				close(firstStarted)
				<-releaseFirst
			} else {
				<-firstStarted
				close(mux.secondDone)
			}
			return append(results[:0], inboundDecrypted{Err: ticketErrors[packets[0][4]]})
		}, func(results []inboundDecrypted, _ []inboundECN, _ netstack.Hold) {
			if returned.Load() {
				emittedAfterReturn.Store(true)
			}
			for _, result := range results {
				emittedIDs <- result.Err
				if emitted.Add(1) == 1 {
					close(emitterStarted)
					<-releaseEmitter
				}
			}
		})
		returned.Store(true)
		done <- err
		close(finished)
	}()

	select {
	case <-mux.secondDone:
	case <-time.After(receiveShutdownWait):
		t.Fatal("ticket 1 did not finish before ticket 0")
	}
	select {
	case <-mux.closed:
	case <-time.After(receiveShutdownWait):
		t.Fatal("the first receive error did not close the mux")
	}
	release.Do(func() { close(releaseFirst) })
	select {
	case <-emitterStarted:
	case <-time.After(receiveShutdownWait):
		t.Fatal("the emitter did not reach ticket 0")
	}
	select {
	case <-done:
		t.Fatal("receive returned while its emitter was still running")
	case <-time.After(receiveEmitterWait):
	}
	unblockEmitter.Do(func() { close(releaseEmitter) })
	select {
	case err := <-done:
		if !errors.Is(err, shutdownErr) {
			t.Errorf("receive returned %v, want the first worker error", err)
		}
	case <-time.After(receiveShutdownWait):
		t.Fatal("the workers or emitter did not end after mux close")
	}
	if emittedAfterReturn.Load() || emitted.Load() != 2 {
		t.Errorf("emitted %d results, after return %t", emitted.Load(), emittedAfterReturn.Load())
	}
	for i, want := range ticketErrors {
		select {
		case got := <-emittedIDs:
			if got != want {
				t.Errorf("emission %d = %v, want %v", i, got, want)
			}
		default:
			t.Errorf("emission %d missing", i)
		}
	}
	for i, packet := range raw {
		for _, b := range packet {
			if b != 0xa5 {
				t.Errorf("batch %d was not released to the poisoned pool", i)
				break
			}
		}
	}
}
