// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

const (
	memoryDeadlineReaderWait = time.Second
	memoryDeadlineEarlier    = 2 * time.Second
	memoryDeadlineLast       = 4 * time.Second
	memoryDeadlineInitial    = time.Hour
	memoryDeadlinePayload    = "queued"
)

func TestMemoryConnReadTracksConcurrentDeadlineMoves(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		_, _, _, conn := memoryNetworkAt(t)
		start := time.Now()
		if err := conn.SetReadDeadline(start.Add(memoryDeadlineInitial)); err != nil {
			t.Fatal(err)
		}

		read := make(chan error, 1)
		go func() {
			_, _, err := conn.ReadFromUDP(make([]byte, len(memoryDeadlinePayload)))
			read <- err
		}()
		time.Sleep(memoryDeadlineReaderWait)

		startSetters := make(chan struct{})
		earlierSet := make(chan error, 1)
		lastSet := make(chan error, 1)
		go func() {
			<-startSetters
			earlierSet <- conn.SetReadDeadline(start.Add(memoryDeadlineEarlier))
		}()
		go func() {
			<-startSetters
			if err := <-earlierSet; err != nil {
				lastSet <- err
				return
			}
			lastSet <- conn.SetReadDeadline(start.Add(memoryDeadlineLast))
		}()
		close(startSetters)
		if err := <-lastSet; err != nil {
			t.Fatal(err)
		}

		time.Sleep(memoryDeadlineEarlier - memoryDeadlineReaderWait)
		select {
		case err := <-read:
			t.Fatalf("read returned %v at %v, before its last deadline", err, time.Since(start))
		default:
		}

		time.Sleep(memoryDeadlineLast - memoryDeadlineEarlier)
		err := <-read
		if waited := time.Since(start); waited != memoryDeadlineLast {
			t.Errorf("read returned after %v, want %v", waited, memoryDeadlineLast)
		}
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("read returned %v, want os.ErrDeadlineExceeded", err)
		}
	})(t)
}

func TestMemoryConnReadReturnsDatagramBeforeDeadline(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		_, _, _, conn := memoryNetworkAt(t)
		start := time.Now()
		if err := conn.SetReadDeadline(start.Add(memoryDeadlineLast)); err != nil {
			t.Fatal(err)
		}

		type result struct {
			payload string
			err     error
		}
		read := make(chan result, 1)
		go func() {
			buf := make([]byte, len(memoryDeadlinePayload))
			n, _, err := conn.ReadFromUDP(buf)
			read <- result{payload: string(buf[:n]), err: err}
		}()
		time.Sleep(memoryDeadlineReaderWait)
		if _, err := conn.WriteToUDP([]byte(memoryDeadlinePayload), conn.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}

		got := <-read
		if got.err != nil {
			t.Fatalf("read returned %v, want the queued datagram", got.err)
		}
		if got.payload != memoryDeadlinePayload {
			t.Errorf("read returned %q, want %q", got.payload, memoryDeadlinePayload)
		}
		if waited := time.Since(start); waited >= memoryDeadlineLast {
			t.Errorf("read returned after %v, at or beyond deadline %v", waited, memoryDeadlineLast)
		}
	})(t)
}
