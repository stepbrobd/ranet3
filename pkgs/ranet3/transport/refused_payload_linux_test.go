// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"unsafe"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

func TestUnparseableControlRefusesOnlyItsPayload(t *testing.T) {
	malformed := binary.BigEndian.AppendUint32(nil, pairTestSPI)
	malformed = append(malformed, 1, 2, 3, 4)
	valid := binary.BigEndian.AppendUint32(nil, pairTestSPI)
	valid = append(valid, 5, 6, 7, 8)

	reads := 0
	receive := scriptedReceiver(&udpSocket{}, func(messages []ipv4.Message) (int, error) {
		reads++
		if reads > 1 {
			return 0, net.ErrClosed
		}
		for i, payload := range [][]byte{malformed, valid} {
			m := &messages[i]
			m.N, m.Flags = len(payload), 0
			copy(m.Buffers[0], payload)
		}
		control := appendUDPSegment(messages[0].OOB[:0], len(malformed))
		(*unix.Cmsghdr)(unsafe.Pointer(&control[0])).SetLen(len(control) + 64)
		messages[0].NN = len(control)
		messages[1].NN = 0
		return 2, nil
	})

	hub := startHub(closedBind{}, nil, 0, Runtime{})
	defer hub.Close()
	mux, err := hub.NewMuxTo(&udpEndpoint{addr: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 4500}})
	if err != nil {
		t.Fatal(err)
	}
	if err := mux.RegisterESP(pairTestSPI); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go hub.receiveLoop(receive, func(err error) {
		if !errors.Is(err, net.ErrClosed) {
			t.Errorf("receive loop stopped with %v", err)
		}
		close(done)
	})
	<-done

	if got := hub.Refusals(); got[refusedControl] != 1 || hub.Refused() != 1 {
		t.Errorf("refusals = %v, want only one control refusal", got)
	}
	if got := len(mux.espCh); got != 1 {
		t.Fatalf("hub queued %d batches, want the valid payload alone", got)
	}
	batch := <-mux.espCh
	defer batch.Release()
	if got := batch.Packets(); len(got) != 1 || !bytes.Equal(got[0], valid) {
		t.Errorf("hub delivered %x, want only %x", got, valid)
	}
}
