// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

package transport

import (
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netnstest"
)

func TestUDPSourceEndpointOwnsAddress(t *testing.T) {
	for _, family := range []uint16{unix.AF_INET, unix.AF_INET6} {
		var source udpSource
		binary.NativeEndian.PutUint16(source[:2], family)
		binary.BigEndian.PutUint16(source[2:4], 4500)
		want, zone := net.ParseIP("192.0.2.1"), ""
		if family == unix.AF_INET {
			copy(source[4:8], want.To4())
		} else {
			want, zone = net.ParseIP("fe80::abcd"), "12"
			copy(source[8:24], want.To16())
			binary.NativeEndian.PutUint32(source[24:28], 12)
		}
		endpoint, err := source.endpoint()
		if err != nil {
			t.Fatal(err)
		}
		clear(source[:]) // the next recvmmsg is allowed to overwrite the source
		if endpoint.Port != 4500 || !endpoint.IP.Equal(want) || endpoint.Zone != zone {
			t.Fatalf("saved IKE endpoint changed after receive-buffer reuse: %v", endpoint)
		}
	}
}

const socketCloseWait = time.Second

func TestUDPReaderCloseInterruptsIdleRead(t *testing.T) {
	netnstest.EnterEmpty(t)
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	messages := receiveVector(1)
	messages[0].Buffers[0] = make([]byte, readBufferSize)
	reader := newUDPReader(raw, messages)
	parked := make(chan struct{}, 1)
	recv := reader.receive
	reader.receive = func(fd uintptr) bool {
		done := recv(fd)
		if !done {
			select {
			case parked <- struct{}{}:
			default:
			}
		}
		return done
	}
	result := make(chan error, 1)
	finished := make(chan struct{})
	go func() {
		_, err := reader.read()
		result <- err
		close(finished)
	}()
	t.Cleanup(func() {
		_ = conn.Close()
		select {
		case <-finished:
		case <-time.After(socketCloseWait):
			t.Error("idle reader did not end during cleanup")
		}
	})
	select {
	case <-parked:
	case <-time.After(socketCloseWait):
		t.Fatal("the idle reader did not enter recvmmsg")
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if !errors.Is(err, net.ErrClosed) {
			t.Errorf("read after close returned %v, want net.ErrClosed", err)
		}
	case <-time.After(socketCloseWait):
		t.Fatal("closing the socket did not wake the idle read")
	}
}

// the real send and receive syscalls, with receive offloads off so each datagram is a message of its own
func BenchmarkUDPReceiveVector(b *testing.B) {
	bind, _, port, err := openPacketBind(0, testPrepare(), nil, nil)
	if err != nil {
		b.Fatal(err)
	}
	defer bind.Close()
	socket := bind.(*udpBind).v4
	if socket == nil {
		b.Skip("IPv4 unavailable")
	}
	var optionErr error
	if err := socket.raw.Control(func(fd uintptr) {
		optionErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, 0)
	}); err != nil || optionErr != nil {
		b.Fatalf("disable receive GRO: %v %v", err, optionErr)
	}
	receive := socket.receiver(espSendBatch)
	sender, _, _, err := openPacketBind(0, testPrepare(), nil, nil)
	if err != nil {
		b.Fatal(err)
	}
	defer sender.Close()
	endpoint, err := sender.ParseEndpoint((&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}).String())
	if err != nil {
		b.Fatal(err)
	}
	const size = 1400
	storage := make([]byte, espSendBatch*size)
	packets := make([][]byte, espSendBatch)
	for i := range packets {
		packets[i] = storage[i*size : (i+1)*size]
		packets[i][0] = 1 // ESP, so no saved reply endpoint
	}
	bufs, sizes, endpoints, records := make([][]byte, espSendBatch), make([]int, espSendBatch), make([]Endpoint, espSendBatch), make([]receiveRecord, espSendBatch)
	b.SetBytes(espSendBatch * size)
	var refused refusals
	var pool blockPool
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if err := sender.Send(packets, endpoint); err != nil {
			b.Fatal(err)
		}
		for received := 0; received < len(packets); {
			n, err := receive(&pool, bufs, sizes, endpoints, records, &refused)
			if err != nil {
				b.Fatal(err)
			}
			received += n
		}
	}
}
