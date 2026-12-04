// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package transport

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

const transientCloseBudget = 100 * time.Millisecond

func TestSharedReceiveReadsBothMuxesAfterTransientError(t *testing.T) {
	for _, errno := range []unix.Errno{unix.ENOMEM, unix.ENOBUFS} {
		t.Run(errno.Error(), func(t *testing.T) {
			bind, receivers, port, err := openPacketBind(0, testPrepare(), nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			socket := bind.(*udpBind).v4
			if socket == nil {
				_ = bind.Close()
				t.Skip("IPv4 unavailable")
			}
			messages := receiveVector(espSendBatch)
			reader := newUDPReader(socket.raw, messages)
			injected := make(chan struct{})
			recv := reader.receive
			failed := false
			reader.receive = func(fd uintptr) bool {
				if !failed {
					failed = true
					reader.err = errno
					close(injected)
					return true
				}
				return recv(fd)
			}
			receivers[0] = socket.walk(messages, reader.read)
			hub := startHub(bind, receivers, port, Runtime{Prepare: testPrepare()})
			var reads sync.WaitGroup
			defer func() {
				_ = hub.Close()
				reads.Wait()
			}()

			type result struct {
				spi  uint32
				mark byte
				err  error
			}
			results := make(chan result, 2)
			for i, spi := range []uint32{0x10203040, 0x50607080} {
				peer := listenPeer(t, "udp4", "127.0.0.1")
				mux, err := hub.NewMux(net.IPv4(127, 0, 0, 1), peer.LocalAddr().(*net.UDPAddr).Port)
				if err != nil {
					t.Fatal(err)
				}
				if err := mux.RegisterESP(spi); err != nil {
					t.Fatal(err)
				}
				reads.Add(1)
				go func() {
					defer reads.Done()
					batch, err := mux.RecvESPBatchConcurrent()
					if err != nil {
						results <- result{err: err}
						return
					}
					packets := batch.Packets()
					got := result{}
					if len(packets) == 1 && len(packets[0]) == 5 {
						got.spi = binary.BigEndian.Uint32(packets[0])
						got.mark = packets[0][4]
					} else {
						got.err = errors.New("unexpected ESP batch")
					}
					batch.Release()
					results <- got
				}()
				packet := binary.BigEndian.AppendUint32(nil, spi)
				packet = append(packet, byte(i+1))
				if _, err := peer.WriteToUDP(packet, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case <-injected:
			case <-time.After(arrivalBudget):
				t.Fatal("the reader did not reach the injected error")
			}
			want := map[uint32]byte{0x10203040: 1, 0x50607080: 2}
			for range 2 {
				select {
				case got := <-results:
					if mark, ok := want[got.spi]; got.err != nil || !ok || mark != got.mark {
						t.Fatalf("received %+v, remaining %v", got, want)
					}
					delete(want, got.spi)
				case <-time.After(arrivalBudget):
					t.Fatal("a mux did not receive after the transient error")
				}
			}
			if got := reader.transientReads.Load(); got != 1 {
				t.Fatalf("counted %d transient reads, want 1", got)
			}
		})
	}
}

func transientTestReader(t *testing.T) (*udpReader, *net.UDPConn) {
	t.Helper()
	conn := listenPeer(t, "udp4", "127.0.0.1")
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	messages := []ipv4.Message{{Buffers: [][]byte{make([]byte, readBufferSize)}, OOB: make([]byte, controlMessageSize)}}
	return newUDPReader(raw, messages), conn
}

func TestSharedReceiveOtherErrorsRemainFatal(t *testing.T) {
	reader, _ := transientTestReader(t)
	reader.receive = func(uintptr) bool {
		reader.err = unix.EIO
		return true
	}
	if _, err := reader.read(); !errors.Is(err, unix.EIO) {
		t.Fatalf("read returned %v, want EIO", err)
	}
	if got := reader.transientReads.Load(); got != 0 {
		t.Fatalf("counted %d transient reads for EIO", got)
	}
}

func TestSharedReceiveStopsOnCloseDuringTransientErrors(t *testing.T) {
	reader, conn := transientTestReader(t)
	injected := make(chan struct{})
	reader.receive = func(uintptr) bool {
		reader.err = unix.ENOBUFS
		if reader.transientReads.Load() == 0 {
			close(injected)
		}
		return true
	}
	done := make(chan error, 1)
	go func() {
		_, err := reader.read()
		done <- err
	}()
	select {
	case <-injected:
	case <-time.After(arrivalBudget):
		t.Fatal("the reader did not reach the injected error")
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("close returned %v, want closed socket", err)
		}
	case <-time.After(transientCloseBudget):
		t.Fatal("the transient retry did not stop after close")
	}
	if got := reader.transientReads.Load(); got != 1 {
		t.Fatalf("counted %d transient reads, want 1", got)
	}
}
