// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

type spiCollisionReader struct {
	io.Reader
	draws atomic.Uint32
}

func (r *spiCollisionReader) Read(b []byte) (int, error) {
	if len(b) != 8 {
		return r.Reader.Read(b)
	}
	if r.draws.Add(1) <= 2 {
		binary.BigEndian.PutUint64(b, 41)
	} else {
		binary.BigEndian.PutUint64(b, 42)
	}
	return len(b), nil
}

// RFC 7296 section 2.6 requires locally chosen SPIs to differ across concurrent IKE SAs
func TestResponderRedrawsDuplicateLocalIKESPI(t *testing.T) {
	if os.Getenv("RANET3_SPI_COLLISION_SUBPROCESS") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestResponderRedrawsDuplicateLocalIKESPI$", "-test.count=1")
		cmd.Env = append(os.Environ(), "RANET3_SPI_COLLISION_SUBPROCESS=1")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated SPI collision test: %v\n%s", err, output)
		}
		return
	}
	h := newResponderHarness(t, nil)
	original := rand.Reader
	reader := &spiCollisionReader{Reader: original}
	rand.Reader = reader
	t.Cleanup(func() {
		h.cancel()
		<-h.done
		rand.Reader = original
	})
	answer := func(spiI uint64) uint64 {
		t.Helper()
		mux, err := h.initiator.NewMux(net.ParseIP("127.0.0.1"), h.remotePort)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { mux.Close() })
		if err := mux.RegisterIKE(spiI); err != nil {
			t.Fatal(err)
		}
		raw := statelessAnswer(t, mux, encodeTestSAInit(t, spiI, bytes.Repeat([]byte{1}, 32), ikeProposal(), nil), "IKE_SA_INIT did not answer")
		msg, err := DecodeMessage(raw)
		if err != nil {
			t.Fatal(err)
		}
		if !msg.Header.IsResponse() || msg.find(PayloadSA) == nil {
			t.Fatalf("IKE_SA_INIT did not select an SA: %v", msg.Payloads)
		}
		return msg.Header.SPIResponder
	}
	if got := answer(101); got != 41 {
		t.Fatalf("first responder SPI = %d, want 41", got)
	}
	if got := reader.draws.Load(); got != 1 {
		t.Fatalf("first response used %d SPI draws, want 1", got)
	}
	if got := answer(102); got != 42 {
		t.Fatalf("colliding responder SPI = %d, want 42", got)
	}
	if got := reader.draws.Load(); got != 3 {
		t.Errorf("two responses used %d SPI draws, want 3", got)
	}
}

type childSPICollisionReader struct {
	io.Reader
	draws atomic.Uint32
}

func (r *childSPICollisionReader) Read(b []byte) (int, error) {
	if len(b) != 4 {
		return r.Reader.Read(b)
	}
	spi := uint32(0x30405060)
	if r.draws.Add(1) <= 2 {
		spi = 0x20304050
	}
	binary.BigEndian.PutUint32(b, spi)
	return len(b), nil
}

func TestPendingChildSPICollisionKeepsPeerRoute(t *testing.T) {
	if os.Getenv("RANET3_CHILD_SPI_COLLISION_SUBPROCESS") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestPendingChildSPICollisionKeepsPeerRoute$", "-test.count=1")
		cmd.Env = append(os.Environ(), "RANET3_CHILD_SPI_COLLISION_SUBPROCESS=1")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("isolated Child SPI collision test: %v\n%s", err, output)
		}
		return
	}
	bubble.Run(func(t *testing.T) {
		s, peer, hub, other := spiSession(t)
		s.current.answeredAuth = true
		original := rand.Reader
		reader := &childSPICollisionReader{Reader: original}
		rand.Reader = reader
		t.Cleanup(func() { rand.Reader = original })
		runSession(t, s)

		rekeyed := make(chan error, 1)
		go func() { rekeyed <- s.RekeyChild() }()
		_, header, inner := readOwnRequest(t, s, peer)
		pending := offeredSPI(t, inner)

		p := &closingPeer{conn: peer, held: s.current, to: muxLoopback(s.mux)}
		p.send(t, Header{ExchangeType: CREATE_CHILD_SA}, []RawPayload{
			{Type: PayloadSA, Body: EncodeSA([]Proposal{{Number: 1, Protocol: ProtoESP,
				SPI:        binary.BigEndian.AppendUint32(nil, 0x50607080),
				Transforms: []Transform{{Type: TransEncr, ID: ENCR_AES_GCM_16, KeyLengthBits: 128}, {Type: TransESN, ID: ESN_NO}}}})},
			{Type: PayloadNonce, Body: EncodeNonce(make([]byte, 32))},
			{Type: PayloadTSi, Body: fullRangeSelectors()},
			{Type: PayloadTSr, Body: fullRangeSelectors()},
		})
		answer := p.answer(t)
		peerSPI := offeredSPI(t, answer.inner)
		answerOwnRequest(t, s, peer, header, []RawPayload{{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_TEMPORARY_FAILURE})}})
		if err := <-rekeyed; err == nil {
			t.Fatal("the local Child SA creation succeeded despite its refusal")
		}
		if err := other.RegisterESP(peerSPI); err == nil {
			t.Errorf("the refused local exchange released the peer Child SA's ESP route on %08x", peerSPI)
		}
		if peerSPI == pending || reader.draws.Load() != 3 {
			t.Errorf("the peer drew %08x after the pending %08x in %d draws", peerSPI, pending, reader.draws.Load())
		}
		if got := s.Child(); got.LocalSPI != peerSPI {
			t.Errorf("the installed peer Child SA uses %08x, want %08x", got.LocalSPI, peerSPI)
		}
		sendEarlyESP(t, s, peer, hub, peerSPI)
		tookEarlyESP(t, s, peerSPI)
	})(t)
}
