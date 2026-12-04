// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package esp

import (
	"encoding/binary"
	"testing"
	"time"
)

const parallelOpenTimeout = 5 * time.Second

type blockingOpenAEAD struct {
	entered chan struct{}
	release chan struct{}
}

func (*blockingOpenAEAD) NonceSize() int { return 12 }

func (*blockingOpenAEAD) Overhead() int { return 16 }

func (*blockingOpenAEAD) Seal([]byte, []byte, []byte, []byte) []byte {
	panic("Seal is not used")
}

func (a *blockingOpenAEAD) Open(dst, _, _, _ []byte) ([]byte, error) {
	a.entered <- struct{}{}
	<-a.release
	return append(dst, 0, 0, 0, NextHeaderIPv4), nil
}

func TestAuthenticateBatchInPlaceOpensConcurrently(t *testing.T) {
	const workers = 2

	child := testChild(t)
	in, err := NewInbound(child)
	if err != nil {
		t.Fatal(err)
	}
	aead := &blockingOpenAEAD{
		entered: make(chan struct{}, workers),
		release: make(chan struct{}),
	}
	in.aead = aead

	packets := [workers][]byte{}
	results := make(chan []AuthenticatedPacket, workers)
	for i := range packets {
		packet := make([]byte, headerLen+in.params.IVLen+in.params.ICVLen)
		binary.BigEndian.PutUint32(packet, child.LocalSPI)
		binary.BigEndian.PutUint32(packet[4:], uint32(i+1))
		packets[i] = packet
		go func(packet []byte) {
			results <- in.AuthenticateBatchInPlace([][]byte{packet}, nil)
		}(packet)
	}

	timer := time.NewTimer(parallelOpenTimeout)
	defer timer.Stop()
	for range workers {
		select {
		case <-aead.entered:
		case <-timer.C:
			close(aead.release)
			for range workers {
				<-results
			}
			t.Fatal("both workers did not enter AEAD Open")
		}
	}
	close(aead.release)

	committed := [workers]bool{}
	for range workers {
		batch := <-results
		if len(batch) != 1 {
			t.Fatalf("got batch of %d results, want 1", len(batch))
		}
		seq := batch[0].seq
		if seq == 0 || seq > workers {
			t.Fatalf("got sequence %d outside the test packets", seq)
		}
		index := int(seq - 1)
		if committed[index] {
			t.Fatalf("sequence %d was returned twice", seq)
		}
		CommitBatch(batch)
		_, nextHeader, err := batch[0].Plaintext()
		if err != nil || nextHeader != NextHeaderIPv4 {
			t.Fatalf("sequence %d did not commit: next header %d, error %v", seq, nextHeader, err)
		}
		committed[index] = true
	}

	for _, packet := range packets {
		duplicate := in.AuthenticateBatchInPlace([][]byte{packet}, nil)
		CommitBatch(duplicate)
		if _, _, err := duplicate[0].Plaintext(); err == nil {
			t.Fatal("replay window accepted a sequence twice")
		}
	}
}
