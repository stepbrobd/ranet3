// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package esp

import (
	"bytes"
	"testing"
)

func TestAuthenticateBatchReturnsOneOrderedResultPerPacket(t *testing.T) {
	child := testChild(t)
	child.LocalSPI, child.InboundKey = child.RemoteSPI, child.OutboundKey
	out, err := NewOutbound(child)
	if err != nil {
		t.Fatal(err)
	}
	in, err := NewInbound(child)
	if err != nil {
		t.Fatal(err)
	}

	payloads := [][]byte{[]byte("first"), nil, []byte("last")}
	packets := make([][]byte, len(payloads))
	packets[0], err = out.Seal(payloads[0], NextHeaderIPv4)
	if err != nil {
		t.Fatal(err)
	}
	packets[1] = []byte{1}
	packets[2], err = out.Seal(payloads[2], NextHeaderIPv4)
	if err != nil {
		t.Fatal(err)
	}

	results := in.AuthenticateBatchInPlace(packets, nil)
	if len(results) != len(packets) {
		t.Fatalf("got %d results for %d packets", len(results), len(packets))
	}
	CommitBatch(results)

	for i, result := range results {
		if !bytes.Equal(result.datagram, packets[i]) {
			t.Fatalf("result %d belongs to datagram %x, want %x", i, result.datagram, packets[i])
		}
		plain, nextHeader, err := result.Plaintext()
		if i == 1 {
			if err == nil {
				t.Fatal("malformed packet was accepted")
			}
			continue
		}
		if err != nil {
			t.Fatalf("packet %d was rejected: %v", i, err)
		}
		if nextHeader != NextHeaderIPv4 || !bytes.Equal(plain, payloads[i]) {
			t.Fatalf("result %d = (%x, %d), want (%x, %d)", i, plain, nextHeader, payloads[i], NextHeaderIPv4)
		}
	}
}
