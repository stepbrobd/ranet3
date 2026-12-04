// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"testing"
)

func TestTrafficSelectorFixedWireVector(t *testing.T) {
	wire := []byte{
		1, 0, 0, 0,
		TS_IPV4_ADDR_RANGE, 6, 0, 16, 0x30, 0x39, 0xd4, 0x31,
		192, 0, 2, 17,
		198, 51, 100, 203,
	}

	selectors, err := DecodeTS(wire)
	if err != nil {
		t.Fatal(err)
	}
	if len(selectors) != 1 {
		t.Fatalf("decoded %d traffic selectors, want 1", len(selectors))
	}
	ts := selectors[0]
	if ts.Type != TS_IPV4_ADDR_RANGE || ts.Protocol != 6 ||
		ts.StartPort != 12345 || ts.EndPort != 54321 ||
		!bytes.Equal(ts.StartAddr, []byte{192, 0, 2, 17}) ||
		!bytes.Equal(ts.EndAddr, []byte{198, 51, 100, 203}) {
		t.Fatalf("decoded selector = %+v, want the literal fields from the wire", ts)
	}
	if got := EncodeTS(selectors); !bytes.Equal(got, wire) {
		t.Fatalf("encoded selector = %x, want %x", got, wire)
	}
}
