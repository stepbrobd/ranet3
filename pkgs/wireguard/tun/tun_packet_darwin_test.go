// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT

package tun

import (
	"bytes"
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestUtunReadFrame(t *testing.T) {
	ipv4 := make([]byte, 20)
	ipv4[0] = 0x45
	ipv6 := make([]byte, 40)
	ipv6[0] = 0x60

	for _, tc := range []struct {
		name   string
		header [4]byte
		packet []byte
		valid  bool
	}{
		{"header only", [4]byte{0, 0, 0, unix.AF_INET}, nil, false},
		{"unknown family", [4]byte{0, 0, 0, 0}, ipv4, false},
		{"unknown high byte", [4]byte{1, 0, 0, unix.AF_INET}, ipv4, false},
		{"ipv4 with ipv6 family", [4]byte{0, 0, 0, unix.AF_INET6}, ipv4, false},
		{"ipv6 with ipv4 family", [4]byte{0, 0, 0, unix.AF_INET}, ipv6, false},
		{"invalid version", [4]byte{0, 0, 0, unix.AF_INET}, []byte{0x50}, false},
		{"ipv4", [4]byte{0, 0, 0, unix.AF_INET}, ipv4, true},
		{"ipv6", [4]byte{0, 0, 0, unix.AF_INET6}, ipv6, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { r.Close(); w.Close() })
			frame := append(tc.header[:], tc.packet...)
			if _, err := w.Write(frame); err != nil {
				t.Fatal(err)
			}

			tun := &NativeTun{tunFile: r}
			slab := make([]byte, 2*ReadPacketSpacing+len(frame))
			packets := make([]ReadPacket, 1)
			n, err := tun.Read(slab, packets)
			if !tc.valid {
				if n != 0 || !errors.Is(err, ErrInvalidFrame) {
					t.Fatalf("Read = (%d, %v), want (0, ErrInvalidFrame)", n, err)
				}
				return
			}
			if n != 1 || err != nil || packets[0].Offset != ReadPacketSpacing || packets[0].Size != len(tc.packet) {
				t.Fatalf("Read = (%d, %v, %+v), want one packet of size %d", n, err, packets[0], len(tc.packet))
			}
			if got := slab[packets[0].Offset : packets[0].Offset+packets[0].Size]; !bytes.Equal(got, tc.packet) {
				t.Fatalf("packet = %x, want %x", got, tc.packet)
			}
		})
	}
}
