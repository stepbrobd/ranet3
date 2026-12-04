// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package raw

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

func TestSendPacketWouldBlockWithoutWaiting(t *testing.T) {
	for _, c := range []struct {
		name   string
		packet []byte
	}{
		{"ipv4", append([]byte{0x45}, make([]byte, 19)...)},
		{"ipv6", append([]byte{0x60}, make([]byte, 39)...)},
	} {
		t.Run(c.name, func(t *testing.T) {
			sent := false
			err := sendPacket(0, 0, c.packet, func(_ int, _ []byte, flags int, _ unix.Sockaddr) error {
				sent = true
				if flags != unix.MSG_DONTWAIT {
					t.Errorf("send flags %d, want MSG_DONTWAIT", flags)
				}
				return unix.EWOULDBLOCK
			})
			if !sent || !errors.Is(err, unix.EWOULDBLOCK) {
				t.Errorf("send called %t, error %v, want would-block", sent, err)
			}
		})
	}
}
