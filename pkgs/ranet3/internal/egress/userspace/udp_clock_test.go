// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package userspace

import (
	"net/netip"
	"testing"
	"time"
)

// A wall step neither ends a mapping short of its time past its last datagram
// on the monotonic clock, RFC 4787 REQ-5's two minutes at the least, nor keeps
// it past that time
func TestUDPMappingAgeIgnoresWallSteps(t *testing.T) {
	for _, tc := range []struct {
		name string
		step time.Duration
	}{
		{"forward", mappingTimeout + time.Minute},
		{"backward", -mappingTimeout - time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := loopbackServer(t, netip.MustParseAddr("127.0.0.1"))
			h := newRelayHarness(t, nil)
			monotonic := time.Now()
			h.mu.Lock()
			h.clock = time.Unix(0, monotonic.UnixNano())
			h.mu.Unlock()
			h.x.udp.now = func() time.Time {
				h.mu.Lock()
				defer h.mu.Unlock()
				return monotonic
			}
			leaf := netip.AddrPortFrom(leaf4, freeUDPPort(t, leaf4))
			h.x.udp.take(udpDatagram(leaf, serverAt(server), []byte("leaves")), false)
			readDatagramFrom(t, server, []byte("leaves"))
			h.mu.Lock()
			h.clock = h.clock.Add(tc.step)
			h.mu.Unlock()
			var age time.Duration
			for _, at := range []struct {
				age  time.Duration
				live bool
			}{
				{time.Second, true},
				{2*time.Minute - time.Nanosecond, true},
				{mappingTimeout - time.Nanosecond, true},
				{mappingTimeout, false},
			} {
				h.mu.Lock()
				monotonic = monotonic.Add(at.age - age)
				h.mu.Unlock()
				h.advance(at.age - age)
				age = at.age
				if _, live := h.mappingOf(leaf); live != at.live {
					t.Fatalf("after a %s wall step the mapping is live %t at %s past its datagram on the monotonic clock, want %t", tc.step, live, age, at.live)
				}
			}
		})
	}
}
