// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package userspace

import (
	"net/netip"
	"testing"
)

func TestUnknownHopOptionWithDiscardActionIsCounted(t *testing.T) {
	datagram := udpDatagram(netip.AddrPortFrom(leaf6, 40000), netip.AddrPortFrom(server6, 4000), []byte("discarded"))
	for _, c := range []struct {
		options []byte
		hops    byte
	}{
		{[]byte{protoUDP, 0, 0x40, 0, 0, 0, 0, 0}, 64},
		{[]byte{protoUDP, 0, 0, 0x41, 1, 0xff, 0, 0}, 64},
		{[]byte{protoUDP, 0, 0x40, 0, 0, 0, 0, 0}, 1},
	} {
		h := newRelayHarness(t, nil)
		raw := ip6(leaf6, server6, 0, c.hops, append(c.options, datagram[40:]...))
		h.x.handle(h.lane, raw)
		if n := h.x.Status().Flows.Dropped[reasonHopOptionDiscard]; n != 1 {
			t.Errorf("debug egress counted %d packets with discard options, want one", n)
		}
		if len(h.preparedSoFar()) != 0 {
			t.Error("an unknown discard option opened a socket")
		}
	}
}
