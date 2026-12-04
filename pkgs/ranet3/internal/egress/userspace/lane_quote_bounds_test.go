// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package userspace

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestLeafTooBigCannotUseTCPBytesPastQuotedIPv6Payload(t *testing.T) {
	segment := tcpSegment(netip.AddrPortFrom(server6, 443), netip.AddrPortFrom(leaf6, 40000), 7000, 1000, tcpACK, nil)
	options := ip6(server6, leaf6, 0, 64, append([]byte{protoTCP, 0, 0, 0, 0, 0, 0, 0}, segment[40:]...))
	for _, c := range []struct {
		name    string
		quote   []byte
		payload uint16
	}{
		{"zero with TCP bytes", segment, 0},
		{"seven with TCP bytes", segment, 7},
		{"hop options only", options, 8},
		{"hop options and short TCP", options, 15},
	} {
		t.Run(c.name, func(t *testing.T) {
			quote := append([]byte(nil), c.quote...)
			binary.BigEndian.PutUint16(quote[4:6], c.payload)
			h := newRelayHarness(t, nil)
			before := h.x.stack.Stats().ICMP.V6.PacketsReceived.PacketTooBig.Value()
			h.x.handle(h.lane, tooBigFrom(leaf6, server6, 2, 0, 1280, quote))
			if got := h.x.stack.Stats().ICMP.V6.PacketsReceived.PacketTooBig.Value() - before; got != 0 {
				t.Errorf("the stack read %d too bigs with a TCP header past the quoted payload, want none", got)
			}
			if n := h.x.Status().Flows.Dropped[reasonLeafErrorQuote]; n != 1 {
				t.Errorf("debug egress counted %d invalid quotes, want one", n)
			}
		})
	}
}
