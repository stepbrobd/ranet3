// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT

package tun

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	gvisorChecksum "gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

type splitChecksumCase struct {
	version, size, segments, tail int
	ipv4Options, tcpOptions       int
	protocol                      uint8
	overlap                       bool
	spacing                       int
	seed                          uint64
	tcpZero                       bool
}

func TestComputedZeroUDPChecksumIsEncodedAsAllOnes(t *testing.T) {
	for _, version := range []int{4, 6} {
		for _, split := range []bool{false, true} {
			t.Run(fmt.Sprintf("ipv%d/split%t", version, split), func(t *testing.T) {
				iphLen, srcOffset, addrLen := 20, 12, 4
				if version == 6 {
					iphLen, srcOffset, addrLen = 40, 8, 16
				}
				hdrLen := iphLen + 8
				payloadLen := 2
				options := GSOOptions{NeedsCsum: true, CsumStart: uint16(iphLen), CsumOffset: 6}
				if split {
					payloadLen = 4
					options.GSOType = GSOUDPL4
					options.GSOSize = 2
					options.HdrLen = uint16(hdrLen)
				}
				in := make([]byte, hdrLen+payloadLen)
				if version == 4 {
					in[0], in[8], in[9] = 0x45, 64, ipProtoUDP
					binary.BigEndian.PutUint16(in[2:], uint16(len(in)))
				} else {
					in[0], in[6], in[7] = 0x60, ipProtoUDP, 64
					binary.BigEndian.PutUint16(in[4:], uint16(len(in)-40))
				}
				in[srcOffset], in[srcOffset+addrLen] = 1, 2
				src := in[srcOffset : srcOffset+addrLen]
				dst := in[srcOffset+addrLen : srcOffset+2*addrLen]
				if version == 4 {
					binary.BigEndian.PutUint16(in[10:], ^Checksum(in[:20], 0))
				}
				binary.BigEndian.PutUint16(in[iphLen+4:], 10)
				// Choose the first payload word so its checksum including the
				// per-segment pseudo-header sums to all ones.
				pseudo := PseudoHeaderChecksum(ipProtoUDP, src, dst, 10)
				word := ^Checksum(in[iphLen:hdrLen+2], pseudo)
				binary.BigEndian.PutUint16(in[hdrLen:], word)
				if split {
					binary.BigEndian.PutUint16(in[iphLen+4:], 12)
				} else {
					binary.BigEndian.PutUint16(in[iphLen+6:], PseudoHeaderChecksum(ipProtoUDP, src, dst, 10))
				}
				slab := make([]byte, 256)
				descriptors := make([]ReadPacket, 2)
				n, err := GSOSplit(in, options, slab, descriptors, 0)
				if err != nil {
					t.Fatal(err)
				}
				want := 1
				if split {
					want = 2
				}
				if n != want {
					t.Fatalf("segments = %d, want %d", n, want)
				}
				first := slab[descriptors[0].Offset : descriptors[0].Offset+descriptors[0].Size]
				if got := binary.BigEndian.Uint16(first[iphLen+6:]); got != 0xffff {
					t.Fatalf("computed-zero UDP checksum = %#x, want 0xffff", got)
				}
				if got := gvisorChecksum.Checksum(first[iphLen:], header.PseudoHeaderChecksum(ipProtoUDP, tcpip.AddrFromSlice(src), tcpip.AddrFromSlice(dst), 10)); got != 0xffff {
					t.Fatalf("first datagram checksum verifies as %#x", got)
				}
			})
		}
	}
}

func TestComputedZeroUDPChecksumAfterIPv6Extension(t *testing.T) {
	const iphLen = 48
	in := make([]byte, iphLen+8+2)
	in[0], in[6], in[7] = 0x60, 0, 64
	in[40], in[41] = ipProtoUDP, 0
	in[8], in[24] = 1, 2
	binary.BigEndian.PutUint16(in[4:], uint16(len(in)-40))
	binary.BigEndian.PutUint16(in[iphLen+4:], 10)
	src, dst := tcpip.AddrFromSlice(in[8:24]), tcpip.AddrFromSlice(in[24:40])
	pseudo := header.PseudoHeaderChecksum(ipProtoUDP, src, dst, 10)
	binary.BigEndian.PutUint16(in[iphLen+8:], ^gvisorChecksum.Checksum(in[iphLen:], pseudo))
	binary.BigEndian.PutUint16(in[iphLen+6:], pseudo)
	slab := make([]byte, 128)
	descriptors := make([]ReadPacket, 1)
	n, err := GSOSplit(in, GSOOptions{NeedsCsum: true, CsumStart: iphLen, CsumOffset: 6}, slab, descriptors, 0)
	if err != nil || n != 1 {
		t.Fatalf("complete UDP checksum: %d packets, %v", n, err)
	}
	udp := slab[descriptors[0].Offset+iphLen : descriptors[0].Offset+descriptors[0].Size]
	if got := binary.BigEndian.Uint16(udp[6:]); got != 0xffff {
		t.Errorf("computed-zero UDP checksum = %#x, want 0xffff", got)
	}
	if got := gvisorChecksum.Checksum(udp, pseudo); got != 0xffff {
		t.Errorf("UDP checksum verifies as %#x", got)
	}
}

func TestComputedZeroNonUDPPartialChecksumRemainsZero(t *testing.T) {
	for _, tc := range []struct {
		name        string
		version     byte
		ipHeaderLen int
		extension   bool
	}{
		{name: "ipv4", version: 4, ipHeaderLen: 20},
		{name: "ipv6", version: 6, ipHeaderLen: 40},
		{name: "ipv6-extension", version: 6, ipHeaderLen: 48, extension: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const nonUDP = 253
			const initial = 0x1234
			in := make([]byte, tc.ipHeaderLen+10)
			if tc.version == 4 {
				in[0], in[8], in[9] = 0x45, 64, nonUDP
				binary.BigEndian.PutUint16(in[2:], uint16(len(in)))
				binary.BigEndian.PutUint16(in[10:], ^Checksum(in[:20], 0))
			} else {
				in[0], in[6], in[7] = 0x60, nonUDP, 64
				binary.BigEndian.PutUint16(in[4:], uint16(len(in)-40))
				if tc.extension {
					in[6], in[40], in[41] = 0, nonUDP, 0
				}
			}
			binary.BigEndian.PutUint16(in[tc.ipHeaderLen+8:], ^Checksum(in[tc.ipHeaderLen:], initial))
			binary.BigEndian.PutUint16(in[tc.ipHeaderLen+6:], initial)
			slab := make([]byte, len(in))
			descriptors := make([]ReadPacket, 1)
			n, err := GSOSplit(in, GSOOptions{NeedsCsum: true, CsumStart: uint16(tc.ipHeaderLen), CsumOffset: 6}, slab, descriptors, 0)
			if err != nil || n != 1 {
				t.Fatalf("complete partial checksum: %d packets, %v", n, err)
			}
			if got := binary.BigEndian.Uint16(slab[tc.ipHeaderLen+6:]); got != 0 {
				t.Errorf("non-UDP computed-zero checksum = %#x, want zero", got)
			}
			if got := Checksum(slab[tc.ipHeaderLen:], initial); got != 0xffff {
				t.Errorf("non-UDP checksum verifies as %#x", got)
			}
		})
	}
}

func TestLegalTCPZeroChecksumSplit(t *testing.T) {
	for _, version := range []int{4, 6} {
		checkSplitChecksum(t, splitChecksumCase{
			version: version, protocol: ipProtoTCP, size: 32, segments: 2,
			spacing: ReadPacketSpacing, tcpZero: true,
		})
	}
}

func TestEverySplitSegmentCarriesAValidChecksum(t *testing.T) {
	for _, version := range []int{4, 6} {
		for _, protocol := range []uint8{ipProtoTCP, ipProtoUDP} {
			for _, size := range []int{1, 128, 512, 1000, 1400} {
				for _, tail := range []int{0, 1} {
					for _, overlap := range []bool{false, true} {
						last := 0
						if tail != 0 {
							last = size - 1
						}
						c := splitChecksumCase{version: version, protocol: protocol, size: size, segments: 2, tail: last, overlap: overlap, spacing: ReadPacketSpacing}
						t.Run(fmt.Sprintf("ipv%d/proto%d/size%d/tail%d/overlap%t", version, protocol, size, tail, overlap), func(t *testing.T) {
							checkSplitChecksum(t, c)
						})
					}
				}
			}
			generated := rand.New(rand.NewPCG(uint64(version), uint64(protocol)))
			for i := range 128 {
				c := splitChecksumCase{
					version: version, protocol: protocol,
					size: 1 + generated.IntN(1400), segments: 2 + generated.IntN(3),
					overlap: generated.IntN(2) == 0, spacing: generated.IntN(4) * ReadPacketSpacing,
					seed: generated.Uint64(),
				}
				c.tail = generated.IntN(c.size)
				if version == 4 {
					c.ipv4Options = 4 * generated.IntN(11)
				}
				if protocol == ipProtoTCP {
					c.tcpOptions = 4 * generated.IntN(11)
				}
				t.Run(fmt.Sprintf("generated/ipv%d/proto%d/case%d", version, protocol, i), func(t *testing.T) {
					checkSplitChecksum(t, c)
				})
			}
		}
	}
}

func checkSplitChecksum(t *testing.T, c splitChecksumCase) {
	t.Helper()
	version, protocol, size, tail, overlap := c.version, c.protocol, c.size, c.tail, c.overlap
	iphLen, transportLen, offset := 20+c.ipv4Options, 20+c.tcpOptions, uint16(16)
	if version == 6 {
		iphLen = 40
	}
	if protocol == ipProtoUDP {
		transportLen, offset = 8, 6
	}
	hdrLen := iphLen + transportLen
	payloadLen := c.segments*size + tail
	packet := make([]byte, hdrLen+payloadLen)
	if version == 4 {
		header.IPv4(packet).Encode(&header.IPv4Fields{
			SrcAddr:  tcpip.AddrFromSlice(netip.MustParseAddr("192.0.2.1").AsSlice()),
			DstAddr:  tcpip.AddrFromSlice(netip.MustParseAddr("192.0.2.2").AsSlice()),
			Protocol: protocol, TTL: 64, TotalLength: uint16(len(packet)),
		})
		packet[0] = 0x40 | byte(iphLen/4)
		for i := 20; i < iphLen; i++ {
			packet[i] = 1
		}
		packet[10], packet[11] = 0, 0
		binary.BigEndian.PutUint16(packet[10:], ^gvisorChecksum.Checksum(packet[:iphLen], 0))
	} else {
		header.IPv6(packet).Encode(&header.IPv6Fields{
			SrcAddr:           tcpip.AddrFromSlice(netip.MustParseAddr("2001:db8::1").AsSlice()),
			DstAddr:           tcpip.AddrFromSlice(netip.MustParseAddr("2001:db8::2").AsSlice()),
			TransportProtocol: tcpip.TransportProtocolNumber(protocol), HopLimit: 64, PayloadLength: uint16(len(packet) - 40),
		})
	}
	gsoType := GSOTCPv4
	if version == 6 {
		gsoType = GSOTCPv6
	}
	if protocol == ipProtoUDP {
		gsoType = GSOUDPL4
		binary.BigEndian.PutUint16(packet[iphLen+4:], uint16(transportLen+payloadLen))
	} else {
		packet[iphLen+12] = byte(transportLen/4) << 4
		packet[iphLen+13] = tcpFlagPSH | tcpFlagACK
		binary.BigEndian.PutUint32(packet[iphLen+4:], 100)
		for i := iphLen + 20; i < hdrLen; i++ {
			packet[i] = 1
		}
	}
	// NEEDS_CSUM carries the pseudo-header sum for the entire unsplit transport packet.
	addrStart, addrLen := 12, 4
	if version == 6 {
		addrStart, addrLen = 8, 16
	}
	src := tcpip.AddrFromSlice(packet[addrStart : addrStart+addrLen])
	dst := tcpip.AddrFromSlice(packet[addrStart+addrLen : addrStart+2*addrLen])
	partial := header.PseudoHeaderChecksum(tcpip.TransportProtocolNumber(protocol), src, dst, uint16(len(packet)-iphLen))
	binary.BigEndian.PutUint16(packet[iphLen+int(offset):], partial)
	rng := rand.New(rand.NewPCG(uint64(size)^c.seed, uint64(version)<<8|uint64(protocol)))
	for i := hdrLen; i < len(packet); i++ {
		packet[i] = byte(rng.Uint32())
	}
	if c.tcpZero {
		first := append([]byte(nil), packet[iphLen:hdrLen+size]...)
		first[tcpFlagsOffset] &^= tcpFlagFIN | tcpFlagPSH
		first[offset], first[offset+1] = 0, 0
		first[len(first)-2], first[len(first)-1] = 0, 0
		pseudo := header.PseudoHeaderChecksum(ipProtoTCP, src, dst, uint16(len(first)))
		binary.BigEndian.PutUint16(packet[hdrLen+size-2:], ^gvisorChecksum.Checksum(first, pseudo))
	}
	spacing := c.spacing
	slab := make([]byte, (c.segments+1)*(hdrLen+size+spacing)+spacing)
	input := packet
	if overlap {
		copy(slab[spacing:], packet)
		input = slab[spacing : spacing+len(packet)]
	}
	options := GSOOptions{GSOType: gsoType, HdrLen: uint16(hdrLen), CsumStart: uint16(iphLen), CsumOffset: offset, GSOSize: uint16(size), NeedsCsum: true}
	packets := make([]ReadPacket, c.segments+1)
	n, err := GSOSplit(input, options, slab, packets, spacing)
	if err != nil {
		t.Fatal(err)
	}
	want := c.segments
	if tail != 0 {
		want++
	}
	if n != want {
		t.Fatalf("split into %d segments, want %d", n, want)
	}
	for i, descriptor := range packets[:n] {
		segment := slab[descriptor.Offset : descriptor.Offset+descriptor.Size]
		field := binary.BigEndian.Uint16(segment[iphLen+int(offset):])
		if c.tcpZero && i == 0 && field != 0 {
			t.Errorf("the legal TCP zero checksum became %#x", field)
		}
		if protocol == ipProtoUDP && field == 0 {
			t.Errorf("segment %d has a zero UDP checksum", i)
			continue
		}
		var src, dst tcpip.Address
		if version == 4 {
			src = tcpip.AddrFromSlice(segment[12:16])
			dst = tcpip.AddrFromSlice(segment[16:20])
		} else {
			src = tcpip.AddrFromSlice(segment[8:24])
			dst = tcpip.AddrFromSlice(segment[24:40])
		}
		pseudo := header.PseudoHeaderChecksum(tcpip.TransportProtocolNumber(protocol), src, dst, uint16(len(segment)-iphLen))
		if got := gvisorChecksum.Checksum(segment[iphLen:], pseudo); got != 0xffff {
			t.Errorf("segment %d checksum verifies as %#x, want 0xffff", i, got)
		}
	}
}
