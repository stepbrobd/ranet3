// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

// RFC 8966 sections 4.4, 4.6.5 and 4.6.6 and RFC 9616 section 6
var helloIHUWire = []byte{
	0x2a, 0x02, 0x00, 0x20,
	0x04, 0x0c, 0x00, 0x00, 0x12, 0x34, 0x07, 0x89,
	0x03, 0x04, 0x11, 0x22, 0x33, 0x44,
	0x05, 0x10, 0x00, 0x00, 0x00, 0xc0, 0x0a, 0x0b,
	0x03, 0x08, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
}

func TestHelloIHUWireVector(t *testing.T) {
	hello := Hello{Seqno: 0x1234, Interval: 0x0789, TxTS: 0x11223344, HasTS: true}
	ihu := IHU{RxCost: 0x00c0, Interval: 0x0a0b, OriginTS: 0x11223344, ReceiveTS: 0x55667788, HasTS: true}
	h, i := EncodeHello(hello), EncodeIHU(ihu)
	if h.Type != TLVHello || !bytes.Equal(h.Body, helloIHUWire[6:18]) {
		t.Fatalf("Hello = %v %x, want type 4 body %x", h.Type, h.Body, helloIHUWire[6:18])
	}
	if i.Type != TLVIHU || !bytes.Equal(i.Body, helloIHUWire[20:]) {
		t.Fatalf("IHU = %v %x, want type 5 body %x", i.Type, i.Body, helloIHUWire[20:])
	}
	if got := EncodePacket([]RawTLV{h, i}); !bytes.Equal(got, helloIHUWire) {
		t.Fatalf("packet = %x, want %x", got, helloIHUWire)
	}

	decoded, err := DecodePacket(helloIHUWire)
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded) != 2 || decoded[0].Type != TLVHello || decoded[1].Type != TLVIHU {
		t.Fatalf("decoded TLVs = %+v", decoded)
	}
	gotHello, err := DecodeHello(decoded[0].Body)
	if err != nil || gotHello != hello {
		t.Fatalf("Hello = %+v, %v, want %+v", gotHello, err, hello)
	}
	gotIHU, addr, err := DecodeIHU(decoded[1].Body)
	if err != nil || addr != nil || gotIHU != ihu {
		t.Fatalf("IHU = %+v, %v, %v, want %+v, nil", gotIHU, addr, err, ihu)
	}
}

func TestUnicastHelloWireVector(t *testing.T) {
	wire := []byte{0x04, 0x06, 0x80, 0x00, 0x12, 0x34, 0x07, 0x89}
	want := Hello{Unicast: true, Seqno: 0x1234, Interval: 0x0789}
	got := EncodeHello(want)
	if got.Type != TLVHello || !bytes.Equal(got.Body, wire[2:]) {
		t.Fatalf("Hello = %v %x, want %x", got.Type, got.Body, wire)
	}
	decoded, err := DecodeHello(wire[2:])
	if err != nil || decoded != want {
		t.Fatalf("Hello = %+v, %v, want %+v", decoded, err, want)
	}
}

func TestIPv6BabelUDPChecksumWireVector(t *testing.T) {
	// RFC 8200 section 8.1 puts the upper-layer length and UDP next-header word after both addresses
	pseudo := []byte{
		0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
		0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 6,
		0, 0, 0, 0x2c,
		0, 0, 0, 0x11,
	}
	udp := append([]byte{0x1a, 0x28, 0x1a, 0x28, 0, 0x2c, 0, 0}, helloIHUWire...)
	var sum uint32
	for _, part := range [][]byte{pseudo, udp} {
		for j := 0; j < len(part); j += 2 {
			sum += uint32(part[j])<<8 | uint32(part[j+1])
		}
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(udp[6:8], ^uint16(sum))

	wire := append([]byte{
		0x60, 0, 0, 0, 0, 0x2c, 0x11, 1,
		0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
		0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 6,
	}, udp...)
	src, dst := netip.MustParseAddr("fe80::1"), netip.MustParseAddr("ff02::1:6")
	if got := buildPacket(src, dst, helloIHUWire); !bytes.Equal(got, wire) {
		t.Fatalf("packet = %x, want %x", got, wire)
	}
	payload, err := parsePacket(wire)
	if err != nil || !bytes.Equal(payload, helloIHUWire) {
		t.Fatalf("payload = %x, %v, want %x", payload, err, helloIHUWire)
	}
}
