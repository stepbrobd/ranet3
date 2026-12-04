// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package ike

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/pbt"
)

const (
	decoderWatchInterval = 100 * time.Millisecond
	// decoderStallTimeout is how long one decoder call runs before the property ends as hung
	// a decoder that loops never blocks, so virtual time cannot see it, and a bound of real time far above the longest call a loaded machine gives under -race leaves only a call that does not return to fire it
	decoderStallTimeout = time.Minute
)

// withEdges draws from gen half the time and one of edges the rest. A run
// draws the same 200 cases every time, so an edge a property depends on is
// named here rather than left to the sample to reach. gen comes first so a
// failure shrinks within it rather than to whichever edge is listed first.
func withEdges[T any](gen hegel.Generator[T], edges ...T) hegel.Generator[T] {
	return hegel.OneOf(gen, hegel.SampledFrom(edges))
}

// drawBytes draws up to most bytes, with no bytes, most bytes and any other
// given lengths among the edges. The length is drawn on its own, since a byte
// string the engine sizes itself rarely reaches a few hundred bytes.
func drawBytes(tc hegel.TestCase, most int, edges ...int) []byte {
	size := hegel.Draw(tc, withEdges(hegel.Integers(0, most), append([]int{0, most}, edges...)...))
	return hegel.Draw(tc, hegel.Binary(size, size))
}

// drawBody draws a payload body, with the lengths either side of the one
// where the payload's length field first needs its high byte among the edges.
func drawBody(tc hegel.TestCase) []byte {
	return drawBytes(tc, 300, 255-genericPayloadHeaderLen, 256-genericPayloadHeaderLen)
}

// chainTypes are the payload types a chain carries before its end, and those SK carries
// all but zero, which ends a chain, and SK and SKF, which end a message and which SK never carries
var chainTypes = withEdges(
	hegel.Filter(hegel.Integers[PayloadType](1, 255), func(t PayloadType) bool { return t != PayloadSK && t != PayloadSKF }),
	1, PayloadSK-1, PayloadSK+1, PayloadSKF-1, PayloadSKF+1, 255)

// innerTypes are the payload types a chain read on its own can carry, where
// only zero, which ends it, is out.
var innerTypes = withEdges(hegel.Integers[PayloadType](1, 255), 1, PayloadSK, 255)

// drawPayloads draws up to most payloads of the given types.
func drawPayloads(tc hegel.TestCase, types hegel.Generator[PayloadType], most int) []RawPayload {
	count := hegel.Draw(tc, withEdges(hegel.Integers(0, most), 0, most))
	payloads := make([]RawPayload, count)
	for i := range payloads {
		kind := hegel.Draw(tc, types)
		critical := hegel.Draw(tc, hegel.Booleans())
		payloads[i] = RawPayload{Type: kind, Critical: critical, Body: drawBody(tc)}
	}
	return payloads
}

// drawOctet draws any octet, zero and 0xff among the edges.
func drawOctet[T ~uint8](tc hegel.TestCase, edges ...T) T {
	return hegel.Draw(tc, withEdges(hegel.Integers[T](0, 255), append([]T{0, 255}, edges...)...))
}

// drawHeader draws a header in the one version this package speaks, every
// field at zero and at its largest among the edges. Next Payload and Length
// are drawn too, though a message works both out itself.
func drawHeader(tc hegel.TestCase) Header {
	spiI := hegel.Draw(tc, withEdges(hegel.Integers[uint64](0, math.MaxUint64), 0, math.MaxUint64))
	spiR := hegel.Draw(tc, withEdges(hegel.Integers[uint64](0, math.MaxUint64), 0, math.MaxUint64))
	next := drawOctet[PayloadType](tc)
	exchange := drawOctet(tc, IKE_SA_INIT, INFORMATIONAL)
	flags := drawOctet(tc, FlagInitiator, FlagResponse)
	messageID := hegel.Draw(tc, withEdges(hegel.Integers[uint32](0, math.MaxUint32), 0, math.MaxUint32))
	length := hegel.Draw(tc, withEdges(hegel.Integers[uint32](0, math.MaxUint32), 0, math.MaxUint32))
	return Header{
		SPIInitiator: spiI, SPIResponder: spiR, NextPayload: next,
		MajorVersion: 2, ExchangeType: exchange, Flags: flags,
		MessageID: messageID, Length: length,
	}
}

// The fixed header reads back with only the defined flag bits transmitted
func TestHeaderRoundTrips(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		want := drawHeader(ht)
		got, err := decodeHeader(want.encode())
		if err != nil {
			ht.Fatalf("decodeHeader refused %+v: %v", want, err)
		}
		want.Flags &= FlagInitiator | FlagVersion | FlagResponse
		if *got != want {
			ht.Fatalf("decodeHeader read %+v back as %+v", want, *got)
		}
	})
}

// Inbound reserved header flag bits are preserved for the caller
func TestHeaderReadsReservedFlags(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		want := drawHeader(ht)
		raw := want.encode()
		raw[19] = want.Flags
		got, err := decodeHeader(raw)
		if err != nil {
			ht.Fatalf("decodeHeader refused %+v: %v", want, err)
		}
		if *got != want {
			ht.Fatalf("decodeHeader read %+v back as %+v", want, *got)
		}
	})
}

// A message reads back as the header and payloads it was built from, in their
// order, with Next Payload pointing at the first payload and Length the size
// of the whole. Payloads of types this package never names are carried as they
// are, since section 2.5 of RFC 7296 has a node skip what it does not know
// unless the critical bit says otherwise. A message may end in an SK payload.
func TestMessageRoundTrips(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		m := Message{Header: drawHeader(ht), Payloads: drawPayloads(ht, chainTypes, 6)}
		endsInSK := hegel.Draw(ht, hegel.Booleans())
		if endsInSK {
			m.Payloads = append(m.Payloads, RawPayload{Type: PayloadSK, Body: drawBody(ht)})
		}
		raw := m.Encode()
		got, err := DecodeMessage(raw)
		if err != nil {
			ht.Fatalf("DecodeMessage refused %x: %v", raw, err)
		}
		want := m.Header
		want.Flags &= FlagInitiator | FlagVersion | FlagResponse
		want.NextPayload, want.Length = PayloadNone, uint32(len(raw))
		if len(m.Payloads) > 0 {
			want.NextPayload = m.Payloads[0].Type
		}
		if got.Header != want {
			ht.Fatalf("DecodeMessage read the header back as %+v, want %+v", got.Header, want)
		}
		if !samePayloads(got.Payloads, m.Payloads) {
			ht.Fatalf("DecodeMessage read the payloads back as %+v, want %+v", got.Payloads, m.Payloads)
		}
	})
}

// A payload chain reads back as written. Here any type but zero may appear
// anywhere, SK among them, because nothing follows the chain but the padding,
// and the chain alone does not know whether SK holds it.
func TestPayloadChainRoundTrips(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		want := drawPayloads(ht, innerTypes, 6)
		first := PayloadNone
		if len(want) > 0 {
			first = want[0].Type
		}
		got, err := decodePayloadChain(first, encodePayloadChain(want))
		if err != nil {
			ht.Fatalf("decodePayloadChain refused %+v: %v", want, err)
		}
		if !samePayloads(got, want) {
			ht.Fatalf("decodePayloadChain read %+v back as %+v", want, got)
		}
	})
}

// drawTransform draws a transform of any type, ID and key length
// a key length of zero, which writes no attribute, the first and last ADDKE types, NONE and the ML-KEM IDs are among the edges
// a transform the encoder writes carries no attribute it could not parse, so UnsupportedAttributes stays false
func drawTransform(tc hegel.TestCase) Transform {
	kind := drawOctet(tc, TransEncr, TransESN, TransADDKE1, TransADDKE7)
	id := hegel.Draw(tc, withEdges(hegel.Integers[uint16](0, math.MaxUint16), 0, ML_KEM_768, ML_KEM_1024, math.MaxUint16))
	bits := hegel.Draw(tc, withEdges(hegel.Integers[uint16](0, math.MaxUint16), 0, 128, 256, math.MaxUint16))
	return Transform{Type: kind, ID: id, KeyLengthBits: bits}
}

// drawProposal draws a proposal of any number, protocol and SPI, holding any
// transforms. The edges are no transform and the most, and the SPI sizes of
// IKE, of ESP and of an IKE rekey.
func drawProposal(tc hegel.TestCase) Proposal {
	var p Proposal
	p.Number = drawOctet[uint8](tc, 1)
	p.Protocol = drawOctet(tc, ProtoIKE, ProtoESP)
	p.SPI = drawBytes(tc, 16, 4, 8)
	transforms := hegel.Draw(tc, withEdges(hegel.Integers(0, 8), 0, 8))
	for range transforms {
		p.Transforms = append(p.Transforms, drawTransform(tc))
	}
	return p
}

// drawProposals draws up to four proposals, none and four among the edges.
func drawProposals(tc hegel.TestCase) []Proposal {
	count := hegel.Draw(tc, withEdges(hegel.Integers(0, 4), 0, 4))
	proposals := make([]Proposal, count)
	for i := range proposals {
		proposals[i] = drawProposal(tc)
	}
	return proposals
}

// An SA payload reads back as the proposals and transforms it was built from,
// in their order, with every key length attribute intact. The order is the
// offer's preference, and a key length that came back different would select
// a different cipher than the one offered.
func TestSARoundTrips(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		want := drawProposals(ht)
		got, err := DecodeSA(EncodeSA(want))
		if err != nil {
			ht.Fatalf("DecodeSA refused %+v: %v", want, err)
		}
		same := slices.EqualFunc(got, want, func(x, y Proposal) bool {
			return x.Number == y.Number && x.Protocol == y.Protocol &&
				bytes.Equal(x.SPI, y.SPI) && slices.Equal(x.Transforms, y.Transforms)
		})
		if !same {
			ht.Fatalf("DecodeSA read %+v back as %+v", want, got)
		}
	})
}

// drawSelector draws a selector of either address family, with its addresses
// in the width the type names, the lowest and highest address of the family
// and every port and protocol at zero and at its largest among the edges.
func drawSelector(tc hegel.TestCase) TrafficSelector {
	addresses := withEdges[netip.Addr](hegel.IPAddresses().IPv4(),
		netip.IPv4Unspecified(), netip.AddrFrom4([4]byte{255, 255, 255, 255}))
	kind := hegel.Draw(tc, hegel.SampledFrom([]uint8{TS_IPV4_ADDR_RANGE, TS_IPV6_ADDR_RANGE}))
	if kind == TS_IPV6_ADDR_RANGE {
		addresses = withEdges[netip.Addr](hegel.IPAddresses().IPv6(),
			netip.IPv6Unspecified(), netip.AddrFrom16([16]byte{
				0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
				0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
			}))
	}
	protocol := drawOctet[uint8](tc)
	startPort := hegel.Draw(tc, withEdges(hegel.Integers[uint16](0, math.MaxUint16), 0, math.MaxUint16))
	endPort := hegel.Draw(tc, withEdges(hegel.Integers[uint16](0, math.MaxUint16), 0, math.MaxUint16))
	start := hegel.Draw(tc, addresses)
	end := hegel.Draw(tc, addresses)
	return TrafficSelector{
		Type: kind, Protocol: protocol, StartPort: startPort, EndPort: endPort,
		StartAddr: net.IP(start.AsSlice()), EndAddr: net.IP(end.AsSlice()),
	}
}

// net.IP.Equal folds mapped addresses onto IPv4, hiding a wrong wire width
func sameTrafficSelector(x, y TrafficSelector) bool {
	return x.Type == y.Type && x.Protocol == y.Protocol &&
		x.StartPort == y.StartPort && x.EndPort == y.EndPort &&
		slices.Equal(x.StartAddr, y.StartAddr) && slices.Equal(x.EndAddr, y.EndAddr)
}

// RFC 7296 section 2.9: "If the type of Traffic Selector proposed is unknown, the responder ignores that Traffic Selector"
// known ranges survive field for field, unknown entries retain only their type, and an empty payload stays empty
func TestTrafficSelectorsRoundTrip(t *testing.T) {
	for size := range 17 {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			pbt.Check(t, func(ht *hegel.T) {
				count := hegel.Draw(ht, withEdges(hegel.Integers(0, 4), 0, 4))
				var want []TrafficSelector
				body := []byte{byte(count), 0, 0, 0}
				for range count {
					if hegel.Draw(ht, hegel.Booleans()) {
						known := drawSelector(ht)
						body = append(body, known.encode()...)
						want = append(want, known)
					} else {
						kind := hegel.Draw(ht, hegel.Filter(hegel.Integers[uint8](0, 255), func(kind uint8) bool {
							return kind != TS_IPV4_ADDR_RANGE && kind != TS_IPV6_ADDR_RANGE
						}))
						body = append(body, kind, drawOctet[uint8](ht), 0, byte(4+size))
						body = append(body, hegel.Draw(ht, hegel.Binary(size, size))...)
						want = append(want, TrafficSelector{Type: kind})
					}
				}
				got, err := DecodeTS(body)
				if err != nil {
					ht.Fatalf("DecodeTS refused %+v: %v", want, err)
				}
				if !slices.EqualFunc(got, want, sameTrafficSelector) {
					ht.Fatalf("DecodeTS read %+v back as %+v", want, got)
				}
			})
		})
	}
}

func TestKnownTrafficSelectorsRoundTrip(t *testing.T) {
	for count := range 5 {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			pbt.Check(t, func(ht *hegel.T) {
				var want []TrafficSelector
				for range count {
					want = append(want, drawSelector(ht))
				}
				got, err := DecodeTS(EncodeTS(want))
				if err != nil || !slices.EqualFunc(got, want, sameTrafficSelector) {
					ht.Fatalf("selector round trip = %+v, %v, want %+v", got, err, want)
				}
			})
		})
	}
}

// RFC 7296 section 2.9: "If the type of Traffic Selector proposed is unknown, the responder ignores that Traffic Selector"
func TestAdjacentUnknownTrafficSelectorsRoundTrip(t *testing.T) {
	for _, size := range []int{0, 17, 256} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			pbt.Check(t, func(ht *hegel.T) {
				want := make([]TrafficSelector, 2)
				body := []byte{2, 0, 0, 0}
				for i := range want {
					kind := hegel.Draw(ht, hegel.Filter(hegel.Integers[uint8](0, 255), func(kind uint8) bool {
						return kind != TS_IPV4_ADDR_RANGE && kind != TS_IPV6_ADDR_RANGE && (i == 0 || kind != want[0].Type)
					}))
					body = append(body, kind, drawOctet[uint8](ht))
					body = binary.BigEndian.AppendUint16(body, uint16(4+size))
					body = append(body, hegel.Draw(ht, hegel.Binary(size, size))...)
					want[i] = TrafficSelector{Type: kind}
				}
				got, err := DecodeTS(body)
				if err != nil || !slices.EqualFunc(got, want, sameTrafficSelector) {
					ht.Fatalf("adjacent unknown selectors = %+v, %v, want %+v", got, err, want)
				}
			})
		})
	}
}

// RFC 7296 section 2.9: "the unknown type is not returned in the narrowed set"
func TestResponderIgnoresUnknownTrafficSelectors(t *testing.T) {
	v4, v6 := FullRangeV4().encode(), FullRangeV6().encode()
	unknown := []byte{10, 0xff, 0, 5, 0xa5}
	for name, selectors := range map[string][][]byte{
		"first":   {unknown, v4, v6},
		"between": {v4, unknown, v6},
		"last":    {v4, v6, unknown},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			body := []byte{byte(len(selectors)), 0, 0, 0}
			for _, selector := range selectors {
				body = append(body, selector...)
			}
			h, answered := answerSelectorOffer(t, body, body)
			if findType(answered, PayloadSA) == nil {
				t.Fatalf("IKE_AUTH did not establish a Child SA: %v", answered)
			}
			for _, kind := range []PayloadType{PayloadTSi, PayloadTSr} {
				if ts := findType(answered, kind); ts == nil || !bytes.Equal(ts.Body, fullRangeSelectors()) {
					t.Errorf("answer's selector payload %d = %v, want both full ranges", kind, ts)
				}
			}
			carriedForward(t, h)
		}))
	}
}

// RFC 7296 section 2.9: "If the responder's policy does not allow it to accept any part of the proposed Traffic Selectors, it responds with a TS_UNACCEPTABLE Notify message."
func TestResponderRefusesUnknownOnlyTrafficSelectors(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		_, answered := answerSelectorOffer(t, []byte{1, 0, 0, 0, 10, 0, 0, 5, 0xa5}, []byte{2, 0, 0, 0, 10, 0, 0, 4, 9, 0, 0, 6, 0xa5, 0xa5})
		if findType(answered, PayloadIDr) == nil || findType(answered, PayloadAUTH) == nil || findType(answered, PayloadSA) != nil || notifyIn(t, answered) != N_TS_UNACCEPTABLE {
			t.Fatalf("IKE_AUTH answered unknown-only selectors with %v, want IDr, AUTH and TS_UNACCEPTABLE without a Child SA", answered)
		}
	})(t)
}

func answerSelectorOffer(t *testing.T, tsi, tsr []byte) (*responderHarness, []RawPayload) {
	t.Helper()
	h := newResponderHarness(t, nil)
	mux, err := h.initiator.NewMux(net.IPv4(127, 0, 0, 1), h.remotePort)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mux.Close() })
	held, message1, nr := initHalfOpen(t, mux, nil)
	payloads := ikeAuthPayloads(h.private, held, message1, nr, espProposal([]byte{0, 0, 0, 9}), "testorg/client:2", "testorg/server:1")
	findType(payloads, PayloadTSi).Body = tsi
	findType(payloads, PayloadTSr).Body = tsr
	header := Header{SPIInitiator: held.spiI, SPIResponder: held.spiR, ExchangeType: IKE_AUTH, Flags: FlagInitiator, MessageID: 1}
	request, err := EncryptMessage(held.suite, held.skei, header, nil, payloads)
	if err != nil {
		t.Fatal(err)
	}
	if err := mux.SendIKE(request); err != nil {
		t.Fatal(err)
	}
	answer, answered, _ := responderMessage(t, mux, held)
	if answer.ExchangeType != IKE_AUTH || !answer.IsResponse() {
		t.Fatalf("selector offer drew header %+v, payloads %v", answer, answered)
	}
	return h, answered
}

// A notify reads back with its protocol, SPI, type and data as written. A
// peer acts on the type, and the data carries cookies, NAT detection hashes
// and the group INVALID_KE_PAYLOAD asks for. The edges include the last
// error type and the first status type, where section 3.10.1 splits them.
func TestNotifyRoundTrips(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		protocol := drawOctet(ht, ProtoESP)
		kind := hegel.Draw(ht, withEdges(hegel.Integers[NotifyType](0, math.MaxUint16), 0, 16383, 16384, math.MaxUint16))
		want := Notify{Protocol: protocol, SPI: drawBytes(ht, 16, 4, 8), Type: kind, Data: drawBody(ht)}
		got, err := DecodeNotify(EncodeNotify(want))
		if err != nil {
			ht.Fatalf("DecodeNotify refused %+v: %v", want, err)
		}
		if got.Protocol != want.Protocol || got.Type != want.Type ||
			!bytes.Equal(got.SPI, want.SPI) || !bytes.Equal(got.Data, want.Data) {
			ht.Fatalf("DecodeNotify read %+v back as %+v", want, got)
		}
	})
}

// A KE payload reads back as the group and public value it was built from,
// the two the shared secret is computed over. The edges include the
// public value sizes of X25519, P-256 and P-384.
func TestKERoundTrips(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		group := hegel.Draw(ht, withEdges(hegel.Integers[uint16](0, math.MaxUint16), 0, DH_CURVE25519, math.MaxUint16))
		public := drawBytes(ht, 300, 32, 64, 96)
		gotGroup, gotPublic, err := DecodeKE(EncodeKE(group, public))
		if err != nil {
			ht.Fatalf("DecodeKE refused group %d with %x: %v", group, public, err)
		}
		if gotGroup != group || !bytes.Equal(gotPublic, public) {
			ht.Fatalf("DecodeKE read group %d with %x back as group %d with %x", group, public, gotGroup, gotPublic)
		}
	})
}

// A nonce reads back as itself, since both nonces enter SKEYSEED and the
// signed octets byte for byte. The edges include the shortest and longest
// nonce section 3.9 allows.
func TestNonceRoundTrips(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		nonce := drawBytes(ht, 300, 16, 256)
		if got := DecodeNonce(EncodeNonce(nonce)); !bytes.Equal(got, nonce) {
			ht.Fatalf("DecodeNonce read %x back as %x", nonce, got)
		}
	})
}

// drawName draws a valid DN part, including the 1 and 64 character bounds
func drawName(tc hegel.TestCase) string {
	size := hegel.Draw(tc, withEdges(hegel.Integers(1, 64), 1, 64))
	part := hegel.Draw(tc, hegel.Binary(size, size))
	const alphabet = "azAZ09"
	for i := range part {
		part[i] = alphabet[int(part[i])%len(alphabet)]
	}
	return string(part)
}

// an ID payload reads back as its type and data whatever its RESERVED octets hold, which EncodeID writes as zero
// RFC 7296 section 3.5 has RESERVED "MUST be sent as zero" and "MUST be ignored on receipt"
// an address of any length but its type's is refused, and the lengths either side of it are drawn outright
func TestIDPayloadRoundTrips(t *testing.T) {
	widths := map[IDType]int{ID_IPV4_ADDR: 4, ID_IPV6_ADDR: 16}
	pbt.Check(t, func(ht *hegel.T) {
		idType := drawOctet(ht, ID_IPV4_ADDR, ID_FQDN, ID_RFC822_ADDR, ID_IPV6_ADDR, ID_DER_ASN1_DN, ID_KEY_ID)
		width, address := widths[idType]
		data := drawBody(ht)
		if address {
			size := hegel.Draw(ht, withEdges(hegel.Integers(0, 32), 0, width-1, width, width+1))
			data = hegel.Draw(ht, hegel.Binary(size, size))
		}
		body := EncodeID(idType, data)
		if !bytes.Equal(body[1:4], []byte{0, 0, 0}) {
			ht.Fatalf("EncodeID wrote RESERVED as %x", body[1:4])
		}
		copy(body[1:4], hegel.Draw(ht, withEdges(hegel.Binary(3, 3), []byte{0xff, 0xff, 0xff}, []byte{0, 0, 1})))
		gotType, gotData, err := DecodeID(body)
		switch {
		case address && len(data) != width:
			if err == nil {
				ht.Fatalf("DecodeID took %d octets as the address of an ID of type %d", len(data), idType)
			}
		case err != nil:
			ht.Fatalf("DecodeID refused type %d with %x under RESERVED %x: %v", idType, data, body[1:4], err)
		case gotType != idType || !bytes.Equal(gotData, data):
			ht.Fatalf("DecodeID read type %d with %x under RESERVED %x back as type %d with %x", idType, data, body[1:4], gotType, gotData)
		}
	})
}

// A Delete payload reads back as the protocol and SPIs it was built from: an
// IKE delete with none, and a Child SA delete with any number of four octet
// SPIs, none among them. A delete that read back short would leave a Child SA
// installed that the peer has torn down.
func TestDeleteRoundTrips(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		protocol := hegel.Draw(ht, hegel.SampledFrom([]ProtocolID{ProtoIKE, ProtoAH, ProtoESP}))
		want := Delete{Protocol: protocol}
		if protocol != ProtoIKE {
			count := hegel.Draw(ht, withEdges(hegel.Integers(0, 8), 0, 1, 8))
			for range count {
				want.SPIs = append(want.SPIs, hegel.Draw(ht, hegel.Binary(4, 4)))
			}
		}
		got, err := DecodeDelete(EncodeDelete(want))
		if err != nil {
			ht.Fatalf("DecodeDelete refused %+v: %v", want, err)
		}
		if got.Protocol != want.Protocol || !slices.EqualFunc(got.SPIs, want.SPIs, bytes.Equal) {
			ht.Fatalf("DecodeDelete read %+v back as %+v", want, got)
		}
	})
}

// An AUTH payload this end builds verifies under the matching public key, for
// any key and any signed octets: the method, the Ed25519 AlgorithmIdentifier
// and the signature all read back as they were written.
func TestAuthVerifiesWhatItSigned(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		seed := hegel.Draw(ht, hegel.Binary(ed25519.SeedSize, ed25519.SeedSize))
		private := ed25519.NewKeyFromSeed(seed)
		signed := drawBytes(ht, 600)
		body := BuildAuth(private, signed)
		if err := VerifyAuth(private.Public().(ed25519.PublicKey), signed, body); err != nil {
			ht.Fatalf("VerifyAuth refused %x over %x: %v", body, signed, err)
		}
	})
}

// skSuite is one AEAD suite an IKE SA can negotiate, as SASuite spells it.
type skSuite struct {
	id, bits uint16
}

// skSuites is every suite aeadParams takes, ChaCha20-Poly1305 under both key
// lengths it may be named with.
var skSuites = []skSuite{
	{ENCR_AES_GCM_16, 128}, {ENCR_AES_GCM_16, 192}, {ENCR_AES_GCM_16, 256},
	{ENCR_CHACHA20_POLY1305, 0}, {ENCR_CHACHA20_POLY1305, 256},
}

// An encrypted message reads back as what it was built from: the header, the
// cleartext payloads ahead of SK, and, once SK decrypts under the same key,
// the payloads inside it, for every suite, any key and IV, and any payloads SK
// can carry. Everything after IKE_SA_INIT travels this way.
func TestSKRoundTrips(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		drawn := hegel.Draw(ht, hegel.SampledFrom(skSuites))
		suite := SASuite{EncrID: drawn.id, EncrKeyBits: drawn.bits}
		params, err := aeadParams(suite.EncrID, suite.EncrKeyBits)
		if err != nil {
			ht.Fatal(err)
		}
		key := hegel.Draw(ht, hegel.Binary(params.KeyLen+params.SaltLen, params.KeyLen+params.SaltLen))
		iv := hegel.Draw(ht, hegel.Binary(params.IVLen, params.IVLen))
		header := drawHeader(ht)
		cleartext := drawPayloads(ht, chainTypes, 2)
		inner := drawPayloads(ht, chainTypes, 4)

		raw, err := encryptMessageIV(suite, key, header, cleartext, inner, iv)
		if err != nil {
			ht.Fatalf("encryptMessageIV refused %+v: %v", suite, err)
		}
		m, err := DecodeMessage(raw)
		if err != nil {
			ht.Fatalf("DecodeMessage refused the encrypted message %x: %v", raw, err)
		}
		want := header
		want.Flags &= FlagInitiator | FlagVersion | FlagResponse
		want.NextPayload, want.Length = PayloadSK, uint32(len(raw))
		if len(cleartext) > 0 {
			want.NextPayload = cleartext[0].Type
		}
		if m.Header != want {
			ht.Fatalf("DecodeMessage read the header back as %+v, want %+v", m.Header, want)
		}
		if len(m.Payloads) == 0 || m.Payloads[len(m.Payloads)-1].Type != PayloadSK ||
			!samePayloads(m.Payloads[:len(m.Payloads)-1], cleartext) {
			ht.Fatalf("DecodeMessage read the outer payloads back as %+v, want %+v and then SK", m.Payloads, cleartext)
		}
		got, err := DecryptMessage(suite, key, raw, m)
		if err != nil {
			ht.Fatalf("DecryptMessage refused what was encrypted under the same key: %v", err)
		}
		if !samePayloads(got, inner) {
			ht.Fatalf("DecryptMessage read %+v back as %+v", inner, got)
		}
	})
}

// returns runs decode on b and says what went wrong, if anything did: what
// decode reported, or the panic it raised.
func returns(decode func([]byte) string, b []byte) (problem string) {
	defer func() {
		if r := recover(); r != nil {
			problem = fmt.Sprintf("panicked: %v", r)
		}
	}()
	return decode(b)
}

// withLength is b with the header's length field set to the size of b, when
// b is long enough to have one, so DecodeMessage goes on to the payloads.
func withLength(b []byte) []byte {
	if len(b) < HeaderLen {
		return b
	}
	b = slices.Clone(b)
	binary.BigEndian.PutUint32(b[24:28], uint32(len(b)))
	return b
}

// encodingKinds are the encodings encodingOf writes: one for each payload this
// package decodes, the offers, answer and selectors it sends itself, which the
// selection behind the SA and TS decoders reads, an answer whose SPI is too
// short, and encodings with one length field misstated. Every case draws one
// of each, so no kind depends on the sample reaching it.
var encodingKinds = []string{
	"message", "chain", "SA", "IKE offer", "ESP offer", "ESP answer", "short ESP SPI",
	"misstated SPI Size", "misstated proposal length", "misstated transform length",
	"TS", "full range selectors", "notify", "delete", "KE", "identity", "alias ID", "AUTH",
	"misstated AUTH algorithm length", "fragment", "misstated SKF length",
}

// misstate draws a value to write into a length field: one of edges, the
// values where a bound check that is off by one would let a wrong length
// through, or anything from 0 to largest. Each edge is clamped into the field.
// A length field is one byte or two among many, so damage seldom reaches the
// one that matters, and seldom with exactly the wrong value.
func misstate(tc hegel.TestCase, largest int, edges ...int) int {
	generators := []hegel.Generator[int]{hegel.Integers(0, largest)}
	for _, edge := range edges {
		generators = append(generators, hegel.Just(min(max(edge, 0), largest)))
	}
	return hegel.Draw(tc, hegel.OneOf(generators...))
}

func encodedFragment(tc hegel.TestCase, body []byte) []byte {
	return (&Message{Header: drawHeader(tc), Payloads: []RawPayload{{Type: PayloadSKF, Body: body}}}).Encode()
}

// encodingOf draws an encoding of the given kind as this package writes it.
func encodingOf(tc hegel.TestCase, kind string) []byte {
	var b []byte
	switch kind {
	case "message":
		m := Message{Header: drawHeader(tc), Payloads: drawPayloads(tc, chainTypes, 4)}
		endsInSK := hegel.Draw(tc, hegel.Booleans())
		if endsInSK {
			// either side of a whole IV, and of an IV with its ICV
			m.Payloads = append(m.Payloads, RawPayload{Type: PayloadSK, Body: drawBytes(tc, 64, 7, 8, 23, 24)})
		}
		b = m.Encode()
	case "fragment", "misstated SKF length":
		b = encodedFragment(tc, drawBytes(tc, 64, 0, 1, 2, 3, 4, 27, 28))
		if kind == "misstated SKF length" {
			binary.BigEndian.PutUint16(b[HeaderLen+2:HeaderLen+4],
				uint16(misstate(tc, 0xffff, 0, 3, 4, 5, 6, 7, 8, len(b)-HeaderLen, len(b)-HeaderLen+1)))
		}
	case "chain":
		b = encodePayloadChain(drawPayloads(tc, innerTypes, 4))
	case "SA":
		b = EncodeSA(drawProposals(tc))
	case "IKE offer":
		b = EncodeSA([]Proposal{ikeProposal()})
	case "ESP offer":
		b = EncodeSA([]Proposal{espProposal(hegel.Draw(tc, hegel.Binary(4, 4)))})
	case "ESP answer":
		answer := espProposal(hegel.Draw(tc, hegel.Binary(4, 4)))
		answer.Transforms = []Transform{answer.Transforms[0], {Type: TransESN, ID: ESN_NO}}
		b = EncodeSA([]Proposal{answer})
	case "short ESP SPI":
		// an answer of the right shape whose SPI is shorter than four octets,
		// which the Child SA selection has to refuse before it reads one
		answer := espProposal(drawBytes(tc, 3))
		answer.Transforms = []Transform{answer.Transforms[0], {Type: TransESN, ID: ESN_NO}}
		b = EncodeSA([]Proposal{answer})
	case "misstated SPI Size":
		// either side of the SPI the proposal carries, and the rest of the
		// proposal and one past it
		b = EncodeSA([]Proposal{drawProposal(tc)})
		spi, rest := int(b[6]), len(b)-8
		b[6] = byte(misstate(tc, 0xff, spi-1, spi+1, rest, rest+1))
	case "misstated proposal length":
		// the shortest proposal there is and one under it, and either side of
		// this one's length, which is all the bytes there are
		b = EncodeSA([]Proposal{drawProposal(tc)})
		length := int(binary.BigEndian.Uint16(b[2:4]))
		binary.BigEndian.PutUint16(b[2:4], uint16(misstate(tc, 0xffff, 7, 8, length-1, length+1)))
	case "misstated transform length":
		// the first transform's, at the shortest transform there is and one
		// under it, either side of its own length, and the bytes left in the
		// proposal from where it starts and one past them
		p := drawProposal(tc)
		p.Transforms = append(p.Transforms, drawTransform(tc))
		b = EncodeSA([]Proposal{p})
		at := 8 + len(p.SPI)
		length, rest := int(binary.BigEndian.Uint16(b[at+2:at+4])), len(b)-at
		binary.BigEndian.PutUint16(b[at+2:at+4], uint16(misstate(tc, 0xffff, 7, 8, length-1, length+1, rest, rest+1)))
	case "full range selectors":
		b = fullRangeSelectors()
	case "TS":
		count := hegel.Draw(tc, withEdges(hegel.Integers(0, 3), 0, 3))
		selectors := make([]TrafficSelector, count)
		for i := range selectors {
			selectors[i] = drawSelector(tc)
		}
		b = EncodeTS(selectors)
	case "notify":
		kind := hegel.Draw(tc, withEdges(hegel.Integers[NotifyType](0, math.MaxUint16), 0, math.MaxUint16))
		b = EncodeNotify(Notify{SPI: drawBytes(tc, 8, 4), Type: kind, Data: drawBytes(tc, 64)})
	case "delete":
		protocol := hegel.Draw(tc, hegel.SampledFrom([]ProtocolID{ProtoIKE, ProtoAH, ProtoESP}))
		d := Delete{Protocol: protocol}
		if protocol != ProtoIKE {
			count := hegel.Draw(tc, withEdges(hegel.Integers(0, 4), 0, 4))
			for range count {
				d.SPIs = append(d.SPIs, hegel.Draw(tc, hegel.Binary(4, 4)))
			}
		}
		b = EncodeDelete(d)
	case "KE":
		group := hegel.Draw(tc, withEdges(hegel.Integers[uint16](0, math.MaxUint16), 0, math.MaxUint16))
		b = EncodeKE(group, drawBytes(tc, 96, 32, 64))
	case "identity":
		id, err := identity.From(drawName(tc), drawName(tc), drawName(tc))
		if err == nil {
			b, err = encodeID(id)
		}
		if err != nil {
			panic(err)
		}
	case "alias ID":
		idType := hegel.Draw(tc, hegel.SampledFrom([]IDType{ID_IPV4_ADDR, ID_IPV6_ADDR, ID_FQDN, ID_RFC822_ADDR, ID_KEY_ID}))
		data := drawBytes(tc, 64, 1)
		switch idType {
		case ID_IPV4_ADDR:
			data = hegel.Draw(tc, hegel.Binary(4, 4))
		case ID_IPV6_ADDR:
			data = hegel.Draw(tc, hegel.Binary(16, 16))
		}
		b = EncodeID(idType, data)
	case "misstated AUTH algorithm length":
		// either side of the AlgorithmIdentifier's own length, and the bytes
		// after the length octet and one past them
		seed := hegel.Draw(tc, hegel.Binary(ed25519.SeedSize, ed25519.SeedSize))
		b = BuildAuth(ed25519.NewKeyFromSeed(seed), drawBytes(tc, 64))
		length, rest := int(b[4]), len(b)-5
		b[4] = byte(misstate(tc, 0xff, length-1, length+1, rest, rest+1))
	default:
		seed := hegel.Draw(tc, hegel.Binary(ed25519.SeedSize, ed25519.SeedSize))
		b = BuildAuth(ed25519.NewKeyFromSeed(seed), drawBytes(tc, 64))
	}
	return b
}

// damages lists what damage may do to an encoding: overwrite one byte, move one
// byte up or down by one, which is an off by one in whatever field it lands
// in, cut the end off, or add bytes after it.
var damages = []string{"overwrite", "nudge", "cut", "extend"}

// damage changes a copy of b up to three times. Random bytes stop at the first
// length field they get wrong, and a datagram that is almost right reaches the
// checks behind it. The edges are the first and last byte for an overwrite or
// a nudge, and for a cut, everything, the last byte, or nothing.
func damage(tc hegel.TestCase, b []byte) []byte {
	b = slices.Clone(b)
	count := hegel.Draw(tc, withEdges(hegel.Integers(0, 3), 0, 1, 3))
	for range count {
		change := hegel.Draw(tc, hegel.SampledFrom(damages))
		switch {
		case change == "overwrite" && len(b) > 0:
			at := hegel.Draw(tc, withEdges(hegel.Integers(0, len(b)-1), 0, len(b)-1))
			b[at] = drawOctet[byte](tc)
		case change == "nudge" && len(b) > 0:
			at := hegel.Draw(tc, withEdges(hegel.Integers(0, len(b)-1), 0, len(b)-1))
			b[at] += hegel.Draw(tc, hegel.SampledFrom([]byte{1, 0xff}))
		case change == "cut" && len(b) > 0:
			b = b[:hegel.Draw(tc, withEdges(hegel.Integers(0, len(b)), 0, len(b)-1, len(b)))]
		default:
			b = append(b, drawBytes(tc, 16, 1)...)
		}
	}
	return b
}

// every decoder this package runs on bytes a peer sent returns, with an error or with a value
// and none of them panics
// they are the header, the message and its payload chain, the chain inside SK, SA proposals and their transforms with the selections reading them, traffic selectors, notify, delete, KE, nonce, identity and AUTH
// a panic on a datagram would take the node down from anywhere on the network
// each case tries arbitrary bytes up to 4096 long, with the lengths either side of a whole header among their edges
// and it tries an encoding of each payload with a few bytes damaged
// it tries both again as a message with its length field set to its size
// that hands the payload walker chains its length check would refuse
// it tries every cut of each encoding and the encoding whole
// every length field is a place where a datagram cut short can make a decoder read past the end
// some encodings misstate one length field on purpose, at the values where a bound check off by one would let it through
func TestDecodersReturnOnArbitraryBytes(t *testing.T) {
	signer := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	public := signer.Public().(ed25519.PublicKey)
	gateway := identity.MustParse("acme/gw:1")
	aliases := Aliases{Remote: RemoteAliases{
		IP:    map[string]identity.Identity{"192.0.2.10": gateway, "2001:db8::10": gateway},
		FQDN:  map[string]identity.Identity{"gw.acme.example": gateway},
		Email: map[string]identity.Identity{"ops@acme.example": gateway},
		KeyID: map[string]identity.Identity{"0a1b2c3d": gateway},
	}}
	presented := EncodeID(ID_FQDN, []byte("laptop.example.net"))
	pbt.Check(t, func(ht *hegel.T) {
		arbitrary := drawBytes(ht, 4096, HeaderLen-1, HeaderLen, HeaderLen+genericPayloadHeaderLen)
		first := drawOctet(ht, PayloadSK)
		// input is a byte string and the kind of encoding it was cut from
		// the kind picks the decoders it goes to
		// no kind sends it to every decoder
		type input struct {
			bytes []byte
			kind  string
		}
		inputs := []input{{arbitrary, ""}, {withLength(arbitrary), ""}}
		for _, kind := range encodingKinds {
			valid := encodingOf(ht, kind)
			damaged := damage(ht, valid)
			inputs = append(inputs, input{damaged, ""}, input{withLength(damaged), ""})
			for n := 0; n <= len(valid); n++ {
				inputs = append(inputs, input{valid[:n], kind})
			}
		}

		// reads names the encodings whose cuts a decoder is given
		// arbitrary and damaged bytes go to every decoder
		messages := []string{"message", "fragment", "misstated SKF length"}
		sa := []string{"SA", "IKE offer", "ESP offer", "ESP answer", "short ESP SPI",
			"misstated SPI Size", "misstated proposal length", "misstated transform length"}
		selectors := []string{"TS", "full range selectors"}
		ids := []string{"identity", "alias ID"}
		decoders := []struct {
			name   string
			reads  []string
			decode func([]byte) string
		}{
			{"decodeHeader", messages, func(b []byte) string {
				if h, err := decodeHeader(b); err == nil && h == nil {
					return "returned neither a header nor an error"
				}
				return ""
			}},
			{"DecodeMessage", messages, func(b []byte) string {
				m, err := DecodeMessage(b)
				if err == nil && m == nil {
					return "returned neither a message nor an error"
				}
				if err == nil {
					return readEncryptedPayload(b, m)
				}
				return ""
			}},
			{"decodePayloadChain", []string{"chain"}, func(b []byte) string { _, _ = decodePayloadChain(first, b); return "" }},
			{"decodeMessagePlaintext", []string{"chain"}, func(b []byte) string { _, _ = decodeMessagePlaintext(first, b); return "" }},
			{"DecodeSA", sa, func(b []byte) string { _, _ = DecodeSA(b); return "" }},
			{"decodeProposal", sa, func(b []byte) string { _, _, _, _ = decodeProposal(b); return "" }},
			{"decodeTransform", sa, func(b []byte) string { _, _, _, _ = decodeTransform(b); return "" }},
			{"selectIKEProposal", sa, func(b []byte) string { _, _, _ = selectIKEProposal(b, DH_CURVE25519, Suites{}, false); return "" }},
			{"decodeChildProposal", sa, func(b []byte) string {
				_, _, _, _ = decodeChildProposal(b, espProposal(nil).Transforms)
				return ""
			}},
			{"selectChildRequestProposal", sa, func(b []byte) string {
				_, _ = selectChildRequestProposal(b, Suites{}.espCiphers(), Suites{}.kexEntries(), DH_CURVE25519)
				return ""
			}},
			{"DecodeTS", selectors, func(b []byte) string { _, _ = DecodeTS(b); return "" }},
			{"isFullRangeSelectors", selectors, func(b []byte) string { _ = isFullRangeSelectors(b); return "" }},
			{"DecodeNotify", []string{"notify"}, func(b []byte) string { _, _ = DecodeNotify(b); return "" }},
			{"DecodeDelete", []string{"delete"}, func(b []byte) string { _, _ = DecodeDelete(b); return "" }},
			{"DecodeKE", []string{"KE"}, func(b []byte) string { _, _, _ = DecodeKE(b); return "" }},
			{"DecodeNonce", nil, func(b []byte) string { _ = DecodeNonce(b); return "" }},
			{"DecodeID", ids, func(b []byte) string { _, _, _ = DecodeID(b); return "" }},
			{"resolve", ids, func(b []byte) string { _, _ = aliases.resolve(b); return "" }},
			{"sameID", ids, func(b []byte) string { _ = sameID(b, presented); return "" }},
			{"VerifyAuth", []string{"AUTH", "misstated AUTH algorithm length"}, func(b []byte) string {
				_ = VerifyAuth(public, nil, b)
				return ""
			}},
		}

		// the decoders run on a goroutine of their own
		// it marks each call before making it
		// and this goroutine watches the mark
		var at atomic.Int64
		at.Store(-1)
		done := make(chan string, 1)
		go func() {
			for i, in := range inputs {
				// a read past the end has to panic here rather than reach spare capacity behind a cut, an append or a truncation
				b := slices.Clip(in.bytes)
				if slices.Contains(messages, in.kind) && len(b) >= HeaderLen {
					// a cut message that kept its length field would be refused unread
					// so the field follows the cut
					binary.BigEndian.PutUint32(b[24:28], uint32(len(b)))
				}
				for d, decoder := range decoders {
					if in.kind != "" && !slices.Contains(decoder.reads, in.kind) {
						continue
					}
					at.Store(int64(i*len(decoders) + d))
					if problem := returns(decoder.decode, b); problem != "" {
						done <- fmt.Sprintf("%s on %x: %s", decoder.name, b, problem)
						return
					}
				}
			}
			done <- ""
		}()
		watch := time.NewTicker(decoderWatchInterval)
		defer watch.Stop()
		mark, since := at.Load(), time.Now()
		for {
			select {
			case problem := <-done:
				if problem != "" {
					ht.Fatalf("%s", problem)
				}
				return
			case <-watch.C:
				if now := at.Load(); now != mark {
					mark, since = now, time.Now()
				} else if mark >= 0 && time.Since(since) > decoderStallTimeout {
					// a stalled decoder ends the run, the way go test's own timeout does
					// the panic names the decoder and the input
					// failing the case for hegel to shrink would leave one stuck goroutine running per case it tried
					// and a decoder that allocates as it loops would fill memory within seconds
					in, decoder := inputs[mark/int64(len(decoders))], decoders[mark%int64(len(decoders))]
					hung := fmt.Sprintf("%s: %s on %x did not return within %v", t.Name(), decoder.name, slices.Clip(in.bytes), decoderStallTimeout)
					go func() { panic(hung) }()
					select {}
				}
			}
		}
	})
}

// RFC 7383 section 2.6: "If any of these tests fail, the message MUST be silently discarded."
func TestShortEncryptedFragmentsAreDiscarded(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		for size := range 4 {
			raw := encodedFragment(ht, hegel.Draw(ht, hegel.Binary(size, size)))
			m, err := DecodeMessage(raw)
			if err != nil {
				ht.Fatal(err)
			}
			if problem := readEncryptedPayload(raw, m); problem != "" {
				ht.Fatal(problem)
			}
		}
	})
}

func readEncryptedPayload(raw []byte, m *Message) string {
	if len(m.Payloads) == 0 {
		return ""
	}
	last := m.Payloads[len(m.Payloads)-1]
	if last.Type != PayloadSK && last.Type != PayloadSKF {
		return ""
	}
	suite := SASuite{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 128}
	var key [16 + 4]byte
	_, _, decryptErr := decryptMessagePlaintext(suite, key[:], raw, m)
	if last.Type != PayloadSKF {
		return ""
	}
	number, total := fragmentNumbers(m)
	s := Session{fragments: true}
	repeated := s.repeats(suite, key[:], raw, m, 0)
	var q reassembly
	opened, err := q.take(suite, key[:], raw, m, time.Time{})
	if len(last.Body) < 4 && (number != 0 || total != 0 || repeated || decryptErr == nil || opened != nil || err != nil || q.chunks != nil || q.held != 0) {
		return fmt.Sprintf("short fragment was not silently discarded: numbers %d/%d, repeated %v, decrypt %v, opened %+v, error %v, queue %+v", number, total, repeated, decryptErr, opened, err, q)
	}
	return ""
}

func TestLastTransformCannotPromiseAnother(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		p := drawProposal(ht)
		last := drawTransform(ht)
		p.Transforms = append(p.Transforms, last)
		body := EncodeSA([]Proposal{p})
		if _, err := DecodeSA(body); err != nil {
			ht.Fatal(err)
		}
		body[len(body)-len(last.encode(true))] = 3
		if _, err := DecodeSA(body); err == nil {
			ht.Fatalf("accepted final transform marked more: %x", body)
		}
	})
}

func TestLastProposalCannotPromiseAnother(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		props := drawProposals(ht)
		last := drawProposal(ht)
		body := EncodeSA(append(props, last))
		if _, err := DecodeSA(body); err != nil {
			ht.Fatal(err)
		}
		body[len(body)-len(last.encode(true))] = 2
		if _, err := DecodeSA(body); err == nil {
			ht.Fatalf("accepted final proposal marked more: %x", body)
		}
	})
}

func TestZeroKeyLengthSkipsOnlyItsTransform(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		bits := hegel.Draw(ht, hegel.SampledFrom([]uint16{128, 192, 256}))
		good := Transform{Type: TransEncr, ID: ENCR_AES_GCM_16, KeyLengthBits: bits}
		for _, id := range []uint16{ENCR_AES_GCM_16, ENCR_CHACHA20_POLY1305} {
			first := Transform{Type: TransEncr, ID: id, KeyLengthBits: 256}
			p := Proposal{Number: 1, Protocol: ProtoESP, SPI: []byte{0, 0, 0, 1},
				Transforms: []Transform{first, good, {Type: TransESN, ID: ESN_NO}}}
			body := EncodeSA([]Proposal{p})
			if _, err := DecodeSA(body); err != nil {
				ht.Fatal(err)
			}
			binary.BigEndian.PutUint16(body[22:24], 0)
			props, err := DecodeSA(body)
			if err != nil || len(props) != 1 {
				ht.Fatalf("zero key length refused its proposal: %+v, %v", props, err)
			}
			bad := props[0].Transforms[0]
			if !bad.UnsupportedAttributes || bad.KeyLengthBits != 0 || !slices.Equal(props[0].Transforms[1:], p.Transforms[1:]) {
				ht.Fatalf("zero key length did not invalidate only its transform: %+v", props[0].Transforms)
			}
			if _, err := canonicalEncryptionTransform(bad); err == nil {
				ht.Fatal("zero key length accepted for encryption")
			}
			if id == ENCR_CHACHA20_POLY1305 {
				first.KeyLengthBits = 0
			}
			chosen, err := selectChildRequestProposal(body, []Transform{first, good}, nil, 0)
			if err != nil || chosen.encryption != good {
				ht.Fatalf("supported alternative = %+v, %v, want %+v", chosen.encryption, err, good)
			}
		}
	})
}

func TestKnownSelectorRejectsOddLength(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		selector := drawSelector(ht)
		body := EncodeTS([]TrafficSelector{selector})
		if _, err := DecodeTS(body); err != nil {
			ht.Fatal(err)
		}
		body = append(body, drawOctet[uint8](ht))
		binary.BigEndian.PutUint16(body[6:8], uint16(len(body)-4))
		if _, err := DecodeTS(body); err == nil {
			ht.Fatalf("accepted odd selector length within buffer: %x", body)
		}
	})
}
