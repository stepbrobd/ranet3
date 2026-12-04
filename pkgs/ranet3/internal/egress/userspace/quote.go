// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package userspace

import (
	"encoding/binary"
	"net/netip"

	"ranet3.com/pkgs/ranet3/internal/packet"
)

// The reasons an ICMP message the host handed the exit is dropped
const (
	// reasonNotOurs is an ICMP message the exit hands no flow of its own. On
	// Linux, where each destination's socket queues its own errors, it is an
	// error about a UDP destination the exit wrote nothing to, queued on its
	// socket. On macOS, whose ICMP socket reads every message the host takes,
	// it is an error about a UDP destination the exit wrote nothing to,
	// another program's echo reply, a message of a type the exit relays none
	// of or that quotes no UDP or TCP header whole, an error about none of the
	// exit's sockets, and an error about a TCP connection of the exit's past
	// its dial.
	reasonNotOurs = "icmp not ours"
	// reasonQuotedLength is an error about a UDP destination's datagram
	// whose quoted UDP length is shorter or longer than every datagram the
	// exit wrote to the destination's socket, sent or refused
	reasonQuotedLength = "quoted length"
)

// quotedError is an ICMP error as an ICMP socket of the host reads it: the
// error, and the protocol, the source and the destination of the datagram it
// quotes, a TCP segment's sequence or a UDP datagram's length, and the quoted
// transport payload past the first eight bytes
type quotedError struct {
	icmpError
	protocol byte
	from, to netip.AddrPort
	length   uint16
	syn      uint32
	synKnown bool
	prefix   []byte
}

func (q quotedError) quotesSYN(local netip.AddrPort, sequence uint32) bool {
	return q.protocol == 6 && q.synKnown && q.from == local && q.syn == sequence
}

// readQuotedError reads message, one ICMP or ICMPv6 message from offender as
// an ICMP socket of family ipv6 or IPv4 hands it past any IP header of its
// own, and reports why it is no error the exit relays: an IPv4 destination
// unreachable, time exceeded or parameter problem, or an ICMPv6 one of types 1
// to 4, quoting a UDP or TCP datagram's addresses and ports whole, "" for one.
//
// It uses the quoted IPv4 total length only for the legacy too-big plateau:
// XNU hands it in host byte order. It checks the quoted IPv4 header checksum
// with that field written back in network order (RFC 5508
// REQ-3 (a)), the one field XNU turns. A too big carries its next-hop MTU,
// or the RFC 1191 section 5 plateau below the quoted IPv4 packet length where
// an older router sent zero. Where an RFC 4884 extension follows the quote, the
// quote ends where the message's length attribute says (original).
func readQuotedError(message []byte, ipv6 bool, offender netip.Addr, _ func(netip.Addr) int) (quotedError, string) {
	var q quotedError
	if len(message) < 8 {
		return q, reasonNotOurs
	}
	q.offender, q.kind, q.code = offender, message[0], message[1]
	quote := message[8:]
	if n := original(message, ipv6); n > 0 {
		quote = quote[:n]
	}
	if ipv6 {
		if q.kind < 1 || q.kind > 4 || len(quote) < 40 || quote[0]>>4 != 6 {
			return q, reasonNotOurs
		}
		at, protocol, _, ok := icmp6At(quote)
		if !ok || len(quote) < at+8 {
			return q, reasonNotOurs
		}
		q.protocol = protocol
		q.from = netip.AddrPortFrom(netip.AddrFrom16([16]byte(quote[8:24])), binary.BigEndian.Uint16(quote[at:]))
		q.to = netip.AddrPortFrom(netip.AddrFrom16([16]byte(quote[24:40])), binary.BigEndian.Uint16(quote[at+2:]))
		if q.protocol == 6 {
			q.syn, q.synKnown = binary.BigEndian.Uint32(quote[at+4:]), true
		} else {
			q.length = binary.BigEndian.Uint16(quote[at+4:])
		}
		q.prefix = quote[at+8:]
		if q.kind == 2 || q.kind == 4 {
			q.info = binary.BigEndian.Uint32(message[4:8])
		}
	} else {
		if (q.kind != 3 && q.kind != 11 && q.kind != 12) || len(quote) < 20 || quote[0]>>4 != 4 {
			return q, reasonNotOurs
		}
		header := int(quote[0]&0x0f) * 4
		if header < 20 || len(quote) < header+8 || binary.BigEndian.Uint16(quote[6:8])&0x1fff != 0 {
			return q, reasonNotOurs
		}
		var written [60]byte
		copy(written[:], quote[:header])
		binary.BigEndian.PutUint16(written[2:4], binary.NativeEndian.Uint16(quote[2:4]))
		if packet.Sum(0, written[:header]) != 0xffff {
			return q, reasonQuotedChecksum
		}
		q.protocol = quote[9]
		q.from = netip.AddrPortFrom(netip.AddrFrom4([4]byte(quote[12:16])), binary.BigEndian.Uint16(quote[header:]))
		q.to = netip.AddrPortFrom(netip.AddrFrom4([4]byte(quote[16:20])), binary.BigEndian.Uint16(quote[header+2:]))
		if q.protocol == 6 {
			q.syn, q.synKnown = binary.BigEndian.Uint32(quote[header+4:]), true
		} else {
			q.length = binary.BigEndian.Uint16(quote[header+4:])
		}
		q.prefix = quote[header+8:]
		switch {
		case q.kind == 3 && q.code == 4:
			q.info = uint32(binary.BigEndian.Uint16(message[6:8]))
			if q.info == 0 {
				length := int(binary.NativeEndian.Uint16(quote[2:4]))
				for _, plateau := range [...]int{65535, 32000, 17914, 8166, 4352, 2002, 1492, 1006, 508, 296, 68} {
					if plateau < length {
						q.info = uint32(plateau)
						break
					}
				}
			}
		case q.kind == 12:
			q.info = uint32(message[4])
		}
	}
	if q.protocol != 6 && q.protocol != 17 {
		return q, reasonNotOurs
	}
	return q, ""
}

// original is the length of message's original datagram field where an RFC
// 4884 extension follows it, 0 where none does: the length attribute of an
// IPv4 destination unreachable, time exceeded or parameter problem in 32-bit
// words, or of an ICMPv6 destination unreachable or time exceeded in 64-bit
// words (RFC 4884 sections 4.1 and 4.2), where it holds at least the 128
// octets an extension pads the field to and the message holds it, as Linux's
// ip_icmp_error_rfc4884 reads it
func original(message []byte, ipv6 bool) int {
	n := 0
	switch {
	case !ipv6 && (message[0] == 3 || message[0] == 11 || message[0] == 12):
		n = 4 * int(message[5])
	case ipv6 && (message[0] == 1 || message[0] == 3):
		n = 8 * int(message[4])
	}
	if n < 128 || 8+n > len(message) {
		return 0
	}
	return n
}

// relayQuoted relays q, an error about a UDP datagram, to the leaf of the
// mapping that holds the quoted source and a destination toward the quoted
// destination (relay), and reports whether q quotes such a destination of
// the exit's, whatever the exit wrote to its socket, sent or refused. An
// error quoting a port from an address no mapping holds it on is about
// another program's socket. One whose quoted UDP length is shorter or longer
// than every datagram the exit wrote to the destination's socket, sent or
// refused, is about none of them, and is dropped and counted. So the UDP
// length of a quote relay builds lies within the shortest and the longest
// written, though no written datagram need have carried it, and its IP
// length never wraps.
func (u *udpRelay) relayQuoted(q quotedError) bool {
	if q.protocol != 17 {
		return false
	}
	u.mu.RLock()
	defer u.mu.RUnlock()
	m := u.ports[q.from]
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.closed {
		return false
	}
	dst := m.destinations[q.to]
	if dst == nil {
		return false
	}
	dst.mu.Lock()
	defer dst.mu.Unlock()
	if dst.ipLen != 0 && (q.length < dst.shortest || q.length > dst.longest) {
		u.x.counts.drop(reasonQuotedLength)
		return true
	}
	u.relay(dst, q.icmpError, q.length, q.prefix, false)
	return true
}
