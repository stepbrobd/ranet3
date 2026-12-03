// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"sync"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/packet"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

// the two ends of the packets below, by family, the source being the one steering claims
var (
	tooBigSource      = map[int]netip.Addr{4: segAddr("10.1.0.1"), 6: segAddr("3fff:a::1")}
	tooBigDestination = map[int]netip.Addr{4: segAddr("10.2.0.9"), 6: segAddr("3fff:b::9")}
)

// steerBothFrom sends both families' sources above through segments waypoints, nil for none
func steerBothFrom(tb testing.TB, segments int) *srv6.SteerTable {
	tb.Helper()
	if segments == 0 {
		return nil
	}
	via := make([]schema.Addr, segments)
	for i := range via {
		via[i] = schema.AddrFrom(netip.AddrFrom16([16]byte{0x3f, 0xff, 0, 1, 15: byte(i + 1)}))
	}
	table, err := srv6.NewSteerTable([]srv6.Steer{
		{From: schema.PrefixFrom(netip.PrefixFrom(tooBigSource[4], 32)), Via: via},
		{From: schema.PrefixFrom(netip.PrefixFrom(tooBigSource[6], 128)), Via: via},
	}, schema.MustAddr("3fff:b:0:100::1"))
	if err != nil {
		tb.Fatal(err)
	}
	return table
}

// udpPacket is a UDP packet of size bytes from source to destination, with DF when df is set on IPv4
// its payload counts up in bytes, and a byte out of place reads as another
func udpPacket(source, destination netip.Addr, size int, df bool) []byte {
	raw := make([]byte, size)
	header := 40
	if source.Is4() {
		header = 20
		raw[0] = 0x45
		binary.BigEndian.PutUint16(raw[2:], uint16(size))
		binary.BigEndian.PutUint16(raw[4:], 0x7e57)
		if df {
			raw[6] = 0x40
		}
		raw[8], raw[9] = 64, 17
		copy(raw[12:], source.AsSlice())
		copy(raw[16:], destination.AsSlice())
		binary.BigEndian.PutUint16(raw[10:], ^uint16(packet.Sum(0, raw[:header])))
	} else {
		raw[0] = 0x60
		binary.BigEndian.PutUint16(raw[4:], uint16(size-header))
		raw[6], raw[7] = 17, 64
		copy(raw[8:], source.AsSlice())
		copy(raw[24:], destination.AsSlice())
	}
	binary.BigEndian.PutUint16(raw[header:], 4000)
	binary.BigEndian.PutUint16(raw[header+2:], 5000)
	binary.BigEndian.PutUint16(raw[header+4:], uint16(size-header))
	for i := header + 8; i < size; i++ {
		raw[i] = byte(i)
	}
	return raw
}

// withOptions is raw, an IPv4 packet, with options after its fixed header, its header length, total length and checksum following them
func withOptions(raw, options []byte) []byte {
	out := slices.Concat(raw[:20], options, raw[20:])
	headerLen := 20 + len(options)
	out[0] = 4<<4 | byte(headerLen/4)
	binary.BigEndian.PutUint16(out[2:], uint16(len(out)))
	binary.BigEndian.PutUint16(out[10:], 0)
	binary.BigEndian.PutUint16(out[10:], ^uint16(packet.Sum(0, out[:headerLen])))
	return out
}

// misframed is an IPv4 packet of DefaultMTU bytes without DF, with a Record Route claiming 9 bytes in a list of 4
// which Linux's ip_options_compile refuses at the option's type octet, octet 20 of the header
var misframed = withOptions(udpPacket(tooBigSource[4], tooBigDestination[4], DefaultMTU-4, false), []byte{7, 9, 4, 0})

var routerIDs = map[int]netip.Addr{4: segAddr("100.64.0.1"), 6: segAddr("3fff:c::1")}

func holding(held map[int]bool) AnswerSources {
	var sources AnswerSources
	if held[4] {
		sources.Router4 = routerIDs[4]
	}
	if held[6] {
		sources.Router6 = routerIDs[6]
	}
	return sources
}

// readOff runs classify over one read of raw on a mesh whose one peer carries mtu byte packets of every family, holding sources as its router-ids and answer SID
// it returns the read, the peer, and what the mesh wrote into its tun on the way
func readOff(tb testing.TB, raw []byte, steering *srv6.SteerTable, mtu int, sources AnswerSources) (*outboundBatch, *Peer, [][]byte) {
	tb.Helper()
	m, dev := recordingMesh(tb)
	m.SetSteering(steering)
	m.SetAnswerSources(sources)
	peer := (&recordingPeer{}).peer(tb, "peer")
	peer.SetMTU(mtu)
	m.Routes.Set(netip.Prefix{}, segPrefix("::/0"), peer)
	m.Routes.Set(netip.Prefix{}, segPrefix("0.0.0.0/0"), peer)
	ownSources(m, raw)
	b, written := classifyOne(m, dev, raw)
	return b, peer, written
}

// recordingMesh is a mesh on a recording tun with an empty table, answering at a TTL of 64
func recordingMesh(tb testing.TB) (*Mesh, *recordingDevice) {
	tb.Helper()
	dev := &recordingDevice{writes: make(chan recordedWrite, 1)}
	m := &Mesh{Name: "test0", Routes: NewRouteTable(), closed: make(chan struct{})}
	m.setDevice(dev)
	m.startSegmentReports()
	m.SetAnswerTTL(64)
	return m, dev
}

// classifyOne runs classify over one read of raw and returns the read and what the mesh wrote into its tun on the way
func classifyOne(m *Mesh, dev *recordingDevice, raw []byte) (*outboundBatch, [][]byte) {
	b := newOutboundBatch(1)
	fill(b, raw)
	m.classify(b)
	select {
	case write := <-dev.writes:
		return b, write.packets
	default:
		return b, nil
	}
}

// checkAnswer holds an answer to offending against what its family's error carries
// from the address from back to the packet's source, with mtu where the next link's MTU goes
// quoting as much of the packet as fits 1280 bytes over IPv6, RFC 4443 section 2.4 (c), and 576 over IPv4, RFC 1812 section 4.3.2.3
func checkAnswer(tb testing.TB, answer, offending []byte, mtu int, from netip.Addr) {
	tb.Helper()
	if offending[0]>>4 == 6 {
		checkICMPv6(tb, answer, offending, from, 2, 0, uint32(mtu))
		return
	}
	// fragmentation needed, RFC 1191 section 4, carries the MTU in the low half of the word
	checkICMPv4(tb, answer, offending, from, 3, 4, uint32(mtu))
}

// checkICMPv6 holds answer to offending, an IPv6 packet, against the ICMPv6 error of kind and code carrying rest in the word after its checksum
// from the address from back to the packet's source, quoting as much of the packet as fits 1280 bytes, RFC 4443 section 2.4 (c)
func checkICMPv6(tb testing.TB, answer, offending []byte, from netip.Addr, kind, code byte, rest uint32) {
	tb.Helper()
	quoted := min(len(offending), srv6.MinimumIPv6MTU-40-8)
	if len(answer) != 40+8+quoted || answer[0]>>4 != 6 || answer[6] != 58 || int(binary.BigEndian.Uint16(answer[4:6])) != len(answer)-40 {
		tb.Fatalf("the answer is %d bytes, next header %d, quoting what should be %d bytes", len(answer), answer[6], quoted)
	}
	if !bytes.Equal(answer[8:24], from.AsSlice()) || !bytes.Equal(answer[24:40], offending[8:24]) {
		tb.Fatalf("the answer goes from %x to %x, want from %s back to the packet's source", answer[8:24], answer[24:40], from)
	}
	message := answer[40:]
	if message[0] != kind || message[1] != code || binary.BigEndian.Uint32(message[4:8]) != rest {
		tb.Fatalf("the answer is ICMPv6 type %d code %d carrying %#08x, want type %d code %d carrying %#08x", message[0], message[1], binary.BigEndian.Uint32(message[4:8]), kind, code, rest)
	}
	var pseudo [40]byte
	copy(pseudo[:], answer[8:40])
	binary.BigEndian.PutUint32(pseudo[32:], uint32(len(message)))
	pseudo[39] = 58
	if sum := packet.Sum(packet.Sum(0, pseudo[:]), message); sum != 0xffff {
		tb.Fatalf("the answer sums to %#04x as its receiver adds it up", sum)
	}
	if !bytes.Equal(message[8:], offending[:quoted]) {
		tb.Fatal("the answer does not quote the packet it is about")
	}
}

// checkICMPv4 holds answer to offending, an IPv4 packet, against the ICMP error of kind and code carrying rest in the word after its checksum
// from the address from back to the packet's source, quoting as much of the packet as fits 576 bytes, RFC 1812 section 4.3.2.3
func checkICMPv4(tb testing.TB, answer, offending []byte, from netip.Addr, kind, code byte, rest uint32) {
	tb.Helper()
	quoted := min(len(offending), 576-20-8)
	if len(answer) != 20+8+quoted || answer[9] != 1 || int(binary.BigEndian.Uint16(answer[2:4])) != len(answer) {
		tb.Fatalf("the answer is %d bytes of protocol %d, want ICMP type %d quoting %d", len(answer), answer[9], kind, quoted)
	}
	if !bytes.Equal(answer[12:16], from.AsSlice()) || !bytes.Equal(answer[16:20], offending[12:16]) {
		tb.Fatalf("the answer goes from %x to %x, want from %s back to the packet's source", answer[12:16], answer[16:20], from)
	}
	if sum := packet.Sum(0, answer[:20]); sum != 0xffff {
		tb.Fatalf("the answer's header sums to %#04x", sum)
	}
	message := answer[20:]
	if message[0] != kind || message[1] != code || binary.BigEndian.Uint32(message[4:8]) != rest {
		tb.Fatalf("the answer is ICMP type %d code %d carrying %#08x, want type %d code %d carrying %#08x", message[0], message[1], binary.BigEndian.Uint32(message[4:8]), kind, code, rest)
	}
	if sum := packet.Sum(0, message); sum != 0xffff {
		tb.Fatalf("the answer's message sums to %#04x", sum)
	}
	if !bytes.Equal(message[8:], offending[:quoted]) {
		tb.Fatal("the answer does not quote the packet it is about")
	}
}

// checkFragments holds the packets a session of mtu bytes was sent in place of inner, an IPv4 packet too large for it
// each fits mtu and goes behind header, empty or an IPv6 header whose payload length then counts what follows it
// each is an IPv4 packet from inner's source to its destination under inner's identification, its header summing as its receiver checks it
// and in order they carry inner's data, each at the offset its header names, with MF on all but the last, RFC 791 section 3.1
func checkFragments(tb testing.TB, sent [][]byte, header, inner []byte, mtu int) {
	tb.Helper()
	if len(sent) < 2 {
		tb.Fatalf("a %d byte packet past a %d byte session was sent as %d packets, want its fragments", len(inner), mtu, len(sent))
	}
	data, at := inner[20:], 0
	for i, raw := range sent {
		if len(raw) > mtu || len(raw) < len(header)+20 {
			tb.Fatalf("fragment %d is %d bytes behind a %d byte header, against a %d byte session", i, len(raw), len(header), mtu)
		}
		want := bytes.Clone(header)
		if len(header) != 0 {
			binary.BigEndian.PutUint16(want[4:], uint16(len(raw)-40))
		}
		if !bytes.Equal(raw[:len(header)], want) {
			tb.Fatalf("fragment %d goes behind %x, want %x", i, raw[:len(header)], want)
		}
		cut := raw[len(header):]
		if !bytes.Equal(cut[12:20], inner[12:20]) || int(binary.BigEndian.Uint16(cut[2:4])) != len(cut) {
			tb.Fatalf("fragment %d is a %d byte packet from %x claiming %d bytes", i, len(cut), cut[12:20], binary.BigEndian.Uint16(cut[2:4]))
		}
		if sum := packet.Sum(0, cut[:20]); sum != 0xffff || !bytes.Equal(cut[4:6], inner[4:6]) {
			tb.Fatalf("fragment %d carries the identification %x under a header summing to %#04x, want the packet's %x under one summing to 0xffff", i, cut[4:6], sum, inner[4:6])
		}
		// the offset counts 8 byte units, and MF is the flag below DF
		field, more := binary.BigEndian.Uint16(cut[6:8]), i < len(sent)-1
		if int(field&0x1fff)*8 != at || (field&0x2000 != 0) != more {
			tb.Fatalf("fragment %d holds the flags and offset %#04x, want offset %d with MF %t", i, field, at, more)
		}
		if end := at + len(cut) - 20; end > len(data) || !bytes.Equal(cut[20:], data[at:end]) {
			tb.Fatalf("fragment %d carries %d bytes at offset %d that are not the packet's", i, len(cut)-20, at)
		}
		at += len(cut) - 20
	}
	if at != len(data) {
		tb.Fatalf("%d fragments carry %d bytes of data, want the packet's %d", len(sent), at, len(data))
	}
}

// the segments a waypoint test sends a packet through, this node's End first, from the address the packet was steered from
var (
	thisWaypoint = segAddr("3fff:b:0:106::2")
	steeredFrom  = segAddr("3fff:b:0:100::1")
)

// waypointOf is a mesh acting on thisWaypoint, which sends what goes on to after through session
// sender records what goes back to the sources the packets above come from
func waypointOf(tb testing.TB, after netip.Addr, session *Peer) (*Mesh, *recordingPeer) {
	tb.Helper()
	table, err := srv6.NewLocalTable([]srv6.Segment{{SID: schema.AddrFrom(thisWaypoint), Behavior: srv6.BehaviorEnd}}, everySource)
	if err != nil {
		tb.Fatal(err)
	}
	m := &Mesh{Routes: NewRouteTable()}
	m.startSegmentReports()
	m.SetSegments(table)
	m.SetAnswerTTL(64)
	m.Routes.Set(netip.Prefix{}, netip.PrefixFrom(after, 128), session)
	sender := &recordingPeer{}
	back := sender.peer(tb, "sender")
	for _, source := range tooBigSource {
		m.Routes.Set(netip.Prefix{}, netip.PrefixFrom(source, source.BitLen()), back)
	}
	return m, sender
}

// sessionOf is a peer carrying mtu byte packets, and what it was sent
func sessionOf(tb testing.TB, mtu int) (*Peer, *recordingPeer) {
	sent := &recordingPeer{}
	peer := sent.peer(tb, "next")
	peer.SetMTU(mtu)
	return peer, sent
}

// steeredThrough is inner as the node at steeredFrom steers it through path, which starts at thisWaypoint
func steeredThrough(tb testing.TB, inner []byte, path ...netip.Addr) []byte {
	tb.Helper()
	outer, err := srv6.Encapsulate(inner, steeredFrom, append([]netip.Addr{thisWaypoint}, path...))
	if err != nil {
		tb.Fatal(err)
	}
	return outer
}

// headerShape describes the headers a segment carries around its routing header beside the segment list
// front names the extension headers in front of the routing header in order, RFC 8200 section 4.1
// and tlv is the bytes of TLVs after the segment list, a multiple of 8, RFC 8754 section 2.1
type headerShape struct {
	front []byte
	tlv   int
}

// the extension headers RFC 8200 section 4.1 allows in front of a routing header
const (
	hopByHop           = 0
	destinationOptions = 60
)

// and two a node proceeds past wherever they stand, an atomic fragment, RFC 8200 section 4.5, and a routing header at segments left 0, RFC 8200 section 4.4
const (
	atomicFragment = 44
	routingAtZero  = 43
)

// size is the bytes the shape puts into a segment
func (s headerShape) size() int { return 8*len(s.front) + s.tlv }

// around is outer, whose routing header follows its fixed header, with the shape's headers put in and its payload length counting them
// each header in front is 8 bytes, an options header holding one PadN option, RFC 8200 section 4.2, a fragment header at offset 0 with M clear and a routing header of type 2
// and each TLV is a PadN of 2 bytes, RFC 8754 section 2.1.1.2
func (s headerShape) around(outer []byte) []byte {
	routing := 8 + 8*int(outer[41])
	var front []byte
	next := outer[6]
	for _, kind := range slices.Backward(s.front) {
		header := []byte{next, 0, 1, 4, 0, 0, 0, 0}
		switch kind {
		case atomicFragment:
			header = []byte{next, 0, 0, 0, 0, 0, 0, 7}
		case routingAtZero:
			header = []byte{next, 0, 2, 0, 0, 0, 0, 0}
		}
		front = append(header, front...)
		next = kind
	}
	out := slices.Concat(outer[:40], front, outer[40:40+routing], bytes.Repeat([]byte{4, 2, 0, 0}, s.tlv/4), outer[40+routing:])
	out[6] = next
	out[40+len(front)+1] += byte(s.tlv / 8)
	binary.BigEndian.PutUint16(out[4:], uint16(len(out)-40))
	return out
}

// spend draws every answer of each of sources' buckets on m, failing where one holds fewer
func spend(tb testing.TB, m *Mesh, sources ...netip.Addr) {
	tb.Helper()
	for _, source := range sources {
		for range icmpSourceBurst {
			if !m.takeICMPToken(source) {
				tb.Fatalf("the bucket of %s held fewer than %d answers", source, icmpSourceBurst)
			}
		}
	}
}

// emptyBuckets spends the buckets of the sources the packets above come from, and then the node's cap
func emptyBuckets(tb testing.TB, m *Mesh) {
	tb.Helper()
	spend(tb, m, tooBigSource[4], tooBigSource[6])
	capHolding(m, 0)
}

// stillLimited fails unless an answer of another kind, to a source with a full bucket, is withheld by the node's cap
func stillLimited(tb testing.TB, m *Mesh) {
	tb.Helper()
	if m.takeICMPToken(freshSource(0)) {
		tb.Error("an answer to a fresh source went out past the spent cap")
	}
	if source, node := m.ICMPWithheld(); source != 0 || node != 1 {
		tb.Errorf("the limits withheld %d answers by source and %d by the node's cap, want only the last answer withheld, by the cap", source, node)
	}
}

// RFC 4443 section 2.4 (f): "an IPv6 node MUST limit the rate of ICMPv6 error messages it originates", from which packet too big and fragmentation needed depart as Linux's icmpv4_mask_allow and default icmpv6 ratemask do
// a waypoint answers every segment too large for the session to its next segment, a flood of them carrying IPv6 and IPv4 with DF in turn from sources whose buckets other errors emptied, with the node's cap spent too
// no limit withholds any of them, while an answer of another kind stays withheld
// and each answer goes to the source of the packet the segment carries rather than to the node that steered it
func TestSegmentsPastTheirNextSessionAreAnsweredPastEveryLimit(t *testing.T) {
	const flood = 64
	after := segAddr("3fff:b:0:206::1")
	session, next := sessionOf(t, srv6.MinimumIPv6MTU+srv6.Overhead(2))
	m, sender := waypointOf(t, after, session)
	emptyBuckets(t, m)
	batch := make([][]byte, flood)
	for i := range batch {
		family := []int{4, 6}[i%2]
		batch[i] = steeredThrough(t, udpPacket(tooBigSource[family], tooBigDestination[family], DefaultMTU, true), after)
	}
	if left, _ := m.applySegments(framed(batch...), DefaultMTU, nil, nil); len(left) != 0 {
		t.Fatalf("%d segments reached the tun", len(left))
	}
	answers := sender.packets(t)
	if len(answers) != flood {
		t.Errorf("%d segments past their next session were answered %d times past every limit, want each one", flood, len(answers))
	}
	stillLimited(t, m)
	to4 := 0
	for i, answer := range answers {
		_, to, _ := packet.Addrs(answer)
		if to != tooBigSource[4] && to != tooBigSource[6] {
			t.Errorf("answer %d goes to %s, want the source of the packet the segment carries", i, to)
		}
		if to.Is4() {
			to4++
		}
	}
	if to4 != flood/2 {
		t.Errorf("%d of %d answers carry fragmentation needed, want half, since the families take turns", to4, len(answers))
	}
	if sent := next.packets(t); len(sent) != 0 {
		t.Errorf("%d of %d segments past their next session went on to it", len(sent), flood)
	}
	if counters := m.SegmentCounters(); counters.Dropped != flood || counters.Answered != uint64(len(answers)) || counters.Forwarded != 0 {
		t.Errorf("the waypoint counted %+v for %d segments it answered %d of", counters, flood, len(answers))
	}
	if got := m.TooBigAnswered(); got != uint64(len(answers)) {
		t.Errorf("the waypoint counted %d answers sent, want the %d its sources were sent", got, len(answers))
	}
}

// an answer to a segment past its next session counts as sent once the session back to the source of the packet it carries has queued it
// a waypoint with no route back, or whose session back has a full budget or has closed, builds an answer that goes nowhere and counts none
func TestTooBigAnswerCountsOnlyOnceQueued(t *testing.T) {
	after := segAddr("3fff:b:0:206::1")
	source, destination := tooBigSource[6], tooBigDestination[6]
	for _, test := range []struct {
		name string
		back func(t *testing.T, m *Mesh)
	}{
		{"no route back", func(t *testing.T, m *Mesh) {
			m.Routes.Remove(netip.Prefix{}, netip.PrefixFrom(source, 128))
		}},
		{"a session back with a full budget", func(t *testing.T, m *Mesh) {
			back, _ := reservingPeer(t)
			if back.reserveBatchNow(1, peerDataBudget) == nil {
				t.Fatal("an empty budget refused a read of all of it")
			}
			m.Routes.Set(netip.Prefix{}, netip.PrefixFrom(source, 128), back)
		}},
		{"a session back that closed", func(t *testing.T, m *Mesh) {
			back, _ := reservingPeer(t)
			back.Close()
			m.Routes.Set(netip.Prefix{}, netip.PrefixFrom(source, 128), back)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			session, _ := sessionOf(t, srv6.MinimumIPv6MTU+srv6.Overhead(2))
			m, _ := waypointOf(t, after, session)
			test.back(t, m)
			m.applySegments(framed(steeredThrough(t, udpPacket(source, destination, DefaultMTU, false), after)), DefaultMTU, nil, nil)
			if got, counters := m.TooBigAnswered(), m.SegmentCounters(); got != 0 || counters.Answered != 0 || counters.Dropped != 1 {
				t.Errorf("the waypoint counted %d answers sent and %+v for a segment whose answer had nowhere to go", got, counters)
			}
		})
	}
}

// a packet a segment too large for its next session carries, from a host behind an entry of this node's own that counts as no default, is answered into the tun from its destination
// in either family and whatever router-id the node holds, as the forwarding decision answers that host
// with packet too big and fragmentation needed past every limit, and the parameter problem for options the cut refuses within the bucket of the packet's source and the node's cap
// so a burst of one more such segment than a bucket holds, from one host, gets a size answer each, or as many parameter problems as the source's bucket holds, whatever the destination's holds
// each answer counts among the waypoint's answers, and a size answer among those to packets past their session
// a host only this node's own default reaches, or one under a hold, gets none, since no session leads back to it either
func TestSegmentCarryingAPacketOfAHostOfThisNodeIsAnsweredIntoTheTun(t *testing.T) {
	after := segAddr("3fff:b:0:206::1")
	packets := map[int][]byte{4: udpPacket(tooBigSource[4], tooBigDestination[4], DefaultMTU, true), 6: udpPacket(tooBigSource[6], tooBigDestination[6], DefaultMTU, false)}
	// the size answer of each family, packet too big and fragmentation needed
	sizeKind := map[int]byte{4: 3, 6: 2}
	everyone := map[int]netip.Prefix{4: segPrefix("0.0.0.0/0"), 6: segPrefix("::/0")}
	type burst struct {
		name   string
		family int
		inner  []byte
		// own is the entry of this node's own holding value that the packet's source reaches, its own host route by default
		own   netip.Prefix
		value *Peer
		held  bool
		// spent is an address whose bucket is spent before the burst
		spent    netip.Addr
		kind     byte
		answers  int
		withheld uint64
		tooBig   int
	}
	var cases []burst
	for _, family := range []int{4, 6} {
		inner, kind := packets[family], sizeKind[family]
		cases = append(cases,
			burst{name: fmt.Sprintf("ipv%d", family), family: family, inner: inner, kind: kind, answers: icmpSourceBurst + 1, tooBig: icmpSourceBurst + 1},
			burst{name: fmt.Sprintf("ipv%d and a router-id of each family", family), family: family, inner: inner, held: true, kind: kind, answers: icmpSourceBurst + 1, tooBig: icmpSourceBurst + 1},
			burst{name: fmt.Sprintf("ipv%d, only this node's own default reaching the host", family), family: family, inner: inner, own: everyone[family], kind: kind},
			burst{name: fmt.Sprintf("ipv%d, the host under a hold", family), family: family, inner: inner, value: Unreachable, kind: kind},
		)
	}
	cases = append(cases,
		burst{name: "ipv4 without DF, its options refused", family: 4, inner: misframed, kind: 12, answers: icmpSourceBurst, withheld: 1},
		burst{name: "ipv4 without DF, its options refused, the destination's bucket spent", family: 4, inner: misframed, spent: tooBigDestination[4], kind: 12, answers: icmpSourceBurst, withheld: 1},
		burst{name: "ipv4 without DF, its options refused, the source's bucket spent", family: 4, inner: misframed, spent: tooBigSource[4], kind: 12, withheld: icmpSourceBurst + 1},
	)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			source, destination := tooBigSource[c.family], tooBigDestination[c.family]
			session, next := sessionOf(t, srv6.MinimumIPv6MTU+srv6.Overhead(2))
			m, sender := waypointOf(t, after, session)
			dev := &recordingDevice{writes: make(chan recordedWrite, 2*(icmpSourceBurst+1))}
			m.setDevice(dev)
			m.SetAnswerSources(holding(map[int]bool{4: c.held, 6: c.held}))
			own, value := cmp.Or(c.own, hostPrefix(source)), cmp.Or(c.value, Local)
			m.Routes.Remove(netip.Prefix{}, hostPrefix(source))
			m.Routes.Set(netip.Prefix{}, own, value)
			if c.spent.IsValid() {
				for range icmpSourceBurst {
					if !m.takeICMPToken(c.spent) {
						t.Fatalf("a fresh bucket of %s held fewer than %d answers", c.spent, icmpSourceBurst)
					}
				}
			}
			burst := make([][]byte, icmpSourceBurst+1)
			for i := range burst {
				burst[i] = steeredThrough(t, c.inner, after)
			}
			if left, _ := m.applySegments(framed(burst...), DefaultMTU, nil, nil); len(left) != 0 {
				t.Fatalf("%d segments reached the tun as segments", len(left))
			}
			var answers [][]byte
			for _, write := range tunWrites(dev) {
				answers = append(answers, write...)
			}
			if len(answers) != c.answers {
				t.Fatalf("%d segments were answered into the tun %d times, want %d", len(burst), len(answers), c.answers)
			}
			for i, raw := range answers {
				if answer := readAnswer(t, raw); answer.from != destination || answer.to != source || answer.kind != c.kind {
					t.Errorf("answer %d is type %d from %s to %s, want type %d from %s to %s", i, answer.kind, answer.from, answer.to, c.kind, destination, source)
				}
			}
			if back, sent := sender.packets(t), next.packets(t); len(back)+len(sent) != 0 {
				t.Errorf("%d answers went back through the mesh and %d segments went on, want none", len(back), len(sent))
			}
			if bySource, byNode := m.ICMPWithheld(); bySource != c.withheld || byNode != 0 {
				t.Errorf("the limits withheld %d answers by source and %d by the node's cap, want %d and 0", bySource, byNode, c.withheld)
			}
			if counters := m.SegmentCounters(); counters.Answered != uint64(c.answers) {
				t.Errorf("the waypoint counted %d answers, want the %d it wrote into the tun", counters.Answered, c.answers)
			}
			if got := m.TooBigAnswered(); got != uint64(c.tooBig) {
				t.Errorf("the waypoint counted %d answers to packets past their session, want %d", got, c.tooBig)
			}
		})
	}
}

// a segment's answer handed to a refusing tun is not counted as sent
func TestSegmentAnswerRefusedByTUNIsNotCounted(t *testing.T) {
	after := segAddr("3fff:b:0:206::1")
	session, next := sessionOf(t, srv6.MinimumIPv6MTU+srv6.Overhead(2))
	m, sender := waypointOf(t, after, session)
	dev := &refusingDevice{}
	m.setDevice(dev)
	m.SetAnswerSources(holding(map[int]bool{6: false}))
	m.Routes.Remove(netip.Prefix{}, hostPrefix(tooBigSource[6]))
	m.Routes.Set(netip.Prefix{}, hostPrefix(tooBigSource[6]), Local)
	outer := steeredThrough(t, udpPacket(tooBigSource[6], tooBigDestination[6], DefaultMTU, false), after)
	if left, _ := m.applySegments(framed(outer), DefaultMTU, nil, nil); len(left) != 0 {
		t.Fatalf("%d segments reached the tun", len(left))
	}
	if got, size := m.SegmentCounters(), m.TooBigAnswered(); got.Dropped != 1 || got.Answered != 0 || size != 0 || m.TUNWritesFailed() != 1 || dev.refused.Load() != 1 {
		t.Errorf("a refused answer counted %+v, %d size answers and %d refused writes", got, size, m.TUNWritesFailed())
	}
	if back, sent := sender.packets(t), next.packets(t); len(back)+len(sent) != 0 {
		t.Errorf("a refused answer reached %d peers", len(back)+len(sent))
	}
}

// RFC 4443 section 3.2: "A Packet Too Big MUST be sent by a router in response to a packet that it cannot forward because the packet is larger than the MTU of the outgoing link"
// so a segment too large for its next session whose routing header names no IP packet behind it is answered about itself, to its outer source, with the session's MTU
// from the SID it reached, RFC 4443 section 2.2 (a), whatever router-id the node holds
// a whole packet behind a header naming none, a transport, hop-by-hop or the other family, since nothing says those bytes are a packet with a source to tell
// and a tail that is no whole IP packet behind a header naming either family or hop-by-hop
// shorter than an IPv4 or an IPv6 header, or claiming a length it does not have, where reading it as a packet runs past its end
func TestSegmentPastItsNextSessionNamingNoPacketIsAnsweredAboutItself(t *testing.T) {
	after := segAddr("3fff:b:0:206::1")
	// next is the routing header's next header, RFC 8754 section 2, and behind what follows the routing header
	// a segment steered with a whole packet carries it, and any other is steered with an IPv6 one of which only behind is left
	type carried struct {
		next   byte
		behind []byte
		whole  bool
	}
	whole := map[int][]byte{4: udpPacket(tooBigSource[4], tooBigDestination[4], DefaultMTU, true), 6: udpPacket(tooBigSource[6], tooBigDestination[6], DefaultMTU, false)}
	cases := []carried{{59, whole[6], true}, {17, whole[6], true}, {hopByHop, whole[6], true}, {4, whole[6], true}, {59, whole[4], true}, {hopByHop, whole[4], true}, {41, whole[4], true}}
	// each tail starts as its family's header does, the IPv4 ones with DF
	short4, short6 := whole[4][:16], whole[6][:32]
	claims4, claims6 := bytes.Clone(whole[4][:24]), bytes.Clone(whole[6][:48])
	binary.BigEndian.PutUint16(claims4[2:], 40)
	binary.BigEndian.PutUint16(claims6[4:], 100)
	for _, next := range []byte{hopByHop, 4, 41} {
		for _, tail := range [][]byte{short4, claims4, short6, claims6} {
			cases = append(cases, carried{next, tail, false})
		}
	}
	mtu := srv6.MinimumIPv6MTU + srv6.Overhead(2)
	for _, c := range cases {
		for _, held := range []bool{false, true} {
			session, sent := sessionOf(t, mtu)
			m, sender := waypointOf(t, after, session)
			m.SetAnswerSources(holding(map[int]bool{4: held, 6: held}))
			m.Routes.Set(netip.Prefix{}, netip.PrefixFrom(steeredFrom, 128), sender.sender)
			var outer []byte
			if c.whole {
				outer = steeredThrough(t, c.behind, after)
			} else {
				// the routing header grows by TLVs of padding until only the tail follows it, which keeps the segment past its session
				outer = steeredThrough(t, whole[6], after)
				list := 40 + 8 + 16*2
				copy(outer[list:], bytes.Repeat([]byte{4, 2, 0, 0}, (len(outer)-len(c.behind)-list)/4))
				outer[41] = byte((len(outer) - len(c.behind) - 48) / 8)
				copy(outer[len(outer)-len(c.behind):], c.behind)
			}
			outer[40] = c.next
			// the answer quotes the segment as End rewrote it
			rewritten := bytes.Clone(outer)
			if _, err := srv6.End(rewritten); err != nil {
				t.Fatal(err)
			}
			// no room past its end, so a read past the tail fails rather than finds spare capacity
			if left, _ := m.applySegments(framed(outer), DefaultMTU, nil, nil); len(left) != 0 {
				t.Fatalf("%d segments reached the tun", len(left))
			}
			answers, forwarded := sender.packets(t), sent.packets(t)
			if len(answers) != 1 || len(forwarded) != 0 {
				t.Fatalf("a segment naming %d in front of %d bytes starting %x past its next session, router-ids %t, was answered %d times and went on as %d packets, want one answer", c.next, len(c.behind), c.behind[:8], held, len(answers), len(forwarded))
			}
			checkICMPv6(t, answers[0], rewritten, thisWaypoint, 2, 0, uint32(mtu))
			if counters := m.SegmentCounters(); counters.Dropped != 1 || counters.Answered != 1 {
				t.Errorf("a segment naming %d in front of %d bytes starting %x counted %+v, want it dropped and answered", c.next, len(c.behind), c.behind[:8], counters)
			}
		}
	}
}

// a segment too large for its next session that names no packet, from a source behind an entry of this node's own that counts as no default, is answered about itself into the tun
// from its destination as End rewrote it, the next segment, whatever router-id the node holds, as the forwarding decision answers a packet of this host
// a source only this node's own default reaches, or one under a hold, gets none, since no session leads back to it either
func TestSegmentNamingNoPacketFromAHostOfThisNodeIsAnsweredIntoTheTun(t *testing.T) {
	after := segAddr("3fff:b:0:206::1")
	mtu := srv6.MinimumIPv6MTU + srv6.Overhead(2)
	for _, c := range []struct {
		name    string
		own     netip.Prefix
		value   *Peer
		held    bool
		answers int
	}{
		{"a source of this node's own", hostPrefix(steeredFrom), Local, false, 1},
		{"a source of this node's own and an ipv6 router-id", hostPrefix(steeredFrom), Local, true, 1},
		{"a source only this node's own default reaches", segPrefix("::/0"), Local, false, 0},
		{"a source under a hold", hostPrefix(steeredFrom), Unreachable, false, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			session, next := sessionOf(t, mtu)
			m, sender := waypointOf(t, after, session)
			dev := &recordingDevice{writes: make(chan recordedWrite, 2)}
			m.setDevice(dev)
			m.SetAnswerSources(holding(map[int]bool{6: c.held}))
			m.Routes.Set(netip.Prefix{}, c.own, c.value)
			outer := steeredThrough(t, udpPacket(tooBigSource[6], tooBigDestination[6], DefaultMTU, false), after)
			// no next header, RFC 8200 section 4.7, so nothing behind the routing header is a packet with a source to tell
			outer[40] = 59
			rewritten := bytes.Clone(outer)
			if _, err := srv6.End(rewritten); err != nil {
				t.Fatal(err)
			}
			if left, _ := m.applySegments(framed(outer), DefaultMTU, nil, nil); len(left) != 0 {
				t.Fatalf("%d segments reached the tun as segments", len(left))
			}
			answers := slices.Concat(tunWrites(dev)...)
			if len(answers) != c.answers {
				t.Fatalf("a segment naming no packet was answered into the tun %d times, want %d", len(answers), c.answers)
			}
			for _, answer := range answers {
				checkICMPv6(t, answer, rewritten, after, 2, 0, uint32(mtu))
			}
			if back, sent := sender.packets(t), next.packets(t); len(back)+len(sent) != 0 {
				t.Errorf("%d answers went back through the mesh and %d segments went on, want none", len(back), len(sent))
			}
			if counters, tooBig := m.SegmentCounters(), m.TooBigAnswered(); counters.Answered != uint64(c.answers) || tooBig != uint64(c.answers) {
				t.Errorf("the waypoint counted %d answers and %d to packets past their session, want the %d it wrote into the tun", counters.Answered, tooBig, c.answers)
			}
		})
	}
}

// reservingPeer is a peer whose sealer hands back every packet as itself
// it reports the places each reservation of its session asked for
func reservingPeer(t *testing.T) (*Peer, func() []int) {
	var mu sync.Mutex
	var places []int
	peer := NewPeer("peer", func(count int) (BatchSealer, error) {
		mu.Lock()
		defer mu.Unlock()
		places = append(places, count)
		return func(raw [][]byte, _ []byte, out [][]byte) ([][]byte, error) {
			out = out[:0]
			for _, plain := range raw {
				out = append(out, bytes.Clone(plain))
			}
			return out, nil
		}, nil
	}, func([][]byte) error { return nil }, nil)
	t.Cleanup(peer.Close)
	return peer, func() []int {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(places)
	}
}

// a peer every packet of a batch was answered for rather than sent to is asked for no place in its session
// a place for nothing still takes a place in the sender's queue and a sequence range
// a read off the tun and a batch of forwarded segments each go to the peer next with one packet that fits, and ask for one place
func TestPeerAnsweredForEveryPacketIsAskedForNoPlace(t *testing.T) {
	source, destination := tooBigSource[6], tooBigDestination[6]
	t.Run("read off the tun", func(t *testing.T) {
		peer, places := reservingPeer(t)
		peer.SetMTU(srv6.MinimumIPv6MTU)
		dev := &scriptedDevice{writes: make(chan recordedWrite, 1), reads: make(chan scriptedRead, 2), closed: make(chan struct{})}
		m := &Mesh{Name: "test0", Routes: NewRouteTable(), closed: make(chan struct{})}
		m.setDevice(dev)
		m.startSegmentReports()
		m.Routes.Set(netip.Prefix{}, segPrefix("::/0"), peer)
		ownHosts(m, tooBigSource)
		m.startOutboundPipeline()
		t.Cleanup(m.Close)
		dev.reads <- scriptedRead{packets: [][]byte{udpPacket(source, destination, DefaultMTU, false)}}
		dev.reads <- scriptedRead{packets: [][]byte{udpPacket(source, destination, 100, false)}}
		waitUntil(t, "the packet within its session to take a place", func() bool { return slices.Contains(places(), 1) })
		if got := places(); !slices.Equal(got, []int{1}) {
			t.Errorf("the peer was asked for places %v, want one for the one packet it carries", got)
		}
		if answered := len(dev.writes); answered != 1 {
			t.Errorf("the packet past its session was answered %d times, want once", answered)
		}
	})
	t.Run("forwarded segments", func(t *testing.T) {
		after := segAddr("3fff:b:0:206::1")
		peer, places := reservingPeer(t)
		peer.SetMTU(srv6.MinimumIPv6MTU + srv6.Overhead(2))
		m, sender := waypointOf(t, after, peer)
		m.applySegments(framed(steeredThrough(t, udpPacket(source, destination, DefaultMTU, false), after)), DefaultMTU, nil, nil)
		m.applySegments(framed(steeredThrough(t, udpPacket(source, destination, 100, false), after)), DefaultMTU, nil, nil)
		if got := places(); !slices.Equal(got, []int{1}) {
			t.Errorf("the peer was asked for places %v, want one for the one segment it carries", got)
		}
		if answers := sender.packets(t); len(answers) != 1 {
			t.Errorf("the segment past its next session was answered %d times, want once", len(answers))
		}
	})
}

// a peer that refuses its reservation, as a closed or a full one does, is handed none of the fragments cut for it
// they are dropped and counted by the peer, and by the waypoint for a segment it would have forwarded
// a read off the tun and a forwarded segment each cut one IPv4 packet without DF into two fragments for such a peer
// and a waypoint counts both fragments dropped as well where the peer closes after the reservation, while their batch is sealed
func TestFragmentsForAPeerThatRefusesItsReservationAreDropped(t *testing.T) {
	source, destination := tooBigSource[4], tooBigDestination[4]
	t.Run("read off the tun", func(t *testing.T) {
		peer, _ := reservingPeer(t)
		peer.SetMTU(srv6.MinimumIPv6MTU)
		peer.Close()
		dev := &scriptedDevice{writes: make(chan recordedWrite, 1), reads: make(chan scriptedRead, 1), closed: make(chan struct{})}
		m := &Mesh{Name: "test0", Routes: NewRouteTable(), closed: make(chan struct{})}
		m.setDevice(dev)
		m.startSegmentReports()
		m.Routes.Set(netip.Prefix{}, segPrefix("0.0.0.0/0"), peer)
		ownHosts(m, tooBigSource)
		m.startOutboundPipeline()
		t.Cleanup(m.Close)
		dev.reads <- scriptedRead{packets: [][]byte{udpPacket(source, destination, 2000, false)}}
		waitUntil(t, "the peer to drop the two fragments it had no place for", func() bool { return peer.Dropped() == 2 })
		// closing waits for the worker that hands the read's fragments to the batches its peers hold
		m.Close()
	})
	t.Run("forwarded segment", func(t *testing.T) {
		after := segAddr("3fff:b:0:206::1")
		peer, _ := reservingPeer(t)
		peer.SetMTU(srv6.MinimumIPv6MTU + srv6.Overhead(2))
		peer.Close()
		m, _ := waypointOf(t, after, peer)
		m.applySegments(framed(steeredThrough(t, udpPacket(source, destination, DefaultMTU, false), after)), DefaultMTU, nil, nil)
		if counters := m.SegmentCounters(); counters.Dropped != 2 || counters.Forwarded != 0 {
			t.Errorf("the waypoint counted %+v, want the segment's two fragments dropped", counters)
		}
		if dropped := peer.Dropped(); dropped != 2 {
			t.Errorf("the session dropped %d packets, want the two fragments it had no place for", dropped)
		}
	})
	t.Run("forwarded segment to a session closing while it seals", func(t *testing.T) {
		after := segAddr("3fff:b:0:206::1")
		var peer *Peer
		peer = NewPeer("peer", func(int) (BatchSealer, error) {
			return func(raw [][]byte, _ []byte, out [][]byte) ([][]byte, error) {
				peer.Close()
				return append(out[:0], raw...), nil
			}, nil
		}, func([][]byte) error { return nil }, nil)
		t.Cleanup(peer.Close)
		peer.SetMTU(srv6.MinimumIPv6MTU + srv6.Overhead(2))
		m, _ := waypointOf(t, after, peer)
		m.applySegments(framed(steeredThrough(t, udpPacket(source, destination, DefaultMTU, false), after)), DefaultMTU, nil, nil)
		if counters := m.SegmentCounters(); counters.Dropped != 2 || counters.Forwarded != 0 {
			t.Errorf("the waypoint counted %+v, want the segment's two fragments dropped", counters)
		}
	})
}

// a batch reset for its next read keeps none of the fragments its last read cut, and cuts the next read's into the same storage
// a batch cutting a packet every read then holds as much storage after a hundred reads as after the first
func TestBatchCutsEveryReadIntoTheStorageOfItsFirst(t *testing.T) {
	const reads = 100
	m := &Mesh{Name: "test0", Routes: NewRouteTable(), closed: make(chan struct{})}
	peer := (&recordingPeer{}).peer(t, "peer")
	peer.SetMTU(srv6.MinimumIPv6MTU)
	m.Routes.Set(netip.Prefix{}, segPrefix("0.0.0.0/0"), peer)
	ownHosts(m, tooBigSource)
	b := newOutboundBatch(1)
	cut := udpPacket(tooBigSource[4], tooBigDestination[4], 2000, false)
	held := 0
	for read := range reads {
		fill(b, cut)
		m.classify(b)
		if len(b.cut.fragments) != 2 {
			t.Fatalf("read %d holds %d fragments, want the two its one packet was cut into", read, len(b.cut.fragments))
		}
		if read == 0 {
			held = cap(b.cut.bytes)
		} else if cap(b.cut.bytes) != held {
			t.Fatalf("read %d holds %d bytes of fragments, want the %d the first read held", read, cap(b.cut.bytes), held)
		}
		b.reset()
	}
}

// no limit holds back the answers to packets read off the tun past their session, as RFC 4443 section 2.4 (f) departs for them in Linux
// a read full of them, IPv6 and IPv4 with DF in turn from sources whose buckets other errors emptied, with the node's cap spent too, gets an answer for each
// while an answer of another kind stays withheld, and nothing reaches the peer
func TestPacketsPastTheirSessionAreAnsweredPastEveryLimit(t *testing.T) {
	const flood = 64
	dev := &recordingDevice{writes: make(chan recordedWrite, flood)}
	m := &Mesh{Name: "test0", Routes: NewRouteTable(), closed: make(chan struct{})}
	m.setDevice(dev)
	m.startSegmentReports()
	m.SetAnswerTTL(64)
	emptyBuckets(t, m)
	peer := (&recordingPeer{}).peer(t, "peer")
	peer.SetMTU(srv6.MinimumIPv6MTU)
	m.Routes.Set(netip.Prefix{}, segPrefix("::/0"), peer)
	m.Routes.Set(netip.Prefix{}, segPrefix("0.0.0.0/0"), peer)
	ownHosts(m, tooBigSource)
	b := newOutboundBatch(flood)
	packets := make([][]byte, flood)
	for i := range packets {
		family := []int{4, 6}[i%2]
		packets[i] = udpPacket(tooBigSource[family], tooBigDestination[family], DefaultMTU, true)
	}
	fill(b, packets...)
	m.classify(b)
	answered := len(dev.writes)
	if answered != flood {
		t.Errorf("%d packets past their session were answered %d times past every limit, want each one", flood, answered)
	}
	stillLimited(t, m)
	if got := m.TooBigAnswered(); got != uint64(answered) {
		t.Errorf("the mesh counted %d answers, want the %d it wrote into the tun", got, answered)
	}
	if count := b.shares[peer].count; count != 0 {
		t.Errorf("%d of %d packets past their session went to the peer", count, flood)
	}
}

// a packet a read cut into fragments reaches its peer as those fragments, after the read's other packets to it
// in the read's one reservation for the peer, which counts every fragment and leaves none under a sequence number another holds
func TestReaderSendsTheFragmentsItCutToThePeer(t *testing.T) {
	dev := &scriptedDevice{reads: make(chan scriptedRead, 1), closed: make(chan struct{})}
	var mu sync.Mutex
	var sealed [][]byte
	reserved := 0
	peer := NewPeer("peer", func(count int) (BatchSealer, error) {
		mu.Lock()
		defer mu.Unlock()
		reserved += count
		return func(raw [][]byte, _ []byte, out [][]byte) ([][]byte, error) {
			out = out[:0]
			for _, packet := range raw {
				out = append(out, bytes.Clone(packet))
			}
			return out, nil
		}, nil
	}, func(batch [][]byte) error {
		mu.Lock()
		defer mu.Unlock()
		sealed = append(sealed, batch...)
		return nil
	}, nil)
	t.Cleanup(peer.Close)
	peer.SetMTU(srv6.MinimumIPv6MTU)
	m := &Mesh{Name: "test0", Routes: NewRouteTable(), closed: make(chan struct{})}
	m.setDevice(dev)
	m.Routes.Set(netip.Prefix{}, segPrefix("0.0.0.0/0"), peer)
	ownHosts(m, tooBigSource)
	m.startOutboundPipeline()
	t.Cleanup(m.Close)

	source, destination := tooBigSource[4], tooBigDestination[4]
	first, cut, last := udpPacket(source, destination, 100, false), udpPacket(source, destination, 2000, false), udpPacket(source, destination, 200, false)
	dev.reads <- scriptedRead{packets: [][]byte{first, cut, last}}
	sent := func() ([][]byte, int) {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(sealed), reserved
	}
	waitUntil(t, "the read and the fragments cut from it to reach the peer", func() bool {
		got, _ := sent()
		return len(got) >= 4
	})
	got, places := sent()
	if len(got) != 4 || !bytes.Equal(got[0], first) || !bytes.Equal(got[1], last) {
		t.Fatalf("the peer was sent %d packets, want the two the read carried whole and then two fragments", len(got))
	}
	if data := append(bytes.Clone(got[2][20:]), got[3][20:]...); !bytes.Equal(data, cut[20:]) {
		t.Errorf("the fragments carry %d bytes that are not the %d of the packet they were cut from", len(data), len(cut)-20)
	}
	if places != len(got) {
		t.Errorf("the peer reserved %d places for the %d packets it was handed", places, len(got))
	}
}

// nextSegment is the segment after thisWaypoint that the End tests below send a packet on to
var nextSegment = segAddr("3fff:d::1")

// an IPv4 packet without DF past its session whose header fails RFC 1812 section 5.2.2's checks is never cut into fragments, whose fresh checksums would hide the fault
// one failing by its checksum is dropped unanswered, on a read off the tun and at End, where the segment carrying it is not answered either
// at End one whose checksum holds and that fails another check, its version, a header of 4 words, a total length below its header or past its octets, is no whole packet
// so the segment is answered about itself, to its outer source, as one carrying no packet is
func TestPacketsPastTheirSessionWithABadHeaderAreNotCut(t *testing.T) {
	inner := udpPacket(tooBigSource[4], tooBigDestination[4], DefaultMTU, false)
	badSum := bytes.Clone(inner)
	badSum[10] ^= 0x5a
	t.Run("read off the tun", func(t *testing.T) {
		b, peer, answers := readOff(t, badSum, nil, srv6.MinimumIPv6MTU, holding(map[int]bool{4: true}))
		if len(answers) != 0 || len(b.cut.fragments) != 0 || b.shares[peer].count != 0 {
			t.Errorf("the packet left %d answers and %d fragments counted as %d", len(answers), len(b.cut.fragments), b.shares[peer].count)
		}
	})
	// headerFailing is inner with change made to its header and the checksum of its first 20 octets following
	headerFailing := func(change func([]byte)) []byte {
		out := bytes.Clone(inner)
		change(out)
		binary.BigEndian.PutUint16(out[10:], 0)
		binary.BigEndian.PutUint16(out[10:], ^uint16(packet.Sum(0, out[:20])))
		return out
	}
	mtu := srv6.MinimumIPv6MTU + srv6.Overhead(2)
	for _, c := range []struct {
		name     string
		carried  []byte
		answered bool
	}{
		{"its checksum", badSum, false},
		{"its version", headerFailing(func(p []byte) { p[0] = 5<<4 | 5 }), true},
		{"a header of 4 words", headerFailing(func(p []byte) { p[0] = 4<<4 | 4 }), true},
		{"a total length below its header", headerFailing(func(p []byte) { binary.BigEndian.PutUint16(p[2:], 16) }), true},
		{"a total length past its octets", headerFailing(func(p []byte) { binary.BigEndian.PutUint16(p[2:], uint16(len(p)+8)) }), true},
	} {
		t.Run("End, "+c.name, func(t *testing.T) {
			after := nextSegment
			session, next := sessionOf(t, mtu)
			m, sender := waypointOf(t, after, session)
			m.SetAnswerSources(holding(map[int]bool{4: true}))
			// a way back to the segment's own source too, which an answer about the segment takes
			m.Routes.Set(netip.Prefix{}, netip.PrefixFrom(steeredFrom, 128), sender.sender)
			// steered whole, then given the failing header, which the steering would refuse
			outer := steeredThrough(t, inner, after)
			copy(outer[len(outer)-len(inner):], c.carried)
			rewritten := bytes.Clone(outer)
			if _, err := srv6.End(rewritten); err != nil {
				t.Fatal(err)
			}
			m.applySegments(framed(outer), DefaultMTU, nil, nil)
			sent, answers, counters := next.packets(t), sender.packets(t), m.SegmentCounters()
			want := 0
			if c.answered {
				want = 1
			}
			if len(sent) != 0 || len(answers) != want || counters.Dropped != 1 || counters.Answered != uint64(want) {
				t.Fatalf("the segment went on as %d packets with %d answers, counted %+v, want %d answers", len(sent), len(answers), counters, want)
			}
			if c.answered {
				checkICMPv6(t, answers[0], rewritten, thisWaypoint, 2, 0, uint32(mtu))
			}
		})
	}
}

// RFC 8200 section 4.4: past a routing header, a packet larger than its next link is discarded and answered with packet too big to its source
// so at End a segment carrying an IPv4 packet without DF that the cut cannot carry is answered about itself, as End rewrote it, to its outer source, with the session's MTU
// one whose data runs past 65535 octets from its fragment offset, and one behind TLVs that leave the session fewer than 8 octets of its data
// counted dropped, answered and answered about its size, and nothing of it goes on
func TestSegmentCarryingIPv4TheCutCannotCarryIsAnsweredAboutItself(t *testing.T) {
	after := nextSegment
	mtu := srv6.MinimumIPv6MTU + srv6.Overhead(2)
	pastTheEnd := udpPacket(tooBigSource[4], tooBigDestination[4], DefaultMTU, false)
	// a fragment offset that puts its data past 65535 octets
	binary.BigEndian.PutUint16(pastTheEnd[6:], 8100)
	// the TLVs take all of the session but the outer headers, the carried packet's header and fewer than 8 octets
	behind := headerShape{tlv: (srv6.MinimumIPv6MTU - 20) &^ 7}
	for name, outer := range map[string][]byte{
		"past 65535 octets":    steeredThrough(t, withTTL(pastTheEnd, 64), after),
		"no room for 8 octets": behind.around(steeredThrough(t, udpPacket(tooBigSource[4], tooBigDestination[4], 100, false), after)),
	} {
		t.Run(name, func(t *testing.T) {
			session, next := sessionOf(t, mtu)
			m, sender := waypointOf(t, after, session)
			m.Routes.Set(netip.Prefix{}, netip.PrefixFrom(steeredFrom, 128), sender.sender)
			rewritten := bytes.Clone(outer)
			if _, err := srv6.End(rewritten); err != nil {
				t.Fatal(err)
			}
			m.applySegments(framed(outer), DefaultMTU, nil, nil)
			sent, answers := next.packets(t), sender.packets(t)
			if len(sent) != 0 || len(answers) != 1 {
				t.Fatalf("the segment went on as %d packets with %d answers, want one answer", len(sent), len(answers))
			}
			checkICMPv6(t, answers[0], rewritten, thisWaypoint, 2, 0, uint32(mtu))
			if counters := m.SegmentCounters(); counters.Dropped != 1 || counters.Answered != 1 || m.TooBigAnswered() != 1 {
				t.Errorf("the segment counted %+v and %d answers about its size, want it dropped and answered about its size", counters, m.TooBigAnswered())
			}
		})
	}
}

// an IPv4 packet without DF past its session whose option list cannot be framed is answered with parameter problem at the option's type octet
// RFC 1812 section 4.3.3.5, and nothing of it goes on: on a read off the tun into the tun from the packet's destination
// and at End back through the mesh from the router-id, else from the destination, counted answered and not as an answer about its size
func TestPacketsPastTheirSessionWithOptionsThatDoNotFrameAreAnswered(t *testing.T) {
	for _, held := range []map[int]bool{nil, {4: true}} {
		t.Run(fmt.Sprintf("read off the tun with a router-id %t", held[4]), func(t *testing.T) {
			b, peer, answers := readOff(t, misframed, nil, srv6.MinimumIPv6MTU, holding(held))
			if len(answers) != 1 || len(b.cut.fragments) != 0 || b.shares[peer].count != 0 {
				t.Fatalf("the packet left %d answers and %d fragments counted as %d", len(answers), len(b.cut.fragments), b.shares[peer].count)
			}
			checkICMPv4(t, answers[0], misframed, tooBigDestination[4], 12, 0, 20<<24)
		})
		t.Run(fmt.Sprintf("End with a router-id %t", held[4]), func(t *testing.T) {
			after := nextSegment
			session, next := sessionOf(t, srv6.MinimumIPv6MTU+srv6.Overhead(2))
			m, sender := waypointOf(t, after, session)
			m.SetAnswerSources(holding(held))
			m.applySegments(framed(steeredThrough(t, misframed, after)), DefaultMTU, nil, nil)
			sent, answers, counters := next.packets(t), sender.packets(t), m.SegmentCounters()
			if len(sent) != 0 || len(answers) != 1 || counters.Dropped != 1 || counters.Answered != 1 || m.TooBigAnswered() != 0 {
				t.Fatalf("the segment went on as %d packets with %d answers, counted %+v and %d answers about its size", len(sent), len(answers), counters, m.TooBigAnswered())
			}
			from := tooBigDestination[4]
			if held[4] {
				from = routerIDs[4]
			}
			checkICMPv4(t, answers[0], misframed, from, 12, 0, 20<<24)
		})
	}
}

// sources no router forwards, of a packet a segment carries, RFC 4291 sections 2.5.2, 2.5.3, 2.5.6 and 2.7, RFC 6890 for the mapped form, RFC 1812 section 5.3.7 and RFC 3927 section 7
var unforwardedInner = []netip.Addr{segAddr("fe80::9"), segAddr("fe80::"), segAddr("::1"), segAddr("::"), segAddr("ff02::1"), segAddr("::ffff:192.0.2.1"),
	segAddr("169.254.1.1"), segAddr("127.0.0.1"), segAddr("255.255.255.255"), segAddr("0.1.2.3"), segAddr("240.0.0.1")}

// endAnswering is a waypoint acting on thisWaypoint as End, with a tun recording its writes and a peer apart for each way out
// segments arrive through prev, tooBigSource routes back through sender as waypointOf has it, and after through next, a session of mtu bytes
// steeredFrom routes back through headend by a host route counting as no default where headend is set, and ::/0 and 0.0.0.0/0 through def where def is set
type endAnswering struct {
	m                                *Mesh
	dev                              *recordingDevice
	from                             *Peer
	prev, sender, headend, def, next *recordingPeer
}

func newEndAnswering(tb testing.TB, after netip.Addr, mtu int, headend, def bool) *endAnswering {
	tb.Helper()
	session, next := sessionOf(tb, mtu)
	m, sender := waypointOf(tb, after, session)
	e := &endAnswering{m: m, dev: &recordingDevice{writes: make(chan recordedWrite, 2)}, prev: &recordingPeer{}, sender: sender, headend: &recordingPeer{}, def: &recordingPeer{}, next: next}
	m.setDevice(e.dev)
	e.from = e.prev.peer(tb, "prev")
	back := e.headend.peer(tb, "headend")
	if headend {
		m.Routes.Set(netip.Prefix{}, hostPrefix(steeredFrom), back)
	}
	everyone := e.def.peer(tb, "default")
	if def {
		m.Routes.Set(netip.Prefix{}, segPrefix("::/0"), everyone)
		m.Routes.Set(netip.Prefix{}, segPrefix("0.0.0.0/0"), everyone)
	}
	return e
}

// apply hands the waypoint outer as prev's session delivers it, traced where traced is set, and returns the records the trace took
func (e *endAnswering) apply(tb testing.TB, outer []byte, traced bool) []TraceRecord {
	tb.Helper()
	var feed *TraceFeed
	if traced {
		feed = openTrace(tb, e.m, TraceFilter{}, 0, control.TraceRateMax)
	}
	if left, _ := e.m.applySegments(framed(outer), DefaultMTU, e.from, nil); len(left) != 0 {
		tb.Fatalf("%d segments reached the decision", len(left))
	}
	if feed == nil {
		return nil
	}
	return queued(feed)
}

// sent holds the packets each way out was sent, by name, the tun among them
func (e *endAnswering) sent(tb testing.TB) map[string][][]byte {
	tb.Helper()
	return map[string][][]byte{"prev": e.prev.packets(tb), "sender": e.sender.packets(tb), "headend": e.headend.packets(tb), "default": e.def.packets(tb), "next": e.next.packets(tb), "tun": slices.Concat(tunWrites(e.dev)...)}
}

// only fails unless way alone of sent was sent anything, and it one packet, which it returns, and fails unless nothing was sent for a way that is empty
func only(tb testing.TB, sent map[string][][]byte, way string) []byte {
	tb.Helper()
	for name, packets := range sent {
		if name != way && len(packets) != 0 {
			tb.Errorf("%s was sent %d packets, want none", name, len(packets))
		}
	}
	if way == "" {
		return nil
	}
	if len(sent[way]) != 1 {
		tb.Fatalf("%s was sent %d packets, want one answer", way, len(sent[way]))
	}
	return sent[way][0]
}

// RFC 8200 section 4.4: a packet a routing header sends onto a link too small for it is discarded and answered with packet too big to its source
// an error about the packet a segment carries goes to that packet's source, and a source no router forwards is on no link a session leads to
// so a segment too large for its next session carrying a packet from such a source is answered about itself, as End rewrote it, to its outer source, with the session's MTU
// from the SID the segment reached, RFC 4443 section 2.2 (a), whatever router-id the waypoint holds, through the peer the outer source's own route names
// with nothing for the peer of the session it came through, the default's, the next session's or the tun, traced or not
// an IPv4 packet with DF from such a source whose header checksum fails draws the same answer, which is about the segment
// with no default the answer is the same, with no route back to the outer source it is built and counted unsent
// and so it is where the only route back has a source prefix that covers the router-id and not the SID, since the answer is routed as a packet from the SID
// and an outer source behind an entry of this node's own counting as no default is answered into the tun from the next segment, as a segment naming no packet is
// a packet from a source a router forwards is answered about itself to that source through its own peer, with the session's MTU less the headers in front of it
func TestSegmentCarryingAPacketFromASourceNoRouterForwardsIsAnsweredAboutItself(t *testing.T) {
	after := segAddr("3fff:b:0:206::1")
	mtu := srv6.MinimumIPv6MTU + srv6.Overhead(2)
	// the headers in front of the carried packet, the outer header and a routing header naming two segments
	overhead := srv6.Overhead(2)
	type row struct {
		name         string
		source       netip.Addr
		held, traced bool
		headend, def bool
		own          bool
		// badChecksum is a carried IPv4 header whose checksum fails
		badChecksum bool
		// fromRouterID is a route back to the outer source through the headend's peer only from the router-id's prefix
		fromRouterID bool
		// way is the one way out the answer takes, empty for none
		way string
	}
	var rows []row
	for _, source := range unforwardedInner {
		for _, held := range []bool{false, true} {
			for _, traced := range []bool{false, true} {
				rows = append(rows, row{name: fmt.Sprintf("%s, an ipv6 router-id %t, traced %t", source, held, traced), source: source, held: held, traced: traced, headend: true, def: true, way: "headend"})
			}
		}
	}
	linkLocal, linkLocal4 := segAddr("fe80::9"), segAddr("169.254.1.1")
	for _, traced := range []bool{false, true} {
		rows = append(rows,
			row{name: fmt.Sprintf("%s and no default, traced %t", linkLocal, traced), source: linkLocal, held: true, traced: traced, headend: true, way: "headend"},
			row{name: fmt.Sprintf("%s and no route back, traced %t", linkLocal, traced), source: linkLocal, held: true, traced: traced},
			row{name: fmt.Sprintf("%s and a route back only from the router-id's prefix, traced %t", linkLocal, traced), source: linkLocal, held: true, traced: traced, fromRouterID: true},
			row{name: fmt.Sprintf("%s from an outer source of this node's own, traced %t", linkLocal, traced), source: linkLocal, held: true, traced: traced, def: true, own: true, way: "tun"},
			row{name: fmt.Sprintf("%s with a header checksum that fails, traced %t", linkLocal4, traced), source: linkLocal4, held: true, traced: traced, headend: true, def: true, badChecksum: true, way: "headend"},
		)
		for _, family := range []int{4, 6} {
			for _, held := range []bool{false, true} {
				rows = append(rows, row{name: fmt.Sprintf("routed ipv%d source, router-ids %t, traced %t", family, held, traced), source: tooBigSource[family], held: held, traced: traced, headend: true, def: true, way: "sender"})
			}
		}
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			e := newEndAnswering(t, after, mtu, r.headend, r.def)
			e.m.SetAnswerSources(holding(map[int]bool{4: r.held, 6: r.held}))
			if r.own {
				e.m.Routes.Set(netip.Prefix{}, hostPrefix(steeredFrom), Local)
			}
			if r.fromRouterID {
				e.m.Routes.Set(netip.PrefixFrom(routerIDs[6], 32).Masked(), hostPrefix(steeredFrom), e.headend.sender)
			}
			inner := udpPacket(r.source, tooBigDestination[familyOf(r.source)], DefaultMTU, true)
			if r.badChecksum {
				inner = badChecksum(inner)
			}
			outer := steeredThrough(t, inner, after)
			rewritten := bytes.Clone(outer)
			if _, err := srv6.End(rewritten); err != nil {
				t.Fatal(err)
			}
			records := e.apply(t, outer, r.traced)
			answer := only(t, e.sent(t), r.way)
			switch r.way {
			case "sender":
				from := map[int]netip.Addr{4: tooBigDestination[4], 6: thisWaypoint}[familyOf(r.source)]
				if r.held {
					from = routerIDs[familyOf(r.source)]
				}
				checkAnswer(t, answer, inner, mtu-overhead, from)
			case "tun":
				checkICMPv6(t, answer, rewritten, after, 2, 0, uint32(mtu))
			case "headend":
				checkICMPv6(t, answer, rewritten, thisWaypoint, 2, 0, uint32(mtu))
			}
			answered := uint64(0)
			if r.way != "" {
				answered = 1
			}
			if counters, tooBig := e.m.SegmentCounters(), e.m.TooBigAnswered(); counters.Dropped != 1 || counters.Answered != answered || counters.Forwarded != 0 || tooBig != answered {
				t.Errorf("the waypoint counted %+v and %d answers about size, want it dropped and %d answered about its size", counters, tooBig, answered)
			}
			if !r.traced {
				return
			}
			want := TraceRecord{Arrival: TraceArrivedSession, From: "prev", Decision: TraceAnswer, Reason: "too_big", Segment: after, Answer: "too_big", Outcome: TraceSent}
			if r.way == "" {
				want.Outcome = TraceUnsent
			}
			if len(records) != 1 || !reflect.DeepEqual(decisionOf(records[0]), want) {
				t.Errorf("the trace took %+v, want one record %+v", records, want)
			}
		})
	}
}

// an IPv4 packet without DF past its next session from a source no router forwards, whose option list the cut cannot frame, draws no parameter problem
// the segment carrying it is answered about its own size instead, as End rewrote it, to its outer source, with the session's MTU
// counted dropped, answered and answered about its size, and traced as an answer about size
// the same packet whose options frame is cut and goes on as fragments with no answer, whatever its source
func TestSegmentCarryingOptionsFromASourceNoRouterForwardsIsAnsweredAboutItsSize(t *testing.T) {
	after := segAddr("3fff:b:0:206::1")
	mtu := srv6.MinimumIPv6MTU + srv6.Overhead(2)
	source := segAddr("169.254.1.1")
	misframedFrom := withOptions(udpPacket(source, tooBigDestination[4], DefaultMTU-4, false), []byte{7, 9, 4, 0})
	for _, traced := range []bool{false, true} {
		t.Run(fmt.Sprintf("options that do not frame, traced %t", traced), func(t *testing.T) {
			e := newEndAnswering(t, after, mtu, true, true)
			e.m.SetAnswerSources(holding(map[int]bool{4: true, 6: true}))
			outer := steeredThrough(t, misframedFrom, after)
			rewritten := bytes.Clone(outer)
			if _, err := srv6.End(rewritten); err != nil {
				t.Fatal(err)
			}
			records := e.apply(t, outer, traced)
			checkICMPv6(t, only(t, e.sent(t), "headend"), rewritten, thisWaypoint, 2, 0, uint32(mtu))
			if counters, tooBig := e.m.SegmentCounters(), e.m.TooBigAnswered(); counters.Dropped != 1 || counters.Answered != 1 || counters.Forwarded != 0 || tooBig != 1 {
				t.Errorf("the waypoint counted %+v and %d answers about size, want it dropped and answered about its size", counters, tooBig)
			}
			if !traced {
				return
			}
			want := TraceRecord{Arrival: TraceArrivedSession, From: "prev", Decision: TraceAnswer, Reason: "too_big", Segment: after, Answer: "too_big", Outcome: TraceSent}
			if len(records) != 1 || !reflect.DeepEqual(decisionOf(records[0]), want) {
				t.Errorf("the trace took %+v, want one record %+v", records, want)
			}
		})
	}
	for name, inner := range map[string][]byte{
		"options that frame": withOptions(udpPacket(source, tooBigDestination[4], DefaultMTU-4, false), []byte{7, 7, 4, 0, 0, 0, 0, 1}),
		"no options":         udpPacket(source, tooBigDestination[4], DefaultMTU, false),
	} {
		t.Run(name, func(t *testing.T) {
			e := newEndAnswering(t, after, mtu, true, true)
			outer := steeredThrough(t, inner, after)
			forwarded := bytes.Clone(outer)
			if _, err := srv6.End(forwarded); err != nil {
				t.Fatal(err)
			}
			e.apply(t, outer, false)
			sent := e.sent(t)
			fragments := sent["next"]
			delete(sent, "next")
			only(t, sent, "")
			if inner[0]&0x0f == 5 {
				checkFragments(t, fragments, forwarded[:srv6.Overhead(2)], inner, mtu)
			}
			// checkFragments reads a fixed header alone, so a packet with options is held to its fragments' count, size and source
			if len(fragments) < 2 {
				t.Fatalf("the segment went on as %d fragments, want two or more", len(fragments))
			}
			for i, fragment := range fragments {
				if len(fragment) > mtu || !bytes.Equal(fragment[srv6.Overhead(2)+12:srv6.Overhead(2)+16], source.AsSlice()) {
					t.Fatalf("fragment %d of %d is %d bytes past a %d byte session, carrying %x", i, len(fragments), len(fragment), mtu, fragment[srv6.Overhead(2):])
				}
			}
			if counters := e.m.SegmentCounters(); counters.Dropped != 0 || counters.Answered != 0 || counters.Forwarded != uint64(len(fragments)) {
				t.Errorf("the waypoint counted %+v for a segment that went on as %d fragments", counters, len(fragments))
			}
		})
	}
}

// icmpv6Error is an ICMPv6 destination unreachable of size bytes from source to destination, which no ICMP error may answer
func icmpv6Error(source, destination netip.Addr, size int) []byte {
	raw := withProtocol(udpPacket(source, destination, size, false), 58)
	raw[40] = 1
	return raw
}

// icmpv4Error is an ICMP destination unreachable of size bytes with DF set from source to destination, which no ICMP error may answer
func icmpv4Error(source, destination netip.Addr, size int) []byte {
	raw := udpPacket(source, destination, size, true)
	raw[9], raw[20] = 1, 3
	binary.BigEndian.PutUint16(raw[10:], 0)
	binary.BigEndian.PutUint16(raw[10:], ^uint16(packet.Sum(0, raw[:20])))
	return raw
}

// badChecksum is raw, an IPv4 packet, with a header checksum that fails RFC 1812 section 5.2.2's check, which the cut refuses with no octet at fault
func badChecksum(raw []byte) []byte {
	raw[10] ^= 0x5a
	return raw
}

// a read off the tun past its session counts under too_big where it is answered about its size, no ICMP error may answer it or the cut makes nothing of it
// and under invalid where it is answered about options that do not frame, each answer sent counted answered and one about its size in TooBigAnswered too
// while one cut into fragments counts under no reason
func TestReadsPastTheirSessionAreCountedUnderTheirReason(t *testing.T) {
	pastTheEnd := udpPacket(tooBigSource[4], tooBigDestination[4], DefaultMTU, false)
	// a fragment offset of 64800 octets, from which the packet's data runs past 65535
	binary.BigEndian.PutUint16(pastTheEnd[6:], 8100)
	for _, c := range []struct {
		name   string
		raw    []byte
		want   TransitCounters
		tooBig uint64
	}{
		{"IPv6", udpPacket(tooBigSource[6], tooBigDestination[6], DefaultMTU, false), TransitCounters{TooBig: 1, Answered: 1}, 1},
		{"IPv4 with DF", udpPacket(tooBigSource[4], tooBigDestination[4], DefaultMTU, true), TransitCounters{TooBig: 1, Answered: 1}, 1},
		{"an ICMPv6 error", icmpv6Error(tooBigSource[6], tooBigDestination[6], DefaultMTU), TransitCounters{TooBig: 1}, 0},
		{"IPv4 without DF and a bad checksum", badChecksum(udpPacket(tooBigSource[4], tooBigDestination[4], DefaultMTU, false)), TransitCounters{TooBig: 1}, 0},
		{"IPv4 without DF whose data runs past 65535 octets", withTTL(pastTheEnd, 64), TransitCounters{TooBig: 1}, 0},
		{"IPv4 without DF whose options do not frame", misframed, TransitCounters{Invalid: 1, Answered: 1}, 0},
		{"IPv4 without DF", udpPacket(tooBigSource[4], tooBigDestination[4], DefaultMTU, false), TransitCounters{}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			m, dev := recordingMesh(t)
			peer := (&recordingPeer{}).peer(t, "peer")
			peer.SetMTU(srv6.MinimumIPv6MTU)
			m.Routes.Set(netip.Prefix{}, segPrefix("::/0"), peer)
			m.Routes.Set(netip.Prefix{}, segPrefix("0.0.0.0/0"), peer)
			ownSources(m, c.raw)
			classifyOne(m, dev, c.raw)
			if got := m.TransitCounters(); got != c.want || m.TooBigAnswered() != c.tooBig {
				t.Errorf("the read was counted %+v and %d answers about its size, want %+v and %d", got, m.TooBigAnswered(), c.want, c.tooBig)
			}
		})
	}
}

// a read full of IPv4 packets without DF past their session whose options do not frame, all from one source, gets the burst of that source's bucket answered and no more
// the bucket withholds the rest and the node's cap none, and none of those answers counts as one about a packet's size
func TestPacketsPastTheirSessionWithOptionsThatDoNotFrameAreAnsweredAtABoundedRate(t *testing.T) {
	const flood = 64
	dev := &recordingDevice{writes: make(chan recordedWrite, flood)}
	m := &Mesh{Name: "test0", Routes: NewRouteTable(), closed: make(chan struct{})}
	m.setDevice(dev)
	m.startSegmentReports()
	m.SetAnswerTTL(64)
	peer := (&recordingPeer{}).peer(t, "peer")
	peer.SetMTU(srv6.MinimumIPv6MTU)
	m.Routes.Set(netip.Prefix{}, segPrefix("0.0.0.0/0"), peer)
	ownHosts(m, tooBigSource)
	b := newOutboundBatch(flood)
	fill(b, slices.Repeat([][]byte{misframed}, flood)...)
	m.classify(b)
	if answered := len(dev.writes); answered != icmpSourceBurst {
		t.Errorf("%d packets from one source whose options do not frame were answered %d times, want the %d its bucket holds", flood, answered, icmpSourceBurst)
	}
	if source, node := m.ICMPWithheld(); source != flood-icmpSourceBurst || node != 0 {
		t.Errorf("the limits withheld %d answers by source and %d by the node's cap, want %d and 0", source, node, flood-icmpSourceBurst)
	}
	if counted := m.TooBigAnswered(); counted != 0 {
		t.Errorf("%d answers to packets whose options do not frame were counted as answers about their size", counted)
	}
}

// the ICMPv4 errors the mesh builds carry the TTL it holds, which a node takes from its host's default as RFC 1812 section 4.2.2.9 has
// a read off the tun and End each answer an IPv4 packet with DF past its session, and one whose options do not frame, under it
// and a mesh holding none answers neither, since the same section has no router originate a TTL of 0
func TestICMPv4AnswersCarryTheTTLTheMeshHolds(t *testing.T) {
	after := nextSegment
	for _, inner := range [][]byte{udpPacket(tooBigSource[4], tooBigDestination[4], DefaultMTU, true), misframed} {
		for _, ttl := range []uint8{0, 1, 128, 255} {
			dev := &recordingDevice{writes: make(chan recordedWrite, 1)}
			m := &Mesh{Name: "test0", Routes: NewRouteTable(), closed: make(chan struct{})}
			m.setDevice(dev)
			m.startSegmentReports()
			m.SetAnswerTTL(ttl)
			peer := (&recordingPeer{}).peer(t, "peer")
			peer.SetMTU(srv6.MinimumIPv6MTU)
			m.Routes.Set(netip.Prefix{}, segPrefix("0.0.0.0/0"), peer)
			ownHosts(m, tooBigSource)
			b := newOutboundBatch(1)
			fill(b, inner)
			m.classify(b)
			var answers [][]byte
			if len(dev.writes) != 0 {
				answers = (<-dev.writes).packets
			}
			session, _ := sessionOf(t, srv6.MinimumIPv6MTU+srv6.Overhead(2))
			waypoint, sender := waypointOf(t, after, session)
			waypoint.SetAnswerTTL(ttl)
			waypoint.applySegments(framed(steeredThrough(t, inner, after)), DefaultMTU, nil, nil)
			answers = append(answers, sender.packets(t)...)
			want := 2
			if ttl == 0 {
				want = 0
			}
			if len(answers) != want {
				t.Fatalf("a read off the tun and End under a TTL of %d answered a packet with the flags %#02x %d times, want %d", ttl, inner[6], len(answers), want)
			}
			for _, answer := range answers {
				if answer[8] != ttl {
					t.Errorf("an answer to a packet with the flags %#02x carries a TTL of %d, want the %d the mesh holds", inner[6], answer[8], ttl)
				}
			}
		}
	}
}
