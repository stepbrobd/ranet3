// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package userspace

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/packet"
	"ranet3.com/pkgs/ranet3/srv6"
)

// The reasons a UDP datagram is dropped or its flow refused
const (
	reasonUDPChecksum = "udp checksum"
	reasonFiltered    = "udp filtered"
	reasonTruncated   = "udp truncated"
	// a datagram refused before it left: its DF setting failed before any
	// write, or a write of it failed with an errno no ICMP error hands, with
	// EMSGSIZE and DF where no path MTU reads, or past the first with no
	// error queued
	reasonUnsent = "udp unsent"
	// a datagram written sendTries times, each write failing with an errno
	// an ICMP error hands, every one past the first with an error queued,
	// and none with DF failing with EMSGSIZE past the path MTU read or where
	// none reads
	reasonPending = "udp error pending"
	// a datagram whose socket the exit closed before it left, opened again
	// and closed again (deliver)
	reasonClosed      = "udp closed"
	reasonDescriptors = "descriptors"
	reasonSocket      = "socket"
	reasonWithdrawn   = "withdrawn"
	// a leaf's ICMP error about no datagram a live mapping delivered, and one
	// the platform has no raw socket to send or whose send failed
	reasonLeafErrorUnmapped = "leaf error unmapped"
	reasonLeafErrorUnsent   = "leaf error unsent"
	// a leaf's ICMP error whose quoted IPv4 header's checksum fails
	reasonQuotedChecksum = "quoted checksum"
)

// udpRelay carries the leaves' UDP outside gVisor's endpoints, as RFC 4787
// has a NAT carry it: one mapping per leaf address and port and address its
// datagrams leave from, shared by every destination they leave from that
// address toward (REQ-1), on the leaf's port where the host holds it free and
// never on another mapping's (REQ-3), letting in what comes back only from an
// address the mapping itself sent or hairpinned to (REQ-8), hairpinning a
// leaf's datagram to another mapping (REQ-9), and kept past its last datagram
// that left alone (REQ-5, REQ-6). The address is the one the leaf's class
// names, or under auto the one the route to each new destination picks. A
// source address belongs to its uplink, whose network or tunnel peer may drop
// another uplink's (RFC 2827), so under auto a leaf port whose destinations'
// routes pick two addresses keeps a mapping on each rather than send one
// route's source by another. Every socket it opens passes the platform's
// Prepare.
type udpRelay struct {
	x   *Exit
	now func() time.Time
	// epoch is when the relay started, which every deadline counts from in
	// nanoseconds. Sub compares the monotonic readings now and epoch carry, so
	// no wall step moves a mapping's end (RFC 4787 REQ-5).
	epoch time.Time
	// drained is nil but in a test, which hands failed an answer of its own in
	// place of whether the socket's queue held an error
	drained func(queued bool) bool
	// boundMTU reads the interface scoped to a Darwin socket after a failed
	// write, nil on platforms where the socket's path MTU is available
	boundMTU func(*net.UDPConn, bool) (int, error)
	// afterLeafErrorSelect pauses a test between choosing a mapping and sending
	afterLeafErrorSelect func()

	mu sync.RWMutex
	// mappings holds each leaf address and port's mappings, one on each
	// address, oldest first, each slice replaced whole on a change so that a
	// reader keeps it past the lock, and ports each mapping by its address and
	// port on the host, which a hairpinned datagram, an error quoting it and a
	// leaf's error about it name
	mappings map[netip.AddrPort][]*mapping
	ports    map[netip.AddrPort]*mapping
	// withdrawn refuses every datagram from withdraw until resume
	withdrawn bool

	// readers counts the goroutines reading the mappings' sockets
	readers sync.WaitGroup
}

// external is m's address and port on the host, which its receiving socket
// binds. Two mappings may hold one port, each on its own address.
func (m *mapping) external() netip.AddrPort {
	return netip.AddrPortFrom(m.source, m.port)
}

// on is the mapping of mappings, one leaf's, on source, nil where none is
func on(mappings []*mapping, source netip.Addr) *mapping {
	for _, m := range mappings {
		if m.source == source {
			return m
		}
	}
	return nil
}

// mapping is one leaf address and port's on one address, source: a socket on
// source and the mapping's port that only receives, and a socket per
// destination on the same address and port connected to it. source is the
// address the leaf's class names, or under auto the one the route to each of
// the mapping's destinations picked.
type mapping struct {
	leaf      netip.AddrPort
	source    netip.Addr
	port      uint16
	receiving *net.UDPConn
	// deadline is when the mapping ends once no destination of it is left, in
	// nanoseconds past the relay's epoch: a sweep's spacing after it opened, or
	// later where a hairpinned datagram moved it. Nothing coming in moves it.
	deadline atomic.Int64

	mu           sync.RWMutex
	destinations map[netip.AddrPort]*destination
	// closed is the mapping ended, after which it takes no destination
	closed bool
	// hairpinned is the flow the mapping's hairpinned datagrams hold, from
	// the first on, which close gives back
	hairpinned bool
	// hairpinnedAddresses is every host address a hairpinned datagram of the
	// mapping went to, each once, none leaving before the mapping ends, which
	// the mapping's filter lets in as a destination's. Each was the address of
	// a mapping that held it when the datagram went, so the host's addresses
	// bound it.
	hairpinnedAddresses []netip.Addr
	// hairpinnedTo is the host's addresses and ports the mapping's last
	// hairpinRecord distinct hairpinned datagrams went to, the latest last. A
	// leaf hairpinning to the mapping picks first its own mapping one of them
	// names (known), and an error about a hairpinned datagram finds its target
	// mapping by them (hairpinTarget).
	hairpinnedTo []netip.AddrPort
}

// destination is a mapping's socket connected to one server
type destination struct {
	to       netip.AddrPort
	conn     *net.UDPConn
	deadline atomic.Int64

	// mu orders a send against a change of the socket's fragmenting, which
	// dontFragment records once fragmentSet, and against a read of the
	// socket's errors, which quote what keep records
	mu                        sync.Mutex
	dontFragment, fragmentSet bool
	// ip and udp are the leaf's IP header, its first ipLen bytes, 0 until the
	// exit wrote a datagram, and its UDP header, of the first datagram the
	// exit wrote to the socket, whether the host sent it or refused it.
	// varied is the fields a later one carried another value in. shortest and
	// longest are the least and the greatest UDP length of the datagrams the
	// exit wrote, sent or refused: the range an error's quoted UDP length must
	// fall in, which macOS's ICMP socket alone hands (relayQuoted), and the
	// most a length the exit computes claims (quote).
	ip                [60]byte
	ipLen             uint8
	udp               [8]byte
	varied            fields
	shortest, longest uint16
}

// fields is a set of the fields of a leaf's IP and UDP header that one of its
// datagrams toward a server may carry otherwise than another
type fields uint8

const (
	// fieldClass is IPv4's TOS or IPv6's traffic class
	fieldClass fields = 1 << iota
	// fieldFlow is IPv6's flow label
	fieldFlow
	// fieldIdent and fieldFragment are IPv4's identification, and its flags
	// and fragment offset
	fieldIdent
	fieldFragment
	// fieldHops is the TTL or the hop limit
	fieldHops
	// fieldOptions is IPv4's options or IPv6's extension headers, and with
	// them the header's length
	fieldOptions
	// fieldLength is the UDP length, and with it the IP length, and
	// fieldChecksum the UDP checksum
	fieldLength
	fieldChecksum
)

func newUDPRelay(x *Exit) *udpRelay {
	u := &udpRelay{x: x, now: time.Now, epoch: time.Now(), mappings: map[netip.AddrPort][]*mapping{}, ports: map[netip.AddrPort]*mapping{}}
	if runtime.GOOS == "darwin" {
		u.boundMTU = socketBoundMTU
	}
	return u
}

// datagram is a UDP datagram as take reads it from its packet: the leaf's
// address and port, the server's, the UDP header and payload whole, and where
// the UDP header starts in the packet
type datagram struct {
	from, to netip.AddrPort
	udp      []byte
	at       int
}

func (d datagram) payload() []byte { return d.udp[8:] }

// readDatagram reads raw, one IPv4 or IPv6 packet holding a whole UDP
// datagram right after its header, an IPv6 one's extension headers, and
// reports false where the UDP length claims more than the packet holds or
// less than its header
func readDatagram(raw []byte) (datagram, bool) {
	raw, version := packet.Payload(raw)
	switch version {
	case 4:
		if raw[9] == 17 {
			return udpAt(raw, int(raw[0]&0x0f)*4)
		}
	case 6:
		if at, next, fragment, ok := icmp6At(raw); ok && next == 17 && !fragment {
			return udpAt(raw, at)
		}
	}
	return datagram{}, false
}

// udpAt reads raw, an IPv4 or IPv6 packet whose UDP header starts at at, as
// readDatagram does
func udpAt(raw []byte, at int) (datagram, bool) {
	body := raw[at:]
	if len(body) < 8 {
		return datagram{}, false
	}
	length := int(binary.BigEndian.Uint16(body[4:6]))
	if length < 8 || length > len(body) {
		return datagram{}, false
	}
	from, to := packetAddresses(raw)
	return datagram{
		from: netip.AddrPortFrom(from, binary.BigEndian.Uint16(body[0:2])),
		to:   netip.AddrPortFrom(to, binary.BigEndian.Uint16(body[2:4])),
		udp:  body[:length],
		at:   at,
	}, true
}

// checksumValid is whether the datagram's checksum holds over RFC 768's
// pseudo header, RFC 8200 section 8.1's in IPv6. A zero checksum is none in
// IPv4 and passes, and in IPv6, where it is mandatory, fails.
func (d datagram) checksumValid() bool {
	if binary.BigEndian.Uint16(d.udp[6:8]) == 0 {
		return d.from.Addr().Is4()
	}
	return transportSum(d.from.Addr(), d.to.Addr(), 17, d.udp) == 0xffff
}

// transportSum is the one's complement sum of a transport message of protocol
// from source to destination over its pseudo header and itself, 0xffff where
// the message's checksum holds
func transportSum(source, destination netip.Addr, protocol byte, message []byte) uint32 {
	sum := packet.Sum(packet.Sum(0, source.AsSlice()), destination.AsSlice())
	var length [4]byte
	binary.BigEndian.PutUint16(length[0:2], uint16(protocol))
	binary.BigEndian.PutUint16(length[2:4], uint16(len(message)))
	return packet.Sum(packet.Sum(sum, length[:]), message)
}

// fastUDP is whether raw, a packet the lane's judgment delivers, is an
// unfragmented UDP datagram with no IPv6 extension header, which the relay
// takes without the stack, and whether no socket may fragment it: one with DF
// in IPv4, and every one in IPv6, whose routers fragment nothing
func fastUDP(raw []byte) (dontFragment, ok bool) {
	switch raw[0] >> 4 {
	case 4:
		fragment := binary.BigEndian.Uint16(raw[6:8])
		return fragment&0x4000 != 0, raw[9] == 17 && fragment&0x3fff == 0
	case 6:
		return true, raw[6] == 17
	}
	return false, false
}

// takeUDP takes each UDP datagram the stack hands its default handler. An
// IPv6 one the leaf did not cut, behind extension headers, goes as the leaf
// sent it, which no socket may fragment, as the lane's fast path sends one
// with none (RFC 8200 section 4.5). Any other the stack reassembled from the
// leaf's fragments, an IPv4 one reaching it only so, and it goes as one packet
// with no fragment or extension header, which any socket may fragment.
func (x *Exit) takeUDP(_ stack.TransportEndpointID, pkt *stack.PacketBuffer) {
	if network := pkt.NetworkHeader().Slice(); len(network) >= 40 && network[0]>>4 == 6 {
		if at, _, fragmented, ok := icmp6At(network); ok && !fragmented {
			raw := slices.Concat(network, pkt.TransportHeader().Slice(), pkt.Data().AsRange().ToSlice())
			if d, ok := udpAt(raw, at); ok {
				x.udp.carry(raw, d, true)
			} else {
				x.counts.drop(reasonMalformed)
			}
			return
		}
	}
	raw, ok := reassembled(pkt, 17)
	if !ok {
		x.counts.drop(reasonMalformed)
		return
	}
	x.udp.take(raw, false)
}

// take relays raw, one UDP datagram a leaf sent, whole in one packet, which
// the lane's fast path and a reassembled datagram of the stack's hand here.
// dontFragment is whether the socket sending it may not fragment it.
func (u *udpRelay) take(raw []byte, dontFragment bool) {
	d, ok := readDatagram(raw)
	if !ok {
		u.x.counts.drop(reasonMalformed)
		return
	}
	u.carry(raw, d, dontFragment)
}

// carry relays d, the datagram raw holds, as take and takeUDP read it. The
// checksum is checked first on both of the relay's paths, since the socket
// computes a new one: a damaged datagram is dropped and counted, answered
// with no error, and touches no mapping (RFC 1122 section 4.1.3.4).
func (u *udpRelay) carry(raw []byte, d datagram, dontFragment bool) {
	switch {
	case !d.checksumValid():
		u.x.counts.drop(reasonUDPChecksum)
		return
	case u.x.heldDestination(d.to.Addr()):
		u.hairpin(raw, d)
		return
	}
	m, dst, reason := u.open(d.from, d.to)
	if dst == nil {
		u.refuse(raw, reason)
		return
	}
	u.deliver(raw, d, m, dst, dontFragment)
}

// deliver sends d, which raw holds, on dst, m's socket toward d's server as
// open handed it over. Where the exit closed the socket since, as a pass
// ending what is past its time or an ended mapping does, the datagram
// crossing that close opens it once more and is sent once more.
func (u *udpRelay) deliver(raw []byte, d datagram, m *mapping, dst *destination, dontFragment bool) {
	refused, closed := u.send(raw, d, dst, dontFragment)
	if closed {
		var reason string
		if m, dst, reason = u.open(d.from, d.to); dst == nil {
			u.refuse(raw, reason)
			return
		}
		if refused, closed = u.send(raw, d, dst, dontFragment); closed {
			u.x.counts.drop(reasonClosed)
		}
	}
	if refused && u.gone(m) {
		u.end(m)
	}
}

// gone is whether m sits under auto on an address the host no longer holds,
// asked once a connect or a send on m failed, and of a mapping a hairpinned
// datagram would leave from on another address than the one it went to. Under
// a class the class names the address, and the mapping ends by its timer
// alone.
func (u *udpRelay) gone(m *mapping) bool {
	return !u.x.sourceFor(m.leaf.Addr()).IsValid() && !u.x.rt.Platform.Held(m.source, "")
}

// timeoutFor is how long a datagram to to keeps its mapping
func timeoutFor(to netip.AddrPort) time.Duration {
	if to.Port() == 53 {
		return dnsTimeout
	}
	return mappingTimeout
}

// elapsed is the time past epoch on the monotonic clock, the scale of every
// deadline
func (u *udpRelay) elapsed() time.Duration {
	return u.now().Sub(u.epoch)
}

// refresh keeps m at least to's time past now, the relay's elapsed time
func (m *mapping) refresh(now time.Duration, to netip.AddrPort) {
	next := int64(now + timeoutFor(to))
	for {
		old := m.deadline.Load()
		if next <= old || m.deadline.CompareAndSwap(old, next) {
			return
		}
	}
}

// open is the mapping of leaf and its socket toward to, each opened where it
// is not open yet, and why it refused where it did. A destination not open
// yet takes the leaf's mapping on the address it leaves from: the one its
// class names, else the one the route to to picks now. Each destination is one
// flow of the source's share and of the exit's total, RFC 6888 REQ-4 counting
// flows, and a mapping rides with its first: the flow is admitted before
// either opens, and a mapping this call opened that ends up with no
// destination is closed again, so a refused source holds no socket. A mapping
// this call did not open whose connect fails on an address the host no longer
// holds (gone) is ended, and the route read again. One this call opened is
// never ended so, which ends the loop.
func (u *udpRelay) open(leaf, to netip.AddrPort) (*mapping, *destination, string) {
	if m, dst := u.opened(leaf, to); dst != nil {
		return m, dst, ""
	}
	if reason, ok := u.x.flows.admit(leaf.Addr()); !ok {
		return nil, nil, reason
	}
	for {
		source, err := u.x.sourceToward(leaf.Addr(), to)
		if err != nil {
			u.x.flows.release(leaf.Addr())
			return nil, nil, socketReason(err)
		}
		m, created, reason := u.mapping(leaf, source)
		if m == nil {
			u.x.flows.release(leaf.Addr())
			return nil, nil, reason
		}
		dst, closed, opened, err := u.destination(m, to)
		gone := !created && err != nil && u.gone(m)
		if gone {
			u.end(m)
		}
		if closed || gone {
			continue
		}
		if !opened {
			u.x.flows.release(leaf.Addr())
		}
		if dst == nil && created {
			u.drop(m)
		}
		if err != nil {
			return m, nil, socketReason(err)
		}
		return m, dst, ""
	}
}

// opened is leaf's mapping holding a socket toward to and that socket, where
// one is open
func (u *udpRelay) opened(leaf, to netip.AddrPort) (*mapping, *destination) {
	u.mu.RLock()
	mappings, withdrawn := u.mappings[leaf], u.withdrawn
	u.mu.RUnlock()
	if withdrawn {
		return nil, nil
	}
	for _, m := range mappings {
		m.mu.RLock()
		dst := m.destinations[to]
		m.mu.RUnlock()
		if dst != nil {
			return m, dst
		}
	}
	return nil, nil
}

// mapping is leaf's mapping on source, opened where it has none, whether this
// call opened it, and why it refused
func (u *udpRelay) mapping(leaf netip.AddrPort, source netip.Addr) (*mapping, bool, string) {
	u.mu.RLock()
	m, withdrawn := on(u.mappings[leaf], source), u.withdrawn
	u.mu.RUnlock()
	switch {
	case withdrawn:
		return nil, false, reasonWithdrawn
	case m != nil:
		return m, false, ""
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	switch m := on(u.mappings[leaf], source); {
	case u.withdrawn:
		return nil, false, reasonWithdrawn
	case m != nil:
		return m, false, ""
	}
	receiving, err := u.listen(leaf, source)
	if err != nil {
		return nil, false, socketReason(err)
	}
	m = &mapping{leaf: leaf, source: source, port: uint16(receiving.LocalAddr().(*net.UDPAddr).Port), receiving: receiving, destinations: map[netip.AddrPort]*destination{}}
	m.deadline.Store(int64(u.elapsed() + mappingSweep))
	u.mappings[leaf] = append(slices.Clip(u.mappings[leaf]), m)
	u.ports[m.external()] = m
	u.readers.Add(1)
	go u.read(m, receiving, nil)
	return m, true, ""
}

// remove takes m out of the tables, and reports whether they still held it.
// u.mu is held.
func (u *udpRelay) remove(m *mapping) bool {
	mappings := u.mappings[m.leaf]
	i := slices.Index(mappings, m)
	switch {
	case i < 0:
		return false
	case len(mappings) == 1:
		delete(u.mappings, m.leaf)
	default:
		u.mappings[m.leaf] = slices.Concat(mappings[:i], mappings[i+1:])
	}
	delete(u.ports, m.external())
	return true
}

// drop ends m, which open opened and could give no destination, unless
// another datagram gave it one meanwhile
func (u *udpRelay) drop(m *mapping) {
	u.mu.Lock()
	defer u.mu.Unlock()
	m.mu.RLock()
	empty := len(m.destinations) == 0
	m.mu.RUnlock()
	if empty && u.remove(m) {
		u.close(m)
	}
}

// destination is m's socket toward to, opened where it has none, whether this
// call opened it, and why it failed. closed reports m ended before it could
// take the destination. The caller has admitted the flow a new one is. A new
// destination holds a deadline mappingSweep away before m holds it, so no
// pass that sees it ends it before its first datagram's time.
func (u *udpRelay) destination(m *mapping, to netip.AddrPort) (dst *destination, closed, opened bool, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if dst := m.destinations[to]; dst != nil || m.closed {
		return dst, m.closed, false, nil
	}
	conn, err := u.connect(m.port, m.source, to)
	if err != nil {
		return nil, false, false, err
	}
	dst = &destination{to: to, conn: conn}
	dst.deadline.Store(int64(u.elapsed() + mappingSweep))
	m.destinations[to] = dst
	u.readers.Add(1)
	go u.read(m, conn, dst)
	return dst, false, true, nil
}

// end ends m where the tables still hold it
func (u *udpRelay) end(m *mapping) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.remove(m) {
		u.close(m)
	}
}

// socketReason is why a socket's failure refused a flow: the descriptors where
// the process or the host has none left, the socket otherwise
func socketReason(err error) string {
	if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) {
		return reasonDescriptors
	}
	return reasonSocket
}

// refuse counts a datagram refused for reason, and answers it past the limit
// where a limit refused it
func (u *udpRelay) refuse(raw []byte, reason string) {
	u.x.refused(raw, reason)
	switch reason {
	case reasonShare, reasonShareHeld, reasonTotal, reasonDescriptors:
		u.x.answers.Answer(raw, netstack.ExitPastLimit, 0)
	}
}

// listen opens leaf's mapping's receiving socket on source, on a port of
// mappingPorts' that the host holds free, the first, so a leaf's port is kept
// where free and a port below 1024 stays below 1024 where one of the
// lowPortSearch after it is free, else on one the host gives. A port the
// process may not bind ends the search at one the host gives, since every
// other low port is refused alike. No other socket holds the port taken, since
// the socket binds without sharing it and shares it only once bound
// (shareMappingPort), so the mapping's destination sockets may bind the port
// too.
func (u *udpRelay) listen(leaf netip.AddrPort, source netip.Addr) (*net.UDPConn, error) {
	network := udpNetwork(leaf.Addr())
	var conn *net.UDPConn
	var err error
	refused := false
	for _, port := range mappingPorts(leaf.Port()) {
		if refused && port != 0 {
			continue
		}
		config := net.ListenConfig{Control: func(network, _ string, raw syscall.RawConn) error {
			return u.x.rt.Platform.Prepare(network, netip.AddrPort{}, raw)
		}}
		var pc net.PacketConn
		if pc, err = config.ListenPacket(context.Background(), network, netip.AddrPortFrom(source, port).String()); err == nil {
			conn = pc.(*net.UDPConn)
			break
		}
		if !portTaken(err) {
			return nil, err
		}
		refused = errors.Is(err, syscall.EACCES)
	}
	if err != nil {
		return nil, err
	}
	if err := onSocket(conn, shareMappingPort); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// mappingPorts is the ports a mapping of a leaf's port tries in turn: the
// leaf's, then for a port below 1024 the lowPortSearch ports below 1024 that
// follow it, 1023 followed by 1, as RFC 4787 REQ-3 (a) recommends a low port
// be mapped to a low port, then 0 for one the host gives
func mappingPorts(leaf uint16) []uint16 {
	ports := []uint16{leaf}
	if leaf > 0 && leaf < 1024 {
		for i := range uint16(lowPortSearch) {
			ports = append(ports, (leaf+i)%1023+1)
		}
	}
	return append(ports, 0)
}

// connect opens a mapping's socket toward to, on source and the mapping's
// port, connected, as the transport binds its pairs: beside the receiving
// socket, the kernel hands it to's datagrams alone, and the ICMP errors about
// them, which it queues. The socket sends a datagram of any size its family
// carries (fitDatagrams).
func (u *udpRelay) connect(port uint16, source netip.Addr, to netip.AddrPort) (*net.UDPConn, error) {
	prepare := func(network, _ string, raw syscall.RawConn) error {
		if err := u.x.rt.Platform.Prepare(network, to, raw); err != nil {
			return err
		}
		var set error
		if err := raw.Control(func(fd uintptr) {
			if set = shareMappingPort(int(fd)); set == nil {
				set = watchErrors(int(fd), to.Addr().Is6())
			}
			if set == nil {
				set = fitDatagrams(int(fd))
			}
		}); err != nil {
			return err
		}
		return set
	}
	dialer := net.Dialer{LocalAddr: net.UDPAddrFromAddrPort(netip.AddrPortFrom(source, port)), Control: prepare}
	conn, err := dialer.Dial(udpNetwork(to.Addr()), to.String())
	if err != nil {
		return nil, err
	}
	return conn.(*net.UDPConn), nil
}

// sourceToward is the address leaf's flow to to leaves from: the one leaf's
// class names, else under auto the one the host's route to to picks now
func (x *Exit) sourceToward(leaf netip.Addr, to netip.AddrPort) (netip.Addr, error) {
	if source := x.sourceFor(leaf); source.IsValid() {
		return source, nil
	}
	source, err := x.routeSource(to)
	return source.Unmap(), err
}

// routeSource is the address the host's route to to picks, read from a UDP
// socket connected to it through the platform's Prepare, which sends nothing
func (x *Exit) routeSource(to netip.AddrPort) (netip.Addr, error) {
	route := net.Dialer{Control: func(network, _ string, raw syscall.RawConn) error {
		return x.rt.Platform.Prepare(network, to, raw)
	}}
	probe, err := route.Dial(udpNetwork(to.Addr()), to.String())
	if err != nil {
		return netip.Addr{}, err
	}
	defer probe.Close()
	return probe.LocalAddr().(*net.UDPAddr).AddrPort().Addr(), nil
}

func udpNetwork(address netip.Addr) string {
	if address.Is4() {
		return "udp4"
	}
	return "udp6"
}

// onSocket runs set on conn's descriptor
func onSocket(conn *net.UDPConn, set func(fd int) error) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var setErr error
	if err := raw.Control(func(fd uintptr) { setErr = set(int(fd)) }); err != nil {
		return err
	}
	return setErr
}

// send sends d's payload toward its server and reports whether the host
// refused it (refused) or the exit closed the socket since open handed it
// over (closed). The socket fragments the datagram on the way out only where
// dontFragment is false, and failed gives the step past each failed write.
// dst's deadline moves before the first write, so whoever sees the datagram
// arrive reads the deadline it set, and is put back where the datagram did
// not leave (RFC 4787 section 4.3 counts a packet that crosses). A datagram
// the socket sent joins the record of the datagrams the exit wrote to dst's
// socket (keep), and one whose write failed joins it in failed, unless the
// exit had closed the socket.
func (u *udpRelay) send(raw []byte, d datagram, dst *destination, dontFragment bool) (refused, closed bool) {
	dst.mu.Lock()
	defer dst.mu.Unlock()
	end, mtu := writeAgain, 0
	if !dst.fragmentSet || dontFragment != dst.dontFragment {
		err := onSocket(dst.conn, func(fd int) error { return setDontFragment(fd, d.to.Addr().Is6(), dontFragment) })
		dst.dontFragment, dst.fragmentSet = dontFragment, err == nil
		if err != nil {
			end, mtu = u.failed(dst, raw, d, err, 0, dontFragment)
		}
	}
	before := dst.deadline.Swap(int64(u.elapsed() + timeoutFor(d.to)))
	for writes := 1; end == writeAgain; writes++ {
		_, err := dst.conn.Write(d.payload())
		if err == nil {
			dst.keep(raw, d)
			return false, false
		}
		end, mtu = u.failed(dst, raw, d, err, writes, dontFragment)
	}
	dst.deadline.Store(before)
	switch end {
	case endClosed:
		return false, true
	case endTooBig:
		u.x.answers.Answer(raw, netstack.ExitTooBig, mtu)
	case endPending:
		u.x.counts.drop(reasonPending)
	case endRefused:
		u.x.counts.drop(reasonUnsent)
		return true, false
	}
	return false, false
}

// writeEnd names the step send takes past a failed write of a datagram
type writeEnd uint8

const (
	// endRefused counts the datagram unsent and reports it refused,
	// endClosed reports its socket closed, endTooBig answers it too big, and
	// endPending counts it failed by pending errors
	endRefused writeEnd = iota
	endClosed
	endTooBig
	endPending
	// writeAgain writes the datagram once more
	writeAgain
)

// failed gives the step send takes past a failed write of d, which raw holds,
// to dst, and the MTU a too big answer carries. err is the failure, and
// writes the count of writes made, 0 where setting DF failed before any.
//
// A socket the exit closed ends the datagram as closed, and a failure before
// any write refuses it. Past a write the datagram joins the record of the
// datagrams the exit wrote to dst's socket (keep), and the errors the socket
// queued are relayed (relayErrors).
// A write of a datagram with DF that failed with EMSGSIZE is answered too big
// at the path's MTU where the datagram passes it (RFC 4787 REQ-13), and
// refused where no MTU reads. Within the MTU read, EMSGSIZE takes the step
// of any other errno an ICMP error hands.
//
// Those two apart, only an errno an ICMP error hands (icmpErrno) is written
// again, since an ICMP error about an earlier datagram fails the socket's
// next write with its errno whether or not its queue entry is still there.
// The first failed write with such an errno is written again whatever the
// queue held. A later one is written again only where the socket queued an
// error with it, which Linux alone queues, and the sendTries-th ends as
// pending.
//
// Every other failure refuses the datagram. On Linux a firewall rule of the
// host's output path fails the write with EPERM, so it ends at the first
// write. What XNU's pf hands a write it refuses is not read here, and an errno
// an ICMP error hands would be written twice. A failure past the first with
// nothing queued is refused whatever raised it: the host's own refusal of a
// route, which hands such errnos too, an ICMP error whose queue entry the
// kernel dropped, and on macOS, which queues none, any second failure.
func (u *udpRelay) failed(dst *destination, raw []byte, d datagram, err error, writes int, dontFragment bool) (writeEnd, int) {
	switch {
	case errors.Is(err, net.ErrClosed):
		return endClosed, 0
	case writes == 0:
		return endRefused, 0
	}
	dst.keep(raw, d)
	queued := u.relayErrors(dst)
	if u.drained != nil {
		queued = u.drained(queued)
	}
	if errors.Is(err, syscall.EMSGSIZE) && dontFragment {
		switch mtu := u.pathMTU(dst); {
		case mtu == 0:
			return endRefused, 0
		case udpHeadroom(d.to.Addr())+len(d.payload()) > mtu:
			return endTooBig, mtu
		}
	}
	switch {
	case !icmpErrno(err) || writes > 1 && !queued:
		return endRefused, 0
	case writes == sendTries:
		return endPending, 0
	}
	return writeAgain, 0
}

// pathMTU reads the socket's learned path MTU, else its scoped interface's
// MTU on Darwin and the current route's MTU on other platforms
func (u *udpRelay) pathMTU(dst *destination) int {
	ipv6 := dst.to.Addr().Is6()
	if mtu, err := socketPathMTU(dst.conn, ipv6); err == nil {
		return mtu
	}
	if u.boundMTU != nil {
		mtu, err := u.boundMTU(dst.conn, ipv6)
		if err == nil {
			return mtu
		}
		if dst.conn.RemoteAddr() != nil {
			return 0
		}
	}
	if link, ok, err := u.x.rt.Platform.Route(dst.to.Addr()); err == nil && ok {
		return link.MTU
	}
	return 0
}

func socketBoundMTU(conn *net.UDPConn, ipv6 bool) (int, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	level, option := unix.IPPROTO_IP, 25 // XNU IP_BOUND_IF
	if ipv6 {
		level, option = unix.IPPROTO_IPV6, 125 // XNU IPV6_BOUND_IF
	}
	var index int
	var readErr error
	if err := raw.Control(func(fd uintptr) { index, readErr = unix.GetsockoptInt(int(fd), level, option) }); err != nil {
		return 0, err
	}
	if readErr != nil {
		return 0, readErr
	}
	if index == 0 {
		return 0, syscall.ENETUNREACH
	}
	iface, err := net.InterfaceByIndex(index)
	if err != nil {
		return 0, err
	}
	return iface.MTU, nil
}

// icmpErrno is whether err is an errno a socket hands for an ICMP error it was
// told of, on either platform or on this one alone (platformICMPErrnos). XNU
// and Linux hand EHOSTUNREACH, ENETUNREACH and EMSGSIZE for a refusal of the
// host's own route too, and Linux EACCES.
func icmpErrno(err error) bool {
	is := func(errno syscall.Errno) bool { return errors.Is(err, errno) }
	return slices.ContainsFunc([]syscall.Errno{syscall.ECONNREFUSED, syscall.EHOSTUNREACH, syscall.ENETUNREACH, syscall.EHOSTDOWN, syscall.EMSGSIZE, syscall.EPROTO, syscall.EACCES, syscall.ENOPROTOOPT}, is) || slices.ContainsFunc(platformICMPErrnos, is)
}

// read hands m's leaf each datagram conn receives, conn being m's receiving
// socket, dst nil, or dst's socket, until conn closes. The receiving socket
// lets in only a datagram from an address m itself sent or hairpinned to
// (admits), and drops the rest. A reader holds a pooled buffer only while a
// datagram it read moves or while it relays the errors its socket queued, so
// a mapping at rest holds none, nor a reader waiting for dst.mu. A receive
// error leaves the socket open and ends no read, since only conn's close ends
// it, whatever errno the host hands for it: the ICMP errors dst's socket
// queued are relayed as relayErrors gives, and end no mapping (RFC 4787
// REQ-12).
func (u *udpRelay) read(m *mapping, conn *net.UDPConn, dst *destination) {
	defer u.readers.Done()
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	headroom := udpHeadroom(m.leaf.Addr())
	for {
		var (
			buf     *[]byte
			n       int
			from    netip.AddrPort
			readErr error
		)
		if err := raw.Read(func(fd uintptr) bool {
			buf = datagrams.Get().(*[]byte)
			window := (*buf)[headroom:cap(*buf)]
			var flags int
			var sa unix.Sockaddr
			n, _, flags, sa, readErr = unix.Recvmsg(int(fd), window, nil, unix.MSG_DONTWAIT)
			if readErr == nil && flags&unix.MSG_TRUNC != 0 {
				readErr = errTruncated
			}
			if readErr != nil {
				datagrams.Put(buf)
				buf = nil
			}
			from = sockaddrPort(sa)
			return !errors.Is(readErr, unix.EAGAIN)
		}); err != nil {
			return
		}
		switch {
		case errors.Is(readErr, errTruncated):
			u.x.counts.drop(reasonTruncated)
		case readErr != nil:
			if dst != nil {
				dst.mu.Lock()
				u.relayErrors(dst)
				dst.mu.Unlock()
			}
		case dst == nil && !m.admits(from.Addr()):
			u.x.counts.drop(reasonFiltered)
		default:
			ident := u.x.ident.Add(1)
			u.x.toLeaf(udpPacket((*buf)[:headroom+n], headroom, from, m.leaf, uint16(ident), u.x.hops(m.leaf.Addr().Is6())), ident)
		}
		if buf != nil {
			datagrams.Put(buf)
		}
	}
}

var errTruncated = errors.New("userspace: datagram past the buffer")

// relayErrors relays each ICMP error dst's socket queued (relay), which
// quotes no UDP header, empties the queue, and reports whether it held one.
// dst.mu is held.
func (u *udpRelay) relayErrors(dst *destination) bool {
	buf := datagrams.Get().(*[]byte)
	defer datagrams.Put(buf)
	queued := false
	_ = onSocket(dst.conn, func(fd int) error {
		drainErrors(fd, (*buf)[:cap(*buf)], func(e icmpError, prefix []byte, padded bool) {
			queued = true
			u.relay(dst, e, 0, prefix, padded)
		})
		return nil
	})
	return queued
}

// relay hands dst's leaf e, an ICMP error the host found about a datagram
// the exit wrote to dst's socket, sent or refused, quoting that datagram as
// quote gives, and drops one relayedError builds nothing of: an error of a
// type the leaf's family has none of, from an offender that is not one host,
// or about a datagram no error may answer. One on a socket the exit wrote
// nothing to is about no datagram of the exit's, and is counted. length is
// the UDP length the error quotes, 0 where it quotes no UDP header, prefix
// the payload it quotes, and padded whether an RFC 4884 extension's padding
// may end prefix. dst.mu is held.
func (u *udpRelay) relay(dst *destination, e icmpError, length uint16, prefix []byte, padded bool) {
	if dst.ipLen == 0 {
		u.x.counts.drop(reasonNotOurs)
		return
	}
	if relayed := relayedError(dst.quote(length, prefix, padded), e, prefix, u.x.hops(dst.to.Addr().Is6())); relayed != nil {
		u.x.link.send(relayed)
	}
}

// keep records d, the leaf's datagram raw holds, as one more datagram the
// exit wrote to dst's socket, whether the socket sent it or the host refused
// it. Where it is the first, keep records its IP and UDP header, the fixed
// IPv6 header alone where its extension headers pass ip's room. Past the
// first it marks the fields d carries otherwise than the first, so a field
// left unmarked is every written datagram's, and d's UDP length joins the
// shortest and the longest. dst.mu is held.
func (dst *destination) keep(raw []byte, d datagram) {
	ip, length := raw[:d.at], uint16(len(d.udp))
	if dst.ipLen == 0 {
		if len(ip) > len(dst.ip) {
			ip = ip[:40]
			dst.varied |= fieldOptions
		}
		dst.ipLen = uint8(copy(dst.ip[:], ip))
		copy(dst.udp[:], d.udp)
		dst.shortest, dst.longest = length, length
		return
	}
	dst.shortest, dst.longest = min(dst.shortest, length), max(dst.longest, length)
	kept := dst.ip[:dst.ipLen]
	same := func(field fields, equal bool) {
		if !equal {
			dst.varied |= field
		}
	}
	if kept[0]>>4 == 4 {
		same(fieldClass, kept[1] == ip[1])
		same(fieldIdent, kept[4] == ip[4] && kept[5] == ip[5])
		same(fieldFragment, kept[6] == ip[6] && kept[7] == ip[7])
		same(fieldHops, kept[8] == ip[8])
		same(fieldOptions, bytes.Equal(kept[20:], ip[20:]))
	} else {
		same(fieldClass, (kept[0]^ip[0])&0x0f == 0 && (kept[1]^ip[1])&0xf0 == 0)
		same(fieldFlow, (kept[1]^ip[1])&0x0f == 0 && kept[2] == ip[2] && kept[3] == ip[3])
		same(fieldHops, kept[7] == ip[7])
		same(fieldOptions, kept[6] == ip[6] && bytes.Equal(kept[40:], ip[40:]))
	}
	same(fieldLength, dst.udp[4] == d.udp[4] && dst.udp[5] == d.udp[5])
	same(fieldChecksum, dst.udp[6] == d.udp[6] && dst.udp[7] == d.udp[7])
}

// quote is the IP and UDP header of the datagram of dst's an ICMP error is
// about, one the socket sent or one the host refused. It holds the leaf's and
// the server's addresses and ports. A field every datagram the exit wrote to
// dst's socket carried alike holds that value, and a field they did not holds
// 0. Where their IPv4 options or IPv6 extension headers differed, or the
// first one's passed the 60 octets ip holds, the header holds none, with an
// IPv4 header length of 5 or an IPv6 next header of 17. Where their UDP
// lengths differed, the UDP length is the error's own: length, the one it
// quotes, which lies within the shortest and the longest, or where it quotes
// no UDP header (length 0) the 8 bytes of a header and prefix, the payload it
// quotes, held to the longest. Where padded, an RFC 4884 extension's padding
// may end prefix, and every zero octet at its end is left out of that count,
// the datagram's own among them. The IP length follows the UDP length and
// never wraps, since the header is as long as every written datagram's, or
// the fixed 20 or 40 octets, and the UDP length is within the longest
// written, whose own IP length fit its field. An IPv4 header's checksum is
// its own. dst.ipLen is not 0, and dst.mu is held.
func (dst *destination) quote(length uint16, prefix []byte, padded bool) []byte {
	ip := slices.Clone(dst.ip[:dst.ipLen])
	udp := dst.udp
	v4 := ip[0]>>4 == 4
	varied := func(field fields) bool { return dst.varied&field != 0 }
	switch {
	case varied(fieldOptions) && v4:
		ip = ip[:20]
		ip[0] = 4<<4 | 5
	case varied(fieldOptions):
		ip = ip[:40]
		ip[6] = 17
	}
	if v4 {
		if varied(fieldClass) {
			ip[1] = 0
		}
		if varied(fieldIdent) {
			ip[4], ip[5] = 0, 0
		}
		if varied(fieldFragment) {
			ip[6], ip[7] = 0, 0
		}
		if varied(fieldHops) {
			ip[8] = 0
		}
	} else {
		if varied(fieldClass) {
			ip[0], ip[1] = ip[0]&0xf0, ip[1]&0x0f
		}
		if varied(fieldFlow) {
			ip[1], ip[2], ip[3] = ip[1]&0xf0, 0, 0
		}
		if varied(fieldHops) {
			ip[7] = 0
		}
	}
	if varied(fieldLength) {
		if length == 0 {
			if padded {
				prefix = bytes.TrimRight(prefix, "\x00")
			}
			length = uint16(min(8+len(prefix), int(dst.longest)))
		}
		binary.BigEndian.PutUint16(udp[4:6], length)
	}
	if varied(fieldChecksum) {
		udp[6], udp[7] = 0, 0
	}
	size := len(ip) + int(binary.BigEndian.Uint16(udp[4:6]))
	if v4 {
		binary.BigEndian.PutUint16(ip[2:4], uint16(size))
		binary.BigEndian.PutUint16(ip[10:12], 0)
		binary.BigEndian.PutUint16(ip[10:12], ^uint16(packet.Sum(0, ip)))
	} else {
		binary.BigEndian.PutUint16(ip[4:6], uint16(size-40))
	}
	return append(ip, udp[:]...)
}

// relayedError is e answered to the leaf whose datagram's IP and UDP header
// kept holds, from e's offender with its type and code (RFC 5508 REQ-4, RFC
// 4787 REQ-12). It quotes kept, then as much of prefix, the payload the error
// quoted, as kept's UDP length holds, the whole within 576 bytes in IPv4 (RFC
// 1812 section 4.3.2.3) and 1280 in IPv6 (RFC 4443 section 2.4 (c)). An IPv4
// Fragmentation Needed carries e's MTU, a parameter problem its pointer, and
// any other IPv4 error zero past its checksum. An ICMPv6 error of any type
// below 128 carries the four octets past its checksum as e's info holds them.
// A type RFC 4443 does not name is relayed too, since such an error is passed
// on (its section 2.4 (a)). A type 1 or 3 carries the router's RFC 4884
// length attribute as it came, also where the exit cut the extension it
// names. The error carries the TTL or hop limit hops. nil for an IPv4 error
// of another type, an ICMPv6 informational message, an error from the other
// family, or one from an offender the mesh refuses as a source
// (packet.InvalidSource), which a ranet3 node drops wherever it meets it.
func relayedError(kept []byte, e icmpError, prefix []byte, hops uint8) []byte {
	if packet.InvalidSource(e.offender) {
		return nil
	}
	payload := int(binary.BigEndian.Uint16(kept[len(kept)-4:len(kept)-2])) - 8
	quote := append(append(make([]byte, 0, len(kept)+len(prefix)), kept...), prefix[:max(min(len(prefix), payload), 0)]...)
	switch {
	case kept[0]>>4 == 4 && e.offender.Is4():
		var rest uint32
		switch {
		case e.kind == 3 && e.code == 4:
			rest = uint32(uint16(e.info))
		case e.kind == 12:
			rest = e.info << 24
		case e.kind != 3 && e.kind != 11:
			return nil
		}
		return packet.Relayed(quote, e.offender, hops, e.kind, e.code, rest)
	case kept[0]>>4 == 6 && e.offender.Is6() && e.kind < 128:
		return srv6.Relayed(quote, e.offender, hops, e.kind, e.code, e.info)
	}
	return nil
}

// admits is whether m lets in a datagram from address: m itself holds a
// destination at it, or ever hairpinned a datagram to it, one of the host's
// (hairpinnedAddresses), whatever the port, RFC 4787 REQ-8's address
// dependent filtering, which a hairpinned datagram meets as one from outside
// does. The filter is m's and not its leaf's, which RFC 4787 section 5 defines
// it on, since the leaf's answer to a datagram another mapping let in leaves
// by the route, from that other mapping's address, and its error about it
// would quote that mapping.
func (m *mapping) admits(address netip.Addr) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.lets(address)
}

// lets is whether m lets in a datagram from address, the one predicate admits
// reads. m.mu is held.
func (m *mapping) lets(address netip.Addr) bool {
	return slices.Contains(m.hairpinnedAddresses, address) || m.sendsTo(address)
}

// hairpinTo records to, the host's address and port a datagram m hairpins
// went to: its address in m's filter where absent, and to as the latest of
// m's record, the oldest record giving way past hairpinRecord
func (m *mapping) hairpinTo(to netip.AddrPort) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !slices.Contains(m.hairpinnedAddresses, to.Addr()) {
		m.hairpinnedAddresses = append(m.hairpinnedAddresses, to.Addr())
	}
	if i := slices.Index(m.hairpinnedTo, to); i >= 0 {
		m.hairpinnedTo = append(m.hairpinnedTo[:i], m.hairpinnedTo[i+1:]...)
	} else if len(m.hairpinnedTo) == hairpinRecord {
		m.hairpinnedTo = append(m.hairpinnedTo[:0], m.hairpinnedTo[1:]...)
	}
	m.hairpinnedTo = append(m.hairpinnedTo, to)
}

// hairpinnedToward is whether m hairpinned a datagram to to, the host's
// address and port, as m's record still holds it
func (m *mapping) hairpinnedToward(to netip.AddrPort) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return slices.Contains(m.hairpinnedTo, to)
}

func sockaddrPort(sa unix.Sockaddr) netip.AddrPort {
	switch sa := sa.(type) {
	case *unix.SockaddrInet4:
		return netip.AddrPortFrom(netip.AddrFrom4(sa.Addr), uint16(sa.Port))
	case *unix.SockaddrInet6:
		return netip.AddrPortFrom(netip.AddrFrom16(sa.Addr).Unmap(), uint16(sa.Port))
	}
	return netip.AddrPort{}
}

// udpHeadroom is the IP and UDP headers ahead of a reply's payload in its
// buffer, of address's family
func udpHeadroom(address netip.Addr) int {
	if address.Is4() {
		return 20 + 8
	}
	return 40 + 8
}

// udpPacket writes the IP and UDP headers of a datagram from from to to in
// the headroom of buf, whose payload follows them, and returns the packet:
// with no DF, so the lane's session may cut an IPv4 one, hops its TTL or hop
// limit, and its checksum computed
func udpPacket(buf []byte, headroom int, from, to netip.AddrPort, ident uint16, hops uint8) []byte {
	pkt := buf
	udp := pkt[headroom-8:]
	binary.BigEndian.PutUint16(udp[0:2], from.Port())
	binary.BigEndian.PutUint16(udp[2:4], to.Port())
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	binary.BigEndian.PutUint16(udp[6:8], 0)
	checksum := ^uint16(transportSum(from.Addr(), to.Addr(), 17, udp))
	if checksum == 0 {
		checksum = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:8], checksum)
	leafHeader(pkt, from.Addr(), to.Addr(), 17, 0, hops, ident)
	return pkt
}

// leafHeader writes the IPv4 or IPv6 header of pkt, a packet the exit builds
// toward a leaf whose payload follows the header, from from to to: protocol
// its protocol or next header, ds its DS field, hops its TTL or hop limit,
// and an IPv4 one's identification ident, with no DF and its checksum
// computed
func leafHeader(pkt []byte, from, to netip.Addr, protocol, ds, hops byte, ident uint16) {
	if from.Is4() {
		h := pkt[:20]
		clear(h)
		h[0], h[1] = 4<<4|5, ds
		binary.BigEndian.PutUint16(h[2:4], uint16(len(pkt)))
		binary.BigEndian.PutUint16(h[4:6], ident)
		h[8], h[9] = hops, protocol
		copy(h[12:16], from.AsSlice())
		copy(h[16:20], to.AsSlice())
		binary.BigEndian.PutUint16(h[10:12], ^uint16(packet.Sum(0, h)))
		return
	}
	h := pkt[:40]
	clear(h)
	h[0], h[1] = 6<<4|ds>>4, ds<<4
	binary.BigEndian.PutUint16(h[4:6], uint16(len(pkt)-40))
	h[6], h[7] = protocol, hops
	copy(h[8:24], from.AsSlice())
	copy(h[24:40], to.AsSlice())
}

// toLeaf sends pkt, a packet the exit built toward a leaf, through the pump's
// lane, cut as its source cuts it where it is an IPv6 packet larger than the
// leaf's session carries (RFC 8200 section 4.5), ident naming its fragments.
// An IPv4 one goes whole, with no DF, for the lane to cut.
func (x *Exit) toLeaf(pkt []byte, ident uint32) {
	if pkt[0]>>4 == 6 {
		source, destination := netip.AddrFrom16([16]byte(pkt[8:24])), netip.AddrFrom16([16]byte(pkt[24:40]))
		if mtu := x.answers.MTU(source, destination); mtu > 0 && len(pkt) > mtu {
			if fragments, ok := packet.AppendFragments6(nil, pkt, mtu, ident); ok {
				for len(fragments) > 0 {
					size := 40 + int(binary.BigEndian.Uint16(fragments[4:6]))
					x.link.send(fragments[:size])
					fragments = fragments[size:]
				}
				return
			}
		}
	}
	x.link.send(pkt)
}

// hairpin carries d, a datagram toward an address the host holds, to the
// mapping holding its port there, from the address and port of the sender's
// mapping hairpinner picks (RFC 4787 REQ-9 (a)), where the target mapping lets
// that address in, as it would a datagram from outside, and drops and counts
// it otherwise. The sender's mapping records where d went, and lets its
// address in from then on. It refuses d as toward the host itself where no
// mapping holds the port, so no leaf reaches the host's own services.
func (u *udpRelay) hairpin(raw []byte, d datagram) {
	u.mu.RLock()
	target := u.ports[d.to]
	u.mu.RUnlock()
	if target == nil {
		u.x.refused(raw, reasonDestination)
		u.x.answers.Answer(raw, netstack.ExitProhibited, 0)
		return
	}
	headroom := udpHeadroom(d.to.Addr())
	sender, reason := u.hairpinFrom(d.from, d.to, target.leaf)
	if sender == nil {
		u.refuse(raw, reason)
		return
	}
	sender.refresh(u.elapsed(), d.to)
	from := sender.external()
	sender.hairpinTo(d.to)
	if !target.admits(from.Addr()) {
		u.x.counts.drop(reasonFiltered)
		return
	}
	buf := datagrams.Get().(*[]byte)
	defer datagrams.Put(buf)
	n := copy((*buf)[headroom:cap(*buf)], d.payload())
	ident := u.x.ident.Add(1)
	u.x.toLeaf(udpPacket((*buf)[:headroom+n], headroom, from, target.leaf, uint16(ident), u.x.hops(target.leaf.Addr().Is6())), ident)
}

// hairpinner is the address leaf's datagram to to, the host's address and
// port a mapping of targets' leaf holds, hairpins from, mappings being leaf's
// and targets the target leaf's as one reading took them, passing over the
// mappings of passed, in the order of the steps protocol-deviations.md, "The
// userspace exit", lists (RFC 4787 REQ-9 (a)). known finds the mapping of the
// list's second step, the one the target's leaf knows.
func (u *udpRelay) hairpinner(mappings, targets, passed []*mapping, leaf netip.Addr, to netip.AddrPort) netip.Addr {
	if source := u.x.sourceFor(leaf); source.IsValid() {
		return source
	}
	if m := known(mappings, targets, passed, to); m != nil {
		return m.source
	}
	if on(mappings, to.Addr()) != nil {
		return to.Addr()
	}
	for _, m := range mappings {
		if !slices.Contains(passed, m) {
			return m.source
		}
	}
	return to.Addr()
}

// known is the mapping of mappings, one leaf's, but those of passed, the
// target leaf's mappings (targets) know, nil where none does: first one whose
// address and port the target mapping, the one holding to, hairpinned to as
// its record still holds, else one whose address the target mapping's filter
// lets in, else one whose address and port another mapping of targets
// hairpinned to as its record holds. Of equals it is the one on to's address,
// then the oldest. Where the target mapping lets in any mapping of mappings
// but those of passed, the one known picks is such a mapping.
func known(mappings, targets, passed []*mapping, to netip.AddrPort) *mapping {
	best, rank := -1, -1
	for _, target := range targets {
		own := target.external() == to
		target.mu.RLock()
		for i, m := range mappings {
			if slices.Contains(passed, m) {
				continue
			}
			named := slices.Contains(target.hairpinnedTo, m.external())
			r := 0
			switch {
			case own && named:
				r = 4
			case own && target.lets(m.source):
				r = 2
			case !named:
				continue
			}
			if m.source == to.Addr() {
				r++
			}
			if r > rank || r == rank && i < best {
				best, rank = i, r
			}
		}
		target.mu.RUnlock()
	}
	if best < 0 {
		return nil
	}
	return mappings[best]
}

// hairpinFrom is leaf's mapping for a datagram it hairpins to to, the host's
// address and port a mapping of targetLeaf holds, on the address hairpinner
// picks from one reading of both leaves' mappings, opened where it has none,
// its hairpinned datagrams holding one flow of the source's share and of the
// exit's total from the first on, and why it refused. A mapping the order
// picks on an address the host does not answer for (gone) is passed over and
// the order asked again without it, so no hairpinned datagram leaves from it
// or refreshes it, and nothing here ends it: its timers do, or a send that
// fails. A mapping on to's address, which the caller found held, is not asked.
func (u *udpRelay) hairpinFrom(leaf, to, targetLeaf netip.AddrPort) (*mapping, string) {
	admitted := false
	var passed []*mapping
	for {
		u.mu.RLock()
		mappings, targets := u.mappings[leaf], u.mappings[targetLeaf]
		u.mu.RUnlock()
		source := u.hairpinner(mappings, targets, passed, leaf.Addr(), to)
		m := on(mappings, source)
		if m != nil && source != to.Addr() && u.gone(m) {
			passed = append(passed, m)
			continue
		}
		if m.hairpins() {
			if admitted {
				u.x.flows.release(leaf.Addr())
			}
			return m, ""
		}
		if !admitted {
			if reason, ok := u.x.flows.admit(leaf.Addr()); !ok {
				return nil, reason
			}
			admitted = true
		}
		m, _, reason := u.mapping(leaf, source)
		if m == nil {
			u.x.flows.release(leaf.Addr())
			return nil, reason
		}
		m.mu.Lock()
		closed, held := m.closed, m.hairpinned
		m.hairpinned = true
		m.mu.Unlock()
		switch {
		case closed:
			continue
		case held:
			u.x.flows.release(leaf.Addr())
		}
		return m, ""
	}
}

// fastLeafError is whether raw, a packet the lane's judgment delivers, is an
// ICMP error whole in one packet quoting a UDP datagram, as a leaf's error
// about a datagram a mapping delivered is
func fastLeafError(raw []byte) bool {
	switch raw[0] >> 4 {
	case 4:
		header := int(raw[0]&0x0f) * 4
		if raw[9] != 1 || binary.BigEndian.Uint16(raw[6:8])&0x3fff != 0 || len(raw) < header+8+20 {
			return false
		}
		quote := raw[header+8:]
		return (raw[header] == 3 || raw[header] == 11 || raw[header] == 12) && quote[0]>>4 == 4 && quote[9] == 17
	case 6:
		at, next, fragment, ok := icmp6At(raw)
		return ok && next == 58 && !fragment && len(raw) >= at+8+40 && raw[at] >= 1 && raw[at] <= 4 && raw[at+8]>>4 == 6 && raw[at+8+6] == 17
	}
	return false
}

// leafError carries raw, an ICMP error a leaf sent about a datagram one of
// its mappings delivered, to that datagram's server through the platform's
// raw socket, and ends no mapping. The quote names the server and the leaf's
// address and port, nothing of the mapping, so the error goes from the
// mapping toward (RFC 5508 REQ-5 (a)) picks: the one holding the socket
// toward the quoted server's address and port, else the one mapping of the
// leaf holding a socket toward the server's address. It quotes the server's
// datagram as that mapping received it, the quoted destination the mapping's
// address and port, the UDP checksum moved with them. An error about a
// datagram one mapping hairpinned to the leaf goes back to the sender's leaf
// (hairpinError) from the one mapping of the leaf whose address and port the
// sender's record still names and which lets the sender's address in
// (hairpinTarget). The error is dropped and counted as about no mapping
// (rfc5508.txt:767-769) where no mapping answers either way, where several
// of the leaf's mappings sent to the server's address and none holds its
// address and port, or several of the target leaf's mappings match a
// hairpinned error, since the quote names the leaf's address and port and
// nothing of the mapping, and where its source is not the quoted
// destination. An error whose ICMP checksum or quoted IPv4 header's checksum
// fails is dropped and counted before any checksum is written anew (RFC 5508
// REQ-3 (a) and (b)), as is one the platform has no raw socket to send.
func (u *udpRelay) leafError(raw []byte) {
	raw, version := packet.Payload(raw)
	header, quotedHeader := 40, 40
	if version == 4 {
		header = int(raw[0]&0x0f) * 4
	} else if version == 6 {
		at, next, fragment, ok := icmp6At(raw)
		if !ok || next != 58 || fragment {
			u.x.counts.drop(reasonMalformed)
			return
		}
		header = at
	}
	if version == 0 || len(raw) < header+8+20 {
		u.x.counts.drop(reasonMalformed)
		return
	}
	message := raw[header:]
	if version == 4 {
		quotedHeader = int(message[8]&0x0f) * 4
	}
	if quotedHeader < 20 || len(message) < 8+quotedHeader+8 {
		u.x.counts.drop(reasonMalformed)
		return
	}
	leafAddress, serverAddress := packetAddresses(raw)
	if version == 4 && packet.Sum(0, message) != 0xffff || version == 6 && transportSum(leafAddress, serverAddress, 58, message) != 0xffff {
		u.x.counts.drop(reasonICMPChecksum)
		return
	}
	if version == 4 && packet.Sum(0, message[8:8+quotedHeader]) != 0xffff {
		u.x.counts.drop(reasonQuotedChecksum)
		return
	}
	quote := message[8:]
	quotedFrom, quotedTo := packetAddresses(quote)
	udp := quote[quotedHeader:]
	server := netip.AddrPortFrom(quotedFrom, binary.BigEndian.Uint16(udp[0:2]))
	leaf := netip.AddrPortFrom(quotedTo, binary.BigEndian.Uint16(udp[2:4]))
	held := u.x.heldDestination(quotedFrom)
	u.mu.RLock()
	mappings := u.mappings[leaf]
	var sender *mapping
	if held {
		sender = u.ports[server]
	}
	u.mu.RUnlock()
	ok := quotedTo == leafAddress && quotedFrom == serverAddress
	if ok && sender.hairpins() {
		if target := hairpinTarget(mappings, sender); target != nil {
			u.hairpinError(message, quotedHeader, target, sender, diffserv(raw), u.x.hops(version == 6))
			return
		}
	}
	var m *mapping
	if ok {
		m = toward(mappings, server)
	}
	if m != nil && u.afterLeafErrorSelect != nil {
		u.afterLeafErrorSelect()
	}
	u.mu.RLock()
	defer u.mu.RUnlock()
	if m != nil && (u.withdrawn || toward(u.mappings[leaf], server) != m) {
		m = nil
	}
	switch {
	case m == nil:
		u.x.counts.dropUntracked(version == 6, reasonLeafErrorUnmapped)
	case u.x.rt.Platform.Raw == nil:
		u.x.counts.drop(reasonLeafErrorUnsent)
	default:
		if err := u.x.rt.Platform.Raw.Send(serverError(message, quotedHeader, server.Addr(), m.external(), diffserv(raw), u.x.hops(version == 6))); err != nil {
			u.x.counts.drop(reasonLeafErrorUnsent)
		}
	}
}

// hairpinError carries message, a leaf's ICMP error about a datagram that
// sender's mapping hairpinned to target's leaf, back to sender's leaf through
// the pump's lane, as RFC 5508 REQ-7 has a NAT carry a hairpinned error: the
// quote translated to the datagram the sender sent, from its leaf address and
// port to target's address and port, and the error from target's address to
// the sender's leaf, the quote's source after the translation (REQ-7 (a)). It
// carries ds and hops as serverError does.
func (u *udpRelay) hairpinError(message []byte, quotedHeader int, target, sender *mapping, ds, hops byte) {
	ident := u.x.ident.Add(1)
	u.x.toLeaf(rebuiltError(message, quotedHeader, sender.leaf, target.external(), target.source, sender.leaf.Addr(), ds, hops, uint16(ident)), ident)
}

// hairpins is whether m, where not nil, hairpins its leaf's datagrams
func (m *mapping) hairpins() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.hairpinned
}

// packetAddresses is the source and destination of raw, an IPv4 or IPv6
// header at least
func packetAddresses(raw []byte) (from, to netip.Addr) {
	if raw[0]>>4 == 4 {
		return netip.AddrFrom4([4]byte(raw[12:16])), netip.AddrFrom4([4]byte(raw[16:20]))
	}
	return netip.AddrFrom16([16]byte(raw[8:24])), netip.AddrFrom16([16]byte(raw[24:40]))
}

// toward is the mapping of mappings, one leaf's, a leaf's error about server's
// datagram leaves from (RFC 5508 REQ-5 (a)): the one holding the socket toward
// server, else the one mapping holding a socket toward server's address, nil
// where none or several do. Where two mappings sent to server's address the
// datagram may have come in through the one not holding server's socket, but
// the leaf sees one address and port for both, its own datagrams to server
// and its answer leave from the holder, and so does its error.
func toward(mappings []*mapping, server netip.AddrPort) *mapping {
	var near *mapping
	holders := 0
	for _, m := range mappings {
		m.mu.RLock()
		exact, address := m.destinations[server] != nil, m.sendsTo(server.Addr())
		m.mu.RUnlock()
		if exact {
			return m
		}
		if address {
			near, holders = m, holders+1
		}
	}
	if holders != 1 {
		return nil
	}
	return near
}

// hairpinTarget is the one mapping of mappings, one leaf's, whose address and
// port sender's record still names and which lets sender's address in, nil
// where none or several are
func hairpinTarget(mappings []*mapping, sender *mapping) *mapping {
	var target *mapping
	for _, m := range mappings {
		if sender.hairpinnedToward(m.external()) && m.admits(sender.source) {
			if target != nil {
				return nil
			}
			target = m
		}
	}
	return target
}

// sendsTo is whether m holds a socket toward address. m.mu is held.
func (m *mapping) sendsTo(address netip.Addr) bool {
	for to := range m.destinations {
		if to.Addr() == address {
			return true
		}
	}
	return false
}

// diffserv is the diffserv class of raw, an IPv4 or IPv6 packet: the DS
// field's upper six bits, in the place they hold in the field, its ECN bits
// clear
func diffserv(raw []byte) byte {
	if raw[0]>>4 == 4 {
		return raw[1] &^ 0x03
	}
	return (raw[0]<<4 | raw[1]>>4) &^ 0x03
}

// serverError is message, a leaf's ICMP error whose quoted datagram's IP
// header is quotedHeader long, rebuilt from outside's address to server, the
// quoted destination outside. It carries ds, the diffserv class of the leaf's
// error it answers, as RFC 5508 section 7.7 has a NAT do: "When generating an
// ICMP message, a NAT device SHOULD copy the diffserv class of the message
// that causes the sending of the ICMP error message." Its TTL or hop limit
// is hops.
func serverError(message []byte, quotedHeader int, server netip.Addr, outside netip.AddrPort, ds, hops byte) []byte {
	quote := message[8:]
	quotedFrom, _ := packetAddresses(quote)
	return rebuiltError(message, quotedHeader, netip.AddrPortFrom(quotedFrom, binary.BigEndian.Uint16(quote[quotedHeader:])), outside, outside.Addr(), server, ds, hops, 0)
}

// rebuiltError is message, an ICMP error whose quoted UDP datagram's IP header
// is quotedHeader long, rebuilt from from to to with the DS field ds and the
// TTL or hop limit hops: the quoted datagram's source quotedFrom and its
// destination quotedTo, the quoted IPv4 header's checksum computed again, the
// UDP checksum moved with the addresses and the ports as RFC 1624 moves one,
// and the error's own checksum computed again. An IPv4 one's identification
// is ident.
func rebuiltError(message []byte, quotedHeader int, quotedFrom, quotedTo netip.AddrPort, from, to netip.Addr, ds, hops byte, ident uint16) []byte {
	header, source := 40, 8
	if to.Is4() {
		header, source = 20, 12
	}
	size := len(to.AsSlice())
	out := make([]byte, header+len(message))
	icmp := out[header:]
	copy(icmp, message)
	quote := icmp[8:]
	udp := quote[quotedHeader:]
	addresses := quote[source : source+2*size]
	translated := append(quotedFrom.Addr().AsSlice(), quotedTo.Addr().AsSlice()...)
	if checksum := binary.BigEndian.Uint16(udp[6:8]); checksum != 0 || to.Is6() {
		checksum = moved(checksum, addresses, translated)
		checksum = packet.AdjustChecksum(checksum, binary.BigEndian.Uint16(udp[0:2]), quotedFrom.Port(), false)
		if checksum = packet.AdjustChecksum(checksum, binary.BigEndian.Uint16(udp[2:4]), quotedTo.Port(), false); checksum == 0 {
			checksum = 0xffff
		}
		binary.BigEndian.PutUint16(udp[6:8], checksum)
	}
	copy(addresses, translated)
	binary.BigEndian.PutUint16(udp[0:2], quotedFrom.Port())
	binary.BigEndian.PutUint16(udp[2:4], quotedTo.Port())
	binary.BigEndian.PutUint16(icmp[2:4], 0)
	if to.Is4() {
		binary.BigEndian.PutUint16(quote[10:12], 0)
		binary.BigEndian.PutUint16(quote[10:12], ^uint16(packet.Sum(0, quote[:quotedHeader])))
		binary.BigEndian.PutUint16(icmp[2:4], ^uint16(packet.Sum(0, icmp)))
		leafHeader(out, from, to, 1, ds, hops, ident)
		return out
	}
	binary.BigEndian.PutUint16(icmp[2:4], ^uint16(transportSum(from, to, 58, icmp)))
	leafHeader(out, from, to, 58, ds, hops, ident)
	return out
}

// moved is checksum once the 16 bit words of from it covers became to's
func moved(checksum uint16, from, to []byte) uint16 {
	for i := 0; i+1 < len(from); i += 2 {
		checksum = packet.AdjustChecksum(checksum, binary.BigEndian.Uint16(from[i:]), binary.BigEndian.Uint16(to[i:]), false)
	}
	return checksum
}

// expire ends each destination past its time, and each mapping left with none
// whose own deadline is past too, so a mapping ends with the last of its
// destinations and its hairpinned datagrams. It reads the relay's clock, which
// set every deadline, and not the sweep's time, which may carry a wall reading
// alone.
func (u *udpRelay) expire(_ time.Time) {
	at := int64(u.elapsed())
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, mappings := range u.mappings {
		for _, m := range mappings {
			m.mu.Lock()
			for to, dst := range m.destinations {
				if dst.deadline.Load() <= at {
					delete(m.destinations, to)
					_ = dst.conn.Close()
					u.x.flows.release(m.leaf.Addr())
				}
			}
			idle := len(m.destinations) == 0 && m.deadline.Load() <= at
			m.mu.Unlock()
			if idle {
				u.remove(m)
				u.close(m)
			}
		}
	}
}

// close ends m: its sockets closed and its flows given back
func (u *udpRelay) close(m *mapping) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	for to, dst := range m.destinations {
		delete(m.destinations, to)
		_ = dst.conn.Close()
		u.x.flows.release(m.leaf.Addr())
	}
	if m.hairpinned {
		u.x.flows.release(m.leaf.Addr())
	}
	_ = m.receiving.Close()
}

func (u *udpRelay) withdraw() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.withdrawn = true
	for _, mappings := range u.mappings {
		for _, m := range mappings {
			u.close(m)
		}
	}
	clear(u.mappings)
	clear(u.ports)
}

func (u *udpRelay) resume() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.withdrawn = false
}
