// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package egresstest

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// Flow is a flow a backend tracks, as Arm.Flows reads it
type Flow struct {
	// Protocol is the flow's transport protocol, and From and To its ends as
	// its first packet left its source, an echo's identifier in place of both
	// ports
	Protocol byte
	From, To netip.AddrPort
	// Phase is a TCP flow's
	Phase Phase
	// Left is how long the backend keeps the flow from the reading on with no
	// packet more, rounded down to the second
	Left time.Duration
}

// Phase is where a TCP flow stands, as RFC 5382 section 5 tells its phases
// apart: opening until each end has acknowledged the other's SYN,
// established until a FIN has gone each way, half closed among them, and
// closing after
type Phase int

const (
	// NoPhase is a flow of another protocol, and a TCP flow closed or reset,
	// which REQ-5 leaves out
	NoPhase Phase = iota
	Opening
	Established
	Closing
)

func (p Phase) String() string {
	switch p {
	case Opening:
		return "opening"
	case Established:
		return "established"
	case Closing:
		return "closing"
	}
	return "no phase"
}

// timer is a flow a step opened, the phase it leaves it in and the floor of
// its idle timer, which the backend owes the flow where held is set and keeps
// it below where held is not
type timer struct {
	protocol byte
	from     netip.Addr
	to       netip.AddrPort
	phase    Phase
	floor    time.Duration
	held     bool
	// byLeaf matches a flow by its leaf's end alone, an echo of a backend that
	// terminates, which sends to every server from one socket a leaf's address
	// and identifier own
	byLeaf bool
}

// timers holds each flow a step leaves idle, read rather than waited out, to
// the floor RFC 4787 REQ-5, RFC 5382 REQ-5 and RFC 5508 REQ-2 set where the
// exit translates it, out of the mesh under a class that translates and into
// it under return whatever the class, and below that floor where it does not
// and for a datagram to a resolver, as REQ-5a lets it. Under a class that
// translates it also holds an answered UDP flow out of the mesh to
// answeredFloor. A backend that terminates carries nothing into the mesh and
// none of the host's own traffic, so it runs neither those flows nor the
// exit's own address.
func (r *rows) timers(t *testing.T) {
	t.Run("udp with no answer", func(t *testing.T) { r.timerOut(t, unansweredPort, r.class != None) })
	t.Run("udp to a resolver", func(t *testing.T) { r.timerOut(t, resolverPort, false) })
	if r.class != None {
		t.Run("udp answered", r.timerAnswered)
	}
	t.Run("tcp opening", r.timerOpening)
	t.Run("tcp holding data unacknowledged", r.timerUnacked)
	t.Run("tcp half closed", r.timerHalfClosed)
	t.Run("tcp closing", r.timerClosing)
	if !r.terminates && r.class != None && r.exit.reordered != nil {
		t.Run("tcp closing with the server's fin ahead of its acknowledgment", r.timerReordered)
	}
	t.Run("echo", r.timerEcho)
	if r.terminates {
		r.verdict()
		return
	}
	t.Run("udp from the exit's own mesh address", r.timerOwnAddress)
	t.Run("udp into the mesh with no answer", func(t *testing.T) { r.timerInto(t, intoPort, true) })
	t.Run("udp into the mesh to a resolver", func(t *testing.T) { r.timerInto(t, resolverPort, false) })
	t.Run("tcp into the mesh opening", r.timerIntoOpening)
	t.Run("echo into the mesh", r.timerIntoEcho)
	r.verdict()
}

// timerOut has the leaf send the server a datagram at port, which the server
// reads and never answers
func (r *rows) timerOut(t *testing.T, port uint16, held bool) {
	to := netip.AddrPortFrom(r.family.Server, port)
	began := time.Now()
	r.sendUnanswered(t, r.network.Leaf, netip.Addr{}, to)
	r.keeps(t, began, timer{protocol: syscall.IPPROTO_UDP, from: r.family.Leaf, to: to, floor: udpFloor, held: held})
}

// timerAnswered has the server answer the leaf's datagram, and the leaf send
// again once the flow has lasted answeredAge
func (r *rows) timerAnswered(t *testing.T) {
	to := netip.AddrPortFrom(r.family.Server, answeredPort)
	server, leaf := r.listenUDP(t, to), r.dialUDP(t, to)
	sent := []byte("answered over " + r.family.Name)
	outside := receiveFrom(t, udpReader(server), sent, func() { _, _ = leaf.Write(sent) })
	answer := []byte("the answer over " + r.family.Name)
	receiveFrom(t, udpReader(leaf), answer, func() { _, _ = server.WriteToUDPAddrPort(answer, outside) })
	time.Sleep(answeredAge)
	began := time.Now()
	again := []byte("sent again over " + r.family.Name)
	receiveFrom(t, udpReader(server), again, func() { _, _ = leaf.Write(again) })
	r.keeps(t, began, timer{protocol: syscall.IPPROTO_UDP, from: r.family.Leaf, to: to, floor: answeredFloor, held: true})
}

// timerOpening connects to an address nothing holds, whose SYN the router
// answers host unreachable, so the flow stays as its SYN left it. A backend
// that terminates ends the leaf's connection with its own failed dial, so it
// holds no flow for it.
func (r *rows) timerOpening(t *testing.T) {
	to := netip.AddrPortFrom(r.family.NoHost, openingPort)
	began := time.Now()
	if conn, err := tryDial(r.network.Leaf, netip.AddrPort{}, to, stepBudget); err == nil {
		_ = conn.Close()
		t.Fatalf("the leaf connected to %s, which nothing holds", to)
	}
	if r.terminates {
		r.keepsNone(t, syscall.IPPROTO_TCP, r.family.Leaf, to)
		return
	}
	r.keeps(t, began, timer{protocol: syscall.IPPROTO_TCP, from: r.family.Leaf, to: to, phase: Opening, floor: transitoryFloor, held: r.class != None})
}

// timerUnacked has the leaf send data the server reads, which carries the
// leaf's end of the handshake past a backend that terminates, since the server
// accepts once the backend's own dial is up, then the server send data whose
// acknowledgment the leaf's path loses
func (r *rows) timerUnacked(t *testing.T) {
	to := netip.AddrPortFrom(r.family.Server, unackedPort)
	leaf, server := r.connect(t, listen(t, r.network.Server, to), to, netip.AddrPort{})
	opened := []byte("opened over " + r.family.Name)
	write(t, leaf, opened)
	readFull(t, server, opened)
	r.withhold(t, addrPort(leaf.LocalAddr()), addrPort(leaf.RemoteAddr()))
	began := time.Now()
	data := []byte("never acknowledged over " + r.family.Name)
	write(t, server, data)
	readFull(t, leaf, data)
	r.keeps(t, began, timer{protocol: syscall.IPPROTO_TCP, from: r.family.Leaf, to: to, phase: Established, floor: establishedFloor, held: r.class != None})
}

// timerHalfClosed has the server close its sending side, after which data can
// still go from the leaf
func (r *rows) timerHalfClosed(t *testing.T) {
	to := netip.AddrPortFrom(r.family.Server, halfClosedPort)
	leaf, server := r.connect(t, listen(t, r.network.Server, to), to, netip.AddrPort{})
	began := time.Now()
	if err := server.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	readToEnd(t, leaf, nil)
	r.keeps(t, began, timer{protocol: syscall.IPPROTO_TCP, from: r.family.Leaf, to: to, phase: Established, floor: establishedFloor, held: r.class != None})
}

// timerClosing closes the leaf's write side and withholds its acknowledgment
// of the server's FIN, then checks the closing flow. Where the backend
// forwards, the server's acknowledgment of the leaf's FIN crosses the exit
// before the server sends its own FIN, since connection tracking takes an
// acknowledgment in LAST_ACK to TIME_WAIT, and one the FIN overtakes on the
// way would end the closing phase before the reading. The userspace adapter
// supplies untimed, so its four-minute floor is not checked here. In
// userspace/closing_test.go, TestLastAckEndsWithoutAcknowledgments and
// TestClosingEndsWithoutAcknowledgments check silent expiry, and
// TestClosingEndsDespiteAcknowledgedProbes checks the user timeout's boundary.
func (r *rows) timerClosing(t *testing.T) {
	to := netip.AddrPortFrom(r.family.Server, closingPort)
	leaf, server := r.connect(t, listen(t, r.network.Server, to), to, netip.AddrPort{})
	back, handed := len(r.network.Back()), r.exit.handedCount()
	if err := leaf.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	readToEnd(t, server, nil)
	if !r.terminates {
		r.acknowledged(t, back, handed, addrPort(leaf.LocalAddr()), to)
	}
	r.withhold(t, addrPort(leaf.LocalAddr()), addrPort(leaf.RemoteAddr()))
	began := time.Now()
	if err := server.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	readToEnd(t, leaf, nil)
	r.keeps(t, began, timer{protocol: syscall.IPPROTO_TCP, from: r.family.Leaf, to: to, phase: Closing, floor: transitoryFloor, held: r.class != None})
}

// timerReordered sends the server's acknowledgment of the leaf's FIN behind
// its FIN while the leaf's final ACK is lost. It then retransmits the server's
// FIN and waits for the server to take the leaf's final ACK, checking the flow
// at each crossing. It holds the backend to the phase and the timer its arm
// records (Arm.ReorderedClose) exactly, so a change either way fails.
func (r *rows) timerReordered(t *testing.T) {
	to := netip.AddrPortFrom(r.family.Server, reorderedPort)
	leaf, server := r.connect(t, listen(t, r.network.Server, to), to, netip.AddrPort{})
	hops := ipv4.NewConn(server).SetTTL
	if r.v6() {
		hops = ipv6.NewConn(server).SetHopLimit
	}
	if err := hops(heldHops); err != nil {
		t.Fatalf("have the server send at hop limit %d: %v", heldHops, err)
	}
	from, outside := addrPort(leaf.LocalAddr()), addrPort(server.RemoteAddr())
	back, handed := len(r.network.Back()), r.exit.handedCount()
	if err := leaf.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	readToEnd(t, server, nil)
	end, _, ok := nextSequence(r.exit.handedSince(handed), from, to)
	if !ok {
		t.Fatalf("no segment from %s to %s reached the exit", from, to)
	}
	release := r.withhold(t, from, to)
	began := time.Now()
	if err := server.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	readToEnd(t, leaf, nil)
	// the server's first segment back that acknowledges the leaf's FIN is its
	// own FIN, which sets the bit 0x01
	var fin []byte
	for _, packet := range r.network.Back()[back:] {
		if p, ok := tcpSegment(packet, to, from); ok && binary.BigEndian.Uint32(p.payload[8:]) == end {
			fin = p.payload
			break
		}
	}
	switch {
	case fin == nil:
		t.Fatalf("no segment from %s acknowledging %d came back to %s", to, end, from)
	case fin[13]&0x01 == 0:
		t.Fatalf("the server's acknowledgment of the leaf's FIN came back to %s ahead of the server's FIN, where its path loses it", from)
	}
	seq := binary.BigEndian.Uint32(fin[4:])
	sent := segment(to, outside, seq, end, 0x10, nil)
	if _, err := r.serverIP(t, syscall.IPPROTO_TCP, r.family.Server).WriteToIP(sent[headerLength(sent):], &net.IPAddr{IP: outside.Addr().AsSlice()}); err != nil {
		t.Fatalf("send the server's acknowledgment of the leaf's FIN to %s: %v", outside, err)
	}
	crossed := func(packet []byte) bool {
		p, ok := tcpSegment(packet, to, from)
		// ACK set and FIN, SYN and RST clear, the bits 0x10, 0x01, 0x02 and 0x04
		return ok && p.payload[13]&0x17 == 0x10 && binary.BigEndian.Uint32(p.payload[4:]) == seq && binary.BigEndian.Uint32(p.payload[8:]) == end
	}
	for deadline := time.Now().Add(stepBudget); !slices.ContainsFunc(r.network.Back()[back:], crossed); time.Sleep(pollInterval) {
		if time.Now().After(deadline) {
			t.Fatalf("no acknowledgment of the leaf's FIN sent from %s after its FIN came back to %s within %s", to, from, stepBudget)
		}
	}
	recorded := r.exit.reordered
	got := r.tracked(t, timer{protocol: syscall.IPPROTO_TCP, from: r.family.Leaf, to: to})
	// a timer set since began lists at most what it was set to, and more than
	// that less this
	bound := time.Since(began) + leftRounding
	if got.Phase != recorded.Phase {
		t.Errorf("the backend holds the flow %s, want %s as its arm records", got.Phase, recorded.Phase)
	}
	if got.Left > recorded.Timer || got.Left+bound <= recorded.Timer {
		t.Errorf("the backend keeps the flow idle %s more, want what is left of the %s its arm records", got.Left, recorded.Timer)
	}
	t.Logf("%s left, %s, as its arm records: %s", got.Left, got.Phase, recorded.Reason)
	finPacket := segment(to, outside, seq, end, 0x11, nil)
	sendFIN := func() {
		t.Helper()
		if _, err := r.serverIP(t, syscall.IPPROTO_TCP, r.family.Server).WriteToIP(finPacket[headerLength(finPacket):], &net.IPAddr{IP: outside.Addr().AsSlice()}); err != nil {
			t.Fatalf("retransmit the server's FIN: %v", err)
		}
	}
	for attempt := range 2 {
		mark := len(r.network.Back())
		handed := r.exit.handedCount()
		began = time.Now()
		sendFIN()
		retransmitted := func(packet []byte) bool {
			p, ok := tcpSegment(packet, to, from)
			return ok && p.payload[13]&0x17 == 0x11 && binary.BigEndian.Uint32(p.payload[4:]) == seq
		}
		for deadline := time.Now().Add(stepBudget); !slices.ContainsFunc(r.network.Back()[mark:], retransmitted); time.Sleep(pollInterval) {
			if time.Now().After(deadline) {
				t.Fatal("the server's retransmitted FIN did not cross the exit")
			}
		}
		got = r.tracked(t, timer{protocol: syscall.IPPROTO_TCP, from: r.family.Leaf, to: to})
		if got.Phase != recorded.Phase || got.Left > recorded.Timer || got.Left+time.Since(began)+leftRounding <= recorded.Timer {
			t.Errorf("after the server's retransmitted FIN the entry has %s left, %s, want the %s timer and %s", got.Left, got.Phase, recorded.Timer, recorded.Phase)
		}
		t.Logf("after the server's retransmitted FIN: %s left, %s", got.Left, got.Phase)
		if attempt == 0 {
			release()
			continue
		}
		acknowledgedFIN := func(packet []byte) bool {
			p, ok := tcpSegment(packet, from, to)
			return ok && p.payload[13]&0x17 == 0x10 && binary.BigEndian.Uint32(p.payload[8:]) == seq+1
		}
		for deadline := time.Now().Add(stepBudget); !slices.ContainsFunc(r.exit.handedSince(handed), acknowledgedFIN); time.Sleep(pollInterval) {
			if time.Now().After(deadline) {
				t.Fatal("the leaf's final ACK did not reach the exit after the server's retransmitted FIN")
			}
		}
		for deadline := time.Now().Add(stepBudget); ; time.Sleep(pollInterval) {
			taken, err := recorded.FinalACKTaken(server)
			if err != nil {
				t.Fatalf("read the server's state after the leaf's final ACK: %v", err)
			}
			if taken {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("the server did not take the leaf's final ACK within %s", stepBudget)
			}
		}
		got = r.tracked(t, timer{protocol: syscall.IPPROTO_TCP, from: r.family.Leaf, to: to})
		if got.Phase != recorded.Phase || got.Left > recorded.Timer || got.Left+time.Since(began)+leftRounding <= recorded.Timer {
			t.Errorf("after the leaf's final ACK the entry has %s left, %s, want the %s timer and %s", got.Left, got.Phase, recorded.Timer, recorded.Phase)
		}
		t.Logf("after the server took the leaf's final ACK: %s left, %s", got.Left, got.Phase)
	}
}

func (r *rows) timerEcho(t *testing.T) {
	protocol := byte(syscall.IPPROTO_ICMP)
	if r.v6() {
		protocol = syscall.IPPROTO_ICMPV6
	}
	began := time.Now()
	r.echoTo(t, r.family.Server, timersEchoID)
	r.keeps(t, began, timer{protocol: protocol, from: r.family.Leaf, to: netip.AddrPortFrom(r.family.Server, timersEchoID), floor: queryFloor, held: r.class != None, byLeaf: r.terminates})
}

// timerOwnAddress sends from the exit's own mesh address of the family, which
// leaves under the class the address falls in, as the leaf's would
func (r *rows) timerOwnAddress(t *testing.T) {
	own, to := r.ownMesh(t), netip.AddrPortFrom(r.family.Server, ownAddressPort)
	want := r.seen()
	if r.class == None {
		want = own
	}
	began := time.Now()
	if from := r.sendUnanswered(t, r.exit.host.Do, own, to); from.Addr() != want {
		t.Errorf("the server read the exit's own datagram from %s, want %s", from, want)
	}
	r.keeps(t, began, timer{protocol: syscall.IPPROTO_UDP, from: own, to: to, floor: udpFloor, held: r.class != None})
}

// ownMesh is the exit's own mesh address of the family
func (r *rows) ownMesh(t *testing.T) netip.Addr {
	i := slices.IndexFunc(r.exit.host.Mesh, func(a netip.Addr) bool { return a.Is6() == r.v6() })
	if i < 0 {
		t.Fatalf("the exit holds no mesh address in %s", r.family.Name)
	}
	return r.exit.host.Mesh[i]
}

// returned is the address the leaf reads a flow into the mesh from under
// return: the address of the family's class from every source, and the exit's
// own mesh address where no such class names one
func (r *rows) returned(t *testing.T) netip.Addr {
	if r.class == Address {
		return r.family.Class
	}
	return r.ownMesh(t)
}

// timerInto has the server send the leaf a datagram at port, which the leaf
// reads and never answers
func (r *rows) timerInto(t *testing.T, port uint16, held bool) {
	to := netip.AddrPortFrom(r.family.Leaf, port)
	leaf := r.bindUDP(t, to)
	// from the server's address of the family, of the several it holds
	local := net.UDPAddrFromAddrPort(netip.AddrPortFrom(r.family.Server, 0))
	server := open(t, r.network.Server, "open a socket of the server's to "+to.String(), func() (*net.UDPConn, error) {
		return net.DialUDP("udp", local, net.UDPAddrFromAddrPort(to))
	})
	sent := []byte("never answered into the mesh over " + r.family.Name)
	began := time.Now()
	if from := receiveFrom(t, udpReader(leaf), sent, func() { _, _ = server.Write(sent) }); from.Addr() != r.returned(t) {
		t.Errorf("the leaf read the server's datagram from %s, want %s", from, r.returned(t))
	}
	r.keeps(t, began, timer{protocol: syscall.IPPROTO_UDP, from: r.family.Server, to: to, floor: udpFloor, held: held})
}

// timerIntoOpening has the server connect to the leaf, whose answer the leaf's
// path loses, so the flow stays as the server's SYN left it
func (r *rows) timerIntoOpening(t *testing.T) {
	to := netip.AddrPortFrom(r.family.Leaf, intoOpeningPort)
	r.withhold(t, to, netip.AddrPort{})
	dialer := net.Dialer{Timeout: unansweredDial, LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(r.family.Server, 0))}
	began := time.Now()
	if err := r.network.Server(func() error {
		if conn, err := dialer.Dial("tcp", to.String()); err == nil {
			_ = conn.Close()
			return fmt.Errorf("the server connected to %s, whose answers are lost", to)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	r.keeps(t, began, timer{protocol: syscall.IPPROTO_TCP, from: r.family.Server, to: to, phase: Opening, floor: transitoryFloor, held: true})
}

// timerIntoEcho has the server send the leaf an echo, which the leaf answers
func (r *rows) timerIntoEcho(t *testing.T) {
	protocol, reply := byte(syscall.IPPROTO_ICMP), byte(ipv4.ICMPTypeEchoReply)
	if r.v6() {
		protocol, reply = syscall.IPPROTO_ICMPV6, byte(ipv6.ICMPTypeEchoReply)
	}
	raw := r.serverIP(t, int(protocol), r.family.Server)
	data := []byte("an echo into the mesh over " + r.family.Name)
	request := echo(r.family.Server, r.family.Leaf, intoEchoID, data)
	began := time.Now()
	if !until(func() {
		_, _ = raw.WriteToIP(request[headerLength(request):], &net.IPAddr{IP: r.family.Leaf.AsSlice()})
	}, func(by time.Time) bool {
		buf := make([]byte, readSize)
		for {
			if err := raw.SetReadDeadline(by); err != nil {
				return false
			}
			n, _, err := raw.ReadFromIP(buf)
			if err != nil {
				return false
			}
			if n >= 8 && buf[0] == reply && binary.BigEndian.Uint16(buf[4:]) == intoEchoID && bytes.Equal(buf[8:n], data) {
				return true
			}
		}
	}) {
		t.Fatalf("the server read no echo reply from %s within %s", r.family.Leaf, stepBudget)
	}
	r.keeps(t, began, timer{protocol: protocol, from: r.family.Server, to: netip.AddrPortFrom(r.family.Leaf, intoEchoID), floor: queryFloor, held: true})
}

// sendUnanswered sends a datagram to to from a socket opened in, bound to from
// where from is valid, which the server reads and never answers, and returns
// where the server read it from
func (r *rows) sendUnanswered(t *testing.T, in func(func() error) error, from netip.Addr, to netip.AddrPort) netip.AddrPort {
	server := r.listenUDP(t, to)
	var local *net.UDPAddr
	if from.IsValid() {
		local = net.UDPAddrFromAddrPort(netip.AddrPortFrom(from, 0))
	}
	conn := open(t, in, "open a socket to "+to.String(), func() (*net.UDPConn, error) {
		return net.DialUDP("udp", local, net.UDPAddrFromAddrPort(to))
	})
	sent := []byte("never answered over " + r.family.Name)
	return receiveFrom(t, udpReader(server), sent, func() { _, _ = conn.Write(sent) })
}

// acknowledged waits within stepBudget for a segment from server to leaf,
// among the packets back from the back'th on, that carries nothing but an
// acknowledgment of the last segment leaf handed the exit from the handed'th
// packet on
func (r *rows) acknowledged(t *testing.T, back, handed int, leaf, server netip.AddrPort) {
	t.Helper()
	end, _, ok := nextSequence(r.exit.handedSince(handed), leaf, server)
	if !ok {
		t.Fatalf("no segment from %s to %s reached the exit", leaf, server)
	}
	bare := func(packet []byte) bool {
		p, ok := parse(packet)
		// ACK set and FIN, SYN and RST clear, the bits 0x10, 0x01, 0x02 and 0x04
		return ok && p.protocol == syscall.IPPROTO_TCP && p.src == server.Addr() && p.dst == leaf.Addr() && len(p.payload) >= 20 &&
			binary.BigEndian.Uint16(p.payload) == server.Port() && binary.BigEndian.Uint16(p.payload[2:]) == leaf.Port() &&
			p.payload[13]&0x17 == 0x10 && binary.BigEndian.Uint32(p.payload[8:]) == end && len(p.payload) == transportLength(p)
	}
	for deadline := time.Now().Add(stepBudget); !slices.ContainsFunc(r.network.Back()[back:], bare); time.Sleep(pollInterval) {
		if time.Now().After(deadline) {
			t.Fatalf("no segment from %s acknowledging %d and carrying nothing else came back to %s within %s", server, end, leaf, stepBudget)
		}
	}
}

// withhold has the leaf's path lose each TCP segment from from, restricted
// to the destination to when to is valid, until release or test cleanup
func (r *rows) withhold(t *testing.T, from, to netip.AddrPort) func() {
	set := func(withheld func(packet []byte) bool) {
		r.exit.mu.Lock()
		defer r.exit.mu.Unlock()
		r.exit.withheld = withheld
	}
	set(func(packet []byte) bool {
		p, ok := parse(packet)
		if !ok || p.protocol != syscall.IPPROTO_TCP || p.src != from.Addr() || len(p.payload) < 4 || binary.BigEndian.Uint16(p.payload) != from.Port() {
			return false
		}
		return !to.IsValid() || p.dst == to.Addr() && binary.BigEndian.Uint16(p.payload[2:]) == to.Port()
	})
	release := func() { set(nil) }
	t.Cleanup(release)
	return release
}

// keeps reads the flows the backend tracks and holds want's to its phase and
// to its floor, its timer set last since began
func (r *rows) keeps(t *testing.T, began time.Time, want timer) {
	t.Helper()
	got := r.tracked(t, want)
	// what the timer was set to is below what it lists plus this
	bound := time.Since(began) + leftRounding
	if got.Phase != want.phase {
		t.Errorf("the backend holds the flow %s, want %s", got.Phase, want.phase)
	}
	switch reaches := got.Left+bound > want.floor; {
	case want.held && !reaches:
		t.Errorf("the backend keeps the flow idle %s more, which falls short of the %s floor", got.Left, want.floor)
	case !want.held && reaches:
		t.Errorf("the backend keeps the flow idle %s more, which may reach the %s floor it keeps such a flow below", got.Left, want.floor)
	}
	t.Logf("%s left, %s", got.Left, got.Phase)
}

// tracked reads the flows the backend tracks and answers want's
func (r *rows) tracked(t *testing.T, want timer) Flow {
	t.Helper()
	flows, err := r.flows(r.exit.host)
	if err != nil {
		t.Fatalf("read the flows the backend tracks: %v", err)
	}
	i := slices.IndexFunc(flows, func(f Flow) bool {
		if want.byLeaf {
			return f.Protocol == want.protocol && f.From == netip.AddrPortFrom(want.from, want.to.Port())
		}
		return f.Protocol == want.protocol && f.From.Addr() == want.from && f.To == want.to
	})
	if i < 0 {
		t.Fatalf("the backend tracks no flow of protocol %d from %s to %s among its %d", want.protocol, want.from, want.to, len(flows))
	}
	return flows[i]
}

// keepsNone reads the flows the backend tracks until none is of protocol from
// from to to, within stepBudget, since the backend gives a flow back just
// after its last packet toward the leaf
func (r *rows) keepsNone(t *testing.T, protocol byte, from netip.Addr, to netip.AddrPort) {
	t.Helper()
	for deadline := time.Now().Add(stepBudget); ; time.Sleep(pollInterval) {
		flows, err := r.flows(r.exit.host)
		if err != nil {
			t.Fatalf("read the flows the backend tracks: %v", err)
		}
		i := slices.IndexFunc(flows, func(f Flow) bool { return f.Protocol == protocol && f.From.Addr() == from && f.To == to })
		if i < 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the backend still holds the flow of protocol %d from %s to %s, %s, after its own connection ended", protocol, flows[i].From, to, flows[i].Phase)
		}
	}
}
