// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package egresstest

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/egress"
)

// sourceLimit is row 6, RFC 6888 REQ-4 and REQ-11: a source holds at most the
// share Status says the capability runs, a new flow past it is refused from the
// exit and dropped while the flows it holds and another source's go on, and
// Status counts each refusal. A source under none is held to no share: the
// exit translates none of its flows, so its flow past the share is carried and
// counted in Status.Untranslated, never as a refusal. The row will not fill
// conntrack's table where Status reads it. An arm whose count misses flows may
// carry up to carriedBound flows past the share ahead of the one it refuses,
// and every later check holds it to the share exactly.
func (r *rows) sourceLimit(t *testing.T) {
	status := r.exit.Status()
	limit := status.FlowsPerSource
	switch {
	case !r.family.Spare.IsValid():
		t.Fatal("the network gives the leaf no spare address")
	case limit != r.exit.cfg.SourceLimit():
		t.Fatalf("Status reads a limit of %d flows a source, want the %d the capability runs", limit, r.exit.cfg.SourceLimit())
	case limit <= 0 || spareFillPort+limit-1 > math.MaxUint16:
		t.Fatalf("Status reads a limit of %d flows a source, want one from 1 to the %d ports the spare address's flows leave from", limit, math.MaxUint16-spareFillPort+1)
	}
	if rules := status.Rules; rules != nil && rules.ConntrackCount != nil && rules.ConntrackMax != nil {
		count, most := *rules.ConntrackCount, *rules.ConntrackMax
		t.Logf("conntrack holds %d of its %d entries", count, most)
		if count+uint64(limit) >= most {
			t.Fatalf("conntrack holds %d of its %d entries, which a source's %d flows would fill", count, most, limit)
		}
	}
	before, mark := r.refused(status), r.exit.handedCount()
	to, refusedTo := netip.AddrPortFrom(r.family.Server, limitPort), netip.AddrPortFrom(r.family.Server, limitRefusedPort)
	server, refusedServer := r.listenUDP(t, to), r.listenUDP(t, refusedTo)
	held := r.spareHeld(status)
	if !t.Run("flows up to the limit", func(t *testing.T) { r.fill(t, server, to, limit-held) }) {
		return
	}
	if r.class.spareUnderNone() {
		t.Run("the next flow carried under none", func(t *testing.T) { r.carriedPast(t, refusedServer, refusedTo, before) })
		r.verdict()
		return
	}
	refused := []byte("past the limit over " + r.family.Name)
	next := uint16(spareRefusedPort)
	t.Run("the next flow refused", func(t *testing.T) {
		if missed := r.exit.misses; missed != nil {
			t.Logf("declared in %s: %s", missed.LimitsRow, missed.Reason)
		}
		var err error
		if next, err = r.nextRefused(refusedServer, refusedTo, refused, status); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("a later datagram of a flow it holds", func(t *testing.T) { r.later(t, server, to) })
	t.Run("a further flow refused", func(t *testing.T) {
		sent := datagram(netip.AddrPortFrom(r.family.Spare, spareFurtherPort), refusedTo, leafTTL, refused)
		r.answered(t, "refusal from the exit", sent, pastTheLimit, r.fromExit, 0)
		if from, ok := readOnce(refusedServer, refused, quietPeriod); ok {
			t.Errorf("the server read a datagram of a flow the limit refused from %s, which RFC 6888 REQ-11 has the exit drop", from)
		}
	})
	t.Run("a tcp connection refused at once", r.connectionRefused)
	t.Run("another source's flow", func(t *testing.T) {
		leaf := r.dialUDP(t, to)
		sent := []byte("from the leaf's own address over " + r.family.Name)
		if from := receiveFrom(t, udpReader(server), sent, func() { _, _ = leaf.Write(sent) }); from.Addr() != r.seen() {
			t.Errorf("the server read the leaf's own flow from %s, want %s", from, r.seen())
		}
	})
	t.Run("the refusals counted", func(t *testing.T) { r.counted(t, before, mark, next) })
	r.verdict()
}

// nextRefused sends the spare address's next flow past its share to to until
// the exit refuses it, and returns its port. Where the arm declares its count
// misses flows, the exit may carry the flow instead, which the socket server
// at to reads, and a fresh flow takes its place, up to carriedBound of them.
// before is Status before the share was filled.
func (r *rows) nextRefused(server *net.UDPConn, to netip.AddrPort, data []byte, before egress.Status) (uint16, error) {
	for carried := 0; ; carried++ {
		port := uint16(spareRefusedPort)
		if carried > 0 {
			port = uint16(spareCarriedPort + carried - 1)
		}
		flowData := limitFlowData(data, port)
		sent := datagram(netip.AddrPortFrom(r.family.Spare, port), to, leafTTL, flowData)
		err := r.answeredWithin("refusal from the exit", sent, pastTheLimit, r.fromExit, 0)
		if err == nil || r.exit.misses == nil {
			return port, err
		}
		if _, read := readOnce(server, flowData, quietPeriod); !read {
			return port, fmt.Errorf("%w, and the server read none of it", err)
		}
		if carried == carriedBound {
			return port, fmt.Errorf("the server read the spare address's %d flows past its share of %d, past the %d the row takes from an arm whose count misses flows%s",
				carried+1, before.FlowsPerSource, carriedBound, conntrackSince(before, r.exit.Status()))
		}
	}
}

// limitFlowData distinguishes a late copy of a carried flow from the next flow
func limitFlowData(data []byte, port uint16) []byte {
	return fmt.Appendf(nil, "%s from source port %d", data, port)
}

// conntrackSince names the host's conntrack count at before and at now, empty
// where Status reads none
func conntrackSince(before, now egress.Status) string {
	if before.Rules == nil || now.Rules == nil || before.Rules.ConntrackCount == nil || now.Rules.ConntrackCount == nil {
		return ""
	}
	return fmt.Sprintf(", and conntrack held %d entries before the share was filled and holds %d now", *before.Rules.ConntrackCount, *now.Rules.ConntrackCount)
}

// spareHeld is the flows the spare address holds where Status names a
// source's flows, those of the rows before this one counting toward its
// share, as the mapping a hairpinned datagram opened does
func (r *rows) spareHeld(status egress.Status) int {
	if status.Flows == nil {
		return 0
	}
	for _, s := range status.Flows.Sources {
		if s.Source == r.family.Spare {
			return s.Flows
		}
	}
	return 0
}

// fill opens the spare address's first count flows to the server at to, a
// datagram each, handed in batches the server's socket holds
func (r *rows) fill(t *testing.T, server *net.UDPConn, to netip.AddrPort, count int) {
	began := time.Now()
	var longest time.Duration
	buf := make([]byte, readSize)
	for first, size := 0, r.fillSize(); first < count; first += size {
		batchBegan := time.Now()
		var batch []string
		unread := map[string][]byte{}
		for i := first; i < min(first+size, count); i++ {
			data := fmt.Sprintf("flow %d of the spare address over %s", i, r.family.Name)
			batch = append(batch, data)
			unread[data] = datagram(netip.AddrPortFrom(r.family.Spare, uint16(spareFillPort+i)), to, leafTTL, []byte(data))
		}
		if !until(func() {
			var packets [][]byte
			for _, data := range batch {
				if packet, ok := unread[data]; ok {
					packets = append(packets, packet)
				}
			}
			r.exit.hand(packets)
		}, func(by time.Time) bool {
			if err := server.SetReadDeadline(by); err != nil {
				t.Fatal(err)
			}
			for len(unread) > 0 {
				n, _, err := server.ReadFromUDPAddrPort(buf)
				if err != nil {
					return false
				}
				delete(unread, string(buf[:n]))
			}
			return true
		}) {
			t.Fatalf("the server read %d of the spare address's first %d flows within %s", first+len(batch)-len(unread), count, stepBudget)
		}
		longest = max(longest, time.Since(batchBegan))
	}
	t.Logf("the spare address opened its %d flows %d at a time in %s, its longest batch in %s of the %s a batch may take", count, r.fillSize(), time.Since(began), longest, stepBudget)
}

// fillSize is how many of the spare address's flows fill hands at once
func (r *rows) fillSize() int {
	if r.exit.misses != nil {
		return missedFillBatch
	}
	return fillBatch
}

// later sends a datagram of the spare address's first flow right after its
// refused one. A limit judging every packet of a flow nothing has answered
// would refuse it while the source's count still holds the refused flow.
func (r *rows) later(t *testing.T, server *net.UDPConn, to netip.AddrPort) {
	data := []byte("a later datagram of the spare address's first flow over " + r.family.Name)
	sent := datagram(netip.AddrPortFrom(r.family.Spare, spareFillPort), to, leafTTL, data)
	back := len(r.network.Back())
	receiveFrom(t, udpReader(server), data, func() { r.exit.hand([][]byte{sent}) })
	for _, packet := range r.network.Back()[back:] {
		if a, ok := readAnswer(packet); ok && quotes(a.quote, sent) {
			t.Errorf("the later datagram was answered with type %d code %d from %s before a copy sent again reached the server", a.kind, a.code, a.from)
		}
	}
}

// connectionRefused connects from the spare address, whose SYN the limit
// refuses as it does a datagram, and the connect fails at once with the error
// a Linux leaf reads from each family's refusal, net/ipv4/icmp.c's for host
// unreachable and net/ipv6/icmp.c's for administratively prohibited, since its
// TCP gives up a connection still opening on either, net/ipv4/tcp_ipv4.c
func (r *rows) connectionRefused(t *testing.T) {
	to := netip.AddrPortFrom(r.family.Server, limitTCPPort)
	want := syscall.EHOSTUNREACH
	if r.v6() {
		want = syscall.EACCES
	}
	began := time.Now()
	conn, err := tryDial(r.network.Leaf, netip.AddrPortFrom(r.family.Spare, 0), to, stepBudget)
	took := time.Since(began)
	if conn != nil {
		_ = conn.Close()
	}
	switch {
	case !errors.Is(err, want):
		t.Errorf("a connection from %s to %s past its limit got %v, want %v", r.family.Spare, to, err, want)
	case took > reconnectBudget:
		t.Errorf("the connection from %s past its limit failed after %s, past %s, so its first SYN went unanswered", r.family.Spare, took, reconnectBudget)
	}
}

// carriedPast sends the spare address's flow past its share, which reaches the
// server at to under the spare address with no answer from the exit, and a
// pass that has read the chain since counts no refusal past before
func (r *rows) carriedPast(t *testing.T, server *net.UDPConn, to netip.AddrPort, before uint64) {
	data := []byte("past the share under none over " + r.family.Name)
	sent := datagram(netip.AddrPortFrom(r.family.Spare, spareRefusedPort), to, leafTTL, data)
	back := len(r.network.Back())
	sentAt := time.Now()
	if from := receiveFrom(t, udpReader(server), data, func() { r.exit.hand([][]byte{sent}) }); from.Addr() != r.family.Spare {
		t.Errorf("the server read the flow past the share from %s, want the spare address %s", from, r.family.Spare)
	}
	for _, packet := range r.network.Back()[back:] {
		if a, ok := readAnswer(packet); ok && quotes(a.quote, sent) {
			t.Errorf("the flow past the share under none was answered with type %d code %d from %s", a.kind, a.code, a.from)
		}
	}
	r.exit.awaitStatus(t, "a pass after the flow past the share", func(s egress.Status) bool { return s.PassAt.After(sentAt) })
	if got := r.refused(r.exit.Status()); got != before {
		t.Errorf("Status counts %d refused in %s, want the %d before the row, since no flow under none is refused", got, r.family.Name, before)
	}
}

// counted holds Status to a count of every packet the limit refused since
// mark, the next flow's from the port next, which the backend reads at its
// next pass
func (r *rows) counted(t *testing.T, before uint64, mark int, next uint16) {
	for deadline := time.Now().Add(stepBudget); ; time.Sleep(pollInterval) {
		want, got := before+r.refusedPackets(mark, next), r.refused(r.exit.Status())
		if got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("Status counts %d refused in %s, %d of them before the row, want the %d packets of the flows past the limit since", got, r.family.Name, before, want-before)
		}
	}
}

// refusedPackets is how many packets handed from the mark'th on belong to the
// spare address's flows past its limit: each copy of its refused datagrams,
// the next flow's from the port next and the further flow's, and each SYN of
// its connection
func (r *rows) refusedPackets(mark int, next uint16) uint64 {
	var n uint64
	for _, packet := range r.exit.handedSince(mark) {
		p, ok := parse(packet)
		if !ok || p.src != r.family.Spare || len(p.payload) < 2 {
			continue
		}
		if port := binary.BigEndian.Uint16(p.payload); p.protocol == syscall.IPPROTO_TCP || p.protocol == syscall.IPPROTO_UDP && (port == next || port == spareFurtherPort) {
			n++
		}
	}
	return n
}

// refused is the family's count of packets refused past the limit in s
func (r *rows) refused(s egress.Status) uint64 {
	if r.v6() {
		return s.Refused6
	}
	return s.Refused4
}
