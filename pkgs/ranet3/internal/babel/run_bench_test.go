// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/logtest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// fillRouteTable builds a speaker holding prefixes routes, each one learned
// from every neighbor, which is the shape a full mesh produces.
func fillRouteTable(tb testing.TB, neighbors, prefixes int) *Speaker {
	tb.Helper()
	// The table is built through the real acquisition path, which logs its
	// selections. Without this the measurement is interleaved with the
	// speaker's log lines.
	logtest.SetDefault(tb, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s, err := New(Config{}, Routes{}, Runtime{}, &netstack.Mesh{Routes: netstack.NewRouteTable()})
	if err != nil {
		tb.Fatal(err)
	}
	now := time.Now()
	var states []*neighborState
	for i := range neighbors {
		handle := s.AddPeer(&netstack.Peer{ID: fmt.Sprintf("peer%d", i)}, identity.Identity{})
		n := handle.state
		n.alive, n.lastHelloTime, n.helloInterval = true, now, 4*time.Second
		n.lastHelloHold = neighborHoldNow()
		n.haveReportedCost, n.reportedCost, n.ihuExpiry = true, 96, now.Add(time.Minute)
		n.ihuHoldExpiry = neighborHoldNow() + time.Minute
		states = append(states, n)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range prefixes {
		addr := netip.AddrFrom16([16]byte{0xfd, 0, byte(i >> 8), byte(i), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
		key := routeKey{dest: netip.PrefixFrom(addr, 128)}
		for j, n := range states {
			s.routes.update(n, key, advertisement{routerID: [8]byte{byte(j)}, seqno: 1, metric: uint16(100 + j)},
				time.Minute, now)
		}
	}
	if got := len(s.routes.entries); got != prefixes {
		tb.Fatalf("the table holds %d prefixes, want %d", got, prefixes)
	}
	return s
}

// BenchmarkRunLoopPass measures what one wake of the run loop costs, which is
// a reselection of every prefix in the table under the lock that also carries
// every neighbor's receive path, the hello emitter and route installation. It
// is the number wakeForPacketLocked exists for: a pass is affordable at the
// rate the timers ask for one, and not at the rate a neighbor can send.
func BenchmarkRunLoopPass(b *testing.B) {
	for _, prefixes := range []int{1000, maxRouteKeys} {
		b.Run(fmt.Sprintf("prefixes=%d", prefixes), func(b *testing.B) {
			s := fillRouteTable(b, 8, prefixes)
			b.ResetTimer()
			for b.Loop() {
				// The pass drains what it advertises, so without this every
				// iteration after the first measures a pass with the
				// advertise half absent.
				b.StopTimer()
				s.mu.Lock()
				for key := range s.routes.entries {
					s.routes.dirty[key] = struct{}{}
				}
				s.mu.Unlock()
				b.StartTimer()

				now := time.Now()
				s.mu.Lock()
				s.sweepExpiredLocked(now)
				actions := s.triggeredActions(now)
				actions = append(actions, s.starvedActions(now)...)
				actions = append(actions, s.retryStarvedLocked(now)...)
				_, _ = actions, s.deadlineLocked()
				s.mu.Unlock()
			}
		})
	}
}

// BenchmarkEmitDump is the other half of a pass: taking a place for every
// packet of a full dump and recording the undo of every prefix in it. The
// rollback is per packet, so the undos have to be split across the packets
// that carry them, and the split walks the list rather than rescanning it for
// each packet. See takeUndos.
//
// Every iteration starts from new peers, whose control budgets are empty, and
// from no neighbor owing anything. At maxRouteKeys a peer's control budget
// refuses the dump's packets past controlQueueSize, as it does in production,
// and their prefixes are rolled back into what the neighbor is owed.
func BenchmarkEmitDump(b *testing.B) {
	for _, prefixes := range []int{1000, maxRouteKeys} {
		b.Run(fmt.Sprintf("prefixes=%d", prefixes), func(b *testing.B) {
			s := fillRouteTable(b, 8, prefixes)
			// fillRouteTable's peers carry no transport, because nothing else
			// here sends. These do, so the reservation and the split across
			// packets are measured rather than skipped.
			var peers []*testPeer
			fresh := func() {
				// a peer settles before it closes, so closing gives back no place
				for _, p := range peers {
					p.settle(b)
					p.Close()
				}
				peers = peers[:0]
				s.mu.Lock()
				defer s.mu.Unlock()
				for _, n := range s.neighbors {
					p := newTestPeer(b, n.peer.ID, nil)
					peers = append(peers, p)
					n.peer = p.Peer
					clear(n.owed)
				}
				s.retryAt = time.Time{}
			}
			fresh()
			var refused, iterations uint64
			b.ResetTimer()
			for b.Loop() {
				now := time.Now()
				s.mu.Lock()
				send := s.emitLocked(s.updateActions(now))
				s.mu.Unlock()
				send()

				b.StopTimer()
				for _, p := range peers {
					refused += p.Dropped()
				}
				iterations++
				fresh()
				b.StartTimer()
			}
			b.ReportMetric(float64(refused)/float64(iterations), "refused/op")
		})
	}
}

// BenchmarkRunLoopDeadline is the part of a pass the receive path repeats to
// decide whether an arriving packet brought a deadline forward. It has to stay
// far below the pass it is there to avoid.
func BenchmarkRunLoopDeadline(b *testing.B) {
	s := fillRouteTable(b, 8, maxRouteKeys)
	b.ResetTimer()
	for b.Loop() {
		s.mu.Lock()
		_ = s.deadlineLocked()
		s.mu.Unlock()
	}
}

// BenchmarkReceiveHello measures what an arriving Hello costs, the recompute
// of its neighbor's routes that wakeForPacketLocked's doc names. It runs on a
// one-neighbor table and on the eight-neighbor table BenchmarkRunLoopPass uses,
// so a Hello and a pass can be set against each other on one fixture.
//
// The neighbor holds the whole table, which is the shape one peer can build:
// maxRouteKeys is table-wide and has no per-neighbor share.
func BenchmarkReceiveHello(b *testing.B) {
	hello := EncodePacket([]RawTLV{EncodeHello(Hello{Seqno: 1, Interval: 400})})
	for _, neighbors := range []int{1, 8} {
		b.Run(fmt.Sprintf("neighbors=%d", neighbors), func(b *testing.B) {
			s := fillRouteTable(b, neighbors, maxRouteKeys)
			n := s.neighbors["peer0"]
			n.addr = netip.MustParseAddr("fe80::2")
			b.ResetTimer()
			for b.Loop() {
				s.mu.Lock()
				s.handlePacketLocked(n, n.addr, hello, time.Now())
				s.mu.Unlock()
			}
		})
	}
}
