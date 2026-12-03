// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package client

import (
	"log/slog"
	"math"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/esp"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/transport"
)

// pmtuClient is a client at link.mtu link holding the session d searches under its peer's name, with d's bus as its own
func pmtuClient(t *testing.T, d *pathDriver, link uint16) *Client {
	t.Helper()
	c := testClientOn(t, d.events)
	setServingConfig(c, &config.Config{Link: config.Link{MTU: link}})
	c.sessions.live[d.peer.ID] = &liveSession{pmtu: d}
	return c
}

// the view shows a session's search as the session's goroutine left it, its budget as its peer carries it
// and the session's last budget change, which is the last pmtu.changed the node recorded and which carries the session's name as its peer
// a search that settled on a path that loses what passes 1450 bytes, and neither refuses nor moves, counts every probe it sent as acked or lost, as the totals do
// a peer the session's name does not match shows no session
func TestPMTUViewShowsTheSearchAndItsLastChange(t *testing.T) {
	const link, carries = 1500, 1450
	r := newPathRig(t, loopbackHub(t), "127.0.0.1:4500", link, math.MaxInt, carries)
	c := pmtuClient(t, r.driver, link)
	r.waitBudget(t, carries)
	waitFor(t, pathWait, "the search to settle", func() bool {
		return c.DebugPMTU("").Sessions[0].State == control.PMTUConfirmed
	})
	info := c.DebugPMTU("peer")
	if info.LinkMTU != link || len(info.Sessions) != 1 {
		t.Fatalf("the view reads link.mtu %d with %d sessions, want %d with the rig's one", info.LinkMTU, len(info.Sessions), link)
	}
	s := info.Sessions[0]
	if s.Path != r.driver.peer.ID || s.Budget != carries || s.Target != link || s.Route != 0 || s.Probe != nil {
		t.Errorf("the view reads %+v, want the path %s at a budget of %d under a target of %d, an unread route and no probe out",
			s, r.driver.peer.ID, carries, link)
	}
	if ipv4, ipv6 := netstack.MSSLimits(carries); s.MSSv4 != ipv4 || s.MSSv6 != ipv6 {
		t.Errorf("the view clamps the MSS to %d and %d, want %d and %d", s.MSSv4, s.MSSv6, ipv4, ipv6)
	}
	if s.Sent != uint64(r.probes.Load()) || s.Sent != s.Acked+s.Lost || s.Lost == 0 || s.Last == nil {
		t.Errorf("the view counts %d sent, %d acked and %d lost with the last %+v, want the rig's %d each acked or lost, some lost",
			s.Sent, s.Acked, s.Lost, s.Last, r.probes.Load())
	}
	if s.Acked != r.totals.acked.Load() || s.Lost != r.totals.lost.Load() {
		t.Errorf("the totals count %d acked and %d lost, want the session's %d and %d", r.totals.acked.Load(), r.totals.lost.Load(), s.Acked, s.Lost)
	}
	var last control.Event
	for _, event := range r.bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "pmtu.changed" }, 0) {
		if event.Peer != s.Path {
			t.Errorf("the search recorded %+v under %q, want the session's path %s", event.Attrs, event.Peer, s.Path)
		}
		last = event
	}
	if change := s.Changed; change == nil || change.To != carries || change.Reason != movedByProbe || time.Duration(change.Ago) < 0 ||
		strconv.Itoa(change.From) != last.Attrs["budget_was"] || strconv.Itoa(change.To) != last.Attrs["budget"] || change.Reason != last.Attrs["reason"] {
		t.Errorf("the view reads the last change %+v, want the move to %d by a probe the node recorded last as %v", change, carries, last.Attrs)
	}
	if other := c.DebugPMTU("other"); len(other.Sessions) != 0 {
		t.Errorf("a peer no session is with shows %d sessions", len(other.Sessions))
	}
}

// a session's last change is its own, and a session on a path an earlier one held shows none of the earlier one's
// the two sessions' pmtu events carry the same name, the path
// and a session that confirms the budget it starts at records no change of its own
func TestPMTUViewShowsNoChangeOfAnEarlierSession(t *testing.T) {
	r := newPathRig(t, loopbackHub(t), "127.0.0.1:4500", netstack.DefaultMTU, math.MaxInt, math.MaxInt)
	r.bus.Emit("pmtu.changed", r.driver.peer.ID, slog.String("endpoint", "127.0.0.1:4500"),
		slog.Int("budget", floor), slog.Int("budget_was", netstack.DefaultMTU), slog.String("reason", movedByProbe))
	c := pmtuClient(t, r.driver, netstack.DefaultMTU)
	waitFor(t, pathWait, "the search to settle", func() bool {
		return c.DebugPMTU("").Sessions[0].State == control.PMTUConfirmed
	})
	if s := c.DebugPMTU("").Sessions[0]; s.Budget != netstack.DefaultMTU || s.Changed != nil {
		t.Errorf("a session that confirmed its start of %d reads a budget of %d and the last change %+v, want none", netstack.DefaultMTU, s.Budget, s.Changed)
	}
}

// a probe the speaker refuses never left, so its wait running out counts it as neither sent nor lost
// however many times the search tries it again
func TestProbeThatNeverLeftIsNotCountedLost(t *testing.T) {
	r := probingRig(t, loopbackHub(t), "127.0.0.1:4500", driverProbeTimeout, func(*pathRig, int, uint16) error {
		return netstack.ErrSendQueueFull
	})
	r.serve(t, 1400, math.MaxInt)
	waitFor(t, pathWait, "the search to try its probe again", func() bool { return r.probes.Load() > maxProbes })
	s := pmtuClient(t, r.driver, 1400).DebugPMTU("").Sessions[0]
	if s.Sent != 0 || s.Lost != 0 || s.Last != nil || r.totals.lost.Load() != 0 {
		t.Errorf("a probe tried %d times and never sent reads as %d sent and %d lost, the last %+v, the totals %d lost",
			r.probes.Load(), s.Sent, s.Lost, s.Last, r.totals.lost.Load())
	}
}

// a probe whose first attempt left unanswered and whose later attempts the speaker refused counts that first attempt lost and no other
// a refused attempt never left, whatever the attempt before it did
func TestRefusedRetryOfAProbeIsNotCountedLost(t *testing.T) {
	r := probingRig(t, loopbackHub(t), "127.0.0.1:4500", driverProbeTimeout, func(r *pathRig, _ int, _ uint16) error {
		if r.probes.Load() == 1 {
			return nil
		}
		return netstack.ErrSendQueueFull
	})
	r.serve(t, 1400, math.MaxInt)
	waitFor(t, pathWait, "the search to try its probe again and again", func() bool { return r.probes.Load() > maxProbes+1 })
	s := pmtuClient(t, r.driver, 1400).DebugPMTU("").Sessions[0]
	if s.Sent != 1 || s.Lost != 1 || r.totals.lost.Load() != 1 {
		t.Errorf("a probe tried %d times that left once unanswered reads as %d sent and %d lost, the totals %d lost, want 1 each",
			r.probes.Load(), s.Sent, s.Lost, r.totals.lost.Load())
	}
}

// a probe out when a refusal lowers the target under it is dropped, and counts as sent and neither acked nor lost
// counting it lost would put a loss the path never showed into the lost probes total
func TestProbeDroppedByARefusalIsNotCountedLost(t *testing.T) {
	const link = 1500
	carries := esp.Inner(link, 20)
	var largest atomic.Int32
	r := probingRig(t, loopbackHub(t), "127.0.0.1:4500", time.Hour, func(r *pathRig, size int, nonce uint16) error {
		largest.Store(max(largest.Load(), int32(size)))
		return carrying(carries)(r, size, nonce)
	})
	r.serve(t, link, math.MaxInt)
	waitFor(t, pathWait, "a probe past what the path carries to go out", func() bool { return int(largest.Load()) > carries })
	r.driver.reports <- &transport.PathMTUError{Endpoint: r.driver.endpoint, MTU: link}
	c := pmtuClient(t, r.driver, link)
	waitFor(t, pathWait, "the search to settle on what the path carries", func() bool {
		s := c.DebugPMTU("").Sessions[0]
		return s.State == control.PMTUConfirmed && s.Budget == carries
	})
	s := c.DebugPMTU("").Sessions[0]
	if s.Lost != 0 || r.totals.lost.Load() != 0 || s.Sent != s.Acked+1 || s.Refusals != 1 {
		t.Errorf("a search whose probe a refusal dropped reads %d sent, %d acked, %d lost and %d refusals, the totals %d lost, want one sent past the acked and none lost",
			s.Sent, s.Acked, s.Lost, s.Refusals, r.totals.lost.Load())
	}
}

// a started driver that nobody serves leaves its first probe unsent and its queued updates unapplied
func TestPMTUViewOfStartedUnservedDriver(t *testing.T) {
	hub := loopbackHub(t)
	mux, err := hub.NewMux(net.IPv4(127, 0, 0, 1), 4500)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mux.Close() })
	var probes atomic.Uint64
	d := newPathDriver(mux, func(*netstack.Peer, int, uint16, func(error)) error {
		probes.Add(1)
		return nil
	}, events.New(), &probeTotals{}, driverProbeTimeout, confirmInterval)
	d.peer, d.endpoint = sinkPeer(t, "example/peer:0@0"), mux.Endpoint()
	d.start(1400, nil, math.MaxInt)
	c := pmtuClient(t, d, 1400)
	s := c.DebugPMTU("").Sessions[0]
	if s.State != control.PMTUConfirming || s.Budget != netstack.DefaultMTU || s.Sent != 0 || s.Probe == nil || s.Probe.Size != netstack.DefaultMTU || s.Target != 1400 {
		t.Errorf("the view reads %+v before the driver runs", s)
	}
	other, err := hub.NewMux(net.IPv4(127, 0, 0, 1), 4501)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Close() })
	mux.AdoptEndpoint(other.Endpoint())
	d.move()
	d.relink(1500, nil)
	d.confirmNow()
	d.ack(d.search.nonce)
	if got := c.DebugPMTU("").Sessions[0]; got.Endpoint != s.Endpoint || got.Target != s.Target || got.Budget != s.Budget || got.Sent != 0 || probes.Load() != 0 {
		t.Errorf("the unserved driver processed an update: %+v, probes %d", got, probes.Load())
	}
}

// a peer named by the session's path, its endpoint, its node or its name shows that session alone, and none of a node whose name starts with its own
func TestPMTUViewShowsTheSessionsOfThePeerNamed(t *testing.T) {
	mux, err := loopbackHub(t).NewMux(net.IPv4(127, 0, 0, 1), 4500)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mux.Close() })
	session := func(path string) *pathDriver {
		d := newPathDriver(mux, nil, events.New(), &probeTotals{}, driverProbeTimeout, confirmInterval)
		d.peer = sinkPeer(t, path)
		d.start(1400, nil, d.open())
		return d
	}
	c := pmtuClient(t, session("example/bravo:2@1"), 1400)
	c.sessions.live["example/bravo2:3@1"] = &liveSession{pmtu: session("example/bravo2:3@1")}
	for _, peer := range []string{"example/bravo:2@1", "example/bravo:2", "example/bravo", "bravo"} {
		var shown []string
		for _, s := range c.DebugPMTU(peer).Sessions {
			shown = append(shown, s.Path)
		}
		if !slices.Equal(shown, []string{"example/bravo:2@1"}) {
			t.Errorf("the peer %s shows the sessions %q, want example/bravo:2@1 alone", peer, shown)
		}
	}
}

// the probe totals, the answers, the answers withheld and the clamps reach a scrape under the names the docs give them
func TestMetricsCountProbesAnswersAndClamps(t *testing.T) {
	c := testClient(t)
	c.probes.acked.Add(7)
	c.probes.lost.Add(3)
	var out strings.Builder
	c.renderPathMTU(&out)
	for _, want := range []string{
		"# HELP ranet3_packet_too_big_sent_total Packet too big over IPv6 and fragmentation needed over IPv4 with DF this node sent: to packets past the budget of the session they were for, and the userspace exit's own to a leaf's datagram its host refused to send as larger than the path MTU it holds.\n" +
			"# TYPE ranet3_packet_too_big_sent_total counter\nranet3_packet_too_big_sent_total 0\n",
		"# TYPE ranet3_icmp_withheld_total counter\nranet3_icmp_withheld_total{limit=\"source\"} 0\nranet3_icmp_withheld_total{limit=\"node\"} 0\n",
		"# TYPE ranet3_mss_clamped_total counter\nranet3_mss_clamped_total 0\n",
		"# TYPE ranet3_pmtu_probes_total counter\n",
		"ranet3_pmtu_probes_total{result=\"acked\"} 7\n",
		"ranet3_pmtu_probes_total{result=\"lost\"} 3\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the scrape does not carry %q:\n%s", want, out.String())
		}
	}
}
