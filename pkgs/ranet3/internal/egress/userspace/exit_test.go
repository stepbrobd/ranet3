// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package userspace

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/logtest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/wireguard/tun"
)

const (
	// exitWait bounds every wait for the exit's goroutines
	exitWait = 5 * time.Second
	// fakeReads is the reads of a fake lane's batch, a tun's batch on linux
	fakeReads = 64
	// mutexStarving is how long a waiter of sync.Mutex waits before a wake
	// to the lock held puts the lock in starvation mode, starvationThresholdNs
	// in the source of internal/sync, which sync.Mutex is built on, in Go 1.27
	mutexStarving = time.Millisecond
	// starveWait is a wait past mutexStarving
	starveWait = 2 * mutexStarving
)

// fakeMesh is the lanes a test hands the exit, recording what each lane laid
// and answered
type fakeMesh struct {
	reads int
	done  chan struct{}
	// answerBlock, where set, holds every Answer until it closes, and
	// fillBlocks holds every Fill once it has laid its packets until the mesh
	// closes
	answerBlock chan struct{}
	fillBlocks  bool
	// laidTo, where set, takes each packet a lane laid as it is laid
	laidTo func(raw []byte)
	// session, where set, names the session each address sits behind, and
	// every address sits behind one otherwise
	session func(netip.Addr) int
	// mtu, where set, is the MTU each lane reports, and a session's otherwise
	mtu int
	// unrecorded, where set, keeps no packet a lane laid and lays each batch
	// into the lane's one slab, so a measurement's memory and time are the
	// exit's and not the record's
	unrecorded bool

	mu      sync.Mutex
	lanes   []*fakeLane
	laid    [][]byte
	answers []fakeAnswer
}

type fakeAnswer struct {
	offending []byte
	kind      netstack.ExitAnswer
	mtu       int
}

func newFakeMesh() *fakeMesh { return &fakeMesh{reads: fakeReads, done: make(chan struct{})} }

func (m *fakeMesh) OpenLane() Lane {
	l := &fakeLane{m: m}
	m.mu.Lock()
	m.lanes = append(m.lanes, l)
	m.mu.Unlock()
	return l
}

// closeMesh closes the mesh as Mesh.Close does for its lanes
func (m *fakeMesh) closeMesh() { close(m.done) }

func (m *fakeMesh) laidPackets() [][]byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([][]byte(nil), m.laid...)
}

func (m *fakeMesh) answered() []fakeAnswer {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]fakeAnswer(nil), m.answers...)
}

// openLanes counts the lanes opened and not given back
func (m *fakeMesh) openLanes() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	open := 0
	for _, l := range m.lanes {
		if !l.closed {
			open++
		}
	}
	return open
}

type fakeLane struct {
	m      *fakeMesh
	closed bool
	// slab and reads are the batch an unrecorded mesh's lane lays into
	slab  []byte
	reads []tun.ReadPacket
}

func (l *fakeLane) Fill(fill func(slab []byte, reads []tun.ReadPacket) int) bool {
	select {
	case <-l.m.done:
		return false
	default:
	}
	slab, reads := l.slab, l.reads
	if !l.m.unrecorded || slab == nil {
		slab, reads = make([]byte, 2*65535), make([]tun.ReadPacket, l.m.reads)
	}
	if l.m.unrecorded {
		l.slab, l.reads = slab, reads
	}
	n := fill(slab, reads)
	if !l.m.unrecorded {
		l.m.mu.Lock()
		for _, r := range reads[:n] {
			l.m.laid = append(l.m.laid, bytes.Clone(slab[r.Offset:r.Offset+r.Size]))
		}
		l.m.mu.Unlock()
	}
	if l.m.laidTo != nil {
		for _, r := range reads[:n] {
			l.m.laidTo(slab[r.Offset : r.Offset+r.Size])
		}
	}
	if l.m.fillBlocks {
		<-l.m.done
		return false
	}
	return true
}

func (l *fakeLane) Answer(offending []byte, kind netstack.ExitAnswer, mtu int) bool {
	if l.m.answerBlock != nil {
		<-l.m.answerBlock
	}
	l.m.mu.Lock()
	defer l.m.mu.Unlock()
	l.m.answers = append(l.m.answers, fakeAnswer{bytes.Clone(offending), kind, mtu})
	return true
}

func (l *fakeLane) MTU(netip.Addr, netip.Addr) int {
	if l.m.mtu != 0 {
		return l.m.mtu
	}
	return 1420
}

func (l *fakeLane) SameSession(_, a, b netip.Addr) bool {
	return l.m.session == nil || l.m.session(a) == l.m.session(b)
}

func (l *fakeLane) Done() <-chan struct{} { return l.m.done }

func (l *fakeLane) Close() {
	l.m.mu.Lock()
	defer l.m.mu.Unlock()
	l.closed = true
}

// fakePlatform is a platform whose link uplink0 reaches every address of the
// families it routes and each address in reaches, holding the addresses in
// held, and whose other link holds those in beside, which a socket scoped to
// uplink0 sends from none of. Its Prepare refuses every socket, so no dial
// leaves the host unless a test readies its own.
type fakePlatform struct {
	routes4, routes6      bool
	reaches, held, beside []netip.Addr
}

func (p *fakePlatform) platform() Platform {
	return Platform{
		Prepare: func(string, netip.AddrPort, syscall.RawConn) error { return syscall.ENETUNREACH },
		Route: func(address netip.Addr) (Link, bool, error) {
			if address.Is4() && p.routes4 || address.Is6() && p.routes6 || slices.Contains(p.reaches, address) {
				return Link{Name: "uplink0", MTU: 1500}, true, nil
			}
			return Link{}, false, nil
		},
		Held: func(address netip.Addr, link string) bool {
			return (link == "" || link == "uplink0") && slices.Contains(p.held, address) || link == "" && slices.Contains(p.beside, address)
		},
	}
}

// testLimits are limits small enough for a test and above every floor
func testLimits() Limits {
	return Limits{Budget: 64 << 20, From: FromGoLimit, Flows: 64, Connections: 16, Dials: 8, TimeWait: 16, Window: stackWindow, Lanes: 1 << 20, Link: 1 << 20}
}

// exitConfig is an exit node's capability over both families
func exitConfig() egress.Egress {
	return egress.Egress{Advertise: []schema.Prefix{schema.MustPrefix("0.0.0.0/0"), schema.MustPrefix("::/0")}}
}

// readyCall is one call of the Ready hook
type readyCall struct{ v4, v6, serves bool }

// exitHarness is an exit over a fake mesh and platform, with the hooks'
// calls recorded
type exitHarness struct {
	exit *Exit
	mesh *fakeMesh

	mu         sync.Mutex
	ready      []readyCall
	republish  int
	cancel     context.CancelFunc
	runErr     chan error
	runStarted bool
}

func newExitHarness(t *testing.T, mesh *fakeMesh, p *fakePlatform) *exitHarness {
	t.Helper()
	h := &exitHarness{mesh: mesh, runErr: make(chan error, 1)}
	rt := Runtime{Mesh: mesh, Platform: p.platform(), Limits: testLimits(), MeshAddresses: []netip.Addr{netip.MustParseAddr("192.0.2.1")}}
	rt.Ready = func(v4, v6, serves bool) {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.ready = append(h.ready, readyCall{v4, v6, serves})
	}
	rt.Republish = func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.republish++
	}
	x, err := New(exitConfig(), rt)
	if err != nil {
		t.Fatal(err)
	}
	h.exit = x
	t.Cleanup(func() {
		if h.runStarted {
			h.stopRun(t)
			return
		}
		if err := x.Close(); err != nil {
			t.Errorf("close: %s", err)
		}
	})
	return h
}

// run starts Run and waits for its first pass to name a family ready
func (h *exitHarness) run(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel, h.runStarted = cancel, true
	go func() { h.runErr <- h.exit.Run(ctx) }()
	waitFor(t, "a family ready", func() bool { return len(h.readyCalls()) != 0 })
}

// stopRun ends Run and waits for it to return
func (h *exitHarness) stopRun(t *testing.T) {
	t.Helper()
	if !h.runStarted {
		return
	}
	h.runStarted = false
	h.cancel()
	select {
	case err := <-h.runErr:
		if err != nil {
			t.Errorf("run: %s", err)
		}
	case <-time.After(exitWait):
		t.Fatalf("run did not return within %s of its context ending", exitWait)
	}
}

func (h *exitHarness) republishes() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.republish
}

func (h *exitHarness) readyCalls() []readyCall {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]readyCall(nil), h.ready...)
}

// waitFor waits for done within exitWait.
func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(exitWait)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatalf("no %s within %s", what, exitWait)
		}
		time.Sleep(time.Millisecond)
	}
}

// frames is each packet as a session hands it to Egress, TUNHeadroom bytes
// ahead of it
func frames(packets ...[]byte) [][]byte {
	out := make([][]byte, 0, len(packets))
	for _, raw := range packets {
		out = append(out, append(make([]byte, netstack.TUNHeadroom), raw...))
	}
	return out
}

// New refuses what the userspace exit cannot carry, before it builds
// anything, each in words naming what this build's exit lacks
func TestNewRefusesWhatTheExitCannotCarry(t *testing.T) {
	p := &fakePlatform{routes4: true, routes6: true}
	rt := Runtime{Mesh: newFakeMesh(), Platform: p.platform(), Limits: testLimits()}
	none := exitConfig()
	none.Translate = []egress.Class{{From: schema.MustPrefix("192.0.2.0/25"), To: egress.Translation{None: true}}}
	withReturn := exitConfig()
	withReturn.Return = true
	subnet := exitConfig()
	subnet.Advertise = append(subnet.Advertise, schema.MustPrefix("198.51.100.0/24"))
	noPrepare := rt
	noPrepare.Platform.Prepare = nil
	noMesh := rt
	noMesh.Mesh = nil
	noRoute := rt
	noRoute.Platform.Route = nil
	noHeld := rt
	noHeld.Platform.Held = nil
	noFlows := rt
	noFlows.Limits.Flows = 0
	smallWindow := rt
	smallWindow.Limits.Window = 1024
	for _, c := range []struct {
		name string
		cfg  egress.Egress
		rt   Runtime
		want string
	}{
		{"a class of none", none, rt, "translates 192.0.2.0/25 with none, and the exit this build carries opens its own sockets"},
		{"return", withReturn, rt, "return is set, and the exit this build carries ends each connection a leaf opens"},
		{"a subnet", subnet, rt, "advertises 198.51.100.0/24, a subnet, and this build's exit carries only defaults, the routes that count as one (outside overlay and shorter than /"},
		{"no prepare", exitConfig(), noPrepare, "given no Prepare"},
		{"no mesh", exitConfig(), noMesh, "given no mesh"},
		{"no route lookup", exitConfig(), noRoute, "no route or held address lookup"},
		{"no held lookup", exitConfig(), noHeld, "no route or held address lookup"},
		{"no flows", exitConfig(), noFlows, "limit of flows is 0"},
		{"a window below a tcp buffer", exitConfig(), smallWindow, "window of 1024 bytes"},
		{"nothing to serve", egress.Egress{}, rt, "advertise is empty and no segment here delivers to egress"},
	} {
		t.Run(c.name, func(t *testing.T) {
			x, err := New(c.cfg, c.rt)
			if err == nil {
				_ = x.Close()
				t.Fatal("taken")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("refused with %q, want it to say %q", err, c.want)
			}
		})
	}
	t.Run("a default and its halves", func(t *testing.T) {
		cfg := exitConfig()
		cfg.Advertise = append(cfg.Advertise, schema.MustPrefix("0.0.0.0/1"), schema.MustPrefix("128.0.0.0/1"))
		x, err := New(cfg, rt)
		if err != nil {
			t.Fatal(err)
		}
		if err := x.Close(); err != nil {
			t.Error(err)
		}
	})
}

// A segment no endpoint holds draws the stack's reset, which the pump lays
// into a lane as a tun read lays a packet, and Run's end reports both families
// not ready, publishes nothing and gives every lane back
func TestSegmentNoEndpointHoldsComesBackAsResetThroughALane(t *testing.T) {
	mesh := newFakeMesh()
	h := newExitHarness(t, mesh, &fakePlatform{routes4: true, routes6: true})
	h.run(t)
	if got := h.readyCalls(); got[len(got)-1] != (readyCall{true, true, true}) {
		t.Fatalf("ready calls %v, want both families ready and serving last", got)
	}
	if got := h.exit.Announce(); len(got) != 2 {
		t.Errorf("announced %v, want both defaults", got)
	}
	for _, family := range []struct{ leaf, server netip.Addr }{{leaf4, server4}, {leaf6, server6}} {
		leaf, server := netip.AddrPortFrom(family.leaf, 40000), netip.AddrPortFrom(family.server, 80)
		h.exit.Egress(frames(tcpSegment(leaf, server, 1000, 1, tcpACK, nil)), nil)
		waitFor(t, "reset toward "+leaf.String(), func() bool {
			for _, raw := range mesh.laidPackets() {
				if p, ok := parse(raw); ok && p.resetToward(leaf) && netip.AddrPortFrom(p.src, p.srcPort) == server {
					return true
				}
			}
			return false
		})
	}
	h.stopRun(t)
	if got := h.readyCalls(); got[len(got)-1] != (readyCall{}) {
		t.Errorf("ready calls %v, want none ready last", got)
	}
	if got := h.exit.Announce(); len(got) != 0 {
		t.Errorf("announced %v after Run's end", got)
	}
	if open := mesh.openLanes(); open != 0 {
		t.Errorf("%d lanes not given back after Run's end", open)
	}
}

// What a lane's judgment refuses is answered through the lane, from this node
// and of the judgment's kind, and reaches no stack
func TestLaneAnswersWhatItsJudgmentRefuses(t *testing.T) {
	mesh := newFakeMesh()
	h := newExitHarness(t, mesh, &fakePlatform{routes4: true, routes6: true})
	h.run(t)
	refused := [][]byte{
		ip4(leaf4, server4, protoUDP, 1, 0, 1, make([]byte, 8)),
		ipPacket(leaf6, server6, protoUncarried, make([]byte, 8)),
		tcpSegment(netip.AddrPortFrom(leaf4, 40000), netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), 22), 1000, 0, tcpSYN, nil),
	}
	h.exit.Egress(frames(refused...), nil)
	waitFor(t, "an answer to each", func() bool { return len(mesh.answered()) == len(refused) })
	kinds := map[netstack.ExitAnswer]int{}
	for _, a := range mesh.answered() {
		kinds[a.kind]++
	}
	if kinds[netstack.ExitExpired] != 1 || kinds[netstack.ExitProhibited] != 2 {
		t.Errorf("answered %v, want one expired and two prohibited", kinds)
	}
	time.Sleep(stackSettle)
	if laid := mesh.laidPackets(); len(laid) != 0 {
		t.Errorf("a refused packet reached the stack, which sent %d packets", len(laid))
	}
}

// A family is ready while a link outside the mesh routes its prefixes and the
// host holds its classes' addresses where a socket scoped to that link sends
// from them, and the egress SIDs are served while every family so routed is
// ready. Where both fail, why it is not ready names the route
func TestReadinessFollowsTheRoutesAndTheHeldAddresses(t *testing.T) {
	class := netip.MustParseAddr("198.51.100.9")
	for _, c := range []struct {
		name     string
		platform fakePlatform
		want     readyCall
		why      string
	}{
		{"both routed", fakePlatform{routes4: true, routes6: true, held: []netip.Addr{class}}, readyCall{true, true, true}, ""},
		{"ipv6 not routed", fakePlatform{routes4: true, held: []netip.Addr{class}}, readyCall{true, false, true}, "no link outside the mesh reaches 8000:: for ::/0"},
		{"the class address not held", fakePlatform{routes4: true, routes6: true}, readyCall{false, true, false},
			"this host does not hold 198.51.100.9, an address cap.egress translate names"},
		{"the class address held on another link", fakePlatform{routes4: true, routes6: true, beside: []netip.Addr{class}}, readyCall{false, true, false},
			"this host does not hold 198.51.100.9, an address cap.egress translate names, on uplink0, the link this host reaches 0.0.0.0/0 by"},
		{"ipv4 not routed and the class address not held", fakePlatform{routes6: true}, readyCall{false, true, true}, "no link outside the mesh reaches 128.0.0.0 for 0.0.0.0/0"},
	} {
		t.Run(c.name, func(t *testing.T) {
			mesh := newFakeMesh()
			rt := Runtime{Mesh: mesh, Platform: c.platform.platform(), Limits: testLimits(), Hooks: unheard}
			var calls []readyCall
			var mu sync.Mutex
			rt.Ready = func(v4, v6, serves bool) {
				mu.Lock()
				defer mu.Unlock()
				calls = append(calls, readyCall{v4, v6, serves})
			}
			cfg := exitConfig()
			cfg.Translate = []egress.Class{{From: schema.MustPrefix("0.0.0.0/0"), To: egress.Translation{Addr: class}}}
			x, err := New(cfg, rt)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- x.Run(ctx) }()
			deadline := time.Now().Add(exitWait)
			for x.Status().PassAt.IsZero() && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			status := x.Status()
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
			if got := (readyCall{status.Ready4, status.Ready6, false}); got.v4 != c.want.v4 || got.v6 != c.want.v6 {
				t.Errorf("ready %v, want %v", got, c.want)
			}
			if status.Unready != c.why {
				t.Errorf("unready %q, want %q", status.Unready, c.why)
			}
			mu.Lock()
			defer mu.Unlock()
			if c.want != (readyCall{}) && (len(calls) == 0 || calls[0] != c.want) {
				t.Errorf("ready calls %v, want %v first", calls, c.want)
			}
		})
	}
}

// A family counts as carried out where a route outside the mesh reaches any
// prefix it reads or the lookup of any of them failed, judged over every
// prefix whichever fails first, so a family routed in part, or whose route is
// unknown, withdraws the egress SIDs while it is not ready in either order of
// its prefixes. Why it is not ready names the first prefix that fails, and a
// pass looks each prefix up once at most
func TestReadinessJudgesEveryPrefixForItsRouteWhicheverFailsFirst(t *testing.T) {
	low, high := schema.MustPrefix("0.0.0.0/1"), schema.MustPrefix("128.0.0.0/1")
	// the addresses egress.ReadAddress reads for low and high
	lowRead, highRead := netip.MustParseAddr("64.0.0.0"), netip.MustParseAddr("192.0.0.0")
	lowUnrouted := "no link outside the mesh reaches 64.0.0.0 for 0.0.0.0/1"
	highUnrouted := "no link outside the mesh reaches 192.0.0.0 for 128.0.0.0/1"
	lookupFailure := errors.New("no such network interface")
	lowFailed := "the route lookup of 64.0.0.0 for 0.0.0.0/1 failed: no such network interface"
	for _, c := range []struct {
		name    string
		order   []schema.Prefix
		reaches []netip.Addr
		fails   []netip.Addr
		carried bool
		why     string
	}{
		{"the unrouted prefix first", []schema.Prefix{low, high}, []netip.Addr{highRead}, nil, true, lowUnrouted},
		{"the routed prefix first", []schema.Prefix{high, low}, []netip.Addr{highRead}, nil, true, lowUnrouted},
		{"the other prefix routed", []schema.Prefix{high, low}, []netip.Addr{lowRead}, nil, true, highUnrouted},
		{"neither routed", []schema.Prefix{low, high}, nil, nil, false, lowUnrouted},
		{"neither routed, the other order", []schema.Prefix{high, low}, nil, nil, false, highUnrouted},
		{"the failed lookup first, the other routed", []schema.Prefix{low, high}, []netip.Addr{highRead}, []netip.Addr{lowRead}, true, lowFailed},
		{"the routed prefix first, the other's lookup failed", []schema.Prefix{high, low}, []netip.Addr{highRead}, []netip.Addr{lowRead}, true, lowFailed},
		{"the failed lookup first, the other unrouted", []schema.Prefix{low, high}, nil, []netip.Addr{lowRead}, true, lowFailed},
		{"the unrouted prefix first, the other's lookup failed", []schema.Prefix{high, low}, nil, []netip.Addr{lowRead}, true, highUnrouted},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := fakePlatform{routes6: true, reaches: c.reaches}
			platform := p.platform()
			var lookups atomic.Int64
			route := platform.Route
			platform.Route = func(address netip.Addr) (Link, bool, error) {
				if address.Is4() {
					lookups.Add(1)
				}
				if slices.Contains(c.fails, address) {
					return Link{}, false, lookupFailure
				}
				return route(address)
			}
			rt := Runtime{Mesh: newFakeMesh(), Platform: platform, Limits: testLimits(), Hooks: unheard}
			var calls []readyCall
			var mu sync.Mutex
			rt.Ready = func(v4, v6, serves bool) {
				mu.Lock()
				defer mu.Unlock()
				calls = append(calls, readyCall{v4, v6, serves})
			}
			cfg := egress.Egress{Advertise: append(slices.Clone(c.order), schema.MustPrefix("::/0"))}
			x, err := New(cfg, rt)
			if err != nil {
				t.Fatal(err)
			}
			ready, routed, why := x.readiness(egress.FamilyIPv4)
			if ready || routed != c.carried || why != c.why {
				t.Errorf("readiness ready %t, routed %t, why %q, want not ready, routed %t, why %q", ready, routed, why, c.carried, c.why)
			}
			if n := lookups.Load(); n > int64(len(c.order)) {
				t.Errorf("%d route lookups for %d prefixes, want one each at most", n, len(c.order))
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- x.Run(ctx) }()
			deadline := time.Now().Add(exitWait)
			for x.Status().PassAt.IsZero() && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			status := x.Status()
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
			if status.PassAt.IsZero() {
				t.Fatalf("no pass within %s", exitWait)
			}
			if status.Ready4 || !status.Ready6 || status.Unready != c.why {
				t.Errorf("status ready %t and %t, unready %q, want ipv6 alone ready and unready %q", status.Ready4, status.Ready6, status.Unready, c.why)
			}
			// the SIDs are served while every family carried out is ready
			want := readyCall{false, true, !c.carried}
			mu.Lock()
			defer mu.Unlock()
			if len(calls) == 0 || calls[0] != want {
				t.Errorf("ready calls %v, want %v first", calls, want)
			}
		})
	}
}

// Egress never waits on a lane: with a worker held inside an answer, a
// session's call returns at once, and what the lanes cannot hold, past their
// bytes or past a worker's queue, is dropped and counted
func TestEgressReturnsWhileALaneIsBlocked(t *testing.T) {
	for _, c := range []struct {
		name  string
		lanes int64
	}{{"past the lanes' bytes", testLimits().Lanes}, {"past a worker's queue", 1 << 40}} {
		t.Run(c.name, func(t *testing.T) { egressReturnsWhileALaneIsBlocked(t, c.lanes) })
	}
}

func egressReturnsWhileALaneIsBlocked(t *testing.T, lanes int64) {
	mesh := newFakeMesh()
	mesh.answerBlock = make(chan struct{})
	h := newExitHarness(t, mesh, &fakePlatform{routes4: true, routes6: true})
	released := false
	t.Cleanup(func() {
		if !released {
			close(mesh.answerBlock)
		}
	})
	h.exit.rt.Limits.Lanes = lanes
	h.run(t)
	expired := ip4(leaf4, server4, protoUDP, 1, 0, 1, make([]byte, 8))
	batch := make([][]byte, 0, 64)
	for range cap(batch) {
		batch = append(batch, frames(expired)[0])
	}
	sent := 0
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		for range 2 * workerQueuePackets / len(batch) * len(h.exit.workers) {
			h.exit.Egress(batch, nil)
			sent += len(batch)
		}
	}()
	select {
	case <-returned:
	case <-time.After(exitWait):
		t.Fatalf("Egress waited on a blocked lane for %s", exitWait)
	}
	dropped := h.exit.counts.laneDropped.Load()
	if dropped == 0 {
		t.Errorf("%d packets to a blocked lane, none dropped", sent)
	}
	if held := h.exit.laneHeld.Load(); held > h.exit.rt.Limits.Lanes {
		t.Errorf("the lanes hold %d bytes past their bound of %d", held, h.exit.rt.Limits.Lanes)
	}
	// Each packet the lanes held is answered once the workers go on, and each
	// they did not is counted once, so the two make up what was sent
	released = true
	close(mesh.answerBlock)
	taken := uint64(sent) - dropped
	waitFor(t, "the held packets answered", func() bool { return uint64(len(mesh.answered())) >= taken })
	if got := len(mesh.answered()); uint64(got) != taken || h.exit.counts.laneDropped.Load() != dropped {
		t.Errorf("of %d packets, %d answered and %d counted as lane full, not one each", sent, got, h.exit.counts.laneDropped.Load())
	}
}

// The mesh closing while the pump holds a batch and the workers wait ends
// every lane's goroutine and gives every lane back, and Run then ends as
// asked, with packets still queued
func TestMeshClosingUnderARunningExitEndsItsLanes(t *testing.T) {
	mesh := newFakeMesh()
	mesh.fillBlocks = true
	h := newExitHarness(t, mesh, &fakePlatform{routes4: true, routes6: true})
	h.run(t)
	h.exit.Egress(frames(tcpSegment(netip.AddrPortFrom(leaf4, 40000), netip.AddrPortFrom(server4, 80), 1000, 1, tcpACK, nil)), nil)
	waitFor(t, "the pump's batch", func() bool { return len(mesh.laidPackets()) != 0 })
	mesh.closeMesh()
	waitFor(t, "every lane given back", func() bool { return mesh.openLanes() == 0 })
	h.exit.Egress(frames(tcpSegment(netip.AddrPortFrom(leaf4, 40001), netip.AddrPortFrom(server4, 80), 1000, 1, tcpACK, nil)), nil)
	h.stopRun(t)
}

// SetEnabled(false) reports both families not ready, publishes nothing and
// takes nothing more from the sessions, counting each packet handed over as
// not taking and none as lane full, and SetEnabled(true) restores it
func TestWithdrawnExitTakesNothing(t *testing.T) {
	mesh := newFakeMesh()
	h := newExitHarness(t, mesh, &fakePlatform{routes4: true, routes6: true})
	h.run(t)
	h.exit.SetEnabled(false)
	waitFor(t, "both families stopped", func() bool {
		calls := h.readyCalls()
		return calls[len(calls)-1] == readyCall{}
	})
	if got := h.exit.Announce(); len(got) != 0 {
		t.Errorf("announced %v while stopped", got)
	}
	segment := tcpSegment(netip.AddrPortFrom(leaf4, 40000), netip.AddrPortFrom(server4, 80), 1000, 1, tcpACK, nil)
	full, untaken := h.exit.counts.laneDropped.Load(), countOf(h.exit, false, reasonNotTaking)
	h.exit.Egress(frames(segment, segment), nil)
	time.Sleep(stackSettle)
	if laid := mesh.laidPackets(); len(laid) != 0 {
		t.Errorf("a stopped exit carried a segment, laying %d packets", len(laid))
	}
	if got := countOf(h.exit, false, reasonNotTaking); got != untaken+2 {
		t.Errorf("counted %d of the two packets taken while stopped as not taking", got-untaken)
	}
	if got := countOf(h.exit, false, reasonWithdrawn); got != 0 {
		t.Errorf("counted %d packets taken while stopped under the relays' withdrawn", got)
	}
	if got := h.exit.counts.laneDropped.Load(); got != full {
		t.Errorf("counted %d packets taken while stopped as lane full", got-full)
	}
	h.exit.SetEnabled(true)
	waitFor(t, "both families ready again", func() bool {
		calls := h.readyCalls()
		return calls[len(calls)-1] == readyCall{true, true, true}
	})
	h.exit.Egress(frames(segment), nil)
	waitFor(t, "the reset once enabled again", func() bool { return len(mesh.laidPackets()) != 0 })
}

// The frames of one call handed to an exit that takes nothing, before Run,
// are counted as not taking in one update of the counts, and a call of no
// frames records nothing: a reader that holds the counts' lock next after the
// call's first hold of it reads all 64 frames counted, never part of them.
// The test orders the holds without a race to catch: on one processor it
// puts the counts' lock in sync.Mutex's starvation mode, which hands the lock
// from each holder to the waiter at the head of its queue, with the call's
// goroutine at the head and the reader behind it, so the reader holds the
// lock right after the call's first update, whatever else the call would
// update after it. Which goroutines wait on the lock it reads from their
// wait reasons (lockWaiters).
func TestEgressCountsTheFramesOfACallItTakesNothingOfAtOnce(t *testing.T) {
	const size = 64
	h := newExitHarness(t, newFakeMesh(), &fakePlatform{routes4: true, routes6: true})
	segment := tcpSegment(netip.AddrPortFrom(leaf4, 40000), netip.AddrPortFrom(server4, 80), 1000, 1, tcpACK, nil)
	call := frames(slices.Repeat([][]byte{segment}, size)...)
	h.exit.Egress(nil, nil)
	h.exit.counts.mu.Lock()
	_, counted := h.exit.counts.dropped[reasonNotTaking]
	h.exit.counts.mu.Unlock()
	if counted {
		t.Error("a call of no frames recorded a not taking count")
	}
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	mu := &h.exit.counts.mu
	// until yields until n of the test's goroutines wait on a lock, the one
	// the test holds
	until := func(what string, n int) {
		t.Helper()
		for deadline := time.Now().Add(exitWait); len(lockWaiters(t.Name(), "sync.Mutex.Lock")) != n; runtime.Gosched() {
			if time.Now().After(deadline) {
				t.Fatalf("%s: %d of the test's goroutines wait on the counts' lock, want %d", what, len(lockWaiters(t.Name(), "sync.Mutex.Lock")), n)
			}
		}
	}
	mu.Lock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.exit.Egress(call, nil)
	}()
	until("the call waiting", 1)
	read := make(chan uint64, 1)
	go func() {
		mu.Lock()
		defer mu.Unlock()
		read <- h.exit.counts.dropped[reasonNotTaking]
	}()
	until("the reader waiting behind the call", 2)
	// past mutexStarving, a waiter that wakes to the lock held starves it
	time.Sleep(starveWait)
	mu.Unlock()
	// the one processor runs this goroutine on, ahead of the call it woke,
	// which then finds the lock held, puts it in starvation mode and waits
	// again at the head of the queue
	mu.Lock()
	until("the call waiting again", 2)
	mu.Unlock()
	if n := <-read; n != size {
		t.Errorf("the not taking count read %d right after the call's first update, want all its %d frames", n, size)
	}
	<-done
	mu.Lock()
	defer mu.Unlock()
	if n := h.exit.counts.dropped[reasonNotTaking]; n != size {
		t.Errorf("counted %d frames as not taking, want %d", n, size)
	}
}

// lockWaiters is stackWaiters over a dump of every goroutine's stack. It
// panics where stackWaiters refuses the dump, so a test waiting on it fails at
// once with the form the dump left, where it would wait to its timeout. A
// form stackWaiters neither reads nor refuses still leaves the wait to its
// timeout.
func lockWaiters(name, reason string) []string {
	buf := make([]byte, 1<<16)
	n := runtime.Stack(buf, true)
	for n == len(buf) {
		buf = make([]byte, 2*len(buf))
		n = runtime.Stack(buf, true)
	}
	places, err := stackWaiters(buf[:n], name, reason)
	if err != nil {
		panic(err)
	}
	return places
}

var (
	// stackHeader is the line runtime.Stack heads each goroutine with
	stackHeader = regexp.MustCompile(`^goroutine \d+ .*\[[^]]+\]:$`)
	// stackHeaderAt is a line that heads a goroutine, met inside another's stack
	stackHeaderAt = regexp.MustCompile(`(?m)^goroutine \d+ `)
	// stackPlace is the file and line runtime.Stack places each frame at
	stackPlace = regexp.MustCompile(`^\S+:\d+$`)
)

// stackWaiters is, for each goroutine of dump whose stack holds a frame
// whose name holds name and whose wait reason is reason, such as
// sync.Mutex.Lock, the place in that frame it waits at. dump is in the form
// runtime.Stack writes: goroutines apart by a blank line, each headed by
// stackHeader with its wait reason in brackets, closed or followed by a comma
// and a space, each frame its function on a line and then a tab and its place
// as stackPlace reads it. A goroutine headed otherwise, a header met inside a
// stack, a reason followed otherwise, or a frame of name placed otherwise, is
// an error naming the form.
func stackWaiters(dump []byte, name, reason string) ([]string, error) {
	var places []string
	for _, g := range bytes.Split(dump, []byte("\n\n")) {
		header, stack, _ := bytes.Cut(g, []byte("\n"))
		if !stackHeader.Match(header) {
			return nil, fmt.Errorf("a goroutine of the stack dump is headed %q, where runtime.Stack's form is goroutine <id> [<wait reason>]:", header)
		}
		if at := stackHeaderAt.Find(stack); at != nil {
			return nil, fmt.Errorf("a goroutine of the stack dump is headed by %q inside the stack of %q, where runtime.Stack's form is goroutines apart by a blank line", at, header)
		}
		_, after, waits := bytes.Cut(header, []byte("["+reason))
		if waits && !bytes.HasPrefix(after, []byte("]")) && !bytes.HasPrefix(after, []byte(", ")) {
			return nil, fmt.Errorf("the wait reason %s in the stack dump's header %q is followed by %q, where runtime.Stack's form is [<wait reason>] or [<wait reason>, <time>]", reason, header, after)
		}
		_, frame, held := bytes.Cut(stack, []byte(name))
		if !held || !waits {
			continue
		}
		_, place, _ := bytes.Cut(frame, []byte("\n\t"))
		at, _, _ := bytes.Cut(place, []byte(" "))
		at = bytes.TrimSpace(at)
		if !stackPlace.Match(at) {
			return nil, fmt.Errorf("a frame of %s in the stack dump is placed at %q, where runtime.Stack's form is a tab and <file>:<line>", name, at)
		}
		places = append(places, string(at))
	}
	return places, nil
}

// A dump in runtime.Stack's form gives the place each waiter of a name waits
// at, and a goroutine headed, goroutines apart, a wait reason followed or a
// frame placed in another form is refused with the form that was wanted
func TestStackWaitersReadsTheFormOfRuntimeStack(t *testing.T) {
	const name, reason = "(*Exit).flowsStatus(", "sync.Mutex.Lock"
	dump := strings.Join([]string{
		"goroutine 7 [running]:",
		"main.run()",
		"\t/src/main.go:10 +0x1d",
		"",
		"goroutine 9 [sync.Mutex.Lock, 2 minutes]:",
		"internal/sync.(*Mutex).lockSlow(0xc000010000)",
		"\t/go/src/internal/sync/mutex.go:149 +0x15d",
		"ranet3.com/pkgs/ranet3/internal/egress/userspace.(*Exit).flowsStatus(0xc000020000)",
		"\t/src/status.go:88 +0x2c",
		"",
		"goroutine 11 [chan receive]:",
		"ranet3.com/pkgs/ranet3/internal/egress/userspace.(*Exit).flowsStatus(0xc000030000)",
		"\t/src/status.go:90 +0x40",
		"",
	}, "\n")
	if got, err := stackWaiters([]byte(dump), name, reason); err != nil || !slices.Equal(got, []string{"/src/status.go:88"}) {
		t.Errorf("a dump in runtime.Stack's form gives %q and %v, want the one waiter at /src/status.go:88", got, err)
	}
	for what, unread := range map[string]string{
		"a goroutine headed otherwise":     strings.Replace(dump, "goroutine 11 [chan receive]:", "thread 11 waits on a channel", 1),
		"goroutines apart by one newline":  strings.Replace(dump, "\n\ngoroutine 9 ", "\ngoroutine 9 ", 1),
		"a wait reason followed otherwise": strings.Replace(dump, "[sync.Mutex.Lock, 2 minutes]", "[sync.Mutex.Lock 2 minutes]", 1),
		"a frame placed otherwise":         strings.Replace(dump, "\t/src/status.go:88 +0x2c", "\tat /src/status.go line 88", 1),
	} {
		if _, err := stackWaiters([]byte(unread), name, reason); err == nil || !strings.Contains(err.Error(), "runtime.Stack's form") {
			t.Errorf("%s is read with %v, want an error naming runtime.Stack's form", what, err)
		}
	}
}

// A stop and `ranet3 down` log each family not ready and the advertisement's
// change at info, since neither is a fault of the exit
func TestExitLogsItsStopAtInfo(t *testing.T) {
	count := func(lines, level, message string) int {
		return strings.Count(lines, "level="+level+" msg=\""+message+"\"")
	}
	for name, stop := range map[string]func(*testing.T, *exitHarness){
		"shutdown": func(t *testing.T, h *exitHarness) { h.stopRun(t) },
		"ranet3 down": func(t *testing.T, h *exitHarness) {
			waitFor(t, "the first announcement", func() bool { return h.republishes() != 0 })
			republished := h.republishes()
			h.exit.SetEnabled(false)
			// the empty announcement is published after its log line, so its
			// republish orders the line before the read
			waitFor(t, "the empty announcement", func() bool { return h.republishes() > republished })
		},
	} {
		t.Run(name, func(t *testing.T) {
			var lines strings.Builder
			logtest.SetDefault(t, slog.New(slog.NewTextHandler(&lines, nil)))
			h := newExitHarness(t, newFakeMesh(), &fakePlatform{routes4: true, routes6: true})
			h.run(t)
			stop(t, h)
			got := lines.String()
			if count(got, "INFO", "egress not ready") != 2 || count(got, "INFO", "egress advertisement changed") != 1 ||
				count(got, "WARN", "egress not ready") != 0 || count(got, "WARN", "egress advertisement changed") != 0 {
				t.Errorf("the %s logged other than both families not ready and the advertisement's change at info:\n%s", name, got)
			}
		})
	}
}

// Close closes Raw of an exit whose Run never ran, once however often it is
// called, and hands back Raw's error from the first
func TestCloseClosesRawOnce(t *testing.T) {
	p := &fakePlatform{routes4: true, routes6: true}
	raw := &fakeRaw{closeErr: errRawClosed}
	rt := Runtime{Mesh: newFakeMesh(), Platform: p.platform(), Limits: testLimits()}
	rt.Platform.Raw = raw
	x, err := New(exitConfig(), rt)
	if err != nil {
		t.Fatal(err)
	}
	if err := x.Close(); !errors.Is(err, errRawClosed) {
		t.Errorf("close: %v, want Raw's error", err)
	}
	if err := x.Close(); err != nil || raw.closed != 1 {
		t.Errorf("second close %v with Raw closed %d times, want nothing more", err, raw.closed)
	}
}

var errRawClosed = errors.New("raw closed")

// fakeRaw records each packet sent through it, and closes with closeErr
type fakeRaw struct {
	closeErr    error
	sendErr     error
	sendStarted chan struct{}

	mu     sync.Mutex
	sent   [][]byte
	closed int
}

func (r *fakeRaw) Send(packet []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sendStarted != nil {
		close(r.sendStarted)
	}
	if r.sendErr != nil {
		return r.sendErr
	}
	r.sent = append(r.sent, bytes.Clone(packet))
	return nil
}

func (r *fakeRaw) sentSoFar() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([][]byte(nil), r.sent...)
}

func (r *fakeRaw) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed++
	return r.closeErr
}
