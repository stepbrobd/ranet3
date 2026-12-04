// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

package babel

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/logtest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

// wireSpeakerPair connects two Speakers via a plain in-memory relay (no
// ESP/crypto, since that's validated separately) that threads peer identity
// correctly: each side's netstack.Peer represents "the other side" from
// its own point of view, exactly as in the real client where each peer
// object corresponds to one ESP session. Non-Babel traffic (Receive
// returns false) falls through to the mesh, mirroring how a real
// per-peer ESP receive loop would dispatch between babel and app traffic.
func wireSpeakerPair(t *testing.T, cfg Config) (meshA, meshB *netstack.Mesh, speakerA, speakerB *Speaker) {
	t.Helper()
	// Babel only uses Mesh.Routes. Avoid creating a privileged TUN device for
	// protocol tests that never inject non-Babel data into the mesh.
	meshA = &netstack.Mesh{Routes: netstack.NewRouteTable()}
	meshB = &netstack.Mesh{Routes: netstack.NewRouteTable()}

	speakerA, err := New(cfg, Routes{}, Runtime{}, meshA)
	if err != nil {
		t.Fatal(err)
	}
	speakerB, err = New(cfg, Routes{}, Runtime{}, meshB)
	if err != nil {
		t.Fatal(err)
	}

	// Crypto and transport are tested separately. This pair only exercises
	// Babel and mesh delivery.
	var peerAForB, peerBForA *testPeer
	// a sender per direction, so a reply sent inside a delivery does not wait on the peer that is delivering it
	peerBForA = newTestPeer(t, "b", func(raw []byte) {
		if !speakerB.Receive(peerAForB.Peer, raw) {
			meshB.DeliverInbound(raw, peerAForB.MTU())
		}
	})
	peerAForB = newTestPeer(t, "a", func(raw []byte) {
		if !speakerA.Receive(peerBForA.Peer, raw) {
			meshA.DeliverInbound(raw, peerBForA.MTU())
		}
	})
	speakerA.AddPeer(peerBForA.Peer, identity.Identity{})
	speakerB.AddPeer(peerAForB.Peer, identity.Identity{})
	return meshA, meshB, speakerA, speakerB
}

func plainSealer(int) (netstack.BatchSealer, error) {
	return func(raw [][]byte, _ []byte, out [][]byte) ([][]byte, error) {
		return append(out[:0], raw...), nil
	}, nil
}

// settleTimeout bounds how long settle waits for a peer's sender to reach the barrier
const settleTimeout = 5 * time.Second

// testPeer is a peer whose sender hands each packet it transmits to deliver,
// nil dropping it, and a held one also keeps each packet until take takes it
type testPeer struct {
	*netstack.Peer
	// settleMu keeps one barrier in flight, so each settle waits for its own
	settleMu sync.Mutex
	settled  chan struct{}
	// mu guards held, which the sender appends to
	mu   sync.Mutex
	held [][]byte
}

func newTestPeer(t tester, id string, deliver func(raw []byte)) *testPeer {
	p := &testPeer{settled: make(chan struct{}, 1)}
	p.Peer = netstack.NewPeer(id, plainSealer, func(sealed [][]byte) error {
		for _, raw := range sealed {
			switch {
			case len(raw) == 0:
				p.settled <- struct{}{}
			case deliver != nil:
				deliver(raw)
			}
		}
		return nil
	}, nil)
	t.Cleanup(p.Close)
	return p
}

// newHeldPeer is a testPeer that also keeps every packet its sender hands over
func newHeldPeer(t tester, id string, deliver func(raw []byte)) *testPeer {
	var p *testPeer
	p = newTestPeer(t, id, func(raw []byte) {
		p.mu.Lock()
		p.held = append(p.held, slices.Clone(raw))
		p.mu.Unlock()
		if deliver != nil {
			deliver(raw)
		}
	})
	return p
}

// sent is every packet the peer holds, once its sender has handed over everything reserved before the call
func (p *testPeer) sent(t tester) [][]byte {
	t.Helper()
	p.settle(t)
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.held)
}

// take removes the first packet the peer holds and returns it, nil when it holds none
// a caller settles first for the packets reserved before it
func (p *testPeer) take() []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.held) == 0 {
		return nil
	}
	raw := p.held[0]
	p.held = p.held[1:]
	return raw
}

// settle returns once the sender has handed over every packet reserved before it
// the empty packet it sends takes the next place in the peer's order, which the sender keeps
// a control budget full of earlier places makes room as the sender hands them over
func (p *testPeer) settle(t tester) {
	t.Helper()
	p.settleMu.Lock()
	defer p.settleMu.Unlock()
	place, err := p.ReserveRawOrDrop(nil, 0)
	for deadline := time.Now().Add(settleTimeout); errors.Is(err, netstack.ErrSendQueueFull) && time.Now().Before(deadline); {
		runtime.Gosched()
		place, err = p.ReserveRawOrDrop(nil, 0)
	}
	if err != nil {
		t.Fatalf("peer %s refused the barrier: %v", p.ID, err)
	}
	if err := place.Send(); err != nil {
		t.Fatalf("peer %s did not queue the barrier: %v", p.ID, err)
	}
	select {
	case <-p.settled:
	case <-time.After(settleTimeout):
		t.Fatalf("peer %s did not reach the barrier within %s", p.ID, settleTimeout)
	}
}

// pairLearnWait bounds how long a test waits for one speaker of a running pair to install the route the other originates
const pairLearnWait = 5 * time.Second

// pairRTTWait bounds how long a test waits for one speaker of a running pair to measure its RTT to the other
const pairRTTWait = 3 * time.Second

// pairPoll is the pause between two looks at a running pair
const pairPoll = 20 * time.Millisecond

func TestSpeakerLearnsRouteAndRTT(t *testing.T) {
	fast := Config{Hello: dur(50 * time.Millisecond), Update: dur(100 * time.Millisecond)}
	meshA, _, speakerA, speakerB := wireSpeakerPair(t, fast)

	extra := netip.MustParsePrefix("10.66.9.9/32")
	speakerB.Originate(extra)

	dummySrc := netip.MustParseAddr("192.0.2.1")

	ctx := t.Context()
	go speakerA.Run(ctx)
	go speakerB.Run(ctx)

	deadline := time.Now().Add(pairLearnWait)
	for time.Now().Before(deadline) {
		if _, verdict, _ := meshA.Routes.Resolve(dummySrc, extra.Addr()); verdict == netstack.RoutePeer {
			break
		}
		time.Sleep(pairPoll)
	}
	peer, verdict, _ := meshA.Routes.Resolve(dummySrc, extra.Addr())
	if verdict != netstack.RoutePeer {
		t.Fatal("A never learned B's originated route within the deadline")
	}
	if peer.ID != "b" {
		t.Fatalf("route installed via peer %q, want \"b\"", peer.ID)
	}

	deadline = time.Now().Add(pairRTTWait)
	for time.Now().Before(deadline) {
		speakerA.mu.Lock()
		n := speakerA.neighbors["b"]
		have := n.haveRTT
		speakerA.mu.Unlock()
		if have {
			return
		}
		time.Sleep(pairPoll)
	}
	t.Fatal("A never measured RTT to B within the deadline")
}

// A peer may reflect an originated route back to us across a mesh. A stub
// must prefer its direct route, including when the reflected router ID is ours.
func TestSpeakerIgnoresEchoedOwnPrefix(t *testing.T) {
	meshA, _, speakerA, _ := wireSpeakerPair(t, Config{})

	mine := netip.MustParsePrefix("fd00:68::9/128")
	speakerA.Originate(mine)

	n := speakerA.neighbors["b"]
	if n == nil {
		t.Fatal("peer \"b\" not registered")
	}
	n.alive = true
	n.lastHelloTime = time.Now()
	n.lastHelloHold = neighborHoldNow()
	n.helloInterval = time.Minute
	n.haveReportedCost = true
	n.reportedCost = 32
	n.ihuExpiry = time.Now().Add(time.Minute)
	n.ihuHoldExpiry = neighborHoldNow() + time.Minute
	pkt := buildPacket(netip.MustParseAddr("fe80::b"), multicastGroup, EncodePacket([]RawTLV{
		EncodeRouterID(speakerA.routerID), // as if reflected back via another mesh node
		EncodeUpdate(Update{AE: AEIPv6, Plen: mine.Bits(), Seqno: 1, Metric: 32, Prefix: net.IP(mine.Addr().AsSlice())}),
	}))
	speakerA.handlePacket(n, pkt[ipv6HeaderLen+udpHeaderLen:])

	if peer, verdict, _ := meshA.Routes.Resolve(netip.MustParseAddr("192.0.2.1"), mine.Addr()); verdict == netstack.RoutePeer {
		t.Fatalf("A installed a learned route for its own originated prefix via peer %q", peer.ID)
	}
}

// sourceSpecificUpdateTLV hand-builds an Update TLV with a trailing Source
// Prefix sub-TLV (RFC 9079 section 5.1). EncodeUpdate
// doesn't support this (we never originate source-specific routes), so
// tests exercising receive-side handling build the bytes directly, same
// as tlv_test.go's TestUpdateWithSourcePrefix.
func sourceSpecificUpdateTLV(dest netip.Prefix, source netip.Prefix, metric uint16) RawTLV {
	ae := updateAE(dest)
	destBytes := dest.Addr().AsSlice()
	if dest.Addr().Is4() {
		b := dest.Addr().As4()
		destBytes = b[:]
	}
	srcBytes := source.Addr().AsSlice()
	if source.Addr().Is4() {
		b := source.Addr().As4()
		srcBytes = b[:]
	}
	srcBytes = srcBytes[:prefixByteLen(source.Bits())]

	body := make([]byte, 0, 32)
	body = append(body, ae, 0, byte(dest.Bits()), 0)   // AE, Flags, Plen, Omitted
	body = append(body, 0, 200)                        // Interval: 200 centiseconds, long enough to outlive the test
	body = append(body, 0, 1)                          // Seqno
	body = append(body, byte(metric>>8), byte(metric)) // Metric
	body = append(body, destBytes[:prefixByteLen(dest.Bits())]...)
	body = append(body, SubTLVSourcePrefix, byte(1+len(srcBytes)), byte(source.Bits()))
	body = append(body, srcBytes...)
	return RawTLV{Type: TLVUpdate, Body: body}
}

// reachableLinkCost is the link cost makeNeighborReachable leaves, which a route's cost adds to what its neighbor advertised
const reachableLinkCost = 32

func makeNeighborReachable(n *neighborState) {
	n.alive = true
	n.lastHelloTime = time.Now()
	n.lastHelloHold = neighborHoldNow()
	n.helloInterval = time.Minute
	n.haveReportedCost = true
	n.reportedCost = reachableLinkCost
	n.ihuExpiry = time.Now().Add(time.Minute)
	n.ihuHoldExpiry = neighborHoldNow() + time.Minute
}

// A Source Prefix sub-TLV is installed as a (source, destination) entry in the
// mesh's route table. Two source-specific routes to the same destination, from
// different peers or prefixes, must coexist independently and only resolve for
// lookups whose source address falls within their respective source prefix.
func TestSpeakerSADR(t *testing.T) {
	_, _, speakerA, _ := wireSpeakerPair(t, Config{})

	n := speakerA.neighbors["b"]
	if n == nil {
		t.Fatal("peer \"b\" not registered")
	}
	makeNeighborReachable(n)

	dest := netip.MustParsePrefix("10.77.0.0/24")
	covering := netip.MustParsePrefix("10.66.0.0/16")
	other := netip.MustParsePrefix("10.99.0.0/16")

	pkt := buildPacket(netip.MustParseAddr("fe80::b"), multicastGroup, EncodePacket([]RawTLV{
		EncodeRouterID([8]byte{1, 2, 3, 4, 5, 6, 7, 8}),
		sourceSpecificUpdateTLV(dest, other, 64),
	}))
	speakerA.handlePacket(n, pkt[ipv6HeaderLen+udpHeaderLen:])

	// A source inside `other`'s prefix must resolve via the
	// source-specific route just installed.
	if _, verdict, _ := speakerA.mesh.Routes.Resolve(netip.MustParseAddr("10.99.1.1"), dest.Addr()); verdict != netstack.RoutePeer {
		t.Fatal("did not install the source-specific route for a source within its prefix")
	}
	// A source outside `other`'s prefix, and with no any-source fallback
	// route to dest, must not match at all.
	if _, verdict, _ := speakerA.mesh.Routes.Resolve(netip.MustParseAddr("10.66.1.1"), dest.Addr()); verdict == netstack.RoutePeer {
		t.Fatal("a source-specific route matched a source outside its prefix")
	}

	// A second, independent source-specific route to the *same*
	// destination must coexist rather than replacing the first.
	pkt = buildPacket(netip.MustParseAddr("fe80::b"), multicastGroup, EncodePacket([]RawTLV{
		EncodeRouterID([8]byte{1, 2, 3, 4, 5, 6, 7, 8}),
		sourceSpecificUpdateTLV(dest, covering, 64),
	}))
	speakerA.handlePacket(n, pkt[ipv6HeaderLen+udpHeaderLen:])

	if _, verdict, _ := speakerA.mesh.Routes.Resolve(netip.MustParseAddr("10.66.1.1"), dest.Addr()); verdict != netstack.RoutePeer {
		t.Fatal("did not install the second source-specific route")
	}
	if _, verdict, _ := speakerA.mesh.Routes.Resolve(netip.MustParseAddr("10.99.1.1"), dest.Addr()); verdict != netstack.RoutePeer {
		t.Fatal("installing a second source-specific route disturbed the first")
	}
}

// SelectedOrigin gives the router-id of the route the speaker selected for a
// destination, by the destination masked, and nothing for one it holds no
// route to
func TestSelectedOriginIsTheRouterIDOfTheSelectedRoute(t *testing.T) {
	_, _, speakerA, _ := wireSpeakerPair(t, Config{})
	n := speakerA.neighbors["b"]
	if n == nil {
		t.Fatal("peer \"b\" not registered")
	}
	makeNeighborReachable(n)
	dest := netip.MustParsePrefix("192.0.2.64/26")
	id := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	pkt := buildPacket(netip.MustParseAddr("fe80::b"), multicastGroup, EncodePacket([]RawTLV{
		EncodeRouterID(id),
		EncodeUpdate(Update{AE: updateAE(dest), Plen: dest.Bits(), Interval: 200, Seqno: 1, Metric: 64, Prefix: net.IP(dest.Addr().AsSlice())}),
	}))
	speakerA.handlePacket(n, pkt[ipv6HeaderLen+udpHeaderLen:])
	for _, asked := range []string{"192.0.2.64/26", "192.0.2.70/26"} {
		if got, ok := speakerA.SelectedOrigin(netip.MustParsePrefix(asked)); !ok || got != id {
			t.Errorf("SelectedOrigin(%s) = %x, %v, want %x", asked, got, ok, id)
		}
	}
	if got, ok := speakerA.SelectedOrigin(netip.MustParsePrefix("198.51.100.0/24")); ok {
		t.Errorf("SelectedOrigin of a destination with no route = %x, want none", got)
	}
}

// downLearnWait bounds how long a test waits for a running pair to install the route whose retraction it then watches
const downLearnWait = 3 * time.Second

// downRetractWait bounds how long a test waits for a speaker to retract the routes of a neighbor that went silent
const downRetractWait = 2 * time.Second

func TestSpeakerRetractsRouteOnNeighborDown(t *testing.T) {
	fast := Config{Hello: dur(30 * time.Millisecond), Update: dur(60 * time.Millisecond)}
	meshA, _, speakerA, speakerB := wireSpeakerPair(t, fast)

	extra := netip.MustParsePrefix("10.67.9.9/32")
	speakerB.Originate(extra)
	dummySrc := netip.MustParseAddr("192.0.2.1")

	ctx := t.Context()
	go speakerA.Run(ctx)
	bCtx, bCancel := context.WithCancel(ctx)
	go speakerB.Run(bCtx)

	deadline := time.Now().Add(downLearnWait)
	for time.Now().Before(deadline) {
		if _, verdict, _ := meshA.Routes.Resolve(dummySrc, extra.Addr()); verdict == netstack.RoutePeer {
			break
		}
		time.Sleep(pairPoll)
	}
	if _, verdict, _ := meshA.Routes.Resolve(dummySrc, extra.Addr()); verdict != netstack.RoutePeer {
		t.Fatal("A never learned the route before the down test could proceed")
	}

	bCancel() // B stops sending Hello entirely, simulating a dead link

	deadline = time.Now().Add(downRetractWait)
	for time.Now().Before(deadline) {
		if _, verdict, _ := meshA.Routes.Resolve(dummySrc, extra.Addr()); verdict != netstack.RoutePeer {
			return
		}
		time.Sleep(pairPoll)
	}
	t.Fatal("A never retracted the route after B went silent")
}

func TestPeerHandleRemovesExactNeighborAndRoutes(t *testing.T) {
	mesh := &netstack.Mesh{Routes: netstack.NewRouteTable()}
	speaker, err := New(Config{}, Routes{}, Runtime{}, mesh)
	if err != nil {
		t.Fatal(err)
	}
	peer := &netstack.Peer{ID: "peer"}
	handle := speaker.AddPeer(peer, identity.Identity{})
	n := speaker.neighbors[peer.ID]
	dest := netip.MustParsePrefix("10.88.0.0/16")
	key := routeKey{dest: dest}
	makeNeighborReachable(n)
	speaker.routes.update(n, key, advertisement{routerID: [8]byte{1}, seqno: 1, metric: 1}, time.Minute, time.Now())

	handle.Close()
	handle.Close()
	if speaker.neighbors[peer.ID] != nil {
		t.Fatal("closed peer remains registered")
	}
	if _, verdict, _ := mesh.Routes.Resolve(netip.MustParseAddr("192.0.2.1"), dest.Addr()); verdict == netstack.RoutePeer {
		t.Fatal("closed peer route remains installed")
	}

	newPeer := &netstack.Peer{ID: "peer"}
	newHandle := speaker.AddPeer(newPeer, identity.Identity{})
	defer newHandle.Close()
	handle.Close()
	if speaker.neighbors[peer.ID] == nil {
		t.Fatal("stale handle removed replacement peer")
	}
}

func TestWildcardUpdateRetractsEveryRouteFromNeighbor(t *testing.T) {
	mesh := &netstack.Mesh{Routes: netstack.NewRouteTable()}
	speaker, err := New(Config{}, Routes{}, Runtime{}, mesh)
	if err != nil {
		t.Fatal(err)
	}
	peer := &netstack.Peer{ID: "peer"}
	handle := speaker.AddPeer(peer, identity.Identity{})
	defer handle.Close()
	neighbor := speaker.neighbors[peer.ID]
	makeNeighborReachable(neighbor)
	for _, dest := range []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16"), netip.MustParsePrefix("10.2.0.0/16")} {
		key := routeKey{dest: dest}
		speaker.routes.update(neighbor, key, advertisement{routerID: [8]byte{1}, seqno: 1, metric: 1}, time.Minute, time.Now())
	}
	body := []byte{AEWildcard, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff}
	speaker.handlePacket(neighbor, EncodePacket([]RawTLV{{Type: TLVUpdate, Body: body}}))
	// The entries survive as unreachable holds, RFC 8966 section 3.5.4, but
	// nothing may forward through them any more.
	for _, dest := range []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16"), netip.MustParsePrefix("10.2.0.0/16")} {
		if forwards(mesh, dest) {
			t.Fatalf("wildcard retraction left %s forwarding: %v", dest, mesh.Routes.Debug())
		}
	}
}

func TestWildcardRetractionWithdrawsSourceSpecificRoutes(t *testing.T) {
	speaker, first, _ := captureSpeaker(t, Config{})
	makeNeighborReachable(first)
	secondPeer := addReachablePeer(t, speaker, "second", reachableLinkCost)
	second := speaker.neighbors[secondPeer.ID]
	makeNeighborReachable(second)

	keys := []routeKey{
		{dest: netip.MustParsePrefix("2001:db8:1::/64"), source: netip.MustParsePrefix("2001:db8:11::/64")},
		{dest: netip.MustParsePrefix("2001:db8:2::/64"), source: netip.MustParsePrefix("2001:db8:12::/64")},
		{dest: netip.MustParsePrefix("2001:db8:3::/64"), source: netip.MustParsePrefix("2001:db8:13::/64")},
	}
	for i, key := range keys {
		n := first
		if i == 2 {
			n = second
		}
		speaker.handlePacket(n, updatePacket(byte(i+1), key, 64, time.Minute))
		entry := speaker.routes.entries[key]
		if entry == nil || entry.selected.neighbor != n {
			t.Fatalf("route %v was not selected from %s", key, n.peer.ID)
		}
		if peer, ok := entryAt(speaker.mesh, key); !ok || peer != n.peer {
			t.Fatalf("forwarding entry %v = %v, %v before retraction", key, peerName(peer), ok)
		}
	}

	speaker.handlePacket(first, EncodePacket([]RawTLV{wildcardRetraction()}))
	for _, key := range keys[:2] {
		route := speaker.routes.route(first, key)
		if route == nil || route.rxMetric != MetricInfinity {
			t.Errorf("route %v from first peer was not held at infinity: %+v", key, route)
		}
		if entry := speaker.routes.entries[key]; entry == nil || entry.selected.neighbor != nil {
			t.Errorf("route %v remains selected after retraction: %+v", key, entry)
		}
		if peer, ok := entryAt(speaker.mesh, key); !ok || peer != netstack.Unreachable {
			t.Errorf("forwarding entry %v = %v, %v, want unreachable hold", key, peerName(peer), ok)
		}
	}
	if entry := speaker.routes.entries[keys[2]]; entry == nil || entry.selected.neighbor != second {
		t.Errorf("second peer's route was withdrawn: %+v", entry)
	}
	if peer, ok := entryAt(speaker.mesh, keys[2]); !ok || peer != second.peer {
		t.Errorf("second peer's forwarding entry = %v, %v", peerName(peer), ok)
	}
}

func TestAcknowledgmentUsesUnicastDestination(t *testing.T) {
	mesh := &netstack.Mesh{Routes: netstack.NewRouteTable()}
	speaker, err := New(Config{}, Routes{}, Runtime{}, mesh)
	if err != nil {
		t.Fatal(err)
	}
	var sent []byte
	peer := newTestPeer(t, "peer", func(raw []byte) { sent = append([]byte(nil), raw...) })
	handle := speaker.AddPeer(peer.Peer, identity.Identity{})
	defer handle.Close()
	neighbor := speaker.neighbors[peer.ID]
	destination := netip.MustParseAddr("fe80::2")
	neighbor.addr = destination
	if reserved := speaker.reserveTo(neighbor, destination, []RawTLV{EncodeAck(1)}); reserved != nil {
		reserved.Send()
	}
	peer.settle(t)
	got, ok := netip.AddrFromSlice(sent[24:40])
	if !ok || got != destination {
		t.Fatalf("Ack destination = %v, want %v", got, destination)
	}
}

// dur is the file's spelling of an interval, for a test that holds a Go one.
func dur(d time.Duration) schema.Duration { return schema.Duration(d) }

// captureSpeaker builds one speaker over a recording peer. The runtime is
// optional, since most tests care about the capability alone and let the
// router id and the packet size be resolved for them.
func captureSpeaker(t *testing.T, cfg Config, runtime ...Runtime) (*Speaker, *neighborState, *capture) {
	t.Helper()
	var rt Runtime
	if len(runtime) == 1 {
		rt = runtime[0]
	}
	mesh := &netstack.Mesh{Routes: netstack.NewRouteTable()}
	speaker, err := New(cfg, Routes{}, rt, mesh)
	if err != nil {
		t.Fatal(err)
	}
	c := &capture{t: t, peer: newHeldPeer(t, "peer", nil)}
	speaker.AddPeer(c.peer.Peer, identity.Identity{})
	neighbor := speaker.neighbors[c.peer.ID]
	neighbor.addr = netip.MustParseAddr("fe80::2")
	return speaker, neighbor, c
}

// capture reads what captureSpeaker's peer transmitted
type capture struct {
	t    *testing.T
	peer *testPeer
}

// sent is every packet transmitted since the last reset, once the peer has
// transmitted everything reserved before the call
func (c *capture) sent() [][]byte {
	c.t.Helper()
	return c.peer.sent(c.t)
}

// reset forgets every packet reserved before the call
func (c *capture) reset() {
	c.t.Helper()
	c.peer.settle(c.t)
	for c.peer.take() != nil {
	}
}

func TestUnscheduledAndUnicastHelloState(t *testing.T) {
	speaker, neighbor, _ := captureSpeaker(t, Config{})
	speaker.handlePacket(neighbor, EncodePacket([]RawTLV{EncodeHello(Hello{Seqno: 1, Interval: 100})}))
	deadline := neighbor.lastHelloTime.Add(deadTimeout(neighbor.helloInterval))
	speaker.handlePacket(neighbor, EncodePacket([]RawTLV{EncodeHello(Hello{Seqno: 2, Interval: 0})}))
	speaker.handlePacket(neighbor, EncodePacket([]RawTLV{EncodeHello(Hello{Seqno: 3, Interval: 200, Unicast: true})}))
	if got := neighbor.lastHelloTime.Add(deadTimeout(neighbor.helloInterval)); !got.Equal(deadline) {
		t.Fatalf("unscheduled Hello moved deadline from %v to %v", deadline, got)
	}
	if neighbor.unicastHelloInterval != 2*time.Second {
		t.Fatalf("unicast interval = %v", neighbor.unicastHelloInterval)
	}
}

func TestIHUAddressAndRTTOrder(t *testing.T) {
	speaker, neighbor, _ := captureSpeaker(t, Config{})
	now := nowMicros()
	// First, an explicitly addressed IHU for another interface is ignored.
	body := make([]byte, 22)
	body[0] = AEIPv6
	body[2], body[3], body[4], body[5] = 0, 77, 0, 100
	copy(body[6:], net.ParseIP("fe80::dead").To16())
	speaker.handlePacket(neighbor, EncodePacket([]RawTLV{{Type: TLVIHU, Body: body}}))
	haveCost := neighbor.haveReportedCost
	if haveCost {
		t.Fatal("accepted IHU addressed to a different local interface")
	}

	// IHU preceding Hello in the same packet still yields a valid sample.
	ihu := EncodeIHU(IHU{RxCost: 64, Interval: 100, OriginTS: now - 10_000, ReceiveTS: 1_000, HasTS: true})
	hello := EncodeHello(Hello{Seqno: 1, Interval: 100, TxTS: 1_500, HasTS: true})
	speaker.handlePacket(neighbor, EncodePacket([]RawTLV{ihu, hello}))
	haveRTT := neighbor.haveRTT
	if !haveRTT {
		t.Fatal("IHU-before-Hello packet did not produce an RTT sample")
	}
}

func TestOriginRequestsAndUpdateSplitting(t *testing.T) {
	routerID := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	speaker, neighbor, packets := captureSpeaker(t, Config{}, Runtime{RouterID: routerID, PacketSize: 64})
	first := netip.MustParsePrefix("10.0.0.1/32")
	second := netip.MustParsePrefix("2001:db8::1/128")
	speaker.Originate(first)
	speaker.Originate(second)
	// A third, because every Update in this dump carries the same origin and
	// only the first spells its id out: two of them now fit in one packet.
	speaker.Originate(netip.MustParsePrefix("2001:db8::2/128"))
	packets.reset()
	speaker.flushUpdates()
	dump := packets.sent()
	if len(dump) < 2 {
		t.Fatalf("oversized update dump used %d packet(s), want multiple", len(dump))
	}
	for _, packet := range dump {
		if got := len(packet) - ipv6HeaderLen - udpHeaderLen; got > speaker.packetSize {
			t.Fatalf("Babel packet is %d bytes, limit %d", got, speaker.packetSize)
		}
	}

	packets.reset()
	speaker.handlePacket(neighbor, EncodePacket([]RawTLV{EncodeSeqnoRequest(SeqnoRequest{
		AE: AEIPv4, Prefix: first, Seqno: 9, HopCount: 64, RouterID: routerID,
	})}))
	if replies := packets.sent(); len(replies) != 0 || speaker.originSeqno != 1 {
		t.Fatalf("Seqno Request produced %d replies and seqno %d before the triggered update", len(replies), speaker.originSeqno)
	}
	speaker.sendTriggered(time.Now())
	if replies := packets.sent(); len(replies) != 1 || speaker.originSeqno != 2 {
		t.Fatalf("Seqno Request produced %d replies and seqno %d", len(replies), speaker.originSeqno)
	}

	packets.reset()
	missing := netip.MustParsePrefix("10.0.0.9/32")
	speaker.handlePacket(neighbor, EncodePacket([]RawTLV{EncodeRouteRequest(RouteRequest{AE: AEIPv4, Prefix: missing})}))
	replies := packets.sent()
	if len(replies) != 1 {
		t.Fatalf("missing Route Request produced %d replies", len(replies))
	}
	payload := replies[0][ipv6HeaderLen+udpHeaderLen:]
	tlvs, err := DecodePacket(payload)
	if err != nil {
		t.Fatal(err)
	}
	update, err := (&PrefixDecoder{}).Decode(tlvs[len(tlvs)-1].Body)
	if err != nil || update.Metric != MetricInfinity {
		t.Fatalf("missing route reply = %+v, %v", update, err)
	}
}

// stallWait bounds how long a test waits for the speaker to send while one neighbor's transport never returns
const stallWait = 20 * time.Second

// The speaker sends to every neighbor from one goroutine, and Receive runs on
// the sending peer's own decrypt path. A send that waits on a peer whose queue
// is backed up therefore stops hellos, updates and retractions to every other
// neighbor, and at the default dead timeout each of them declares this node
// down fourteen seconds later.
func TestStalledNeighborDoesNotHoldOthers(t *testing.T) {
	speaker, err := New(Config{}, Routes{}, Runtime{}, &netstack.Mesh{Routes: netstack.NewRouteTable()})
	if err != nil {
		t.Fatal(err)
	}
	block := make(chan struct{})
	stalled := netstack.NewPeer("stalled", plainSealer, func([][]byte) error {
		<-block
		return nil
	}, nil)
	// The transport has to be released before Close, which waits for the
	// sender goroutine sitting inside it.
	defer func() { close(block); stalled.Close() }()
	healthy := make(chan struct{}, 64)
	moving := netstack.NewPeer("moving", plainSealer, func(sealed [][]byte) error {
		for range sealed {
			select {
			case healthy <- struct{}{}:
			default:
			}
		}
		return nil
	}, nil)
	defer moving.Close()
	speaker.AddPeer(stalled, identity.Identity{})
	speaker.AddPeer(moving, identity.Identity{})

	// Something to say to both of them, and enough rounds to fill the stalled
	// peer's queue several times over.
	speaker.Originate(netip.MustParsePrefix("fd00:a::/64"))
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		for range 200 {
			speaker.mu.Lock()
			actions := speaker.updateActions(time.Now())
			speaker.mu.Unlock()
			speaker.mu.Lock()
			send := speaker.emitLocked(actions)
			speaker.mu.Unlock()
			send()
		}
	}()
	select {
	case <-sent:
	case <-time.After(stallWait):
		t.Fatal("the speaker was held by one neighbor whose transport never returned")
	}
	// Waited for rather than sampled: a place is taken under the lock and the
	// peer's own sender goroutine transmits it afterward, so a machine that
	// has not scheduled that goroutine yet is not a speaker that is stuck.
	select {
	case <-healthy:
	case <-time.After(stallWait):
		t.Error("the healthy neighbor received nothing")
	}
}

// Four things reach the route table only through New: writing the forwarding
// entry of a key it has no route for, how long an update this node sends
// stays selectable at a neighbor, and the smoothing time constant of RFC 8966
// Appendix A.3 and the triggered-update threshold of section 3.7.2, the last
// three of which the config decides.
func TestNewSpeakerCarriesItsConfigurationIntoTheRouteTable(t *testing.T) {
	cfg := Config{Hello: dur(4 * time.Second), Update: dur(16 * time.Second)}
	mesh := &netstack.Mesh{Routes: netstack.NewRouteTable()}
	speaker, err := New(cfg, Routes{}, Runtime{}, mesh)
	if err != nil {
		t.Fatal(err)
	}
	key := routeKey{dest: netip.MustParsePrefix("fd00:a::/64")}
	resolves := func() netstack.Verdict {
		_, verdict, _ := mesh.Routes.Resolve(netip.Addr{}, key.dest.Addr().Next())
		return verdict
	}
	mesh.Routes.Set(key.source, key.dest, netstack.Unreachable)
	speaker.routes.forget(key, false)
	if verdict := resolves(); verdict != netstack.RouteNone {
		t.Errorf("forget left the forwarding entry behind, which resolves as %v", verdict)
	}
	speaker.routes.forget(key, true)
	if verdict := resolves(); verdict != netstack.RouteHeld {
		t.Errorf("forget of a held key resolves it as %v, want it held", verdict)
	}
	// RFC 8966 Appendix B: a neighbor's route expires 3.5 update intervals,
	// 56 seconds, after this node's update arrives, which takes up to one
	// Hello interval to get there
	if want := 60 * time.Second; speaker.routes.updateExpiry != want {
		t.Errorf("an update stays selectable for %s, want %s", speaker.routes.updateExpiry, want)
	}
	// RFC 8966 Appendix A.3 recommends a hysteresis time constant of a small
	// multiple of the Hello interval, and one link's base cost is the scale at
	// which a metric change is worth a triggered update. Zero for either turns
	// that off: a flapping link would change the selected route on every
	// update and send one for every change.
	if want := 3 * cfg.HelloInterval(); speaker.routes.tau != want {
		t.Errorf("hysteresis time constant is %s, want %s", speaker.routes.tau, want)
	}
	if speaker.routes.trigger != cfg.CostEffective().RxCost {
		t.Errorf("triggered-update threshold is %d, want one link's base cost, %d",
			speaker.routes.trigger, cfg.CostEffective().RxCost)
	}
}

// The defaults are a fleet interoperability choice, not an arbitrary number.
func TestBabelDefaultsMatchFleet(t *testing.T) {
	cost := DefaultCostParams()
	// BABEL_RXCOST_WIRED, the value BIRD uses and the fleet sets
	// explicitly. At 32 a ranet3 hop looks three times cheaper than a BIRD
	// hop and a mixed fleet pulls transit onto whichever nodes run this.
	if cost.RxCost != 96 {
		t.Errorf("default rxcost is %d, want 96", cost.RxCost)
	}
	if cost.RTT.Weight != 1024 || cost.RTT.Max != dur(1024*time.Millisecond) {
		t.Errorf("default rtt costing is %d over %s, want 1024 over 1024ms", cost.RTT.Weight, cost.RTT.Max)
	}
	var cfg Config
	if cfg.HelloInterval() != 4*time.Second || cfg.UpdateInterval() != 16*time.Second {
		t.Errorf("default intervals are %s and %s, want the 4s and 16s of RFC 8966 Appendix B",
			cfg.HelloInterval(), cfg.UpdateInterval())
	}
}

// A retraction consumes the record that says the neighbor was ever told about
// the prefix, and advertisableKeys reads that record. If a dropped packet
// consumed it anyway, the prefix leaves every later dump too and the neighbor
// black-holes it until its own expiry, which at the defaults is 56 seconds.
func TestDroppedRetractionIsSentAgain(t *testing.T) {
	speaker, err := New(Config{}, Routes{}, Runtime{}, &netstack.Mesh{Routes: netstack.NewRouteTable()})
	if err != nil {
		t.Fatal(err)
	}
	block := make(chan struct{})
	var release sync.Once
	unblock := func() { release.Do(func() { close(block) }) }
	var blocking atomic.Bool
	blocking.Store(true)
	var delivered atomic.Int64
	peer := netstack.NewPeer("peer", plainSealer, func(sealed [][]byte) error {
		if blocking.Load() {
			<-block
		}
		delivered.Add(int64(len(sealed)))
		return nil
	}, nil)
	defer func() { unblock(); peer.Close() }()
	defer speaker.AddPeer(peer, identity.Identity{}).Close()

	dest := netip.MustParsePrefix("fd00:a::/64")
	key := routeKey{dest: dest}
	speaker.Originate(dest)
	speaker.mu.Lock()
	announce := speaker.updateActions(time.Now())
	speaker.mu.Unlock()
	emit(speaker, announce)
	speaker.mu.Lock()
	_, told := speaker.neighbors["peer"].advertised[key]
	speaker.mu.Unlock()
	if !told {
		t.Fatal("the announcement was not recorded, so there is no record for a retraction to consume")
	}

	// The peer's transport is stuck, so fill its queue through the same path
	// babel uses until it starts refusing, and the retraction is then dropped.
	for range 4096 {
		place, err := peer.ReserveRawOrDrop([]byte("bulk"), 41)
		if errors.Is(err, netstack.ErrSendQueueFull) {
			break
		}
		place.Send()
	}
	speaker.SetOriginated(nil)
	speaker.mu.Lock()
	retract := speaker.updateActions(time.Now())
	speaker.mu.Unlock()
	emit(speaker, retract)

	speaker.mu.Lock()
	_, stillTold := speaker.neighbors["peer"].advertised[key]
	speaker.mu.Unlock()
	if !stillTold {
		t.Fatal("a dropped retraction consumed the record, so no later dump will carry it")
	}

	// With the transport working again the very next dump carries it.
	blocking.Store(false)
	unblock()
	speaker.mu.Lock()
	again := speaker.updateActions(time.Now())
	speaker.mu.Unlock()
	var retractions int
	for _, action := range again {
		for _, tlv := range action.tlvs {
			if tlv.Type != TLVUpdate {
				continue
			}
			var decoder PrefixDecoder
			if u, err := decoder.Decode(tlv.Body); err == nil && u.Metric == MetricInfinity {
				retractions++
			}
		}
	}
	if retractions == 0 {
		t.Error("the next dump did not carry the retraction the dropped packet lost")
	}
}

// RFC 8966 section 3.4.1 lets a node send an unscheduled Hello "for any
// reason", and it carries no interval, so it promises nothing about the next
// one. Treating it as proof of life makes the neighbor up and immediately down
// again, which costs a reselection and a pair of log lines per Hello.
func TestUnscheduledHelloDoesNotFlapANeighbor(t *testing.T) {
	s, neighbor, _ := captureSpeaker(t, Config{})
	now := time.Now()
	unscheduled := EncodePacket([]RawTLV{EncodeHello(Hello{Seqno: 1})})
	for range 5 {
		s.handlePacket(neighbor, unscheduled)
	}
	if neighbor.alive {
		t.Error("an unscheduled Hello alone brought the neighbor up, with nothing to keep it there")
	}

	// A scheduled one does, and an unscheduled one then keeps it up rather
	// than being ignored.
	s.handlePacket(neighbor, EncodePacket([]RawTLV{EncodeHello(Hello{Seqno: 2, Interval: 100})}))
	if !neighbor.alive || !neighbor.isAlive(now) {
		t.Fatal("a scheduled Hello did not bring the neighbor up")
	}
	s.handlePacket(neighbor, unscheduled)
	if !neighbor.isAlive(now) {
		t.Error("an unscheduled Hello took a live neighbor down")
	}

	// A promise that has lapsed is no promise, and neither is one the sweep
	// has already forgotten. The two guards close the same window from either
	// side, so this holds the pair rather than the receive path alone:
	// reverting both revives the neighbor on every later unscheduled Hello,
	// one pair of log lines and one reselection of every prefix it holds.
	lapsed := now.Add(deadTimeout(neighbor.helloInterval) + time.Second)
	neighbor.lastHelloHold = neighborHoldNow() - deadTimeout(neighbor.helloInterval) - time.Second
	s.mu.Lock()
	s.sweepExpiredLocked(lapsed)
	actions, _ := s.handlePacketLocked(neighbor, neighbor.addr, unscheduled, lapsed)
	s.emitLocked(actions)
	alive := neighbor.alive
	s.mu.Unlock()
	if alive {
		t.Error("an unscheduled Hello revived a neighbor whose scheduled deadline had lapsed")
	}
}

// emitOrderWait bounds how long a test waits for each update the speaker emitted to reach the peer
const emitOrderWait = 5 * time.Second

// Two goroutines emit: Run, and Receive on the sending peer's own decrypt
// path. Both decide under s.mu and both send after releasing it, which keeps
// the seal each send runs outside the lock. Whichever reaches the peer first
// would then win, so a retraction decided before the update that replaces it
// can reach the neighbor after it, and the neighbor holds the wrong answer
// until the next periodic dump.
func TestEmittersCannotInvertWhatTheyDecided(t *testing.T) {
	speaker, err := New(Config{}, Routes{}, Runtime{}, &netstack.Mesh{Routes: netstack.NewRouteTable()})
	if err != nil {
		t.Fatal(err)
	}
	metrics := make(chan uint16, 4)
	peer := netstack.NewPeer("peer",
		plainSealer,
		func(sealed [][]byte) error {
			for _, raw := range sealed {
				tlvs, err := DecodePacket(raw[ipv6HeaderLen+udpHeaderLen:])
				if err != nil {
					return err
				}
				var decoder PrefixDecoder
				for _, tlv := range tlvs {
					if tlv.Type != TLVUpdate {
						continue
					}
					update, err := decoder.Decode(tlv.Body)
					if err != nil {
						return err
					}
					metrics <- update.Metric
				}
			}
			return nil
		}, nil)
	defer peer.Close()
	handle := speaker.AddPeer(peer, identity.Identity{})
	defer handle.Close()
	neighbor := speaker.neighbors[peer.ID]
	neighbor.addr = netip.MustParseAddr("fe80::2")

	prefix := netip.MustParsePrefix("fd00:1::/64")
	update := func(metric uint16) []sendAction {
		return []sendAction{{neighbor: neighbor, dest: neighbor.addr, tlvs: []RawTLV{
			EncodeRouterID([8]byte{1}),
			EncodeUpdate(Update{AE: AEIPv6, Plen: prefix.Bits(), Prefix: prefix.Addr().AsSlice(),
				Interval: 6000, Seqno: 1, Metric: metric}),
		}}}
	}

	// The retraction is decided first and sent last, which is the interleaving
	// the two emitters produce whenever the second one is not descheduled.
	speaker.mu.Lock()
	sendRetraction := speaker.emitLocked(update(MetricInfinity))
	speaker.mu.Unlock()
	speaker.mu.Lock()
	sendReplacement := speaker.emitLocked(update(64))
	speaker.mu.Unlock()
	sendReplacement()
	sendRetraction()

	var order []uint16
	for range 2 {
		select {
		case metric := <-metrics:
			order = append(order, metric)
		case <-time.After(emitOrderWait):
			t.Fatalf("only %d of the two updates reached the peer", len(order))
		}
	}
	if order[0] != MetricInfinity || order[1] != 64 {
		t.Fatalf("the neighbor was told %v, so it ends up holding the retraction that was decided first", order)
	}
}

// updateFrom hands speaker an Update for prefix from neighbor n, under the
// router id router, at a 60 second interval
func updateFrom(speaker *Speaker, n *neighborState, router byte, prefix netip.Prefix, metric uint16) {
	speaker.handlePacket(n, updatePacket(router, routeKey{dest: prefix}, metric, time.Minute))
}

// updatePacket is a Babel payload of one Update for key under the router id
// router, naming interval
func updatePacket(router byte, key routeKey, metric uint16, interval time.Duration) []byte {
	return EncodePacket([]RawTLV{
		EncodeRouterID([8]byte{router}),
		EncodeUpdate(Update{AE: updateAE(key.dest), Plen: key.dest.Bits(), Prefix: key.dest.Addr().AsSlice(),
			Interval: uint16(interval / (10 * time.Millisecond)), Seqno: 1, Metric: metric, SourcePrefix: key.source}),
	})
}

// dumpAt sends the periodic dump as flushUpdates does, as if at the moment at,
// so that a test can tell the end of a hold that update sets from one counted
// from any later moment
func dumpAt(speaker *Speaker, at time.Time) {
	speaker.mu.Lock()
	send := speaker.emitLocked(speaker.updateActions(at))
	speaker.mu.Unlock()
	send()
}

// sentUpdatesFor is every Update for prefix in the packets sent since the
// capture's last reset
func sentUpdatesFor(t *testing.T, packets *capture, prefix netip.Prefix) []Update {
	t.Helper()
	var tlvs []RawTLV
	for _, packet := range packets.sent() {
		decoded, err := DecodePacket(packet[ipv6HeaderLen+udpHeaderLen:])
		if err != nil {
			t.Fatal(err)
		}
		tlvs = append(tlvs, decoded...)
	}
	return updatesFor(t, tlvs, prefix)
}

// releasedFixture is a speaker whose neighbor announces a covering prefix, and
// which originated a prefix inside it, told the neighbor of it in a dump at
// told, ten seconds back, then stopped originating it and sent the neighbor
// the retraction. The neighbor stays up for longer than any hold the tests
// reach.
func releasedFixture(t *testing.T) (speaker *Speaker, neighbor *neighborState, specific netip.Prefix, inside netip.Addr, told time.Time) {
	t.Helper()
	speaker, neighbor, _ = captureSpeaker(t, Config{})
	makeNeighborReachable(neighbor)
	neighbor.ihuExpiry = time.Now().Add(time.Hour)
	neighbor.ihuHoldExpiry = neighborHoldNow() + time.Hour
	covering := netip.MustParsePrefix("fd00::/16")
	specific = netip.MustParsePrefix("fd00:1::/64")
	inside = netip.MustParseAddr("fd00:1::1")
	updateFrom(speaker, neighbor, 1, covering, 64)
	if _, verdict, _ := speaker.mesh.Routes.Resolve(netip.Addr{}, inside); verdict != netstack.RoutePeer {
		t.Fatal("the covering route the neighbor announced never reached the forwarding table")
	}
	speaker.Originate(specific)
	if _, verdict, _ := speaker.mesh.Routes.Resolve(netip.Addr{}, inside); verdict != netstack.RouteLocal {
		t.Fatalf("an originated prefix resolves as verdict %d, want it this node's own", verdict)
	}
	told = time.Now().Add(-10 * time.Second)
	dumpAt(speaker, told)
	speaker.SetOriginated(nil)
	speaker.flushUpdates()
	return speaker, neighbor, specific, inside, told
}

// A prefix this node stops originating is retracted, and RFC 8966 section
// 3.5.4 has "packets destined to an address within P MUST NOT be forwarded by
// following a route for a shorter prefix" while it is held: the covering route
// leads back to the neighbor, which may still forward to this node. The hold
// "is removed as soon as a finite-metric update for prefix P is received and
// the resulting route selected", and the neighbor's route is reached. The
// route view lists the held prefix until then. When that route goes too, the
// prefix is held again, since the update this node sent for it before has not
// yet expired, and the selection ended the hold and not that update.
func TestPrefixNoLongerOriginatedIsHeldUntilANeighborsRouteIsSelected(t *testing.T) {
	speaker, neighbor, specific, inside, told := releasedFixture(t)
	if peer, verdict, _ := speaker.mesh.Routes.Resolve(netip.Addr{}, inside); verdict != netstack.RouteHeld {
		t.Fatalf("a packet for the prefix no longer originated resolves as verdict %d through %s, want it held rather than sent by the covering route", verdict, peerName(peer))
	}
	key := routeKey{dest: specific}
	listed := false
	for _, route := range speaker.RouteDump() {
		if route.Destination == specific {
			listed = route.Via == "" && route.Metric == MetricInfinity && !route.Originated
		}
	}
	if !listed || speaker.Stats().Prefixes != 2 {
		t.Errorf("the route view lists the held prefix %v, and counts %d prefixes, want it listed as held among 2", listed, speaker.Stats().Prefixes)
	}

	updateFrom(speaker, neighbor, 1, specific, 64)
	if value, ok := entryAt(speaker.mesh, key); !ok || value != neighbor.peer {
		t.Fatalf("%s holds %s once the neighbor's route for it is selected, want the neighbor", specific, peerName(value))
	}
	speaker.mu.Lock()
	_, held := speaker.routes.held[key]
	speaker.mu.Unlock()
	if held {
		t.Error("the hold outlived the selected route")
	}
	speaker.removePeer(neighbor)
	speaker.mu.Lock()
	_, held = speaker.routes.held[key]
	end := speaker.routes.advertisedUntil[key]
	hold := deadTimeout(speaker.update) + speaker.hello
	speaker.mu.Unlock()
	if value, ok := entryAt(speaker.mesh, key); !ok || value != netstack.Unreachable || !held || !end.Equal(told.Add(hold)) {
		t.Errorf("%s holds %s once its selected route went with the neighbor, until %v past the update this node sent, want it held until %v past", specific, peerName(value), end.Sub(told), hold)
	}
}

// With no route for the prefix forthcoming, the hold ends once the last
// update this node built for it would have expired at a neighbor: "waiting
// until the route's expiry timer has expired", RFC 8966 section 3.5.4, which is
// the route expiry a neighbor derives from the interval that update carried,
// counted from when it was built rather than from the release, and one Hello
// interval more for its transit. The run loop wakes for it, and once it ends
// nothing of the prefix is left: the covering route is reached again, the route
// view and the count no longer hold it, and the run loop sleeps until whatever
// comes next.
func TestPrefixNoLongerOriginatedIsHeldUntilItsAdvertisementsExpire(t *testing.T) {
	speaker, _, specific, inside, told := releasedFixture(t)
	key := routeKey{dest: specific}
	speaker.mu.Lock()
	_, held := speaker.routes.held[key]
	end := speaker.routes.advertisedUntil[key]
	deadline := speaker.deadlineLocked()
	hold := deadTimeout(speaker.update) + speaker.hello
	speaker.mu.Unlock()
	if !held || !end.Equal(told.Add(hold)) {
		t.Fatalf("the hold ends %v past the update this node sent, want the route expiry and its margin, %v", end.Sub(told), hold)
	}
	if !deadline.Equal(end) {
		t.Errorf("the run loop next wakes at %v, where the hold ends at %v", deadline, end)
	}

	speaker.mu.Lock()
	speaker.sweepExpiredLocked(end.Add(-time.Nanosecond))
	deadline = speaker.deadlineLocked()
	speaker.mu.Unlock()
	if _, verdict, _ := speaker.mesh.Routes.Resolve(netip.Addr{}, inside); verdict != netstack.RouteHeld {
		t.Fatalf("a packet for the prefix resolves as verdict %d before the hold ends, want it held", verdict)
	}
	if !deadline.Equal(end) {
		t.Errorf("after a sweep the run loop next wakes at %v, where the hold ends at %v", deadline, end)
	}
	speaker.mu.Lock()
	speaker.sweepExpiredLocked(end)
	_, held = speaker.routes.held[key]
	_, recorded := speaker.routes.advertisedUntil[key]
	deadline = speaker.deadlineLocked()
	speaker.mu.Unlock()
	if peer, verdict, _ := speaker.mesh.Routes.Resolve(netip.Addr{}, inside); verdict != netstack.RoutePeer {
		t.Errorf("a packet for the prefix resolves as verdict %d through %s once the hold ended, want the covering route", verdict, peerName(peer))
	}
	if held || recorded {
		t.Errorf("the route table still records the hold %v and the update's expiry %v once it ended", held, recorded)
	}
	if value, ok := entryAt(speaker.mesh, key); ok {
		t.Errorf("%s holds %s once its hold ended, want nothing", specific, peerName(value))
	}
	for _, route := range speaker.RouteDump() {
		if route.Destination == specific {
			t.Errorf("the route view still lists %s once its hold ended", specific)
		}
	}
	if got := speaker.Stats().Prefixes; got != 1 {
		t.Errorf("the speaker counts %d prefixes once the hold ended, want the covering one alone", got)
	}
	if !deadline.After(end) {
		t.Errorf("the run loop next wakes at %v, at or before the end %v it has already swept, so it spins", deadline, end)
	}
}

// The end of a hold takes out the hold alone. A prefix this node originates
// again keeps its own entry, and one the route table holds a route for that
// it cannot select stays held until the route table flushes it. While both
// are held, the route view and the count name each once.
func TestHoldEndLeavesTheEntryOfAnotherOwner(t *testing.T) {
	speaker, neighbor, specific, _, _ := releasedFixture(t)
	other := netip.MustParsePrefix("fd00:2::/64")
	speaker.Originate(specific)
	speaker.Originate(other)
	speaker.flushUpdates()
	speaker.SetOriginated([]OriginatedRoute{{Destination: specific}})
	speaker.flushUpdates()
	speaker.mu.Lock()
	neighbor.haveReportedCost = false
	speaker.mu.Unlock()
	updateFrom(speaker, neighbor, 1, other, 64)
	if got := speaker.Stats().Prefixes; got != 3 {
		t.Errorf("the speaker counts %d prefixes, want the covering one and the 2 held ones once each", got)
	}
	listed := make(map[netip.Prefix]int)
	for _, route := range speaker.RouteDump() {
		listed[route.Destination]++
	}
	if listed[specific] != 1 || listed[other] != 1 {
		t.Errorf("the route view lists %s %d times and %s %d times, want each once", specific, listed[specific], other, listed[other])
	}
	speaker.mu.Lock()
	_, learned := speaker.routes.entries[routeKey{dest: other}]
	end := speaker.routes.advertisedUntil[routeKey{dest: specific}]
	if later := speaker.routes.advertisedUntil[routeKey{dest: other}]; later.After(end) {
		end = later
	}
	speaker.sweepExpiredLocked(end)
	speaker.mu.Unlock()
	if !learned {
		t.Fatal("the neighbor's route for the released prefix never entered the route table, so this proves nothing")
	}
	for _, test := range []struct {
		prefix netip.Prefix
		want   *netstack.Peer
	}{
		{specific, netstack.Local},
		{other, netstack.Unreachable},
	} {
		if value, ok := entryAt(speaker.mesh, routeKey{dest: test.prefix}); !ok || value != test.want {
			t.Errorf("%s holds %s once its hold ended, want %s", test.prefix, peerName(value), test.want.ID)
		}
	}
}

// A neighbor whose link is not yet usable offers a route for a prefix this
// node holds, so the route table keeps an entry it cannot select, and the
// entry goes again: its route expires twice over at its own short interval,
// or the neighbor's session closes. The hold outlives the entry, and the
// route view lists the prefix once while both are there.
func TestHeldPrefixStaysHeldWhenAnUnselectableRouteForItGoes(t *testing.T) {
	for _, test := range []struct {
		name string
		// interval is the offered update's, in centiseconds
		interval uint16
		lose     func(speaker *Speaker, handle *PeerHandle, offered time.Time)
	}{
		{"expired twice", 100, func(speaker *Speaker, _ *PeerHandle, offered time.Time) {
			for _, at := range []time.Duration{4 * time.Second, 8 * time.Second} {
				speaker.mu.Lock()
				speaker.sweepExpiredLocked(offered.Add(at))
				speaker.mu.Unlock()
			}
		}},
		{"its neighbor gone", 6000, func(_ *Speaker, handle *PeerHandle, _ time.Time) { handle.Close() }},
	} {
		t.Run(test.name, func(t *testing.T) {
			speaker, _, specific, inside, _ := releasedFixture(t)
			key := routeKey{dest: specific}
			handle := speaker.AddPeer(newHeldPeer(t, "other", nil).Peer, identity.Identity{})
			speaker.mu.Lock()
			other := speaker.neighbors["other"]
			speaker.mu.Unlock()
			speaker.handlePacket(other, EncodePacket([]RawTLV{
				EncodeRouterID([8]byte{2}),
				EncodeUpdate(Update{AE: AEIPv6, Plen: specific.Bits(), Prefix: specific.Addr().AsSlice(),
					Interval: test.interval, Seqno: 1, Metric: 64}),
			}))
			// read after the update, whose expiry starts at handlePacket's own reading of the clock
			offered := time.Now()
			speaker.mu.Lock()
			_, learned := speaker.routes.entries[key]
			speaker.mu.Unlock()
			if !learned {
				t.Fatal("the other neighbor's route never entered the route table, so this proves nothing")
			}
			if got := speaker.Stats().Prefixes; got != 2 {
				t.Errorf("the speaker counts %d prefixes while the held one has an entry, want each of the 2 once", got)
			}

			test.lose(speaker, handle, offered)
			speaker.mu.Lock()
			_, learned = speaker.routes.entries[key]
			speaker.mu.Unlock()
			if learned {
				t.Fatal("the route table still holds the other neighbor's route, so this proves nothing")
			}
			if peer, verdict, _ := speaker.mesh.Routes.Resolve(netip.Addr{}, inside); verdict != netstack.RouteHeld {
				t.Errorf("a packet for the prefix resolves as verdict %d through %s inside its hold, want it held", verdict, peerName(peer))
			}
			listed := 0
			for _, route := range speaker.RouteDump() {
				if route.Destination == specific && route.Via == "" && route.Metric == MetricInfinity {
					listed++
				}
			}
			if listed != 1 {
				t.Errorf("the route view lists the held prefix %d times as unreachable, want once", listed)
			}
		})
	}
}

// A prefix this node stops originating before it told any neighbor of it
// leaves nothing to hold. No neighbor can have selected this node for it, so
// the covering route serves it at once.
func TestPrefixNoNeighborWasToldOfIsNotHeld(t *testing.T) {
	speaker, neighbor, _ := captureSpeaker(t, Config{})
	makeNeighborReachable(neighbor)
	covering, specific := netip.MustParsePrefix("fd00::/16"), netip.MustParsePrefix("fd00:1::/64")
	inside := netip.MustParseAddr("fd00:1::1")
	updateFrom(speaker, neighbor, 1, covering, 64)
	speaker.Originate(specific)
	speaker.SetOriginated(nil)
	if peer, verdict, _ := speaker.mesh.Routes.Resolve(netip.Addr{}, inside); verdict != netstack.RoutePeer || peer != neighbor.peer {
		t.Errorf("a packet for a prefix no neighbor was told of resolves as verdict %d through %s once it is no longer originated, want the covering route", verdict, peerName(peer))
	}
}

// A prefix whose last update has already expired at its neighbors when it is
// no longer originated leaves nothing to hold either, though no sweep has yet
// dropped the record of that update: no neighbor can still select this node
// for it, so the covering route serves it at once.
func TestPrefixWhoseLastUpdateHasExpiredIsNotHeld(t *testing.T) {
	speaker, neighbor, _ := captureSpeaker(t, Config{})
	makeNeighborReachable(neighbor)
	neighbor.ihuExpiry = time.Now().Add(time.Hour)
	neighbor.ihuHoldExpiry = neighborHoldNow() + time.Hour
	covering, specific := netip.MustParsePrefix("fd00::/16"), netip.MustParsePrefix("fd00:1::/64")
	inside := netip.MustParseAddr("fd00:1::1")
	updateFrom(speaker, neighbor, 1, covering, 64)
	speaker.Originate(specific)
	speaker.mu.Lock()
	hold := deadTimeout(speaker.update) + speaker.hello
	speaker.mu.Unlock()
	dumpAt(speaker, time.Now().Add(-hold-time.Second))
	speaker.mu.Lock()
	_, recorded := speaker.routes.advertisedUntil[routeKey{dest: specific}]
	speaker.mu.Unlock()
	if !recorded {
		t.Fatal("the route table never recorded the update this node sent, so this proves nothing")
	}
	speaker.SetOriginated(nil)
	if peer, verdict, _ := speaker.mesh.Routes.Resolve(netip.Addr{}, inside); verdict != netstack.RoutePeer || peer != neighbor.peer {
		t.Errorf("a packet for a prefix whose last update has expired resolves as verdict %d through %s once it is no longer originated, want the covering route", verdict, peerName(peer))
	}
}

// relayedFixture is a speaker whose neighbor peer announces a covering prefix
// and whose neighbor other announces a prefix inside it, which this node
// selects and, where relayed is set, tells peer of in a dump at relayedAt, ten
// seconds back. Peer's packets are captured and reach nothing, and peer stays
// up for longer than any hold the tests reach.
func relayedFixture(t *testing.T, relayed bool) (speaker *Speaker, other *neighborState, handle *PeerHandle, specific netip.Prefix, inside netip.Addr, relayedAt time.Time, packets *capture) {
	t.Helper()
	speaker, neighbor, packets := captureSpeaker(t, Config{})
	makeNeighborReachable(neighbor)
	neighbor.ihuExpiry = time.Now().Add(time.Hour)
	specific, inside = netip.MustParsePrefix("fd00:7::/64"), netip.MustParseAddr("fd00:7::1")
	updateFrom(speaker, neighbor, 1, netip.MustParsePrefix("fd00::/16"), 64)
	handle = speaker.AddPeer(newHeldPeer(t, "other", nil).Peer, identity.Identity{})
	speaker.mu.Lock()
	other = speaker.neighbors["other"]
	makeNeighborReachable(other)
	speaker.mu.Unlock()
	updateFrom(speaker, other, 2, specific, 64)
	if peer, verdict, _ := speaker.mesh.Routes.Resolve(netip.Addr{}, inside); verdict != netstack.RoutePeer || peer != other.peer {
		t.Fatalf("%s resolves as verdict %d through %s, want other's route by the longer match", inside, verdict, peerName(peer))
	}
	if relayed {
		relayedAt = time.Now().Add(-10 * time.Second)
		dumpAt(speaker, relayedAt)
	}
	return speaker, other, handle, specific, inside, relayedAt, packets
}

// heldUntil checks that the prefix through inside is held, and only until
// end: held a nanosecond before it, and served by the covering route at it
func heldUntil(t *testing.T, speaker *Speaker, key routeKey, inside netip.Addr, end time.Time) {
	t.Helper()
	speaker.mu.Lock()
	_, held := speaker.routes.held[key]
	recorded := speaker.routes.advertisedUntil[key]
	speaker.mu.Unlock()
	if peer, verdict, _ := speaker.mesh.Routes.Resolve(netip.Addr{}, inside); verdict != netstack.RouteHeld || !held {
		t.Fatalf("%s resolves as verdict %d through %s, held %v, want it held", inside, verdict, peerName(peer), held)
	}
	if !recorded.Equal(end) {
		t.Errorf("the hold ends %v after the end wanted", recorded.Sub(end))
	}
	for _, at := range []time.Time{end.Add(-time.Nanosecond), end} {
		speaker.mu.Lock()
		speaker.sweepExpiredLocked(at)
		speaker.mu.Unlock()
		want := netstack.RouteHeld
		if at.Equal(end) {
			want = netstack.RoutePeer
		}
		if peer, verdict, _ := speaker.mesh.Routes.Resolve(netip.Addr{}, inside); verdict != want {
			t.Errorf("%s resolves as verdict %d through %s %v from the end of its hold, want %d", inside, verdict, peerName(peer), at.Sub(end), want)
		}
	}
}

// A prefix whose last route goes with the session of the neighbor that offered
// it is retracted, RFC 8966 section 3.5.4's "whether due to the expiry timer
// or for other reasons", and a neighbor this node told the prefix is reachable
// may still forward to this node until that update expires there. The prefix
// is held until then, rather than left to a covering route that leads back to
// that neighbor, whether its route was selected or already retracted, and
// whether the session closed or another replaced it.
func TestPrefixWhoseLastRouteGoesWithItsNeighborIsHeld(t *testing.T) {
	for _, retracted := range []bool{false, true} {
		for _, replaced := range []bool{false, true} {
			t.Run(fmt.Sprintf("retracted first %v, session replaced %v", retracted, replaced), func(t *testing.T) {
				speaker, other, handle, specific, inside, relayedAt, _ := relayedFixture(t, true)
				key := routeKey{dest: specific}
				if retracted {
					updateFrom(speaker, other, 2, specific, MetricInfinity)
					if _, verdict, _ := speaker.mesh.Routes.Resolve(netip.Addr{}, inside); verdict != netstack.RouteHeld {
						t.Fatalf("%s resolves as verdict %d once retracted, want it held", inside, verdict)
					}
				}
				if replaced {
					speaker.AddPeer(newHeldPeer(t, other.peer.ID, nil).Peer, identity.Identity{})
				} else {
					handle.Close()
				}
				speaker.mu.Lock()
				_, learned := speaker.routes.entries[key]
				hold := deadTimeout(speaker.update) + speaker.hello
				speaker.mu.Unlock()
				if learned {
					t.Fatal("the route table still holds the route of the neighbor that went, so this proves nothing")
				}
				heldUntil(t, speaker, key, inside, relayedAt.Add(hold))
			})
		}
	}
}

// A retraction is sent once and never acknowledged, so a neighbor this node
// told of a prefix may have missed it and still route the prefix here until
// the last finite update this node sent expires there. When the route's
// neighbor then goes, the prefix is held until that expiry, whether the
// retraction arrived or not, which this node cannot know.
func TestPrefixWhoseRetractionMayHaveBeenLostIsHeldUntilItsLastUpdateExpires(t *testing.T) {
	speaker, other, handle, specific, inside, relayedAt, packets := relayedFixture(t, true)
	updateFrom(speaker, other, 2, specific, MetricInfinity)
	packets.reset()
	speaker.flushUpdates()
	if updates := sentUpdatesFor(t, packets, specific); len(updates) != 1 || updates[0].Metric != MetricInfinity {
		t.Fatalf("this node sent %v for the retracted prefix, want one retraction, which its neighbor then never reads", updates)
	}
	handle.Close()
	speaker.mu.Lock()
	hold := deadTimeout(speaker.update) + speaker.hello
	speaker.mu.Unlock()
	heldUntil(t, speaker, routeKey{dest: specific}, inside, relayedAt.Add(hold))
}

// The end of a hold is the latest time any finite update this node built for
// the prefix would expire at a neighbor. A neighbor that receives an update
// sent under a shorter interval counts from it instead, but one that missed it
// still counts toward the expiry of the update before, under the longer
// interval. That update's expiry falls after the later one's, so the later
// one moves nothing.
func TestHoldKeepsTheIntervalOfTheLastUpdateSentUnderALongerOne(t *testing.T) {
	speaker, neighbor, packets := captureSpeaker(t, Config{Hello: dur(4 * time.Second), Update: dur(16 * time.Second)})
	makeNeighborReachable(neighbor)
	neighbor.ihuExpiry = time.Now().Add(time.Hour)
	specific, inside := netip.MustParsePrefix("fd00:1::/64"), netip.MustParseAddr("fd00:1::1")
	updateFrom(speaker, neighbor, 1, netip.MustParsePrefix("fd00::/16"), 64)
	speaker.Originate(specific)
	told := time.Now().Add(-10 * time.Second)
	dumpAt(speaker, told)
	speaker.mu.Lock()
	long := deadTimeout(speaker.update) + speaker.hello
	speaker.mu.Unlock()
	packets.reset()
	speaker.SetConfig(Config{Hello: dur(2 * time.Second), Update: dur(8 * time.Second)})
	if updates := sentUpdatesFor(t, packets, specific); len(updates) != 1 || updates[0].Metric == MetricInfinity || updates[0].Interval != 800 {
		t.Fatalf("the reload sent %v for the prefix, want one finite update under the shorter interval, so this proves nothing", updates)
	}
	speaker.SetOriginated(nil)
	heldUntil(t, speaker, routeKey{dest: specific}, inside, told.Add(long))
}

// The same session going leaves nothing to hold when no update this node
// built ever named the prefix, since no neighbor can have selected this node
// for it.
// The route's own infinite entry goes with the routes of the neighbor that
// offered it, and the covering route serves the prefix at once.
func TestPrefixNoNeighborIsToldOfLeavesNothingWhenItsNeighborGoes(t *testing.T) {
	speaker, _, handle, specific, inside, _, _ := relayedFixture(t, false)
	handle.Close()
	if value, ok := entryAt(speaker.mesh, routeKey{dest: specific}); ok {
		t.Errorf("%s holds %s once the neighbor that offered it went, want nothing", specific, peerName(value))
	}
	if _, verdict, _ := speaker.mesh.Routes.Resolve(netip.Addr{}, inside); verdict != netstack.RoutePeer {
		t.Errorf("%s resolves as verdict %d, want the covering route", inside, verdict)
	}
}

// These four numbers set what a node announces itself as costing and how
// fast it notices a neighbor has gone. They are not internal tuning: the fleet this
// replaces runs BIRD, and a ranet3 node whose hop looks cheaper than a BIRD
// hop pulls transit onto itself across the whole mesh, while one that takes
// seventy seconds to notice a silent peer is a different network from the one
// being replaced. Nothing else in the suite would notice them changing.
func TestDefaultsMatchFleetTheyReplace(t *testing.T) {
	cost := DefaultCostParams()
	// RFC 8966 Appendix B's wired rxcost, which is BIRD's BABEL_RXCOST_WIRED.
	if cost.RxCost != 96 {
		t.Errorf("default rxcost is %d, want 96: at anything lower a hop through this node looks cheaper than a BIRD hop", cost.RxCost)
	}
	// RFC 9616's RTT term, weighted as babeld weights it.
	if cost.RTT.Weight != 1024 {
		t.Errorf("default rtt cost is %d, want 1024", cost.RTT.Weight)
	}
	// RFC 9616 section 4.2 RECOMMENDS rtt-min = 10 ms and asks for the mapping
	// to be "constant around 0". rtt-max stays wider than the 120 ms it
	// RECOMMENDS because this is a global mesh, where 120 ms saturates every
	// intercontinental path and the penalty stops ranking them.
	if cost.RTT.Max != dur(1024*time.Millisecond) || cost.RTT.Min != dur(10*time.Millisecond) {
		t.Errorf("default rtt window is %s..%s, want 10ms..1024ms", cost.RTT.Min, cost.RTT.Max)
	}

	var cfg Config
	// RFC 8966 Appendix B's hello interval, which sets how long a peer that is
	// up but silent takes to be declared dead.
	if cfg.HelloInterval() != 4*time.Second {
		t.Errorf("default hello interval is %s, want 4s", cfg.HelloInterval())
	}
	if got, want := deadTimeout(cfg.HelloInterval()), 14*time.Second; got > want {
		t.Errorf("a silent peer is declared dead after %s, want no more than %s", got, want)
	}
	// Appendix B again: the update interval is four hellos.
	if cfg.UpdateInterval() != 4*cfg.HelloInterval() {
		t.Errorf("default update interval is %s, want four hello intervals", cfg.UpdateInterval())
	}
	if cfg.CostEffective() != cost {
		t.Error("a config with no costs configured does not get the defaults above")
	}
}

// The route table's hysteresis, its switching margin and its trigger threshold
// are configuration, not constants, and all three are wired up in New. With tau at zero the
// smoothed metric of RFC 8966 Appendix A.3 follows the instantaneous one
// exactly, so a flapping challenger takes the route on its first good sample.
// With the trigger at zero every metric fluctuation earns a triggered update.
func TestRouteTableTakesHysteresisFromConfig(t *testing.T) {
	rx, max, margin := uint16(77), dur(time.Second), uint16(11)
	cfg := Config{Hello: dur(3 * time.Second), Cost: CostOptions{Rx: &rx, RTT: RTTOptions{Max: &max}}, Margin: &margin}
	speaker, err := New(cfg, Routes{}, Runtime{}, &netstack.Mesh{Routes: netstack.NewRouteTable()})
	if err != nil {
		t.Fatal(err)
	}
	if speaker.routes.margin != margin {
		t.Errorf("the switching margin is %d, want the %d cap.babel.margin writes", speaker.routes.margin, margin)
	}
	if want := 3 * cfg.HelloInterval(); speaker.routes.tau != want {
		t.Errorf("the smoothing time constant is %s, want %s, three hello intervals", speaker.routes.tau, want)
	}
	if speaker.routes.trigger != cfg.CostEffective().RxCost {
		t.Errorf("the triggered-update threshold is %d, want one link's base cost %d", speaker.routes.trigger, cfg.CostEffective().RxCost)
	}
}

// A prefix flushed from the route table that no update from this node named
// has to take its unreachable hold with it. RFC 8966 section 3.5.4 asks for
// the hold while a retracted prefix is still remembered, or while a neighbor
// may still route it through this node, and it deliberately stops a covering
// route from serving the destination. Once the entry is gone and no update
// named the prefix there is nothing left to hold, and nothing else ever
// removes it: no later selection will name a prefix the table no longer has,
// so the destination stays black-holed for the life of the process with a
// perfectly good covering route in place.
func TestFlushedPrefixGivesUpItsHold(t *testing.T) {
	speaker, neighbor, _ := captureSpeaker(t, Config{})
	makeNeighborReachable(neighbor)
	covering := netip.MustParsePrefix("fd00::/16")
	specific := netip.MustParsePrefix("fd00:1::/64")
	inside := specific.Addr().Next()
	announce := func(prefix netip.Prefix, metric uint16) {
		speaker.handlePacket(neighbor, EncodePacket([]RawTLV{
			EncodeRouterID([8]byte{1}),
			EncodeUpdate(Update{AE: AEIPv6, Plen: prefix.Bits(), Prefix: prefix.Addr().AsSlice(),
				Interval: 6000, Seqno: 1, Metric: metric}),
		}))
	}
	announce(covering, 64)
	announce(specific, 64)
	if _, verdict, _ := speaker.mesh.Routes.Resolve(netip.Addr{}, inside); verdict != netstack.RoutePeer {
		t.Fatal("the route never reached the forwarding table")
	}

	// Retracted: held rather than removed, so the covering route does not
	// quietly take traffic the neighbor has just said it cannot carry.
	announce(specific, MetricInfinity)
	if peer, verdict, _ := speaker.mesh.Routes.Resolve(netip.Addr{}, inside); verdict != netstack.RouteHeld {
		t.Fatalf("a retracted prefix resolved as %v through %v instead of being held", verdict, peer)
	}

	// Expired out of the table entirely, which is the flush. The sweep takes
	// the covering route with it, so the neighbor announces that again: what
	// is being tested is whether the hold left with the prefix, not whether
	// the covering route survived.
	speaker.mu.Lock()
	_, named := speaker.routes.advertisedUntil[routeKey{dest: specific}]
	speaker.routes.sweepExpired(time.Now().Add(time.Hour))
	_, held := speaker.routes.entries[routeKey{dest: specific}]
	speaker.mu.Unlock()
	if named {
		t.Fatal("an update from this node named the prefix, so this is not the case it tests")
	}
	if held {
		t.Fatal("the retracted route was not flushed, so this proves nothing")
	}
	announce(covering, 64)
	if _, verdict, _ := speaker.mesh.Routes.Resolve(netip.Addr{}, inside); verdict != netstack.RoutePeer {
		t.Errorf("%s is still held after its prefix was flushed, so the covering route can never serve it", inside)
	}
}

// A learned route this node relayed is retracted or expires, is held at
// infinity for its own hold time, and is then flushed. The flush is a loss of
// the prefix's last route like any other, and the neighbor this node relayed
// it to may still route it here until that update expires there, so the
// prefix stays held until then. The neighbor that offered the route runs a 1
// second interval, so the route's own hold ends long before.
func TestFlushedPrefixThisNodeRelayedIsHeldUntilItsUpdatesExpire(t *testing.T) {
	for _, retracted := range []bool{true, false} {
		t.Run(fmt.Sprintf("retracted %v", retracted), func(t *testing.T) {
			speaker, neighbor, _ := captureSpeaker(t, Config{})
			makeNeighborReachable(neighbor)
			neighbor.ihuExpiry = time.Now().Add(time.Hour)
			specific, inside := netip.MustParsePrefix("fd00:7::/64"), netip.MustParseAddr("fd00:7::1")
			key := routeKey{dest: specific}
			updateFrom(speaker, neighbor, 1, netip.MustParsePrefix("fd00::/16"), 64)
			speaker.AddPeer(newHeldPeer(t, "other", nil).Peer, identity.Identity{})
			speaker.mu.Lock()
			other := speaker.neighbors["other"]
			makeNeighborReachable(other)
			other.ihuExpiry = time.Now().Add(time.Hour)
			speaker.mu.Unlock()
			offer := func(metric uint16) {
				speaker.handlePacket(other, EncodePacket([]RawTLV{
					EncodeRouterID([8]byte{2}),
					EncodeUpdate(Update{AE: AEIPv6, Plen: specific.Bits(), Prefix: specific.Addr().AsSlice(),
						Interval: 100, Seqno: 1, Metric: metric}),
				}))
			}
			offer(64)
			if peer, verdict, _ := speaker.mesh.Routes.Resolve(netip.Addr{}, inside); verdict != netstack.RoutePeer || peer != other.peer {
				t.Fatalf("%s resolves as verdict %d through %s, want other's route by the longer match", inside, verdict, peerName(peer))
			}
			relayedAt := time.Now()
			dumpAt(speaker, relayedAt)

			// a route at a 1 second interval is held at infinity for 3.5
			// seconds once retracted or expired, and the next sweep flushes it
			if retracted {
				offer(MetricInfinity)
			}
			// read after the retraction, whose hold starts at handlePacket's own reading of the clock
			flushAt := time.Now().Add(3600 * time.Millisecond)
			if !retracted {
				speaker.mu.Lock()
				speaker.sweepExpiredLocked(flushAt)
				speaker.mu.Unlock()
				flushAt = flushAt.Add(3600 * time.Millisecond)
			}
			speaker.mu.Lock()
			speaker.sweepExpiredLocked(flushAt)
			_, learned := speaker.routes.entries[key]
			hold := deadTimeout(speaker.update) + speaker.hello
			speaker.mu.Unlock()
			if learned {
				t.Fatal("other's route was not flushed, so this proves nothing")
			}
			heldUntil(t, speaker, key, inside, relayedAt.Add(hold))
		})
	}
}

// emit is the two emitters' own sequence for a test that built its actions
// with the lock released: take it, fix the transmission order, release, send.
func emit(s *Speaker, actions []sendAction) {
	s.mu.Lock()
	send := s.emitLocked(actions)
	s.mu.Unlock()
	send()
}

// RFC 8966 section 3.8.1.1 asks for a full dump to be rate limited, and what
// it costs is the table walk under the lock the whole protocol runs under, not
// the packets. Giving the allowance back when those packets are dropped turns
// the limit off exactly while this node is too congested to deliver, so every
// later request walks the table again and holds the lock that also carries
// hellos and retractions.
func TestDroppedDumpDoesNotRefundTheRateLimit(t *testing.T) {
	speaker, neighbor, _ := captureSpeaker(t, Config{})
	makeNeighborReachable(neighbor)
	for i := range 8 {
		speaker.Originate(netip.MustParsePrefix(fmt.Sprintf("fd00:%x::/64", i)))
	}
	// A peer whose transport never returns, so every packet is refused. The
	// transport has to be released before Close, which waits for the sender
	// goroutine sitting inside it.
	blocked := make(chan struct{})
	stuck := netstack.NewPeer("peer",
		plainSealer,
		func([][]byte) error { <-blocked; return nil }, nil)
	defer func() { close(blocked); stuck.Close() }()
	speaker.mu.Lock()
	neighbor.peer = stuck
	speaker.mu.Unlock()
	for {
		place, err := stuck.ReserveRawOrDrop([]byte("bulk"), 41)
		if errors.Is(err, netstack.ErrSendQueueFull) {
			break
		}
		place.Send()
	}

	wildcard := EncodeRouteRequest(RouteRequest{AE: AEWildcard})
	speaker.handlePacket(neighbor, EncodePacket([]RawTLV{wildcard}))
	speaker.mu.Lock()
	charged := neighbor.lastFullDump
	speaker.mu.Unlock()
	if charged.IsZero() {
		t.Fatal("the allowance was given back when the packets were dropped, so the next request walks the whole table again")
	}
	// The other half of the same rule. The allowance is spent, so the neighbor
	// cannot ask again inside the window, and nothing but n.owed will make the
	// speaker rebuild what it could not send.
	speaker.mu.Lock()
	owed := len(neighbor.owed)
	speaker.mu.Unlock()
	if owed == 0 {
		t.Error("a refused answer to a route request owes the neighbor nothing, so the prefixes wait for the next periodic dump")
	}

	// The second request falls inside the window and has to be refused, even
	// though nothing the first one produced reached the neighbor.
	speaker.mu.Lock()
	again := speaker.routeReply(neighbor, RouteRequest{AE: AEWildcard}, time.Now())
	speaker.mu.Unlock()
	if len(again) != 0 {
		t.Error("a second wildcard request drew another whole dump, so the rate limit is off while congested")
	}
}

// lossReportWait bounds how long a test waits for the losses a failing transport reports after its places were taken
const lossReportWait = 2 * time.Second

// lossReportPoll is the pause between two looks at what those losses did
const lossReportPoll = time.Millisecond

// A retraction lost after its place was taken has already come out of
// n.advertised, and advertiseTo keeps a retraction out of every later dump for
// a prefix the neighbor was never told about, so the neighbor keeps routing
// through a next hop that has withdrawn it. See netstack.Place.OnFailure.
func TestRetractionLostInTheTransportIsAdvertisedAgain(t *testing.T) {
	dest := netip.MustParsePrefix("fd00::/64")
	speaker, neighbor, _ := captureSpeaker(t, Config{})
	makeNeighborReachable(neighbor)
	speaker.Originate(dest)
	speaker.flushUpdates()
	speaker.mu.Lock()
	_, told := neighbor.advertised[routeKey{dest: dest}]
	speaker.mu.Unlock()
	if !told {
		t.Fatal("the neighbor was never told about the prefix, so this proves nothing")
	}

	// The peer takes the packet and then loses it in the syscall.
	failing := netstack.NewPeer("failing",
		plainSealer,
		func([][]byte) error { return errors.New("sendto: network is unreachable") }, nil)
	defer failing.Close()
	speaker.mu.Lock()
	neighbor.peer = failing
	speaker.mu.Unlock()
	speaker.SetOriginated(nil)
	speaker.flushUpdates()

	deadline := time.Now().Add(lossReportWait)
	for {
		speaker.mu.Lock()
		speaker.applyLostLocked()
		_, again := neighbor.advertised[routeKey{dest: dest}]
		speaker.mu.Unlock()
		if again {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("a retraction lost in the transport left the prefix out of every later dump")
		}
		time.Sleep(lossReportPoll)
	}
}

// addPeer registers a peer with the speaker and closes both halves with the
// test. NewPeer starts a sender goroutine and AddPeer returns the
// handle that removes the neighbor, so taking .state off the call and
// discarding the rest parks one sender per call for the life of the binary.
func addPeer(t *testing.T, s *Speaker, peer *netstack.Peer) *neighborState {
	t.Helper()
	handle := s.AddPeer(peer, identity.Identity{})
	t.Cleanup(func() { handle.Close(); peer.Close() })
	return handle.state
}

// refusingPeer fails every reservation, the way a peer whose Child SA the
// other end deleted does.
func refusingPeer(id string) *netstack.Peer {
	return netstack.NewPeer(id,
		func(int) (netstack.BatchSealer, error) { return nil, errors.New("no child sa") },
		func([][]byte) error { return nil }, nil)
}

// A prefix this node stops originating has left both of its tables, and the
// only reason to speak about it is that the neighbor was told it was
// reachable. A refused retraction for one has to leave the neighbor owing it
// like any other, or the retry builds nothing and the neighbor keeps
// forwarding to a prefix this node has dropped until the next periodic dump.
func TestRefusedRetractionOfADroppedPrefixIsStillOwed(t *testing.T) {
	dest := netip.MustParsePrefix("fd00:dead::/64")
	speaker, neighbor, _ := captureSpeaker(t, Config{})
	makeNeighborReachable(neighbor)
	speaker.Originate(dest)
	speaker.flushUpdates()
	speaker.mu.Lock()
	_, told := neighbor.advertised[routeKey{dest: dest}]
	speaker.mu.Unlock()
	if !told {
		t.Fatal("the neighbor was never told about the prefix, so this proves nothing")
	}

	peer := refusingPeer("refusing")
	defer peer.Close()
	speaker.mu.Lock()
	neighbor.peer = peer
	speaker.mu.Unlock()
	speaker.SetOriginated(nil)
	speaker.flushUpdates()

	speaker.mu.Lock()
	_, owed := neighbor.owed[routeKey{dest: dest}]
	speaker.mu.Unlock()
	if !owed {
		t.Error("a refused retraction for a dropped prefix owes the neighbor nothing, so the retry rebuilds nothing")
	}
}

// A peer whose transport keeps failing after the reservation succeeded closes
// a loop with nothing in it to wait on: the pass gives the work back, rebuilds
// it, reserves it, loses it and wakes.
func TestLostPacketsDoNotWakeTheLoopPerPacket(t *testing.T) {
	// One prefix per packet or two, so eight of them lose several packets
	// rather than one, and a long hello interval so the retry interval the
	// wake is spaced by is a second rather than a millisecond.
	speaker, neighbor, _ := captureSpeaker(t, Config{Hello: dur(4 * time.Second)}, Runtime{PacketSize: 63})
	makeNeighborReachable(neighbor)
	losing := netstack.NewPeer("losing",
		plainSealer,
		func([][]byte) error { return errors.New("sendto: network is unreachable") }, nil)
	defer losing.Close()
	speaker.mu.Lock()
	neighbor.peer = losing
	speaker.mu.Unlock()
	for i := range 8 {
		speaker.Originate(netip.MustParsePrefix(fmt.Sprintf("fd00:1%x::/64", i)))
	}

	lost := func() (int, time.Time) {
		speaker.lostMu.Lock()
		defer speaker.lostMu.Unlock()
		return len(speaker.lost), speaker.lostWoke
	}
	speaker.flushUpdates()
	deadline := time.Now().Add(lossReportWait)
	var first time.Time
	for {
		count, woke := lost()
		if count > 0 && first.IsZero() {
			first = woke
		}
		if count >= 4 {
			if !woke.Equal(first) {
				t.Errorf("%d lost packets inside one retry interval woke the loop more than once", count)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the transport lost %d undos, so this proves nothing", count)
		}
		time.Sleep(lossReportPoll)
	}
}

// partialPeer accepts the first accept reservations and refuses every one
// after that, which is a dump that goes out in part. A peer whose control
// budget is merely full refuses from the first packet, so nothing covers the
// case where the earlier packets are on their way.
func partialPeer(id string, accept int) *netstack.Peer {
	taken := 0
	return netstack.NewPeer(id,
		func(int) (netstack.BatchSealer, error) {
			taken++
			if taken > accept {
				return nil, errors.New("no child sa")
			}
			return func(raw [][]byte, _ []byte, out [][]byte) ([][]byte, error) {
				return append(out[:0], raw...), nil
			}, nil
		},
		func([][]byte) error { return nil }, nil)
}

// A dump that placed all but its last packets has to leave the neighbor owing
// the prefixes it could not say, and only those. Re-owing the whole dump sends
// the speaker back over every prefix on the retry, under the lock that also
// carries every neighbor's receive path, for as long as the peer stays
// congested, and the neighbor is already receiving what it re-owes.
func TestPartlyRefusedDumpOwesOnlyWhatItLost(t *testing.T) {
	const prefixes, accept = 8, 1
	// The smallest packet the speaker takes, so eight prefixes need several.
	speaker, neighbor, _ := captureSpeaker(t, Config{}, Runtime{PacketSize: 63})
	makeNeighborReachable(neighbor)
	for i := range prefixes {
		speaker.Originate(netip.MustParsePrefix(fmt.Sprintf("fd00:%x::/64", i)))
	}
	peer := partialPeer("partial", accept)
	defer peer.Close()
	speaker.mu.Lock()
	neighbor.peer = peer
	clear(neighbor.owed)
	send := speaker.emitLocked(speaker.updateActions(time.Now()))
	owed := len(neighbor.owed)
	speaker.mu.Unlock()
	send()

	if owed == 0 || owed >= prefixes {
		t.Errorf("a dump that placed %d packet of %d prefixes left %d owed, want what the refused packets carried",
			accept, prefixes, owed)
	}
}

// budgetReleaseWait bounds how long a test waits for what a full pass decided to leave once the peer's transport is released
const budgetReleaseWait = 10 * time.Second

// A place is taken for every packet of a pass before any is sent, so a pass
// that fills the peer's budget drops whatever it reached last. The periodic
// dump is both the largest action and the one that can wait for the next
// interval, but a seqno request cannot, because allowAsk and rememberStarved have
// already recorded it as asked and nothing rolls that back, so a dropped
// request is a prefix that stops being asked about at all.
func TestDumpDoesNotStarveRequestsDecidedWithIt(t *testing.T) {
	speaker, err := New(Config{}, Routes{}, Runtime{}, &netstack.Mesh{Routes: netstack.NewRouteTable()})
	if err != nil {
		t.Fatal(err)
	}
	asked := make(chan struct{})
	var arrived sync.Once
	blocked := make(chan struct{})
	var release sync.Once
	unblock := func() { release.Do(func() { close(blocked) }) }
	peer := netstack.NewPeer("peer",
		plainSealer,
		func(sealed [][]byte) error {
			<-blocked
			for _, raw := range sealed {
				tlvs, err := DecodePacket(raw[ipv6HeaderLen+udpHeaderLen:])
				if err != nil {
					return err
				}
				for _, tlv := range tlvs {
					if tlv.Type == TLVSeqnoRequest {
						arrived.Do(func() { close(asked) })
					}
				}
			}
			return nil
		}, nil)
	defer func() { unblock(); peer.Close() }()
	handle := speaker.AddPeer(peer, identity.Identity{})
	defer handle.Close()
	neighbor := speaker.neighbors[peer.ID]
	neighbor.addr = netip.MustParseAddr("fe80::2")

	// More dump packets than the peer can hold, decided in the same pass as
	// one request. The updates coalesce into full packets, so the count is
	// what it takes to overrun the control budget several times over.
	var actions []sendAction
	for i := range 1 << 15 {
		prefix := netip.MustParsePrefix(fmt.Sprintf("fd00:%x::/64", i))
		actions = append(actions, sendAction{neighbor: neighbor, dest: multicastGroup, priority: priorityDump, tlvs: []RawTLV{
			EncodeRouterID([8]byte{1}),
			EncodeUpdate(Update{AE: AEIPv6, Plen: prefix.Bits(), Prefix: prefix.Addr().AsSlice(),
				Interval: 6000, Seqno: 1, Metric: 64}),
		}})
	}
	actions = append(actions, sendAction{neighbor: neighbor, dest: neighbor.destination(), priority: priorityRequest, tlvs: []RawTLV{
		EncodeSeqnoRequest(SeqnoRequest{AE: AEIPv6, Prefix: netip.MustParsePrefix("fd00:ffff::/64"),
			Seqno: 9, HopCount: 8, RouterID: [8]byte{1}}),
	}})
	speaker.mu.Lock()
	send := speaker.emitLocked(actions)
	speaker.mu.Unlock()
	send()
	if dropped := peer.Dropped(); dropped == 0 {
		t.Fatal("the whole pass fit inside the peer's budget, so nothing had to be given up and this proves nothing")
	}
	unblock()

	select {
	case <-asked:
	case <-time.After(budgetReleaseWait):
		t.Fatal("the request decided with the dump never left, so the prefix it asks about stops being asked about")
	}
}

// RFC 8966 section 3.8.1.1 makes a request for a prefix this node knows
// nothing about draw a retraction, and the prefix comes out of the neighbor's
// own Route Request. Recording that retraction as an advertisement when its
// packet is dropped puts a prefix the neighbor chose into n.advertised, which
// advertisableKeys unions into every later dump, and nothing bounds it: each
// dropped dump rolls the phantoms back in, so the set never drains and every
// dump carries an Update for a prefix that does not exist.
func TestRetractionForUnadvertisedPrefixCostsNothing(t *testing.T) {
	speaker, neighbor, _ := captureSpeaker(t, Config{})
	makeNeighborReachable(neighbor)
	blocked := make(chan struct{})
	var release sync.Once
	stuck := netstack.NewPeer("peer",
		plainSealer,
		func([][]byte) error { <-blocked; return nil }, nil)
	defer func() { release.Do(func() { close(blocked) }); stuck.Close() }()
	speaker.mu.Lock()
	neighbor.peer = stuck
	speaker.mu.Unlock()
	for {
		place, err := stuck.ReserveRawOrDrop([]byte("bulk"), 41)
		if errors.Is(err, netstack.ErrSendQueueFull) {
			break
		}
		place.Send()
	}

	// Prefixes this node has never heard of, asked about by the neighbor
	// while nothing it produces can leave.
	const asked = 4096
	var requests []RawTLV
	for i := range asked {
		prefix := netip.MustParsePrefix(fmt.Sprintf("fd00:dead:%x::/64", i))
		requests = append(requests, EncodeRouteRequest(RouteRequest{AE: AEIPv6, Prefix: prefix}))
	}
	speaker.handlePacket(neighbor, EncodePacket(requests))

	speaker.mu.Lock()
	phantoms := len(neighbor.advertised)
	known := len(speaker.routes.entries)
	speaker.mu.Unlock()
	if known != 0 {
		t.Fatalf("the node learned %d of the prefixes it was asked about, so this proves nothing", known)
	}
	if phantoms != 0 {
		t.Errorf("%d prefixes the neighbor named are recorded as advertised, and every later dump carries an update for each", phantoms)
	}
}

// A route request for a prefix whose only route was never selected, its
// neighbor's link not yet usable, draws a retraction as one for a prefix this
// node knows nothing about does, under this node's own router-id. No selection
// has named an origin to retract under, and RFC 8966 section 4.1.3 has "A
// router-id MUST NOT consist of either all binary zeroes ... or all binary
// ones".
func TestRetractionOfAPrefixNeverSelectedCarriesThisNodesRouterID(t *testing.T) {
	speaker, neighbor, _ := captureSpeaker(t, Config{})
	specific := netip.MustParsePrefix("fd00:1::/64")
	updateFrom(speaker, neighbor, 1, specific, 64)
	id, update := requestedRetraction(t, speaker, routeKey{dest: specific})
	if id != speaker.routerID || update.Seqno != speaker.originSeqno {
		t.Errorf("the retraction carries router-id %x seqno %d, want this node's %x and %d",
			id, update.Seqno, speaker.routerID, speaker.originSeqno)
	}
}

// RFC 8966 section 3.5.3: "If the update caused the router-id of the entry to
// change, an update (possibly a retraction) MUST be sent in a timely manner".
// A prefix whose selected route is lost is retracted under that route's
// origin, so a neighbor holding the route keeps its router-id and owes no
// update of its own.
func TestRetractionOfAPrefixOnceSelectedCarriesItsLastOrigin(t *testing.T) {
	speaker, neighbor, _ := captureSpeaker(t, Config{})
	makeNeighborReachable(neighbor)
	specific := netip.MustParsePrefix("fd00:1::/64")
	key := routeKey{dest: specific}
	advertise := func(metric uint16) {
		speaker.handlePacket(neighbor, EncodePacket([]RawTLV{
			EncodeRouterID([8]byte{1}),
			EncodeUpdate(Update{AE: AEIPv6, Plen: specific.Bits(), Prefix: specific.Addr().AsSlice(),
				Interval: 6000, Seqno: 5, Metric: metric}),
		}))
	}
	advertise(64)
	speaker.mu.Lock()
	entry := speaker.routes.entries[key]
	selected := entry != nil && entry.selected.neighbor != nil
	speaker.mu.Unlock()
	if !selected {
		t.Fatal("the route was not selected, so this proves nothing")
	}
	advertise(MetricInfinity)
	id, update := requestedRetraction(t, speaker, key)
	if id != ([8]byte{1}) || update.Seqno != 5 {
		t.Errorf("the retraction carries router-id %x seqno %d, want the origin's %x and 5", id, update.Seqno, [8]byte{1})
	}
}

// requestedRetraction answers a route request for key from a new neighbor and
// returns the router-id and the Update of the retraction it draws. key must
// have an entry with no selected route.
func requestedRetraction(t *testing.T, speaker *Speaker, key routeKey) ([8]byte, Update) {
	t.Helper()
	speaker.AddPeer(newHeldPeer(t, "other", nil).Peer, identity.Identity{})
	speaker.mu.Lock()
	defer speaker.mu.Unlock()
	if entry := speaker.routes.entries[key]; entry == nil || entry.selected.neighbor != nil {
		t.Fatal("the route entry is missing or selected, so this proves nothing")
	}
	tlvs, _ := speaker.advertiseTo(speaker.neighbors["other"], key, true, time.Now())
	updates := updatesFor(t, tlvs, key.dest)
	if len(tlvs) != 2 || tlvs[0].Type != TLVRouterID || len(updates) != 1 || updates[0].Metric != MetricInfinity {
		t.Fatalf("the answer is %v, want a Router-Id and a retraction", tlvs)
	}
	id, _, err := DecodeRouterID(tlvs[0].Body)
	if err != nil {
		t.Fatal(err)
	}
	return id, updates[0]
}

// A Hello is multicast, like the dump, so ordering a pass by destination put
// it behind every unicast request the same pass decided, and coalesce had
// already merged it into the dump's action. Three lost Hellos withdraw every
// route through the neighbor, and the only retry is the next hello interval,
// so it is the one packet of a pass that nothing else can stand in for.
func TestHelloSurvivesPassThatFillsTheBudget(t *testing.T) {
	speaker, err := New(Config{}, Routes{}, Runtime{}, &netstack.Mesh{Routes: netstack.NewRouteTable()})
	if err != nil {
		t.Fatal(err)
	}
	arrived := make(chan struct{})
	var once sync.Once
	blocked := make(chan struct{})
	var release sync.Once
	unblock := func() { release.Do(func() { close(blocked) }) }
	peer := netstack.NewPeer("peer",
		plainSealer,
		func(sealed [][]byte) error {
			<-blocked
			for _, raw := range sealed {
				tlvs, err := DecodePacket(raw[ipv6HeaderLen+udpHeaderLen:])
				if err != nil {
					return err
				}
				for _, tlv := range tlvs {
					if tlv.Type == TLVHello {
						once.Do(func() { close(arrived) })
					}
				}
			}
			return nil
		}, nil)
	defer func() { unblock(); peer.Close() }()
	handle := speaker.AddPeer(peer, identity.Identity{})
	defer handle.Close()
	neighbor := speaker.neighbors[peer.ID]
	neighbor.addr = netip.MustParseAddr("fe80::2")

	// One pass carrying more requests than the peer can hold, decided with
	// the Hello that keeps the adjacency up.
	speaker.mu.Lock()
	actions := []sendAction{speaker.helloAction(neighbor, time.Now())}
	for i := range 1 << 15 {
		prefix := netip.MustParsePrefix(fmt.Sprintf("fd00:%x::/64", i))
		actions = append(actions, sendAction{neighbor: neighbor, dest: neighbor.destination(), priority: priorityRequest, tlvs: []RawTLV{
			EncodeSeqnoRequest(SeqnoRequest{AE: AEIPv6, Prefix: prefix, Seqno: 9, HopCount: 8, RouterID: [8]byte{1}}),
		}})
	}
	send := speaker.emitLocked(actions)
	speaker.mu.Unlock()
	send()
	if dropped := peer.Dropped(); dropped == 0 {
		t.Fatal("the whole pass fit inside the peer's budget, so nothing had to be given up and this proves nothing")
	}
	unblock()

	select {
	case <-arrived:
	case <-time.After(budgetReleaseWait):
		t.Fatal("the hello was dropped for the requests decided with it, so the adjacency goes and every route through it with it")
	}
}

// RFC 8966 section 4.6.5: "Every time a Hello is sent, the corresponding seqno
// counter MUST be incremented." A neighbor that joins between two intervals
// draws an extra Hello, which a counter incremented per interval repeats.
func TestEveryHelloCarriesItsOwnSeqno(t *testing.T) {
	speaker, neighbor, _ := captureSpeaker(t, Config{})
	now := time.Now()
	seen := map[uint16]bool{}
	for range 3 {
		action := speaker.helloAction(neighbor, now)
		hello, err := DecodeHello(action.tlvs[0].Body)
		if err != nil {
			t.Fatal(err)
		}
		if seen[hello.Seqno] {
			t.Fatalf("hello seqno %d was sent twice, so the neighbor reads a repeat as a loss", hello.Seqno)
		}
		seen[hello.Seqno] = true
	}
}

// RFC 8966 section 3.7.2: "whenever it changes the selected router-id for a
// given destination, a node MUST send an update as an urgent TLV". takeDirty
// consumes the record that one is owed, so a dropped triggered update leaves
// the change to the next periodic dump, which is sixteen seconds at the
// defaults and four expiries at a neighbor that has lost the prefix.
func TestDroppedTriggeredUpdateIsStillOwed(t *testing.T) {
	speaker, neighbor, _ := captureSpeaker(t, Config{})
	makeNeighborReachable(neighbor)
	blocked := make(chan struct{})
	var release sync.Once
	stuck := netstack.NewPeer("peer",
		plainSealer,
		func([][]byte) error { <-blocked; return nil }, nil)
	defer func() { release.Do(func() { close(blocked) }); stuck.Close() }()
	speaker.mu.Lock()
	neighbor.peer = stuck
	speaker.mu.Unlock()
	for {
		place, err := stuck.ReserveRawOrDrop([]byte("bulk"), 41)
		if errors.Is(err, netstack.ErrSendQueueFull) {
			break
		}
		place.Send()
	}

	prefix := netip.MustParsePrefix("fd00:7::/64")
	speaker.Originate(prefix)
	speaker.mu.Lock()
	if len(speaker.routes.dirty) == 0 {
		speaker.routes.dirty[routeKey{dest: prefix}] = struct{}{}
	}
	emitLockedNow := speaker.emitLocked(speaker.triggeredActions(time.Now()))
	speaker.mu.Unlock()
	emitLockedNow()

	speaker.mu.Lock()
	owed := len(neighbor.owed)
	speaker.mu.Unlock()
	if owed == 0 {
		t.Error("the urgent update was dropped and nothing still owes it, so the change waits for the next periodic dump")
	}
}

// And what goes back is that neighbor's copy. A shared record put the whole
// triggered update back for every neighbor, so one congested peer made the
// speaker repeat it to every healthy one on every wake of the run loop until
// the next periodic dump, which on a neighbor loss is a full multi-packet dump
// several times a second.
func TestOneJammedNeighborDoesNotRepeatTheUpdateToTheRest(t *testing.T) {
	speaker, jammed, _ := captureSpeaker(t, Config{})
	makeNeighborReachable(jammed)
	blocked := make(chan struct{})
	var release sync.Once
	stuck := netstack.NewPeer("stuck",
		plainSealer,
		func([][]byte) error { <-blocked; return nil }, nil)
	defer func() { release.Do(func() { close(blocked) }); stuck.Close() }()
	speaker.mu.Lock()
	jammed.peer = stuck
	speaker.mu.Unlock()
	for {
		place, err := stuck.ReserveRawOrDrop([]byte("bulk"), 41)
		if errors.Is(err, netstack.ErrSendQueueFull) {
			break
		}
		place.Send()
	}

	var healthy atomic.Int64
	peer := newTestPeer(t, "healthy", func([]byte) { healthy.Add(1) })
	handle := speaker.AddPeer(peer.Peer, identity.Identity{})
	defer handle.Close()
	makeNeighborReachable(speaker.neighbors[peer.ID])

	prefix := netip.MustParsePrefix("fd00:7::/64")
	speaker.Originate(prefix)
	const passes = 20
	for pass := range passes {
		speaker.mu.Lock()
		// Seeded on the first pass only: Originate wakes the run loop rather
		// than leaving the key for the next pass to pick up, and the measurement
		// is of what the later passes repeat on their own.
		if pass == 0 {
			speaker.routes.dirty[routeKey{dest: prefix}] = struct{}{}
		}
		send := speaker.emitLocked(speaker.triggeredActions(time.Now()))
		speaker.mu.Unlock()
		send()
	}
	peer.settle(t)
	if got := healthy.Load(); got > 2 {
		t.Errorf("the healthy neighbor was sent %d copies of one triggered update across %d passes", got, passes)
	}
	speaker.mu.Lock()
	stillOwed := len(jammed.owed)
	speaker.mu.Unlock()
	if stillOwed == 0 {
		t.Error("the jammed neighbor stopped being owed the update it never got")
	}
}

// A dropped Hello is the one packet of a pass that nothing else stands in for,
// so the pass that lost it has to put the record back: Run re-emits only for a
// neighbor whose sentHello is clear or whose interval is due, and three lost
// Hellos in a row withdraw every route through the neighbor.
func TestDroppedHelloIsSentAgainOnTheNextWake(t *testing.T) {
	speaker, neighbor, _ := captureSpeaker(t, Config{})
	makeNeighborReachable(neighbor)
	closed := netstack.NewPeer("closed",
		plainSealer,
		func([][]byte) error { return nil }, nil)
	closed.Close()
	speaker.mu.Lock()
	neighbor.peer = closed
	hello := speaker.helloAction(neighbor, time.Now())
	sent := neighbor.sentHello
	send := speaker.emitLocked([]sendAction{hello})
	speaker.mu.Unlock()
	send()

	if !sent {
		t.Fatal("helloAction did not record the hello it built, so this proves nothing")
	}
	speaker.mu.Lock()
	still := neighbor.sentHello
	speaker.mu.Unlock()
	if still {
		t.Error("a dropped hello is still recorded as sent, so the next wake does not redo it")
	}
}

// The Hello and the dump are both multicast, so coalescing on the destination
// alone merged them into one action and one priority. The priority is part of
// the key for that reason: a dump decided before its Hello would otherwise
// carry the Hello into the droppable tail, and a truncated dump would roll the
// Hello's own record back with it.
func TestHelloIsNotCoalescedIntoTheDump(t *testing.T) {
	speaker, neighbor, _ := captureSpeaker(t, Config{})
	makeNeighborReachable(neighbor)
	prefix := netip.MustParsePrefix("fd00:9::/64")
	dump := sendAction{neighbor: neighbor, dest: multicastGroup, priority: priorityDump, tlvs: []RawTLV{
		EncodeRouterID([8]byte{1}),
		EncodeUpdate(Update{AE: AEIPv6, Plen: prefix.Bits(), Prefix: prefix.Addr().AsSlice(),
			Interval: 6000, Seqno: 1, Metric: 64}),
	}}
	speaker.mu.Lock()
	// The dump first, which is the order that used to swallow the hello.
	merged := coalesce([]sendAction{dump, speaker.helloAction(neighbor, time.Now())})
	speaker.mu.Unlock()
	if len(merged) != 2 {
		t.Fatalf("coalesce produced %d actions, so the hello shares the dump's place in the queue", len(merged))
	}
	if merged[0].priority == merged[1].priority {
		t.Error("the two actions carry one priority, so the sort cannot tell them apart")
	}
}

// A wildcard retraction is a walk of the whole route table, and its TLV is
// twelve bytes: a hundred and twelve fit in one packet. After the first, every
// route through that neighbor is already at infinity and the walk finds
// nothing to do, so the repeats are the same work over again, under the lock
// that carries every other neighbor's receive path, the hello emitter and
// route selection. Measured at 403 ms per packet at maxRouteKeys routes.
func TestRepeatedWildcardRetractionsCostNothing(t *testing.T) {
	speaker, neighbor, _ := captureSpeaker(t, Config{})
	makeNeighborReachable(neighbor)
	now := time.Now()
	const routes = 2000
	speaker.mu.Lock()
	for i := range routes {
		key := routeKey{dest: netip.MustParsePrefix(fmt.Sprintf("fd00:%x:%x::/64", i>>16, i&0xffff))}
		speaker.routes.update(neighbor, key, advertisement{routerID: [8]byte{1}, seqno: 1, metric: 64},
			time.Minute, now)
	}
	if got := len(speaker.routes.entries); got != routes {
		t.Fatalf("the table holds %d routes, so this proves nothing", got)
	}

	// A packet of them. Each reselection reads every route of every entry, so
	// the first is linear in the table and the rest have to be constant.
	// Built by hand: EncodeUpdate has no AE 0 case, because this node never
	// sends one. AE, flags, plen, omitted, interval, seqno, metric.
	wildcard := EncodePacket([]RawTLV{{Type: TLVUpdate, Body: []byte{
		AEWildcard, 0, 0, 0, 0x00, 0x64, 0, 0, 0xff, 0xff,
	}}})
	first := time.Now()
	speaker.handlePacketLocked(neighbor, neighbor.addr, wildcard, now)
	one := time.Since(first)

	rest := time.Now()
	for range 111 {
		speaker.handlePacketLocked(neighbor, neighbor.addr, wildcard, now)
	}
	many := time.Since(rest)
	speaker.mu.Unlock()

	if one == 0 {
		t.Fatal("the first retraction took no measurable time, so the comparison below proves nothing")
	}
	if many > one {
		t.Errorf("111 repeated wildcard retractions took %s against %s for the first, so each one walks the table again", many, one)
	}
}

// One neighbor alternating an update and a retraction for one prefix drives a
// selection change per TLV, and sixty-six of those fit in one packet. Each was
// a synchronous log write on the goroutine holding s.mu, the same shape as the
// one fixed in the hub's receive loop one level out.
func TestSelectionChangesAreNotOneLogLineEach(t *testing.T) {
	var lines atomic.Int64
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(countingWriter{&lines}, nil)))

	speaker, neighbor, _ := captureSpeaker(t, Config{})
	makeNeighborReachable(neighbor)
	dest := netip.MustParsePrefix("fd00:1::/64")
	key := routeKey{dest: dest}
	now := time.Now()
	speaker.mu.Lock()
	defer speaker.mu.Unlock()
	const flaps = 66
	for i := range flaps {
		metric := uint16(64)
		if i%2 == 1 {
			metric = MetricInfinity
		}
		speaker.routes.update(neighbor, key, advertisement{routerID: [8]byte{1}, seqno: 1, metric: metric},
			time.Minute, now)
	}
	if got := lines.Load(); got != 1 {
		t.Errorf("%d selection changes produced %d log lines, want the one the interval allows", flaps, got)
	}
	if routeLogInterval > time.Second {
		t.Errorf("a selection change is said at most once every %v, which is not a log anybody can follow a flapping mesh with",
			routeLogInterval)
	}
	if speaker.routeLog.count == 0 {
		t.Error("the changes were not counted, so the line that stands for them says nothing")
	}

	// The other half of the bound: the interval passes and the next change is
	// said out loud, carrying how many it stands for. A line that never comes
	// back, or one that does not count, is a selection log that says nothing.
	var said strings.Builder
	slog.SetDefault(slog.New(slog.NewTextHandler(&said, nil)))
	speaker.routeLog.said = now.Add(-routeLogInterval - time.Second)
	suppressed := speaker.routeLog.count
	speaker.routes.update(neighbor, key, advertisement{routerID: [8]byte{1}, seqno: 1, metric: 64},
		time.Minute, now)
	if got := said.String(); !strings.Contains(got, "changes_since_last="+strconv.Itoa(suppressed+1)) {
		t.Errorf("the line after the interval reads %q, which does not stand for the %d changes before it",
			strings.TrimSpace(got), suppressed+1)
	}
}

type countingWriter struct{ n *atomic.Int64 }

func (w countingWriter) Write(b []byte) (int, error) { w.n.Add(1); return len(b), nil }

// settleRunLoop stands in for a pass that has just finished: nothing is owed,
// and the loop is asleep on the deadline this state implies.
func settleRunLoop(s *Speaker) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextHello, s.nextUpdate = time.Now().Add(time.Hour), time.Now().Add(time.Hour)
	s.updatePending = false
	clear(s.routes.dirty)
	s.routes.starved = nil
	for _, n := range s.neighbors {
		n.sentHello = true
		clear(n.owed)
	}
	s.sleepUntil = s.deadlineLocked()
	select {
	case <-s.changed:
	default:
	}
}

// One pass of the run loop reselects the whole route table, tens of
// milliseconds at a full one, all of it under the lock that is every other
// neighbor's receive path. A wake for every arriving packet therefore lets one
// neighbor charge this node a sweep for a sixty byte Hello, as fast as the
// link carries them. The wake is owed to what a packet left behind, and a
// Hello that only pushes its own deadline further out leaves nothing.
func TestRefreshingHelloDoesNotWakeTheRunLoop(t *testing.T) {
	speaker, neighbor, _ := captureSpeaker(t, Config{})
	hello := func(seqno uint16, interval uint16) []byte {
		return EncodePacket([]RawTLV{EncodeHello(Hello{Seqno: seqno, Interval: interval})})
	}
	speaker.handlePacket(neighbor, hello(1, 400))
	settleRunLoop(speaker)

	speaker.handlePacket(neighbor, hello(2, 400))
	if len(speaker.changed) != 0 {
		t.Error("a Hello that only moved its own deadline later woke a full selection sweep")
	}

	// A Hello promising a much shorter interval brings the neighbor's own
	// deadline forward, which the loop is asleep past, so it has to wake.
	speaker.handlePacket(neighbor, hello(3, 1))
	if len(speaker.changed) == 0 {
		t.Error("a Hello that brought the neighbor's deadline forward left the loop asleep past it")
	}

	// An Update that changes a selection owes a triggered update, RFC 8966
	// section 3.7.2, which waits for the next pass.
	settleRunLoop(speaker)
	makeNeighborReachable(neighbor)
	prefix := netip.MustParsePrefix("fd00:5::/64")
	speaker.handlePacket(neighbor, EncodePacket([]RawTLV{
		EncodeRouterID([8]byte{1}),
		EncodeUpdate(Update{AE: AEIPv6, Plen: prefix.Bits(), Prefix: prefix.Addr().AsSlice(),
			Interval: 6000, Seqno: 1, Metric: 60}),
	}))
	if len(speaker.routes.entries) != 1 {
		t.Fatalf("the update installed %d routes, so this proves nothing", len(speaker.routes.entries))
	}
	if len(speaker.changed) == 0 {
		t.Error("a selection change left the triggered update waiting for whatever wakes the loop next")
	}
}

// RFC 8966 section 4.6.7 has a Router-Id TLV set the id "implied by subsequent
// Update TLVs" for the rest of its own packet, so the id belongs in a packet
// once rather than in front of every Update. It repeats most in what a
// neighbor can ask for: a Route Request for a prefix this node has no route to
// is answered with a retraction carrying this node's own id, and a packet of
// requests draws a packet of those. The state is packet-local, so a split has
// to put the id back at the head of the next one.
func TestRepeatedRouterIDIsSentOncePerPacket(t *testing.T) {
	speaker, neighbor, packets := captureSpeaker(t, Config{})
	makeNeighborReachable(neighbor)
	mine, theirs := [8]byte{1}, [8]byte{2}
	update := func(id [8]byte, prefix string) []RawTLV {
		p := netip.MustParsePrefix(prefix)
		return []RawTLV{EncodeRouterID(id), EncodeUpdate(Update{AE: AEIPv6, Plen: p.Bits(),
			Prefix: p.Addr().AsSlice(), Interval: 6000, Seqno: 1, Metric: 60})}
	}
	var tlvs []RawTLV
	for _, spell := range []struct {
		id     [8]byte
		prefix string
	}{{mine, "fd00:1::/64"}, {mine, "fd00:2::/64"}, {theirs, "fd00:3::/64"}, {mine, "fd00:4::/64"}} {
		tlvs = append(tlvs, update(spell.id, spell.prefix)...)
	}
	speaker.mu.Lock()
	send := speaker.emitLocked([]sendAction{{neighbor: neighbor, dest: neighbor.addr, priority: priorityDump, tlvs: tlvs}})
	speaker.mu.Unlock()
	send()
	out := packets.sent()
	if len(out) != 1 {
		t.Fatalf("the batch left as %d packets", len(out))
	}
	sent, err := DecodePacket(out[0][ipv6HeaderLen+udpHeaderLen:])
	if err != nil {
		t.Fatal(err)
	}
	var shape []TLVType
	for _, tlv := range sent {
		shape = append(shape, tlv.Type)
	}
	want := []TLVType{TLVRouterID, TLVUpdate, TLVUpdate, TLVRouterID, TLVUpdate, TLVRouterID, TLVUpdate}
	if !slices.Equal(shape, want) {
		t.Errorf("the packet carries %v, want %v", shape, want)
	}

	// A neighbor has to read it back the same way, or the saving is a wrong
	// origin on every Update that followed the one it dropped.
	reader, peer, _ := captureSpeaker(t, Config{})
	makeNeighborReachable(peer)
	reader.handlePacket(peer, out[0][ipv6HeaderLen+udpHeaderLen:])
	reader.mu.Lock()
	defer reader.mu.Unlock()
	for prefix, want := range map[string][8]byte{
		"fd00:1::/64": mine, "fd00:2::/64": mine, "fd00:3::/64": theirs, "fd00:4::/64": mine,
	} {
		entry := reader.routes.entries[routeKey{dest: netip.MustParsePrefix(prefix)}]
		if entry == nil {
			t.Fatalf("%s was not learned at all", prefix)
		}
		if got := entry.routes[peer].routerID; got != want {
			t.Errorf("%s was learned from origin %v, want %v", prefix, got, want)
		}
	}
}

// The id in effect does not cross a packet boundary, so a run the assembler
// splits has to spell it out again at the head of the piece that follows.
func TestSplitPacketCarriesTheRouterIDAgain(t *testing.T) {
	speaker, neighbor, packets := captureSpeaker(t, Config{}, Runtime{PacketSize: 96})
	makeNeighborReachable(neighbor)
	var tlvs []RawTLV
	for i := range 8 {
		p := netip.MustParsePrefix(fmt.Sprintf("fd00:%x::/64", i))
		tlvs = append(tlvs, EncodeRouterID([8]byte{1}), EncodeUpdate(Update{AE: AEIPv6, Plen: p.Bits(),
			Prefix: p.Addr().AsSlice(), Interval: 6000, Seqno: 1, Metric: 60}))
	}
	speaker.mu.Lock()
	send := speaker.emitLocked([]sendAction{{neighbor: neighbor, dest: neighbor.addr, priority: priorityDump, tlvs: tlvs}})
	speaker.mu.Unlock()
	send()
	out := packets.sent()
	if len(out) < 2 {
		t.Fatalf("the batch left as %d packets, so nothing was split", len(out))
	}
	for i, raw := range out {
		sent, err := DecodePacket(raw[ipv6HeaderLen+udpHeaderLen:])
		if err != nil {
			t.Fatal(err)
		}
		if len(sent) == 0 || sent[0].Type != TLVRouterID {
			t.Errorf("packet %d opens with %v, so every Update in it takes an origin from nowhere", i, sent)
		}
	}
}

// The kept minimum stands in for a walk of up to maxStarveRetries entries that
// the receive path would otherwise do per packet. It is allowed to be early,
// which costs one pass that finds nothing due, and never late: a late one is a
// seqno request that waits for whatever wakes the loop next, which on a quiet
// link is nothing. Every write of a deadline has to fold into it, and the pass
// that reads them all has to rebuild it.
func TestStarveRetryDeadlineIsNeverLate(t *testing.T) {
	speaker, neighbor, _ := captureSpeaker(t, Config{})
	makeNeighborReachable(neighbor)
	now := time.Now()
	speaker.mu.Lock()
	defer speaker.mu.Unlock()
	truest := func() time.Time {
		var earliest time.Time
		for _, retry := range speaker.starveRetries {
			earliest = earlier(earliest, retry.nextAt)
		}
		return earliest
	}
	// Two-sided while nothing has been forgotten: the kept value is allowed to
	// be early only because a removal can leave it so, and no removal has
	// happened yet, so anything but equality here is a write that did not fold
	// in. After a pass that forgets entries the weaker rule is all that holds.
	exact := func(what string) {
		t.Helper()
		if want := truest(); !speaker.nextStarveRetry.Equal(want) {
			t.Errorf("after %s the kept deadline is %v and the earliest retry is due at %v",
				what, speaker.nextStarveRetry, want)
		}
	}
	check := func(what string) {
		t.Helper()
		want := truest()
		// Zero is not "early": earlier() reads it as no deadline at all, so a
		// kept value that collapses to zero while retries remain is the late
		// case this is named for, and After() alone never sees it.
		if speaker.nextStarveRetry.IsZero() != want.IsZero() {
			t.Errorf("after %s the kept deadline is %v and the earliest retry is due at %v",
				what, speaker.nextStarveRetry, want)
			return
		}
		if speaker.nextStarveRetry.After(want) {
			t.Errorf("after %s the kept deadline is %v, later than the %v something is due at",
				what, speaker.nextStarveRetry, want)
		}
	}
	for i := range 8 {
		key := routeKey{dest: netip.MustParsePrefix(fmt.Sprintf("fd00:%x::/64", i))}
		speaker.rememberStarved(key, [8]byte{byte(i)}, uint16(i), neighbor.peer.ID, now.Add(time.Duration(8-i)*time.Second))
		exact("remembering one")
	}
	// The same prefix again pulls its own deadline back in, which is the write
	// that reading the map afterward would have caught for free.
	first := routeKey{dest: netip.MustParsePrefix("fd00:0::/64")}
	speaker.rememberStarved(first, [8]byte{0}, 9, neighbor.peer.ID, now.Add(-time.Hour))
	exact("bringing one forward")

	// A pass with some of them due and some not: the rebuild has to carry the
	// ones it walked past as well as the ones it rescheduled.
	speaker.retryStarvedLocked(now.Add(4 * time.Second))
	if due, waiting := 0, 0; true {
		for _, retry := range speaker.starveRetries {
			if retry.attempts > 0 {
				due++
			} else {
				waiting++
			}
		}
		if due == 0 || waiting == 0 {
			t.Fatalf("the pass found %d due and %d waiting, so it read only one kind", due, waiting)
		}
	}
	check("a pass with some due and some not")

	// And a pass in which every one of them is due, so the rebuild carries
	// only what it rescheduled: that fold is the one no other pass reaches,
	// and without it the kept value collapses to zero while retries remain.
	speaker.retryStarvedLocked(now.Add(time.Minute))
	check("a pass in which every retry was due")

	// Passes until every retry has spent its attempts, which empties the map. A kept deadline that survives that is one the rebuild did not
	// clear, and the run loop then wakes for a retry that no longer exists.
	at := now
	for range seqnoRequestRetries + 2 {
		at = at.Add(time.Hour)
		speaker.retryStarvedLocked(at)
		check("a pass that read every one of them")
	}
	if len(speaker.starveRetries) != 0 {
		t.Fatalf("%d retries outlived their attempts, so the clear is not reached", len(speaker.starveRetries))
	}
	if !speaker.nextStarveRetry.IsZero() {
		t.Errorf("with no retries left the loop is still due to wake at %v", speaker.nextStarveRetry)
	}
}

// A peer that cannot be sent to must not make every packet from every other
// neighbor pay for a full sweep. A rollback restores the neighbor's owed set
// and its sentHello, and both stay restored for as long as that peer refuses:
// a peer whose Child SA the other end deleted refuses every reservation, and
// RFC 7296 section 1.4.1 lets it stay that way, so "a pass is owed something"
// is true from then on. The work is put on a timer instead.
func TestCongestedPeerDoesNotReopenTheWakePerPacket(t *testing.T) {
	speaker, healthy, _ := captureSpeaker(t, Config{})
	makeNeighborReachable(healthy)
	stuck := addPeer(t, speaker, refusingPeer("stuck"))
	stuck.addr = netip.MustParseAddr("fe80::3")
	makeNeighborReachable(stuck)

	// A pass that builds a Hello for the stuck peer and cannot send it, which
	// leaves sentHello false from here on.
	speaker.mu.Lock()
	send := speaker.emitLocked([]sendAction{speaker.helloAction(stuck, time.Now())})
	speaker.mu.Unlock()
	send()
	if stuck.sentHello {
		t.Fatal("the stuck peer took the hello, so this proves nothing")
	}

	// The healthy neighbor's own hello interval has to be settled first, or
	// the second Hello shortens it and wakes the loop for that instead.
	speaker.handlePacket(healthy, EncodePacket([]RawTLV{EncodeHello(Hello{Seqno: 8, Interval: 400})}))

	// Stand in for a loop that has finished that pass and is asleep on its
	// deadline, without touching the flag the pass left behind.
	speaker.mu.Lock()
	speaker.nextHello, speaker.nextUpdate = time.Now().Add(time.Hour), time.Now().Add(time.Hour)
	speaker.updatePending, speaker.retryAt = false, time.Time{}
	clear(speaker.routes.dirty)
	speaker.routes.starved = nil
	speaker.sleepUntil = speaker.deadlineLocked()
	select {
	case <-speaker.changed:
	default:
	}
	speaker.mu.Unlock()

	speaker.handlePacket(healthy, EncodePacket([]RawTLV{EncodeHello(Hello{Seqno: 9, Interval: 400})}))
	if len(speaker.changed) != 0 {
		t.Error("one peer that cannot be sent to made a refreshing Hello from another wake a full sweep")
	}

	// The Hello is not forgotten: the pass that could not send it schedules
	// its own retry, and that retry is a term of the deadline.
	speaker.mu.Lock()
	defer speaker.mu.Unlock()
	speaker.retryAt = time.Time{}
	speaker.emitLocked([]sendAction{speaker.helloAction(stuck, time.Now())})
	if speaker.retryAt.IsZero() {
		t.Fatal("a pass that could not send scheduled no retry, so the Hello waits for the hello interval")
	}
	if got := speaker.deadlineLocked(); !got.Equal(speaker.retryAt) {
		t.Errorf("the deadline is %v and the retry is due at %v, which it does not carry", got, speaker.retryAt)
	}
}

// pendingSeqno entries are kept seqnoForwardExpiry and askedSeqno entries
// seqnoRequestSuppress, both shorter than the hello interval Validate allows,
// which can be minutes. Nothing on the receive path sweeps them any more, so
// without a deadline of their own the budgets they hold
// (maxPendingSeqnoPerNeighbor of them per neighbor) stay held by entries that
// serve nothing for as long as a hello interval.
func TestSuppressionWindowIsADeadlineOfItsOwn(t *testing.T) {
	speaker, neighbor, _ := captureSpeaker(t, Config{Hello: dur(10 * time.Minute), Update: dur(10 * time.Minute)})
	makeNeighborReachable(neighbor)
	now := time.Now()
	speaker.mu.Lock()
	defer speaker.mu.Unlock()
	speaker.nextHello, speaker.nextUpdate = now.Add(time.Hour), now.Add(time.Hour)

	index := sourceKey{route: routeKey{dest: netip.MustParsePrefix("fd00:7::/64")}, routerID: [8]byte{3}}
	if !speaker.allowSeqnoRequest(index, 1, neighbor.peer.ID, now) {
		t.Fatal("the first request was suppressed")
	}
	if speaker.pendingByAsker[neighbor.peer.ID] != 1 {
		t.Fatalf("the asker holds %d of its share", speaker.pendingByAsker[neighbor.peer.ID])
	}
	want := now.Add(seqnoRequestSuppress)
	if got := speaker.deadlineLocked(); got.After(now.Add(seqnoForwardExpiry)) {
		t.Fatalf("the loop sleeps until %v, past the %v the entry expires at", got, now.Add(seqnoForwardExpiry))
	}

	// The record of what this node asked is kept seqnoRequestSuppress and is
	// held by the same budget, so it is a deadline the same way.
	speaker.nextRequestSweep = time.Time{}
	if !speaker.allowAsk(neighbor, index.route, index.routerID, 1, now) {
		t.Fatal("the first ask was suppressed")
	}
	if got := speaker.deadlineLocked(); got.After(want) {
		t.Errorf("after an ask the loop sleeps until %v, past the %v that window expires at", got, want)
	}

	// A sweep that leaves something behind has to carry it: the rebuild is
	// what makes the kept value exact, and an entry it walks past without
	// folding in is one the loop never wakes for again.
	// One of each table survives the sweep, so both rebuilds have something to
	// walk past and fold back in, and the ask is the earlier of the two so
	// that its fold is the one the kept deadline depends on.
	later := sourceKey{route: routeKey{dest: netip.MustParsePrefix("fd00:9::/64")}, routerID: [8]byte{4}}
	if !speaker.allowAsk(neighbor, later.route, later.routerID, 1, want) {
		t.Fatal("the second ask was suppressed")
	}
	if !speaker.allowSeqnoRequest(later, 1, neighbor.peer.ID, want.Add(time.Second)) {
		t.Fatal("the second request was suppressed")
	}
	speaker.sweepRequestsLocked(want)

	// The first ask has run out, and both entries are kept past the window for
	// the seqno that answers them.
	if len(speaker.askedSeqno) != 1 || len(speaker.pendingSeqno) != 2 {
		t.Fatalf("the sweep left %d asks and %d entries, want 1 ask and both entries",
			len(speaker.askedSeqno), len(speaker.pendingSeqno))
	}
	if got := speaker.nextRequestSweep; got.IsZero() || got.After(want.Add(seqnoRequestSuppress)) {
		t.Errorf("the ask the sweep walked past is due at %v and the kept deadline is %v",
			want.Add(seqnoRequestSuppress), got)
	}
	// and no earlier than anything left, or the loop wakes at once and sweeps
	// again for nothing until the entries expire
	if got := speaker.nextRequestSweep; !got.After(want) {
		t.Errorf("the sweep at %v kept the deadline %v, which is not after it", want, got)
	}
	// Once the ask has run out the first entry's expiry is the deadline.
	speaker.sweepRequestsLocked(now.Add(5 * time.Second))
	if len(speaker.askedSeqno) != 0 || len(speaker.pendingSeqno) != 2 {
		t.Fatalf("the sweep at 5 s left %d asks and %d entries, want no ask and both entries",
			len(speaker.askedSeqno), len(speaker.pendingSeqno))
	}
	if got := speaker.nextRequestSweep; !got.Equal(now.Add(seqnoForwardExpiry)) {
		t.Errorf("the sweep at 5 s kept the deadline %v, want the first entry's expiry %v", got, now.Add(seqnoForwardExpiry))
	}

	// And a sweep that empties both tables leaves nothing to wake for.
	speaker.sweepRequestsLocked(want.Add(time.Second).Add(seqnoForwardExpiry))
	if len(speaker.pendingSeqno) != 0 || len(speaker.pendingByAsker) != 0 || len(speaker.askedSeqno) != 0 {
		t.Errorf("the sweep left %d entries, %d shares and %d asks",
			len(speaker.pendingSeqno), len(speaker.pendingByAsker), len(speaker.askedSeqno))
	}
	if !speaker.nextRequestSweep.IsZero() {
		t.Errorf("with nothing left the sweep is still due at %v", speaker.nextRequestSweep)
	}
}

// a request this node sends for itself past the window leaves the asker, seqno and time of one it forwarded and still
// keeps as they are, and is held beside them. The seqno that answers the forwarded request is still one a triggered
// update carries, RFC 8966 section 3.8.1.2
func TestOwnRequestOverAKeptForwardedOneStillAnswersIt(t *testing.T) {
	speaker, neighbor, _ := captureSpeaker(t, Config{})
	makeNeighborReachable(neighbor)
	key := routeKey{dest: netip.MustParsePrefix("fd00:7:1::/64")}
	origin := [8]byte{3}
	now := time.Now()
	speaker.mu.Lock()
	defer speaker.mu.Unlock()
	index := sourceKey{route: key, routerID: origin}
	forwarded := now.Add(-3 * time.Second)
	if !speaker.allowSeqnoRequest(index, 3, "asker", forwarded) {
		t.Fatal("the request was not forwarded, so this proves nothing")
	}
	speaker.seqnoRequestTo(neighbor, key, origin, 2, now)
	if entry := speaker.pendingSeqno[index]; entry.asker != "asker" || entry.seqno != 3 || !entry.sentAt.Equal(forwarded) {
		t.Errorf("this node's own request left the entry %+v, want the forwarded asker and seqno 3, sent 3 s ago", entry)
	}
	if !speaker.answersRequestLocked(key, origin, 3, now) {
		t.Error("seqno 3 no longer answers the request forwarded 3 s ago")
	}
	if speaker.answersRequestLocked(key, origin, 2, now) {
		t.Error("seqno 2 answers a forwarded request for 3")
	}
	if got := speaker.pendingByAsker["asker"]; got != 1 || speaker.pendingByAsker[""] != 0 {
		t.Errorf("the asker holds %d of its share and this node %d, want 1 and 0", got, speaker.pendingByAsker[""])
	}
}

// this node's own request for 7, sent while the entry of a forwarded request for 5 is kept, holds back another
// neighbor's request for 6 half a second later as redundant, inside the forward's window or past it, as an own request
// with no forward does (RFC 8966 section 3.8.1.2)
func TestOwnGreaterRequestOverAKeptForwardHoldsBackARequestItCovers(t *testing.T) {
	for _, c := range []struct {
		name    string
		forward bool
		gap     time.Duration
	}{
		{"no forward", false, 0},
		{"inside the forward's window", true, 500 * time.Millisecond},
		{"past the forward's window", true, 3 * time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			speaker, neighbor, _ := captureSpeaker(t, Config{})
			makeNeighborReachable(neighbor)
			key := routeKey{dest: netip.MustParsePrefix("fd00:7:4::/64")}
			origin := [8]byte{6}
			forwarded := time.Now().Add(-time.Minute)
			speaker.mu.Lock()
			defer speaker.mu.Unlock()
			index := sourceKey{route: key, routerID: origin}
			if c.forward && !speaker.allowSeqnoRequest(index, 5, "a", forwarded) {
				t.Fatal("the request was not forwarded, so this proves nothing")
			}
			own := forwarded.Add(c.gap)
			speaker.seqnoRequestTo(neighbor, key, origin, 7, own)
			entry := speaker.pendingSeqno[index]
			if c.forward && (entry.asker != "a" || entry.seqno != 5 || !entry.sentAt.Equal(forwarded)) {
				t.Errorf("the own request left the entry %+v, want the forward's asker, seqno and time", entry)
			}
			if speaker.allowSeqnoRequest(index, 6, "d", own.Add(500*time.Millisecond)) {
				t.Errorf("d's request for 6, half a second after this node's own request for 7, was forwarded (entry before it %+v)", entry)
			}
			if !speaker.allowSeqnoRequest(index, 6, "d", own.Add(seqnoRequestSuppress)) {
				t.Errorf("d's request for 6, at the end of the own request's window, was held back (entry %+v)", speaker.pendingSeqno[index])
			}
		})
	}
}

// a's repeat for 5, forwarded 9 s after this node forwarded its first, replaces the kept entry, so the answer 3 s
// after the repeat still triggers and d's request for 5 half a second after it is redundant. Only this node's own
// request leaves a kept forwarded entry's fields as they are
func TestForwardedRepeatReplacesTheKeptEntry(t *testing.T) {
	speaker, _, _ := captureSpeaker(t, Config{})
	key := routeKey{dest: netip.MustParsePrefix("fd00:7:5::/64")}
	origin := [8]byte{7}
	first := time.Now().Add(-time.Minute)
	speaker.mu.Lock()
	defer speaker.mu.Unlock()
	index := sourceKey{route: key, routerID: origin}
	if !speaker.allowSeqnoRequest(index, 5, "a", first) {
		t.Fatal("the first request was not forwarded, so this proves nothing")
	}
	repeat := first.Add(9 * time.Second)
	if !speaker.allowSeqnoRequest(index, 5, "a", repeat) {
		t.Fatal("a's repeat past the window was not forwarded, so this proves nothing")
	}
	if entry := speaker.pendingSeqno[index]; !entry.sentAt.Equal(repeat) || entry.asker != "a" {
		t.Errorf("a's repeat left the entry %+v, want it a's, sent at the repeat", entry)
	}
	if got := speaker.pendingByAsker["a"]; got != 1 {
		t.Errorf("a holds %d of its share, want 1", got)
	}
	if speaker.allowSeqnoRequest(index, 5, "d", repeat.Add(500*time.Millisecond)) {
		t.Error("d's request for 5, half a second after a's repeat for 5 was forwarded, was forwarded too")
	}
	speaker.sweepRequestsLocked(repeat.Add(3 * time.Second))
	if !speaker.answersRequestLocked(key, origin, 5, repeat.Add(3*time.Second)) {
		t.Error("seqno 5, 3 s after a's repeat was forwarded, does not answer it")
	}
}

// this node's own request for 3, sent past the window of its own request for 2, replaces that entry, so d's request
// for 3 a second and a half later is redundant, here too where the first entry would have gone by then
func TestOwnRequestPastItsWindowReplacesItsOwnEntry(t *testing.T) {
	for _, c := range []struct {
		name string
		gap  time.Duration
	}{
		{"half a second past the window", seqnoRequestSuppress + 500*time.Millisecond},
		{"9 s after the first", 9 * time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			speaker, neighbor, _ := captureSpeaker(t, Config{})
			makeNeighborReachable(neighbor)
			key := routeKey{dest: netip.MustParsePrefix("fd00:7:6::/64")}
			origin := [8]byte{8}
			first := time.Now().Add(-time.Minute)
			speaker.mu.Lock()
			defer speaker.mu.Unlock()
			index := sourceKey{route: key, routerID: origin}
			speaker.seqnoRequestTo(neighbor, key, origin, 2, first)
			again := first.Add(c.gap)
			speaker.seqnoRequestTo(neighbor, key, origin, 3, again)
			if entry := speaker.pendingSeqno[index]; entry.seqno != 3 || !entry.sentAt.Equal(again) {
				t.Errorf("the second own request left the entry %+v, want seqno 3 sent then", entry)
			}
			later := again.Add(1500 * time.Millisecond)
			speaker.sweepRequestsLocked(later)
			if speaker.allowSeqnoRequest(index, 3, "d", later) {
				t.Error("d's request for 3, a second and a half after this node's own request for 3, was forwarded")
			}
		})
	}
}

// quietWait bounds how long quietPasses waits for the run loop to go quiet
const quietWait = 10 * time.Second

// quietLooks is how many looks in a row quietPasses takes with no new pass before it calls the run loop quiet
const quietLooks = 10

// quietPoll is the pause between two of those looks
const quietPoll = 10 * time.Millisecond

// quietPasses waits for the run loop to stop working and reports how many
// passes it has made.
func quietPasses(t *testing.T, s *Speaker) uint64 {
	t.Helper()
	deadline := time.Now().Add(quietWait)
	last := s.Passes()
	for still := 0; still < quietLooks; still++ {
		time.Sleep(quietPoll)
		if now := s.Passes(); now != last {
			last, still = now, 0
		}
		if time.Now().After(deadline) {
			t.Fatal("the run loop never went quiet")
		}
	}
	return last
}

// The wake decision is only worth anything if Run actually records the
// deadline it slept on: without that, sleepUntil stays zero, every packet
// takes the zero branch, and the whole mechanism is inert while every test
// that writes sleepUntil itself still passes. This one drives the real loop
// and counts what the packets cost.
func TestRefreshingHellosCostTheRunLoopNothing(t *testing.T) {
	speaker, neighbor, _ := captureSpeaker(t, Config{
		Hello: dur(10 * time.Minute), Update: dur(10 * time.Minute)})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); speaker.Run(ctx) }()
	defer func() { cancel(); <-done }()

	hello := func(seqno uint16) []byte {
		return EncodePacket([]RawTLV{EncodeHello(Hello{Seqno: seqno, Interval: 400})})
	}
	quietPasses(t, speaker)
	// The first Hello sets the neighbor's interval, which moves a deadline and
	// is allowed to wake the loop.
	speaker.handlePacket(neighbor, hello(1))
	settled := quietPasses(t, speaker)

	for i := range 50 {
		speaker.handlePacket(neighbor, hello(uint16(2+i)))
	}
	if got := quietPasses(t, speaker); got != settled {
		t.Errorf("fifty Hellos that refreshed a deadline already set cost %d reselections of the whole route table", got-settled)
	}

	// Receive is the other entry, and takes the same decision.
	for i := range 50 {
		speaker.Receive(neighbor.peer, buildPacket(netip.MustParseAddr("fe80::2"), multicastGroup, hello(uint16(60+i))))
	}
	if got := quietPasses(t, speaker); got != settled {
		t.Errorf("fifty Hellos through Receive cost %d reselections of the whole route table", got-settled)
	}

	// And the loop is not merely asleep for good: something it owes still
	// wakes it.
	speaker.Originate(netip.MustParsePrefix("fd00:4::/64"))
	if got := quietPasses(t, speaker); got == settled {
		t.Error("originating a prefix woke nothing, so this test would pass with the loop stopped")
	}
}

// wildcardRetraction is the AE 0 Update of RFC 8966 section 4.6.9, built by
// hand because EncodeUpdate has no AE 0 case: this node never sends one.
func wildcardRetraction() RawTLV {
	return RawTLV{Type: TLVUpdate, Body: []byte{AEWildcard, 0, 0, 0, 0x00, 0x64, 0, 0, 0xff, 0xff}}
}

// The memo that makes a repeated wildcard retraction free has to be forgotten
// the moment the neighbor advertises a finite metric again, or its next
// wildcard retraction is a no-op and the route it should have withdrawn stays
// selected for as long as the neighbor keeps sending them.
func TestRetractionAfterANewUpdateIsNotMemoized(t *testing.T) {
	speaker, neighbor, _ := captureSpeaker(t, Config{})
	makeNeighborReachable(neighbor)
	prefix := netip.MustParsePrefix("fd00:6::/64")
	announce := func(metric uint16) {
		speaker.handlePacket(neighbor, EncodePacket([]RawTLV{
			EncodeRouterID([8]byte{1}),
			EncodeUpdate(Update{AE: AEIPv6, Plen: prefix.Bits(), Prefix: prefix.Addr().AsSlice(),
				Interval: 6000, Seqno: 1, Metric: metric}),
		}))
	}
	selected := func() bool {
		speaker.mu.Lock()
		defer speaker.mu.Unlock()
		entry := speaker.routes.entries[routeKey{dest: prefix}]
		return entry != nil && entry.selected.neighbor != nil
	}
	announce(60)
	if !selected() {
		t.Fatal("the route was never selected, so this proves nothing")
	}
	speaker.handlePacket(neighbor, EncodePacket([]RawTLV{wildcardRetraction()}))
	if selected() {
		t.Fatal("the first wildcard retraction did not withdraw the route")
	}
	announce(60)
	if !selected() {
		t.Fatal("the route did not come back, so the second retraction has nothing to do")
	}
	speaker.handlePacket(neighbor, EncodePacket([]RawTLV{wildcardRetraction()}))
	if selected() {
		t.Error("the second wildcard retraction was skipped as already applied")
	}
}

// A neighbor that goes away takes its memo with it. The map is keyed by the
// neighbor's state pointer, so an entry left behind pins a retired one and
// everything it held for the life of the speaker.
func TestRetiredNeighborLeavesNoRetractionMemo(t *testing.T) {
	speaker, neighbor, _ := captureSpeaker(t, Config{})
	makeNeighborReachable(neighbor)
	speaker.handlePacket(neighbor, EncodePacket([]RawTLV{wildcardRetraction()}))
	speaker.mu.Lock()
	held := len(speaker.routes.retracted)
	speaker.mu.Unlock()
	if held != 1 {
		t.Fatalf("the retraction was recorded against %d neighbors, so this proves nothing", held)
	}
	speaker.mu.Lock()
	speaker.routes.expireNeighbor(neighbor, time.Now())
	left := len(speaker.routes.retracted)
	speaker.mu.Unlock()
	if left != 0 {
		t.Errorf("a retired neighbor left %d memo entries, which pin it forever", left)
	}
}

// The kept expiry minimum is rebuilt by the sweep, which is the one pass that
// reads every route. Without the clear it only ever moves earlier, so the
// first route to leave the table leaves a deadline permanently in the past and
// the run loop spins on it.
func TestExpiryMinimumIsRebuiltByTheSweep(t *testing.T) {
	speaker, neighbor, _ := captureSpeaker(t, Config{})
	makeNeighborReachable(neighbor)
	prefix := netip.MustParsePrefix("fd00:8::/64")
	speaker.handlePacket(neighbor, EncodePacket([]RawTLV{
		EncodeRouterID([8]byte{1}),
		EncodeUpdate(Update{AE: AEIPv6, Plen: prefix.Bits(), Prefix: prefix.Addr().AsSlice(),
			Interval: 100, Seqno: 1, Metric: 60}),
	}))
	speaker.mu.Lock()
	defer speaker.mu.Unlock()
	if speaker.routes.nextExpiry().IsZero() {
		t.Fatal("the route carried no expiry, so this proves nothing")
	}
	// Section 3.5.3 expires a route to infinity first and flushes it on the
	// next expiry, so two sweeps empty the table.
	at := time.Now().Add(time.Hour)
	speaker.routes.sweepExpired(at)
	at = at.Add(time.Hour)
	speaker.routes.sweepExpired(at)
	for _, entry := range speaker.routes.entries {
		if len(entry.routes) != 0 {
			t.Fatal("a route survived both sweeps, so the expiry is still real")
		}
	}
	if got := speaker.routes.nextExpiry(); !got.IsZero() && !got.After(at) {
		t.Errorf("a table with no routes left is due at %v, before the %v it was just swept at: "+
			"the run loop wakes immediately, finds nothing, and does it again", got, at)
	}
}

// The loop's own two timers are terms of the deadline, or it never sends a
// periodic Hello or a periodic dump again.
func TestLoopsOwnTimersAreTermsOfItsDeadline(t *testing.T) {
	speaker, _, _ := captureSpeaker(t, Config{})
	speaker.mu.Lock()
	defer speaker.mu.Unlock()
	now := time.Now()
	far := func() {
		speaker.nextHello, speaker.nextUpdate = now.Add(time.Hour), now.Add(time.Hour)
		speaker.nextStarveRetry, speaker.retryAt, speaker.nextRequestSweep = time.Time{}, time.Time{}, time.Time{}
	}
	for name, set := range map[string]func(){
		"hello":  func() { far(); speaker.nextHello = now.Add(time.Second) },
		"update": func() { far(); speaker.nextUpdate = now.Add(time.Second) },
		// Each of the kept deadlines stands for work nothing else wakes for: a
		// seqno request that has to be repeated, a pass that could not send
		// what it built, and a suppression window whose budget is held until
		// it is swept.
		"starvation retry":   func() { far(); speaker.nextStarveRetry = now.Add(time.Second) },
		"refused send retry": func() { far(); speaker.retryAt = now.Add(time.Second) },
		"request sweep":      func() { far(); speaker.nextRequestSweep = now.Add(time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			set()
			if got := speaker.deadlineLocked(); !got.Equal(now.Add(time.Second)) {
				t.Errorf("the deadline is %v, which does not carry the %s timer", got, name)
			}
		})
	}
}

// A dump a reload or an origination asked for is work the next pass owes, and
// nothing else records it.
func TestPendingDumpIsWorkTheNextPassOwes(t *testing.T) {
	speaker, _, _ := captureSpeaker(t, Config{})
	speaker.mu.Lock()
	defer speaker.mu.Unlock()
	speaker.updatePending = false
	clear(speaker.routes.dirty)
	speaker.routes.starved = nil
	if speaker.pendingWorkLocked() {
		t.Fatal("a speaker with nothing to do reports work, so this proves nothing")
	}
	for name, set := range map[string]func(){
		"a pending dump":      func() { speaker.updatePending = true },
		"a changed selection": func() { speaker.routes.dirty[routeKey{dest: netip.MustParsePrefix("fd00::/64")}] = struct{}{} },
		"a starved prefix":    func() { speaker.routes.starved = []starveRequest{{}} },
	} {
		t.Run(name, func(t *testing.T) {
			speaker.updatePending = false
			clear(speaker.routes.dirty)
			speaker.routes.starved = nil
			set()
			if !speaker.pendingWorkLocked() {
				t.Errorf("%s is not work, so it waits for whatever wakes the loop next", name)
			}
		})
	}
}

// A speaker whose loop has not run yet is asleep on no deadline at all, and
// every arriving packet has to wake it: the comparison below it is against a
// zero time, which nothing is before.
func TestPacketWakesALoopThatHasNotRunYet(t *testing.T) {
	speaker, neighbor, _ := captureSpeaker(t, Config{})
	speaker.mu.Lock()
	speaker.updatePending = false
	clear(speaker.routes.dirty)
	speaker.routes.starved = nil
	for _, n := range speaker.neighbors {
		n.sentHello = true
	}
	if !speaker.sleepUntil.IsZero() {
		t.Fatal("the loop already recorded a deadline, so this proves nothing")
	}
	speaker.mu.Unlock()
	select {
	case <-speaker.changed:
	default:
	}
	speaker.handlePacket(neighbor, EncodePacket([]RawTLV{EncodeHello(Hello{Seqno: 1, Interval: 400})}))
	if len(speaker.changed) == 0 {
		t.Error("the packet left the loop asleep on a deadline it has never set")
	}
}

// The saving has to reach the packet count, not only the wire: the suppressed
// id has to come out of the size the run is packed to, or the assembler splits
// as if it were still there and the packets stay as many as before.
func TestSuppressedRouterIDMakesRoomInThePacket(t *testing.T) {
	speaker, neighbor, packets := captureSpeaker(t, Config{}, Runtime{PacketSize: 96})
	makeNeighborReachable(neighbor)
	var run []RawTLV
	for i := range 4 {
		p := netip.MustParsePrefix(fmt.Sprintf("fd00:a%x::/64", i))
		run = append(run, EncodeRouterID([8]byte{1}), EncodeUpdate(Update{AE: AEIPv6, Plen: p.Bits(),
			Prefix: p.Addr().AsSlice(), Interval: 6000, Seqno: 1, Metric: 60}))
	}
	speaker.mu.Lock()
	send := speaker.emitLocked([]sendAction{{neighbor: neighbor, dest: neighbor.addr,
		priority: priorityDump, tlvs: run}})
	speaker.mu.Unlock()
	send()
	// Four bytes of header, twelve for the one id and twenty an Update, which
	// is ninety-six exactly. With the id charged four times it is two packets.
	out := packets.sent()
	if got := len(out); got != 1 {
		t.Errorf("four Updates sharing one id left as %d packets, the shape they have with the id repeated", got)
	}
	for _, raw := range out {
		if got := len(raw) - ipv6HeaderLen - udpHeaderLen; got > speaker.packetSize {
			t.Errorf("a packet came out %d bytes, past the %d configured", got, speaker.packetSize)
		}
	}
}

// updateActions drains the triggered queue and clears every neighbor's owed
// set before it builds, because the dump supersedes them. A dump that is then
// refused therefore took the record of the work with it, and the retry a
// refused pass schedules had nothing left to find: a peer that joined during a
// congested moment black-holed everything this node originates until the next
// periodic dump, which is an update interval away.
func TestRefusedDumpIsStillOwed(t *testing.T) {
	speaker, _, _ := captureSpeaker(t, Config{Hello: dur(time.Minute), Update: dur(time.Minute)})
	speaker.Originate(netip.MustParsePrefix("fd00:1::/64"))
	speaker.Originate(netip.MustParsePrefix("fd00:2::/64"))

	refuse := true
	stuck := addPeer(t, speaker, netstack.NewPeer("stuck",
		func(int) (netstack.BatchSealer, error) {
			if refuse {
				return nil, errors.New("no child sa")
			}
			return func(raw [][]byte, _ []byte, out [][]byte) ([][]byte, error) {
				return append(out[:0], raw...), nil
			}, nil
		},
		func([][]byte) error { return nil }, nil))
	stuck.addr = netip.MustParseAddr("fe80::3")
	makeNeighborReachable(stuck)

	now := time.Now()
	speaker.mu.Lock()
	speaker.retryAt = time.Time{}
	actions := speaker.updateActions(now)
	// What Run does the moment it has built the dump, on the grounds that the
	// dump carries everything the flag stood for.
	speaker.updatePending = false
	send := speaker.emitLocked(actions)
	speaker.mu.Unlock()
	send()

	speaker.mu.Lock()
	defer speaker.mu.Unlock()
	if len(stuck.owed) == 0 && !speaker.updatePending {
		t.Fatal("the refused dump left nothing owed, so the retry it scheduled builds nothing")
	}
	if speaker.retryAt.IsZero() {
		t.Fatal("the refused dump scheduled no retry")
	}
	// The retry the pass scheduled builds the dump again.
	refuse = false
	var retry []sendAction
	if speaker.updatePending {
		retry = speaker.updateActions(now)
	} else {
		retry = speaker.triggeredActions(now)
	}
	updates := 0
	for _, action := range retry {
		if action.neighbor != stuck {
			continue
		}
		for _, tlv := range action.tlvs {
			if tlv.Type == TLVUpdate {
				updates++
			}
		}
	}
	if updates < 2 {
		t.Errorf("the retry built %d Updates for the peer that refused, want the two it originates", updates)
	}
}

// The same amplification through the other rollback. A dump the transport
// refuses leaves that neighbor owing every key it carried, and the retry
// rebuilds those. Recording a speaker-wide pending dump alongside it makes
// pendingWorkLocked true for as long as that one peer stays stuck, so every
// packet from every other neighbor wakes a full sweep, and takes the
// updateActions branch, so each of those wakes rebuilds and resends the whole
// dump to the healthy neighbors as well.
func TestCongestedPeerDoesNotReopenTheWakeThroughARefusedDump(t *testing.T) {
	long := Config{Hello: dur(10 * time.Minute), Update: dur(10 * time.Minute)}
	speaker, healthy, packets := captureSpeaker(t, long)
	makeNeighborReachable(healthy)
	stuck := addPeer(t, speaker, refusingPeer("stuck"))
	stuck.addr = netip.MustParseAddr("fe80::3")
	makeNeighborReachable(stuck)
	speaker.Originate(netip.MustParsePrefix("fd00:16::/64"))

	// A dump the stuck peer refuses, in the order Run runs it: build, clear
	// the flag this branch was entered on, then emit. emitLocked runs the
	// rollback under the lock, so anything set afterward came from there.
	now := time.Now()
	speaker.mu.Lock()
	actions := speaker.updateActions(now)
	speaker.updatePending = false
	send := speaker.emitLocked(actions)
	speaker.mu.Unlock()
	send()
	if len(stuck.owed) == 0 {
		t.Fatal("the stuck peer owes nothing after refusing the dump, so this proves nothing")
	}

	// Stand in for a loop asleep on the deadline that pass settled, without
	// touching what the rollback left behind.
	speaker.handlePacket(healthy, EncodePacket([]RawTLV{EncodeHello(Hello{Seqno: 8, Interval: 400})}))
	speaker.mu.Lock()
	speaker.nextHello, speaker.nextUpdate = now.Add(time.Hour), now.Add(time.Hour)
	speaker.retryAt = time.Time{}
	clear(speaker.routes.dirty)
	speaker.routes.starved = nil
	speaker.sleepUntil = speaker.deadlineLocked()
	select {
	case <-speaker.changed:
	default:
	}
	speaker.mu.Unlock()

	before := len(packets.sent())
	for seqno := 9; seqno < 29; seqno++ {
		speaker.handlePacket(healthy, EncodePacket([]RawTLV{EncodeHello(Hello{Seqno: uint16(seqno), Interval: 400})}))
	}
	if len(speaker.changed) != 0 {
		t.Error("one peer that refused a dump made a refreshing Hello from another wake a full sweep")
	}
	if sent := len(packets.sent()) - before; sent != 0 {
		t.Errorf("twenty refreshing Hellos drew %d packets at the healthy neighbor, want none", sent)
	}

	// The dump is not forgotten: the neighbor still owes it, and a pass that
	// is not a periodic dump rebuilds it for that neighbor alone.
	speaker.mu.Lock()
	defer speaker.mu.Unlock()
	if speaker.updatePending {
		t.Error("a refused dump left a speaker-wide pending dump, which every neighbor pays for")
	}
	if actions := speaker.triggeredActions(now); len(actions) != 1 || actions[0].neighbor != stuck {
		t.Errorf("the retry built %d actions, want the one that owes the stuck peer its dump", len(actions))
	}
}

// The send retry at the shortest hello interval Validate accepts. A pass that
// could not send its Hello has until deadTimeout, three and a half intervals,
// before the remote withdraws every route through this node. The retry has to
// fit several attempts inside that.
func TestSendRetryFitsInsideTheDeadTimeout(t *testing.T) {
	const shortest = 10 * time.Millisecond
	speaker, _, _ := captureSpeaker(t, Config{Hello: dur(shortest), Update: dur(time.Minute)})
	now := time.Now()
	speaker.mu.Lock()
	defer speaker.mu.Unlock()
	speaker.retryAt = time.Time{}
	speaker.noteSendRetryLocked(now)

	dead := deadTimeout(shortest)
	delay := speaker.retryAt.Sub(now)
	if delay <= 0 {
		t.Fatal("a pass that could not send scheduled no retry")
	}
	if delay >= dead {
		t.Errorf("the retry is %v away and the remote declares this node dead at %v, so the first attempt is too late", delay, dead)
	}
	// Several attempts, not one that happens to land: the point of the retry
	// interval is that a lost Hello has more than one chance inside the window.
	if attempts := int(dead / delay); attempts < 4 {
		t.Errorf("the retry allows %d attempts before the remote gives up, want several", attempts)
	}
}

// rttExpiry follows ihuExpiry only on an IHU that carried a usable timestamp
// pair, so a neighbor that keeps sending IHUs without them advances one and
// not the other. Without a deadline term of its own the sweep that drops the
// stale measurement waits for whatever pass comes next, which at the hello
// interval Validate accepts is minutes, and the advertised rxcost keeps
// following a measurement that has already expired.
func TestStaleRTTHasADeadlineOfItsOwn(t *testing.T) {
	long := Config{Hello: dur(10 * time.Minute), Update: dur(10 * time.Minute)}
	speaker, neighbor, _ := captureSpeaker(t, long)
	makeNeighborReachable(neighbor)
	now := time.Now()
	speaker.mu.Lock()
	defer speaker.mu.Unlock()
	speaker.nextHello, speaker.nextUpdate = now.Add(time.Hour), now.Add(time.Hour)
	speaker.retryAt, speaker.nextStarveRetry, speaker.nextRequestSweep = time.Time{}, time.Time{}, time.Time{}

	// An IHU carried a sample, and later ones did not, so the RTT expires
	// before the IHU does.
	neighbor.haveRTT, neighbor.measuredRTT = true, 5*time.Millisecond
	neighbor.rttExpiry = now.Add(time.Minute)
	neighbor.haveReportedCost, neighbor.ihuExpiry = true, now.Add(time.Hour)
	neighbor.alive, neighbor.lastHelloTime, neighbor.helloInterval = true, now, time.Hour

	if got := speaker.deadlineLocked(); !got.Equal(neighbor.rttExpiry) {
		t.Errorf("the deadline is %v, want the RTT expiry at %v that nothing else carries", got, neighbor.rttExpiry)
	}
}

// edited applies edit to a copy of raw, a packet buildPacket wrote, and with seal computes its UDP checksum again over the edited bytes
func edited(raw []byte, seal bool, edit func([]byte)) []byte {
	raw = bytes.Clone(raw)
	edit(raw)
	if seal {
		src, dst := addresses(raw)
		udp := raw[ipv6HeaderLen:]
		udp[6], udp[7] = 0, 0
		binary.BigEndian.PutUint16(udp[6:8], udpChecksum(src, dst, udp))
	}
	return raw
}

// a packet to the Babel port from a link-local address to the group or to the speaker is the speaker's, RFC 8966 section 4
// one that fails to parse is consumed and read by no neighbor, rather than handed back to reach the host
// one from or to any other address is handed back as it arrived
func TestMalformedPacketToTheSpeakerIsConsumed(t *testing.T) {
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(io.Discard, nil)))
	speaker, neighbor, _ := captureSpeaker(t, Config{})
	hello := EncodePacket([]RawTLV{EncodeHello(Hello{Seqno: 1, Interval: 100})})
	header := func(magic, version byte) []byte {
		payload := bytes.Clone(hello)
		payload[0], payload[1] = magic, version
		return payload
	}
	from, mesh := neighbor.addr, netip.MustParseAddr("2001:db8::1")
	toGroup := buildPacket(from, multicastGroup, hello)
	badChecksum := func(p []byte) { p[46] ^= 0xff }
	for _, test := range []struct {
		name     string
		raw      []byte
		consumed bool
	}{
		{"wrong source port", edited(toGroup, true, func(p []byte) { binary.BigEndian.PutUint16(p[40:42], Port+1) }), true},
		{"bad checksum", edited(toGroup, false, badChecksum), true},
		{"no checksum", edited(toGroup, false, func(p []byte) { p[46], p[47] = 0, 0 }), true},
		{"IPv6 length past the packet", edited(toGroup, false, func(p []byte) { p[5]++ }), true},
		{"UDP length short of the packet", edited(toGroup, true, func(p []byte) { p[45]-- }), true},
		{"magic 41", buildPacket(from, multicastGroup, header(41, Version)), true},
		{"version 3", buildPacket(from, multicastGroup, header(Magic, 3)), true},
		{"bad checksum to the speaker", edited(buildPacket(from, speaker.linkLocal, hello), false, badChecksum), true},
		{"bad checksum from a mesh address", edited(buildPacket(mesh, multicastGroup, hello), false, badChecksum), false},
		{"bad checksum to another link-local address", edited(buildPacket(from, netip.MustParseAddr("fe80::9"), hello), false, badChecksum), false},
		{"bad checksum to a mesh address", edited(buildPacket(from, mesh, hello), false, badChecksum), false},
		{"well formed from a mesh address", buildPacket(mesh, multicastGroup, hello), false},
		{"wrong destination port", edited(toGroup, true, func(p []byte) { binary.BigEndian.PutUint16(p[42:44], Port+1) }), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			sent := bytes.Clone(test.raw)
			if consumed := speaker.Receive(neighbor.peer, test.raw); consumed != test.consumed || !bytes.Equal(test.raw, sent) {
				t.Fatalf("Receive took the packet %v, want %v, and it reads %x where %x was sent", consumed, test.consumed, test.raw, sent)
			}
			if !neighbor.lastHelloTime.IsZero() {
				t.Fatal("the neighbor read the Hello of a packet the speaker could not parse or does not take")
			}
		})
	}
	if !speaker.Receive(neighbor.peer, toGroup) || neighbor.lastHelloTime.IsZero() {
		t.Fatal("the well formed packet was not read, so the cases above prove nothing")
	}
}
