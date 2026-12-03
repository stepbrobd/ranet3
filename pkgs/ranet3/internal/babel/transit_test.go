// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// meshFabric wires several speakers over in-memory relays, one per link.
// Neighbors start reachable, and flush and inject deliver every packet they
// cause before they return, so a test drives the protocol one exchange at a
// time instead of waiting for timers.
type meshFabric struct {
	t        *testing.T
	speakers map[string]*Speaker
	meshes   map[string]*netstack.Mesh
	handles  map[string]*PeerHandle
	sentMu   sync.Mutex
	sent     map[string][]RawTLV
	// links in the order they were made, each direction apart, so a pass over them is the same in every run
	links []*fabricLink
	// routes is the cap.route capability every node in the fabric runs
	routes Routes
	// noTransit is cap.transit off on every node, a fabric of leaves
	noTransit bool
}

// fabricLink is one direction of a link
type fabricLink struct {
	// peer holds the packets its sender handed over until deliver takes them
	peer *testPeer
	// receive hands one packet to the far end
	receive func(raw []byte)
}

// newMeshFabric builds the topology described by links of the form "a-b".
func newMeshFabric(t *testing.T, cfg Config, links ...string) *meshFabric {
	return newRoutedFabric(t, cfg, Routes{}, false, links...)
}

// newRoutedFabric is newMeshFabric for a topology whose nodes carry a cap.route
// of their own, each relaying the others' prefixes unless noTransit is set
func newRoutedFabric(t *testing.T, cfg Config, routes Routes, noTransit bool, links ...string) *meshFabric {
	t.Helper()
	f := &meshFabric{
		t:         t,
		routes:    routes,
		noTransit: noTransit,
		speakers:  make(map[string]*Speaker),
		meshes:    make(map[string]*netstack.Mesh),
		handles:   make(map[string]*PeerHandle),
		sent:      make(map[string][]RawTLV),
	}
	for _, link := range links {
		ends := strings.Split(link, "-")
		if len(ends) != 2 {
			t.Fatalf("malformed link %q", link)
		}
		f.connect(cfg, ends[0], ends[1])
	}
	return f
}

func (f *meshFabric) node(cfg Config, name string) *Speaker {
	if s, ok := f.speakers[name]; ok {
		return s
	}
	// A router-id derived from the name keeps failures readable and keeps the
	// origin of a route distinguishable from its relay.
	var id [8]byte
	copy(id[:], name)
	mesh := &netstack.Mesh{Routes: netstack.NewRouteTable()}
	s, err := New(cfg, f.routes, Runtime{RouterID: id, NoTransit: f.noTransit}, mesh)
	if err != nil {
		f.t.Fatal(err)
	}
	f.speakers[name], f.meshes[name] = s, mesh
	return s
}

func (f *meshFabric) connect(cfg Config, x, y string) {
	speakerX, speakerY := f.node(cfg, x), f.node(cfg, y)
	var xToY, yToX *fabricLink
	link := func(from, to string, speaker *Speaker, back **fabricLink, mesh *netstack.Mesh) *fabricLink {
		l := &fabricLink{}
		l.peer = newHeldPeer(f.t, to, func(raw []byte) { f.record(from, to, raw) })
		l.receive = func(raw []byte) {
			if !speaker.Receive((*back).peer.Peer, raw) {
				mesh.DeliverInbound(raw, (*back).peer.MTU())
			}
		}
		return l
	}
	xToY = link(x, y, speakerY, &yToX, f.meshes[y])
	yToX = link(y, x, speakerX, &xToY, f.meshes[x])
	f.links = append(f.links, xToY, yToX)
	f.handles[x+"-"+y] = speakerX.AddPeer(xToY.peer.Peer, identity.Identity{})
	f.handles[y+"-"+x] = speakerY.AddPeer(yToX.peer.Peer, identity.Identity{})
	makeNeighborReachable(f.neighbor(x, y))
	makeNeighborReachable(f.neighbor(y, x))
}

// settle returns once every link has handed over what was reserved on it before the call
func (f *meshFabric) settle() {
	f.t.Helper()
	for _, l := range f.links {
		l.peer.settle(f.t)
	}
}

// record, reset and tlvs take sentMu because every link's sender records from
// its own goroutine while the test body reads.
func (f *meshFabric) record(from, to string, raw []byte) {
	tlvs, err := DecodePacket(raw[ipv6HeaderLen+udpHeaderLen:])
	if err != nil {
		f.t.Errorf("%s sent %s an undecodable packet: %v", from, to, err)
		return
	}
	f.sentMu.Lock()
	defer f.sentMu.Unlock()
	f.sent[from+">"+to] = append(f.sent[from+">"+to], tlvs...)
}

func (f *meshFabric) neighbor(node, peer string) *neighborState {
	f.t.Helper()
	n := f.speakers[node].neighbors[peer]
	if n == nil {
		f.t.Fatalf("%s has no neighbor %s", node, peer)
	}
	return n
}

// cost sets the rxcost node reports for peer, which is the link cost peer's
// routes through node are computed with.
func (f *meshFabric) cost(node, peer string, cost uint16) {
	f.neighbor(node, peer).reportedCost = cost
}

// flush sends a full update dump from each named node, in order. Everything a
// dump causes is delivered before the next node sends, so one call carries a
// change as far as the named nodes reach.
func (f *meshFabric) flush(nodes ...string) {
	for _, node := range nodes {
		f.speakers[node].flushUpdates()
		f.deliver()
	}
}

// trigger sends from each named node, in order, what a pass of the run loop that makes no periodic dump sends: the triggered updates its neighbors are owed and are due
func (f *meshFabric) trigger(nodes ...string) {
	for _, node := range nodes {
		f.speakers[node].sendTriggered(time.Now())
		f.deliver()
	}
}

// sendTriggered builds and sends at now the triggered updates the neighbors are owed and are due, as a pass of the run loop that makes no periodic dump does
func (s *Speaker) sendTriggered(now time.Time) {
	s.mu.Lock()
	send := s.emitLocked(s.triggeredActions(now))
	s.mu.Unlock()
	send()
}

func (f *meshFabric) deliver() {
	f.t.Helper()
	for {
		f.settle()
		type heldPacket struct {
			link *fabricLink
			raw  []byte
		}
		// every held packet is taken before any is delivered, so a reply never goes out from inside the delivery that caused it
		var due []heldPacket
		for _, l := range f.links {
			for raw := l.peer.take(); raw != nil; raw = l.peer.take() {
				due = append(due, heldPacket{l, raw})
			}
		}
		if len(due) == 0 {
			return
		}
		for _, packet := range due {
			packet.link.receive(packet.raw)
		}
	}
}

func (f *meshFabric) reset() {
	f.settle()
	f.sentMu.Lock()
	defer f.sentMu.Unlock()
	clear(f.sent)
}

func (f *meshFabric) tlvs(from, to string) []RawTLV {
	f.settle()
	f.sentMu.Lock()
	defer f.sentMu.Unlock()
	return slices.Clone(f.sent[from+">"+to])
}

// inject hands node a packet as if peer had sent it, which is how a test
// reaches a neighbor that split horizon would otherwise keep quiet.
func (f *meshFabric) inject(node, peer string, tlvs ...RawTLV) {
	f.speakers[node].handlePacket(f.neighbor(node, peer), EncodePacket(tlvs))
	f.deliver()
}

// down drops both ends of a link, as a peer whose ESP session is gone does.
func (f *meshFabric) down(link string) {
	ends := strings.Split(link, "-")
	f.handles[link].Close()
	f.handles[ends[1]+"-"+ends[0]].Close()
}

// selected reports the route node has chosen for key, if any.
func (f *meshFabric) selected(node string, key routeKey) routeSelection {
	if entry := f.speakers[node].routes.entries[key]; entry != nil {
		return entry.selected
	}
	return routeSelection{}
}

func (f *meshFabric) nextHop(node string, key routeKey) string {
	if sel := f.selected(node, key); sel.neighbor != nil {
		return sel.neighbor.peer.ID
	}
	return ""
}

// forwards resolves an address through the node's forwarding table the way a
// routed packet does, so a prefix held unreachable and a prefix missing
// altogether can be told apart: the second falls through to a covering route.
func (f *meshFabric) forwards(node string, address netip.Addr) string {
	peer, verdict, _ := f.meshes[node].Routes.Resolve(netip.Addr{}, address)
	if verdict != netstack.RoutePeer {
		return ""
	}
	return peer.ID
}

func routerID(name string) [8]byte {
	var id [8]byte
	copy(id[:], name)
	return id
}

// updatesFor returns every Update TLV for one prefix, oldest first.
func updatesFor(t *testing.T, tlvs []RawTLV, dest netip.Prefix) []Update {
	t.Helper()
	var out []Update
	for _, tlv := range tlvs {
		if tlv.Type != TLVUpdate {
			continue
		}
		// Nothing here compresses prefixes, so each Update decodes alone.
		update, err := (&PrefixDecoder{}).Decode(tlv.Body)
		if err != nil {
			t.Fatalf("undecodable Update: %v", err)
		}
		addr, ok := netip.AddrFromSlice(update.Prefix)
		if !ok || netip.PrefixFrom(addr.Unmap(), update.Plen).Masked() != dest {
			continue
		}
		out = append(out, update)
	}
	return out
}

func seqnoRequestsFor(t *testing.T, tlvs []RawTLV, dest netip.Prefix) []SeqnoRequest {
	t.Helper()
	var out []SeqnoRequest
	for _, tlv := range tlvs {
		if tlv.Type != TLVSeqnoRequest {
			continue
		}
		request, err := DecodeSeqnoRequest(tlv.Body)
		if err != nil {
			t.Fatalf("undecodable Seqno Request: %v", err)
		}
		if request.Prefix == dest {
			out = append(out, request)
		}
	}
	return out
}

// A relayed route is only loop free because of the feasibility condition: a
// chain converges on transit through the middle node, and when the origin goes
// away the two survivors must not select each other.
func TestThreeNodeChainRedistributesAndCannotLoop(t *testing.T) {
	fabric := newMeshFabric(t, Config{}, "a-b", "b-c")
	dest := netip.MustParsePrefix("fd00:c::/64")
	key := routeKey{dest: dest}
	fabric.speakers["c"].Originate(dest)
	fabric.flush("c", "b", "a")

	if got := fabric.nextHop("b", key); got != "c" {
		t.Fatalf("b reaches the origin via %q, want \"c\"", got)
	}
	if got := fabric.nextHop("a", key); got != "b" {
		t.Fatalf("a did not learn the relayed route, next hop %q", got)
	}
	if got := fabric.selected("a", key); got.cost != 64 || got.routerID != routerID("c") {
		t.Fatalf("relayed route = cost %d from router %v, want 64 from c", got.cost, got.routerID)
	}
	if peer, verdict, _ := fabric.meshes["a"].Routes.Resolve(netip.MustParseAddr("2001:db8::1"), dest.Addr()); verdict != netstack.RoutePeer || peer.ID != "b" {
		t.Fatal("the relayed route was not published to the forwarding table")
	}
	// Split horizon keeps a from offering the route back to the node it came
	// from, so b hears nothing about the prefix from a.
	if got := updatesFor(t, fabric.tlvs("a", "b"), dest); len(got) != 0 {
		t.Fatalf("a advertised %d updates for its next hop's own prefix", len(got))
	}

	fabric.down("b-c")
	fabric.flush("b", "a")
	if got := fabric.nextHop("b", key); got != "" {
		t.Fatalf("b picked up a route via %q after losing the origin", got)
	}
	if got := fabric.nextHop("a", key); got != "" {
		t.Fatalf("a kept a route via %q after the origin went away", got)
	}

	// The omission above is an optimization rather than the safety property. Hand b
	// the advertisement a would have made and it must still refuse it: a's
	// metric is not better than the distance b has already advertised.
	fabric.inject("b", "a",
		EncodeRouterID(routerID("c")),
		EncodeUpdate(Update{AE: AEIPv6, Plen: dest.Bits(), Prefix: dest.Addr().AsSlice(),
			Interval: 6000, Seqno: 1, Metric: 64}))
	if got := fabric.nextHop("b", key); got != "" {
		t.Fatalf("b selected an unfeasible route via %q, closing a loop", got)
	}
}

// A withdrawal must reach the far side of a relay as an explicit retraction
// rather than as silence, which would leave the prefix installed until it aged
// out several update intervals later.
func TestRetractionPropagatesThroughTransit(t *testing.T) {
	fabric := newMeshFabric(t, Config{}, "a-b", "b-c")
	dest := netip.MustParsePrefix("fd00:c::/64")
	key := routeKey{dest: dest}
	fabric.speakers["c"].Originate(dest)
	fabric.flush("c", "b", "a")
	if fabric.nextHop("a", key) != "b" {
		t.Fatal("a never learned the relayed route")
	}
	fabric.reset()

	fabric.down("b-c")
	fabric.flush("b")
	updates := updatesFor(t, fabric.tlvs("b", "a"), dest)
	if len(updates) != 1 || updates[0].Metric != MetricInfinity {
		t.Fatalf("b sent %v for a prefix it lost, want a single retraction", updates)
	}
	if peer, verdict, _ := fabric.meshes["a"].Routes.Resolve(netip.MustParseAddr("2001:db8::1"), dest.Addr()); verdict == netstack.RoutePeer {
		t.Fatalf("a kept forwarding to %q after the retraction", peer.ID)
	}

	// The prefix has been withdrawn from a, so there is nothing left to
	// retract and a second dump must stay quiet.
	fabric.reset()
	fabric.flush("b")
	if got := updatesFor(t, fabric.tlvs("b", "a"), dest); len(got) != 0 {
		t.Fatalf("b repeated %d retractions for a prefix a has already dropped", len(got))
	}
}

// A seqno request that the relay cannot satisfy has to reach the origin, and a
// repeat of it must not.
func TestSeqnoRequestIsForwardedOnceTowardOrigin(t *testing.T) {
	fabric := newMeshFabric(t, Config{}, "a-b", "b-c")
	dest := netip.MustParsePrefix("fd00:c::/64")
	key := routeKey{dest: dest}
	fabric.speakers["c"].Originate(dest)
	fabric.flush("c", "b", "a")
	fabric.reset()

	// Ask for a sequence number far ahead of the origin's, so neither the
	// relay nor the reply can satisfy the repeat either.
	request := EncodeSeqnoRequest(SeqnoRequest{AE: AEIPv6, Prefix: dest, Seqno: 5, HopCount: 64, RouterID: routerID("c")})
	fabric.inject("b", "a", request)
	fabric.trigger("c")

	forwarded := seqnoRequestsFor(t, fabric.tlvs("b", "c"), dest)
	if len(forwarded) != 1 {
		t.Fatalf("relay forwarded %d requests, want 1", len(forwarded))
	}
	if forwarded[0].HopCount != 63 || forwarded[0].RouterID != routerID("c") || forwarded[0].Seqno != 5 {
		t.Fatalf("forwarded request = %+v", forwarded[0])
	}
	if got := fabric.speakers["c"].originSeqno; got != 2 {
		t.Fatalf("origin sequence number = %d, want a single increment to 2", got)
	}
	if got := fabric.selected("b", key).seqno; got != 2 {
		t.Fatalf("relay route sequence number = %d, want the answered 2", got)
	}

	fabric.reset()
	fabric.inject("b", "a", request)
	if got := seqnoRequestsFor(t, fabric.tlvs("b", "c"), dest); len(got) != 0 {
		t.Fatalf("relay forwarded %d duplicate requests", len(got))
	}

	// The same request past the window is a repeat of its asker's, and goes on
	// although the relay still keeps the entry for the seqno that answers it.
	relay := fabric.speakers["b"]
	index := sourceKey{route: key, routerID: routerID("c")}
	relay.mu.Lock()
	pending, kept := relay.pendingSeqno[index]
	pending.sentAt = pending.sentAt.Add(-seqnoRequestSuppress - 100*time.Millisecond)
	relay.pendingSeqno[index] = pending
	relay.mu.Unlock()
	if !kept {
		t.Fatal("the relay keeps no entry for the forwarded request, so this proves nothing")
	}
	fabric.reset()
	fabric.inject("b", "a", request)
	if got := seqnoRequestsFor(t, fabric.tlvs("b", "c"), dest); len(got) != 1 {
		t.Errorf("past the window, with the entry still kept, the relay forwarded %d requests, want 1", len(got))
	}
}

// relay b forwarded a's request for seqno 5 past the window, and its own request for a lower seqno, past its own distance, leaves the forward's asker, seqno and time in b's entry as they are and is held beside them
// a's repeat for 5 is judged against the forward, past the window, and goes on, as it does with no request of b's own in between
func TestOwnLowerRequestLeavesTheForwardedAskersRepeatToGoOn(t *testing.T) {
	for _, own := range []bool{false, true} {
		t.Run(fmt.Sprintf("own request %v", own), func(t *testing.T) {
			fabric := newMeshFabric(t, Config{}, "a-b", "b-c")
			dest := netip.MustParsePrefix("fd00:c::/64")
			key := routeKey{dest: dest}
			fabric.speakers["c"].Originate(dest)
			fabric.flush("c", "b", "a")
			fabric.reset()
			request := EncodeSeqnoRequest(SeqnoRequest{AE: AEIPv6, Prefix: dest, Seqno: 5, HopCount: 64, RouterID: routerID("c")})
			fabric.inject("b", "a", request)
			if got := seqnoRequestsFor(t, fabric.tlvs("b", "c"), dest); len(got) != 1 {
				t.Fatalf("relay forwarded %d requests, want 1", len(got))
			}
			relay := fabric.speakers["b"]
			index := sourceKey{route: key, routerID: routerID("c")}
			relay.mu.Lock()
			pending, kept := relay.pendingSeqno[index]
			pending.sentAt = pending.sentAt.Add(-seqnoRequestSuppress - 500*time.Millisecond)
			relay.pendingSeqno[index] = pending
			ownSeqno := relay.routes.requestSeqno(key, advertisement{routerID: routerID("c")})
			if own {
				relay.seqnoRequestTo(fabric.neighbor("b", "c"), key, routerID("c"), ownSeqno, time.Now())
			}
			entry := relay.pendingSeqno[index]
			relay.mu.Unlock()
			if !kept || ownSeqno >= 5 {
				t.Fatalf("kept %v, own seqno %d, so this proves nothing", kept, ownSeqno)
			}
			fabric.reset()
			fabric.inject("b", "a", request)
			if got := seqnoRequestsFor(t, fabric.tlvs("b", "c"), dest); len(got) != 1 {
				t.Errorf("a's repeat for seqno 5, 2.5 s after b forwarded its first, was forwarded %d times, want 1 (b's own request for %d sent just before: %v, entry %+v)",
					len(got), ownSeqno, own, entry)
			}
		})
	}
}

// the answer to a forwarded request comes back one paced hop at a time, so it can reach the relay past the window that suppresses a repeat
// the relay still sends it on as a triggered update, RFC 8966 section 3.8.1.2
func TestLateAnswerToAForwardedRequestIsRelayed(t *testing.T) {
	fabric := newMeshFabric(t, Config{}, "a-b", "b-c")
	dest := netip.MustParsePrefix("fd00:c:1::/64")
	key := routeKey{dest: dest}
	fabric.speakers["c"].Originate(dest)
	fabric.flush("c", "b", "a")
	_, seqno := fabric.speakers["c"].Origin()
	fabric.inject("b", "a", EncodeSeqnoRequest(SeqnoRequest{AE: AEIPv6, Prefix: dest, Seqno: seqno + 1, HopCount: 64, RouterID: routerID("c")}))
	relay := fabric.speakers["b"]
	relay.mu.Lock()
	pending, ok := relay.pendingSeqno[sourceKey{route: key, routerID: routerID("c")}]
	if ok {
		pending.sentAt = pending.sentAt.Add(-seqnoRequestSuppress - 100*time.Millisecond)
		relay.pendingSeqno[sourceKey{route: key, routerID: routerID("c")}] = pending
	}
	relay.mu.Unlock()
	if !ok {
		t.Fatal("b forwarded nothing, so this proves nothing")
	}
	fabric.reset()
	fabric.trigger("c", "b")
	if got := updatesFor(t, fabric.tlvs("b", "a"), dest); len(got) != 1 || got[0].Seqno != seqno+1 {
		t.Errorf("past the suppression window b sent a %+v for %s, want the answer at seqno %d", got, dest, seqno+1)
	}
}

// An unfeasible update for the selected route must produce a request for a
// sequence number that would make it usable again, or the route stays
// unselectable until it expires.
func TestUnfeasibleUpdateAsksOriginForNewSeqno(t *testing.T) {
	fabric := newMeshFabric(t, Config{}, "a-b", "a-c", "b-c")
	dest := netip.MustParsePrefix("fd00:c::/64")
	key := routeKey{dest: dest}
	// a's own link to the origin is expensive, so the relayed route through b
	// is both better and feasible when it arrives.
	fabric.cost("a", "c", 1000)
	fabric.speakers["c"].Originate(dest)
	fabric.flush("c", "b", "a")
	if got := fabric.nextHop("a", key); got != "b" {
		t.Fatalf("a reaches the origin via %q, want the cheaper relay \"b\"", got)
	}
	fabric.reset()

	// The relay's route worsens past the distance a has already advertised,
	// so a must drop it rather than keep forwarding along it.
	fabric.inject("a", "b",
		EncodeRouterID(routerID("c")),
		EncodeUpdate(Update{AE: AEIPv6, Plen: dest.Bits(), Prefix: dest.Addr().AsSlice(),
			Interval: 6000, Seqno: 1, Metric: 900}))
	if got := fabric.nextHop("a", key); got == "b" {
		t.Fatal("a kept an unfeasible route selected")
	}
	requests := seqnoRequestsFor(t, fabric.tlvs("a", "b"), dest)
	if len(requests) != 1 {
		t.Fatalf("a sent %d seqno requests after losing its feasible routes, want 1", len(requests))
	}
	if requests[0].RouterID != routerID("c") || !seqnoGT(requests[0].Seqno, 1) {
		t.Fatalf("starvation request = %+v, want a newer seqno for the origin", requests[0])
	}
}

// An exit announces `route ::/0 from <its prefix>`: the source prefix has to
// survive origination, the wire, and selection at the far end.
func TestSourceSpecificOriginationAndSelection(t *testing.T) {
	for _, test := range []struct {
		name   string
		dest   string
		source string
		lookup string
		match  string
		miss   string
	}{
		{"ipv6 default from an exit prefix", "::/0", "3fff:a::/36", "2001:4860::1", "3fff:a:1::7", "2001:db8::7"},
		{"ipv4 default from an announced prefix", "0.0.0.0/0", "203.0.113.0/24", "192.0.2.1", "203.0.113.7", "198.51.100.7"},
	} {
		t.Run(test.name, func(t *testing.T) {
			fabric := newMeshFabric(t, Config{}, "a-b")
			dest, source := netip.MustParsePrefix(test.dest), netip.MustParsePrefix(test.source)
			fabric.speakers["a"].OriginateFrom(dest, source)
			fabric.flush("a")

			updates := updatesFor(t, fabric.tlvs("a", "b"), dest)
			if len(updates) != 1 {
				t.Fatalf("origination sent %d updates for %s, want 1", len(updates), dest)
			}
			if updates[0].SourcePrefix != source || updates[0].Metric != 0 {
				t.Fatalf("update = %s from %s metric %d", dest, updates[0].SourcePrefix, updates[0].Metric)
			}

			key := routeKey{source: source, dest: dest}
			if got := fabric.nextHop("b", key); got != "a" {
				t.Fatalf("the source-specific route was selected via %q, want \"a\"", got)
			}
			routes := fabric.meshes["b"].Routes
			if peer, verdict, _ := routes.Resolve(netip.MustParseAddr(test.match), netip.MustParseAddr(test.lookup)); verdict != netstack.RoutePeer || peer.ID != "a" {
				t.Fatal("a source inside the announced prefix does not resolve")
			}
			if _, verdict, _ := routes.Resolve(netip.MustParseAddr(test.miss), netip.MustParseAddr(test.lookup)); verdict == netstack.RoutePeer {
				t.Fatal("a source outside the announced prefix resolved anyway")
			}

			// A source-specific route is an independent entry: retracting it
			// must not need the ordinary route to the same destination.
			fabric.down("a-b")
			if _, verdict, _ := routes.Resolve(netip.MustParseAddr(test.match), netip.MustParseAddr(test.lookup)); verdict == netstack.RoutePeer {
				t.Fatal("the source-specific route outlived its peer")
			}
		})
	}
}

// Requests carry a source prefix too, so an exit's default route can be asked
// for by name rather than answered with the ordinary route's state.
func TestRequestsCarrySourcePrefix(t *testing.T) {
	fabric := newMeshFabric(t, Config{}, "a-b")
	dest, source := netip.MustParsePrefix("::/0"), netip.MustParsePrefix("3fff:a::/36")
	fabric.speakers["a"].OriginateFrom(dest, source)
	fabric.reset()

	fabric.inject("a", "b", EncodeRouteRequest(RouteRequest{AE: AEIPv6, Prefix: dest, SourcePrefix: source}))
	updates := updatesFor(t, fabric.tlvs("a", "b"), dest)
	if len(updates) != 1 || updates[0].SourcePrefix != source || updates[0].Metric != 0 {
		t.Fatalf("source-specific route request answered with %v", updates)
	}

	// The ordinary route to the same destination is a different entry, and
	// this node does not have it.
	fabric.reset()
	fabric.inject("a", "b", EncodeRouteRequest(RouteRequest{AE: AEIPv6, Prefix: dest}))
	updates = updatesFor(t, fabric.tlvs("a", "b"), dest)
	if len(updates) != 1 || updates[0].SourcePrefix.IsValid() || updates[0].Metric != MetricInfinity {
		t.Fatalf("ordinary route request answered with %v, want a retraction", updates)
	}
}

// Seqno requests reach the origin only if every hop can be trusted to stop
// forwarding them, so the hop count has to run out.
func TestSeqnoRequestStopsAtHopCount(t *testing.T) {
	fabric := newMeshFabric(t, Config{}, "a-b", "b-c")
	dest := netip.MustParsePrefix("fd00:c::/64")
	fabric.speakers["c"].Originate(dest)
	fabric.flush("c", "b", "a")
	fabric.reset()

	for _, hops := range []uint8{0, 1} {
		fabric.inject("b", "a", EncodeSeqnoRequest(SeqnoRequest{
			AE: AEIPv6, Prefix: dest, Seqno: 5, HopCount: hops, RouterID: routerID("c"),
		}))
		if got := seqnoRequestsFor(t, fabric.tlvs("b", "c"), dest); len(got) != 0 {
			t.Fatalf("a request with hop count %d was forwarded", hops)
		}
		if got := fabric.speakers["c"].originSeqno; got != 1 {
			t.Fatalf("origin sequence number = %d, want it untouched", got)
		}
	}
}

// RFC 8966 section 4.1.3: "A router-id MUST NOT consist of either all binary
// zeroes (0000000000000000 hexadecimal) or all binary ones (FFFFFFFFFFFFFFFF
// hexadecimal)." A seqno request naming one is answered as any other, from a
// selected route under another router-id, and never forwarded, since the
// forwarded request would carry it.
func TestSeqnoRequestUnderAnInvalidRouterIDIsAnsweredButNeverForwarded(t *testing.T) {
	for _, test := range []struct {
		name      string
		id        [8]byte
		forwarded int
	}{
		{"the origin's", routerID("c"), 1},
		{"all zeroes", [8]byte{}, 0},
		{"all ones", [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			fabric := newMeshFabric(t, Config{}, "a-b", "b-c")
			dest := netip.MustParsePrefix("fd00:c::/64")
			key := routeKey{dest: dest}
			fabric.cost("b", "c", 1000)
			fabric.speakers["a"].Originate(dest)
			fabric.speakers["c"].Originate(dest)
			fabric.flush("a", "c", "b")
			if got := fabric.nextHop("b", key); got != "a" {
				t.Fatalf("b reaches dest via %q, want a", got)
			}
			request := EncodeSeqnoRequest(SeqnoRequest{AE: AEIPv6, Prefix: dest, Seqno: 5, HopCount: 64, RouterID: test.id})

			// split horizon keeps b from answering a, so the request can only go on to c
			fabric.reset()
			fabric.inject("b", "a", request)
			if got := seqnoRequestsFor(t, fabric.tlvs("b", "c"), dest); len(got) != test.forwarded {
				t.Errorf("b forwarded %d requests under router-id %x to c, want %d", len(got), test.id, test.forwarded)
			}

			fabric.reset()
			fabric.inject("b", "c", request)
			if updates := updatesFor(t, fabric.tlvs("b", "c"), dest); len(updates) != 1 || updates[0].Metric == MetricInfinity {
				t.Errorf("b answered c's request under router-id %x with %v, want one finite update", test.id, updates)
			}
		})
	}
}

// RFC 8966 section 3.8.1.2 has a node with no feasible route but the
// requester's forward a seqno request to an unfeasible route's next hop, and a
// request naming a router-id of all zeroes or all ones goes there no more than
// to a feasible one's.
func TestSeqnoRequestUnderAnInvalidRouterIDIsNotForwardedToAnUnfeasibleRoute(t *testing.T) {
	for _, test := range []struct {
		name      string
		id        [8]byte
		forwarded int
	}{
		{"the origin's", routerID("o"), 1},
		{"all zeroes", [8]byte{}, 0},
		{"all ones", [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			fabric := newMeshFabric(t, Config{}, "a-b", "b-c")
			dest := netip.MustParsePrefix("fd00:c::/64")
			key := routeKey{dest: dest}
			offer := func(peer string, metric uint16) {
				fabric.inject("b", peer,
					EncodeRouterID(routerID("o")),
					EncodeUpdate(Update{AE: AEIPv6, Plen: dest.Bits(), Prefix: dest.Addr().AsSlice(),
						Interval: 6000, Seqno: 1, Metric: metric}))
			}
			// b selects through a and advertises it, c's route arrives below that
			// distance and is kept, then rises past it and stays as an unfeasible one
			offer("a", 10)
			fabric.flush("b")
			offer("c", 20)
			offer("c", 900)
			b := fabric.speakers["b"]
			viaC := b.routes.entries[key].routes[fabric.neighbor("b", "c")]
			if got := fabric.nextHop("b", key); got != "a" || viaC == nil || b.routes.feasible(key, viaC.advertised(), "c") {
				t.Fatalf("b selects via %q and holds %v via c, want a selected and an unfeasible route via c, so this proves nothing", got, viaC)
			}

			fabric.reset()
			fabric.inject("b", "a", EncodeSeqnoRequest(SeqnoRequest{AE: AEIPv6, Prefix: dest, Seqno: 5, HopCount: 64, RouterID: test.id}))
			if got := seqnoRequestsFor(t, fabric.tlvs("b", "c"), dest); len(got) != test.forwarded {
				t.Errorf("b forwarded %d requests under router-id %x to c, want %d", len(got), test.id, test.forwarded)
			}
		})
	}
}

func TestSourceTableGarbageCollection(t *testing.T) {
	rt := newRouteTable(func(routeKey, routeSelection) {})
	key := routeKey{dest: netip.MustParsePrefix("10.0.0.0/24")}
	adv := advertisement{routerID: [8]byte{1}, seqno: 1, metric: 10}
	now := time.Now()
	rt.observe(key, adv, "peer", now)

	rt.sweepSources(now.Add(sourceGCTime - time.Second))
	if len(rt.sources) != 1 {
		t.Fatal("a feasibility distance was dropped before its timer expired")
	}
	// The feasibility distance expires even while a selected route refers
	// to it. That route must still reserve its source share until it leaves.
	n := &neighborState{peer: &netstack.Peer{ID: "peer"}}
	makeNeighborReachable(n)
	rt.update(n, key, advertisement{routerID: adv.routerID, seqno: 2, metric: 1}, time.Hour, now)
	rt.sweepSources(now.Add(2 * sourceGCTime))
	index := sourceKey{route: key, routerID: adv.routerID}
	if source := rt.sources[index]; source == nil || !source.reserved || rt.sourcesByPeer[n.peer.ID] != 1 {
		t.Fatal("an expired distance lost the selected route's source reservation")
	}
	rt.expireNeighbor(n, now)
	if rt.sources[index] != nil || rt.sourcesByPeer[n.peer.ID] != 0 {
		t.Fatal("the withdrawn route kept its source reservation")
	}
}

// A wildcard route request answers with the whole table, and on a transit node
// that table is the whole mesh. RFC 8966 section 3.8.1.1 says such a dump
// SHOULD be rate-limited. Without a limit one packet of four-byte requests
// draws one full dump each, which is an amplifier pointed at whoever the
// requests claim to come from and a long walk under the protocol lock.
func TestWildcardRouteRequestDumpsAtMostOncePerInterval(t *testing.T) {
	cfg := Config{}
	fabric := newMeshFabric(t, cfg, "a-b")
	for i := range 40 {
		fabric.speakers["a"].Originate(netip.MustParsePrefix(fmt.Sprintf("fd00:a:%x::/64", i)))
	}
	fabric.flush("a")
	fabric.reset()

	// One packet carrying many wildcard requests, as fits in a
	// single MTU and is the shape that amplifies.
	const requests = 64
	wildcards := make([]RawTLV, 0, requests)
	for range requests {
		wildcards = append(wildcards, EncodeRouteRequest(RouteRequest{AE: AEWildcard}))
	}
	fabric.inject("a", "b", wildcards...)

	updates := 0
	for _, tlv := range fabric.tlvs("a", "b") {
		if tlv.Type == TLVUpdate {
			updates++
		}
	}
	if updates == 0 {
		t.Fatal("a wildcard request drew no dump at all, so the reply path is broken")
	}
	// One dump is 40 prefixes plus whatever compression state each carries.
	// The limit is the subject: 64 dumps would be 64 times this.
	if updates > 2*40 {
		t.Errorf("%d wildcard requests in one packet drew %d updates, which is more than one dump", requests, updates)
	}

	// The next interval may dump again, or a neighbor that genuinely lost its
	// table could never recover it.
	n := fabric.neighbor("a", "b")
	n.lastFullDump = n.lastFullDump.Add(-2 * fabric.speakers["a"].update)
	fabric.reset()
	fabric.inject("a", "b", EncodeRouteRequest(RouteRequest{AE: AEWildcard}))
	again := 0
	for _, tlv := range fabric.tlvs("a", "b") {
		if tlv.Type == TLVUpdate {
			again++
		}
	}
	if again == 0 {
		t.Error("a wildcard request a full interval later drew nothing, so the limit never lifts")
	}
}

// RFC 8966 section 3.5.4: while a retracted prefix is still held, "packets
// destined to an address within P MUST NOT be forwarded by following a route
// for a shorter prefix". Transit makes this reachable: a node carrying
// both an exit's default and a more specific prefix would otherwise start
// sending that prefix's traffic down the default the moment it is retracted,
// and if the exit reaches it back through here the packet bounces until its
// hop limit runs out.
func TestRetractedPrefixDoesNotFallThroughToCoveringRoute(t *testing.T) {
	fabric := newMeshFabric(t, Config{}, "a-b", "a-c")
	specific := netip.MustParsePrefix("fd00:b::/64")
	covering := netip.MustParsePrefix("fd00::/16")
	fabric.speakers["b"].Originate(specific)
	fabric.speakers["c"].Originate(covering)
	fabric.flush("b", "c", "a")

	inside := netip.MustParseAddr("fd00:b::1")
	if peer, verdict, _ := fabric.meshes["a"].Routes.Resolve(inside, inside); verdict != netstack.RoutePeer || peer.ID != "b" {
		t.Fatalf("a reaches %s via %v, want b", inside, peer)
	}

	// b retracts it explicitly, which keeps the entry while it is held rather
	// than flushing it the way a lost neighbor would. The covering route
	// through c is still there.
	fabric.inject("a", "b",
		EncodeRouterID(routerID("b")),
		EncodeUpdate(Update{AE: AEIPv6, Plen: specific.Bits(), Prefix: specific.Addr().AsSlice(),
			Interval: 6000, Seqno: 1, Metric: MetricInfinity}))

	if peer, verdict, _ := fabric.meshes["a"].Routes.Resolve(inside, inside); verdict != netstack.RouteHeld {
		t.Errorf("a resolved a prefix that was just retracted as %v through %v, want it held", verdict, peer)
	}
	// The covering prefix itself still works, so the hold is scoped to the
	// prefix that was retracted rather than blanking the table.
	outside := netip.MustParseAddr("fd00:ffff::1")
	if _, verdict, _ := fabric.meshes["a"].Routes.Resolve(outside, outside); verdict != netstack.RoutePeer {
		t.Error("the covering route stopped working too")
	}
}

// The forwarding suppression table of RFC 8966 section 3.8.1.2 is indexed by a
// router id the requester writes into the packet, and the one case that
// forwards a request rather than answering it is a neighbor asking about a
// prefix it is itself this node's next hop for, which is the ordinary shape of
// a mesh. Nothing in the request bounds the router id and eighty of them fit
// in one packet, so the table needs a cap that is not the suppression window.
func TestForwardedSeqnoRequestsAreBounded(t *testing.T) {
	fabric := newMeshFabric(t, Config{}, "b-a", "b-c")
	dest := netip.MustParsePrefix("fd00:1::/64")
	key := routeKey{dest: dest}
	// b reaches the prefix through a and has a worse path through c. Split
	// horizon keeps b from answering a, and c is somewhere to forward to.
	fabric.inject("b", "a", EncodeRouterID(routerID("a")),
		EncodeUpdate(Update{AE: AEIPv6, Plen: dest.Bits(), Prefix: dest.Addr().AsSlice(),
			Interval: 6000, Seqno: 1, Metric: 64}))
	fabric.inject("b", "c", EncodeRouterID(routerID("a")),
		EncodeUpdate(Update{AE: AEIPv6, Plen: dest.Bits(), Prefix: dest.Addr().AsSlice(),
			Interval: 6000, Seqno: 1, Metric: 512}))
	if got := fabric.nextHop("b", key); got != "a" {
		t.Fatalf("b selected %q for the prefix, want a", got)
	}

	speaker := fabric.speakers["b"]
	for i := range maxPendingSeqnoPerNeighbor + 64 {
		var id [8]byte
		binary.BigEndian.PutUint64(id[:], uint64(i))
		fabric.inject("b", "a", EncodeSeqnoRequest(SeqnoRequest{
			AE: AEIPv6, Prefix: dest, Seqno: 9, HopCount: 8, RouterID: id,
		}))
	}
	switch got := len(speaker.pendingSeqno); {
	case got > maxPendingSeqnoPerNeighbor:
		t.Fatalf("b held %d forwarded seqno requests from one neighbor, past its share of %d", got, maxPendingSeqnoPerNeighbor)
	case got < maxPendingSeqnoPerNeighbor:
		t.Fatalf("b held %d forwarded seqno requests, so the flood never reached the table", got)
	}

	// And another neighbor can still have one forwarded. One of them flooding
	// must not turn forwarding off for the rest, or a prefix starving behind
	// this node stops recovering.
	fresh := sourceKey{route: key, routerID: [8]byte{0xff}}
	speaker.mu.Lock()
	allowed := speaker.allowSeqnoRequest(fresh, 9, "c", time.Now())
	refused := speaker.allowSeqnoRequest(sourceKey{route: key, routerID: [8]byte{0xfe}}, 9, "a", time.Now())
	speaker.mu.Unlock()
	if !allowed {
		t.Error("a neighbor that has asked for nothing was refused because another had spent the table")
	}
	if refused {
		t.Error("the neighbor that spent its share was allowed more")
	}
}

// The source table is indexed the same way, and a node records a distance for
// every finite advertisement it makes. A neighbor that names a new origin for
// one prefix on every packet therefore adds an entry on every packet, and
// RFC 8966 Appendix B keeps each one for three minutes after the last time it
// was advertised.
func TestSourceTableRefusesUnknownOriginWhenFull(t *testing.T) {
	rt := newRouteTable(func(routeKey, routeSelection) {})
	key := routeKey{dest: netip.MustParsePrefix("fd00:1::/64")}
	now := time.Now()
	for i := range maxSources {
		var id [8]byte
		binary.BigEndian.PutUint64(id[:], uint64(i))
		rt.observe(key, advertisement{routerID: id, seqno: 1, metric: 64}, "peer", now)
	}
	var fresh [8]byte
	binary.BigEndian.PutUint64(fresh[:], uint64(maxSources))
	if rt.feasible(key, advertisement{routerID: fresh, seqno: 1, metric: 64}, "peer") {
		t.Fatal("a full source table still admitted an origin it had never advertised")
	}

	// And a prefix cannot spend the whole table on its own, or one neighbor
	// churning the origin of one prefix stops this node learning any new
	// origin anywhere, a restarted peer's new router id included.
	elsewhere := newRouteTable(func(routeKey, routeSelection) {})
	crowded := routeKey{dest: netip.MustParsePrefix("fd00:2::/64")}
	// Spread across enough neighbors that the prefix's own budget runs out
	// rather than any one neighbor's share of it.
	for i := range maxOriginsPerPrefix {
		var id [8]byte
		binary.BigEndian.PutUint64(id[:], uint64(i))
		elsewhere.observe(crowded, advertisement{routerID: id, seqno: 1, metric: 64},
			fmt.Sprintf("peer%d", i/maxOriginsPerPrefixPerNeighbor), now)
	}
	if elsewhere.feasible(crowded, advertisement{routerID: fresh, seqno: 1, metric: 64}, "newcomer") {
		t.Error("one prefix took more origins than its share, so it can spend the whole table")
	}
	quiet := routeKey{dest: netip.MustParsePrefix("fd00:3::/64")}
	if !elsewhere.feasible(quiet, advertisement{routerID: fresh, seqno: 1, metric: 64}, "newcomer") {
		t.Error("another prefix was refused an origin because a crowded one had spent its own share")
	}

	// And one neighbor cannot spend a prefix's whole budget either, or a peer
	// that restarted and drew a new router id is refused by the node that
	// should learn it.
	flooded := newRouteTable(func(routeKey, routeSelection) {})
	for i := range maxOriginsPerPrefixPerNeighbor {
		var id [8]byte
		binary.BigEndian.PutUint64(id[:], uint64(i))
		flooded.observe(crowded, advertisement{routerID: id, seqno: 1, metric: 64}, "flooder", now)
	}
	if flooded.feasible(crowded, advertisement{routerID: fresh, seqno: 1, metric: 64}, "flooder") {
		t.Error("one neighbor took more than its share of a prefix's origins")
	}
	if !flooded.feasible(crowded, advertisement{routerID: fresh, seqno: 1, metric: 64}, "newcomer") {
		t.Error("a neighbor announcing its own origin was refused because another had flooded the prefix")
	}
	// The cap refuses origins it has no room to record, not the ones it holds,
	// and never a retraction: neither of those can close a loop.
	if !rt.feasible(key, advertisement{routerID: [8]byte{}, seqno: 2, metric: 64}, "peer") {
		t.Error("a full source table refused a better distance for an origin it holds")
	}
	if !rt.feasible(key, advertisement{routerID: fresh, metric: MetricInfinity}, "peer") {
		t.Error("a full source table refused a retraction")
	}
}

// an update naming an origin the full source table has no room for creates no route, and retracts the route its neighbor held, selected or not
// none of it is asked about, nor is a route kept from before the table filled whose origin the table holds no distance for, since neither has a recorded distance a new seqno would pass
// b is selected, z holds a dearer route and w a dearer one still under an origin never recorded, then the table fills
// z and then b offer a cheaper route from an origin there is no room for, and y the same with no route before it
func TestOfferTheFullSourceTableRefusesDrawsNoRequest(t *testing.T) {
	now := time.Now()
	key := routeKey{dest: netip.MustParsePrefix("2001:db8:8::/48")}
	b, w, y, z := &neighborState{peer: &netstack.Peer{ID: "b"}}, &neighborState{peer: &netstack.Peer{ID: "w"}},
		&neighborState{peer: &netstack.Peer{ID: "y"}}, &neighborState{peer: &netstack.Peer{ID: "z"}}
	for _, n := range []*neighborState{b, w, y, z} {
		makeNeighborReachable(n)
	}
	rt := newRouteTable(func(routeKey, routeSelection) {})
	known, early := [8]byte{0xff}, [8]byte{0xfd}
	rt.observe(key, advertisement{routerID: known, seqno: 1, metric: 400}, "b", now)
	rt.update(b, key, advertisement{routerID: known, seqno: 1, metric: 100}, time.Hour, now)
	rt.update(z, key, advertisement{routerID: known, seqno: 1, metric: 300}, time.Hour, now)
	rt.update(w, key, advertisement{routerID: early, seqno: 1, metric: 500}, time.Hour, now)
	if got := rt.entries[key].selected.neighbor; got != b {
		t.Fatalf("selected %v, want b", got)
	}
	elsewhere := routeKey{dest: netip.MustParsePrefix("fd00:9::/64")}
	for i := range maxSources {
		var id [8]byte
		binary.BigEndian.PutUint64(id[:], uint64(i))
		rt.observe(elsewhere, advertisement{routerID: id, seqno: 1, metric: 64}, "filler", now)
	}
	rt.takeStarved()

	fresh := [8]byte{0xfe}
	rt.update(z, key, advertisement{routerID: fresh, seqno: 1, metric: 10}, time.Hour, now)
	rt.update(y, key, advertisement{routerID: fresh, seqno: 1, metric: 10}, time.Hour, now)
	if got := rt.takeStarved(); len(got) != 0 {
		t.Errorf("offers the source table had no room for drew %+v", got)
	}
	if _, kept := rt.entries[key].routes[y]; kept {
		t.Error("y's refused offer was kept as a candidate")
	}
	if route := rt.entries[key].routes[z]; route == nil || route.routerID != known || route.rxMetric != MetricInfinity {
		t.Errorf("z's refused offer left its route %+v, want the route it held retracted", route)
	}
	if got := rt.entries[key].selected.neighbor; got != b {
		t.Errorf("selected %v after the refused offers, want b", got)
	}

	// b's refused offer retracts the selected route, and the loss asks nothing
	rt.update(b, key, advertisement{routerID: fresh, seqno: 1, metric: 10}, time.Hour, now)
	if route := rt.entries[key].routes[b]; route == nil || route.routerID != known || route.rxMetric != MetricInfinity {
		t.Errorf("b's refused offer left its route %+v, want the selected route retracted", route)
	}
	if got := rt.entries[key].selected.neighbor; got != nil {
		t.Errorf("selected %v after b's refused offer, want none", got)
	}
	if got := rt.takeStarved(); len(got) != 0 {
		t.Errorf("the loss of b's route drew %+v, for origins the table holds no distance for", got)
	}
}

// RFC 8966 section 3.8.2.2: an unfeasible update from a neighbor that is not selected, whose route would win the selection were it feasible, draws one seqno request to that neighbor, not repeated
// b's link grows dear after a selects it, c offers the same origin and seqno cheaper but above the distance a advertised, and d offers it inside the margin of b's
func TestPreferableUnfeasibleOfferDrawsOneRequest(t *testing.T) {
	fabric := newMeshFabric(t, Config{}, "a-b", "a-c", "a-d")
	key := routeKey{dest: netip.MustParsePrefix("2001:db8:d::/48")}
	fabric.offer("a", "b", "o", key, 1, 100)
	fabric.flush("a")
	fabric.cost("a", "b", 1000)
	fabric.offer("a", "b", "o", key, 1, 100)
	if got := fabric.selected("a", key); fabric.nextHop("a", key) != "b" || got.cost != 1100 {
		t.Fatalf("a selected %+v, want b at 1100", got)
	}
	fabric.reset()

	fabric.offer("a", "c", "o", key, 1, 140)
	asked := seqnoRequestsFor(t, fabric.tlvs("a", "c"), key.dest)
	if len(asked) != 1 || asked[0].Seqno != 2 || asked[0].RouterID != routerID("o") {
		t.Fatalf("a asked c %+v for an offer at 172 against b's 1100, want one request for seqno 2", asked)
	}
	a := fabric.speakers["a"]
	a.mu.Lock()
	retries := len(a.starveRetries)
	a.mu.Unlock()
	if retries != 0 {
		t.Errorf("a holds %d retries for a request it sends once", retries)
	}

	fabric.offer("a", "d", "o", key, 1, 1100-reachableLinkCost-defaultMargin+1)
	if asked := seqnoRequestsFor(t, fabric.tlvs("a", "d"), key.dest); len(asked) != 0 {
		t.Errorf("a asked d %+v for an offer within the margin of the selected route, which would not win", asked)
	}
}

// the selected route lost inside seqnoRequestSuppress of a one-off request starves on the candidate that drew it, RFC 8966 section 3.8.2.1
// the starvation request repeats the one-off one and is held back, and its retry is recorded all the same
func TestLossAfterAOneOffRequestKeepsARetry(t *testing.T) {
	fabric := newMeshFabric(t, Config{}, "a-b", "a-c", "a-d")
	key := routeKey{dest: netip.MustParsePrefix("2001:db8:d:1::/64")}
	start := time.Now()
	fabric.offer("a", "b", "o", key, 1, 100)
	fabric.flush("a")
	fabric.cost("a", "b", 1000)
	fabric.offer("a", "b", "o", key, 1, 100)
	fabric.reset()
	fabric.offer("a", "c", "o", key, 1, 140)
	if once := seqnoRequestsFor(t, fabric.tlvs("a", "c"), key.dest); len(once) != 1 {
		t.Fatalf("a asked c %+v, want the one-off request", once)
	}
	fabric.offer("a", "b", "o", key, 1, MetricInfinity)
	if elapsed := time.Since(start); elapsed >= seqnoRequestSuppress {
		t.Fatalf("the test took %s, past the window it is about", elapsed)
	}
	if got := fabric.nextHop("a", key); got != "" {
		t.Fatalf("a still reaches the prefix via %q", got)
	}
	a := fabric.speakers["a"]
	a.mu.Lock()
	retry := a.starveRetries[sourceKey{route: key, routerID: routerID("o")}]
	a.mu.Unlock()
	if retry == nil || retry.seqno != 2 {
		t.Errorf("a starved on c's candidate and holds the retry %+v, want one for seqno 2", retry)
	}
}

// an unfeasible offer through a link with no cost wins nothing, so it draws no request even with nothing selected
func TestUnfeasibleOfferOverADeadLinkDrawsNoRequest(t *testing.T) {
	fabric := newMeshFabric(t, Config{}, "a-b", "a-c", "a-d")
	key := routeKey{dest: netip.MustParsePrefix("2001:db8:f::/48")}
	fabric.offer("a", "b", "o", key, 1, 100)
	fabric.flush("a")
	fabric.offer("a", "b", "o", key, 1, MetricInfinity)
	fabric.reset()
	fabric.neighbor("a", "c").haveReportedCost = false
	fabric.offer("a", "c", "o", key, 1, 140)
	if asked := seqnoRequestsFor(t, fabric.tlvs("a", "c"), key.dest); len(asked) != 0 {
		t.Errorf("a asked c %+v for an offer over a link with no cost", asked)
	}
	fabric.offer("a", "d", "o", key, 1, 140)
	if asked := seqnoRequestsFor(t, fabric.tlvs("a", "d"), key.dest); len(asked) != 1 {
		t.Errorf("a asked d %+v for the same offer over a live link with nothing selected, want one request, so the case above proves nothing", asked)
	}
}

// a route lost while an unfeasible candidate is left starves on that candidate, asking its neighbor and repeating
// c's offer is above the distance a advertised when it arrives, and b's route then goes
func TestLostRouteWithAnUnfeasibleCandidateAsksItsNeighbor(t *testing.T) {
	fabric := newMeshFabric(t, Config{}, "a-b", "a-c", "a-d")
	key := routeKey{dest: netip.MustParsePrefix("2001:db8:e::/48")}
	fabric.offer("a", "b", "o", key, 1, 100)
	fabric.flush("a")
	fabric.offer("a", "c", "o", key, 1, 140)
	fabric.reset()

	fabric.offer("a", "b", "o", key, 1, MetricInfinity)
	if got := fabric.nextHop("a", key); got != "" {
		t.Fatalf("a still reaches the prefix via %q", got)
	}
	asked := seqnoRequestsFor(t, fabric.tlvs("a", "c"), key.dest)
	a := fabric.speakers["a"]
	a.mu.Lock()
	retry := a.starveRetries[sourceKey{route: key, routerID: routerID("o")}]
	a.mu.Unlock()
	if len(asked) != 1 || asked[0].Seqno != 2 || retry == nil {
		t.Errorf("a lost its route and asked c %+v with the retry %+v, want one request for seqno 2 and its retry", asked, retry)
	}
}

// a prefix that starves, recovers and starves again inside seqnoRequestSuppress of the first request asks for the seqno past the one it recovered with
// b's route to it turns unfeasible at seqno 1, so a asks b for 2, and b then offers it at 2 and worsens again at 2 within the window
// d is a leaf a advertises to, which records the feasibility distance each worsened offer falls foul of
func TestPrefixStarvedAgainInsideTheWindowAsksForTheFreshSeqno(t *testing.T) {
	fabric := newMeshFabric(t, Config{}, "a-b", "a-d")
	key := routeKey{dest: netip.MustParsePrefix("2001:db8:c::/48")}
	start := time.Now()
	fabric.offer("a", "b", "c", key, 1, 10)
	fabric.flush("a")
	fabric.offer("a", "b", "c", key, 1, 900)
	if asked := seqnoRequestsFor(t, fabric.tlvs("a", "b"), key.dest); len(asked) != 1 || asked[0].Seqno != 2 {
		t.Fatalf("a asked b %+v when its route turned unfeasible, want one request for seqno 2", asked)
	}
	fabric.offer("a", "b", "c", key, 2, 10)
	if got := fabric.nextHop("a", key); got != "b" {
		t.Fatalf("a reaches the prefix via %q at seqno 2, want b", got)
	}
	fabric.flush("a")
	fabric.reset()
	fabric.offer("a", "b", "c", key, 2, 900)
	if elapsed := time.Since(start); elapsed >= seqnoRequestSuppress {
		t.Fatalf("the test took %s, past the window it is about", elapsed)
	}
	asked := seqnoRequestsFor(t, fabric.tlvs("a", "b"), key.dest)
	fabric.speakers["a"].mu.Lock()
	retry := fabric.speakers["a"].starveRetries[sourceKey{route: key, routerID: routerID("c")}]
	fabric.speakers["a"].mu.Unlock()
	if len(asked) != 1 || asked[0].Seqno != 3 || retry == nil || retry.seqno != 3 {
		t.Errorf("a starved again inside the window asked b %+v and holds the retry %+v, want a request at once for seqno 3 and its retry", asked, retry)
	}
}

// a prefix that starves, recovers through another route at the same seqno and starves again inside seqnoRequestSuppress repeats its request, RFC 8966 section 3.8.2.1
// the second request, for the seqno a asked b for moments before, is held back as a repeat, and its retry is recorded all the same
// e is a leaf a advertises to
func TestPrefixStarvedAgainAtTheSameSeqnoKeepsItsRetry(t *testing.T) {
	fabric := newMeshFabric(t, Config{}, "a-b", "a-c", "a-e")
	key := routeKey{dest: netip.MustParsePrefix("2001:db8:c:1::/64")}
	start := time.Now()
	fabric.offer("a", "b", "o", key, 1, 10)
	fabric.flush("a")
	fabric.offer("a", "b", "o", key, 1, 900)
	if asked := seqnoRequestsFor(t, fabric.tlvs("a", "b"), key.dest); len(asked) != 1 || asked[0].Seqno != 2 {
		t.Fatalf("a asked b %+v when its route turned unfeasible, want one request for seqno 2", asked)
	}
	fabric.offer("a", "c", "o", key, 1, 5)
	if got := fabric.nextHop("a", key); got != "c" {
		t.Fatalf("a reaches the prefix via %q, want c", got)
	}
	a := fabric.speakers["a"]
	id := sourceKey{route: key, routerID: routerID("o")}
	a.mu.Lock()
	a.retryStarvedLocked(time.Now())
	recovered := a.starveRetries[id]
	a.mu.Unlock()
	if recovered != nil {
		t.Fatal("the pass after the recovery kept the retry, so this proves nothing")
	}
	fabric.reset()
	fabric.offer("a", "c", "o", key, 1, MetricInfinity)
	if elapsed := time.Since(start); elapsed >= seqnoRequestSuppress {
		t.Fatalf("the test took %s, past the window it is about", elapsed)
	}
	a.mu.Lock()
	retry := a.starveRetries[id]
	a.mu.Unlock()
	if retry == nil || retry.seqno != 2 {
		t.Errorf("a starved again at seqno 2 inside the window and holds the retry %+v, want one for seqno 2", retry)
	}
}

// a prefix selected again and lost before a pass of the run loop has forgotten its retry starts a new series of repeats, though the retry of the first loss has spent its own
// a prefix that stays starved keeps its series, and is repeated seqnoRequestRetries times however often the unfeasible route is refreshed
func TestPrefixStarvedAgainAfterItsRepeatsAreSpentStartsANewSeries(t *testing.T) {
	fabric := newMeshFabric(t, Config{}, "a-b", "a-c", "a-e")
	key := routeKey{dest: netip.MustParsePrefix("2001:db8:c:2::/64")}
	fabric.offer("a", "b", "o", key, 1, 10)
	fabric.flush("a")
	fabric.offer("a", "b", "o", key, 1, 900)
	a := fabric.speakers["a"]
	id := sourceKey{route: key, routerID: routerID("o")}
	a.mu.Lock()
	retry := a.starveRetries[id]
	if retry != nil {
		retry.attempts = seqnoRequestRetries // its repeats spent, rather than waiting out their delays
	}
	a.mu.Unlock()
	if retry == nil {
		t.Fatal("the first starvation holds no retry, so this proves nothing")
	}
	fabric.offer("a", "c", "o", key, 1, 5)
	if got := fabric.nextHop("a", key); got != "c" {
		t.Fatalf("a reaches the prefix via %q, want c", got)
	}
	fabric.offer("a", "c", "o", key, 1, MetricInfinity)
	if got := fabric.nextHop("a", key); got != "" {
		t.Fatalf("a still reaches the prefix via %q", got)
	}

	// the walk asks b once a retry is due, until its repeats are spent, with b's unfeasible route refreshed in between
	asks := 0
	at := time.Now()
	for range seqnoRequestRetries + 2 {
		at = at.Add(seqnoRetryInitial * 8)
		a.mu.Lock()
		for _, action := range a.retryStarvedLocked(at) {
			if action.neighbor.peer.ID == "b" {
				asks++
			}
		}
		a.mu.Unlock()
		fabric.offer("a", "b", "o", key, 1, 900)
	}
	a.mu.Lock()
	kept := a.starveRetries[id]
	a.mu.Unlock()
	if asks != seqnoRequestRetries || kept != nil {
		t.Errorf("starved again after its repeats were spent, a repeated its request to b %d times and holds the retry %+v, want %d repeats and no retry left",
			asks, kept, seqnoRequestRetries)
	}
}

// One seqno request is not enough. If it or its reply is lost, the prefix
// stays starved: nothing asks again, and the unfeasible route that caused the
// starvation keeps the feasibility distance alive so it never expires either.
// RFC 8966 section 3.8.2.1 says to repeat the request a small number of times.
func TestSeqnoRequestIsRepeatedWhileStarved(t *testing.T) {
	// d is a leaf with no path of its own to the origin. It exists so that a
	// has somewhere to advertise, which records the feasibility
	// distance the worsened update below has to fall foul of, without giving a
	// a second route that would make the prefix not starved at all.
	fabric := newMeshFabric(t, Config{}, "a-b", "b-c", "a-d")
	dest := netip.MustParsePrefix("fd00:c::/64")
	key := routeKey{dest: dest}
	fabric.speakers["c"].Originate(dest)
	fabric.flush("c", "b", "a")
	if got := fabric.nextHop("a", key); got != "b" {
		t.Fatalf("a reaches the origin via %q, want \"b\"", got)
	}
	fabric.reset()

	fabric.inject("a", "b",
		EncodeRouterID(routerID("c")),
		EncodeUpdate(Update{AE: AEIPv6, Plen: dest.Bits(), Prefix: dest.Addr().AsSlice(),
			Interval: 6000, Seqno: 1, Metric: 900}))
	if len(seqnoRequestsFor(t, fabric.tlvs("a", "b"), dest)) != 1 {
		t.Fatal("a did not ask for a new seqno when its route became unfeasible")
	}

	// Nothing answers. The request has to come again rather than leaving the
	// prefix black-holed for as long as b keeps refreshing the bad route.
	speaker := fabric.speakers["a"]
	speaker.mu.Lock()
	pending := len(speaker.starveRetries)
	for _, retry := range speaker.starveRetries {
		retry.nextAt = time.Now().Add(-time.Second)
	}
	// The retry backoff is longer than the suppression window, so in production
	// the retry falls outside it. Backdate rather than sleep through it.
	for index, asked := range speaker.askedSeqno {
		asked.at = time.Now().Add(-seqnoRequestSuppress - time.Second)
		speaker.askedSeqno[index] = asked
	}
	retries := speaker.retryStarvedLocked(time.Now())
	speaker.mu.Unlock()
	if pending == 0 {
		t.Fatal("a kept no record of the starved prefix, so it can never ask again")
	}
	if len(retries) == 0 {
		t.Error("a never repeated the seqno request, so the prefix stays starved indefinitely")
	}
}

// A prefix removed from the originated set has to be retracted. Dropping it
// from the set alone leaves every neighbor holding it until it expires, and if
// it was withdrawn because the address moved, that is a black hole for three
// and a half update intervals.
func TestWithdrawnOriginationIsRetracted(t *testing.T) {
	fabric := newMeshFabric(t, Config{}, "a-b")
	dest := netip.MustParsePrefix("fd00:a::/64")
	key := routeKey{dest: dest}
	fabric.speakers["a"].Originate(dest)
	fabric.flush("a")
	if got := fabric.nextHop("b", key); got != "a" {
		t.Fatalf("b reaches %s via %q, want \"a\"", dest, got)
	}

	fabric.reset()
	fabric.speakers["a"].SetOriginated(nil)
	fabric.flush("a")

	updates := updatesFor(t, fabric.tlvs("a", "b"), dest)
	if len(updates) != 1 || updates[0].Metric != MetricInfinity {
		t.Errorf("a sent %v for a prefix it stopped originating, want a single retraction", updates)
	}
	if got := fabric.nextHop("b", key); got != "" {
		t.Errorf("b still forwards %s via %q after the origin withdrew it", dest, got)
	}
}

// Starting to originate a prefix this node already learned from a neighbor
// must drop what it learned. Otherwise the learned route stays selected, split
// horizon compares its next hop against nil and never fires, and the node
// advertises the prefix at metric 0 straight back to the neighbor it is still
// forwarding to, which is a loop until the entry expires.
func TestOriginatingLearnedPrefixDoesNotLoop(t *testing.T) {
	fabric := newMeshFabric(t, Config{}, "a-b", "b-c")
	dest := netip.MustParsePrefix("fd00:a::/64")
	key := routeKey{dest: dest}
	fabric.speakers["a"].Originate(dest)
	fabric.flush("a", "b", "c")
	if got := fabric.nextHop("c", key); got != "b" {
		t.Fatalf("c reaches %s via %q, want \"b\"", dest, got)
	}

	// c now originates the same prefix, as a reload adding it to
	// babel.originate does.
	fabric.reset()
	fabric.speakers["c"].SetOriginated([]OriginatedRoute{{Destination: dest}})
	fabric.flush("c", "b")

	if got := fabric.nextHop("c", key); got != "" {
		t.Errorf("c still forwards its own prefix to %q", got)
	}
	if got := fabric.nextHop("b", key); got == "c" {
		t.Error("b now forwards to c for a prefix c reaches through b, which is the loop")
	}
}

// The origin of a prefix is not a promise that every address in it is
// reachable. Dropping the forwarding entry outright lets a packet for an
// unassigned address fall through to a covering route, which on a transit node
// means back out to a neighbor that learned the prefix from this node at
// metric 0 and forwards it straight here again.
func TestOriginatedPrefixDoesNotFallThroughToCoveringRoute(t *testing.T) {
	fabric := newMeshFabric(t, Config{}, "a-b")
	covering := netip.MustParsePrefix("fd00::/16")
	own := netip.MustParsePrefix("fd00:a::/64")
	inside := netip.MustParseAddr("fd00:a::1")

	// a is a transit node: it holds a default-ish covering route through b and
	// originates a more specific prefix of its own.
	fabric.speakers["b"].Originate(covering)
	fabric.speakers["a"].Originate(own)
	fabric.flush("b", "a")
	if got := fabric.forwards("a", inside); got != "" {
		t.Fatalf("a forwards %s to %q, want it dropped", inside, got)
	}

	// Learning the prefix from b and then originating it has to end the same
	// way, which is the path the purge takes.
	fabric.reset()
	fabric.speakers["a"].SetOriginated(nil)
	fabric.speakers["b"].Originate(own)
	fabric.flush("b", "a")
	if got := fabric.forwards("a", inside); got != "b" {
		t.Fatalf("a reaches %s via %q before originating it, want \"b\"", inside, got)
	}
	fabric.speakers["a"].Originate(own)
	if got := fabric.forwards("a", inside); got != "" {
		t.Errorf("a forwards %s to %q after taking over the prefix, want it dropped", inside, got)
	}
}

// RFC 8966 section 3.8.2.1: a starved node "MUST send the request to at least
// one of the next-hop neighbours that advertised these routes, and SHOULD send
// it to all of them". The forwarding suppression table is indexed without the
// neighbor, so consulting it here let the first neighbor in map order consume
// the allowance and silently drop every other.
func TestStarvationAsksEveryNeighborHoldingRoute(t *testing.T) {
	fabric := newMeshFabric(t, Config{}, "a-b", "a-c", "a-d", "b-e", "c-e")
	dest := netip.MustParsePrefix("fd00:e::/64")
	key := routeKey{dest: dest}
	fabric.speakers["e"].Originate(dest)
	fabric.flush("e", "b", "c", "a")
	if fabric.nextHop("a", key) == "" {
		t.Fatal("a never learned the route")
	}
	fabric.reset()

	// Both relays worsen past the distance a has already advertised, so both
	// of a's routes become unfeasible at once.
	for _, relay := range []string{"b", "c"} {
		fabric.inject("a", relay,
			EncodeRouterID(routerID("e")),
			EncodeUpdate(Update{AE: AEIPv6, Plen: dest.Bits(), Prefix: dest.Addr().AsSlice(),
				Interval: 6000, Seqno: 1, Metric: 900}))
	}
	for _, relay := range []string{"b", "c"} {
		if got := len(seqnoRequestsFor(t, fabric.tlvs("a", relay), dest)); got != 1 {
			t.Errorf("a sent %d seqno requests to %s, want exactly 1", got, relay)
		}
	}
}

// askedSeqno is keyed by a router id the peer chooses and by neighbor pointer,
// so entries left behind both grow without bound and pin retired neighbors.
func TestSeqnoSuppressionEntriesAreSweptAndDroppedWithTheirNeighbor(t *testing.T) {
	fabric := newMeshFabric(t, Config{}, "a-b", "a-c", "b-e", "c-e")
	dest := netip.MustParsePrefix("fd00:e::/64")
	speaker := fabric.speakers["a"]
	fabric.speakers["e"].Originate(dest)
	fabric.flush("e", "b", "c", "a")

	// Both relays worsen at once, which starves a and makes it ask each of
	// them, recording one suppression entry per neighbor.
	for _, relay := range []string{"b", "c"} {
		fabric.inject("a", relay,
			EncodeRouterID(routerID("e")),
			EncodeUpdate(Update{AE: AEIPv6, Plen: dest.Bits(), Prefix: dest.Addr().AsSlice(),
				Interval: 6000, Seqno: 1, Metric: 900}))
	}
	speaker.mu.Lock()
	asked := len(speaker.askedSeqno)
	speaker.mu.Unlock()
	if asked == 0 {
		t.Fatal("no seqno requests were suppressed, so this proves nothing")
	}

	// A neighbor that goes away takes its own entries with it, so a retired
	// neighborState and everything it advertised can be collected.
	retired := fabric.neighbor("a", "b")
	fabric.handles["a-b"].Close()
	speaker.mu.Lock()
	for index := range speaker.askedSeqno {
		if index.neighbor == retired {
			speaker.mu.Unlock()
			t.Fatal("a removed neighbor is still pinned by its suppression entries")
		}
	}
	left := len(speaker.askedSeqno)
	speaker.mu.Unlock()
	if left == 0 {
		t.Fatal("every entry went with one neighbor, so the sweep below proves nothing")
	}

	// The suppression window is the lifetime, the same one pendingSeqno uses.
	speaker.mu.Lock()
	speaker.sweepRequestsLocked(time.Now().Add(seqnoRequestSuppress + time.Second))
	swept := len(speaker.askedSeqno)
	speaker.mu.Unlock()
	if swept != 0 {
		t.Errorf("%d of %d suppression entries survived their window", swept, left)
	}
}

// Starvation recovery stops a lost seqno becoming a permanent black hole, and the retry is reached only from Run. Deleting that one call left
// the retry itself covered and unreachable.
func TestRunRetriesStarvedSeqnoRequest(t *testing.T) {
	fabric := newMeshFabric(t, Config{}, "a-b", "a-c", "b-e", "c-e")
	dest := netip.MustParsePrefix("fd00:e::/64")
	speaker := fabric.speakers["a"]
	fabric.speakers["e"].Originate(dest)
	fabric.flush("e", "b", "c", "a")
	if fabric.nextHop("a", routeKey{dest: dest}) == "" {
		t.Fatal("a never learned the route")
	}

	// Both relays worsen past the distance a has already advertised, so every
	// route a holds for the prefix becomes unfeasible at once.
	fabric.reset()
	for _, relay := range []string{"b", "c"} {
		fabric.inject("a", relay,
			EncodeRouterID(routerID("e")),
			EncodeUpdate(Update{AE: AEIPv6, Plen: dest.Bits(), Prefix: dest.Addr().AsSlice(),
				Interval: 6000, Seqno: 1, Metric: 900}))
	}
	if got := len(seqnoRequestsFor(t, fabric.tlvs("a", "b"), dest)); got != 1 {
		t.Fatalf("a sent %d seqno requests when it starved, want 1", got)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	// Joined whatever the test does, so a t.Fatal below does not leave Run
	// holding the speaker this test is still reading.
	defer func() { cancel(); <-done }()
	go func() { done <- speaker.Run(ctx) }()

	// Bring the retry forward rather than waiting out its backoff, and clear
	// the suppression window the first request opened, as the
	// passage of time would have done.
	fabric.reset()
	speaker.mu.Lock()
	if len(speaker.starveRetries) == 0 {
		speaker.mu.Unlock()
		cancel()
		t.Fatal("starving recorded no retry at all, so there is nothing for Run to reach")
	}
	past := time.Now().Add(-time.Hour)
	for _, retry := range speaker.starveRetries {
		retry.nextAt = past
	}
	for index, asked := range speaker.askedSeqno {
		asked.at = past
		speaker.askedSeqno[index] = asked
	}
	speaker.wake()
	speaker.mu.Unlock()

	deadline := time.Now().Add(10 * time.Second)
	for {
		if len(seqnoRequestsFor(t, fabric.tlvs("a", "b"), dest)) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Run never repeated the seqno request, so a lost one is a permanent black hole")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// coalescedRequests is how many seqno requests arrive inside one pacing window below
const coalescedRequests = 40

// a peer chooses how many seqno requests it sends, eighty to a packet, and RFC 8966 section 3.2.2 asks a node not to raise its own seqno unasked
// one packet of eighty requests asking ever further past the seqno raises it once, made as the triggered update is built
// Requests after that update do not queue another raise inside the update interval.
func TestSeqnoRequestsCoalesceBeforeRaiseAndDiscardDuringInterval(t *testing.T) {
	speaker, neighbor, packets := captureSpeaker(t, Config{})
	dest := netip.MustParsePrefix("fd00:a::/64")
	speaker.Originate(dest)
	ask := func(seqno uint16) RawTLV {
		return EncodeSeqnoRequest(SeqnoRequest{AE: AEIPv6, Prefix: dest, RouterID: speaker.routerID, Seqno: seqno, HopCount: 3})
	}
	seqno := func() uint16 {
		speaker.mu.Lock()
		defer speaker.mu.Unlock()
		return speaker.originSeqno
	}
	before := seqno()
	requests := make([]RawTLV, 0, 80)
	for i := range 80 {
		requests = append(requests, ask(before+uint16(i)+1))
	}
	speaker.handlePacket(neighbor, EncodePacket(requests))
	start := time.Now()
	packets.reset()
	speaker.sendTriggered(start)
	if raised := seqno() - before; raised != 1 || len(updatesIn(t, packets.sent(), dest)) != 1 {
		t.Fatalf("a packet of %d requests raised the seqno by %d and sent %d updates at once, want 1 and 1",
			len(requests), raised, len(updatesIn(t, packets.sent(), dest)))
	}

	packets.reset()
	pace := speaker.triggerPace()
	for i := range coalescedRequests {
		speaker.handlePacket(neighbor, EncodePacket([]RawTLV{ask(seqno() + 1)}))
		speaker.sendTriggered(start.Add(time.Duration(i) * pace / coalescedRequests))
	}
	if raised, sent := seqno()-before, len(packets.sent()); raised != 1 || sent != 0 {
		t.Fatalf("%d requests inside the window raised the seqno to %d past the start and sent %d packets, want 1 and none", coalescedRequests, raised, sent)
	}
	speaker.sendTriggered(start.Add(pace))
	updates := updatesIn(t, packets.sent(), dest)
	if raised := seqno() - before; raised != 1 || len(updates) != 0 {
		t.Errorf("the pacing window's end raised the seqno by %d and sent %+v, want 1 and no update", raised, updates)
	}
}

// updatesIn is every Update for dest the packets carry, oldest first
func updatesIn(t *testing.T, packets [][]byte, dest netip.Prefix) []Update {
	t.Helper()
	var tlvs []RawTLV
	for _, raw := range packets {
		decoded, err := DecodePacket(raw[ipv6HeaderLen+udpHeaderLen:])
		if err != nil {
			t.Fatal(err)
		}
		tlvs = append(tlvs, decoded...)
	}
	return updatesFor(t, tlvs, dest)
}

// a neighbor's triggered update goes at once, and the next no sooner than MIN(1 s, update / 2, hello / 2) after it, whatever it carries
// a prefix, a retraction and a metric rise owed inside the window go together at the window's end and none before it
func TestTriggeredUpdatesToANeighborAreSpacedByThePace(t *testing.T) {
	for _, test := range []struct {
		name string
		cfg  Config
		pace time.Duration
	}{
		{"the defaults", Config{}, time.Second},
		{"an update interval of 1s", Config{Update: dur(time.Second)}, 500 * time.Millisecond},
		{"a hello interval of 1s", Config{Hello: dur(time.Second), Update: dur(16 * time.Second)}, 500 * time.Millisecond},
	} {
		t.Run(test.name, func(t *testing.T) {
			fabric := newMeshFabric(t, test.cfg, "a-b", "a-c")
			a := fabric.speakers["a"]
			first, second := netip.MustParsePrefix("fd00:b::/64"), netip.MustParsePrefix("fd00:b:1::/64")
			retracted, rising := routeKey{dest: netip.MustParsePrefix("fd00:b:2::/64")}, routeKey{dest: netip.MustParsePrefix("fd00:b:3::/64")}
			a.Originate(first)
			a.Originate(second)
			fabric.offer("a", "c", "c", retracted, 1, 100)
			fabric.offer("a", "c", "c", rising, 1, 100)
			fabric.flush("a")
			if got := fabric.nextHop("b", rising); got != "a" {
				t.Fatalf("b reaches %s via %q, want a", rising.dest, got)
			}
			owe := func(dest netip.Prefix) {
				a.mu.Lock()
				a.routes.dirty[routeKey{dest: dest}] = struct{}{}
				a.mu.Unlock()
			}
			send := func(at time.Time) []RawTLV {
				fabric.reset()
				a.sendTriggered(at)
				return fabric.tlvs("a", "b")
			}
			start := time.Now()
			owe(first)
			if got := len(updatesFor(t, send(start), first)); got != 1 {
				t.Fatalf("the first triggered update sent %d updates for %s at once, want 1", got, first)
			}
			owe(first)
			if got := len(updatesFor(t, send(start), first)); got != 0 {
				t.Fatalf("a second trigger at once sent %d updates for %s", got, first)
			}
			owe(second)
			fabric.offer("a", "c", "c", retracted, 1, MetricInfinity)
			fabric.offer("a", "c", "c", rising, 1, 100+2*DefaultCostParams().RxCost)
			for _, at := range []time.Duration{test.pace / 2, test.pace - time.Nanosecond} {
				if sent := send(start.Add(at)); len(sent) != 0 {
					t.Errorf("%s past the first update, inside the window of %s, b was sent %d TLVs", at, test.pace, len(sent))
				}
			}
			a.mu.Lock()
			deadline := a.deadlineLocked()
			a.mu.Unlock()
			if deadline.IsZero() || deadline.After(start.Add(test.pace)) {
				t.Errorf("the run loop sleeps until %s past the first update, past the window's end", deadline.Sub(start))
			}
			sent := send(start.Add(test.pace))
			if got := len(updatesFor(t, sent, second)); got != 1 {
				t.Errorf("the window's end sent %d updates for %s, want 1", got, second)
			}
			if got := updatesFor(t, sent, retracted.dest); len(got) != 1 || got[0].Metric != MetricInfinity {
				t.Errorf("the window's end sent %+v for %s, want its retraction", got, retracted.dest)
			}
			if got := updatesFor(t, sent, rising.dest); len(got) != 1 || got[0].Metric <= 100 {
				t.Errorf("the window's end sent %+v for %s, want its risen metric", got, rising.dest)
			}
			if owed := len(fabric.neighbor("a", "b").owed); owed != 0 {
				t.Errorf("b is still owed %d prefixes after the window's end", owed)
			}
		})
	}
}

// once a neighbor is owed nothing its pace is no deadline, so the run loop does not wake again and again for a window that has ended
func TestPaceThatHasEndedIsNoDeadline(t *testing.T) {
	speaker, neighbor, _ := captureSpeaker(t, Config{})
	dest := netip.MustParsePrefix("fd00:b:4::/64")
	speaker.Originate(dest)
	speaker.flushUpdates()
	sent := time.Now().Add(-time.Minute)
	speaker.mu.Lock()
	speaker.routes.dirty[routeKey{dest: dest}] = struct{}{}
	speaker.mu.Unlock()
	speaker.sendTriggered(sent)
	speaker.mu.Lock()
	defer speaker.mu.Unlock()
	if len(neighbor.owed) != 0 || !neighbor.nextTriggered.After(sent) {
		t.Fatalf("the triggered update left %d prefixes owed and the pace at %s, so this proves nothing", len(neighbor.owed), neighbor.nextTriggered)
	}
	speaker.nextHello, speaker.nextUpdate = time.Now().Add(time.Hour), time.Now().Add(time.Hour)
	if deadline := speaker.deadlineLocked(); !deadline.IsZero() && !deadline.After(time.Now()) {
		t.Errorf("with nothing owed the run loop is due at %s, %s ago", deadline, time.Since(deadline))
	}
}

// a reload to a shorter Hello interval shortens a pace the update before it set, so the next triggered update leaves within half the new interval, RFC 8966 section 3.1
// a neighbor never paced stays unpaced, and one whose pace has already ended keeps it ended
func TestReloadToAShorterHelloShortensThePace(t *testing.T) {
	speaker, neighbor, packets := captureSpeaker(t, Config{})
	other := newHeldPeer(t, "other", nil)
	speaker.AddPeer(other.Peer, identity.Identity{})
	unpaced := speaker.neighbors[other.ID]
	third := newHeldPeer(t, "third", nil)
	speaker.AddPeer(third.Peer, identity.Identity{})
	done := speaker.neighbors[third.ID]
	first, second := netip.MustParsePrefix("fd00:b:6::/64"), netip.MustParsePrefix("fd00:b:7::/64")
	speaker.Originate(first)
	speaker.Originate(second)
	speaker.flushUpdates()
	owe := func(dest netip.Prefix) {
		speaker.mu.Lock()
		speaker.routes.dirty[routeKey{dest: dest}] = struct{}{}
		speaker.mu.Unlock()
	}
	start := time.Now()
	owe(first)
	speaker.sendTriggered(start)
	ended := start.Add(-time.Second)
	speaker.mu.Lock()
	clear(unpaced.owed)
	unpaced.nextTriggered = time.Time{}
	clear(done.owed)
	done.nextTriggered = ended
	speaker.mu.Unlock()
	speaker.SetConfig(Config{Hello: dur(100 * time.Millisecond)})
	speaker.mu.Lock()
	pace := speaker.triggerPace()
	paced, never, still := neighbor.nextTriggered, unpaced.nextTriggered, done.nextTriggered
	speaker.mu.Unlock()
	if paced.After(time.Now().Add(pace)) {
		t.Errorf("after the reload the pace runs until %s, past the new pace %s from now", paced, pace)
	}
	if !never.IsZero() {
		t.Errorf("a neighbor never paced is paced until %s after the reload", never)
	}
	if !still.Equal(ended) {
		t.Errorf("a pace that ended at %s runs until %s after the reload", ended, still)
	}
	packets.reset()
	owe(second)
	at := time.Now().Add(pace)
	speaker.sendTriggered(at)
	if got := len(updatesIn(t, packets.sent(), second)); got != 1 {
		t.Errorf("%s after the last triggered update, with the pace now %s, the next sent %d updates for %s", at.Sub(start), pace, got, second)
	}
}

// Repeating the request is only half of it: something has to wake the run loop
// when the repeat is due. Every other deadline the loop computes is a hello, a
// periodic dump or a route expiry, all of them minutes out on a quiet link, so
// without the starvation retry in the deadline the repeat waits for whatever
// happens to wake the loop next, which on the link this matters for is nothing.
func TestRunLoopWakesForStarvationRetry(t *testing.T) {
	quiet := Config{Hello: dur(time.Minute), Update: dur(time.Minute)}
	fabric := newMeshFabric(t, quiet, "a-b", "b-c", "a-d")
	dest := netip.MustParsePrefix("fd00:c::/64")
	key := routeKey{dest: dest}
	fabric.speakers["c"].Originate(dest)
	fabric.flush("c", "b", "a")
	if got := fabric.nextHop("a", key); got != "b" {
		t.Fatalf("a reaches the origin via %q, want \"b\"", got)
	}
	// b's path worsens past the distance a has already advertised, so a drops
	// it and asks the origin for a sequence number that would make it usable.
	fabric.inject("a", "b",
		EncodeRouterID(routerID("c")),
		EncodeUpdate(Update{AE: AEIPv6, Plen: dest.Bits(), Prefix: dest.Addr().AsSlice(),
			Interval: 6000, Seqno: 1, Metric: 900}))
	if len(seqnoRequestsFor(t, fabric.tlvs("a", "b"), dest)) != 1 {
		t.Fatal("a did not ask for a new seqno when its route became unfeasible")
	}

	// Nothing answers. Bring the retry forward rather than waiting out the
	// real backoff, and take the suppression window with it.
	speaker := fabric.speakers["a"]
	speaker.mu.Lock()
	for _, retry := range speaker.starveRetries {
		retry.nextAt = time.Now().Add(250 * time.Millisecond)
	}
	for index, asked := range speaker.askedSeqno {
		asked.at = time.Now().Add(-seqnoRequestSuppress - time.Second)
		speaker.askedSeqno[index] = asked
	}
	pending := len(speaker.starveRetries)
	speaker.mu.Unlock()
	if pending == 0 {
		t.Fatal("a kept no record of the starved prefix, so there is nothing to wake for")
	}
	fabric.reset()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); speaker.Run(ctx) }()
	defer func() { cancel(); <-done }()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if len(seqnoRequestsFor(t, fabric.tlvs("a", "b"), dest)) > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the run loop never woke for the retry, so the prefix stays starved until something else happens to wake it")
}

// Both of these tables are indexed by a router id a neighbor writes into a
// packet, so a neighbor that alternates a feasible update on a recorded origin
// with an unfeasible one on an origin this node has never advertised starves a
// new entry on every packet. Twenty-one fit in a packet and each lives through
// four retries, and retryStarvedLocked walks the whole map on every wake of
// the run loop, under the lock that also carries hellos and retractions.
func TestStarvationBookkeepingIsBounded(t *testing.T) {
	speaker, _, _ := captureSpeaker(t, Config{})
	dest := netip.MustParsePrefix("fd00:1::/64")
	key := routeKey{dest: dest}
	now := time.Now()
	speaker.mu.Lock()
	defer speaker.mu.Unlock()
	// One neighbor floods, spending its share and no more.
	for i := range maxStarveRetries + 512 {
		var id [8]byte
		binary.BigEndian.PutUint64(id[:], uint64(i))
		speaker.rememberStarved(key, id, 1, "flooder", now)
	}
	switch got := len(speaker.starveRetries); {
	case got > maxStarveRetriesPerNeighbor:
		t.Errorf("one neighbor is holding %d repeats, past its share of %d", got, maxStarveRetriesPerNeighbor)
	case got < maxStarveRetriesPerNeighbor:
		t.Fatalf("only %d entries were recorded, so the flood never reached the table", got)
	}
	// And another neighbor's prefix can still be repeated, or a lost request
	// or reply behind this node stops being covered at all.
	var fresh [8]byte
	binary.BigEndian.PutUint64(fresh[:], uint64(1)<<40)
	speaker.rememberStarved(key, fresh, 1, "peer", now)
	if speaker.starveBy["peer"] == 0 {
		t.Error("a neighbor that starved one prefix was refused because another had flooded the table")
	}

	// This node's own requests are charged to a bucket of their own rather
	// than recorded without a cap: the router-id half of their index still
	// comes from a neighbor's packet.
	for i := range maxPendingSeqnoPerNeighbor + 512 {
		var id [8]byte
		binary.BigEndian.PutUint64(id[:], uint64(i))
		speaker.seqnoRequestTo(speaker.neighbors["peer"], key, id, 1, now)
	}
	if got := len(speaker.pendingSeqno); got > maxPendingSeqnoPerNeighbor {
		t.Errorf("this node recorded %d of its own requests, past the share of %d", got, maxPendingSeqnoPerNeighbor)
	}
}

// A ranet3 node without a usable state file, BIRD with randomize router id set
// and babeld with a random id and no state file draw a new router id every
// time they start, which makes each of their restarts a new origin for every
// prefix they announce, charged to whichever neighbor this node reaches it
// through. A cap that refuses an origin refuses a route, and selectRoute
// rechecks feasibility for stored routes, so a cap below the restart rate does
// not merely stop this node learning something new: it drops the route it
// already had and holds the prefix unreachable until the source table
// collects, three minutes after the churn stops.
func TestRestartChurnDoesNotBlackholePrefix(t *testing.T) {
	// b learns the prefix through a and has c to advertise it to, which is
	// what records the distance: split horizon makes the dump back to a a
	// retraction, so a lone neighbor never spends the budget at all.
	fabric := newMeshFabric(t, Config{}, "b-a", "b-c")
	dest := netip.MustParsePrefix("fd00:1::/64")
	key := routeKey{dest: dest}
	// Far more restarts than any supervisor produces inside sourceGCTime.
	for i := range 64 {
		var id [8]byte
		binary.BigEndian.PutUint64(id[:], uint64(i)+1)
		fabric.inject("b", "a",
			EncodeRouterID(id),
			EncodeUpdate(Update{AE: AEIPv6, Plen: dest.Bits(), Prefix: dest.Addr().AsSlice(),
				Interval: 6000, Seqno: 1, Metric: 64}))
		fabric.flush("b")
		if got := fabric.nextHop("b", key); got != "a" {
			t.Fatalf("restart %d left the prefix with next hop %q, so the cap dropped a route this node already had", i+1, got)
		}
	}
}

// The per-neighbor share of the source table is charged to whoever caused the
// advertisement, and gcAt is refreshed by every advertisement, so an entry one
// neighbor created and another keeps alive would stay charged to the first
// forever. It is then refused a share it is not using, and since selectRoute
// rechecks feasibility, a refused origin is a route dropped rather than a
// route not learned.
func TestSourceChargeFollowsWhoeverKeepsItAlive(t *testing.T) {
	rt := newRouteTable(func(routeKey, routeSelection) {})
	key := routeKey{dest: netip.MustParsePrefix("fd00:1::/64")}
	now := time.Now()
	adv := advertisement{routerID: [8]byte{1}, seqno: 1, metric: 64}
	rt.observe(key, adv, "a", now)
	if rt.sourcesByPeer["a"] != 1 {
		t.Fatalf("the first advertisement charged %d to a, want one", rt.sourcesByPeer["a"])
	}

	// b takes over and keeps the entry alive past the point where a's own
	// advertisement would have been collected.
	for i := range 3 {
		now = now.Add(sourceGCTime - time.Second)
		rt.observe(key, adv, "b", now)
		rt.sweepSources(now)
		if rt.sourcesByPeer["a"] != 0 {
			t.Fatalf("after %d refreshes by b, a still holds %d of the table", i+1, rt.sourcesByPeer["a"])
		}
		if rt.sourcesByPeer["b"] != 1 {
			t.Fatalf("after %d refreshes, b holds %d of the table, want one", i+1, rt.sourcesByPeer["b"])
		}
	}
	if got := rt.originsBy[originShare{route: key, peer: "a"}]; got != 0 {
		t.Errorf("a still holds %d of the prefix it stopped advertising", got)
	}
}

// The per-prefix share stops one neighbor denying another the same prefix, but it
// does not stop one neighbor spending the whole table across many prefixes and
// denying every other neighbor every prefix. maxSourcesPerNeighbor bounds
// that, and refusing an origin refuses a route, because selectRoute rechecks
// feasibility for routes already stored.
func TestOneNeighborCannotSpendTheWholeSourceTable(t *testing.T) {
	rt := newRouteTable(func(routeKey, routeSelection) {})
	now := time.Now()
	adv := advertisement{routerID: [8]byte{1}, seqno: 1, metric: 64}
	for i := range maxSourcesPerNeighbor + 512 {
		key := routeKey{dest: netip.MustParsePrefix(fmt.Sprintf("fd00:%x:%x::/64", i>>16, i&0xffff))}
		if rt.feasible(key, adv, "flooder") {
			rt.observe(key, adv, "flooder", now)
		}
	}
	switch got := rt.sourcesByPeer["flooder"]; {
	case got > maxSourcesPerNeighbor:
		t.Errorf("one neighbor holds %d of the source table, past its share of %d", got, maxSourcesPerNeighbor)
	case got < maxSourcesPerNeighbor:
		t.Fatalf("only %d entries were recorded, so the flood never reached the table", got)
	}

	// And another neighbor's prefix is still learnable.
	fresh := routeKey{dest: netip.MustParsePrefix("fd00:ffff:ffff::/64")}
	if !rt.feasible(fresh, adv, "peer") {
		t.Error("a second neighbor was refused a prefix because the first had flooded the table")
	}
	if len(rt.sources) >= maxSources {
		t.Fatalf("the global cap was reached at %d entries, so this proves nothing about the share", len(rt.sources))
	}
}

// The global bound is the one that keeps the table from growing without limit
// when many neighbors each stay inside their own share. Nothing else caps the
// router-id dimension, which the sender chooses.
func TestSourceTableHasGlobalCeilingToo(t *testing.T) {
	rt := newRouteTable(func(routeKey, routeSelection) {})
	now := time.Now()
	key := routeKey{dest: netip.MustParsePrefix("fd00:1::/64")}
	// Enough neighbors that no per-neighbor share is reached first.
	for i := range maxSources + maxSourcesPerNeighbor {
		var id [8]byte
		binary.BigEndian.PutUint64(id[:], uint64(i)+1)
		adv := advertisement{routerID: id, seqno: 1, metric: 64}
		from := fmt.Sprintf("peer-%d", i/64)
		dest := netip.MustParsePrefix(fmt.Sprintf("fd00:%x:%x::/64", i>>16, i&0xffff))
		if rt.feasible(routeKey{dest: dest}, adv, from) {
			rt.observe(routeKey{dest: dest}, adv, from, now)
		}
	}
	if got := len(rt.sources); got > maxSources {
		t.Errorf("the source table holds %d entries, past its cap of %d", got, maxSources)
	} else if got < maxSources {
		t.Fatalf("only %d entries were recorded, so the flood never reached the cap", got)
	}
	if rt.feasible(key, advertisement{routerID: [8]byte{9, 9}, seqno: 1, metric: 64}, "late") {
		t.Error("a full source table still accepted a distance it has nowhere to record")
	}
}

// The per-neighbor share keeps one neighbor from turning RFC 8966 section
// 3.8.1.2 forwarding off for every other, and the global cap keeps the table
// bounded when many neighbors each stay inside their share. Its index
// carries a router id the sender writes into the packet, so nothing else
// bounds it.
func TestPendingSeqnoHasGlobalCeilingToo(t *testing.T) {
	speaker, _, _ := captureSpeaker(t, Config{})
	now := time.Now()
	speaker.mu.Lock()
	defer speaker.mu.Unlock()
	for i := range maxPendingSeqno + maxPendingSeqnoPerNeighbor {
		var id [8]byte
		binary.BigEndian.PutUint64(id[:], uint64(i)+1)
		index := sourceKey{route: routeKey{dest: netip.MustParsePrefix("fd00:1::/64")}, routerID: id}
		// A fresh asker every share, so no neighbor reaches its own limit.
		speaker.allowSeqnoRequest(index, 1, fmt.Sprintf("peer-%d", i/maxPendingSeqnoPerNeighbor), now)
	}
	switch got := len(speaker.pendingSeqno); {
	case got > maxPendingSeqno:
		t.Errorf("the speaker is forwarding %d requests, past its cap of %d", got, maxPendingSeqno)
	case got < maxPendingSeqno:
		t.Fatalf("only %d were recorded, so the flood never reached the cap", got)
	}
}

// "A node SHOULD repeat such a request a small number of times", RFC 8966
// section 3.8.2.1, and a neighbor's share of the repeat table has to come back
// when its repeats are spent. Holding it would let the ordinary route
// acquisition path fill one neighbor's share permanently.
func TestSpentRetryGivesItsNeighborTheShareBack(t *testing.T) {
	speaker, neighbor, _ := captureSpeaker(t, Config{})
	makeNeighborReachable(neighbor)
	now := time.Now()
	key := routeKey{dest: netip.MustParsePrefix("fd00:1::/64")}
	speaker.mu.Lock()
	defer speaker.mu.Unlock()
	speaker.rememberStarved(key, [8]byte{1}, 1, neighbor.peer.ID, now)
	if speaker.starveBy[neighbor.peer.ID] != 1 {
		t.Fatalf("the request charged %d to its neighbor, want one", speaker.starveBy[neighbor.peer.ID])
	}

	// Walk it through its whole budget. Nothing selects the prefix, so the
	// entry leaves only when the repeats are spent.
	for range seqnoRequestRetries + 1 {
		now = now.Add(seqnoRetryInitial * 8)
		speaker.retryStarvedLocked(now)
	}
	if len(speaker.starveRetries) != 0 {
		t.Fatalf("the entry outlived its %d repeats", seqnoRequestRetries)
	}
	if got := speaker.starveBy[neighbor.peer.ID]; got != 0 {
		t.Errorf("its neighbor still holds %d of its share for a request nothing repeats any more", got)
	}
}

func TestNoTransitAdvertisesOnlyWhatThisNodeOriginates(t *testing.T) {
	fabric := newRoutedFabric(t, Config{}, Routes{}, true, "a-b", "b-c")
	far := netip.MustParsePrefix("fd00:c::/64")
	own := netip.MustParsePrefix("fd00:b::/64")
	fabric.speakers["c"].Originate(far)
	fabric.speakers["b"].Originate(own)
	fabric.flush("c", "b", "a")

	// b still learns and forwards the route itself: this narrows what it says,
	// not what it knows, or the leaf could not reach the mesh at all.
	if got := fabric.nextHop("b", routeKey{dest: far}); got != "c" {
		t.Fatalf("b reaches the origin via %q, want \"c\"", got)
	}
	if peer, verdict, _ := fabric.meshes["b"].Routes.Resolve(netip.MustParseAddr("2001:db8::1"), far.Addr()); verdict != netstack.RoutePeer || peer.ID != "c" {
		t.Fatal("b did not install the route it learned, so it cannot use the mesh")
	}

	// What it must not do is pass it on.
	if got := updatesFor(t, fabric.tlvs("b", "a"), far); len(got) != 0 {
		t.Errorf("b relayed %d updates for a route it learned, so it is transit", len(got))
	}
	if got := fabric.nextHop("a", routeKey{dest: far}); got != "" {
		t.Errorf("a learned the relayed route via %q, so the leaf is carrying transit", got)
	}

	// And its own prefix still reaches the mesh, or the leaf is invisible.
	if got := fabric.nextHop("a", routeKey{dest: own}); got != "b" {
		t.Errorf("a reaches b's own prefix via %q, want \"b\"", got)
	}

	// A Route Request must be answered, RFC 8966 section 3.8.1.1, and the
	// honest answer from a node that will not carry the prefix is a
	// retraction rather than the silence an omission would produce. Appendix C
	// permits answering with infinity rather than with the route this node
	// holds: "any metric that is strictly monotonic, including one that
	// assigns an infinite metric to a selected subset of routes".
	fabric.inject("b", "a", EncodeRouteRequest(RouteRequest{AE: AEIPv6, Prefix: far}))
	answers := updatesFor(t, fabric.tlvs("b", "a"), far)
	if len(answers) == 0 {
		t.Fatal("a route request for a prefix this node will not carry drew no answer at all")
	}
	for _, update := range answers {
		if update.Metric != MetricInfinity {
			t.Errorf("the answer offered metric %d, want a retraction", update.Metric)
		}
	}
}

// The round-trip penalty has to reach selection through the speaker, not only
// through linkCost called directly. Deleting the one line that hands the cost
// parameters to the route table zeroes RTTCost, which makes RTTPenalty return
// zero and puts selection back exactly where it was before the penalty moved,
// while every unit test on the formula stays green. So this asserts the metric
// the route table actually selected, which is the number the penalty has to
// be inside of.
func TestSelectionCarriesTheRoundTripPenalty(t *testing.T) {
	weight := uint16(4096)
	window := dur(500 * time.Millisecond)
	// a route table built on the default mapping instead of the file's passes the first row alone
	for name, test := range map[string]struct {
		cfg    Config
		custom bool
	}{
		"the default mapping":         {Config{}, false},
		"a mapping of the file's own": {Config{Cost: CostOptions{RTT: RTTOptions{Weight: &weight, Max: &window}}}, true},
	} {
		t.Run(name, func(t *testing.T) {
			fabric := newMeshFabric(t, test.cfg, "a-b")
			dest := netip.MustParsePrefix("fd00:d::/64")
			key := routeKey{dest: dest}
			fabric.speakers["b"].Originate(dest)
			fabric.flush("b", "a")

			nominal := fabric.selected("a", key).cost
			if nominal == 0 || nominal == MetricInfinity {
				t.Fatalf("nothing was selected at cost %d, so this proves nothing", nominal)
			}

			// Four hundred milliseconds, well inside rtt-max, so the penalty is a
			// proportion rather than the ceiling and a wrong scale shows up as a wrong
			// number rather than as infinity.
			s := fabric.speakers["a"]
			s.mu.Lock()
			n := fabric.neighbor("a", "b")
			n.measuredRTT, n.haveRTT = 400*time.Millisecond, true
			n.rttExpiry = time.Now().Add(time.Hour)
			s.routes.sweepExpired(time.Now())
			s.mu.Unlock()

			penalty := test.cfg.CostEffective().RTTPenalty(400*time.Millisecond, true)
			if penalty == 0 {
				t.Fatal("the fixture produced no penalty, so this proves nothing")
			}
			if test.custom && penalty == DefaultCostParams().RTTPenalty(400*time.Millisecond, true) {
				t.Fatal("the configured mapping penalizes as the default does, so this proves nothing")
			}
			if got, want := fabric.selected("a", key).cost, nominal+penalty; got != want {
				t.Errorf("selection used cost %d, want %d, the %d it used before plus the %d penalty: it never reached the route table",
					got, want, nominal, penalty)
			}
		})
	}
}
