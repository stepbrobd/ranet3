// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

package transport

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/logtest"
)

// arrivalBudget is how long a test waits for a datagram it expects
// loopback takes far less even on a loaded machine
// and a datagram that never comes still fails the test, only later
const arrivalBudget = 5 * time.Second

// the waits of the transport tests
const (
	// silenceWait is how long a test listens for a datagram it expects never to arrive
	silenceWait = 20 * time.Millisecond
	// pollInterval is how often a test looks again at a counter or a queue it waits on
	pollInterval = 5 * time.Millisecond
	listenPoll   = time.Millisecond
	// settleWait gives the receive loop time to work through a flood before a test reads a counter that should stay still
	settleWait = 200 * time.Millisecond
)

// listenPeer opens a plain UDP socket standing in for "the peer" at the
// far end of a Mux, on the given loopback address (v4 or v6), used to
// verify what a Mux actually puts on the wire without needing a second
// Mux/full IKE session.
func listenPeer(t *testing.T, network, addr string) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP(network, &net.UDPAddr{IP: net.ParseIP(addr)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// warmReaders sends datagram to port on each family's loopback and waits for taken to read it, so each of a hub's receivers has taken its blocks before a test counts what a flood allocates
func warmReaders(t *testing.T, port int, datagram []byte, taken func() bool) {
	t.Helper()
	for _, family := range []struct{ network, addr string }{{"udp4", "127.0.0.1"}, {"udp6", "::1"}} {
		warm := listenPeer(t, family.network, family.addr)
		if _, err := warm.WriteToUDP(datagram, &net.UDPAddr{IP: net.ParseIP(family.addr), Port: port}); err != nil {
			t.Fatal(err)
		}
		if !taken() {
			t.Fatalf("the %s datagram sent before the count did not arrive", family.network)
		}
	}
}

func testSendESPBatch(t *testing.T, network, addr string) {
	peer := listenPeer(t, network, addr)
	peerAddr := peer.LocalAddr().(*net.UDPAddr)

	m := dial(t, peerAddr.IP, peerAddr.Port)

	// A batch larger than Bind's limit exercises the send path's splitting and
	// pending-batch handling as well as the ordinary batched send path.
	const n = 200
	batch := make([][]byte, n)
	for i := range n {
		batch[i] = []byte{byte(i), byte(i >> 8)}
	}
	if err := m.SendESPBatch(batch); err != nil {
		t.Fatalf("SendESPBatch: %v", err)
	}

	got := map[int]bool{}
	buf := make([]byte, 64)
	peer.SetReadDeadline(time.Now().Add(arrivalBudget))
	for i := range n {
		rn, _, err := peer.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("read %d/%d: %v", i, n, err)
		}
		if rn != 2 {
			t.Fatalf("unexpected packet length %d, want 2", rn)
		}
		got[int(buf[0])|int(buf[1])<<8] = true
	}
	if len(got) != n {
		t.Fatalf("got %d distinct packets, want %d", len(got), n)
	}
}

func TestSendESPBatchIPv4(t *testing.T) {
	testSendESPBatch(t, "udp4", "127.0.0.1")
}

func TestSendESPBatchIPv6(t *testing.T) {
	testSendESPBatch(t, "udp6", "::1")
}

func TestHubFailureIsTerminal(t *testing.T) {
	hub, err := NewHub(0, Runtime{Prepare: testPrepare()})
	if err != nil {
		t.Fatal(err)
	}
	mux, err := hub.NewMux(net.IPv4(127, 0, 0, 1), 4500)
	if err != nil {
		t.Fatal(err)
	}
	cause := errors.New("receive failed")
	hub.fail(cause)

	if _, err := newESPReader(mux).next(time.Now().Add(arrivalBudget)); !errors.Is(err, cause) {
		t.Fatalf("existing mux error = %v, want %v", err, cause)
	}
	if _, err := hub.NewMux(net.IPv4(127, 0, 0, 1), 4501); err == nil {
		t.Fatal("failed hub accepted a new mux")
	}
	if err := hub.Close(); err != nil {
		t.Fatalf("second terminal transition returned an error: %v", err)
	}
}

// an IKE send on a mux its own Close closed answers ErrClosed and puts nothing on the wire, though the hub it shares stays open
func TestIKESendOnAClosedMuxAnswersErrClosedAndSendsNothing(t *testing.T) {
	for _, send := range []struct {
		name string
		send func(*Mux, []byte) error
	}{
		{"SendIKE", (*Mux).SendIKE},
		{"SendIKETo", func(m *Mux, b []byte) error { return m.SendIKETo(b, m.Endpoint()) }},
	} {
		t.Run(send.name, func(t *testing.T) {
			peer := listenPeer(t, "udp4", "127.0.0.1")
			at := peer.LocalAddr().(*net.UDPAddr)
			mux := dial(t, at.IP, at.Port)
			if err := mux.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case <-mux.hub.Done():
				t.Fatal("closing the mux closed the hub it shares")
			default:
			}
			if err := send.send(mux, []byte("after the close")); !errors.Is(err, ErrClosed) {
				t.Errorf("%s on the closed mux answered %v, want ErrClosed", send.name, err)
			}
			buf := make([]byte, 64)
			peer.SetReadDeadline(time.Now().Add(silenceWait))
			if n, _, err := peer.ReadFromUDP(buf); err == nil {
				t.Errorf("%s on the closed mux put %q on the wire", send.name, buf[:n])
			}
		})
	}
}

// a send on a mux its own Close or its hub's closed answers ErrClosed, and one on a hub whose read failed answers that failure
// registering an SPI on any of them answers ErrClosed
func TestSendOnAClosedMuxAnswersErrClosed(t *testing.T) {
	for _, closing := range []struct {
		name   string
		close  func(*Hub, *Mux)
		closed bool
	}{
		{"its own Close", func(_ *Hub, m *Mux) { m.Close() }, true},
		{"its hub's Close", func(h *Hub, _ *Mux) { h.Close() }, true},
		{"its hub's failed read", func(h *Hub, _ *Mux) { h.readFailed(errors.New("receive failed")) }, false},
	} {
		t.Run(closing.name, func(t *testing.T) {
			hub, err := NewHub(0, Runtime{Prepare: testPrepare()})
			if err != nil {
				t.Fatal(err)
			}
			defer hub.Close()
			mux, err := hub.NewMux(net.IPv4(127, 0, 0, 1), 4500)
			if err != nil {
				t.Fatal(err)
			}
			closing.close(hub, mux)
			if err := mux.SendESPBatch([][]byte{{0, 0, 0, 1}}); errors.Is(err, ErrClosed) != closing.closed {
				t.Errorf("the send answered %v, ErrClosed %t, want %t", err, errors.Is(err, ErrClosed), closing.closed)
			}
			if err := mux.RegisterESP(1); !errors.Is(err, ErrClosed) {
				t.Errorf("registering an ESP SPI answered %v, want ErrClosed", err)
			}
			if err := mux.RegisterIKE(1); !errors.Is(err, ErrClosed) {
				t.Errorf("registering an IKE SPI answered %v, want ErrClosed", err)
			}
		})
	}
}

func TestConcurrentESPReceiveCarriesDispatchOrder(t *testing.T) {
	var pool blockPool
	m := &Mux{espCh: make(chan *Received, 2), done: make(chan struct{})}
	if !m.dispatchESP(testBatch(&pool, []byte("first"))) || !m.dispatchESP(testBatch(&pool, []byte("second"))) {
		t.Fatal("dispatch unexpectedly dropped a batch")
	}

	type received struct {
		ticket  uint64
		packets [][]byte
		err     error
	}
	results := make(chan received, 2)
	for range 2 {
		go func() {
			batch, err := m.RecvESPBatchConcurrent()
			if err != nil {
				results <- received{err: err}
				return
			}
			results <- received{ticket: batch.Ticket(), packets: clonedPackets(batch)}
		}()
	}
	byTicket := make(map[uint64]string, 2)
	for range 2 {
		got := <-results
		if got.err != nil {
			t.Fatal(got.err)
		}
		byTicket[got.ticket] = string(got.packets[0])
	}
	if byTicket[0] != "first" || byTicket[1] != "second" {
		t.Fatalf("received tickets = %v, want map[0:first 1:second]", byTicket)
	}
}

func TestDroppedESPBatchDoesNotLeaveTicketGap(t *testing.T) {
	var pool blockPool
	m := &Mux{espCh: make(chan *Received, 1), done: make(chan struct{})}
	if !m.dispatchESP(testBatch(&pool, []byte("accepted"))) {
		t.Fatal("first dispatch was dropped")
	}
	if m.dispatchESP(testBatch(&pool, []byte("dropped"))) {
		t.Fatal("dispatch to a full queue succeeded")
	}
	batch, err := m.RecvESPBatchConcurrent()
	if err != nil {
		t.Fatal(err)
	}
	batch.Release()
	if !m.dispatchESP(testBatch(&pool, []byte("next"))) {
		t.Fatal("dispatch after draining was dropped")
	}
	batch, err = m.RecvESPBatchConcurrent()
	if err != nil {
		t.Fatal(err)
	}
	if ticket := batch.Ticket(); ticket != 1 {
		t.Fatalf("ticket after a dropped batch = %d, want 1", ticket)
	}
}

// TestSendIKEUnbatchedAndMarked confirms SendIKE still writes immediately
// (not queued through the ESP batching path) and always carries the
// 4-byte non-ESP marker, including for what would be the very first
// IKE_SA_INIT request.
func TestSendIKEUnbatchedAndMarked(t *testing.T) {
	peer := listenPeer(t, "udp4", "127.0.0.1")
	peerAddr := peer.LocalAddr().(*net.UDPAddr)

	m := dial(t, peerAddr.IP, peerAddr.Port)

	payload := []byte("fake ike header")
	if err := m.SendIKE(payload); err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, 64)
	peer.SetReadDeadline(time.Now().Add(arrivalBudget))
	n, _, err := peer.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("SendIKE should be written immediately, not queued: %v", err)
	}
	if n != nonESPMarkerLen+len(payload) {
		t.Fatalf("got %d bytes, want %d", n, nonESPMarkerLen+len(payload))
	}
	for _, b := range buf[:nonESPMarkerLen] {
		if b != 0 {
			t.Fatalf("expected a 4-byte zero marker, got %x", buf[:nonESPMarkerLen])
		}
	}
	if string(buf[nonESPMarkerLen:n]) != string(payload) {
		t.Fatalf("payload mismatch: got %q want %q", buf[nonESPMarkerLen:n], payload)
	}
}

// a mux follows a request's endpoint for what it sends next, whichever end dialed
func TestSendIKEToReceivedSourceEndpoint(t *testing.T) {
	for _, accepted := range []bool{false, true} {
		t.Run(fmt.Sprintf("accepted %v", accepted), func(t *testing.T) {
			configured := listenPeer(t, "udp4", "127.0.0.1")
			rebound := listenPeer(t, "udp4", "127.0.0.1")
			configuredAddr := configured.LocalAddr().(*net.UDPAddr)
			hub, err := NewHub(0, Runtime{Prepare: testPrepare()})
			if err != nil {
				t.Fatal(err)
			}
			defer hub.Close()
			dst := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: hub.LocalAddr().(*net.UDPAddr).Port}
			const spiI = uint64(0x0102030405060708)
			request := make([]byte, 28)
			binary.BigEndian.PutUint64(request[:8], spiI)
			var m *Mux
			if accepted {
				// as a responder makes its mux
				unclaimed := hub.Listen()
				if _, err := configured.WriteToUDP(withMarker(request), dst); err != nil {
					t.Fatal(err)
				}
				select {
				case first := <-unclaimed:
					m, err = hub.NewMuxTo(first.Endpoint)
				case <-time.After(arrivalBudget):
					t.Fatal("the opening datagram did not arrive")
				}
			} else {
				m, err = hub.NewMux(configuredAddr.IP, configuredAddr.Port)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			if err := m.RegisterIKE(spiI); err != nil {
				t.Fatal(err)
			}
			if _, err := rebound.WriteToUDP(withMarker(request), dst); err != nil {
				t.Fatal(err)
			}
			_, source, err := m.RecvIKEFromUntil(time.Now().Add(arrivalBudget))
			if err != nil {
				t.Fatal(err)
			}
			if err := m.SendIKETo([]byte("response"), source); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 64)
			rebound.SetReadDeadline(time.Now().Add(arrivalBudget))
			n, _, err := rebound.ReadFromUDP(buf)
			if err != nil || string(buf[nonESPMarkerLen:n]) != "response" {
				t.Fatalf("rebound endpoint response = %q, %v", buf[:n], err)
			}
			if !m.AdoptEndpoint(source) {
				t.Error("adopting another endpoint reported no move")
			}
			if err := m.SendIKE([]byte("future")); err != nil {
				t.Fatal(err)
			}
			want, other := rebound, configured
			want.SetReadDeadline(time.Now().Add(arrivalBudget))
			n, _, err = want.ReadFromUDP(buf)
			if err != nil || string(buf[nonESPMarkerLen:n]) != "future" {
				t.Fatalf("the next request reached %s as %q, %v", want.LocalAddr(), buf[:n], err)
			}
			other.SetReadDeadline(time.Now().Add(silenceWait))
			if _, _, err := other.ReadFromUDP(buf); err == nil {
				t.Fatalf("the next request also reached %s", other.LocalAddr())
			}
		})
	}
}

func withMarker(payload []byte) []byte {
	return append(make([]byte, nonESPMarkerLen), payload...)
}

func testRecvESPBatch(t *testing.T, network, addr string) {
	server := listenPeer(t, network, addr)
	serverAddr := server.LocalAddr().(*net.UDPAddr)

	m := dial(t, serverAddr.IP, serverAddr.Port)
	if err := m.RegisterESP(0xaabbccdd); err != nil {
		t.Fatal(err)
	}
	clientAddr := m.LocalAddr().(*net.UDPAddr)
	// the hub binds the wildcard, which is no destination
	dst := &net.UDPAddr{IP: net.ParseIP(addr), Port: clientAddr.Port}

	// Sent back-to-back with no synchronization, so receiveLoop's batch read
	// has a real chance to pick up more than one of these in a single
	// call. This is the actual code path under test.
	const n = 200
	for i := range n {
		pkt := []byte{0xaa, 0xbb, 0xcc, 0xdd, byte(i), byte(i >> 8), 0, 1}
		if _, err := server.WriteToUDP(pkt, dst); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
	}

	got := map[int]bool{}
	reader := newESPReader(m)
	for i := range n {
		pkt, err := reader.next(time.Now().Add(arrivalBudget))
		if err != nil {
			t.Fatalf("read ESP %d/%d: %v", i, n, err)
		}
		got[int(pkt[4])|int(pkt[5])<<8] = true
	}
	if len(got) != n {
		t.Fatalf("got %d distinct packets, want %d", len(got), n)
	}
}

func TestRecvESPBatchIPv4(t *testing.T) {
	testRecvESPBatch(t, "udp4", "127.0.0.1")
}

func TestRecvESPBatchIPv6(t *testing.T) {
	testRecvESPBatch(t, "udp6", "::1")
}

// TestRecvESPAndIKEDemux confirms the receive-side demux (marker present
// -> IKE, absent -> ESP) still works correctly regardless of whether the
// sender used a batched or unbatched write. It's a plain UDP receiver on
// this end either way, unaffected by how the peer chose to send.
func TestRecvESPAndIKEDemux(t *testing.T) {
	server, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	serverAddr := server.LocalAddr().(*net.UDPAddr)

	m := dial(t, serverAddr.IP, serverAddr.Port)
	if err := m.RegisterESP(0xaabbccdd); err != nil {
		t.Fatal(err)
	}
	if err := m.RegisterIKE(0x696b650000000000); err != nil {
		t.Fatal(err)
	}

	clientAddr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: m.LocalAddr().(*net.UDPAddr).Port}
	espPkt := []byte{0xaa, 0xbb, 0xcc, 0xdd, 0, 0, 0, 1, 'e', 's', 'p'}
	if _, err := server.WriteToUDP(espPkt, clientAddr); err != nil {
		t.Fatal(err)
	}
	ikePkt := append([]byte{0, 0, 0, 0}, append([]byte("ike"), make([]byte, 5)...)...)
	if _, err := server.WriteToUDP(ikePkt, clientAddr); err != nil {
		t.Fatal(err)
	}

	got, err := newESPReader(m).next(time.Now().Add(arrivalBudget))
	if err != nil {
		t.Fatalf("read ESP: %v", err)
	}
	if string(got) != string(espPkt) {
		t.Fatalf("ESP payload mismatch: got %x want %x", got, espPkt)
	}
	gotIKE, err := m.RecvIKE()
	if err != nil {
		t.Fatalf("RecvIKE: %v", err)
	}
	if string(gotIKE[:3]) != "ike" {
		t.Fatalf("IKE payload mismatch: got %q want %q", gotIKE[:3], "ike")
	}
}

func TestHubRoutesBySPIAndMuxCloseDoesNotCloseHub(t *testing.T) {
	server := listenPeer(t, "udp4", "127.0.0.1")
	serverAddr := server.LocalAddr().(*net.UDPAddr)
	hub, err := NewHub(0, Runtime{Prepare: testPrepare()})
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	first, err := hub.NewMux(serverAddr.IP, serverAddr.Port)
	if err != nil {
		t.Fatal(err)
	}
	second, err := hub.NewMux(serverAddr.IP, serverAddr.Port)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if err := first.RegisterIKE(1); err != nil {
		t.Fatal(err)
	}
	if err := second.RegisterESP(2); err != nil {
		t.Fatal(err)
	}

	dst := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: hub.LocalAddr().(*net.UDPAddr).Port}
	ikePkt := append([]byte{0, 0, 0, 0}, append([]byte{0, 0, 0, 0, 0, 0, 0, 1}, []byte("ike")...)...)
	if _, err := server.WriteToUDP(ikePkt, dst); err != nil {
		t.Fatal(err)
	}
	if got, err := first.RecvIKEUntil(time.Now().Add(arrivalBudget)); err != nil || string(got) != string(ikePkt[4:]) {
		t.Fatalf("RecvIKE = %x, %v", got, err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	espPkt := []byte{0, 0, 0, 2, 'e', 's', 'p'}
	if _, err := server.WriteToUDP(espPkt, dst); err != nil {
		t.Fatal(err)
	}
	if got, err := newESPReader(second).next(time.Now().Add(arrivalBudget)); err != nil || string(got) != string(espPkt) {
		t.Fatalf("read ESP = %x, %v", got, err)
	}
}

func TestListenDeliversUnclaimedIKEAndNewMuxToAnswers(t *testing.T) {
	h, err := NewHub(0, Runtime{Prepare: testPrepare()})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	unclaimed := h.Listen()

	peer := listenPeer(t, "udp4", "127.0.0.1")
	dst := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: h.LocalAddr().(*net.UDPAddr).Port}
	const spiI = uint64(0x1122334455667788)
	request := make([]byte, 28)
	binary.BigEndian.PutUint64(request[:8], spiI)
	if _, err := peer.WriteToUDP(withMarker(request), dst); err != nil {
		t.Fatal(err)
	}

	var first Unclaimed
	select {
	case first = <-unclaimed:
	case <-time.After(arrivalBudget):
		t.Fatal("unclaimed IKE datagram was not delivered")
	}
	if binary.BigEndian.Uint64(first.Raw[:8]) != spiI {
		t.Fatalf("unclaimed SPI = %x", first.Raw[:8])
	}

	// A responder learns the peer's address only from this datagram, so the
	// mux it answers on is created from the endpoint rather than from config.
	m, err := h.NewMuxTo(first.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if err := m.RegisterIKE(spiI); err != nil {
		t.Fatal(err)
	}
	if err := m.SendIKE([]byte("response")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	peer.SetReadDeadline(time.Now().Add(arrivalBudget))
	n, _, err := peer.ReadFromUDP(buf)
	if err != nil || string(buf[nonESPMarkerLen:n]) != "response" {
		t.Fatalf("response = %q, %v", buf[:n], err)
	}

	// Once registered, the same SPI reaches the mux instead of the listener.
	if _, err := peer.WriteToUDP(withMarker(request), dst); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.RecvIKEFromUntil(time.Now().Add(arrivalBudget)); err != nil {
		t.Fatalf("registered SPI did not reach the mux: %v", err)
	}
	select {
	case <-unclaimed:
		t.Fatal("a claimed SPI was still delivered to the listener")
	default:
	}
}

// a responder stopped and started again answers only handshakes that arrived while it was on
func TestStoppedListenDropsWhatItQueuedAndQueuesNothingUntilListenAgain(t *testing.T) {
	h, err := NewHub(0, Runtime{Prepare: testPrepare()})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	unclaimed := h.Listen()
	peer := listenPeer(t, "udp4", "127.0.0.1")
	dst := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: h.LocalAddr().(*net.UDPAddr).Port}
	send := func(spi uint64) {
		t.Helper()
		request := make([]byte, 28)
		binary.BigEndian.PutUint64(request[:8], spi)
		if _, err := peer.WriteToUDP(withMarker(request), dst); err != nil {
			t.Fatal(err)
		}
	}
	waitFor := func(what string, done func() bool) {
		t.Helper()
		for deadline := time.Now().Add(arrivalBudget); !done(); time.Sleep(listenPoll) {
			if time.Now().After(deadline) {
				t.Fatalf("%s within %s", what, arrivalBudget)
			}
		}
	}

	send(1)
	waitFor("the first datagram was not queued", func() bool { return len(unclaimed) == 1 })
	h.StopListening()
	refused := h.Refused()
	send(2)
	waitFor("the datagram sent while stopped was not read", func() bool { return h.Refused() > refused })
	if len(unclaimed) != 1 {
		t.Fatal("a datagram sent while stopped was queued")
	}

	again := h.Listen()
	send(3)
	select {
	case got := <-again:
		if spi := binary.BigEndian.Uint64(got.Raw[:8]); spi != 3 {
			t.Fatalf("the restarted listener read SPI %d, want only the 3 sent after it started", spi)
		}
	case <-time.After(arrivalBudget):
		t.Fatal("the restarted listener was not delivered the datagram sent after it started")
	}
}

func TestMuxOnCloseRunsOnceAndRunsImmediatelyAfterClose(t *testing.T) {
	for _, closeHub := range []bool{false, true} {
		name := "mux"
		if closeHub {
			name = "hub"
		}
		t.Run(name, func(t *testing.T) {
			server := listenPeer(t, "udp4", "127.0.0.1")
			address := server.LocalAddr().(*net.UDPAddr)
			hub, err := NewHub(0, Runtime{Prepare: testPrepare()})
			if err != nil {
				t.Fatal(err)
			}
			defer hub.Close()
			mux, err := hub.NewMux(address.IP, address.Port)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			mux.OnClose(func() { calls++ })
			if closeHub {
				err = hub.Close()
			} else {
				err = mux.Close()
			}
			if err != nil {
				t.Fatal(err)
			}
			_ = mux.Close()
			_ = hub.Close()
			if calls != 1 {
				t.Errorf("close callback ran %d times, want 1", calls)
			}
			mux.OnClose(func() { calls++ })
			if calls != 2 {
				t.Errorf("callback added after close has run %d times in total, want 2", calls)
			}
		})
	}
}

func TestHubDoneIsClosedOnFailure(t *testing.T) {
	h, err := NewHub(0, Runtime{Prepare: testPrepare()})
	if err != nil {
		t.Fatal(err)
	}
	h.Listen()
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-h.Done():
	case <-time.After(arrivalBudget):
		t.Fatal("Done was not closed")
	}
}

// An ESP SPI is cleartext on the wire and the receive queue is filled before
// anything is authenticated, so whoever has seen one packet from a peer can
// aim a flood at it. The batch count bounds nothing on its own: one batch
// holds a view of up to espSendBatch receive buffers.
func TestESPReceiveQueueIsBoundedInBytes(t *testing.T) {
	var pool blockPool
	m := &Mux{espCh: make(chan *Received, espChanSize), done: make(chan struct{})}
	packet := make([]byte, 1)
	held, accepted := 0, 0
	for range espChanSize {
		if !m.hasRoomForESP(readBufferSize) {
			break
		}
		if !m.dispatchESP(testBatch(&pool, packet)) {
			break
		}
		held += readBufferSize
		accepted++
	}
	if accepted == espChanSize {
		t.Fatal("the queue filled to its batch count, so nothing bounded its bytes")
	}
	if held > espHeldBytes {
		t.Fatalf("the queue holds %d bytes, want at most %d", held, espHeldBytes)
	}

	// Releasing has to give the budget back, or the queue shrinks to nothing
	// over the life of a session.
	for range accepted {
		batch, err := m.RecvESPBatchConcurrent()
		if err != nil {
			t.Fatal(err)
		}
		batch.Release()
	}
	if got := m.espHeld.Load(); got != 0 {
		t.Fatalf("%d bytes are still charged after every batch was released", got)
	}
	if !m.hasRoomForESP(readBufferSize) {
		t.Fatal("a released queue still reports itself full")
	}
}

// Hub.Listen's contract is that a full queue drops the datagram rather than
// blocking the receive loop, because an unauthenticated peer must not be able
// to stall the dataplane. The copy onto the heap has to come after that
// decision, or the flood is paid for in allocation whether it is kept or not.
func TestFloodOfUnclaimedIKEDatagramsIsNotCopied(t *testing.T) {
	hub, err := NewHub(0, Runtime{Prepare: testPrepare()})
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	unclaimed := hub.Listen()

	peer := listenPeer(t, "udp4", "127.0.0.1")
	dst := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: hub.LocalAddr().(*net.UDPAddr).Port}
	// An IKE_SA_INIT-shaped datagram for an SA no mux owns, at the largest
	// size a single UDP datagram carries on loopback.
	datagram := withMarker(make([]byte, 8192))
	binary.BigEndian.PutUint64(datagram[nonESPMarkerLen:], 0x1122334455667788)
	warmReaders(t, dst.Port, datagram, func() bool {
		select {
		case <-unclaimed:
			return true
		case <-time.After(arrivalBudget):
			return false
		}
	})

	var allocated uint64
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for range 2000 {
		if _, err := peer.WriteToUDP(datagram, dst); err != nil {
			t.Fatal(err)
		}
	}
	// Give the receive loop time to drop what it cannot keep.
	deadline := time.Now().Add(arrivalBudget)
	for time.Now().Before(deadline) && len(unclaimed) < cap(unclaimed) {
		time.Sleep(pollInterval)
	}
	runtime.ReadMemStats(&after)
	allocated = after.TotalAlloc - before.TotalAlloc

	// The queue holds a bounded number, and everything past it costs nothing but
	// the receive buffer it already had. Copying every datagram would be
	// 2000 * 8192 bytes, so half of that separates the two outcomes by a wide
	// margin in both directions and leaves room for whatever else a sandbox
	// allocates while this runs.
	if budget := uint64(2000*len(datagram)) / 2; allocated > budget {
		t.Errorf("a flood of %d dropped datagrams allocated %d bytes, want well under %d",
			2000, allocated, budget)
	}
}

// The same contract one layer in. A peer that has completed a handshake has a
// mux, so its datagrams are demultiplexed onto that mux's own queue and never
// reach Hub.Listen: the flood that costs something is aimed at ikeCh, which
// holds sixteen. The copy has to come after the queue is tested there too.
func TestFloodOnMuxIKEQueueIsNotCopied(t *testing.T) {
	hub, err := NewHub(0, Runtime{Prepare: testPrepare()})
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	mux, err := hub.NewMux(net.ParseIP("127.0.0.1"), 9)
	if err != nil {
		t.Fatal(err)
	}
	defer mux.Close()
	const spi = uint64(0x1122334455667788)
	if err := mux.RegisterIKE(spi); err != nil {
		t.Fatal(err)
	}

	peer := listenPeer(t, "udp4", "127.0.0.1")
	dst := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: hub.LocalAddr().(*net.UDPAddr).Port}
	datagram := withMarker(make([]byte, 8192))
	binary.BigEndian.PutUint64(datagram[nonESPMarkerLen:], spi)

	warmReaders(t, dst.Port, datagram, func() bool {
		select {
		case <-mux.IKE():
			return true
		case <-time.After(arrivalBudget):
			return false
		}
	})

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for range 2000 {
		if _, err := peer.WriteToUDP(datagram, dst); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(arrivalBudget)
	for time.Now().Before(deadline) && len(mux.IKE()) < cap(mux.IKE()) {
		time.Sleep(pollInterval)
	}
	runtime.ReadMemStats(&after)
	allocated := after.TotalAlloc - before.TotalAlloc

	// ikeCh holds sixteen, so everything past that costs nothing but the
	// receive buffer the loop already had. Copying every datagram would be
	// 2000 * 8192 bytes, and half of that separates the two outcomes widely in
	// both directions.
	if budget := uint64(2000*len(datagram)) / 2; allocated > budget {
		t.Errorf("a flood of %d dropped datagrams allocated %d bytes, want well under %d",
			2000, allocated, budget)
	}
}

// The byte bound is enforced twice and the two are not interchangeable.
// dispatchESP decides, under the same lock the receive-order ticket is taken
// with, which makes it right when a hub's IPv4 and IPv6 receive loops arrive
// at once. hasRoomForESP is consulted before a batch takes its blocks,
// so a batch that is about to be dropped never holds one. A test that calls
// the two in sequence and stops on whichever refuses first cannot say which
// one is enforcing, so each is driven alone here.
func TestEachESPByteBoundRefusesOnItsOwn(t *testing.T) {
	packet := make([]byte, 1)
	t.Run("dispatchESP", func(t *testing.T) {
		var pool blockPool
		m := &Mux{espCh: make(chan *Received, espChanSize), done: make(chan struct{})}
		accepted := 0
		// Deliberately not consulting hasRoomForESP: this is the check that
		// has to hold on its own.
		for range espChanSize {
			if !m.dispatchESP(testBatch(&pool, packet)) {
				break
			}
			accepted++
		}
		if accepted == espChanSize {
			t.Fatal("the queue filled to its batch count, so dispatchESP bounded no bytes")
		}
		if got := m.espHeld.Load(); got > espHeldBytes {
			t.Fatalf("the queue holds %d bytes, want at most %d", got, espHeldBytes)
		}
	})
	t.Run("hasRoomForESP", func(t *testing.T) {
		m := &Mux{espCh: make(chan *Received, espChanSize), done: make(chan struct{})}
		// Charged the way a queued batch charges it, without going through
		// dispatchESP, so only the check before the blocks can notice.
		m.espHeld.Store(espHeldBytes - readBufferSize)
		if !m.hasRoomForESP(readBufferSize) {
			t.Error("a batch that exactly fits was refused")
		}
		if m.hasRoomForESP(readBufferSize + 1) {
			t.Error("a batch one byte past the budget was accepted")
		}
		m.espHeld.Store(espHeldBytes)
		if m.hasRoomForESP(1) {
			t.Error("a full queue accepted another byte")
		}
	})
}

// RFC 7296 section 3.1 on the initiator's SPI: "This value MUST NOT be zero."
// A mux claiming it would be handed every datagram carrying one, which is the
// same reason the ESP side refuses a zero SPI.
func TestZeroSPIIsRefusedOnBothProtocols(t *testing.T) {
	hub, err := NewHub(0, Runtime{Prepare: testPrepare()})
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	mux, err := hub.NewMux(net.IPv4(127, 0, 0, 1), 4500)
	if err != nil {
		t.Fatal(err)
	}
	if err := mux.RegisterIKE(0); err == nil {
		t.Error("a mux claimed IKE SPI zero, which RFC 7296 section 3.1 forbids a peer from sending")
	}
	if err := mux.RegisterESP(0); err == nil {
		t.Error("a mux claimed ESP SPI zero")
	}
	// A real SPI is still taken, so the refusal is the zero rather than the
	// registration.
	if err := mux.RegisterIKE(1); err != nil {
		t.Errorf("a nonzero IKE SPI was refused: %v", err)
	}
}

// A datagram refused because its session's receive queue was full or held all
// its receive buffers is the only signal that this node is behind on receive
// rather than losing packets on the wire, and anyone who can reach the port can
// cause one. An operator reads the count, and the log line is rate limited
// because one receive loop serves every session on the hub and a line per
// datagram is a synchronous write to stderr per packet.
func TestFullReceiveQueueIsCountedAndReportedOnce(t *testing.T) {
	logs := captureTransportLogs(t)
	hub, err := NewHub(0, Runtime{Prepare: testPrepare()})
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	if got := hub.Dropped(); got != 0 {
		t.Fatalf("a fresh hub has already dropped %d", got)
	}

	const dropped = 500
	const dropLine = "transport refused datagrams because their session's receive queue was full or held all its receive buffers"
	for range dropped {
		hub.noteDrop(1, "a peer's ESP receive queue")
	}
	if got := hub.Dropped(); got != dropped {
		t.Errorf("the hub counted %d of %d refused datagrams", got, dropped)
	}
	if got := bytes.Count(logs.Bytes(), []byte(dropLine)); got != 1 {
		t.Errorf("%d datagrams produced %d log lines, want one", dropped, got)
	}

	// Past the interval it says so again, so a queue that stays full is not
	// silent for the life of the process.
	hub.reported.Store(hub.reported.Load() - int64(dropReportInterval))
	hub.noteDrop(1, "a peer's ESP receive queue")
	if got := bytes.Count(logs.Bytes(), []byte(dropLine)); got != 2 {
		t.Errorf("the report never came back after the interval: %d lines", got)
	}
}

func captureTransportLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logs bytes.Buffer
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(&logs, nil)))
	return &logs
}

// The SPI is cleartext in every datagram, so anyone who can reach the port can
// send one this node has nowhere to put. An operator needs to be able to tell
// that from silence, and from a receive path that is merely behind, which is
// what the other counter means.
func TestDatagramsWithNowhereToGoAreCounted(t *testing.T) {
	hub, err := NewHub(0, Runtime{Prepare: testPrepare()})
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	sender, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", strconv.Itoa(hub.LocalAddr().(*net.UDPAddr).Port)))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()

	for name, raw := range map[string][]byte{
		"too short for an spi":      {1, 2},
		"non-esp marked but short":  {0, 0, 0, 0, 1, 2, 3},
		"an esp spi nothing claims": {9, 9, 9, 9, 0, 0, 0, 1, 0, 0, 0, 0},
		"an ike spi nothing claims": {0, 0, 0, 0, 7, 7, 7, 7, 7, 7, 7, 7, 0, 0, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			before := hub.Refused()
			if _, err := sender.Write(raw); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(arrivalBudget)
			for hub.Refused() == before {
				if time.Now().After(deadline) {
					t.Fatal("the datagram was discarded without being counted, so a flood reads as silence")
				}
				time.Sleep(pollInterval)
			}
			// One datagram, one count: a counter that moves is not the same
			// as a counter that is right, and the HELP text says datagrams.
			if got := hub.Refused() - before; got != 1 {
				t.Errorf("one datagram raised the counter by %d", got)
			}
			if hub.Dropped() != 0 {
				t.Errorf("it also raised the counter of dropped datagrams to %d, which means something else", hub.Dropped())
			}
		})
	}
}

// refusedAs is a read's refusals holding n of cause alone
func refusedAs(cause refusal, n int) refusals {
	var r refusals
	r.add(cause, n)
	return r
}

// refusedByLabel maps each label of ranet3_receive_refused_total to the datagrams h refused under it, leaving out the labels it counted none under
func refusedByLabel(h *Hub) map[string]uint64 {
	out := map[string]uint64{}
	for i, n := range h.Refusals() {
		if n != 0 {
			out[RefusalCauses[i]] = n
		}
	}
	return out
}

// The socket layer refuses datagrams the hub never sees: on linux a GRO
// control message that will not parse, and a reply source that will not
// either. They are reported back through the receive function so the same
// counter carries them, and an operator reading it gets one number for
// "arrived here and went nowhere" rather than two halves of one.
// each read's refusals count under their own labels, the second read's added to the first's
func TestWhatTheReceiverRefusedReachesTheCounter(t *testing.T) {
	h := &Hub{bind: closedBind{}, muxes: make(map[*Mux]struct{}), done: make(chan struct{}), started: time.Now()}
	h.tables.Store(&spiTables{ike: map[uint64]*Mux{}, esp: map[uint32]*Mux{}})
	h.reported.Store(-int64(dropReportInterval))
	done := make(chan struct{})
	calls := 0
	go func() {
		defer close(done)
		h.receiveLoop(func(_ *blockPool, _ [][]byte, _ []int, _ []Endpoint, _ []receiveRecord, refused *refusals) (int, error) {
			calls++
			switch calls {
			case 1:
				refused.add(refusedTruncated, 3)
				refused.add(refusedControl, 2)
				refused.add(refusedEndpoint, 1)
			case 2:
				refused.add(refusedEndpoint, 3)
			default:
				return 0, errors.New("closed")
			}
			return 0, nil
		}, h.readFailed)
	}()
	<-done
	if got := h.Refused(); got != 9 {
		t.Errorf("the hub counted %d of the 9 datagrams its receiver refused", got)
	}
	if got, want := refusedByLabel(h), map[string]uint64{"truncated": 3, "control": 2, "endpoint": 4}; !maps.Equal(got, want) {
		t.Errorf("the hub counted %v by label, want %v", got, want)
	}
	if got := h.Dropped(); got != 0 {
		t.Errorf("it also raised the counter of dropped datagrams to %d, which means something else", got)
	}
}

// each datagram the demultiplexing refuses is counted under the cause of its arm, on a listening hub whose queue of unclaimed IKE datagrams is full
// one too short to name an SPI, an IKE one too short to name its SPI, one of an SA no mux holds with no endpoint, one with an endpoint for the full queue, and ESP of an SPI no mux holds
// beside the keepalive, which counts as none of them
func TestEachRefusalIsCountedUnderItsCause(t *testing.T) {
	h := &Hub{bind: closedBind{}, muxes: make(map[*Mux]struct{}), done: make(chan struct{}), started: time.Now()}
	h.tables.Store(&spiTables{ike: map[uint64]*Mux{}, esp: map[uint32]*Mux{}, listen: make(chan Unclaimed)})
	h.reported.Store(-int64(dropReportInterval))
	ike := binary.BigEndian.AppendUint64(make([]byte, nonESPMarkerLen), 7)
	type datagram struct {
		raw      []byte
		endpoint Endpoint
	}
	// each cause takes a count of its own, so a label naming another cause's count fails
	var datagrams []datagram
	for i, d := range []datagram{
		{[]byte{1, 2}, nil},
		{make([]byte, nonESPMarkerLen+4), nil},
		{ike, nil},
		{ike, newMemoryEndpoint(netip.MustParseAddrPort("192.0.2.1:500"))},
		{binary.BigEndian.AppendUint32(nil, 0x01020304), nil},
	} {
		for range i + 1 {
			datagrams = append(datagrams, d)
		}
	}
	datagrams = append(datagrams, datagram{[]byte{natKeepaliveByte}, nil})
	done := make(chan struct{})
	calls := 0
	go func() {
		defer close(done)
		h.receiveLoop(func(_ *blockPool, bufs [][]byte, sizes []int, endpoints []Endpoint, _ []receiveRecord, _ *refusals) (int, error) {
			calls++
			if calls > 1 {
				return 0, errors.New("closed")
			}
			for i, d := range datagrams {
				bufs[i], sizes[i], endpoints[i] = d.raw, len(d.raw), d.endpoint
			}
			return len(datagrams), nil
		}, h.readFailed)
	}()
	<-done
	want := map[string]uint64{"short": 1, "short_ike": 2, "unknown_ike": 3, "unclaimed_full": 4, "unknown_esp": 5}
	if got := refusedByLabel(h); !maps.Equal(got, want) {
		t.Errorf("the hub counted %v by label, want %v", got, want)
	}
	if h.Refused() != 15 || h.Keepalives() != 1 || h.Dropped() != 0 {
		t.Errorf("the hub counted %d refused, %d keepalives and %d dropped, want 15, 1 and 0", h.Refused(), h.Keepalives(), h.Dropped())
	}
}

// closedBind stands in for the socket a hand-built hub has none of.
type closedBind struct{}

func (closedBind) ParseEndpoint(string) (Endpoint, error) { return nil, errors.New("no bind") }
func (closedBind) Send([][]byte, Endpoint) error          { return errors.New("no bind") }
func (closedBind) Close() error                           { return nil }
func (closedBind) readPathMTU(Endpoint) (int, error)      { return 0, errors.New("no bind") }
func (closedBind) fragment(Endpoint, bool) error          { return nil }
func (closedBind) dontFragment(Endpoint) bool             { return true }

type failingCloseBind struct {
	closedBind
	err error
}

func (b failingCloseBind) Close() error { return b.err }

func TestFailedBindOpenPreservesBothCloseErrors(t *testing.T) {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	if err := socket.Close(); err != nil {
		t.Fatal(err)
	}
	openErr, bindErr := errors.New("open refused"), errors.New("bind close failed")
	err = closeFailedBind(failingCloseBind{err: bindErr}, socket, openErr)
	if !errors.Is(err, openErr) || !errors.Is(err, bindErr) || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("opening and closing failed with %v, want all three causes", err)
	}
}

// fixedEndpoint is one peer address and nothing else, for a bind that sends nowhere
type fixedEndpoint struct{ addr netip.AddrPort }

func (*fixedEndpoint) transportEndpoint()                    {}
func (e *fixedEndpoint) String() string                      { return e.addr.String() }
func (e *fixedEndpoint) AddrPort() netip.AddrPort            { return e.addr }
func (e *fixedEndpoint) zone() string                        { return e.addr.Addr().Zone() }
func (e *fixedEndpoint) sameDestination(other Endpoint) bool { return other == Endpoint(e) }
func (e *fixedEndpoint) withoutSource() Endpoint             { return e }

// answeringBind answers each send in turn with the next of its answers and records how many datagrams each carried
type answeringBind struct {
	closedBind
	answers []error
	sends   []int
}

func (b *answeringBind) Send(packets [][]byte, _ Endpoint) error {
	answer := b.answers[len(b.sends)]
	b.sends = append(b.sends, len(packets))
	return answer
}

// closingBind closes its hub inside a send and answers the send as the closed socket does
type closingBind struct {
	closedBind
	hub *Hub
}

func (b *closingBind) Send([][]byte, Endpoint) error {
	b.hub.Close()
	return net.ErrClosed
}

// a send whose socket the hub closed under it answers ErrClosed, wrapping the socket's error
func TestSendTheHubClosedUnderAnswersErrClosed(t *testing.T) {
	to := &fixedEndpoint{addr: netip.MustParseAddrPort("198.51.100.5:4500")}
	bind := &closingBind{}
	hub := &Hub{bind: bind, muxes: make(map[*Mux]struct{}), done: make(chan struct{}), started: time.Now()}
	bind.hub = hub
	hub.tables.Store(&spiTables{ike: map[uint64]*Mux{}, esp: map[uint32]*Mux{}})
	mux, err := hub.newMux(to, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := mux.SendESPBatch([][]byte{{0, 0, 0, 1}}); !errors.Is(err, ErrClosed) || !errors.Is(err, net.ErrClosed) {
		t.Errorf("a send the hub closed under answered %v, want ErrClosed wrapping the socket's error", err)
	}
}

// a batch past one send carries on past a bare path report, which refused only the datagrams past its path
// and answers the bare report of the narrowest path, so a caller can tell the datagrams that went by their length
// any other error stops the batch and is answered wrapped, after a report where one came first
// a report the bind itself answered wrapped is such another error, since the send that answered it lost more
func TestMuxCarriesOnPastAPathReport(t *testing.T) {
	to := &fixedEndpoint{addr: netip.MustParseAddrPort("198.51.100.5:4500")}
	wide, narrow := &PathMTUError{Endpoint: to, MTU: 1400}, &PathMTUError{Endpoint: to, MTU: 1280}
	unreachable := errors.New("network is unreachable")
	for _, test := range []struct {
		name    string
		answers []error
		// sends is how many sends the batch made before it answered
		sends int
		// report is the bare report the batch answers, nil where it answers otherwise
		report *PathMTUError
		// wraps lists the errors an answer that is no bare report wraps
		wraps []error
	}{
		{"every send went", []error{nil, nil, nil}, 3, nil, nil},
		{"reports in the first and last sends", []error{wide, nil, narrow}, 3, narrow, nil},
		{"the narrower report first", []error{narrow, wide, nil}, 3, narrow, nil},
		{"another failure after a report", []error{wide, unreachable, nil}, 2, nil, []error{wide, unreachable}},
		{"another failure first", []error{unreachable, nil, nil}, 1, nil, []error{unreachable}},
		{"a report the bind wrapped", []error{fmt.Errorf("%w, then %w", narrow, unreachable), nil, nil}, 1, nil, []error{narrow, unreachable}},
	} {
		t.Run(test.name, func(t *testing.T) {
			bind := &answeringBind{answers: test.answers}
			hub := &Hub{bind: bind, muxes: make(map[*Mux]struct{}), done: make(chan struct{}), started: time.Now()}
			hub.tables.Store(&spiTables{ike: map[uint64]*Mux{}, esp: map[uint32]*Mux{}})
			mux, err := hub.newMux(to, true)
			if err != nil {
				t.Fatal(err)
			}
			batch := make([][]byte, 2*espSendBatch+1)
			for i := range batch {
				batch[i] = []byte{byte(i)}
			}
			err = mux.SendESPBatch(batch)
			if want := []int{espSendBatch, espSendBatch, 1}[:test.sends]; !slices.Equal(bind.sends, want) {
				t.Errorf("the batch went in sends of %v datagrams, want %v", bind.sends, want)
			}
			report, bare := err.(*PathMTUError)
			switch {
			case test.report == nil && test.wraps == nil:
				if err != nil {
					t.Errorf("the batch answered %v, want nothing", err)
				}
			case test.report != nil:
				if !bare || report != test.report {
					t.Errorf("the batch answered %v, want the bare report %v", err, test.report)
				}
			default:
				if err == nil || bare {
					t.Errorf("the batch answered %v, want an error wrapping %v", err, test.wraps)
				}
				for _, cause := range test.wraps {
					if !errors.Is(err, cause) {
						t.Errorf("the batch answered %v, which does not wrap %v", err, cause)
					}
				}
			}
		})
	}
}

// A node with responder enabled keeps a queue for IKE messages from peers that
// have not dialed it, and anyone who can reach the port fills it. Overflowing
// it is not this node falling behind on receive, which is the one thing the
// other counter says, so it has to land on the refused one.
func TestUnclaimedFloodDoesNotReadAsBeingBehind(t *testing.T) {
	hub, err := NewHub(0, Runtime{Prepare: testPrepare()})
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	hub.Listen()
	sender, err := net.Dial("udp", net.JoinHostPort("127.0.0.1",
		strconv.Itoa(hub.LocalAddr().(*net.UDPAddr).Port)))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()

	// An IKE SPI no Mux holds, far more of them than the unclaimed queue can
	// take, so the overflow path is the one under test.
	datagram := []byte{0, 0, 0, 0, 7, 7, 7, 7, 7, 7, 7, 7, 0, 0, 0, 0, 0x20, 0x22, 0x08, 0, 0, 0, 0, 0, 0, 0, 0, 28}
	for range 4096 {
		if _, err := sender.Write(datagram); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(arrivalBudget)
	for hub.Refused() == 0 && hub.Dropped() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the flood raised neither counter, so nothing here is being exercised")
		}
		time.Sleep(pollInterval)
	}
	time.Sleep(settleWait)
	if got := hub.Dropped(); got != 0 {
		t.Errorf("the flood raised the counter of dropped datagrams to %d, which an operator reads as this node falling behind", got)
	}
	if hub.Refused() == 0 {
		t.Error("the flood raised nothing an operator can see")
	}
}

// RFC 3948 section 2.3: "The sender MUST use a one-octet-long payload with the
// value 0xFF. The receiver SHOULD ignore a received NAT-keepalive packet." A
// peer behind a NAT sends one every twenty seconds by default, which is four
// thousand a day, and sweeping them up with the short-datagram test spends a
// counter an operator reads as traffic somebody is aiming at this node.
//
// Ignored is a rule about processing the datagram, not about counting it. Each
// one still costs a read, a demultiplex and, coalesced by
// GRO, up to forty iterations per read, so they go on a counter of their own:
// an arm that reaches no Mux and raises nothing leaves an operator with an
// accounting that does not add up.
func TestNATKeepaliveIsIgnoredRatherThanCounted(t *testing.T) {
	hub, err := NewHub(0, Runtime{Prepare: testPrepare()})
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	sender, err := net.Dial("udp", net.JoinHostPort("127.0.0.1",
		strconv.Itoa(hub.LocalAddr().(*net.UDPAddr).Port)))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()

	for range 64 {
		if _, err := sender.Write([]byte{0xff}); err != nil {
			t.Fatal(err)
		}
	}
	// A datagram that is refused, sent after them, so there is something to
	// wait for rather than a sleep that proves nothing.
	if _, err := sender.Write([]byte{1, 2}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(arrivalBudget)
	for hub.Refused() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the refused datagram was never counted, so this proves nothing")
		}
		time.Sleep(pollInterval)
	}
	if got := hub.Refused(); got != 1 {
		t.Errorf("sixty-four keepalives and one refused datagram raised the counter by %d", got)
	}
	if got := hub.Keepalives(); got != 64 {
		t.Errorf("sixty-four keepalives were counted as %d, so a flood of them is invisible", got)
	}
}
