// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

var meshCounter atomic.Uint64

// loopbackNode is one end of a two-node mesh standing on 127.0.0.1.
type loopbackNode struct {
	name       string
	port       uint16
	prefix     netip.Prefix
	client     *Client
	cfg        *config.Config
	configPath string
	events     *events.Bus
}

// pointAlphaAt stores in alpha a trust index that names port in place of bravo's endpoint, so it must run before either node does
func pointAlphaAt(t *testing.T, alpha, bravo *loopbackNode, port int) {
	t.Helper()
	view := alpha.client.serving.Load()
	document := view.held.Verified.Payload.Document
	document.Nodes = slices.Clone(document.Nodes)
	moved := false
	for i := range document.Nodes {
		if document.Nodes[i].Name == "example/"+bravo.name {
			document.Nodes[i].Endpoints = slices.Clone(document.Nodes[i].Endpoints)
			document.Nodes[i].Endpoints[0].Port = uint32(port)
			moved = true
		}
	}
	if !moved {
		t.Fatalf("alpha's trust document names no %s", bravo.name)
	}
	signedSuccessor(t, alpha.cfg.Auth.Trust, view.held, document)
	if err := alpha.client.ReloadFrom(alpha.configPath); err != nil {
		t.Fatal(err)
	}
}

// freeUDPPort asks the kernel for a port and gives it straight back, the only way to name one in a config before the hub binds it
// it binds as the hub does, udp4 and then udp6 on the wildcard
// it asks again while udp6 refuses the port udp4 was handed
// a socket on any of the host's own addresses keeps the hub off that port for as long as the socket lives
func freeUDPPort(t *testing.T) uint16 {
	t.Helper()
	for range portAttempts {
		v4, err := net.ListenUDP("udp4", &net.UDPAddr{})
		if err != nil {
			t.Fatal(err)
		}
		port := v4.LocalAddr().(*net.UDPAddr).Port
		v6, err := net.ListenUDP("udp6", &net.UDPAddr{Port: port})
		switch {
		case err == nil:
			err = v6.Close()
		case errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EPROTONOSUPPORT):
			// the hub binds udp4 alone on a host without IPv6
			err = nil
		}
		if closeErr := v4.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if err == nil {
			return uint16(port)
		}
		t.Logf("udp6 refused port %d, which udp4 was handed: %v", port, err)
	}
	t.Fatalf("%d ports in a row that udp4 was handed were refused on udp6", portAttempts)
	return 0
}

const (
	// portAttempts is how often a test asks for a port the kernel had just handed back
	portAttempts = 10
	// portBackoff is the wait after the first failed ask, and each later wait is one step longer
	portBackoff = 20 * time.Millisecond
)

// retryPort runs try until it succeeds, for a port the kernel had just handed back
// a port is chosen by binding zero, reading it back and giving it up, and anything else on the machine can take it in between
// on a loaded machine several tests do this at once, and the wait makes a run of losses unlikely rather than merely improbable
// without it a busy machine lost every attempt in the same handful of microseconds
func retryPort(t testing.TB, what string, try func() error) {
	t.Helper()
	for attempt := range portAttempts {
		err := try()
		if err == nil {
			return
		}
		t.Logf("attempt %d could not %s the port the kernel had just handed back: %v", attempt, what, err)
		time.Sleep(time.Duration(attempt+1) * portBackoff)
	}
	t.Fatalf("%d attempts in a row could not %s a port the kernel had just handed back", portAttempts, what)
}

// newLoopbackMesh builds two clients that know about each other, each on its
// own UDP port, sharing one organization key. Neither owns a TUN: babel
// intercepts its own traffic before delivery, so nothing reaches one.
//
// It retries. freeUDPPort asks the kernel for a port and gives it straight
// back, because naming one in a config file is the only way these nodes can
// find each other, so anything else on the machine can take it in the gap.
// Retrying with fresh ports is the difference between a rare unexplained
// failure somewhere in this package and none.
func newLoopbackMesh(t *testing.T) (alpha, bravo *loopbackNode) {
	t.Helper()
	return newLoopbackMeshOn(t, netstack.NewRoutesOnly())
}

// newLoopbackMeshOn is newLoopbackMesh with bravo on mesh, which bravo's client closes with itself
// an attempt that fails leaves mesh open for the next
func newLoopbackMeshOn(t *testing.T, mesh *netstack.Mesh) (alpha, bravo *loopbackNode) {
	t.Helper()
	retryPort(t, "bind", func() (err error) {
		alpha, bravo, err = tryLoopbackMesh(t, mesh, false)
		return err
	})
	return alpha, bravo
}

// newLoopbackMeshKeyed is newLoopbackMesh with each node on a private key of its own and an entry for each key in their shared signed document
func newLoopbackMeshKeyed(t *testing.T) (alpha, bravo *loopbackNode) {
	t.Helper()
	mesh := netstack.NewRoutesOnly()
	retryPort(t, "bind", func() (err error) {
		alpha, bravo, err = tryLoopbackMesh(t, mesh, true)
		return err
	})
	return alpha, bravo
}

func tryLoopbackMesh(t *testing.T, bravoMesh *netstack.Mesh, keyed bool) (_, _ *loopbackNode, err error) {
	t.Helper()
	nodes, keys, _ := writeKeyedMesh(t, [2]uint16{freeUDPPort(t), freeUDPPort(t)}, [2]string{"127.0.0.1", "127.0.0.1"}, keyed)
	meshes := []*netstack.Mesh{netstack.NewRoutesOnly(), bravoMesh}
	for i, node := range nodes {
		loaded, err := LoadTrust(node.cfg, filepath.Dir(node.configPath), nil, nil, &TrustChecks{
			Members: func(index *trustdoc.Index) error { return ValidateTrustReplacement(node.cfg, keys[i], index) },
		})
		if err != nil || !loaded.Applies {
			t.Fatalf("%s: signed initial trust: %+v, %v", node.name, loaded, err)
		}
		client, err := newClient(node.cfg, keys[i], loaded.Index, meshes[i], nil, node.events)
		if err != nil {
			for _, built := range nodes[:i] {
				built.client.Close()
			}
			return nil, nil, fmt.Errorf("%s: %w", node.name, err)
		}
		node.client = client
		setSignedServing(client, node.cfg, filepath.Dir(node.configPath), loaded)
	}
	return nodes[0], nodes[1], nil
}

// writeMesh makes the organization key of a two node mesh, alpha and bravo, and the files their clients read
// each node takes its port from ports
// it has one endpoint in the trust document, at its address in addresses and its port
// it writes the signed document and the key to a directory of the test's own
// it then writes and loads each node's config, which dials the other node
// it returns the nodes without their clients, their private key and document.
func writeMesh(t *testing.T, ports [2]uint16, addresses [2]string) ([]*loopbackNode, ed25519.PrivateKey, trustdoc.Document) {
	t.Helper()
	nodes, keys, document := writeKeyedMesh(t, ports, addresses, false)
	return nodes, keys[0], document
}

// writeKeyedMesh is writeMesh, where keyed gives each node its own private key
// and the signed document names each node's corresponding public key.
func writeKeyedMesh(t *testing.T, ports [2]uint16, addresses [2]string, keyed bool) ([]*loopbackNode, [2]ed25519.PrivateKey, trustdoc.Document) {
	t.Helper()
	var keys [2]ed25519.PrivateKey
	var publicKeys [2]string
	for i := range keys {
		if i > 0 && !keyed {
			keys[i], publicKeys[i] = keys[0], publicKeys[0]
			continue
		}
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKIXPublicKey(public)
		if err != nil {
			t.Fatal(err)
		}
		keys[i], publicKeys[i] = private, base64.StdEncoding.EncodeToString(der)
	}

	// Names are unique per mesh in a test process, not per role. A port the
	// kernel handed back can be handed out again once a hub closes. A node
	// another test of the process left retransmitting can then reach a node of
	// this mesh on that port, under a common name no entry of this mesh's
	// signed document lists. Each mesh also has keys of its own.
	mesh := meshCounter.Add(1)
	nodes := []*loopbackNode{
		{name: fmt.Sprintf("alpha-%d", mesh), port: ports[0], prefix: netip.MustParsePrefix("fd00:a::/64")},
		{name: fmt.Sprintf("bravo-%d", mesh), port: ports[1], prefix: netip.MustParsePrefix("fd00:b::/64")},
	}
	document := trustdoc.Document{Nodes: make([]trustdoc.Node, 0, len(nodes))}
	for i, node := range nodes {
		id := "0"
		document.Nodes = append(document.Nodes, trustdoc.Node{
			Name: "example/" + node.name, Key: &publicKeys[i],
			Endpoints: []trustdoc.Endpoint{{
				ID: &id, Family: "ip4", Address: &addresses[i], Port: uint32(node.port),
			}},
		})
	}

	// Reload reads the signed file named by the configuration.
	dir := t.TempDir()
	trustPath := filepath.Join(dir, "trust.cose")
	firstSignedRoster(t, trustPath, document)
	for i, node := range nodes {
		peer := nodes[1-i]
		keyPath := filepath.Join(dir, "key.pem")
		if keyed {
			keyPath = filepath.Join(dir, node.name+".pem")
		}
		writeKey(t, keyPath, keys[i])
		node.configPath = filepath.Join(dir, node.name+".yaml")
		node.cfg = writeLoopbackConfig(t, node, peer, keyPath, trustPath, []string{node.prefix.String()})
		node.events = events.New()
	}
	return nodes, keys, document
}

// writeLoopbackConfig writes one node's config file and loads it back, so the
// running client and the file a reload reads can never drift apart.
func writeLoopbackConfig(t *testing.T, node, peer *loopbackNode, keyPath, trustPath string, originate []string) *config.Config {
	t.Helper()
	var body strings.Builder
	fmt.Fprintf(&body, `node: example/%s
auth:
  key: %s
  trust: %s
  authority: [%q]
link:
  port: %d
  endpoints:
    - serial: "0"
      family: ip4
  # Both ends answer as well as dial, which is the full mesh shape and the one
  # that produces a simultaneous open.
  listen: true
dial:
  to:
    - example/%s:0
cap:
  babel:
    hello: 200ms
    update: 400ms
  route:
    announce:
`, node.name, keyPath, trustPath, syntheticAuthority(t), node.port, peer.name)
	for _, prefix := range originate {
		fmt.Fprintf(&body, "      - %q\n", prefix)
	}
	if err := os.WriteFile(node.configPath, []byte(body.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(node.configPath)
	if err != nil {
		t.Fatalf("%s: %v", node.name, err)
	}
	return cfg
}

// Two nodes dialing and answering each other is the shape a full mesh has, and
// no other test in this package executes Run, acceptPeers, connectPeer,
// serveSession or closeSession at all: the resolution rules are exercised
// against a model of sessionSet with its own close and liveness stubbed out.
func TestTwoNodesConvergeOverLoopback(t *testing.T) {
	alpha, bravo := newLoopbackMesh(t)
	_, stop := run(t, alpha, bravo)

	// Both ends settle on exactly one session, which is the thing the
	// preference rule decides and which diverges if the two ends disagree.
	waitFor(t, convergeBudget, "one established session at each end", func() bool {
		return len(alpha.client.sessions.paths()) == 1 && len(bravo.client.sessions.paths()) == 1
	})

	// And the route each announces reaches the other, which means the session
	// is carrying ESP, babel is running inside it and the forwarding table was
	// written.
	waitFor(t, convergeBudget, "each node forwarding to the other's prefix", func() bool {
		return reaches(alpha, bravo) && reaches(bravo, alpha)
	})

	// One session at each end is not the same thing as the same session at
	// both ends. Two nodes evicting each other hold one apiece and still carry
	// traffic, so neither check above can tell that apart from convergence.
	// The preference bit is a property of the SA rather than of the node that
	// holds it, so the two ends agree on it exactly when they are holding the
	// same SA.
	waitFor(t, convergeBudget, "both ends holding the same session", func() bool {
		a, aok := preferenceOf(alpha)
		b, bok := preferenceOf(bravo)
		return aok && bok && a == b
	})

	stop()
}

// the reconciler's runtime reads where each live session sends its underlay
// and what its datagrams carry, which its marked lookup asks: the node that
// answered the session sends from the address its peer's datagram reached
func TestKernelRuntimeHandsTheLiveSends(t *testing.T) {
	alpha, bravo := newLoopbackMesh(t)
	_, stop := run(t, alpha, bravo)
	defer stop()
	loopback := netip.MustParseAddr("127.0.0.1")
	nodes := []*loopbackNode{alpha, bravo}
	var sends [2]func() []kernel.Send
	for i, node := range nodes {
		if sends[i] = node.client.KernelRuntime().Sends; sends[i] == nil {
			t.Fatalf("%s's reconciler runtime carries no sends, so it asks no marked lookup", node.name)
		}
	}
	// both ends dial, and each holds the session it dialed, which no peer's datagram pinned, until one session replaces the other
	var muxes [2]kernel.Send
	waitFor(t, convergeBudget, "both ends holding the one session, its mux's sends to loopback what each runtime hands", func() bool {
		var dialed [2]bool
		for i, node := range nodes {
			sessions, live := node.client.sessions.snapshot(), sends[i]()
			if len(sessions) != 1 || len(live) != 1 || live[0].Destination != loopback {
				return false
			}
			dialed[i], muxes[i] = sessions[0].dialed, kernel.Send(sessions[0].session.Mux().Sends())
			if live[0] != muxes[i] {
				return false
			}
		}
		return dialed[0] != dialed[1]
	})
	pinned := 0
	for _, mux := range muxes {
		if mux.Interface != 0 {
			pinned++
		}
	}
	// darwin's mux leaves the pin to its selection and names none
	if pinned == 0 && runtime.GOOS == "linux" {
		t.Error("neither node's session sends from a pin, so the runtime's sources and interfaces go unread")
	}
}

// reaches is whether from forwards to an address in to's prefix through the mesh
func reaches(from, to *loopbackNode) bool {
	peer, verdict, _ := from.client.Mesh.Routes.Resolve(netip.Addr{}, to.prefix.Addr().Next())
	return verdict == netstack.RoutePeer && peer != nil
}

// preferenceOf reads the preference bit of the one session a node is holding.
func preferenceOf(node *loopbackNode) (bool, bool) {
	set := node.client.sessions
	set.mu.Lock()
	defer set.mu.Unlock()
	if len(set.live) != 1 {
		return false, false
	}
	for _, live := range set.live {
		return live.preferred, true
	}
	return false, false
}

// run starts each node and returns a stop that cancels and waits for every one
// of them. Waiting matters: a client left unwinding keeps its dialers retrying
// and its hub bound, and the next test would then be sharing a port with it.
func run(t *testing.T, nodes ...*loopbackNode) (context.Context, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, len(nodes))
	for _, node := range nodes {
		go func() { stopped <- node.client.Run(ctx) }()
	}
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			for range nodes {
				select {
				case err := <-stopped:
					if err != nil {
						t.Errorf("node shutdown: %v", err)
					}
				case <-time.After(convergeBudget):
					t.Error("a node did not stop after its context was canceled")
				}
			}
		})
	}
	t.Cleanup(stop)
	return ctx, stop
}

// convergeBudget is how long these tests wait for something they expect to
// happen. It is generous because a loaded machine is not a failing
// implementation: a convergence that never happens still fails the test, just
// later, while a budget tuned to an idle machine turns load into a false red.
// Every one of these is a positive assertion, so nothing is weakened by
// waiting longer.
const convergeBudget = 60 * time.Second

func waitFor(t testing.TB, limit time.Duration, what string, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// SIGHUP announcing a new prefix has to reach the peer's forwarding table.
func TestReloadAnnouncesNewPrefixToPeer(t *testing.T) {
	alpha, bravo := newLoopbackMesh(t)
	run(t, alpha, bravo)
	added := netip.MustParsePrefix("fd00:aa::/64")
	waitFor(t, convergeBudget, "the initial route", func() bool {
		peer, verdict, _ := bravo.client.Mesh.Routes.Resolve(netip.Addr{}, alpha.prefix.Addr().Next())
		return verdict == netstack.RoutePeer && peer != nil
	})

	writeLoopbackConfig(t, alpha, bravo, alpha.cfg.Auth.Key, alpha.cfg.Auth.Trust,
		[]string{alpha.prefix.String(), added.String()})
	if err := alpha.client.ReloadFrom(alpha.configPath); err != nil {
		t.Fatalf("adding an originated prefix was refused: %v", err)
	}

	waitFor(t, convergeBudget, "the reloaded prefix to reach the peer", func() bool {
		peer, verdict, _ := bravo.client.Mesh.Routes.Resolve(netip.Addr{}, added.Addr().Next())
		return verdict == netstack.RoutePeer && peer != nil
	})
}

// refusedRounds is how many of alpha's sessions a stopped responder ends before it starts again
const refusedRounds = 3

// A stopped responder refuses the handshakes it answers, and starting it again
// lets the next one through. Every loopback test runs acceptPeers, and this
// test is the only one that reaches its check for a stopped responder.
func TestStoppedResponderRefusesLiveHandshakes(t *testing.T) {
	alpha, bravo := newLoopbackMesh(t)
	// Bravo answers and never dials, so the only session that can exist is the
	// one alpha opens past the stopped responder's check. With bravo dialing
	// too, a session would form in the other direction whatever that check did.
	quiet := *bravo.cfg
	quiet.Dial.To = nil
	setServingConfig(bravo.client, &quiet)
	// each refused handshake sends alpha back to this delay
	alpha.client.dialRetry = 200 * time.Millisecond
	if _, err := bravo.client.SetSubsystem(context.Background(), control.SubsystemResponder, false); err != nil {
		t.Fatal(err)
	}
	run(t, alpha, bravo)

	// bravo finishes each handshake and then deletes it, so alpha holds each session until the Delete arrives
	waitFor(t, convergeBudget, fmt.Sprintf("alpha to lose %d sessions to a stopped responder", refusedRounds), func() bool {
		return len(recorded(alpha.events, "ike.session.ended")) >= refusedRounds
	})
	if got := recorded(bravo.events, "ike.session.established"); len(got) != 0 {
		t.Errorf("a stopped responder recorded %d sessions", len(got))
	}
	if held := len(bravo.client.sessions.paths()); held != 0 {
		t.Errorf("a stopped responder is holding %d sessions", held)
	}

	if _, err := bravo.client.SetSubsystem(context.Background(), control.SubsystemResponder, true); err != nil {
		t.Fatal(err)
	}
	waitFor(t, convergeBudget, "the responder started again to answer a dial", func() bool {
		return len(bravo.client.sessions.paths()) == 1 && len(alpha.client.sessions.paths()) == 1
	})
}

// Shutting down closes the hub, which ends every dialed session at once. See
// Client.stopping for what the dialers have to read that as.
func TestShutdownSaysNothingAboutReconnecting(t *testing.T) {
	alpha, bravo := newLoopbackMesh(t)
	// closeAll runs before c.cancel, deliberately, and on a full mesh it takes
	// long enough for a dialer to reach its own check while the context is
	// still alive. Held open here so the window is the same size every time
	// rather than whatever the scheduler gives, and set before either node
	// runs because adoptFor reads this outside the set's own lock.
	closeSession := alpha.client.sessions.close
	alpha.client.sessions.close = func(sess *ike.Session) {
		closeSession(sess)
		time.Sleep(200 * time.Millisecond)
	}
	run(t, bravo)
	_, stopAlpha := run(t, alpha)

	waitFor(t, convergeBudget, "both ends established", func() bool {
		return len(alpha.client.sessions.paths()) == 1 && len(bravo.client.sessions.paths()) == 1
	})

	written := capturedLog(t)
	stopAlpha()
	// Only alpha is stopping, and both nodes write to the one logger this
	// captures, so the lines that count are the ones naming alpha's own peer.
	// bravo stays up, loses the node it was dialing and says it will retry,
	// which is the correct thing for a node whose peer went away: counting its
	// line as well failed this test in about one run in thirty.
	dialingBravo := "peer " + bravo.cfg.Node.String()
	var got []string
	for _, line := range written.lines("reconnecting in") {
		if strings.Contains(line, dialingBravo) {
			got = append(got, line)
		}
	}
	if len(got) != 0 {
		t.Errorf("shutdown wrote %d reconnect lines, want none: %s", len(got), strings.Join(got, " | "))
	}
}

// Shutdown tells every peer the SA is gone rather than leaving it sending ESP
// into an SPI we no longer accept until its own dead peer detection expires,
// which is over a minute. closeAll and the Delete inside closeSession are both
// unreachable from anything else in this package.
//
// closeAll is driven directly rather than through the whole client stop,
// because a node that is canceled while it is dialing can leave the other end
// holding a session it was never told about: the responder commits at
// IKE_AUTH, and an initiator canceled before that answer reaches it deletes
// the SA only when the answer arrives within the wait ike.InitiateContext
// gives it. That is the exchange's own shape, not this sweep's, and the peer
// clears the rest on liveness. Driving the
// sweep makes this deterministic. The redial that follows a resolved
// simultaneous open is otherwise in flight whenever the machine is slow.
func TestShutdownTellsPeerBeforeGoing(t *testing.T) {
	alpha, bravo := newLoopbackMesh(t)
	run(t, bravo)
	_, stopAlpha := run(t, alpha)
	t.Cleanup(stopAlpha)

	waitFor(t, convergeBudget, "both ends established", func() bool {
		return len(alpha.client.sessions.paths()) == 1 && len(bravo.client.sessions.paths()) == 1
	})

	// Only alpha's sessions go, while its hub is still open to carry the
	// Delete. bravo has to notice through that rather than through its own
	// liveness timer, which is far slower than this.
	alpha.client.sessions.closeAll()
	deadline := time.Now().Add(convergeBudget)
	for len(bravo.client.sessions.paths()) != 0 {
		if time.Now().After(deadline) {
			bravo.client.sessions.mu.Lock()
			for path, live := range bravo.client.sessions.live {
				t.Logf("bravo still holds %s: mux closed=%v preferred=%v active=%v",
					path, live.session.Mux().IsClosed(), live.preferred, live.session.Active())
			}
			bravo.client.sessions.mu.Unlock()
			t.Fatal("the peer kept a session it was told to drop")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// downDeleteLead leaves room for a lost Delete's first retransmission inside deleteGrace
const downDeleteLead = 300 * time.Millisecond

func TestDownWaitsForRunDeleteRetransmission(t *testing.T) {
	alpha, bravo := newLoopbackMesh(t)
	quiet := *bravo.cfg
	quiet.Dial.To = nil
	setServingConfig(bravo.client, &quiet)
	if err := alpha.client.SetStateDir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	loopback := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	alphaSide, err := net.ListenUDP("udp4", loopback)
	if err != nil {
		t.Fatal(err)
	}
	bravoSide, err := net.ListenUDP("udp4", loopback)
	if err != nil {
		_ = alphaSide.Close()
		t.Fatal(err)
	}
	pointAlphaAt(t, alpha, bravo, alphaSide.LocalAddr().(*net.UDPAddr).Port)
	var source atomic.Pointer[net.UDPAddr]
	var armed atomic.Bool
	var sends atomic.Int32
	var sess *ike.Session
	first := make(chan struct{}, 1)
	second := make(chan bool, 1)
	var relaying sync.WaitGroup
	relaying.Go(func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := alphaSide.ReadFromUDP(buf)
			if err != nil {
				return
			}
			source.Store(from)
			if armed.Load() && ikeExchange(buf[:n], ike.INFORMATIONAL, false) {
				switch sends.Add(1) {
				case 1:
					first <- struct{}{}
					continue
				case 2:
					second <- sess.Mux().IsClosed()
				}
			}
			_, _ = bravoSide.WriteToUDP(buf[:n], &net.UDPAddr{IP: loopback.IP, Port: int(bravo.port)})
		}
	})
	relaying.Go(func() {
		buf := make([]byte, 65536)
		for {
			n, _, err := bravoSide.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if from := source.Load(); from != nil {
				_, _ = alphaSide.WriteToUDP(buf[:n], from)
			}
		}
	})
	t.Cleanup(func() {
		_ = alphaSide.Close()
		_ = bravoSide.Close()
		relaying.Wait()
	})
	run(t, alpha, bravo)
	waitFor(t, convergeBudget, "both ends established", func() bool {
		return len(alpha.client.sessions.paths()) == 1 && len(bravo.client.sessions.paths()) == 1
	})
	sess = alpha.client.sessions.snapshot()[0].session
	armed.Store(true)
	sess.ChildFailed(errors.New("dataplane failure"))
	select {
	case <-first:
	case <-time.After(convergeBudget):
		t.Fatal("Run sent no Delete of the IKE SA")
	}
	time.Sleep(downDeleteLead)
	type outcome struct {
		result control.Result
		err    error
	}
	down := make(chan outcome, 1)
	timer := time.NewTimer(deleteGrace)
	defer timer.Stop()
	go func() {
		result, err := alpha.client.Down(context.Background())
		down <- outcome{result, err}
	}()
	var got outcome
	returned := false
	select {
	case closed := <-second:
		if closed {
			t.Fatal("Run retransmitted after its mux closed")
		}
	case got = <-down:
		returned = true
		select {
		case closed := <-second:
			if closed {
				t.Fatal("Run retransmitted after its mux closed")
			}
		default:
			t.Fatal("Down returned before Run retransmitted its lost Delete")
		}
	case <-timer.C:
		t.Fatal("Run did not retransmit its lost Delete within Down's grace")
	}
	if !returned {
		select {
		case got = <-down:
		case <-timer.C:
			t.Fatal("Down did not return within its Delete grace")
		}
	}
	if got.err != nil || len(got.result.Acted) != 1 {
		t.Fatalf("Down closed %+v with error %v, want the one session", got.result.Acted, got.err)
	}
}

// RFC 7296 section 2.4: "In this case, an IKE endpoint SHOULD send a Delete payload indicating that it has closed the IKE SA unless the other endpoint is no longer responding."
// a first Child SA the tunnel refuses to install ends the session with a Delete for the IKE SA, which ends the peer's session
// alpha dials as connectPeer does and serves a Child SA whose encryption no ESP SA takes, and neither node dials of its own
func TestRefusedFirstChildSADeletesTheIKESA(t *testing.T) {
	alpha, bravo := newLoopbackMesh(t)
	for _, node := range []*loopbackNode{alpha, bravo} {
		quiet := *node.cfg
		quiet.Dial.To = nil
		setServingConfig(node.client, &quiet)
	}
	ctx, _ := run(t, alpha, bravo)
	sess, local, remote, key := dialOnce(t, ctx, alpha, nil)
	child := sess.Child()
	child.EncrID = 0
	err := alpha.client.serveSession(ctx, sess, child, local, remote, key, true)
	if err == nil {
		t.Fatal("alpha served a session whose Child SA its tunnel could not install")
	}
	// a session that ended before it held its path is a failure of this node's
	if level := endLevel(err); level != slog.LevelWarn {
		t.Errorf("alpha's session ended with %v, said at %v, want warn", err, level)
	}
	waitFor(t, refusedChildDeleteBudget, "alpha's Delete to end bravo's session", func() bool { return len(recorded(bravo.events, "ike.session.ended")) > 0 })
}

// dialOnce dials node's first peer as connectPeer does, outside its dialers, with decide as the IKE_AUTH's INITIAL_CONTACT decision
// it hands back the session with the local and remote endpoints and the key serveSession takes for it
func dialOnce(t *testing.T, ctx context.Context, node *loopbackNode, decide func(*ike.Session, identity.Identity) bool) (*ike.Session, identity.Identity, identity.Identity, ed25519.PublicKey) {
	t.Helper()
	x := node.client.index()
	d := dials(node.cfg, x)[0]
	ep, remoteIP, err := resolveEndpoint(ctx, x, nil, testPrepare(), d.peer, d.local.Family, &names{})
	if err != nil {
		t.Fatal(err)
	}
	remotePub, err := x.Key(ep.ID)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := ike.InitiateContext(ctx, ike.PeerConfig{Local: d.localID, LocalPrivateKey: node.client.privateKey, Remote: ep.ID, RemotePublicKey: remotePub,
		RemoteAddr: remoteIP, RemotePort: int(ep.Port), Aliases: node.cfg.Auth.Aliases, Hub: node.client.hub, InitialContact: decide})
	if err != nil {
		t.Fatal(err)
	}
	return sess, d.localID, ep.ID, remotePub
}

// refusedChildDeleteBudget is shorter than the idle time after which a session starts a liveness check, so only a Delete ends the peer's session within it
const refusedChildDeleteBudget = 5 * time.Second

// each end of a session searches its path up to the link.mtu its own node names, which a loopback path carries
// the reader holds every packet for that peer to it
// and the inbound clamp lowers the MSS of a SYN from that peer to what it carries
// the ends name a value under the default a session starts at and one the search reaches only by probes
func TestSessionsCarryTheLinkMTUOfTheirOwnNode(t *testing.T) {
	alpha, bravo := newLoopbackMesh(t)
	ends := []struct {
		node, peer *loopbackNode
		mtu        uint16
	}{{alpha, bravo, 1300}, {bravo, alpha, 2000}}
	for _, end := range ends {
		cfg := *end.node.client.config()
		cfg.Link.MTU = end.mtu
		setServingConfig(end.node.client, &cfg)
	}
	run(t, alpha, bravo)
	for _, end := range ends {
		// looked up on every poll, since a simultaneous open replaces the first session and its peer with it
		waitFor(t, convergeBudget, fmt.Sprintf("%s to forward to %s's prefix over a session carrying its link.mtu of %d", end.node.name, end.peer.name, end.mtu), func() bool {
			found, verdict, _ := end.node.client.Mesh.Routes.Resolve(netip.Addr{}, end.peer.prefix.Addr().Next())
			return verdict == netstack.RoutePeer && found != nil && found.MTU() == int(end.mtu)
		})
	}
}

// a reload hands every session a node holds the new link.mtu, as a session made after it gets, and the search carries it there over a loopback path
// bravo starts at link.mtu 1300 with nothing steered and holds the one session alpha dials
// a reload to the default link.mtu with a two segment list through alpha's prefix applies
// a session kept at 1300 would answer a steered IPv6 packet past 1300 less the list's header with a packet too big naming that size, under the IPv6 minimum link MTU
// and RFC 8201 section 4 has the sender drop that answer: "If a node receives a Packet Too Big message reporting a next-hop MTU that is less than the IPv6 minimum link MTU, it must discard it."
func TestReloadHandsALiveSessionTheNewLinkMTU(t *testing.T) {
	const started = 1300
	alpha, bravo := newLoopbackMesh(t)
	// bravo answers and never dials, so the one session is the one alpha dials and no resolution replaces it
	quiet := *bravo.cfg
	quiet.Dial.To = nil
	quiet.Overlay = overlayOf(bravo.prefix.String(), alpha.prefix.String(), "3fff:b:0:100::/64")
	quiet.Link.MTU = started
	setServingConfig(bravo.client, &quiet)
	run(t, alpha, bravo)
	var peer *netstack.Peer
	waitFor(t, convergeBudget, "bravo forwarding to alpha's prefix", func() bool {
		found, verdict, _ := bravo.client.Mesh.Routes.Resolve(netip.Addr{}, alpha.prefix.Addr().Next())
		peer = found
		return verdict == netstack.RoutePeer && found != nil
	})
	if got := peer.MTU(); got != started {
		t.Fatalf("bravo's session to alpha carries %d byte packets before the reload, want its link.mtu of %d", got, started)
	}
	next := quiet
	next.Link.MTU = 0
	first := alpha.prefix.Addr().Next()
	next.Cap.Segment = steering(first.String(), first.Next().String())
	writeConfig(t, bravo.configPath, &next)
	if err := bravo.client.ReloadFrom(bravo.configPath); err != nil {
		t.Fatalf("a reload to the default link.mtu with a two segment list was refused: %v", err)
	}
	waitFor(t, convergeBudget, fmt.Sprintf("bravo's session to alpha to carry the new link.mtu of %d", netstack.DefaultMTU), func() bool {
		return peer.MTU() == netstack.DefaultMTU
	})
}

// a reload whose cap.crypto ike prf leaves out the PRF of a live IKE SA ends that session with a Delete
// and its dialer dials again at once
// the session that replaces it runs the PRF the lists hold
// RFC 7296 section 2.18: "Because the rekeying exchange belongs to the old IKE SA, it is the old IKE SA's PRF that is used to generate SKEYSEED."
func TestReloadLeavingOutTheSessionPRFDialsAgainAtOnce(t *testing.T) {
	alpha, bravo := newLoopbackMesh(t)
	// bravo answers and never dials
	// so every session is one alpha dials
	quiet := *bravo.cfg
	quiet.Dial.To = nil
	setServingConfig(bravo.client, &quiet)
	// a dial after the reconnect delay comes after this test gives up
	// so only one the replacement starts at once passes
	alpha.client.dialRetry = 2 * convergeBudget
	run(t, alpha, bravo)
	established := func() []control.Event { return recorded(alpha.events, "ike.session.established") }
	waitFor(t, convergeBudget, "alpha's first session", func() bool { return len(established()) == 1 })
	if got := established()[0].Attrs["ike"]; got != "aes256gcm/sha384/x25519+mlkem768" {
		t.Fatalf("alpha's first session runs %s", got)
	}
	// both ends support RFC 7383 fragmentation, and the threshold is at least the IPv4 floor of 576
	if held := alpha.client.Sessions(); len(held) != 1 || held[0].IKECipher != "aes256gcm" || held[0].IKEPRF != "sha384" ||
		held[0].IKEKex != "x25519+mlkem768" || held[0].ESPCipher != "aes256gcm" || !held[0].IKEFragments || held[0].IKEFragmentThreshold < 576 {
		t.Errorf("alpha's control socket reports its session as %+v", held)
	}

	next := *alpha.cfg
	next.Cap.Crypto = &ike.Crypto{IKE: ike.IKESuites{PRF: []string{"sha256"}}}
	writeConfig(t, alpha.configPath, &next)
	if err := alpha.client.ReloadFrom(alpha.configPath); err != nil {
		t.Fatalf("a reload changing ike prf was refused: %v", err)
	}
	if reloads := recorded(alpha.events, "daemon.reload"); len(reloads) != 1 || reloads[0].Attrs["applied"] != "cap.crypto.ike.prf" {
		t.Errorf("the reload was recorded as %+v, want it to name the list it applied", reloads)
	}
	waitFor(t, convergeBudget, "alpha's session under the PRF the lists hold", func() bool {
		return len(established()) == 2 && established()[1].Attrs["ike"] == "aes256gcm/sha256/x25519+mlkem768"
	})
	if unlisted := recorded(alpha.events, "ike.suite.unlisted"); len(unlisted) != 1 || unlisted[0].Attrs["action"] != "replace" {
		t.Errorf("the replacement was recorded as %+v", unlisted)
	}
	if ended := recorded(alpha.events, "ike.session.ended"); len(ended) == 0 || !strings.Contains(ended[0].Attrs["err"], ike.ErrPRFUnlisted.Error()) {
		t.Errorf("the replaced session ended as %+v", ended)
	}
	waitFor(t, convergeBudget, "alpha's control socket to report the new session", func() bool {
		held := alpha.client.Sessions()
		return len(held) == 1 && held[0].IKEPRF == "sha256"
	})
}

// a reload at the answering end whose cap.crypto ike prf leaves out the PRF of its live IKE SA ends that session with a Delete
// and that end's dialer standing down behind the session dials at once
func TestReloadAtTheAnsweringEndDialsAgainAtOnce(t *testing.T) {
	alpha, bravo := newLoopbackMesh(t)
	// alpha starts answering and never dialing
	// so its first session is one bravo dials
	// and the one it dials once woken is the one the preference rule keeps
	quiet := *alpha.cfg
	quiet.Dial.To = nil
	setServingConfig(alpha.client, &quiet)
	// a dial after the reconnect delay comes after this test gives up
	// so only a dialer woken at once passes
	alpha.client.dialRetry = 2 * convergeBudget
	bravo.client.dialRetry = 2 * convergeBudget
	run(t, alpha, bravo)
	established := func() []control.Event { return recorded(alpha.events, "ike.session.established") }
	waitFor(t, convergeBudget, "the session bravo dials", func() bool { return len(established()) == 1 })
	// the file alpha was written with dials bravo
	// so the dialer it starts finds the path held and stands down
	if err := alpha.client.ReloadFrom(alpha.configPath); err != nil {
		t.Fatalf("a reload adding alpha's dialer was refused: %v", err)
	}
	waitFor(t, convergeBudget, "alpha's dialer standing down behind the session bravo dialed", dialerStandingDown)

	next := *alpha.cfg
	next.Cap.Crypto = &ike.Crypto{IKE: ike.IKESuites{PRF: []string{"sha256"}}}
	writeConfig(t, alpha.configPath, &next)
	if err := alpha.client.ReloadFrom(alpha.configPath); err != nil {
		t.Fatalf("a reload changing ike prf was refused: %v", err)
	}
	waitFor(t, convergeBudget, "alpha dialing a session under the PRF the lists hold", func() bool {
		sessions := established()
		return len(sessions) == 2 && sessions[1].Attrs["role"] == "initiator" && sessions[1].Attrs["ike"] == "aes256gcm/sha256/x25519+mlkem768"
	})
}

// two nodes listing x25519+mlkem768 make their session with ML-KEM-768 joined after X25519, which the event and the control socket name with +
// an IKE SA rekey either end starts runs ML-KEM-768 again in an IKE_FOLLOWUP_KE exchange after its CREATE_CHILD_SA
// and the session it rekeys stays the one each end holds
// RFC 9370 section 2.2.4: "If the initiator includes any ADDKE Transform Types in the SA payload (along with Transform Type 4), and if the responder agrees to perform additional key exchanges, then the additional key exchanges are performed in a series of new IKE_FOLLOWUP_KE exchanges that follow the CREATE_CHILD_SA exchange."
func TestHybridSessionRekeysItsIKESAThroughFollowupExchanges(t *testing.T) {
	alpha, bravo := newLoopbackMesh(t)
	hybrid := &ike.Crypto{IKE: ike.IKESuites{Kex: []string{"x25519+mlkem768"}}}
	dialing := *alpha.cfg
	dialing.Cap.Crypto = hybrid
	setServingConfig(alpha.client, &dialing)
	// bravo answers and never dials
	// so every session is one alpha dials
	quiet := *bravo.cfg
	quiet.Dial.To = nil
	quiet.Cap.Crypto = hybrid
	setServingConfig(bravo.client, &quiet)
	run(t, alpha, bravo)
	established := func(node *loopbackNode) []control.Event { return recorded(node.events, "ike.session.established") }
	waitFor(t, convergeBudget, "the session alpha dials at both ends", func() bool {
		return len(established(alpha)) == 1 && len(established(bravo)) == 1
	})
	if got := established(alpha)[0].Attrs["ike"]; got != "aes256gcm/sha384/x25519+mlkem768" {
		t.Fatalf("alpha's first session runs %s", got)
	}
	for _, end := range []struct{ node, other *loopbackNode }{{alpha, bravo}, {bravo, alpha}} {
		held := end.node.client.sessions.snapshot()
		if len(held) != 1 {
			t.Fatalf("%s holds %d sessions", end.node.name, len(held))
		}
		if err := held[0].session.RekeyIKE(); err != nil {
			t.Fatalf("%s could not rekey its IKE SA: %v", end.node.name, err)
		}
		rekeyed := end.node.events.Recorded(func(kind, peer string, _ []slog.Attr) bool {
			return kind == "ike.rekey.completed" && identity.Names(peer, end.other.name)
		}, 0)
		if len(rekeyed) != 1 || rekeyed[0].Attrs["sa"] != "ike" || rekeyed[0].Attrs["suite"] != "aes256gcm/sha384/x25519+mlkem768" {
			t.Errorf("%s recorded its IKE SA rekey as %+v", end.node.name, rekeyed)
		}
		if held := end.node.client.Sessions(); len(held) != 1 || held[0].IKEKex != "x25519+mlkem768" {
			t.Errorf("%s's control socket reports its session as %+v after the rekey", end.node.name, held)
		}
	}
	for _, node := range []*loopbackNode{alpha, bravo} {
		if got := len(established(node)); got != 1 {
			t.Errorf("%s recorded %d sessions, want the one both rekeys kept", node.name, got)
		}
		if ended := recorded(node.events, "ike.session.ended"); len(ended) != 0 {
			t.Errorf("%s ended its session as %+v", node.name, ended)
		}
	}
}

// a peer's rekey of a live x25519+mlkem768 IKE SA that leaves ML-KEM-768 out is refused while this end's cap.crypto ike kex holds that entry
// a reload whose cap.crypto ike kex leaves the entry out then rekeys the SA under x25519 alone, with no new session
// RFC 9370 section 2.2.4: "If the initiator includes any ADDKE Transform Types in the SA payload (along with Transform Type 4), and if the responder agrees to perform additional key exchanges, then the additional key exchanges are performed in a series of new IKE_FOLLOWUP_KE exchanges that follow the CREATE_CHILD_SA exchange."
// an offer of x25519 alone holds no ADDKE Transform Type, so no IKE_FOLLOWUP_KE follows its CREATE_CHILD_SA
func TestReloadLeavingOutTheHybridEntryRekeysTheIKESA(t *testing.T) {
	alpha, bravo := newLoopbackMesh(t)
	// a forced rekey starts within the jitter
	// so each end's comes well inside the budget
	rekey := ike.Rekey{Jitter: durationOf(time.Millisecond)}
	dialing := *alpha.cfg
	dialing.Cap.Crypto = &ike.Crypto{IKE: ike.IKESuites{Kex: []string{"x25519+mlkem768", "x25519"}}, Rekey: rekey}
	setServingConfig(alpha.client, &dialing)
	// bravo answers and never dials
	// so every session is one alpha dials
	quiet := *bravo.cfg
	quiet.Dial.To = nil
	quiet.Cap.Crypto = &ike.Crypto{IKE: ike.IKESuites{Kex: []string{"x25519+mlkem768", "x25519"}}, Rekey: rekey}
	setServingConfig(bravo.client, &quiet)
	writeConfig(t, bravo.configPath, &quiet)
	// a dial after the reconnect delay comes after this test gives up
	// so a second session in the budget is one a reload started at once
	alpha.client.dialRetry = 2 * convergeBudget
	run(t, alpha, bravo)
	established := func(node *loopbackNode) []control.Event { return recorded(node.events, "ike.session.established") }
	waitFor(t, convergeBudget, "the session alpha dials at both ends", func() bool {
		return len(established(alpha)) == 1 && len(established(bravo)) == 1
	})
	if got := established(alpha)[0].Attrs["ike"]; got != "aes256gcm/sha384/x25519+mlkem768" {
		t.Fatalf("alpha's first session runs %s", got)
	}
	classical := &ike.Crypto{IKE: ike.IKESuites{Kex: []string{"x25519"}}, Rekey: rekey}

	answering := quiet
	answering.Cap.Crypto = classical
	writeConfig(t, bravo.configPath, &answering)
	if err := bravo.client.ReloadFrom(bravo.configPath); err != nil {
		t.Fatalf("a reload changing bravo's ike kex was refused: %v", err)
	}
	refused := func() bool {
		return slices.ContainsFunc(recorded(bravo.events, "ike.rekey.failed"), func(event control.Event) bool {
			return event.Attrs["sa"] == "ike" && strings.Contains(event.Attrs["err"], fmt.Sprintf("notify type %d", ike.N_NO_PROPOSAL_CHOSEN))
		})
	}
	waitFor(t, convergeBudget, "alpha refusing bravo's rekey under x25519 alone", refused)
	if unlisted := recorded(bravo.events, "ike.suite.unlisted"); len(unlisted) != 1 || unlisted[0].Attrs["sa"] != "ike" ||
		unlisted[0].Attrs["suite"] != "aes256gcm/sha384/x25519+mlkem768" || unlisted[0].Attrs["action"] != "rekey" {
		t.Errorf("bravo recorded its unlisted IKE SA as %+v", unlisted)
	}

	next := dialing
	next.Cap.Crypto = classical
	writeConfig(t, alpha.configPath, &next)
	if err := alpha.client.ReloadFrom(alpha.configPath); err != nil {
		t.Fatalf("a reload changing alpha's ike kex was refused: %v", err)
	}
	// bravo's retry may start before alpha's forced rekey, and either replaces the SA under x25519
	rekeyed := func(node *loopbackNode) bool {
		return slices.ContainsFunc(recorded(node.events, "ike.rekey.completed"), func(event control.Event) bool {
			return event.Attrs["sa"] == "ike" && event.Attrs["suite"] == "aes256gcm/sha384/x25519"
		})
	}
	waitFor(t, convergeBudget, "the IKE SA rekeyed under x25519 alone", func() bool { return rekeyed(alpha) || rekeyed(bravo) })
	waitFor(t, convergeBudget, "both control sockets to report the rekeyed SA", func() bool {
		a, b := alpha.client.Sessions(), bravo.client.Sessions()
		return len(a) == 1 && a[0].IKEKex == "x25519" && len(b) == 1 && b[0].IKEKex == "x25519"
	})
	for _, node := range []*loopbackNode{alpha, bravo} {
		if got := len(established(node)); got != 1 {
			t.Errorf("%s recorded %d sessions, want the one the rekey kept", node.name, got)
		}
		if ended := recorded(node.events, "ike.session.ended"); len(ended) != 0 {
			t.Errorf("%s ended its session as %+v", node.name, ended)
		}
	}
}

// a session whose handshake ends while a reload runs takes the link.mtu that reload stores
// the test holds bravo's session set, so bravo's first session waits in adopt with its handshake done
// it then stores the default link.mtu as a reload does, while the session is outside the set the reload sweeps, and lets go
// a session that read link.mtu before adopt keeps 1300 for its life
func TestSessionAdoptedDuringAReloadTakesTheStoredLinkMTU(t *testing.T) {
	const started = 1300
	alpha, bravo := newLoopbackMesh(t)
	// bravo answers and never dials, so its first session is the one alpha dials
	quiet := *bravo.cfg
	quiet.Dial.To = nil
	quiet.Link.MTU = started
	setServingConfig(bravo.client, &quiet)
	set := bravo.client.sessions
	unlock := lockAfterDecision(set)
	defer unlock()
	run(t, alpha, bravo)
	waitFor(t, convergeBudget, "bravo's first session waiting for its session set in adopt", waitingInAdopt)
	if len(set.live) != 0 {
		t.Fatalf("bravo holds %d sessions while its first waits in adopt, want none for a sweep to reach", len(set.live))
	}
	next := quiet
	next.Link.MTU = 0
	setServingConfig(bravo.client, &next)
	unlock()
	var peer *netstack.Peer
	waitFor(t, convergeBudget, "bravo forwarding to alpha's prefix", func() bool {
		found, verdict, _ := bravo.client.Mesh.Routes.Resolve(netip.Addr{}, alpha.prefix.Addr().Next())
		peer = found
		return verdict == netstack.RoutePeer && found != nil
	})
	if got := peer.MTU(); got != netstack.DefaultMTU {
		t.Errorf("the session adopted during the reload carries %d byte packets, want the stored link.mtu of %d", got, netstack.DefaultMTU)
	}
}

// stackDumpSize is the bytes waitingInAdopt, dialerStandingDown and waitingForUnderlayRecords read every goroutine's stack into, room for the running nodes of one test many times over
const stackDumpSize = 4 << 20

// lockAfterDecision has set's lock taken on the goroutine of the first handshake to decide INITIAL_CONTACT, once it has decided, which leaves that handshake to wait in adopt
// a handshake decides under the lock, so a test holding the lock from the start would hold the handshake short of adopt
// unlock lets the lock go where a handshake took it, and after it no handshake takes it, so a test defers it as well
func lockAfterDecision(set *sessionSet) (unlock func()) {
	decide := set.contact
	var mu sync.Mutex
	var taken, done bool
	set.contact = func(sess *ike.Session, peer identity.Identity) bool {
		sent := decide(sess, peer)
		mu.Lock()
		defer mu.Unlock()
		if !taken && !done {
			set.mu.Lock()
			taken = true
		}
		return sent
	}
	return func() {
		mu.Lock()
		defer mu.Unlock()
		if taken && !done {
			set.mu.Unlock()
		}
		done = true
	}
}

// waitingInAdopt reports whether a session a node answered waits for its session set's lock inside adoptFor
// a dialed session of the other node passes through adoptFor too, and it holds no lock a test holds
func waitingInAdopt() bool {
	stacks := make([]byte, stackDumpSize)
	n := runtime.Stack(stacks, true)
	for goroutine := range strings.SplitSeq(string(stacks[:n]), "\n\n") {
		if strings.Contains(goroutine, "sync.(*Mutex).Lock") && strings.Contains(goroutine, "(*sessionSet).adoptFor") && strings.Contains(goroutine, "(*Client).acceptPeers") {
			return true
		}
	}
	return false
}

// dialerStandingDown reports whether a dialer waits for its wake or its reconnect delay with no dial in flight
// a dialer serving its session waits inside connectPeer
func dialerStandingDown() bool {
	stacks := make([]byte, stackDumpSize)
	n := runtime.Stack(stacks, true)
	for goroutine := range strings.SplitSeq(string(stacks[:n]), "\n\n") {
		if strings.Contains(goroutine, " [select") && strings.Contains(goroutine, "(*Client).runPeer") && !strings.Contains(goroutine, "(*Client).connectPeer") {
			return true
		}
	}
	return false
}
