// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"maps"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	yaml "go.yaml.in/yaml/v3"
	"ranet3.com/pkgs/ranet3/esp"
	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/packet"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
	"ranet3.com/pkgs/ranet3/transport"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// the mesh New opens reads only the sources this node owns on every platform but Linux, Android among them, which is a GOOS of its own
func TestMeshReadsOnlyOwnedSourcesOffLinux(t *testing.T) {
	if want := runtime.GOOS != "linux"; readsOwnedOnly != want {
		t.Errorf("readsOwnedOnly is %v on %s, want %v", readsOwnedOnly, runtime.GOOS, want)
	}
}

func TestInboundBatchOrderMergesConsecutiveCompletedBatches(t *testing.T) {
	const first, second = 0, 1

	firstResult := inboundDecrypted{Err: errors.New("first")}
	secondResult := inboundDecrypted{Err: errors.New("second")}
	completed := make(chan *inboundBatch, 2)
	recycled := make(chan *inboundBatch, 2)
	delivered := make(chan byte, 2)
	emitterDone := make(chan struct{})
	calls := 0
	received := receivedBatches(t, 2)
	go func() {
		emitInboundBatches(completed, recycled, func(results []inboundDecrypted, _ []inboundECN, _ netstack.Hold) {
			calls++
			for _, result := range results {
				if result.Err == firstResult.Err {
					delivered <- 1
				} else {
					delivered <- 2
				}
			}
		})
		close(emitterDone)
	}()
	completed <- &inboundBatch{ticket: second, results: []inboundDecrypted{secondResult}, received: received[second]}
	select {
	case got := <-delivered:
		t.Fatalf("later batch %d delivered before the first batch", got)
	default:
	}
	completed <- &inboundBatch{ticket: first, results: []inboundDecrypted{firstResult}, received: received[first]}
	close(completed)
	<-emitterDone
	close(delivered)

	var got []byte
	for value := range delivered {
		got = append(got, value)
	}
	if !bytes.Equal(got, []byte{1, 2}) {
		t.Fatalf("delivery order = %v, want [1 2]", got)
	}
	if calls != 1 {
		t.Fatalf("emit called %d times, want one merged call", calls)
	}
}

// batches that complete out of order merge back in ticket order with each result beside its own outer ECN field
// a Not-ECT batch merged beside a marked one reads Not-ECT, and a merge of Not-ECT batches alone hands nil
func TestInboundBatchOrderKeepsEachResultsOuterECN(t *testing.T) {
	type call struct {
		names []string
		ecn   []inboundECN
	}
	result := func(name string) inboundDecrypted { return inboundDecrypted{Err: errors.New(name)} }
	completed := make(chan *inboundBatch, 4)
	recycled := make(chan *inboundBatch, 4)
	calls := make(chan call, 2)
	emitterDone := make(chan struct{})
	received := receivedBatches(t, 4)
	go func() {
		defer close(emitterDone)
		emitInboundBatches(completed, recycled, func(results []inboundDecrypted, ecn []inboundECN, _ netstack.Hold) {
			var c call
			for _, r := range results {
				c.names = append(c.names, r.Err.Error())
			}
			if ecn != nil {
				c.ecn = slices.Clone(ecn)
			}
			calls <- c
		})
	}()
	// ticket 0 goes last, so the emitter holds the other two when it can first emit
	completed <- &inboundBatch{ticket: 2, results: []inboundDecrypted{result("d")}, received: received[2]}
	completed <- &inboundBatch{ticket: 1, results: []inboundDecrypted{result("b"), result("c")}, ecn: []inboundECN{packet.CE, packet.ECT0}, received: received[1]}
	completed <- &inboundBatch{ticket: 0, results: []inboundDecrypted{result("a")}, received: received[0]}
	want := call{[]string{"a", "b", "c", "d"}, []inboundECN{packet.NotECT, packet.CE, packet.ECT0, packet.NotECT}}
	if got := <-calls; !slices.Equal(got.names, want.names) || !slices.Equal(got.ecn, want.ecn) {
		t.Errorf("the merged emit was handed %v with the ECN fields %v, want %v with %v", got.names, got.ecn, want.names, want.ecn)
	}
	completed <- &inboundBatch{ticket: 3, results: []inboundDecrypted{result("e")}, received: received[3]}
	if got := <-calls; !slices.Equal(got.names, []string{"e"}) || got.ecn != nil {
		t.Errorf("the emit of a Not-ECT batch was handed %v with the ECN fields %v, want [e] with none", got.names, got.ecn)
	}
	close(completed)
	<-emitterDone
}

func runtimeFixture(t testing.TB) (*config.Config, ed25519.PrivateKey, trustdoc.Document) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString(der)
	localID, gatewayID := "0", "1"
	document := trustdoc.Document{Nodes: []trustdoc.Node{
		{Name: "example/local", Key: &key, Endpoints: []trustdoc.Endpoint{{ID: &localID, Family: "ip4", Port: 13000}}},
		{Name: "example/gateway", Key: &key, Endpoints: []trustdoc.Endpoint{{ID: &gatewayID, Family: "ip4", Port: 13000}}},
	}}
	cfg := &config.Config{
		Node: identity.MustParse("example/local"),
		Link: config.Link{Endpoints: []config.Endpoint{{Serial: "0", Family: "ip4"}}},
		Dial: config.Dial{To: []identity.Identity{identity.MustParse("example/gateway:1")}},
	}
	return cfg, privateKey, document
}

// signedRuntimeFixture supplies a real signed start to tests of LoadTrust.
func signedRuntimeFixture(t *testing.T, cfg *config.Config, key ed25519.PrivateKey, document trustdoc.Document) string {
	t.Helper()
	dir := t.TempDir()
	if cfg.Link.Port == 0 {
		cfg.Link.Port = 13000
	}
	cfg.Auth.Key = filepath.Join(dir, "key.pem")
	cfg.Auth.Trust = filepath.Join(dir, "trust.cose")
	cfg.Auth.Authority = []string{syntheticAuthority(t)}
	writeKey(t, cfg.Auth.Key, key)
	firstSignedRoster(t, cfg.Auth.Trust, document)
	return dir
}

// testClientOn is testClient recording on bus, for a test whose other parts record there already
func testClientOn(tb testing.TB, bus *events.Bus) *Client {
	tb.Helper()
	cfg, privateKey, reg := runtimeFixture(tb)
	return buildTestClient(tb, cfg, privateKey, reg, netstack.NewRoutesOnly(), bus)
}

// testClientOf is testClient built from the configuration, key and signed-document content a test holds
func testClientOf(tb testing.TB, cfg *config.Config, privateKey ed25519.PrivateKey, document trustdoc.Document) *Client {
	tb.Helper()
	return buildTestClient(tb, cfg, privateKey, document, netstack.NewRoutesOnly(), events.New())
}

// buildTestClient is newClient around mesh recording on bus, closed and its loops waited for when the test ends
// its hub listens on a port of the host's choosing whatever cfg's link.port, which the client still holds, since a reload refuses a
// change of the port and two tests listening on one would collide
func buildTestClient(tb testing.TB, cfg *config.Config, privateKey ed25519.PrivateKey, document trustdoc.Document, mesh *netstack.Mesh, bus *events.Bus) *Client {
	tb.Helper()
	ephemeral := *cfg
	ephemeral.Link.Port = 0
	c, err := newClient(&ephemeral, privateKey, trust(tb, document), mesh, nil, bus)
	if err != nil {
		tb.Fatal(err)
	}
	setServingConfig(c, cfg)
	hub, network := c.hub, c.network
	tb.Cleanup(func() {
		c.ExitStopped()
		c.Close()
		c.peers.Wait()
		_ = hub.Close()
		if network != nil {
			_ = network.Close()
		}
		mesh.Close()
	})
	return c
}

// trust indexes synthetic document content under its raw node keys.
func trust(t testing.TB, document trustdoc.Document) *trustdoc.Index {
	t.Helper()
	index, err := trustdoc.NewIndex(document)
	if err != nil {
		t.Fatal(err)
	}
	return index
}

func syntheticNode(name string, endpoints ...trustdoc.Endpoint) trustdoc.Node {
	if endpoints == nil {
		endpoints = []trustdoc.Endpoint{}
	}
	organization, _, _ := strings.Cut(name, "/")
	seed := sha256.Sum256([]byte(organization))
	der, err := x509.MarshalPKIXPublicKey(ed25519.NewKeyFromSeed(seed[:]).Public())
	if err != nil {
		panic(err)
	}
	key := base64.StdEncoding.EncodeToString(der)
	return trustdoc.Node{Name: name, Key: &key, Endpoints: endpoints}
}

func syntheticEndpoint(serial, family string, address *string, port uint32) trustdoc.Endpoint {
	return trustdoc.Endpoint{ID: &serial, Family: family, Address: address, Port: port}
}

func publicKeyText(public ed25519.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func syntheticAuthority(t testing.TB) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(syntheticSigner().Public())
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func syntheticSigner() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x55}, ed25519.SeedSize))
}

func writeSignedTrust(t testing.TB, path string, payload trustdoc.Payload) {
	t.Helper()
	signed, err := trustdoc.SignPayload(payload, syntheticSigner())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, signed, 0600); err != nil {
		t.Fatal(err)
	}
}

func firstSignedRoster(t testing.TB, path string, document trustdoc.Document) {
	t.Helper()
	writeSignedTrust(t, path, trustdoc.Payload{
		Height: 1, Mesh: trustdoc.MeshID{6: 0x70, 8: 0x80}, Document: document,
	})
}

func signedSuccessor(t testing.TB, path string, held *TrustHeld, document trustdoc.Document) {
	t.Helper()
	payload := held.Verified.Payload
	digest := held.Verified.Digest
	payload.Height++
	payload.Previous = &digest
	payload.Document = document
	writeSignedTrust(t, path, payload)
}

func setSignedServing(c *Client, cfg *config.Config, dir string, loaded TrustResult) {
	c.stateDir = dir
	c.setInitialTrust(cfg, dir, loaded)
}

func setServingConfig(c *Client, cfg *config.Config) {
	view := &servingState{}
	if previous := c.serving.Load(); previous != nil {
		*view = *previous
	}
	view.cfg = cfg
	c.serving.Store(view)
}

func setServingIndex(c *Client, index *trustdoc.Index) {
	view := &servingState{}
	if previous := c.serving.Load(); previous != nil {
		*view = *previous
	}
	view.index = index
	c.serving.Store(view)
}

// testHub is a hub on a memory network of its own, where a dial reaches nothing, closed when the test ends
func testHub(t *testing.T) *transport.Hub {
	t.Helper()
	hub, err := transport.NewMemoryNetwork().NewHub()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hub.Close() })
	return hub
}

type trustFunc func(identity.Identity) (ed25519.PublicKey, error)

// Key gives no family, since the session set asks about a node alone
func (f trustFunc) Key(id identity.Identity) (ed25519.PublicKey, ike.Family, error) {
	key, err := f(id)
	return key, 0, err
}

// admitting is admittingUnder no key
func admitting(named ...identity.Identity) trustFunc { return admittingUnder(nil, named...) }

// admittingUnder is a trust that admits, under key, what it names and the node of each, and every endpoint of a node it names
// as a trust document does, it refuses an endpoint of a node it names only through another endpoint
func admittingUnder(key ed25519.PublicKey, named ...identity.Identity) trustFunc {
	return func(id identity.Identity) (ed25519.PublicKey, error) {
		for _, admitted := range named {
			if id == admitted || id == admitted.Node() || admitted == id.Node() {
				return key, nil
			}
		}
		return nil, fmt.Errorf("%s is not admitted", id)
	}
}

// seeded is the public half of the Ed25519 key whose seed repeats b
func seeded(b byte) ed25519.PublicKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
}

func dialTo(t testing.TB, cfg *config.Config, index *trustdoc.Index, peer identity.Identity) dial {
	t.Helper()
	named := *cfg
	named.Dial = config.Dial{To: []identity.Identity{peer}}
	return dials(&named, index)[0]
}

func TestLoadTrustValidatesRuntimeConfig(t *testing.T) {
	cfg, privateKey, document := runtimeFixture(t)
	dir := signedRuntimeFixture(t, cfg, privateKey, document)
	result, err := LoadTrust(cfg, dir, nil, nil, nil)
	if err != nil || !result.Applies {
		t.Fatalf("valid start: %+v, %v", result, err)
	}
	_, wrongKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir = signedRuntimeFixture(t, cfg, wrongKey, document)
	result, err = LoadTrust(cfg, dir, nil, nil, nil)
	if err == nil && result.Applies {
		t.Fatal("accepted a private key from another organization")
	}
	cfg.Dial.To[0] = cfg.Dial.To[0].At("missing")
	dir = signedRuntimeFixture(t, cfg, privateKey, document)
	result, err = LoadTrust(cfg, dir, nil, nil, nil)
	if err == nil && result.Applies {
		t.Fatal("accepted a peer endpoint missing from the signed document")
	}
}

func TestEachLocalEndpointMatchesTheTrustDocumentsEndpointOfItsSerial(t *testing.T) {
	cfg, privateKey, document := runtimeFixture(t)
	document.Nodes[0].Endpoints = append(document.Nodes[0].Endpoints, syntheticEndpoint("1", "ip6", nil, 13000))
	for _, tc := range []struct {
		name     string
		second   config.Endpoint
		accepted bool
	}{
		{"listed", config.Endpoint{Serial: "1", Family: "ip6"}, true},
		{"unlisted serial", config.Endpoint{Serial: "2", Family: "ip6"}, false},
		{"other family", config.Endpoint{Serial: "1", Family: "ip4"}, false},
	} {
		named := *cfg
		named.Link.Endpoints = []config.Endpoint{cfg.Link.Endpoints[0], tc.second}
		dir := signedRuntimeFixture(t, &named, privateKey, document)
		result, err := LoadTrust(&named, dir, nil, nil, nil)
		if (err == nil && result.Applies) != tc.accepted {
			t.Errorf("%s: link.endpoints %v answered %+v, %v", tc.name, named.Link.Endpoints, result, err)
		}
	}
}

// A signed document may hold nodes reachable over one address family only,
// so a v4-only host finds peers it cannot dial. Skipping such a peer leaves
// the node running, while a peer the document does not name stays fatal.
func TestStartupSkipsAPeerNoLocalFamilyCanDial(t *testing.T) {
	cfg, privateKey, document := runtimeFixture(t)
	document.Nodes = append(document.Nodes, trustdoc.Node{Name: "example/v6only", Key: document.Nodes[0].Key,
		Endpoints: []trustdoc.Endpoint{syntheticEndpoint("0", "ip6", nil, 13000)}})
	cfg.Dial.To = append(cfg.Dial.To, identity.MustParse("example/v6only"))
	dir := signedRuntimeFixture(t, cfg, privateKey, document)
	result, err := LoadTrust(cfg, dir, nil, nil, nil)
	if err != nil || !result.Applies {
		t.Fatalf("a v6-only peer stopped a v4-only node from starting: %+v, %v", result, err)
	}

	// The same peer named by a serial is somebody writing the wrong thing
	// down rather than the shape of the document, and still refuses.
	cfg.Dial.To[len(cfg.Dial.To)-1] = cfg.Dial.To[len(cfg.Dial.To)-1].At("0")
	dir = signedRuntimeFixture(t, cfg, privateKey, document)
	result, err = LoadTrust(cfg, dir, nil, nil, nil)
	if err == nil && result.Applies {
		t.Error("a peer endpoint named by serial in a family this node has not is accepted")
	}

	// And a node the document has never named still refuses.
	cfg.Dial.To[len(cfg.Dial.To)-1] = identity.MustParse("example/absent")
	dir = signedRuntimeFixture(t, cfg, privateKey, document)
	result, err = LoadTrust(cfg, dir, nil, nil, nil)
	if err == nil && result.Applies {
		t.Error("a peer the document does not name is accepted")
	}
}

// The fleet's BIRD exports only its own directly connected routes, so a node
// hears about a prefix from the node that originates it or not at all. Dialing
// a few exits and relying on transit reaches those exits and nothing behind
// them, which is why a full mesh dials every node the signed document names.
func TestFullMeshDialsEveryNodeTheTrustDocumentNames(t *testing.T) {
	cfg, _, reg := runtimeFixture(t)
	reg.Nodes = append(reg.Nodes,
		trustdoc.Node{Name: "example/other", Key: reg.Nodes[0].Key, Endpoints: []trustdoc.Endpoint{syntheticEndpoint("0", "ip4", nil, 13000)}},
		syntheticNode("elsewhere/far", syntheticEndpoint("0", "ip4", nil, 13000)),
	)

	x := trust(t, reg)
	if got := effectivePeers(cfg, x); len(got) != 1 || got[0].Node() != identity.MustParse("example/gateway") {
		t.Fatalf("without full_mesh the peers list is not honored: %v", got)
	}

	// The configured entry stays, and stays first, because it can pin a
	// serial_number that a generated entry cannot. Generating a second one for
	// the same node would dial both of its endpoints.
	cfg.Dial.All = true
	got := effectivePeers(cfg, x)
	var names []string
	for _, peer := range got {
		names = append(names, peer.Node().String())
	}
	want := []string{"example/gateway", "example/other", "elsewhere/far"}
	if !slices.Equal(names, want) {
		t.Errorf("full_mesh dials %v, want %v", names, want)
	}
	if got[0] != identity.MustParse("example/gateway:1") {
		t.Errorf("the configured entry lost its pinned serial, got %s", got[0])
	}
	// Every organization, not only this node's own: the signed document is
	// the trust root for the whole mesh and dial.all includes all of it.
	for _, peer := range got {
		if peer.Node() == cfg.Node {
			t.Error("dial.all dialed this node itself")
		}
	}
}

// A local endpoint is compared by value to decide whether a reload may
// proceed, so two loads of one file have to report the same endpoints. The
// reload exists so a node joining the mesh does not restart every other node's
// dataplane, and a file that reads differently on every load refuses all of
// them.
func TestReloadSurvivesRereadingOneFile(t *testing.T) {
	const body = `{"node":"example/laptop",
		"auth":{"key":"k","trust":"r"},
		"dial":{"all":true},
		"link":{"port":13000,"endpoints":[
			{"serial":"0","family":"ip6"},
			{"serial":"1","family":"ip4"}]}}`
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	first, err := config.Load(path)
	if err != nil {
		t.Fatalf("a json configuration was refused: %v", err)
	}
	second, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(first.Link.Endpoints, second.Link.Endpoints) {
		t.Fatal("two loads of one file report different endpoints, so every reload is refused")
	}
	if err := reloadable(first, second); err != nil {
		t.Fatalf("reloading an unchanged file was refused: %v", err)
	}

	// Both halves of an endpoint reach something built once at startup.
	for name, change := range map[string]func(*config.Config){
		"family": func(c *config.Config) { c.Link.Endpoints[0].Family = "ip4" },
		"serial": func(c *config.Config) { c.Link.Endpoints[0].Serial = "9" },
	} {
		altered := *second
		altered.Link.Endpoints = slices.Clone(second.Link.Endpoints)
		change(&altered)
		if err := reloadable(first, &altered); err == nil {
			t.Errorf("a changed endpoint %s was accepted in place", name)
		}
	}
}

func TestValidateESPTunnelPayload(t *testing.T) {
	ipv4 := make([]byte, 20)
	ipv4[0], ipv4[3] = 0x45, 20
	ipv6 := make([]byte, 40)
	ipv6[0] = 0x60
	// A payload length of zero is the jumbogram encoding, which this tunnel
	// does not carry, so the padded case needs a packet with a real payload.
	ipv6Payload := make([]byte, 48)
	ipv6Payload[0] = 0x60
	binary.BigEndian.PutUint16(ipv6Payload[4:6], 8)
	for _, test := range []struct {
		name    string
		plain   []byte
		nh      byte
		deliver bool
		wantErr bool
		want    []byte
	}{
		{name: "IPv4", plain: ipv4, nh: esp.NextHeaderIPv4, deliver: true},
		{name: "IPv6", plain: ipv6, nh: esp.NextHeaderIPv6, deliver: true},
		{name: "dummy", plain: ipv6, nh: esp.NextHeaderNone},
		{name: "version mismatch", plain: ipv6, nh: esp.NextHeaderIPv4, wantErr: true},
		{name: "unsupported", plain: ipv4, nh: 6, wantErr: true},
		// RFC 4303 section 2.7: a sender may append Traffic Flow
		// Confidentiality padding after the payload in tunnel mode, and the
		// IP length field lets the receiver discard it. Refusing the
		// packet instead dropped every packet from a peer with tfcpad set,
		// silently, since nothing above ESP reads the length.
		{name: "IPv4 with TFC padding", plain: append(append([]byte(nil), ipv4...), 0, 0, 0), nh: esp.NextHeaderIPv4, deliver: true, want: ipv4},
		{name: "IPv6 with TFC padding", plain: append(append([]byte(nil), ipv6Payload...), 7, 7), nh: esp.NextHeaderIPv6, deliver: true, want: ipv6Payload},
		{name: "IPv4 shorter than its header claims", plain: ipv4[:len(ipv4)-1], nh: esp.NextHeaderIPv4, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			inner, deliver, err := validateESPTunnelPayload(test.plain, test.nh)
			if (err != nil) != test.wantErr || deliver != test.deliver {
				t.Fatalf("got deliver=%v err=%v; want deliver=%v err=%v", deliver, err, test.deliver, test.wantErr)
			}
			if test.want != nil && !bytes.Equal(inner, test.want) {
				t.Errorf("the delivered packet is %x, want %x", inner, test.want)
			}
		})
	}
}

func TestSyncPeersStartsAndStopsDialers(t *testing.T) {
	c := testClient(t)
	// a memory hub, so the dialers' handshakes to a port nothing answers on never reach the host's sockets
	c.hub = testHub(t)
	setServingConfig(c, &config.Config{
		Node: identity.MustParse("example/node"),
		Link: config.Link{Endpoints: []config.Endpoint{{Serial: "0", Family: "ip4"}}},
		Dial: config.Dial{To: []identity.Identity{
			identity.MustParse("example/a"),
			identity.MustParse("example/b"),
		}},
	})
	// Both nodes are in the signed document carrying an address, so each dialer stays
	// in its retry loop against a port nothing answers on rather than giving
	// up and taking itself out of the map. An endpoint with no address at all
	// is one no dial can use, which a dialer now reports and stands down from,
	// and the bookkeeping this tests would then race that goroutine. What is
	// under test is the bookkeeping, not the dialing.
	unreachable := "127.0.0.1"
	reg := trustdoc.Document{Nodes: []trustdoc.Node{
		syntheticNode("example/a", syntheticEndpoint("0", "ip4", &unreachable, 13000)),
		syntheticNode("example/b", syntheticEndpoint("0", "ip4", &unreachable, 13000)),
	}}
	setServingIndex(c, trust(t, reg))

	c.syncPeers()
	if got := dialerCount(c); got != 2 {
		t.Fatalf("started %d dialers, want 2", got)
	}
	if !hasDialer(c, "example/a@0") {
		t.Fatal("no dialer for the first peer")
	}

	// Dropping one peer stops exactly that dialer and leaves the other alone.
	setServingConfig(c, &config.Config{
		Node: identity.MustParse("example/node"),
		Link: config.Link{Endpoints: []config.Endpoint{{Serial: "0", Family: "ip4"}}},
		Dial: config.Dial{To: []identity.Identity{identity.MustParse("example/a")}},
	})
	c.syncPeers()
	if got := dialerCount(c); got != 1 {
		t.Fatalf("after removing a peer there are %d dialers, want 1", got)
	}
	if !hasDialer(c, "example/a@0") {
		t.Fatal("the surviving peer's dialer was replaced or removed")
	}
	if hasDialer(c, "example/b@0") {
		t.Fatal("the removed peer's dialer is still tracked")
	}
	c.cancel()
	c.peers.Wait()
}

// The dialer map is written by every dialer that ends on its own, so a test
// reads it the way syncPeers does.
func dialerCount(c *Client) int {
	c.dialersMu.Lock()
	defer c.dialersMu.Unlock()
	return len(c.dialers)
}

func hasDialer(c *Client, path string) bool { return dialerAt(c, path) != nil }

func dialerAt(c *Client, path string) *dialer {
	c.dialersMu.Lock()
	defer c.dialersMu.Unlock()
	return c.dialers[path]
}

// dialerPaths is the path of every dialer c runs, sorted
func dialerPaths(c *Client) []string {
	c.dialersMu.Lock()
	defer c.dialersMu.Unlock()
	return slices.Sorted(maps.Keys(c.dialers))
}

// dialerContexts is the context of every dialer holding an underlay record, which noteDialed keys by it
func dialerContexts(c *Client) []context.Context {
	c.dialed.mu.Lock()
	defer c.dialed.mu.Unlock()
	return slices.Collect(maps.Keys(c.dialed.by))
}

// isClosed reports whether ch is closed, without waiting
func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// durationOf is an optional duration as a config holds it
// an absent one is nil, so a present one is behind a pointer
func durationOf(d time.Duration) *schema.Duration {
	value := schema.Duration(d)
	return &value
}

func TestReloadRefusesChangesItCannotApply(t *testing.T) {
	base := &config.Config{
		Node: identity.MustParse("example/node"),
		Link: config.Link{Port: 13000, Endpoints: []config.Endpoint{{Serial: "0", Family: "ip4"}}},
	}
	window := uint32(8192)
	// Every refusal, not a sample of them. Each of these is read once at
	// startup by something a reload cannot reach, so accepting one would
	// report a reload that changed nothing, or leave the node running two
	// policies at the same time.
	for name, change := range map[string]func(*config.Config){
		"node": func(c *config.Config) { c.Node = identity.MustParse("example/other") },
		"port": func(c *config.Config) { c.Link.Port = 14000 },
		"tun":  func(c *config.Config) { c.Link.TUN = "ranet9" },
		"endpoints": func(c *config.Config) {
			c.Link.Endpoints = []config.Endpoint{{Serial: "1", Family: "ip6"}}
		},
		"cap.transit": func(c *config.Config) { c.Cap.Transit = &babel.Transit{} },
		"cap.table":   func(c *config.Config) { c.Cap.Table = &kernel.Table{ID: 201} },
		// a session takes the replay window and the rekey timers from the listener built at startup when it is accepted
		// and from the file when it is dialed, and one field let through runs two policies at once
		"cap.crypto replay": func(c *config.Config) {
			c.Cap.Crypto = &ike.Crypto{Replay: &window}
		},
		"cap.crypto rekey child": func(c *config.Config) {
			c.Cap.Crypto = &ike.Crypto{Rekey: ike.Rekey{Child: durationOf(2 * ike.DefaultChildRekey)}}
		},
		"cap.crypto rekey ike": func(c *config.Config) {
			c.Cap.Crypto = &ike.Crypto{Rekey: ike.Rekey{IKE: durationOf(2 * ike.DefaultIKERekey)}}
		},
		"cap.crypto rekey margin": func(c *config.Config) {
			c.Cap.Crypto = &ike.Crypto{Rekey: ike.Rekey{Margin: durationOf(2 * ike.DefaultRekeyMargin)}}
		},
		"cap.crypto rekey jitter": func(c *config.Config) {
			c.Cap.Crypto = &ike.Crypto{Rekey: ike.Rekey{Jitter: durationOf(2 * ike.DefaultRekeyJitter)}}
		},
		"cap.crypto rekey retry first": func(c *config.Config) {
			c.Cap.Crypto = &ike.Crypto{Rekey: ike.Rekey{Retry: ike.Retry{First: durationOf(2 * ike.DefaultRetryFirst)}}}
		},
		"cap.crypto rekey retry max": func(c *config.Config) {
			c.Cap.Crypto = &ike.Crypto{Rekey: ike.Rekey{Retry: ike.Retry{Max: durationOf(2 * ike.DefaultRetryMax)}}}
		},
		"cap.egress": func(c *config.Config) {
			c.Cap.Egress = &egress.Egress{Advertise: []schema.Prefix{schema.MustPrefix("0.0.0.0/0")}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			next := *base
			change(&next)
			if err := reloadable(base, &next); err == nil {
				t.Fatal("a change that needs a restart was accepted")
			}
		})
	}
	unchanged := *base
	unchanged.Dial.To = []identity.Identity{identity.MustParse("example/a")}
	if err := reloadable(base, &unchanged); err != nil {
		t.Fatalf("adding a peer was refused: %v", err)
	}
}

// The babel intervals default inside the speaker rather than in
// SpeakerConfig, so a node started from a config that omits them compares
// against zero. Writing out the value already running, which is the value
// examples/config.yaml ships, then reads as a change and refuses this reload
// and every later one, and with it every signed document the node would have picked
// up.
// a reload that writes them out applies no cap.babel, and a changed interval does
func TestReloadTakesABabelDefaultWrittenOut(t *testing.T) {
	omitted := &config.Config{Node: identity.MustParse("example/node"), Link: config.Link{Port: 13000}}
	written := *omitted
	written.Cap.Babel = &babel.Config{
		Hello:  schema.Duration(4 * time.Second),
		Update: schema.Duration(16 * time.Second),
	}
	if err := reloadable(omitted, &written); err != nil {
		t.Errorf("writing out the intervals already running was refused: %v", err)
	}
	if got := changedCapabilities(omitted, &written); len(got) != 0 {
		t.Errorf("writing out the intervals already running applied %v", got)
	}
	written.Cap.Babel = &babel.Config{Hello: schema.Duration(8 * time.Second)}
	if got := changedCapabilities(omitted, &written); !slices.Equal(got, []string{"cap.babel"}) {
		t.Errorf("a changed hello interval applied %v, want cap.babel", got)
	}
}

// a session reports its IKE control half's end whichever half saw the mux close first, the replacement of its IKE SA for a new handshake among them
// a dialer dials again at once only on that report
func TestSessionEndReportsItsIKEControlEnd(t *testing.T) {
	closed := sessionResult{"ESP receive", errors.New("transport: closed")}
	for _, why := range []sessionResult{
		{ikeControl, fmt.Errorf("%w, so the session deleted the IKE SA for a new handshake", ike.ErrPRFUnlisted)},
		{ikeControl, errors.New("ike: the peer deleted the IKE SA")},
		{ikeControl, errors.New("ike: peer unresponsive after 5 attempts")},
	} {
		for _, ends := range [][2]sessionResult{{closed, why}, {why, closed}} {
			if got := endOf(ends[0], ends[1]); got != why {
				t.Errorf("a session whose %s half ended first reported the %s half's %v, want %v", ends[0].component, got.component, got.err, why.err)
			}
		}
	}
}

// a reload applies the cap.crypto lists in place and names each list it changed by its key
// writing out the lists a node runs without them changes nothing
// and a timer changed beside a list still needs a restart
func TestReloadAppliesTheCryptoListsInPlace(t *testing.T) {
	omitted := &config.Config{Node: identity.MustParse("example/node"), Link: config.Link{Port: 13000}}
	written := *omitted
	written.Cap.Crypto = &ike.Crypto{
		IKE: ike.IKESuites{Cipher: []string{"aes256gcm", "aes128gcm", "chacha20poly1305"}, PRF: []string{"sha384", "sha256"}, Kex: []string{"x25519+mlkem768", "x25519", "p384", "p256"}},
		ESP: ike.ESPSuites{Cipher: []string{"aes256gcm", "aes128gcm", "chacha20poly1305"}},
	}
	if err := reloadable(omitted, &written); err != nil {
		t.Errorf("writing out the lists already running was refused: %v", err)
	}
	if got := changedCapabilities(omitted, &written); len(got) != 0 {
		t.Errorf("writing out the lists already running applied %v", got)
	}
	narrowed := *omitted
	narrowed.Cap.Crypto = &ike.Crypto{IKE: ike.IKESuites{Kex: []string{"p256"}}, ESP: ike.ESPSuites{Cipher: []string{"chacha20poly1305"}}}
	if err := reloadable(omitted, &narrowed); err != nil {
		t.Errorf("narrowing the lists was refused: %v", err)
	}
	if got, want := changedCapabilities(omitted, &narrowed), []string{"cap.crypto.ike.kex", "cap.crypto.esp.cipher"}; !slices.Equal(got, want) {
		t.Errorf("narrowing kex and esp cipher applied %v, want %v", got, want)
	}
	window := uint32(8192)
	retimed := narrowed
	retimed.Cap.Crypto = &ike.Crypto{Replay: &window, IKE: narrowed.Cap.Crypto.IKE, ESP: narrowed.Cap.Crypto.ESP}
	if err := reloadable(omitted, &retimed); err == nil || !strings.Contains(err.Error(), "cap.crypto rekey or replay changed") {
		t.Errorf("a replay window changed beside the lists drew %v, want the restart it needs", err)
	}
}

// The key is read once, in New, and the responder captured it when Run built
// it. A rotation is staged by writing the new key where the old one was, so
// comparing the configured path would report a reload that changed nothing
// while the node kept signing with the key it started on.
func TestReloadRefusesARotatedPrivateKey(t *testing.T) {
	dir := t.TempDir()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString(der)
	reg := trustdoc.Document{Nodes: []trustdoc.Node{{
		Name: "example/laptop", Key: &key, Endpoints: []trustdoc.Endpoint{syntheticEndpoint("1", "ip4", nil, 13000)},
	}}}
	trustPath := filepath.Join(dir, "trust.cose")
	firstSignedRoster(t, trustPath, reg)
	keyPath := filepath.Join(dir, "key.pem")
	writeKey(t, keyPath, privateKey)
	configPath := filepath.Join(dir, "config.json")
	body := fmt.Sprintf(`{"node":"example/laptop",
		"auth":{"key":%q,"trust":%q,"authority":[%q]},
		"dial":{"all":true},
		"link":{"port":13000,"endpoints":[{"serial":"1","family":"ip4"}]}}`, keyPath, trustPath, syntheticAuthority(t))
	if err := os.WriteFile(configPath, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadTrust(cfg, dir, nil, nil, &TrustChecks{Members: func(index *trustdoc.Index) error {
		return ValidateTrustReplacement(cfg, privateKey, index)
	}})
	if err != nil || !loaded.Applies {
		t.Fatalf("signed initial trust: %+v, %v", loaded, err)
	}
	c := testClientOf(t, cfg, privateKey, reg)
	setSignedServing(c, cfg, dir, loaded)

	if err := c.ReloadFrom(configPath); err != nil {
		t.Fatalf("reloading on the key this node started with: %v", err)
	}
	// Rotated in place, which is how one is staged, so the path in the config
	// says nothing about it.
	_, rotated, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	writeKey(t, keyPath, rotated)
	if err := c.ReloadFrom(configPath); err == nil {
		t.Error("a reload reported success while the node kept signing with the key it started on")
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if err := c.ReloadFrom(configPath); err == nil {
		t.Error("a key file that no longer exists reported a successful reload")
	}
}

// announce is the capability's list built from the prefixes a test holds.
func announce(prefixes ...string) []schema.Announce {
	out := make([]schema.Announce, 0, len(prefixes))
	for _, prefix := range prefixes {
		out = append(out, schema.Announce{Prefix: schema.MustPrefix(prefix)})
	}
	return out
}

func reloadFixture(t *testing.T) (*Client, string) {
	t.Helper()
	return reloadFixtureOf(t, func(*config.Config) {})
}

// reloadFixtureOf is reloadFixture with its configuration changed by start before the client is built, so the speaker carries it
func reloadFixtureOf(t *testing.T, start func(*config.Config)) (*Client, string) {
	t.Helper()
	cfg, privateKey, reg := runtimeFixture(t)
	dir := t.TempDir()
	cfg.Link.Port = 13000
	cfg.Auth.Key = filepath.Join(dir, "key.pem")
	cfg.Auth.Trust = filepath.Join(dir, "trust.cose")
	cfg.Auth.Authority = []string{syntheticAuthority(t)}
	writeKey(t, cfg.Auth.Key, privateKey)
	firstSignedRoster(t, cfg.Auth.Trust, reg)
	start(cfg)
	loaded, err := LoadTrust(cfg, dir, nil, nil, &TrustChecks{Members: func(index *trustdoc.Index) error {
		return ValidateTrustReplacement(cfg, privateKey, index)
	}})
	if err != nil || !loaded.Applies {
		t.Fatalf("signed initial trust: %+v, %v", loaded, err)
	}
	c := testClientOf(t, cfg, privateKey, reg)
	setSignedServing(c, cfg, dir, loaded)
	return c, filepath.Join(dir, "config.yaml")
}

func TestMetricsExposesBabelAndSessionState(t *testing.T) {
	c := testClient(t)
	speaker := c.speaker
	speaker.SetOriginated([]babel.OriginatedRoute{{Destination: netip.MustParsePrefix("192.0.2.5/32")}})
	// A neighbor and a session, or every per-peer and per-path line below is
	// a loop over nothing and only the scalars are ever written.
	// A peer whose transport never returns, so its drop counter is
	// something other than zero: a per-neighbor line asserted at zero cannot
	// tell the count from no counting at all.
	blocked := make(chan struct{})
	var drain sync.Once
	peer := netstack.NewPeer("gateway",
		func(int) (netstack.BatchSealer, error) {
			return func(raw [][]byte, _ []byte, out [][]byte) ([][]byte, error) {
				return append(out[:0], raw...), nil
			}, nil
		},
		func([][]byte) error { <-blocked; return nil }, nil)
	defer func() { drain.Do(func() { close(blocked) }); peer.Close() }()
	handle := speaker.AddPeer(peer, identity.Identity{})
	defer handle.Close()
	for {
		place, err := peer.ReserveRawOrDrop([]byte("bulk"), 41)
		if err != nil {
			break
		}
		place.Send()
	}
	if _, err := peer.ReserveRawOrDrop([]byte("one more"), 41); err == nil {
		t.Fatal("the peer took a packet past its budget, so its drop counter proves nothing")
	}
	// The node's hub with its unclaimed queue filled, so the refused counter reads
	// something: nothing else in this test would give it a value other than
	// the zero it has with the counting deleted. Overflowing that queue is not
	// this node falling behind on receive, which the other counter reports,
	// so it is the refused one this drives.
	refused := fillUnclaimedQueue(t, c.hub)
	c.sessions.close = func(*ike.Session) {}
	c.sessions.active = func(*ike.Session) bool { return true }
	release, adopted := c.sessions.adoptPreferred(t, "example/gateway:1@0", &ike.Session{}, true, nil)
	if !adopted {
		t.Fatal("the session was not adopted, so the per-path lines would be empty")
	}
	defer release()
	c.countInbound(7)
	c.noteInboundDropped("peer", 2, errors.New("replayed"))

	// A hello, an IHU and one route, so every per-neighbor line below reads
	// something other than the zero it would read with the counting deleted.
	speaker.Receive(peer, babelPacket(
		babel.EncodeHello(babel.Hello{Seqno: 1, Interval: 1000}),
		babel.EncodeIHU(babel.IHU{RxCost: 96, Interval: 1000}),
		babel.EncodeRouterID([8]byte{1}),
		babel.EncodeUpdate(babel.Update{AE: 2, Plen: 64, Prefix: netip.MustParseAddr("fd00:1::").AsSlice(),
			Seqno: 1, Metric: 20, Interval: 1000}),
	))

	stats := speaker.Stats()
	if len(stats.Neighbors) != 1 || stats.Neighbors[0].Cost == 0 || stats.Neighbors[0].Dropped == 0 ||
		stats.Neighbors[0].Routes == 0 || !stats.Neighbors[0].Alive {
		t.Fatalf("the fixture leaves %+v, so asserting the per-neighbor lines proves nothing", stats.Neighbors)
	}
	var out bytes.Buffer
	c.Metrics(&out)
	text := out.String()
	for _, want := range []string{
		"ranet3_babel_routes_originated 1",
		fmt.Sprintf("ranet3_babel_routes_selected %d", stats.Selected),
		// each refusal the hub counted is of an IKE_SA_INIT the full queue had no room for, so this cause's line carries the whole count
		fmt.Sprintf(`ranet3_receive_refused_total{cause="unclaimed_full"} %d`, refused),
		`ranet3_receive_refused_total{cause="unknown_esp"} 0`,
		// Nothing here fills a session's receive queue or holds all its
		// receive buffers, the only things that raise the other one, so it
		// reads zero and says so.
		"ranet3_receive_dropped_total 0",
		// nor does anything fail a tun write
		"ranet3_tun_writes_failed_total 0",
		"ranet3_sessions 1",
		"ranet3_esp_inbound_packets_total 7",
		"ranet3_esp_inbound_dropped_total 2",
		`ranet3_session_up{path="example/gateway:1@0"} 1`,
		fmt.Sprintf(`ranet3_babel_neighbor_up{peer="gateway"} %d`, boolValue(stats.Neighbors[0].Alive)),
		fmt.Sprintf(`ranet3_babel_routes_received{peer="gateway"} %d`, stats.Neighbors[0].Routes),
		// A neighbor that has said nothing costs infinity, and the peer above
		// refused at least one packet, so neither line is zero either way.
		fmt.Sprintf(`ranet3_babel_neighbor_cost{peer="gateway"} %d`, stats.Neighbors[0].Cost),
		fmt.Sprintf(`ranet3_peer_send_dropped_total{peer="gateway"} %d`, stats.Neighbors[0].Dropped),
		// every drop above is a refusal at the budget
		// so the delay's own series reads zero while the total does not
		`ranet3_peer_send_delay_dropped_total{peer="gateway"} 0`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("metrics output is missing %q:\n%s", want, text)
		}
	}
	// Every series needs its HELP and TYPE, or a scrape rejects the sample.
	for _, name := range []string{
		"ranet3_sessions", "ranet3_esp_inbound_packets_total",
		"ranet3_esp_inbound_ce_total", "ranet3_esp_inbound_ecn_unused_total",
		"ranet3_session_up", "ranet3_babel_neighbor_up",
		"ranet3_babel_neighbor_cost", "ranet3_babel_routes_received",
		"ranet3_peer_send_dropped_total", "ranet3_peer_send_delay_dropped_total", "ranet3_receive_dropped_total",
		"ranet3_transport_pair_sockets", "ranet3_transport_pair_fallbacks_total", "ranet3_transport_pair_connects_failed_total",
		"ranet3_tun_reads_truncated_total", "ranet3_tun_frames_refused_total", "ranet3_tun_writes_failed_total",
		"ranet3_transit_packets_total",
	} {
		if !strings.Contains(text, "# HELP "+name+" ") || !strings.Contains(text, "# TYPE "+name+" ") {
			t.Errorf("metric %s has no HELP or TYPE", name)
		}
	}

	// A scrape reaches the handler, and it is the only place the content type
	// is set.
	recorder := httptest.NewRecorder()
	c.MetricsHandler().ServeHTTP(recorder, httptest.NewRequest("GET", "/metrics", nil))
	if got := recorder.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/plain") {
		t.Errorf("the handler served %q, which prometheus will not parse", got)
	}
	if recorder.Body.String() != text {
		t.Error("the handler served something other than what Metrics writes")
	}
}

// Two nodes that dial each other at once land both sessions on the same path
// name at both ends. They have to pick the same survivor whichever order the
// two handshakes finish in locally, or each keeps the SA the other tore down
// and nothing crosses until dead peer detection notices.
func TestSimultaneousOpenConvergesOnSameSession(t *testing.T) {
	a, b := identity.MustParse("example/alpha:1"), identity.MustParse("example/bravo:1")
	if preferInitiator(a, b) == preferInitiator(b, a) {
		t.Fatal("both ends think the same one should dial, so there is no tie-break at all")
	}

	// One session per direction, named by who opened it. Both nodes see both.
	const dialedByA, dialedByB = "dialed-by-a", "dialed-by-b"
	allAlive := func(*ike.Session) bool { return true }
	noneAlive := func(*ike.Session) bool { return false }
	// resolve replays one node's arrival order and reports which session it
	// keeps. local is that node's own identity.
	// alive records what this node believes about each session. The two ends read
	// their own clocks, so they are not obliged to agree, and the rule has to
	// converge anyway.
	resolve := func(local, remote identity.Identity, order []string, alive func(*ike.Session) bool) string {
		set := newSessionSet()
		set.close = func(*ike.Session) {}
		set.active = alive
		set.ended = func(*ike.Session) bool { return false }
		set.trust = admitting(remote)
		sessions := map[string]*ike.Session{dialedByA: {}, dialedByB: {}}
		for _, which := range order {
			set.adoptAt(t, "path", sessions[which], local, remote, nil, (which == dialedByA) == (local == a))
		}
		for name, sess := range sessions {
			if live := set.live["path"]; live != nil && live.session == sess {
				return name
			}
		}
		return ""
	}

	orders := [][]string{{dialedByA, dialedByB}, {dialedByB, dialedByA}}
	for _, orderA := range orders {
		for _, orderB := range orders {
			for _, liveness := range []struct {
				name string
				a, b func(*ike.Session) bool
			}{
				{"both alive", allAlive, allAlive},
				{"alpha sees its incumbent as dead", noneAlive, allAlive},
				{"bravo sees its incumbent as dead", allAlive, noneAlive},
				{"both see theirs as dead", noneAlive, noneAlive},
			} {
				keptByA := resolve(a, b, orderA, liveness.a)
				keptByB := resolve(b, a, orderB, liveness.b)
				if keptByA == "" || keptByB == "" {
					t.Fatalf("a node kept no session at all (%s, a=%v b=%v)", liveness.name, orderA, orderB)
				}
				if keptByA != keptByB {
					t.Fatalf("%s: alpha kept %s and bravo kept %s (a=%v b=%v), so each closes the one the other kept",
						liveness.name, keptByA, keptByB, orderA, orderB)
				}
			}
		}
	}
}

// Losing the resolution must not send the dialer straight back in. Without a
// stand-down the two ends take turns replacing each other's session every
// reconnect delay for as long as the process runs, and every replacement
// withdraws the routes learned through that peer.
func TestSessionSetReportsEstablishedPath(t *testing.T) {
	set := newSessionSet()
	set.close = func(*ike.Session) {}
	set.active = func(*ike.Session) bool { return true }
	set.ended = func(*ike.Session) bool { return false }
	if set.holds("path", false) {
		t.Fatal("an empty set reports a session, so neither end would ever dial")
	}
	sess := &ike.Session{}
	release, adopted := set.adoptPreferred(t, "path", sess, true, nil)
	if !adopted {
		t.Fatal("the first session was not adopted")
	}
	if !set.holds("path", true) {
		t.Error("a live session is not reported, so the peer's dialer keeps opening more")
	}
	release()
	if set.holds("path", false) {
		t.Error("the path is still held after the session ended, so nothing would redial")
	}
}

// The count the route reconciler waits on before it hands the mesh this
// machine's own traffic is the narrow one: a peer that has recently proved it
// is there, not a session object in a map. A peer that rebooted leaves an entry
// looking established for over a minute, and counting it hands the machine's
// traffic to a mesh that carries nothing, which installs an announced default
// out of a dead tun and takes the machine's network with it.
func TestLiveCountCountsOnlyWhatProvedItsPeerIsThere(t *testing.T) {
	set := newSessionSet()
	set.close = func(*ike.Session) {}
	proving, stale := &ike.Session{}, &ike.Session{}
	set.active = func(sess *ike.Session) bool { return sess == proving }
	if got := set.liveCount(); got != 0 {
		t.Fatalf("an empty set counted %d", got)
	}
	// Both installed, so a count of the map alone answers two.
	for path, sess := range map[string]*ike.Session{"proving": proving, "stale": stale} {
		if _, adopted := set.adoptPreferred(t, path, sess, true, nil); !adopted {
			t.Fatalf("the %s session was not adopted", path)
		}
	}
	if len(set.live) != 2 {
		t.Fatalf("the set holds %d sessions, so the two cases are not both in it", len(set.live))
	}
	if got := set.liveCount(); got != 1 {
		t.Errorf("the count is %d, want only the session that proved its peer is there", got)
	}
	// And none once the one that was proving stops.
	set.active = func(*ike.Session) bool { return false }
	if got := set.liveCount(); got != 0 {
		t.Errorf("a set where nothing proves its peer counted %d", got)
	}
}

// A peer that reboots leaves an SA on this side that looks established until
// dead peer detection reaps it, a minute or more later. Declining its fresh
// handshake in favor of that one locks it out for the whole of that minute,
// and because the stale entry also stops our own dialer, neither end opens
// anything at all.
// A peer that rebooted leaves an SA on this side that looks established until
// dead peer detection reaps it a minute later. That entry must not stand this
// node's dialer down, or neither end opens anything for the whole of that
// minute: the peer has no session, and we are waiting behind one that is gone.
func TestStaleIncumbentDoesNotStandDialerDown(t *testing.T) {
	set := newSessionSet()
	set.close = func(*ike.Session) {}
	stale, fresh := &ike.Session{}, &ike.Session{}
	set.active = func(sess *ike.Session) bool { return sess != stale }
	set.ended = func(*ike.Session) bool { return false }

	if _, adopted := set.adoptPreferred(t, "path", stale, true, nil); !adopted {
		t.Fatal("the first session was not adopted")
	}
	// the dial is the one both ends prefer, which adopt takes over the stale entry
	if set.holds("path", true) {
		t.Fatal("a session that has stopped proving the peer is there still stops our dialer")
	}
	// The dialer then opens one, and this end prefers it because it is the one
	// both ends agree should be dialed, so it takes over from the stale entry.
	if _, adopted := set.adoptPreferred(t, "path", fresh, true, nil); !adopted {
		t.Fatal("the dialer's own session was declined")
	}
	if live := set.live["path"]; live == nil || live.session != fresh {
		t.Error("the stale session is still the live one")
	}
	if !set.holds("path", true) {
		t.Error("the replacement does not stand the dialer down")
	}
	// an incumbent neither end prefers is one adopt replaces with any dial, so once stale it stands down none, the dial neither end prefers included
	if _, adopted := set.adoptPreferred(t, "unpreferred", stale, false, nil); !adopted {
		t.Fatal("the session neither end prefers was not adopted on a free path")
	}
	if set.holds("unpreferred", false) {
		t.Error("a stale session neither end prefers stops a dial neither end prefers")
	}
}

// The preference rule still has to hold when the incumbent really is alive, or
// two nodes dialing each other at once keep different sessions.
func TestSessionSetKeepsActivePreferredSession(t *testing.T) {
	set := newSessionSet()
	set.close = func(*ike.Session) {}
	set.active = func(*ike.Session) bool { return true }
	set.ended = func(*ike.Session) bool { return false }
	winner, loser := &ike.Session{}, &ike.Session{}
	set.adoptPreferred(t, "path", winner, true, nil)
	if _, adopted := set.adoptPreferred(t, "path", loser, false, nil); adopted {
		t.Error("the session neither end prefers replaced the one both do")
	}
	if live := set.live["path"]; live == nil || live.session != winner {
		t.Error("the preferred session was not kept")
	}
}

// A dialer that gives up on its own must not leave its entry behind. A signed
// document can change when a node joins the mesh, so a peer that is
// briefly not in it is ordinary, and an entry that still says "running"
// makes every later reload skip that peer until the process restarts.
func TestSyncPeersRestartsDialerThatGaveUp(t *testing.T) {
	c := testClient(t)
	// a memory hub, so the dialer's handshakes to a port nothing answers on never reach the host's sockets
	c.hub = testHub(t)
	// A pinned serial the empty document lacks is refused at the dialer's first
	// pass, which returns rather than looping.
	setServingConfig(c, &config.Config{
		Node: identity.MustParse("example/node"),
		Link: config.Link{Endpoints: []config.Endpoint{{Serial: "0", Family: "ip4"}}},
		Dial: config.Dial{To: []identity.Identity{identity.MustParse("example/a:1")}},
	})
	setServingIndex(c, trust(t, trustdoc.Document{Nodes: []trustdoc.Node{}}))

	c.syncPeers()
	c.peers.Wait()
	if remaining := dialerCount(c); remaining != 0 {
		t.Fatalf("a dialer that returned left %d entries behind", remaining)
	}

	// The document now names the node, carrying an address, and a reload has
	// to pick it up. The address holds the count below still: a dialer with
	// nowhere to dial gives up at its first pass and drops its own entry,
	// so a run that read the map after that goroutine was scheduled read one.
	// It is also the difference the entry had to be dropped for, since an
	// entry still reading "running" makes this reload skip the peer outright.
	loopback := "127.0.0.1"
	named := trustdoc.Document{Nodes: []trustdoc.Node{
		syntheticNode("example/a", syntheticEndpoint("1", "ip4", &loopback, 13000)),
	}}
	setServingIndex(c, trust(t, named))
	c.syncPeers()
	if started := dialerCount(c); started != 1 {
		t.Errorf("a reload started %d dialers for a peer that had given up, want 1", started)
	}
	c.cancel()
	c.peers.Wait()
}

// Repointing a peer at a different endpoint is a change a reload has to apply.
// While the serial number was missing from the dialer's name it looked like no
// change at all, and Reload reported success while the old dialer kept using
// the value it captured when it started.
func TestSyncPeersNoticesChangedSerialNumber(t *testing.T) {
	c := testClient(t)
	// a memory hub, so the dialers' handshakes to a port nothing answers on never reach the host's sockets
	c.hub = testHub(t)
	base := func(serial string) *config.Config {
		return &config.Config{
			Node: identity.MustParse("example/node"),
			Link: config.Link{Endpoints: []config.Endpoint{{Serial: "0", Family: "ip4"}}},
			Dial: config.Dial{To: []identity.Identity{identity.MustParse("example/a:" + serial)}},
		}
	}
	// Both endpoints carry an address, so each dialer stays in its retry loop
	// against a port nothing answers on. An endpoint with no address is one no
	// dial can use, which runPeer reports, and its dialer gives up at its first
	// pass and drops its own entry out from under the read below.
	loopback := "127.0.0.1"
	reg := trustdoc.Document{Nodes: []trustdoc.Node{
		syntheticNode("example/a",
			syntheticEndpoint("1", "ip4", &loopback, 13000),
			syntheticEndpoint("2", "ip4", &loopback, 13000)),
	}}
	setServingIndex(c, trust(t, reg))
	setServingConfig(c, base("1"))
	c.syncPeers()

	setServingConfig(c, base("2"))
	c.syncPeers()
	c.dialersMu.Lock()
	_, old := c.dialers["example/a:1@0"]
	_, updated := c.dialers["example/a:2@0"]
	c.dialersMu.Unlock()
	if old {
		t.Error("the dialer for the old endpoint serial is still running")
	}
	if !updated {
		t.Error("no dialer was started for the new endpoint serial, so the change was dropped")
	}
	c.cancel()
	c.peers.Wait()
}

// A node joining the mesh must cost one dialer rather than a restart of every
// other node's dataplane, which Reload exists for. This drives it through
// a file on disk, the way SIGHUP does.
func TestReloadAppliesTrustPeersAndOriginations(t *testing.T) {
	cfg, privateKey, reg := runtimeFixture(t)
	// Every endpoint carries an address, so the dialers this starts stay in
	// their retry loops. The fixture's endpoints carry none, and a dialer with
	// nowhere to dial gives up at its first pass and drops its own entry,
	// so the count of dialers shrinks under the read at the end of this test.
	loopback := "127.0.0.1"
	for i := range reg.Nodes {
		for j := range reg.Nodes[i].Endpoints {
			reg.Nodes[i].Endpoints[j].Address = &loopback
		}
	}
	dir := t.TempDir()
	trustPath := filepath.Join(dir, "trust.cose")
	firstSignedRoster(t, trustPath, reg)
	cfg.Auth.Trust = trustPath
	cfg.Auth.Authority = []string{syntheticAuthority(t)}
	cfg.Cap.Route = &babel.Routes{Announce: announce("fd00:1::/64")}
	// Load validates the whole file, so the fixture has to be a config a node
	// could actually run.
	cfg.Link.Port = 13000
	cfg.Auth.Key = filepath.Join(dir, "key.pem")
	writeKey(t, cfg.Auth.Key, privateKey)
	loaded, err := LoadTrust(cfg, dir, nil, nil, &TrustChecks{Members: func(index *trustdoc.Index) error {
		return ValidateTrustReplacement(cfg, privateKey, index)
	}})
	if err != nil || !loaded.Applies {
		t.Fatalf("signed initial trust: %+v, %v", loaded, err)
	}

	c := testClientOf(t, cfg, privateKey, reg)
	setSignedServing(c, cfg, dir, loaded)
	// a memory hub, so the dialers' handshakes to a port nothing answers on never reach the host's sockets
	c.hub = testHub(t)
	c.syncPeers()

	// A second node joins and this node starts announcing another prefix,
	// the shape of a signed-document update together with a config edit.
	next := *cfg
	next.Dial.To = append(slices.Clone(cfg.Dial.To),
		identity.MustParse("example/third:1"))
	// A source-specific announcement among them, the spelling an exit uses,
	// which reaches the speaker the same way the plain ones do.
	next.Cap.Route = &babel.Routes{Announce: []schema.Announce{
		{Prefix: schema.MustPrefix("fd00:1::/64")},
		{Prefix: schema.MustPrefix("fd00:2::/64")},
		{Prefix: schema.MustPrefix("fd00:3::/64"), From: schema.MustPrefix("fd00:a::/64")},
	}}
	grown := reg
	grown.Nodes = append(slices.Clone(reg.Nodes), trustdoc.Node{Name: "example/third", Key: reg.Nodes[0].Key,
		Endpoints: []trustdoc.Endpoint{syntheticEndpoint("1", "ip4", &loopback, 13000)}})
	signedSuccessor(t, trustPath, c.serving.Load().held, grown)
	configPath := filepath.Join(dir, "config.yaml")
	writeConfig(t, configPath, &next)

	if err := c.ReloadFrom(configPath); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got := len(c.config().Dial.To); got != 2 {
		t.Errorf("the reloaded config has %d peers, want 2", got)
	}
	if _, err := c.index().Key(identity.MustParse("example/third")); err != nil {
		t.Error("the reloaded trust document does not have the node that just joined")
	}
	// And the announcements reached the speaker, rather than only the copy of
	// the configuration the client holds. A reload that stored the new set and
	// never applied it would report success and announce the old one forever.
	if got := c.speaker.Stats().Originated; got != 3 {
		t.Errorf("the speaker announces %d prefixes after the reload, want the two plain ones and the source-specific one", got)
	}
	c.dialersMu.Lock()
	dialers := len(c.dialers)
	c.dialersMu.Unlock()
	if dialers != 2 {
		t.Errorf("%d dialers after the reload, want one per peer", dialers)
	}
}

func writeConfig(t *testing.T, path string, cfg *config.Config) {
	t.Helper()
	body, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
}

func writeKey(t *testing.T, path string, key ed25519.PrivateKey) {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	body := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(path, body, 0600); err != nil {
		t.Fatal(err)
	}
}

// A field written out as its own default is the same configuration as an
// omitted one. Comparing them as written refuses a reload that changes
// nothing, so writing "rxcost: 96" into the file, the value the speaker
// already uses, would have been enough to make every later SIGHUP fail.
func TestReloadAcceptsDefaultWrittenOutInFull(t *testing.T) {
	base := &config.Config{
		Node: identity.MustParse("example/node"),
		Link: config.Link{Port: 13000, Endpoints: []config.Endpoint{{Serial: "0", Family: "ip4"}}},
		// The reconciler is on in both, since the presence of the block is
		// what turns it on and adding one is a change by itself.
		Cap: config.Caps{Table: &kernel.Table{}},
	}
	exit := []schema.Prefix{schema.MustPrefix("0.0.0.0/0")}
	first, second := schema.MustPrefix("10.0.0.1/32"), schema.MustPrefix("10.0.0.2/32")
	source := schema.MustAddr("3fff:b:0:100::1")
	here := srv6.Segment{SID: schema.MustAddr("3fff:b:0:106::1"), Behavior: srv6.BehaviorEnd}
	there := srv6.Segment{SID: schema.MustAddr("3fff:b:0:106::2"), Behavior: srv6.BehaviorEndDT46}
	steered := srv6.Steer{From: schema.MustPrefix("3fff:a::1/128"), Via: []schema.Addr{
		schema.MustAddr("3fff:b:0:206::1"), schema.MustAddr("3fff:b:0:406::1")}}
	elsewhere := srv6.Steer{From: schema.MustPrefix("3fff:a::2/128"), Via: []schema.Addr{schema.MustAddr("3fff:b:0:206::1")}}
	// Spelled out in full as an operator would, one pointer per field, so the
	// comparison has to resolve them rather than read the block as written.
	params := base.Babel().CostEffective()
	defaults := babel.CostOptions{Rx: &params.RxCost, RTT: babel.RTTOptions{
		Weight: &params.RTT.Weight, Min: &params.RTT.Min, Max: &params.RTT.Max}}
	replay := esp.DefaultReplayWindow

	// Every block the reconciler is configured with once at startup, with each
	// defaulted field written out as the value already running. These are the
	// lines examples/config.toml documents, and refusing any of them answers
	// "restart to apply" to a file that changed nothing, where the restart
	// drops every SA on the node.
	for name, write := range map[string]func(*config.Config){
		"link.mtu": func(c *config.Config) {
			c.Link.MTU = netstack.DefaultMTU
		},
		"babel costs": func(c *config.Config) {
			c.Cap.Babel = &babel.Config{Cost: defaults}
		},
		"the reconcile interval": func(c *config.Config) {
			c.Cap.Table = &kernel.Table{Reconcile: schema.Duration(kernel.DefaultReconcileInterval)}
		},
		"the table id": func(c *config.Config) {
			c.Cap.Table = &kernel.Table{ID: kernel.DefaultTable}
		},
		"the route protocol": func(c *config.Config) {
			c.Cap.Table = &kernel.Table{Proto: kernel.DefaultProtocol}
		},
		"the capture grace": func(c *config.Config) {
			c.Cap.Table = &kernel.Table{CaptureGrace: schema.Duration(kernel.DefaultCaptureGrace)}
		},
		"the replay window": func(c *config.Config) {
			c.Cap.Crypto = &ike.Crypto{Replay: &replay}
		},
		"the child rekey interval": func(c *config.Config) {
			c.Cap.Crypto = &ike.Crypto{Rekey: ike.Rekey{Child: durationOf(ike.DefaultChildRekey)}}
		},
		"the IKE rekey interval": func(c *config.Config) {
			c.Cap.Crypto = &ike.Crypto{Rekey: ike.Rekey{IKE: durationOf(ike.DefaultIKERekey)}}
		},
		"the rekey margin": func(c *config.Config) {
			c.Cap.Crypto = &ike.Crypto{Rekey: ike.Rekey{Margin: durationOf(ike.DefaultRekeyMargin)}}
		},
		"the rekey jitter": func(c *config.Config) {
			c.Cap.Crypto = &ike.Crypto{Rekey: ike.Rekey{Jitter: durationOf(ike.DefaultRekeyJitter)}}
		},
		"the first rekey retry": func(c *config.Config) {
			c.Cap.Crypto = &ike.Crypto{Rekey: ike.Rekey{Retry: ike.Retry{First: durationOf(ike.DefaultRetryFirst)}}}
		},
		"the longest rekey retry": func(c *config.Config) {
			c.Cap.Crypto = &ike.Crypto{Rekey: ike.Rekey{Retry: ike.Retry{Max: durationOf(ike.DefaultRetryMax)}}}
		},
		"an empty address list": func(c *config.Config) {
			c.Cap.Table = &kernel.Table{Addresses: []schema.Prefix{}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			next := *base
			write(&next)
			if err := reloadable(base, &next); err != nil {
				t.Errorf("writing a default out in full was refused: %v", err)
			}
			if got := changedCapabilities(base, &next); len(got) != 0 {
				t.Errorf("writing a default out in full applied %v", got)
			}
		})
	}

	// The same, one capability at a time, for the two blocks whose defaults
	// live outside cap.table.
	for name, pair := range map[string][2]config.Caps{
		"an egress class from every source written as the auto it means": {
			{Egress: &egress.Egress{Advertise: exit}},
			{Egress: &egress.Egress{Advertise: exit, Translate: []egress.Class{
				{From: schema.MustPrefix("0.0.0.0/0"), To: egress.Translation{Auto: true}},
				{From: schema.MustPrefix("::/0"), To: egress.Translation{Auto: true}},
			}, Sweep: schema.Duration(egress.DefaultSweep)}},
		},
		"the egress share of flows written as the default it means": {
			{Egress: &egress.Egress{Advertise: exit}},
			{Egress: &egress.Egress{Advertise: exit, FlowsPerSource: egress.DefaultFlowsPerSource}},
		},
		"the same egress classes in the other order": {
			{Egress: &egress.Egress{Advertise: exit, Translate: []egress.Class{
				{From: schema.MustPrefix("198.51.100.0/24"), To: egress.Translation{None: true}},
				{From: schema.MustPrefix("0.0.0.0/0"), To: egress.Translation{Addr: netip.MustParseAddr("198.51.100.7")}},
			}}},
			{Egress: &egress.Egress{Advertise: exit, Translate: []egress.Class{
				{From: schema.MustPrefix("0.0.0.0/0"), To: egress.Translation{Addr: netip.MustParseAddr("198.51.100.7")}},
				{From: schema.MustPrefix("198.51.100.0/24"), To: egress.Translation{None: true}},
			}}},
		},
		"a steering source repeated on the entry that inherits it": {
			{Segment: &srv6.Segments{Source: source, Steer: []srv6.Steer{steered}}},
			{Segment: &srv6.Segments{Source: source, Steer: []srv6.Steer{
				{From: steered.From, Source: source, Via: steered.Via}}}},
		},
		"the same addresses in the other order": {
			{Table: &kernel.Table{Addresses: []schema.Prefix{first, second}}},
			{Table: &kernel.Table{Addresses: []schema.Prefix{second, first}}},
		},
		"the same advertised prefixes in the other order": {
			{Egress: &egress.Egress{Advertise: []schema.Prefix{first, second}}},
			{Egress: &egress.Egress{Advertise: []schema.Prefix{second, first}}},
		},
		"the same local segments in the other order": {
			{Segment: &srv6.Segments{Local: []srv6.Segment{here, there}}},
			{Segment: &srv6.Segments{Local: []srv6.Segment{there, here}}},
		},
		"the same steering entries in the other order": {
			{Segment: &srv6.Segments{Source: source, Steer: []srv6.Steer{steered, elsewhere}}},
			{Segment: &srv6.Segments{Source: source, Steer: []srv6.Steer{elsewhere, steered}}},
		},
		"the same endpoints in the other order": {},
	} {
		t.Run(name, func(t *testing.T) {
			before, after := *base, *base
			before.Cap, after.Cap = pair[0], pair[1]
			if name == "the same endpoints in the other order" {
				// The one list outside cap, and the same defect: every reader
				// of it builds a set.
				before.Link.Endpoints = []config.Endpoint{{Serial: "0", Family: "ip4"}, {Serial: "1", Family: "ip6"}}
				after.Link.Endpoints = []config.Endpoint{{Serial: "1", Family: "ip6"}, {Serial: "0", Family: "ip4"}}
			}
			if err := reloadable(&before, &after); err != nil {
				t.Errorf("writing a default out in full was refused: %v", err)
			}
			if got := changedCapabilities(&before, &after); len(got) != 0 {
				t.Errorf("writing a default out in full applied %v", got)
			}
		})
	}

	// Order carries meaning inside one steering entry, since via is the order
	// a packet visits its waypoints, so two entries that differ only there are
	// two configurations and the comparison has to say so.
	viaBack := steered
	viaBack.Via = []schema.Addr{steered.Via[1], steered.Via[0]}
	reordered, viaSwapped := *base, *base
	reordered.Cap = config.Caps{Segment: &srv6.Segments{Source: source, Steer: []srv6.Steer{steered}}}
	viaSwapped.Cap = config.Caps{Segment: &srv6.Segments{Source: source, Steer: []srv6.Steer{viaBack}}}
	if sameSegments(&reordered, &viaSwapped) {
		t.Error("a segment list visited in the other order was taken as the same steering")
	}

	// And two address lists that differ in more than their order are still two lists.
	differs, differsToo := *base, *base
	differs.Cap = config.Caps{Table: &kernel.Table{Addresses: []schema.Prefix{first}}}
	differsToo.Cap = config.Caps{Table: &kernel.Table{Addresses: []schema.Prefix{second}}}
	if sameTable(&differs, &differsToo) {
		t.Error("two address lists naming different addresses compared as one, so the reconciler is never handed the second")
	}

	// A real change still applies, or the comparison would be useless.
	louder := defaults
	raised := params.RxCost + 1
	louder.Rx = &raised
	changed := *base
	changed.Cap.Babel = &babel.Config{Cost: louder}
	if got := changedCapabilities(base, &changed); !slices.Equal(got, []string{"cap.babel"}) {
		t.Errorf("a changed link cost applied %v, want cap.babel", got)
	}
}

// Whatever a session registers under the path's name has to go in under the
// same decision that hands it the path. Two sessions resolving against each
// other reach adopt in one order and everything after it in another, so a
// session already replaced would otherwise take the babel neighbor away from
// the one that replaced it: the speaker would hold a peer whose mux is closed
// and the adjacency would stay down until that session unwound.
func TestRegistrationCannotOutliveItsSession(t *testing.T) {
	set := newSessionSet()
	set.close = func(*ike.Session) {}
	loser, winner := &ike.Session{}, &ike.Session{}

	var mu sync.Mutex
	registered := ""
	attach := func(name string) func() func() {
		return func() func() {
			mu.Lock()
			defer mu.Unlock()
			registered = name
			return func() {
				mu.Lock()
				defer mu.Unlock()
				if registered == name {
					registered = ""
				}
			}
		}
	}

	releaseLoser, adopted := set.adoptPreferred(t, "path", loser, false, attach("loser"))
	if !adopted {
		t.Fatal("the first session was not adopted")
	}
	if _, adopted := set.adoptPreferred(t, "path", winner, true, attach("winner")); !adopted {
		t.Fatal("the session both ends prefer was declined")
	}
	// The loser now unwinds, which is the ordering that used to clobber.
	releaseLoser()

	mu.Lock()
	defer mu.Unlock()
	if registered != "winner" {
		t.Errorf("the path is registered to %q, want the session that holds it", registered)
	}
}

// A node decommissioned elsewhere leaves an entry behind in this node's peers
// list. Refusing the whole reload over it would mean this node never sees
// another trust document, and every node that joins afterward is unreachable
// here, over a peer that is unreachable either way.
func TestReloadSkipsPeerTrustNoLongerNames(t *testing.T) {
	cfg, privateKey, reg := runtimeFixture(t)
	dir := t.TempDir()
	trustPath := filepath.Join(dir, "trust.cose")
	cfg.Auth.Trust = trustPath
	cfg.Auth.Authority = []string{syntheticAuthority(t)}
	cfg.Link.Port = 13000
	cfg.Auth.Key = filepath.Join(dir, "key.pem")
	writeKey(t, cfg.Auth.Key, privateKey)
	// Two peers to start with, so the reload below can be seen to keep one.
	cfg.Dial.To = append(slices.Clone(cfg.Dial.To),
		identity.MustParse("example/third:1"))
	joined := reg
	joined.Nodes = append(slices.Clone(reg.Nodes), trustdoc.Node{Name: "example/third", Key: reg.Nodes[0].Key,
		Endpoints: []trustdoc.Endpoint{syntheticEndpoint("1", "ip4", nil, 13000)}})
	firstSignedRoster(t, trustPath, joined)
	loaded, err := LoadTrust(cfg, dir, nil, nil, &TrustChecks{Members: func(index *trustdoc.Index) error {
		return ValidateTrustReplacement(cfg, privateKey, index)
	}})
	if err != nil || !loaded.Applies {
		t.Fatalf("signed initial trust: %+v, %v", loaded, err)
	}
	c := testClientOf(t, cfg, privateKey, joined)
	setSignedServing(c, cfg, dir, loaded)
	// A live session for the node the signed successor drops. Reloading must
	// close it. Refusing only its next handshake leaves the existing tunnel
	// carrying traffic until every other node restarts.
	c.sessions.endpoint = func(*ike.Session) string { return "198.51.100.7:4500" }
	var revoked []*ike.Session
	c.sessions.close = func(sess *ike.Session) { revoked = append(revoked, sess) }
	c.sessions.active = func(*ike.Session) bool { return true }
	third := &ike.Session{}
	thirdID := identity.MustParse("example/third:1")
	if _, ok := c.sessions.adoptAt(t, "example/third:1@1", third, identity.MustParse("example/local:1"), thirdID, privateKey.Public().(ed25519.PublicKey), false); !ok {
		t.Fatal("the session for the node about to be dropped was not adopted")
	}
	c.syncPeers()

	// "third" is decommissioned and a fourth node joins in the same rewrite.
	// Nothing about this node's own configuration changed.
	shrunk := reg
	shrunk.Nodes = append(slices.Clone(reg.Nodes), trustdoc.Node{Name: "example/fourth", Key: reg.Nodes[0].Key,
		Endpoints: []trustdoc.Endpoint{syntheticEndpoint("1", "ip4", nil, 13000)}})
	signedSuccessor(t, trustPath, c.serving.Load().held, shrunk)
	configPath := filepath.Join(dir, "config.yaml")
	writeConfig(t, configPath, cfg)

	if err := c.ReloadFrom(configPath); err != nil {
		t.Fatalf("one stale peer refused the whole reload: %v", err)
	}
	if _, err := c.index().Key(identity.MustParse("example/fourth")); err != nil {
		t.Error("the node that joined in the same rewrite never reached this node")
	}
	if _, err := c.index().Key(thirdID.Node()); err == nil {
		t.Error("the decommissioned node is still in the signed document this node holds")
	}
	if len(revoked) != 1 || revoked[0] != third {
		t.Errorf("the reload closed %d sessions, want the one whose node it dropped", len(revoked))
	}
	if _, held := c.sessions.live["example/third:1@1"]; held {
		t.Error("the decommissioned node's session is still live, so it still carries traffic")
	}
}

// closeAll shuts the set so a handshake that finished behind the sweep is told
// to go rather than installed with nothing left to serve it. Without the door
// the peer carries a session this node has already forgotten until its own
// dead peer detection expires, which is over a minute.
func TestSessionLandingAfterSweepIsToldToGo(t *testing.T) {
	set := newSessionSet()
	var closed []*ike.Session
	set.close = func(sess *ike.Session) { closed = append(closed, sess) }
	set.active = func(*ike.Session) bool { return true }
	set.closeAll()

	late := &ike.Session{}
	attached := false
	release, adopted := set.adoptPreferred(t, "path", late, true, func() func() {
		attached = true
		return func() {}
	})
	defer release()
	if adopted {
		t.Error("a handshake that finished after the sweep was installed anyway")
	}
	if attached {
		t.Error("the late session registered a babel neighbor with nothing left to remove it")
	}
	if len(closed) != 1 || closed[0] != late {
		t.Errorf("the late session was dropped without telling its peer: closed %d", len(closed))
	}
	if set.holds("path", false) {
		t.Error("the set holds a path after the node has gone")
	}
}

// holds is only worth anything where it is consulted. The peer reached us over
// this same pair of endpoints, so dialing anyway opens a second SA that one end
// has to resolve away, and doing that on every reconnect delay is how two nodes
// spend a whole mesh replacing each other's sessions.
func TestDialerStandsDownForSessionPeerOpened(t *testing.T) {
	cfg, privateKey, reg := runtimeFixture(t)
	loopback := "127.0.0.1"
	// A port nothing listens on, so a dial that happens anyway cannot succeed
	// and cannot be mistaken for the stand-down.
	reg.Nodes[1].Endpoints[0].Address = &loopback
	c := testClientOf(t, cfg, privateKey, reg)
	ctx, cancel := context.WithTimeout(c.ctx, 5*time.Second)
	defer cancel()
	c.sessions.close = func(*ike.Session) {}
	c.sessions.active = func(*ike.Session) bool { return true }
	c.sessions.ended = func(*ike.Session) bool { return false }

	name := "example/gateway:1@0"
	if _, adopted := c.sessions.adoptPreferred(t, name, &ike.Session{}, false, nil); !adopted {
		t.Fatal("the session the peer opened was not adopted")
	}

	start := time.Now()
	err := c.connectPeer(ctx, dialTo(t, cfg, c.index(), cfg.Dial.To[0]), slog.LevelInfo)
	if !errors.Is(err, errSessionEstablished) {
		t.Fatalf("the dialer reported %v, want the stand-down", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("the stand-down took %s, so it happened after the dial rather than instead of it", elapsed)
	}
	if failed := recorded(c.events, "dial.failed"); len(failed) != 0 {
		t.Errorf("standing down for the peer's session was recorded as a failed dial: %+v", failed)
	}
}

// a session both ends prefer stands the dialer down where this end's dial would not be preferred, whether or not the session still proves the peer is there, since adopt keeps it against that dial
// the dialer dials again once the session ends
// the gateway's name comes first, so the SA it dials is the one both ends prefer
func TestDialerStandsDownBehindAPreferredSessionUntilItEnds(t *testing.T) {
	cfg, privateKey, reg := runtimeFixture(t)
	loopback := "127.0.0.1"
	// a port nothing listens on, so the dial once the session ends fails without a session
	reg.Nodes[1].Endpoints[0].Address = &loopback
	c := testClientOf(t, cfg, privateKey, reg)
	ctx, cancel := context.WithTimeout(c.ctx, 5*time.Second)
	defer cancel()
	c.sessions.close = func(*ike.Session) {}
	// the session the gateway dialed has stopped proving the gateway is there, as after the gateway restarted
	c.sessions.active = func(*ike.Session) bool { return false }
	c.sessions.ended = func(*ike.Session) bool { return false }
	d := dialTo(t, cfg, c.index(), cfg.Dial.To[0])
	if preferInitiator(d.localID, identity.MustParse("example/gateway:1")) {
		t.Fatal("the fixture's own name comes first, so its dial is the preferred one and this proves nothing")
	}
	release, adopted := c.sessions.adoptPreferred(t, "example/gateway:1@0", &ike.Session{}, true, nil)
	if !adopted {
		t.Fatal("the session the gateway dialed was not adopted")
	}
	for range 3 {
		if err := c.connectPeer(ctx, d, slog.LevelInfo); !errors.Is(err, errSessionEstablished) {
			t.Fatalf("the dialer reported %v behind the preferred session, want the stand-down", err)
		}
	}
	if attempts := recorded(c.events, "dial.attempt"); len(attempts) != 0 {
		t.Errorf("the dialer dialed %d times behind the preferred session, want none: %+v", len(attempts), attempts)
	}
	release()
	dialing, stop := context.WithTimeout(ctx, 100*time.Millisecond)
	defer stop()
	if err := c.connectPeer(dialing, d, slog.LevelInfo); errors.Is(err, errSessionEstablished) {
		t.Fatal("the dialer stood down once the preferred session ended")
	}
	if attempts := recorded(c.events, "dial.attempt"); len(attempts) != 1 {
		t.Errorf("the dialer dialed %d times once the preferred session ended, want once", len(attempts))
	}
}

// A peer this local endpoint cannot reach must not be dialed, whether that is
// because the signed document no longer names the node or because the node has no
// endpoint in this address family, and whether or not the peer pins a serial.
// Without the check the dialer enters the retry loop and logs the same failure
// every reconnect delay for the life of the process.
func TestDialerGivesUpOnAPeerItCannotReach(t *testing.T) {
	cfg, privateKey, reg := runtimeFixture(t)
	// "wrong family" is a node that exists and simply cannot be reached from
	// this local endpoint, which on a dual-stack node with single-stack peers
	// is the ordinary configuration rather than a mistake.
	reg.Nodes = append(reg.Nodes, trustdoc.Node{Name: "example/v6only", Key: reg.Nodes[0].Key,
		Endpoints: []trustdoc.Endpoint{syntheticEndpoint("1", "ip6", nil, 13000)}})
	c := testClientOf(t, cfg, privateKey, reg)
	ctx := c.ctx
	for name, peer := range map[string]identity.Identity{
		"pinned to a serial":  identity.MustParse("example/gone:1"),
		"pinned to none":      identity.MustParse("example/gone"),
		"wrong family":        identity.MustParse("example/v6only"),
		"wrong family pinned": identity.MustParse("example/v6only:1"),
	} {
		t.Run(name, func(t *testing.T) {
			done := make(chan struct{})
			d := dialTo(t, cfg, c.index(), peer)
			go func() { defer close(done); c.runPeer(ctx, d, &dialer{}) }()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("the dialer is still retrying a node the signed document does not name")
			}
		})
	}
}

// babelPacket frames TLVs the way the speaker's own senders do: an IPv6
// link-local source, the multicast group, and the UDP checksum IPv6 makes
// mandatory. The framing lives in internal/babel and is not exported, so a
// test outside that package builds it here.
func babelPacket(tlvs ...babel.RawTLV) []byte {
	raw := udpPacket(netip.MustParseAddr("fe80::2"), babelGroup, babel.Port, babel.Port, babel.EncodePacket(tlvs))
	raw[7] = 1 // link-local multicast is never forwarded, RFC 8966 section 4
	return raw
}

// sinkPeer is a session whose transport takes every packet and carries none, closed when the test ends
func sinkPeer(tb testing.TB, id string) *netstack.Peer {
	peer := netstack.NewPeer(id, func(int) (netstack.BatchSealer, error) {
		return func(raw [][]byte, _ []byte, out [][]byte) ([][]byte, error) { return append(out[:0], raw...), nil }, nil
	}, func([][]byte) error { return nil }, nil)
	tb.Cleanup(peer.Close)
	return peer
}

// unclaimedInit is an IKE_SA_INIT request header behind the non-ESP marker, which a hub hands to whoever listens
func unclaimedInit() []byte {
	const marker = 4
	datagram := make([]byte, marker+28)
	header := datagram[marker:]
	binary.BigEndian.PutUint64(header[0:8], 1) // an initiator SPI no Mux has registered
	header[17] = 0x20                          // version 2.0
	header[18] = 34                            // IKE_SA_INIT
	header[19] = 0x08                          // initiator
	binary.BigEndian.PutUint32(header[24:28], uint32(len(header)))
	return datagram
}

const (
	// unclaimedWait bounds the wait for a hub to count the refusals fillUnclaimedQueue sent it, and unclaimedPoll is how often it looks
	unclaimedWait = 20 * time.Second
	unclaimedPoll = time.Millisecond
)

// fillUnclaimedQueue sends a hub twice as many IKE_SA_INIT-shaped datagrams as its queue of unclaimed IKE datagrams holds, and returns the refusals once the hub has counted exactly the half the full queue refused
// the SPIs belong to no Mux and nothing drains the queue, so a datagram is queued only while the queue has room and refused only once it is full, and at that count no datagram sent is in flight and the counter stays put
func fillUnclaimedQueue(t *testing.T, hub *transport.Hub) uint64 {
	t.Helper()
	queue := hub.Listen()
	held := cap(queue)
	want := uint64(held)
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: hub.LocalAddr().(*net.UDPAddr).Port}
	datagram := unclaimedInit()
	for range 2 * held {
		if _, err := peer.WriteToUDP(datagram, dst); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(unclaimedWait)
	for {
		got := hub.Refused()
		if got == want {
			return want
		}
		if got > want || time.Now().After(deadline) {
			t.Fatalf("the hub queued %d and counted %d refusals of the %d datagrams sent at a queue of %d, want %d refusals",
				len(queue), got, 2*held, held, want)
		}
		time.Sleep(unclaimedPoll)
	}
}

// The Prometheus text exposition format defines three escape sequences inside
// a label value and no others, and a record carrying anything else is refused
// whole rather than in part: one tab or non-breaking space pasted into an
// organization or common name would take every series on this node out of
// monitoring, with nothing in its own log. Go's %q writes \t and \u00a0.
func TestMetricsLabelsUseOnlyTheEscapesTheFormatDefines(t *testing.T) {
	for name, test := range map[string]struct{ in, want string }{
		"plain":                 {"example/gateway:0@0", "example/gateway:0@0"},
		"backslash":             {`a\b`, `a\\b`},
		"quote":                 {`a"b`, `a\"b`},
		"newline":               {"a\nb", `a\nb`},
		"tab":                   {"a\tb", "a\tb"},
		"non-breaking space":    {"a\u00a0b", "a\u00a0b"},
		"printable non-ascii":   {"org\u00e9", "org\u00e9"},
		"carriage return alone": {"a\rb", "a\rb"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := label(test.in); got != test.want {
				t.Errorf("label(%q) = %q, want %q", test.in, got, test.want)
			}
		})
	}

	// And the rendered line carries it, so nothing above the helper reaches
	// for %q again.
	c := testClient(t)
	peer := &netstack.Peer{ID: "lap\ttop"}
	handle := c.speaker.AddPeer(peer, identity.Identity{})
	defer handle.Close()
	// A live session too: the path label is the other value built from a name
	// a peer chooses, and with no sessions its line is never rendered.
	c.sessions.close = func(*ike.Session) {}
	c.sessions.active = func(*ike.Session) bool { return true }
	if _, adopted := c.sessions.adoptPreferred(t, "example/lap\ttop:0@0", &ike.Session{}, true, nil); !adopted {
		t.Fatal("the session was not adopted, so the path line would be empty")
	}
	var out bytes.Buffer
	c.Metrics(&out)
	for _, want := range []string{"{peer=\"lap\ttop\"}", "{path=\"example/lap\ttop:0@0\"}"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the rendered line does not carry %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), `\t`) {
		t.Error("a label value carries an escape the format does not define")
	}
}

// the sweep closes every session whose peer's node the trust in force no longer admits, since the handshake check refuses only the next session
func TestReloadClosesASessionTheTrustDocumentNoLongerNames(t *testing.T) {
	set := newSessionSet()
	var closed []*ike.Session
	set.close = func(sess *ike.Session) { closed = append(closed, sess) }
	set.active = func(*ike.Session) bool { return true }

	set.events = events.New()
	set.endpoint = func(*ike.Session) string { return "198.51.100.7:4500" }
	stays, goes := identity.MustParse("example/keeper:0"), identity.MustParse("example/gone:0")
	local := identity.MustParse("example/local:0")
	set.trust = admitting(stays, goes)
	keeper, gone := &ike.Session{}, &ike.Session{}
	for _, adopted := range []struct {
		path string
		sess *ike.Session
		peer identity.Identity
	}{{"example/keeper:0@0", keeper, stays}, {"example/gone:0@0", gone, goes}} {
		if _, ok := set.adoptAt(t, adopted.path, adopted.sess, local, adopted.peer, nil, false); !ok {
			t.Fatalf("%s was not adopted", adopted.path)
		}
	}

	set.trust = admitting(stays)
	set.revoke()
	if len(closed) != 1 || closed[0] != gone {
		t.Errorf("the sweep told %d sessions, and not the one that went", len(closed))
	}
	if _, held := set.live["example/gone:0@0"]; held {
		t.Error("the revoked session is still live, so it still carries traffic")
	}
	if _, held := set.live["example/keeper:0@0"]; !held {
		t.Error("the sweep took a session the signed document still names")
	}
	want := map[string]string{"reason": "reload", "peer": "example/gone:0", "endpoint": "198.51.100.7:4500", "err": "example/gone is not admitted"}
	if got := recorded(set.events, "ike.session.revoked"); len(got) != 1 || got[0].Peer != "example/gone:0@0" || !maps.Equal(got[0].Attrs, want) {
		t.Errorf("the sweep recorded %v, want one revocation of example/gone:0@0 with %v", got, want)
	}
}

// A reason is not a category. The one a resolver gives carries the ephemeral
// source port of its query, so a dialer retrying a name that does not resolve
// never sees the same string twice and comparing the text alone suppresses
// nothing at all.
func TestRepeatedDialFailuresAreSpacedThroughAChangingReason(t *testing.T) {
	var failure repeatedFailure
	said := 0
	for i := range 64 {
		if !failure.alreadySaid(fmt.Errorf("resolve gateway.invalid: read udp [::1]:%d: connection refused", 40000+i)) {
			said++
		}
	}
	if said != 1 {
		t.Errorf("64 attempts whose reason never repeats wrote %d lines, want 1", said)
	}

	// And the reason recorded is the one said, not the one last seen. A new
	// reason first seen under the floor is otherwise recorded as said, and
	// then compares equal once the floor passes and waits out the interval
	// against itself.
	var changing repeatedFailure
	changing.alreadySaid(errors.New("dial: connection refused"))
	changing.said = time.Now().Add(-dialFailureFloor / 2)
	if !changing.alreadySaid(errors.New("handshake: authentication failed")) {
		t.Fatal("a second reason inside the floor was said, so this proves nothing")
	}
	changing.said = time.Now().Add(-dialFailureFloor)
	if changing.alreadySaid(errors.New("handshake: authentication failed")) {
		t.Error("a reason first seen under the floor is never said, because it was recorded as said")
	}
}

// A dialer that keeps failing says so once rather than every reconnect delay,
// since a signed document with peers whose names do not resolve would otherwise
// fill the log. The document requires an unrooted host name, and refusing
// the resolver's prepare keeps this test's retry from querying DNS.
func TestDialerRepeatingOneFailureSaysItOnce(t *testing.T) {
	cfg, privateKey, reg := runtimeFixture(t)
	unresolvable := "gateway.invalid"
	reg.Nodes[1].Endpoints[0].Address = &unresolvable
	c := testClientOf(t, cfg, privateKey, reg)
	c.prepare = nil
	c.dialRetry = time.Millisecond

	written := capturedLog(t)

	done := make(chan struct{})
	d := dialTo(t, cfg, c.index(), cfg.Dial.To[0])
	go func() { c.runPeer(c.ctx, d, &dialer{}); close(done) }()
	deadline := time.Now().Add(2 * time.Second)
	for written.count("reconnecting in") == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	c.cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the dialer did not stop when the node did")
	}
	if got := written.count("reconnecting in"); got != 1 {
		t.Errorf("one failure repeated for a hundred milliseconds wrote %d lines, want 1", got)
	}
}

// syncBuffer is a log sink a test reads while the goroutine under test writes.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

// capturedLog routes the standard logger into a syncBuffer until t ends
func capturedLog(t *testing.T) *syncBuffer {
	t.Helper()
	written := &syncBuffer{}
	previous := log.Writer()
	log.SetOutput(written)
	t.Cleanup(func() { log.SetOutput(previous) })
	return written
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) count(phrase string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bytes.Count(b.buf.Bytes(), []byte(phrase))
}

// lines returns the lines carrying a phrase, so an assertion that counts them
// can say which ones it found rather than only how many.
func (b *syncBuffer) lines(phrase string) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var found []string
	for line := range strings.SplitSeq(b.buf.String(), "\n") {
		if strings.Contains(line, phrase) {
			found = append(found, line)
		}
	}
	return found
}

// a serial is no part of whether a peer may stay, since it selects which endpoint a dial uses and renumbering one is a signed-document edit
func TestRenumberedSerialDoesNotRevokeASession(t *testing.T) {
	set := newSessionSet()
	set.close = func(*ike.Session) {}
	set.endpoint = func(*ike.Session) string { return "198.51.100.7:4500" }
	peer, key := identity.MustParse("example/gateway:1"), seeded(1)
	set.trust = admittingUnder(key, peer)
	if _, ok := set.adoptAt(t, "example/gateway:1@0", &ike.Session{}, identity.MustParse("example/local:0"), peer, key, false); !ok {
		t.Fatal("a session the trust admits was not adopted, so this proves nothing")
	}

	set.trust = admittingUnder(key, identity.MustParse("example/gateway:2"))
	if _, _, err := set.trust.Key(peer); err == nil {
		t.Fatal("the renumbered trust admits the endpoint it renumbered, so this proves nothing")
	}
	set.revoke()
	if _, held := set.live["example/gateway:1@0"]; !held {
		t.Error("renumbering an endpoint closed the session")
	}

	set.trust = admitting()
	set.revoke()
	if _, held := set.live["example/gateway:1@0"]; held {
		t.Error("a trust that no longer admits the node kept the session")
	}
}

// the sweep closes a session whose peer's node the trust in force gives another key than the one that verified it, whichever end dialed
// and the revocation it records says the key changed, where one of a node the trust no longer holds says the node is gone
func TestReloadClosesASessionWhosePeerTookAnotherKey(t *testing.T) {
	set, closed := revokingSet()
	gateway, old := identity.MustParse("example/gateway:1"), seeded(1)
	set.trust = admittingUnder(old, gateway)
	for _, held := range []struct {
		local  string
		dialed bool
	}{{"example/local:0", true}, {"example/local:1", false}} {
		local := identity.MustParse(held.local)
		if _, ok := set.adoptAt(t, identity.Path(gateway, local), &ike.Session{}, local, gateway, old, held.dialed); !ok {
			t.Fatalf("the session at %s was not adopted, so this proves nothing", local)
		}
	}

	set.trust = admittingUnder(seeded(2), gateway)
	set.revoke()
	if len(set.live) != 0 || len(closed.all()) != 2 {
		t.Errorf("the sweep told %d sessions and left %d live, want both of the peer whose key changed closed", len(closed.all()), len(set.live))
	}
	revocations(t, set.events, map[string]string{"reason": "reload", "peer": "example/gateway:1", "endpoint": "198.51.100.7:4500",
		"err": "the trust document holds another key for example/gateway"}, "example/gateway:1@0", "example/gateway:1@1")
}

// a session verified under a key the trust in force no longer gives its peer's node is refused when adopted, whichever end dialed
// that is a handshake that asked the trust before a reload and reached adopt after its sweep, and it is recorded as the sweep records one
func TestSessionVerifiedUnderAReplacedKeyIsRefused(t *testing.T) {
	set, closed := revokingSet()
	gateway, local, rotated := identity.MustParse("example/gateway:1"), identity.MustParse("example/local:0"), seeded(2)
	set.trust = admittingUnder(rotated, gateway)
	for _, dialed := range []bool{true, false} {
		if _, ok := set.adoptAt(t, identity.Path(gateway, local), &ike.Session{}, local, gateway, seeded(1), dialed); ok {
			t.Errorf("a session verified under the key the trust replaced was adopted, dialed %t", dialed)
		}
	}
	if len(set.live) != 0 || len(closed.all()) != 2 {
		t.Errorf("adopt told %d sessions and left %d live, want both refused", len(closed.all()), len(set.live))
	}
	revocations(t, set.events, map[string]string{"reason": "handshake", "peer": "example/gateway:1", "endpoint": "198.51.100.7:4500",
		"err": "the trust document holds another key for example/gateway"}, "example/gateway:1@0", "example/gateway:1@0")
	if _, ok := set.adoptAt(t, identity.Path(gateway, local), &ike.Session{}, local, gateway, rotated, true); !ok {
		t.Error("a session verified under the key the trust gives was refused")
	}
}

// revokingSet is a session set that keeps the sessions it closes, with an events bus and every session at one endpoint
func revokingSet() (*sessionSet, *closedSessions) {
	set := newSessionSet()
	closed := &closedSessions{}
	set.close = closed.close
	set.events = events.New()
	set.endpoint = func(*ike.Session) string { return "198.51.100.7:4500" }
	return set, closed
}

// closedSessions is every session a set closed, in the order it closed them
type closedSessions struct {
	mu       sync.Mutex
	sessions []*ike.Session
}

func (c *closedSessions) close(sess *ike.Session) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sessions = append(c.sessions, sess)
}

func (c *closedSessions) all() []*ike.Session {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.sessions)
}

// revocations checks that bus recorded an ike.session.revoked with the attributes want at each of paths, which are sorted
func revocations(t *testing.T, bus *events.Bus, want map[string]string, paths ...string) {
	t.Helper()
	var at []string
	for _, event := range recorded(bus, "ike.session.revoked") {
		at = append(at, event.Peer)
		if !maps.Equal(event.Attrs, want) {
			t.Errorf("%s was recorded as revoked with %v, want %v", event.Peer, event.Attrs, want)
		}
	}
	slices.Sort(at)
	if !slices.Equal(at, paths) {
		t.Errorf("revocations were recorded at %q, want %q", at, paths)
	}
}

// An endpoint with no address says where a node listens, not where to reach
// it, and most of a community trust document is that shape, so a retry for each
// would fill the log. resolveEndpoint refuses such an endpoint on every pass
// until a reload gives it an address, so the dialer has to recognize it before
// it dials.
func TestDialerGivesUpOnAPeerWithNoAddress(t *testing.T) {
	// The signed document names the node and the address family matches this local
	// endpoint. Only the address is absent.
	for name, peer := range map[string]string{
		"pinned to a serial": "example/gateway:1",
		"unpinned":           "example/gateway",
	} {
		t.Run(name, func(t *testing.T) {
			cfg, privateKey, reg := runtimeFixture(t)
			c := testClientOf(t, cfg, privateKey, reg)
			// a dialer that dialed once would wait this out, and only one that never dials ends inside the test
			c.dialRetry = longDialRetry
			dialed := func() int { return len(recorded(c.events, "dial.attempt")) + len(recorded(c.events, "dial.failed")) }
			done := make(chan struct{})
			d := dialTo(t, cfg, c.index(), identity.MustParse(peer))
			go func() { c.runPeer(c.ctx, d, &dialer{}); close(done) }()
			waitFor(t, convergeBudget, "the dialer to end or dial", func() bool { return isClosed(done) || dialed() > 0 })
			if got := dialed(); got != 0 {
				t.Errorf("the dialer dialed a peer with no address before it gave up, %d events", got)
			}
		})
	}
}

// resolveEndpoint answers with the address it resolved, so the caller does not
// ask again: a name costs a resolver round trip and an unpinned dial made two
// of them.
func TestResolveEndpointAnswersWithTheAddress(t *testing.T) {
	address := "192.0.2.7"
	x := trust(t, trustdoc.Document{Nodes: []trustdoc.Node{syntheticNode("example/gateway",
		syntheticEndpoint("0", "ip6", nil, 13000),
		syntheticEndpoint("1", "ip4", &address, 13000))}})
	for name, peer := range map[string]string{"pinned to a serial": "example/gateway:1", "unpinned": "example/gateway"} {
		t.Run(name, func(t *testing.T) {
			endpoint, resolved, err := resolveEndpoint(context.Background(), x, nil, testPrepare(), identity.MustParse(peer), "ip4", &names{})
			if err != nil {
				t.Fatalf("resolving an endpoint carrying a literal: %v", err)
			}
			if endpoint.ID != identity.MustParse("example/gateway:1") {
				t.Errorf("resolved endpoint %q, want the one of the local family", endpoint.ID)
			}
			if got := resolved.String(); got != address {
				t.Errorf("resolved to %s, want %s", got, address)
			}
		})
	}
}

// A dial notes each endpoint name whose lookup failed, which the switch's
// status names, and leaves a literal and a name that resolved out of it
func TestResolveEndpointNotesEachNameThatFails(t *testing.T) {
	literal, unresolvable := "192.0.2.7", "gateway.invalid"
	x := trust(t, trustdoc.Document{Nodes: []trustdoc.Node{
		syntheticNode("example/gateway", syntheticEndpoint("0", "ip4", &unresolvable, 13000)),
		syntheticNode("example/relay", syntheticEndpoint("0", "ip4", &literal, 13000)),
	}})
	var failed names
	if _, _, err := resolveEndpoint(context.Background(), x, nil, testPrepare(), identity.MustParse("example/gateway"), "ip4", &failed); err == nil {
		t.Fatalf("%s resolved", unresolvable)
	}
	if _, _, err := resolveEndpoint(context.Background(), x, nil, testPrepare(), identity.MustParse("example/relay"), "ip4", &failed); err != nil {
		t.Fatal(err)
	}
	if got := failed.list(); !slices.Equal(got, []string{unresolvable}) {
		t.Errorf("the failed names are %v, want %v", got, []string{unresolvable})
	}
	failed.note(unresolvable, false)
	if got := failed.list(); len(got) != 0 {
		t.Errorf("after a lookup that resolved the failed names are %v, want none", got)
	}
}

// The reconciler asks which addresses this node's own transport has to keep
// reaching, so a route covering one is not installed where the transport would
// then follow it into its own tunnel. It holds the literals of every endpoint
// a dialer would accept, and nothing else.
func TestUnderlayHoldsTheEndpointsADialerWouldTake(t *testing.T) {
	literal, name := "198.51.100.9", "gateway.example"
	cfg, privateKey, reg := runtimeFixture(t)
	reg.Nodes[1].Endpoints = []trustdoc.Endpoint{
		syntheticEndpoint("0", "ip4", &literal, 13000),
		syntheticEndpoint("1", "ip4", &name, 13000),
		syntheticEndpoint("2", "ip4", nil, 13000),
	}
	got := testClientOf(t, cfg, privateKey, reg).Underlay()
	if len(got) != 1 || got[0].String() != literal {
		t.Errorf("the underlay set is %v, want just %s: a name needs a resolver and the rest cannot be dialed", got, literal)
	}
}

const (
	// dialedWait bounds the wait for a dialer to resolve its endpoint or to end, and dialedPoll is how often it looks
	dialedWait = 5 * time.Second
	dialedPoll = time.Millisecond
)

// dialedClient is a client whose dialer to the gateway resolves address, a
// name or a literal, and stands down past the resolution behind a session the
// gateway opened, so no dial sends anything, with the reconciler's wakes
// counted
func dialedClient(t *testing.T, address string) (*Client, *config.Config, *atomic.Int32) {
	t.Helper()
	cfg, privateKey, reg := runtimeFixture(t)
	reg.Nodes[1].Endpoints[0].Address = &address
	c := testClientOf(t, cfg, privateKey, reg)
	c.dialRetry = dialedPoll
	c.sessions.close = func(*ike.Session) {}
	c.sessions.active = func(*ike.Session) bool { return true }
	c.sessions.ended = func(*ike.Session) bool { return false }
	if _, adopted := c.sessions.adoptPreferred(t, "example/gateway:1@0", &ike.Session{}, false, nil); !adopted {
		t.Fatal("the session the peer opened was not adopted")
	}
	wakes := &atomic.Int32{}
	c.SetReconciler(Reconciler{Endpoints: func() { wakes.Add(1) }})
	return c, cfg, wakes
}

// A dialer's first resolution puts the address in the underlay set and wakes
// the reconciler once, whether the address is a name's or a literal the trust
// document already lists, and a second resolution to the same address wakes
// it no more
func TestDialedAddressJoinsTheUnderlayAndWakesTheReconcilerOnce(t *testing.T) {
	for _, c := range []struct{ address, resolved string }{{"localhost", "127.0.0.1"}, {"192.0.2.77", "192.0.2.77"}} {
		t.Run(c.address, func(t *testing.T) {
			client, cfg, wakes := dialedClient(t, c.address)
			resolved := netip.MustParseAddr(c.resolved)
			d := dialTo(t, cfg, client.index(), cfg.Dial.To[0])
			for dial := 1; dial <= 2; dial++ {
				if err := client.connectPeer(t.Context(), d, slog.LevelInfo); !errors.Is(err, errSessionEstablished) {
					t.Fatalf("dial %d reported %v, want the stand-down past the resolution", dial, err)
				}
				if !slices.Contains(client.Underlay(), resolved) {
					t.Errorf("after dial %d the underlay set is %v, want %s, which %s resolved to", dial, client.Underlay(), resolved, c.address)
				}
				if n := wakes.Load(); n != 1 {
					t.Errorf("after dial %d the reconciler was woken %d times, want once", dial, n)
				}
			}
		})
	}
}

// A dialer that resolves another address than its last holds the new one
// alone in the underlay set, and each change wakes the reconciler
func TestDialerResolvingAnotherAddressMovesItsRecord(t *testing.T) {
	c, _, wakes := dialedClient(t, "localhost")
	dialer := t.Context()
	first, second := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	for i, address := range []netip.Addr{first, second} {
		c.noteDialed(dialer, address.AsSlice())
		if got := c.Underlay(); !slices.Contains(got, address) || i == 1 && slices.Contains(got, first) {
			t.Errorf("after resolving %s the underlay set is %v, want it alone of the two", address, got)
		}
		if n := wakes.Load(); n != int32(i+1) {
			t.Errorf("after resolving %s the reconciler was woken %d times, want %d", address, n, i+1)
		}
	}
}

// A dialer that ends takes its address out of the underlay set and wakes the
// reconciler, here once a reload took its node out of the trust document
func TestDialerThatEndsTakesItsAddressOutOfTheUnderlay(t *testing.T) {
	c, cfg, wakes := dialedClient(t, "localhost")
	resolved := netip.MustParseAddr("127.0.0.1")
	done := make(chan struct{})
	go func() { c.runPeer(c.ctx, dialTo(t, cfg, c.index(), cfg.Dial.To[0]), &dialer{}); close(done) }()
	for deadline := time.Now().Add(dialedWait); !slices.Contains(c.Underlay(), resolved) || wakes.Load() == 0; time.Sleep(dialedPoll) {
		if time.Now().After(deadline) {
			t.Fatalf("the dialer put no %s in the underlay set with a wake within %s: %v, woken %d times", resolved, dialedWait, c.Underlay(), wakes.Load())
		}
	}
	woken := wakes.Load()
	setServingIndex(c, trust(t, trustdoc.Document{Nodes: []trustdoc.Node{}}))
	select {
	case <-done:
	case <-time.After(dialedWait):
		t.Fatalf("the dialer kept running for %s after its node left the trust document", dialedWait)
	}
	if got := c.Underlay(); slices.Contains(got, resolved) {
		t.Errorf("after its dialer ended the underlay set is %v, still holding %s", got, resolved)
	}
	if n := wakes.Load(); n != woken+1 {
		t.Errorf("the dialer's end woke the reconciler %d times, want once", n-woken)
	}
}

// A dialer stopped and replaced at once ends after its replacement resolved,
// and takes only its own address out of the underlay set
func TestDialerThatEndsLeavesItsReplacementsAddress(t *testing.T) {
	c, _, _ := dialedClient(t, "localhost")
	stopped, stop := context.WithCancel(t.Context())
	stop()
	replacing, done := context.WithCancel(t.Context())
	defer done()
	old, current := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	c.noteDialed(stopped, old.AsSlice())
	c.noteDialed(replacing, current.AsSlice())
	c.forgetDialed(stopped)
	if got := c.Underlay(); !slices.Contains(got, current) || slices.Contains(got, old) {
		t.Errorf("after the stopped dialer ended the underlay set is %v, want %s and not %s", got, current, old)
	}
}

// A session that IKE moves to another endpoint wakes the reconciler, whose
// pass reads the live sends again
func TestMovedSessionWakesTheReconciler(t *testing.T) {
	c, _, wakes := dialedClient(t, "localhost")
	c.ikeEvent(identity.MustParse("example/local:0"), identity.MustParse("example/relay:0"), "ike.endpoint.moved")
	if n := wakes.Load(); n != 1 {
		t.Errorf("a moved session woke the reconciler %d times, want once", n)
	}
}

// A session that ends wakes the reconciler once it has left the set, so the
// pass reads the live sends without it. Ended from the far side, it leaves the
// set only in its own serve's release.
func TestEndedSessionWakesTheReconciler(t *testing.T) {
	alpha, bravo := newLoopbackMesh(t)
	// alpha answers and never dials, so it serves no session a simultaneous open resolves away, whose end's wake would read the one
	// bravo ends among the live sends between that one's mux closing and its release
	quiet := *alpha.cfg
	quiet.Dial.To = nil
	setServingConfig(alpha.client, &quiet)
	// emptied counts the wakes that found alpha's set empty, and stale those that found an ended session in it
	var emptied, stale atomic.Int32
	alpha.client.SetReconciler(Reconciler{Endpoints: func() {
		live := alpha.client.sessions.snapshot()
		if len(live) == 0 {
			emptied.Add(1)
		}
		if slices.ContainsFunc(live, func(session liveSessionView) bool { return session.session.Mux().IsClosed() }) {
			stale.Add(1)
		}
	}})
	run(t, bravo)
	_, stopAlpha := run(t, alpha)
	t.Cleanup(stopAlpha)
	waitFor(t, convergeBudget, "both ends established", func() bool {
		return len(alpha.client.sessions.paths()) == 1 && len(bravo.client.sessions.paths()) == 1
	})
	before := emptied.Load()
	bravo.client.sessions.closeAll()
	waitFor(t, convergeBudget, "the ended session's wake", func() bool { return emptied.Load() > before || stale.Load() > 0 })
	if n := stale.Load(); n != 0 {
		t.Errorf("%d wakes found a session that had ended among the live sends", n)
	}
}

// A session this node answers, from a peer it does not dial whose endpoint the
// trust document names by a hostname, adds its destination to the live sends
// alone and wakes the reconciler, whose pass reads it there
func TestAnsweredSessionWakesTheReconciler(t *testing.T) {
	var alpha, bravo *loopbackNode
	retryPort(t, "bind", func() error {
		nodes, private, reg := writeMesh(t, [2]uint16{freeUDPPort(t), freeUDPPort(t)}, [2]string{"localhost", "localhost"})
		// alpha only answers, so no dialer of its own records the address
		nodes[0].cfg.Dial.To = nil
		for i, node := range nodes {
			client, err := newClient(node.cfg, private, trust(t, reg), netstack.NewRoutesOnly(), nil, node.events)
			if err != nil {
				for _, built := range nodes[:i] {
					built.client.Close()
				}
				return fmt.Errorf("%s: %w", node.name, err)
			}
			node.client = client
		}
		alpha, bravo = nodes[0], nodes[1]
		return nil
	})
	loopback := netip.MustParseAddr("127.0.0.1")
	var read atomic.Bool
	alpha.client.SetReconciler(Reconciler{Endpoints: func() {
		if slices.ContainsFunc(alpha.client.liveSends(), func(send kernel.Send) bool { return send.Destination == loopback }) {
			read.Store(true)
		}
	}})
	run(t, alpha, bravo)
	waitFor(t, convergeBudget, "a wake whose pass reads the answered session's destination among the live sends", read.Load)
	if got := alpha.client.Underlay(); slices.Contains(got, loopback) {
		t.Errorf("alpha's underlay set holds %s as well, so the session changed nothing: %v", loopback, got)
	}
}

// A peer whose trust-document entry carries no address is said once, where the
// operator can act on it, rather than by the dialer every reconnect delay.
func TestLoadTrustReportsAnEndpointWithNoAddress(t *testing.T) {
	cfg, privateKey, document := runtimeFixture(t)
	for name, tc := range map[string]struct {
		peers []identity.Identity
		want  string
	}{
		"pinned to a serial": {cfg.Dial.To, "config: peer endpoint example/gateway:1 carries no address"},
		"unpinned":           {[]identity.Identity{identity.MustParse("example/gateway")}, "config: peer example/gateway has no endpoint carrying an address"},
	} {
		t.Run(name, func(t *testing.T) {
			named := *cfg
			named.Dial.To = tc.peers
			dir := signedRuntimeFixture(t, &named, privateKey, document)
			result, err := LoadTrust(&named, dir, nil, nil, nil)
			if err != nil || !result.Applies {
				t.Fatalf("a peer the signed document describes but cannot reach stopped the startup: %+v, %v", result, err)
			}
			if got := result.skippedPeers; len(got) != 1 || got[0].Error() != tc.want {
				t.Fatalf("the selected signed snapshot skipped %v, want %q", got, tc.want)
			}
		})
	}
}

// A node taken out of the signed document while its dialer is running stops being
// dialed. The first pass covers a node that was already gone.
// This one covers the reload that removes it afterward, and without it the
// dialer logs the same lookup failure every reconnect delay for the life of
// the process, where the reload's warning says it ends at its next pass.
func TestDialerGivesUpOnANodeAReloadRemoved(t *testing.T) {
	cfg, privateKey, reg := runtimeFixture(t)
	// a name the dialer takes, so each pass is one attempt and then the reconnect delay, and the dial never reaches the transport
	// an endpoint the document itself disqualifies is given up on at the first pass, which is the case above this one
	unresolvable := "gateway.invalid"
	reg.Nodes[1].Endpoints[0].Address = &unresolvable
	c := testClientOf(t, cfg, privateKey, reg)
	c.dialRetry = time.Millisecond
	// with no prepare the resolution is refused before any lookup, so an attempt never asks the host
	c.prepare = nil

	d := dialTo(t, cfg, c.index(), cfg.Dial.To[0])
	if _, err := c.index().Key(d.peer.Node()); err != nil {
		t.Fatal("the fixture's own peer is not in its signed document, so this proves nothing")
	}
	done := make(chan struct{})
	go func() { c.runPeer(c.ctx, d, &dialer{}); close(done) }()

	// Still dialing while the signed document names it.
	select {
	case <-done:
		t.Fatal("the dialer gave up on a node the signed document still names")
	case <-time.After(100 * time.Millisecond):
	}

	// The reload takes the node out, and the next pass of the loop notices.
	setServingIndex(c, trust(t, trustdoc.Document{Nodes: []trustdoc.Node{}}))
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("the dialer kept retrying a node the signed document no longer names")
	}
}

// A reload that keeps the node but leaves this dialer nothing to dial ends the
// dialer at its next pass, as a start on that document would never run it.
// Each dialer waits out its first failed pass, which only the wake ends, so the
// pass after the reload is the one the test sends.
func TestDialerGivesUpOnAPeerAReloadLeftUndialable(t *testing.T) {
	for name, tc := range map[string]struct {
		peer identity.Identity
		edit func(*trustdoc.Node)
	}{
		"no endpoint left in its family": {identity.MustParse("example/gateway"), func(node *trustdoc.Node) { node.Endpoints = node.Endpoints[1:] }},
		"endpoint loses its address":     {identity.MustParse("example/gateway"), func(node *trustdoc.Node) { node.Endpoints[0].Address = nil }},
		"pinned endpoint removed":        {identity.MustParse("example/gateway:1"), func(node *trustdoc.Node) { node.Endpoints = node.Endpoints[1:] }},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, privateKey, reg := runtimeFixture(t)
			// with no prepare the ip4 endpoint's name is refused before any lookup, and the ip6 endpoint keeps the node in the document once the ip4 one goes
			unresolvable, other := "gateway.invalid", "2001:db8::1"
			reg.Nodes[1].Endpoints = []trustdoc.Endpoint{
				syntheticEndpoint("1", "ip4", &unresolvable, 13000),
				syntheticEndpoint("2", "ip6", &other, 13000),
			}
			c := testClientOf(t, cfg, privateKey, reg)
			c.dialRetry = longDialRetry
			c.prepare = nil

			d := dialTo(t, cfg, c.index(), tc.peer)
			if err := refuseDial(c.index(), d); err != nil {
				t.Fatalf("the fixture's own peer is refused (%v), so this proves nothing", err)
			}
			wake, done := make(chan struct{}, 1), make(chan struct{})
			go func() { c.runPeer(c.ctx, d, &dialer{wake: wake}); close(done) }()
			failed := func() int { return len(recorded(c.events, "dial.failed")) }
			waitFor(t, convergeBudget, "the dialer's first pass", func() bool { return failed() == 1 })

			edited := reg
			edited.Nodes = slices.Clone(reg.Nodes)
			edited.Nodes[1].Endpoints = slices.Clone(reg.Nodes[1].Endpoints)
			tc.edit(&edited.Nodes[1])
			setServingIndex(c, trust(t, edited))
			if err := refuseDial(c.index(), d); err == nil {
				t.Fatal("the edited document still leaves the dialer a target, so this proves nothing")
			}
			wake <- struct{}{}
			waitFor(t, convergeBudget, "the dialer's pass after the reload", func() bool { return isClosed(done) || failed() > 1 })
			if got := failed(); got != 1 {
				t.Errorf("the dialer dialed %s %d times, again after the reload left it nothing to dial", d.path, got)
			}
		})
	}
}
