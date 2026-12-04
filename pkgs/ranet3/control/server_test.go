// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/logtest"
)

// fakeSource answers with one distinguishable value per read, so a handler
// that wires two paths to the same reader is caught rather than passing.
type fakeSource struct{}

func (fakeSource) Status() Status {
	return Status{Node: "example/node", Port: 13000}
}

func (fakeSource) Neighbors() []Neighbor {
	return []Neighbor{{Peer: "example/gateway@0", Alive: true, Cost: 116, Routes: 7}}
}

func (fakeSource) Routes() []Route {
	return []Route{{Destination: netip.MustParsePrefix("2001:db8::/32"), Via: "example/gateway@0", Metric: 212}}
}

func (fakeSource) Sessions() []Session {
	return []Session{{Path: "example/gateway:0@0", Peer: "example/gateway", Active: true}}
}

func (fakeSource) Peers() []Peer {
	return []Peer{{Path: "example/gateway@0", Peer: "example/gateway", Generated: true}}
}

func (fakeSource) Metrics(w io.Writer) {
	io.WriteString(w, "ranet3_sessions 1\n")
}

// Every path answers, and each answers with its own subsystem rather than
// with whatever the previous registration happened to close over.
func TestHandlerServesEveryReadAsJSON(t *testing.T) {
	server := httptest.NewServer(Handler(fakeSource{}))
	defer server.Close()
	for path, want := range map[string]string{
		PathStatus:    `"node":"example/node"`,
		PathNeighbors: `"peer":"example/gateway@0"`,
		PathRoutes:    `"destination":"2001:db8::/32"`,
		PathSessions:  `"path":"example/gateway:0@0"`,
		PathPeers:     `"generated":true`,
	} {
		t.Run(path, func(t *testing.T) {
			response, err := http.Get(server.URL + path)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if response.StatusCode != http.StatusOK {
				t.Fatalf("%s answered %s", path, response.Status)
			}
			if got := response.Header.Get("Content-Type"); got != "application/json" {
				t.Errorf("%s served as %q", path, got)
			}
			body := make([]byte, 4096)
			n, _ := response.Body.Read(body)
			if !strings.Contains(string(body[:n]), want) {
				t.Errorf("%s answered %q, want it to carry %q", path, body[:n], want)
			}
		})
	}
}

// A read path takes no write, and the rule is enforced rather than left
// implied by there being nothing on that path to write: a POST falling through
// to a reader answers 200 and reads as a write that took effect. It matters
// more since the verbs arrived, because a POST is now a method this surface
// answers somewhere.
func TestReadPathsRefuseAWrite(t *testing.T) {
	server := httptest.NewServer(Handler(fakeSource{}))
	defer server.Close()
	response, err := http.Post(server.URL+PathStatus, "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("a POST answered %s, want 405", response.Status)
	}
	if allow := response.Header.Get("Allow"); !strings.Contains(allow, "GET") {
		t.Errorf("the refusal advertises %q, want it to name GET", allow)
	}
}

// A socket an instance left behind is removed and a socket a live daemon is
// listening on is not, because taking the second away would leave the running
// node unreachable while reporting a clean start.
// socketPath names a socket short enough to bind. t.TempDir() writes the test
// name and a random suffix under TMPDIR, which comes to 110 bytes in the
// darwin nix sandbox and up to 129 under a default macOS TMPDIR, over the
// limit Listen refuses at: a test of what happens under that limit cannot be
// written over it. cmd/ranet3/cli_test.go keeps the same helper, because
// the length of a path is a property of the platform rather than of either
// package.
func socketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "rl")
	if err != nil {
		t.Fatal(err)
	}
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	for parent := filepath.Dir(dir); ; parent = filepath.Dir(parent) {
		info, err := os.Lstat(parent)
		if err != nil {
			t.Fatal(err)
		}
		owner := info.Sys().(*syscall.Stat_t).Uid
		if owner != 0 && owner != uint32(os.Geteuid()) {
			overflow, err := os.ReadFile("/proc/sys/kernel/overflowuid")
			if err != nil {
				t.Fatal(err)
			}
			uid, err := strconv.ParseUint(strings.TrimSpace(string(overflow)), 10, 32)
			if err != nil {
				t.Fatal(err)
			}
			if owner == uint32(uid) {
				t.Skipf("socket directory ancestor %s has unmapped owner (overflow uid %d)", parent, uid)
			}
			t.Fatalf("socket directory ancestor %s has owner %d, want root or uid %d", parent, owner, os.Geteuid())
		}
		if parent == filepath.Dir(parent) {
			break
		}
	}
	path := filepath.Join(dir, "control.sock")
	if len(path)+bindPathExtra > MaxSocketPath {
		t.Fatalf("this TMPDIR leaves no room for a socket: %s is %d bytes", path, len(path))
	}
	return path
}

func TestListenClearsStaleSocketAndRefusesLiveOne(t *testing.T) {
	path := socketPath(t)

	stale, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	// A killed process leaves the inode behind, which closing the listener
	// without unlinking reproduces.
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	stale.Close()

	listener, err := Listen(path)
	if err != nil {
		t.Fatalf("a stale socket was not cleared: %v", err)
	}
	defer listener.Close()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// the literal rather than socketMode, so a looser constant fails here
	if mode := info.Mode().Perm(); mode != 0o660 {
		t.Errorf("the socket is mode %o, want 660 so the daemon's group and nobody else can open it", mode)
	}

	if _, err := Listen(path); err == nil {
		t.Fatal("a second daemon took over a socket the first is listening on")
	} else if !strings.Contains(err.Error(), "already listening") {
		t.Errorf("the refusal reads %q, want it to name the live daemon", err)
	}
}

func TestListenRefusesUnsafeDirectory(t *testing.T) {
	path := socketPath(t)
	dir := filepath.Dir(path)
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if listener, err := Listen(path); err == nil {
		listener.Close()
		t.Fatal("a writable custom directory let another process replace the lock")
	} else if !strings.Contains(err.Error(), "unsafe control directory") {
		t.Errorf("the refusal reads %q, want it to name the unsafe directory", err)
	}
	if _, err := os.Lstat(path + lockSuffix); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the unsafe directory gained a lock: %v", err)
	}
}

func TestListenRefusesOtherDirectoryOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("changing a directory owner requires root")
	}
	path := socketPath(t)
	dir := filepath.Dir(path)
	if err := os.Chown(dir, 65534, -1); err != nil {
		t.Fatal(err)
	}
	if listener, err := Listen(path); err == nil {
		listener.Close()
		t.Fatal("an outsider-owned directory was accepted")
	} else if !strings.Contains(err.Error(), "unsafe control directory") {
		t.Errorf("the refusal reads %q, want it to name the unsafe directory", err)
	}
}

func TestListenRefusesSymlinkedAncestor(t *testing.T) {
	path := socketPath(t)
	link := filepath.Join(filepath.Dir(path), "link")
	if err := os.Symlink(filepath.Dir(path), link); err != nil {
		t.Fatal(err)
	}
	if listener, err := Listen(filepath.Join(link, "control.sock")); err == nil {
		listener.Close()
		t.Fatal("a symlinked ancestor was followed")
	} else if !strings.Contains(err.Error(), "unsafe control directory") {
		t.Errorf("the refusal reads %q, want it to name the unsafe directory", err)
	}
}

// Anything at the path that is not a socket belongs to somebody else, so it is
// named rather than unlinked.
func TestListenRefusesPathThatIsNotSocket(t *testing.T) {
	path := socketPath(t)
	if err := os.WriteFile(path, []byte("not a socket"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(path); err == nil {
		t.Fatal("an ordinary file at the socket path was removed")
	} else if !strings.Contains(err.Error(), "not a socket") {
		t.Errorf("the refusal reads %q, want it to say what is in the way", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("the file was removed anyway: %v", err)
	}
}

// sun_path is 104 bytes on darwin and 108 on linux, and a bind over either
// fails as "invalid argument", which names neither the path nor the limit.
func TestListenRefusesOverlongPath(t *testing.T) {
	path := "/tmp/" + strings.Repeat("d", MaxSocketPath) + "/control.sock"
	_, err := Listen(path)
	if err == nil {
		t.Fatal("an overlong socket path was accepted")
	}
	if !strings.Contains(err.Error(), "unix socket holds") {
		t.Errorf("the refusal reads %q, want it to name the limit", err)
	}
	if _, err := os.Stat(filepath.Dir(path)); err == nil {
		t.Error("the refusal created the directory on its way out")
	}
}

// The socket is bound first in a directory beside its path, which
// os.MkdirTemp names with a uint32 in decimal, so the longest path Listen
// takes binds under the longest name it can draw, and a byte more is refused
// by name rather than as the bind's "invalid argument".
func TestListenBindsTheLongestPathItTakes(t *testing.T) {
	dir := filepath.Dir(socketPath(t))
	path := filepath.Join(dir, strings.Repeat("s", MaxSocketPath-bindPathExtra-len(dir)-1))
	// linux binds past MaxSocketPath, so the length is checked as well as the bind
	longest := filepath.Join(dir, strings.Replace(bindPattern, "*", strconv.FormatUint(math.MaxUint32, 10), 1))
	first := filepath.Join(longest, filepath.Base(path))
	if len(first) > MaxSocketPath {
		t.Fatalf("a path of %d bytes is accepted and bound first at %d bytes, past the %d a unix socket holds", len(path), len(first), MaxSocketPath)
	}
	if err := os.Mkdir(longest, 0o700); err != nil {
		t.Fatal(err)
	}
	socket, err := net.Listen("unix", first)
	if err != nil {
		t.Fatalf("binding at the longest first path, %d bytes: %v", len(first), err)
	}
	socket.Close()
	if err := os.Remove(longest); err != nil {
		t.Fatal(err)
	}

	listener, err := Listen(path)
	if err != nil {
		t.Fatalf("a path of %d bytes was refused: %v", len(path), err)
	}
	listener.Close()
	if _, err := Listen(path + "s"); err == nil {
		t.Fatalf("a path of %d bytes was accepted, which leaves its first path past the %d a unix socket holds", len(path)+1, MaxSocketPath)
	} else if !strings.Contains(err.Error(), "unix socket holds") {
		t.Errorf("the refusal reads %q, want it to name the limit", err)
	}
}

// The socket is renamed onto its path once its group and mode are set, so
// the directory holds the socket and its lock and nothing else, and Close
// takes the socket away from the path it was renamed to.
func TestListenLeavesOnlyTheSocketAndCloseRemovesIt(t *testing.T) {
	path := socketPath(t)
	listener, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	mode, gid := modeAndGroup(t, path)
	if mode&os.ModeSocket == 0 || mode.Perm() != 0o660 {
		t.Errorf("%s is %v, want a socket at mode 660", path, mode)
	}
	if gid != os.Getegid() {
		t.Errorf("%s is in group %d, want the effective %d", path, gid, os.Getegid())
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if want := []string{"control.sock", "control.sock.lock"}; !slices.Equal(names, want) {
		t.Errorf("the directory holds %q, want %q", names, want)
	}

	if err := listener.Close(); err != nil {
		t.Fatalf("closing reported %v", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the socket outlived Close: %v", err)
	}
	again, err := Listen(path)
	if err != nil {
		t.Fatalf("the path was not free after Close: %v", err)
	}
	defer again.Close()
	listener.Close()
	if _, err := os.Lstat(path); err != nil {
		t.Errorf("a second Close of the first listener took the socket of the one after it: %v", err)
	}
}

// Every read decodes into its own type across a real socket, which is the
// check that the client and the handler agree about field names as well as
// about paths.
func TestClientRoundTripsEveryRead(t *testing.T) {
	path := socketPath(t)
	listener, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan error, 1)
	go func() { done <- Serve(listener, fakeSource{}) }()

	client := Dial(path)
	status, err := client.Status()
	if err != nil {
		t.Fatal(err)
	}
	if status.Node != "example/node" || status.Port != 13000 {
		t.Errorf("status decoded as %+v", status)
	}
	neighbors, err := client.Neighbors()
	if err != nil {
		t.Fatal(err)
	}
	if len(neighbors) != 1 || neighbors[0].Cost != 116 {
		t.Errorf("neighbors decoded as %+v", neighbors)
	}
	routes, err := client.Routes()
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 1 || routes[0].Metric != 212 {
		t.Errorf("routes decoded as %+v", routes)
	}
	sessions, err := client.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 1 || !sessions[0].Active {
		t.Errorf("sessions decoded as %+v", sessions)
	}
	peers, err := client.Peers()
	if err != nil {
		t.Fatal(err)
	}
	if len(peers) != 1 || !peers[0].Generated {
		t.Errorf("peers decoded as %+v", peers)
	}

	listener.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("an ordinary close reported %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("Serve did not return after its listener closed")
	}
}

// "connect: no such file or directory" names neither the daemon nor the flag
// that would have created the socket.
func TestClientExplainsMissingDaemon(t *testing.T) {
	path := socketPath(t)
	_, err := Dial(path).Status()
	if err == nil {
		t.Fatal("reading a socket that does not exist succeeded")
	}
	if !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "daemon") {
		t.Errorf("the failure reads %q, want it to name the path and the daemon", err)
	}
	if errors.Is(err, os.ErrNotExist) {
		t.Error("the failure is still the bare syscall error")
	}
}

// A duration on the wire reads as "4s" rather than as a count of nanoseconds,
// and survives the round trip either way.
func TestDurationRoundTripsAsText(t *testing.T) {
	body, err := Duration(90 * time.Second).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != `"1m30s"` {
		t.Fatalf("encoded as %s, want a duration string", body)
	}
	var back Duration
	if err := back.UnmarshalJSON(body); err != nil {
		t.Fatal(err)
	}
	if time.Duration(back) != 90*time.Second {
		t.Errorf("decoded as %s", back)
	}
}

// A live daemon owns its socket even when nothing can dial it. Deciding
// staleness by dialing unlinks a running node's socket whenever the dial fails
// for any reason but a refused connection, and a daemon out of descriptors,
// one whose backlog is full and one whose socket this user cannot open all
// fail that way.
func TestListenRefusesALiveSocketItCannotDial(t *testing.T) {
	path := socketPath(t)
	listener, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	// connect needs write permission on a unix socket, so this is one a live
	// daemon is serving and nothing can reach.
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(path); err == nil {
		t.Fatal("a second daemon took over a live socket it could not dial")
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("the live daemon's socket was unlinked: %v", err)
	}
}

// An idle connection costs the daemon a goroutine and a descriptor until
// something closes it. net/http clears the read deadline between requests, so
// the request timeout does not bound one that has finished a request and gone
// quiet.
func TestIdleConnectionsAreBounded(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for an idle timeout")
	}
	server := newServer(&fakeSource{})
	if server.IdleTimeout == 0 {
		t.Fatal("an idle connection is bounded by IdleTimeout and by nothing else")
	}
	server.IdleTimeout = 100 * time.Millisecond
	client, _ := servePipe(t, server)

	if _, err := client.Write([]byte("GET " + PathStatus + " HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := bufio.NewReader(client).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	client.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadAll(client); err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("an idle connection was not closed: %v", err)
	}
}

// a connection that sends nothing is closed once the request timeout has passed
// the idle timeout runs only after a request
func TestSilentConnectionIsClosed(t *testing.T) {
	server := newServer(fakeSource{})
	if server.ReadTimeout == 0 {
		t.Fatal("a connection that sends nothing is bounded by the request timeout and by nothing else")
	}
	server.ReadTimeout = shortBound
	client, _ := servePipe(t, server)
	client.SetReadDeadline(time.Now().Add(testWait))
	if answer, err := io.ReadAll(client); len(answer) != 0 || err != nil {
		t.Errorf("a connection that sent nothing was answered %q and %v, want it closed", answer, err)
	}
}

// a client that reads nothing of its answer is closed once a write has waited out WriteTimeout
func TestConnectionThatDoesNotReadIsClosed(t *testing.T) {
	server := newServer(fakeSource{})
	if server.WriteTimeout == 0 {
		t.Fatal("a client that stops reading is bounded by WriteTimeout and by nothing else")
	}
	server.WriteTimeout = shortBound
	// a pipe holds no byte, so the answer's first write waits on the client
	client, closed := servePipe(t, server)
	if _, err := client.Write([]byte("GET " + PathStatus + " HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-closed:
	case <-time.After(testWait):
		t.Fatal("a connection whose client read nothing of its answer is still open")
	}
}

// a body not whole within the request timeout is answered and its connection closed
// a verb reads its body and the server discards one no handler reads, both under the timeout
func TestBodyThatDoesNotArriveIsAnsweredAndItsConnectionClosed(t *testing.T) {
	for name, test := range map[string]struct {
		path   string
		status int
		says   string
	}{
		"a verb's body": {PathRedial, http.StatusBadRequest, "did not come whole within the request timeout"},
		"a read's body": {PathStatus, http.StatusMethodNotAllowed, "takes a GET"},
	} {
		t.Run(name, func(t *testing.T) {
			sink := &writingSource{}
			server := newServer(sink)
			if server.ReadTimeout == 0 {
				t.Fatal("a body that never arrives is bounded by the request timeout and by nothing else")
			}
			server.ReadTimeout = shortBound
			client, _ := servePipe(t, server)
			client.SetDeadline(time.Now().Add(testWait))
			if _, err := client.Write([]byte("POST " + test.path + " HTTP/1.1\r\nHost: x\r\nContent-Length: 64\r\n\r\n{")); err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(client)
			response, err := http.ReadResponse(reader, nil)
			if err != nil {
				t.Fatalf("a body held back past the request timeout was not answered: %v", err)
			}
			answer, _ := io.ReadAll(response.Body)
			response.Body.Close()
			if response.StatusCode != test.status || !strings.Contains(string(answer), test.says) {
				t.Errorf("a body held back past the request timeout was answered %s %q, want %d saying %q", response.Status, answer, test.status, test.says)
			}
			if _, err := reader.ReadByte(); !errors.Is(err, io.EOF) {
				t.Errorf("the connection of a body held back past the request timeout is still open: %v", err)
			}
			if sink.verb != "" {
				t.Errorf("a body held back past the request timeout reached the verb as %+v", sink)
			}
		})
	}
}

// closeWait bounds how long a client waits for a connection Serve should have
// closed, well short of idleTimeout
const closeWait = 2 * time.Second

// A connection that finished a request and stayed open for the next one is
// closed when Serve returns, rather than living out idleTimeout on a daemon
// that has stopped serving.
func TestServeClosesIdleConnectionsWhenItReturns(t *testing.T) {
	path := socketPath(t)
	listener, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- Serve(listener, fakeSource{}) }()

	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("GET " + PathStatus + " HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, response.Body)
	response.Body.Close()
	if response.Close {
		t.Fatal("the server ended the connection after one request, which leaves nothing idle to close")
	}

	listener.Close()
	select {
	case err := <-served:
		if err != nil {
			t.Errorf("an ordinary close reported %v", err)
		}
	case <-time.After(closeWait):
		t.Fatal("Serve did not return after its listener closed")
	}
	conn.SetReadDeadline(time.Now().Add(closeWait))
	if _, err := reader.ReadByte(); !errors.Is(err, io.EOF) {
		t.Errorf("the idle connection is still open after Serve returned: %v", err)
	}
}

// a handler's panic the server recovers is logged at warn, which a log at warn keeps
func TestRecoveredPanicIsLoggedAtWarn(t *testing.T) {
	logged := &lockedBuffer{}
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(logged, &slog.HandlerOptions{Level: slog.LevelWarn})))
	served := httptest.NewUnstartedServer(nil)
	served.Config = newServer(&fakeSource{})
	served.Config.Handler = http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("a handler's panic") })
	served.Start()
	defer served.Close()
	if response, err := served.Client().Get(served.URL + PathStatus); err == nil {
		response.Body.Close()
	}
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(logged.String(), "a handler's panic") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if line := logged.String(); !strings.Contains(line, "level=WARN") || !strings.Contains(line, "a handler's panic") {
		t.Errorf("a recovered panic left %q in a log at warn", line)
	}
}

func TestVerbPanicIsLoggedAndClosesOnlyItsRequest(t *testing.T) {
	logged := &lockedBuffer{}
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(logged, &slog.HandlerOptions{Level: slog.LevelWarn})))
	sink := &writingSource{}
	verbs := make(chan struct{}, 1)
	var once sync.Once
	mux := http.NewServeMux()
	registerVerb(mux, PathReload, sink, writeTimeout, verbs, func(ctx context.Context, s Sink, _ Request) (Result, error) {
		once.Do(func() { panic("a verb's panic") })
		return s.Reload(ctx)
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	if response, err := server.Client().Post(server.URL+PathReload, "application/json", nil); err == nil {
		response.Body.Close()
		t.Fatal("a panicking verb answered instead of closing its request")
	}
	deadline := time.Now().Add(testWait)
	for len(verbs) != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(verbs) != 0 {
		t.Fatal("a panicking verb kept its slot")
	}
	if line := logged.String(); !strings.Contains(line, "level=WARN") || !strings.Contains(line, "a verb's panic") {
		t.Errorf("a recovered verb panic left %q in a log at warn", line)
	}
	response := post(t, server.URL+PathReload, "")
	if response.StatusCode != http.StatusOK {
		t.Errorf("a reload after the panic answered %s, want 200", response.Status)
	}
}

// onePipe hands a server one connection and then blocks, which is enough to
// watch what the server does with that one.
type onePipe struct {
	daemon net.Conn
	done   bool
}

func (p *onePipe) Accept() (net.Conn, error) {
	if p.done {
		select {}
	}
	p.done = true
	return p.daemon, nil
}
func (p *onePipe) Close() error   { return nil }
func (p *onePipe) Addr() net.Addr { return p.daemon.LocalAddr() }

// watchedConn is the server's end of a connection, which tells a test when the server closed it
type watchedConn struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (c *watchedConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// servePipe serves server one connection over a pipe, and returns the client's end and a channel closed once the server has
// closed its own
func servePipe(t *testing.T, server *http.Server) (net.Conn, <-chan struct{}) {
	t.Helper()
	client, daemon := net.Pipe()
	t.Cleanup(func() { client.Close() })
	watched := &watchedConn{Conn: daemon, closed: make(chan struct{})}
	go server.Serve(&onePipe{daemon: watched})
	return client, watched.closed
}

// A client that accumulates connections costs the daemon a goroutine and a
// descriptor apiece, and a node out of descriptors cannot be asked anything at
// all, the silence this socket was built to end. Past the bound a connection is
// closed as it is accepted rather than queued, so a client holding every place
// cannot hold up the accept loop or a shutdown either.
func TestConnectionsPastTheBoundAreRefusedRatherThanQueued(t *testing.T) {
	path := socketPath(t)
	listener, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- Serve(listener, fakeSource{}) }()

	// One request each, then held open, the state the idle timeout would
	// otherwise be the only bound on.
	held := make([]net.Conn, 0, maxConnections)
	defer func() {
		for _, conn := range held {
			conn.Close()
		}
	}()
	for len(held) < maxConnections {
		conn, err := net.Dial("unix", path)
		if err != nil {
			t.Fatalf("connection %d of %d was refused: %v", len(held)+1, maxConnections, err)
		}
		if _, err := conn.Write([]byte("GET " + PathStatus + " HTTP/1.1\r\nHost: x\r\n\r\n")); err != nil {
			t.Fatal(err)
		}
		if _, err := bufio.NewReader(conn).ReadString('\n'); err != nil {
			t.Fatalf("connection %d was not answered: %v", len(held)+1, err)
		}
		held = append(held, conn)
	}

	over, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("a connection past the bound was refused at dial: %v", err)
	}
	defer over.Close()
	over.SetDeadline(time.Now().Add(testWait))
	// the close may come before the request
	_, _ = over.Write([]byte("GET " + PathStatus + " HTTP/1.1\r\nHost: x\r\n\r\n"))
	if answer, err := io.ReadAll(over); len(answer) != 0 || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("a connection past the bound was answered %q and %v, want it closed as it was accepted", answer, err)
	}

	listener.Close()
	select {
	case err := <-served:
		if err != nil {
			t.Errorf("an ordinary close reported %v", err)
		}
	case <-time.After(testWait):
		t.Error("Serve did not return while the bound was full")
	}
}

type blockedReload struct {
	*writingSource
	entered chan struct{}
	release chan struct{}
}

func (s *blockedReload) Reload(context.Context) (Result, error) {
	s.entered <- struct{}{}
	<-s.release
	return Result{}, nil
}

func TestExpiredVerbsReleaseConnectionSlots(t *testing.T) {
	path := socketPath(t)
	listener, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	src := &blockedReload{
		writingSource: &writingSource{},
		entered:       make(chan struct{}, maxConnections),
		release:       make(chan struct{}),
	}
	server := newServer(src)
	server.WriteTimeout = shortBound
	server.Handler = handler(src, shortBound)
	go server.Serve(Bound(listener))
	var held []net.Conn
	t.Cleanup(func() {
		close(src.release)
		for _, conn := range held {
			conn.Close()
		}
		server.Close()
		listener.Close()
	})
	for range maxConnections {
		conn, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, conn)
		if _, err := io.WriteString(conn, "POST "+PathReload+" HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		select {
		case <-src.entered:
		case <-time.After(testWait):
			t.Fatal("a reload did not reach the sink")
		}
	}
	time.Sleep(3 * shortBound)
	if _, err := Dial(path).Status(); err != nil {
		t.Fatalf("status was unavailable after blocked verbs passed their deadline: %v", err)
	}
	over, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer over.Close()
	if _, err := io.WriteString(over, "POST "+PathReload+" HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	over.SetReadDeadline(time.Now().Add(testWait))
	response, err := http.ReadResponse(bufio.NewReader(over), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("a new reload with every old one blocked answered %s, want 503", response.Status)
	}
}

// A duration inside a sentence is written out, and the unit is chosen after
// rounding: a pass 59.5 seconds ago is a minute, not sixty seconds. A
// timestamp ahead of this clock is said rather than rendered as a negative.
func TestKernelLineWritesItsDurationOut(t *testing.T) {
	for name, test := range map[string]struct {
		since time.Duration
		want  string
	}{
		"one second":          {time.Second, "last pass 1 second ago"},
		"under a minute":      {45 * time.Second, "last pass 45 seconds ago"},
		"rounding to one":     {59500 * time.Millisecond, "last pass 1 minute ago"},
		"rounding to an hour": {3599 * time.Second, "last pass 1 hour ago"},
		"a clock ahead":       {-3 * time.Second, "last pass timestamped ahead of this clock"},
	} {
		t.Run(name, func(t *testing.T) {
			line := kernelDetailLine(KernelStatus{Enabled: true, PassAt: time.Now().Add(-test.since)})
			if !strings.Contains(line, test.want) {
				t.Errorf("the line reads %q, want it to carry %q", line, test.want)
			}
		})
	}
}
