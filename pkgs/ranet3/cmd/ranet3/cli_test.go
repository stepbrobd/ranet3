// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"ranet3.com/pkgs/ranet3/control"
)

// stubSource stands in for a running node, so the subcommands are exercised
// over a real socket without one.
type stubSource struct{}

func (stubSource) Status() control.Status {
	return control.Status{Node: "example/laptop", Port: 13000, FullMesh: true, Version: "1.2.3"}
}

func (stubSource) Neighbors() []control.Neighbor {
	return []control.Neighbor{{Peer: "example/gateway@0", Alive: true, Cost: 116, Routes: 15}}
}

func (stubSource) Routes() []control.Route {
	return []control.Route{{Destination: netip.MustParsePrefix("203.0.113.10/32"), Originated: true}}
}

func (stubSource) Sessions() []control.Session {
	return []control.Session{{Path: "example/gateway:0@0", Peer: "example/gateway", Active: true}}
}

func (stubSource) Peers() []control.Peer {
	return []control.Peer{{Path: "example/gateway@0", Peer: "example/gateway", Connected: true}}
}

func (stubSource) Metrics(w io.Writer) {
	io.WriteString(w, "ranet3_babel_routes_selected 15\n")
}

func (stubSource) DebugRuntime() control.RuntimeInfo {
	return control.RuntimeInfo{Version: "1.2.3", GoVersion: "go1.26.7", Goroutines: 41, Threads: 9, Resolver: "go"}
}

// stubbed selects the stub's events the way the daemon's query does, by kind and by attribute
func stubbed(query control.EventQuery, events ...control.Event) []control.Event {
	var out []control.Event
	for _, event := range events {
		taken := len(query.Kinds) == 0
		for _, kind := range query.Kinds {
			taken = taken || event.Kind == kind || strings.HasPrefix(event.Kind, kind+".")
		}
		for key, value := range query.Attrs {
			taken = taken && event.Attrs[key] == value
		}
		if taken {
			out = append(out, event)
		}
	}
	return out
}

// the recorder holds a dial dialAge old
func (stubSource) DebugEvents(query control.EventQuery) []control.Event {
	return stubbed(query, control.Event{Seq: 1, At: time.Now().Add(-dialAge), Kind: "dial.attempt", Peer: "example/gateway:0@0"})
}

// sessionAfter is how long after a follow begins the stub's session comes up
// dialAge is how old the stub's recorded dial is when it is read
const (
	sessionAfter = 100 * time.Millisecond
	dialAge      = time.Second
)

// a session comes up sessionAfter the follow begins, and the feed stays open after it
func (s stubSource) DebugFollow(query control.EventQuery) ([]control.Event, control.Subscription) {
	live := make(chan control.Delivery, 1)
	go func() {
		time.Sleep(sessionAfter)
		for _, event := range stubbed(query, control.Event{Seq: 2, At: time.Now(), Kind: "ike.session.established",
			Peer: "example/gateway:0@0", Attrs: map[string]string{"role": "initiator"}}) {
			live <- control.Delivery{Event: event}
		}
	}()
	return s.DebugEvents(query), scripted{live}
}

// scripted is a subscription that carries what its script sends and never ends by itself
type scripted struct{ events chan control.Delivery }

func (s scripted) C() <-chan control.Delivery { return s.events }
func (scripted) Dropped() uint64              { return 0 }
func (scripted) Reason() string               { return "" }
func (scripted) Close()                       {}

// serveStub starts a control socket for one test and returns its path.
func serveStub(t *testing.T) string {
	t.Helper()
	return serve(t, stubSource{})
}

// serve answers from src on a control socket for one test and returns its path
func serve(t *testing.T, src control.Source) string {
	t.Helper()
	path := socketPath(t)
	listener, err := control.Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go control.Serve(listener, src)
	return path
}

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
	return filepath.Join(dir, "control.sock")
}

// execute drives the real command tree with its output captured, which is the
// same tree main runs. The arguments are copied into a non-nil slice because
// cobra reads the process command line when it is handed nil, which under a
// test binary is that binary's own flags.
func execute(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out strings.Builder
	root := newRoot()
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(append([]string{}, args...))
	err := root.Execute()
	return out.String(), err
}

// executeBounded is execute of a command given flag at bound, failing t where the command still runs after waitLong
func executeBounded(t *testing.T, flag string, bound time.Duration, args ...string) (string, error) {
	t.Helper()
	args = append(append([]string{}, args...), flag, bound.String())
	type result struct {
		out string
		err error
	}
	ended := make(chan result, 1)
	go func() {
		out, err := execute(t, args...)
		ended <- result{out, err}
	}()
	select {
	case r := <-ended:
		return r.out, r.err
	case <-time.After(waitLong):
		t.Fatalf("%q still ran %v after it began, outliving its %s of %v", args, waitLong, flag, bound)
		return "", nil
	}
}

// Every command reaches a live socket and prints the subsystem it names.
func TestCommandsReadTheirOwnSubsystem(t *testing.T) {
	socket := serveStub(t)
	for name, want := range map[string]string{
		"status":    "example/laptop",
		"neighbors": "example/gateway@0",
		"routes":    "203.0.113.10/32",
		"sessions":  "example/gateway:0@0",
		"peers":     "gateway",
	} {
		t.Run(name, func(t *testing.T) {
			out, err := execute(t, name, "--control", socket)
			if err != nil {
				t.Fatalf("%s failed: %v", name, err)
			}
			if !strings.Contains(out, want) {
				t.Errorf("%s printed %q, want it to carry %q", name, out, want)
			}
		})
	}
}

// --json is the wire form, so a script parses the same field names the daemon
// serves rather than the table's column headings.
func TestJSONPrintsTheWireForm(t *testing.T) {
	socket := serveStub(t)
	out, err := execute(t, "status", "--control", socket, "--json")
	if err != nil {
		t.Fatalf("status --json failed: %v", err)
	}
	for _, want := range []string{`"node": "example/laptop"`, `"full_mesh": true`} {
		if !strings.Contains(out, want) {
			t.Errorf("status --json printed %q, want it to carry %q", out, want)
		}
	}
}

func TestStatusLongReadsTheSameSocketStatus(t *testing.T) {
	socket := serveStub(t)
	summary, err := execute(t, "status", "--control", socket)
	if err != nil {
		t.Fatal(err)
	}
	long, err := execute(t, "status", "--control", socket, "--long")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(long, summary) || !strings.Contains(long, "Kernel: ") {
		t.Errorf("long status omitted summary or detail: %q", long)
	}
}

// The scrape comes over the control socket, so a node is read without binding
// a metrics listener for it. The exposition format goes out as it arrived
// rather than through a renderer, because a monitoring system parses it.
func TestMetricsComeOverTheControlSocket(t *testing.T) {
	socket := serveStub(t)
	out, err := execute(t, "metrics", "--control", socket)
	if err != nil {
		t.Fatalf("metrics failed: %v", err)
	}
	if out != "ranet3_babel_routes_selected 15\n" {
		t.Errorf("metrics printed %q, want the daemon's own scrape", out)
	}
}

// version answers about the binary by default and about the node on the other
// end of the socket with --daemon. The two differ for exactly as long as an
// upgraded file waits for a restart.
func TestVersionAnswersForTheBinaryOrTheDaemon(t *testing.T) {
	socket := serveStub(t)
	out, err := execute(t, "version", "--daemon", "--control", socket)
	if err != nil {
		t.Fatalf("version --daemon failed: %v", err)
	}
	if strings.TrimSpace(out) != "1.2.3" {
		t.Errorf("version --daemon printed %q, want the running node's", out)
	}
	out, err = execute(t, "version")
	if err != nil {
		t.Fatalf("version failed: %v", err)
	}
	if strings.TrimSpace(out) == "1.2.3" {
		t.Error("version reported the stub daemon's rather than this binary's")
	}
}

// A mistyped command, a stray argument and a daemon that is not running each
// fail and say which of the three happened.
func TestCommandsRefuseWhatTheyCannotActOn(t *testing.T) {
	socket := serveStub(t)
	for name, test := range map[string]struct {
		args []string
		want string
	}{
		"an unknown command": {args: []string{"neighbours"}, want: "unknown command"},
		"a stray argument":   {args: []string{"status", "--control", socket, "extra"}, want: "takes no arguments"},
		"no daemon":          {args: []string{"status", "--control", filepath.Join(filepath.Dir(socketPath(t)), "gone.sock")}, want: "daemon"},
		// A reader given a path the kernel will not take is told the same
		// thing the daemon is told, rather than "connect: invalid argument".
		"a path over the limit": {args: []string{"status", "--control", filepath.Join(t.TempDir(), strings.Repeat("d", control.MaxSocketPath), "control.sock")}, want: "unix socket holds"},
		"an unknown shell":      {args: []string{"completion", "tcsh"}, want: "tcsh"},
		// a group that only holds commands refuses a word naming none of them
		// where cobra would print its help and exit zero
		"an unknown command under debug": {args: []string{"debug", "evnts"}, want: `unknown command "evnts" for "ranet3 debug"`},
		"an unknown command under exit":  {args: []string{"exit", "lst"}, want: `unknown command "lst" for "ranet3 exit"`},
		// debug buildinfo was go-buildinfo, and the old name stays refused
		"the old name of debug buildinfo": {args: []string{"debug", "go-buildinfo"}, want: `unknown command "go-buildinfo" for "ranet3 debug"`},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := execute(t, test.args...)
			if err == nil {
				t.Fatalf("%q was accepted, printing %q", test.args, out)
			}
			if !strings.Contains(err.Error(), test.want) {
				t.Errorf("the refusal reads %q, want it to carry %q", err, test.want)
			}
		})
	}
}

// A mistyped command names the one that was meant, which is the question
// somebody typing a wrong one is asking.
func TestUnknownCommandSuggestsTheOneThatExists(t *testing.T) {
	for name, test := range map[string]struct {
		args []string
		want string
	}{
		"at the root":   {args: []string{"neighbours"}, want: "neighbors"},
		"under a group": {args: []string{"exit", "lst"}, want: "list"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := execute(t, test.args...)
			if err == nil {
				t.Fatalf("%q was accepted", test.args)
			}
			if !strings.Contains(err.Error(), test.want) {
				t.Errorf("the refusal reads %q, want it to suggest %s", err, test.want)
			}
		})
	}
}

// The bare binary lists what it can do, the daemon included, rather than
// starting a node nobody asked for.
func TestBareInvocationListsTheCommands(t *testing.T) {
	out, err := execute(t)
	if err != nil {
		t.Fatalf("the bare binary failed: %v", err)
	}
	for _, want := range []string{"daemon", "neighbors", "routes", "sessions", "peers", "status", "completion", "version"} {
		if !strings.Contains(out, want) {
			t.Errorf("the usage reads %q, want it to name %q", out, want)
		}
	}
}

// The completion scripts are generated from the command tree, so a command
// added without one is completed anyway. Each shell is asked for its own.
func TestCompletionCoversEveryShell(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "fish"} {
		t.Run(shell, func(t *testing.T) {
			out, err := execute(t, "completion", shell)
			if err != nil {
				t.Fatalf("completion %s failed: %v", shell, err)
			}
			if !strings.Contains(out, "ranet3") {
				t.Errorf("the %s script does not name the binary: %q", shell, out)
			}
		})
	}
}

// --help is a request cobra answers by writing the usage, and reporting it as
// a failure exits nonzero on a question that was answered.
func TestSubcommandHelpExitsClean(t *testing.T) {
	for name, test := range map[string]struct {
		args []string
		want string
	}{
		"the flag": {args: []string{"status", "--help"}, want: "--control"},
		// help names no command of a group, which prints its own help for it
		// as the root's help command does for the group's name
		"the word under debug": {args: []string{"debug", "help"}, want: "Usage:\n  ranet3 debug [command]"},
		"the word under exit":  {args: []string{"exit", "help"}, want: "Usage:\n  ranet3 exit [command]"},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := execute(t, test.args...)
			if err != nil {
				t.Errorf("asking for help failed: %v", err)
			}
			if !strings.Contains(out, test.want) {
				t.Errorf("the help reads %q, want it to carry %q", out, test.want)
			}
		})
	}
}

func TestRefusedFlagValueReadsInFull(t *testing.T) {
	for name, test := range map[string]struct {
		args []string
		want string
	}{
		"duration":          {args: []string{"debug", "events", "--for", "x"}, want: `invalid argument "x" for "--for" flag: must be a duration in range, such as "30s", "5m" or "1d2h"`},
		"duration overflow": {args: []string{"debug", "events", "--for", "106752d"}, want: `invalid argument "106752d" for "--for" flag: must be a duration in range, such as "30s", "5m" or "1d2h"`},
		"integer":           {args: []string{"debug", "trace", "--rate", "x"}, want: `invalid argument "x" for "--rate" flag: must be an integer`},
		"bool":              {args: []string{"status", "--json=maybe"}, want: `invalid argument "maybe" for "--json" flag: must be true or false`},
	} {
		t.Run(name, func(t *testing.T) {
			// an accepted value cannot reach a running daemon
			args := append(append([]string{}, test.args...), "--control", filepath.Join(t.TempDir(), "control.sock"))
			out, err := execute(t, args...)
			if err == nil || err.Error() != test.want {
				t.Errorf("ranet3 %s failed with %v, want %q", strings.Join(args, " "), err, test.want)
			}
			if out != "" {
				t.Errorf("ranet3 %s also wrote %q", strings.Join(args, " "), out)
			}
		})
	}
}

// Every command carries a one-line summary, because the bare binary's listing
// is the whole of the built-in documentation.
func TestEveryCommandIsDescribed(t *testing.T) {
	var walk func(*cobra.Command)
	walk = func(cmd *cobra.Command) {
		if cmd.Name() != "help" && cmd.Short == "" {
			t.Errorf("%s has no summary", cmd.CommandPath())
		}
		for _, child := range cmd.Commands() {
			walk(child)
		}
	}
	walk(newRoot())
}
