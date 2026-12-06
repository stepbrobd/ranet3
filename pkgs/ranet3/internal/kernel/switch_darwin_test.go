// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin && !ios

package kernel

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/route"
	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/underlay"
	"ranet3.com/pkgs/ranet3/schema"
)

// The tests in this file run the kill switch and the overlay holds against
// the real kernel: a reconciler on a test utun M in mode 2 with fallback =
// "none" writes the rejects and the holds on lo0, and the Mac's own sends are
// made at them. While a reconciler holds the switch the Mac's unbound traffic
// beyond its connected networks is refused for a few seconds.

const (
	// killHelperEnv runs the test binary as the crash helper, which holds the
	// switch with a reconciler of its own until it is killed
	killHelperEnv = "RANET3_DARWIN_SWITCH_HELPER"
	// killReady bounds the wait for the helper to hold the switch, and for a
	// running reconciler's first pass
	killReady = 15 * time.Second
	// killHelperLife bounds a helper that is never killed
	killHelperLife = time.Minute
	// killGone bounds the wait for a killed helper's utun and the end of a
	// test's table, and killPoll is how often a wait looks again
	killGone = 5 * time.Second
	killPoll = 5 * time.Millisecond
	// killConnectWait is how long a TCP connect toward a documentation target
	// is given before it counts as left
	killConnectWait = 300 * time.Millisecond
	// killQuiet is longer than a running reconciler takes to settle after the
	// wakes of its own writes, and killWake is how long a reject another
	// writer deleted may take to be written again, well inside the minute
	// between periodic passes
	killQuiet = time.Second
	killWake  = 2 * time.Second
	// killPort is the port every datagram and connect here goes to
	killPort = 9
)

var (
	// killOverlay holds M's addresses in its first prefix of each family, and
	// its second prefix of each family is where the carve-out arm puts a
	// link's connected network
	killOverlay   = prefixes(prefix("198.51.100.0/24"), prefix("2001:db8:bb::/48"), prefix("192.0.2.128/25"), prefix("2001:db8:cc::/48"))
	killAddresses = prefixes(prefix("198.51.100.1/24"), prefix("2001:db8:bb::1/64"))
	// killTargets lie under a member of each family's cover and inside no
	// prefix of the overlay
	killTargets = []netip.Addr{netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("2001:db8:ff::7")}
	// killUnannounced is an address of each family's first overlay prefix that
	// no route announces and M does not hold
	killUnannounced = []netip.Addr{netip.MustParseAddr("198.51.100.77"), netip.MustParseAddr("2001:db8:bb:ff::77")}
	// killCarved is a link's address on each family's second overlay prefix,
	// the whole prefix its connected network, and killCarvedTarget an address
	// inside each
	killCarved       = []netip.Prefix{prefix("192.0.2.129/25"), prefix("2001:db8:cc::1/48")}
	killCarvedTarget = []netip.Addr{netip.MustParseAddr("192.0.2.130"), netip.MustParseAddr("2001:db8:cc::2")}
	// killOther is the addresses of a second test utun standing in for
	// another program, outside every overlay prefix
	killOther = []netip.Prefix{prefix("192.0.2.1/32"), prefix("2001:db8:dd::1/64")}
	// killEndpoint is a peer's endpoint the underlay sends to
	killEndpoint = netip.MustParseAddr("192.0.2.9")
	// killFull is a full-length prefix of each family, which the full-length
	// helper's overlay holds beside killOverlay and its mesh announces
	killFull        = []netip.Prefix{prefix("198.18.0.77/32"), prefix("2001:db8:ee::77/128")}
	killFullOverlay = slices.Concat(killOverlay, prefixes(killFull...))
	// killOwn is an address of each family's first overlay prefix at full
	// length, which the own-address test's utun holds and its mesh originates
	killOwn = []netip.Prefix{prefix("198.51.100.1/32"), prefix("2001:db8:bb::1/128")}
	// killNameservers lie under a member of each family's cover and under the
	// NAT64 member, and inside no prefix of the overlay
	killNameservers = []netip.Addr{netip.MustParseAddr("203.0.113.53"), netip.MustParseAddr("2001:db8:ff::53"), netip.MustParseAddr("64:ff9b::cb00:7135")}
	// killOtherNameservers are host routes out of a second test utun alone, as
	// a nameserver another program's tun reaches, each under a member of its
	// family's cover
	killOtherNameservers = []netip.Prefix{prefix("192.0.2.53/32"), prefix("2001:db8:de::53/128")}
)

// killHelperPlain and killHelperFull are killHelperEnv's values for the helper
// that holds the switch and for the full-length helper, which runs under
// fallback = "uplink" so no reject refuses a send at killFull
const (
	killHelperPlain = "1"
	killHelperFull  = "full"
)

// killRig is a reconciler on M, a test utun standing in for ranet3's, in mode
// 2 over killOverlay with M's addresses written, a route source holding both
// zero routes, a session count the test sets and a clock it moves
type killRig struct {
	name      string
	index     int
	fd        int
	table     *netstack.RouteTable
	reconcile *Reconciler
	live      atomic.Int64
	clock     atomic.Int64
	// selection is the underlay's selection the reconciler is handed, nil
	// where killRigOptions.selection is false
	selection *Selection
	// stopped says the test stopped or closed the reconciler itself, or
	// handed it to Run, which does both
	stopped bool
}

// killRigOptions name what one test changes about the rig
type killRigOptions struct {
	fallback  Fallback
	live      int64
	network   func() NetworkState
	selection bool
	// overlay is the rig's overlay, killOverlay where nil
	overlay []schema.Prefix
}

func newKillRig(t *testing.T, options killRigOptions) *killRig {
	t.Helper()
	name, fd := createUTUNWithFD(t)
	setInterfaceUp(t, name)
	rig := &killRig{name: name, index: interfaceIndex(t, name), fd: fd, table: netstack.NewRouteTable()}
	rig.live.Store(options.live)
	rig.clock.Store(time.Now().UnixNano())
	overlay := killOverlay
	if options.overlay != nil {
		overlay = options.overlay
	}
	runtime := Runtime{
		Interface:  name,
		OwnsDevice: true,
		Overlay:    overlay,
		Sessions:   func() int { return int(rig.live.Load()) },
		Network:    options.network,
	}
	if options.selection {
		rig.selection = openTestSelection(t, nil, name)
		runtime.Selection = rig.selection
	}
	table := Table{
		ID: DefaultTable, Proto: DefaultProtocol, Addresses: killAddresses,
		Reconcile: schema.Duration(time.Minute), CaptureGrace: schema.Duration(MinCaptureGrace),
	}
	reconciler, err := New(table.WithMode(&ExitMode{Fallback: options.fallback}), runtime, rig.table)
	if err != nil {
		t.Fatal(err)
	}
	reconciler.now = func() time.Time { return time.Unix(0, rig.clock.Load()) }
	rig.reconcile = reconciler
	for _, zero := range defaultPrefixes {
		rig.table.Set(netip.Prefix{}, zero, nil)
	}
	t.Cleanup(func() {
		if !rig.stopped {
			_ = reconciler.withdraw(nil)
			_ = reconciler.plat.Close()
		}
	})
	return rig
}

func (rig *killRig) pass(t *testing.T, step string) {
	t.Helper()
	if err := rig.reconcile.reconcile(); err != nil {
		t.Fatalf("%s: %v", step, err)
	}
}

// later moves the rig's clock by d
func (rig *killRig) later(d time.Duration) { rig.clock.Add(int64(d)) }

// stop withdraws the reconciler as an operator's stop does
func (rig *killRig) stop(t *testing.T) {
	t.Helper()
	rig.stopped = true
	if err := rig.reconcile.withdraw(nil); err != nil {
		t.Errorf("the stop: %v", err)
	}
	_ = rig.reconcile.plat.Close()
}

// leave closes the reconciler and withdraws nothing, so its rejects and holds
// stay on lo0 as a crash leaves them
func (rig *killRig) leave() {
	rig.stopped = true
	_ = rig.reconcile.Close()
}

// TestDarwinSwitchCrashHelper holds the switch for TestDarwinSwitchOutlivesACrash,
// which runs the test binary again to start it and kills it with SIGKILL, or
// as the full-length helper announces killFull for
// TestDarwinFullLengthHoldOutlivesACrash. It skips anywhere else.
func TestDarwinSwitchCrashHelper(t *testing.T) {
	mode := os.Getenv(killHelperEnv)
	if mode != killHelperPlain && mode != killHelperFull {
		t.Skip("run only as the crash helper of TestDarwinSwitchOutlivesACrash or TestDarwinFullLengthHoldOutlivesACrash")
	}
	requireNetTest(t)
	full := mode == killHelperFull
	options := killRigOptions{fallback: FallbackNone, live: 1}
	if full {
		options = killRigOptions{fallback: FallbackUplink, live: 1, overlay: killFullOverlay}
	}
	rig := newKillRig(t, options)
	if full {
		for _, key := range killFull {
			rig.table.Set(netip.Prefix{}, key, nil)
		}
	}
	rig.pass(t, "the helper's pass")
	if got := switchReads(rig.reconcile); !full && got != string(FallbackPassing) {
		t.Fatalf("the helper's switch is %s, want passing", got)
	}
	fmt.Printf("switch helper ready %s %d\n", rig.name, rig.index)
	time.Sleep(killHelperLife)
}

// A reconciler with a live session puts each zero route in as the halves of
// its members out of M, both families' rejects and the holds on lo0, and
// reports the switch passing: an unbound lookup of each target ends at a half
// on M and an unbound datagram comes out of M. An unbound send to an overlay address no
// route announces is refused at its hold. A link whose connected network is
// a prefix of the overlay carves it, so no hold goes in there and that link
// carries the prefix's traffic. Another program's route inside a hold reads as
// taken and fails the pass, and its removal ends it. With the session gone past the capture's
// grace no half is left, every unbound send beyond the connected networks is
// refused with ENETUNREACH and the switch reports holding. The stop removes
// the rejects and the holds.
func TestDarwinSwitchPassesThenHolds(t *testing.T) {
	requireNetTest(t)
	killLeavesTheHost(t, slices.Concat(overlayKeys(killOverlay), rejectKeys)...)
	loopback := interfaceIndex(t, Loopback)
	carved, _ := createFeth(t)
	for _, step := range [][]string{
		{"up"},
		{"inet", killCarved[0].String(), "alias"},
		{"inet6", killCarved[1].Addr().String(), "prefixlen", fmt.Sprint(killCarved[1].Bits()), "alias"},
	} {
		if err := ifconfig(carved, step...)(); err != nil {
			t.Fatalf("give %s its connected networks: %v", carved, err)
		}
	}
	waitHoleDAD(t, carved)
	carvedIndex := interfaceIndex(t, carved)
	network := NetworkState{
		IPv4: NetworkFamily{Links: []Link{{Name: carved, Prefixes: killCarved[:1]}}},
		IPv6: NetworkFamily{Links: []Link{{Name: carved, Prefixes: killCarved[1:]}}},
	}
	rig := newKillRig(t, killRigOptions{fallback: FallbackNone, live: 1, network: func() NetworkState { return network }})
	rig.pass(t, "the first pass")
	waitHoleDAD(t, rig.name)
	held, carvedKeys := overlayKeys(killOverlay[:2]), overlayKeys(killOverlay[2:])

	t.Run("passing", func(t *testing.T) {
		killHalvesOn(t, rig.index, true)
		loops := killLoops(t, loopback)
		killLoopsHold(t, loops, rejectKeys, true, "reject")
		killLoopsHold(t, loops, held, true, "hold")
		if got := switchReads(rig.reconcile); got != string(FallbackPassing) {
			t.Errorf("the switch is %s, want passing", got)
		}
		for _, target := range killTargets {
			if got := askRoute(t, target, 0); got != rig.index {
				t.Errorf("an unbound RTM_GET for %s answers interface %d, want M's %d", target, got, rig.index)
			}
			if !arrivesUnbound(t, rig.fd, target) {
				t.Errorf("an unbound datagram to %s did not come out of M", target)
			}
		}
	})

	t.Run("the hold", func(t *testing.T) {
		for _, target := range killUnannounced {
			if got := askRoute(t, target, 0); got != loopback {
				t.Errorf("an unbound RTM_GET for %s answers interface %d, want lo0's %d", target, got, loopback)
			}
			for _, kind := range []string{"UDP", "TCP"} {
				if err := killSend(t, kind, target, killBinding{}); !errors.Is(err, unix.ENETUNREACH) {
					t.Errorf("an unbound %s send to %s answers %v, want ENETUNREACH", kind, target, err)
				}
			}
		}
	})

	t.Run("the carve-out", func(t *testing.T) {
		if stats := rig.reconcile.Stats(); stats.Skipped != 0 {
			t.Errorf("the pass skipped %d routes, want none", stats.Skipped)
		}
		killLoopsHold(t, killLoops(t, loopback), carvedKeys, false, "hold")
		for _, target := range killCarvedTarget {
			if got := askRoute(t, target, 0); got != carvedIndex {
				t.Errorf("an unbound RTM_GET for %s answers interface %d, want %s's %d", target, got, carved, carvedIndex)
			}
			if err := killSend(t, "UDP", target, killBinding{}); err != nil {
				t.Errorf("an unbound datagram to %s answers %v, want it sent", target, err)
			}
		}
	})

	t.Run("the lookup", func(t *testing.T) {
		lookups := rig.reconcile.Stats().Lookups
		if len(lookups) != len(held) || slices.ContainsFunc(lookups, func(l Lookup) bool { return l.Taken }) {
			t.Fatalf("the pass asked %+v, want one lookup of each hold, none taken", lookups)
		}
		other, destroy := destroyableUTUN(t)
		setInterfaceUp(t, other)
		otherIndex := interfaceIndex(t, other)
		for _, address := range killOther {
			if err := (runningKernel{}).Assign(true, other, address); err != nil {
				t.Fatalf("assign %s to %s: %v", address, other, err)
			}
		}
		sock := killSocket(t)
		var taking []netip.Prefix
		for _, lookup := range lookups {
			inside := netip.PrefixFrom(lookup.Address, lookup.Prefix.Bits()+1).Masked()
			if err := killOut(sock, unix.RTM_ADD, otherIndex, inside); err != nil {
				t.Fatalf("add %s out of %s: %v", inside, other, err)
			}
			taking = append(taking, inside)
		}
		if err := rig.reconcile.reconcile(); err == nil {
			t.Fatal("the pass with another program's routes inside the holds reported success, want its taken lookups to fail it")
		}
		for _, lookup := range rig.reconcile.Stats().Lookups {
			if !lookup.Taken || !strings.Contains(lookup.Answer, other) {
				t.Errorf("the lookup of %s inside %s reads %+v, want it taken by %s", lookup.Address, lookup.Prefix, lookup, other)
			}
		}
		for _, inside := range taking {
			if err := killOut(sock, unix.RTM_DELETE, otherIndex, inside); err != nil {
				t.Errorf("delete %s out of %s: %v", inside, other, err)
			}
		}
		rig.pass(t, "the pass after those routes went")
		if lookups := rig.reconcile.Stats().Lookups; len(lookups) != len(held) || slices.ContainsFunc(lookups, func(l Lookup) bool { return l.Taken }) {
			t.Errorf("the pass after another program's routes went asked %+v, want none taken", lookups)
		}
		if err := destroy(); err != nil {
			t.Errorf("destroy %s: %v", other, err)
		}
	})

	t.Run("holding", func(t *testing.T) {
		rig.live.Store(0)
		rig.pass(t, "the pass that finds the session gone")
		rig.later(2 * MinCaptureGrace)
		rig.pass(t, "the pass after the grace")
		killHalvesOn(t, rig.index, false)
		loops := killLoops(t, loopback)
		killLoopsHold(t, loops, rejectKeys, true, "reject")
		killLoopsHold(t, loops, held, true, "hold")
		if got := switchReads(rig.reconcile); got != string(FallbackHolding) {
			t.Errorf("the switch is %s, want holding", got)
		}
		for _, target := range killTargets {
			for _, kind := range []string{"ICMP", "UDP", "TCP"} {
				if err := killSend(t, kind, target, killBinding{}); !errors.Is(err, unix.ENETUNREACH) {
					t.Errorf("an unbound %s send to %s answers %v, want ENETUNREACH", kind, target, err)
				}
			}
		}
	})

	rig.stop(t)
	loops := killLoops(t, loopback)
	killLoopsHold(t, loops, rejectKeys, false, "reject")
	killLoopsHold(t, loops, overlayKeys(killOverlay), false, "hold")
}

// SIGKILL of the helper takes its utun and every route out of it, and leaves
// the rejects and the holds on lo0. Every unbound ICMP, UDP and TCP send to a
// target is then refused with ENETUNREACH, as an unbound send to an overlay
// address no route announces is while the helper lives and after. A socket
// bound to U's address or scoped to U, the interface the host's own default
// of the family leaves by, passes the rejects over, but an IPv4 TCP connect
// bound to U's address, which is refused. The underlay's two sends
// leave by U. A second reconciler with the switch takes the rejects and the
// holds over with no warning, and one under fallback = "uplink" deletes the
// rejects and at its stop the holds.
func TestDarwinSwitchOutlivesACrash(t *testing.T) {
	requireNetTest(t)
	killLeavesTheHost(t, slices.Concat(overlayKeys(killOverlay), rejectKeys)...)
	loopback := interfaceIndex(t, Loopback)
	u4, _, err := lookupDefault(runningKernel{}, 0, netip.IPv4Unspecified())
	if err != nil {
		t.Skipf("this host has no IPv4 default to fall back on: %v", err)
	}
	underlay := []int{u4, hostDefault6(t, 0)}
	sources := []netip.Addr{killSourceOf(t, underlay[0], true), killSourceOf(t, underlay[1], false)}
	for i, source := range sources {
		if !source.IsValid() {
			t.Fatalf("U at %d holds no address of the family of %s", underlay[i], killTargets[i])
		}
	}
	holder, name, index := killStartHelper(t, killHelperPlain)
	held := overlayKeys(killOverlay)
	unannounced := func(state string) {
		t.Helper()
		for i, target := range killUnannounced {
			if err := killSend(t, "UDP", target, killBinding{}); !errors.Is(err, unix.ENETUNREACH) {
				t.Errorf("%s, an unbound datagram to %s answers %v, want ENETUNREACH", state, target, err)
			}
			if err := killSend(t, "UDP", target, killBinding{source: sources[i]}); err != nil {
				t.Errorf("%s, a datagram to %s bound to U's %s answers %v, want it sent", state, target, sources[i], err)
			}
		}
	}
	unannounced("with the helper alive")

	killHelper(t, holder, name, index)
	loops := killLoops(t, loopback)
	killLoopsHold(t, loops, rejectKeys, true, "reject")
	killLoopsHold(t, loops, held, true, "hold")
	for i, target := range killTargets {
		for _, kind := range []string{"ICMP", "UDP", "TCP"} {
			if err := killSend(t, kind, target, killBinding{}); !errors.Is(err, unix.ENETUNREACH) {
				t.Errorf("after the kill, an unbound %s send to %s answers %v, want ENETUNREACH", kind, target, err)
			}
			for _, binding := range []killBinding{{source: sources[i]}, {index: underlay[i]}} {
				err := killSend(t, kind, target, binding)
				refused := target.Is4() && kind == "TCP" && binding.source.IsValid()
				switch {
				case refused && !errors.Is(err, unix.ENETUNREACH):
					t.Errorf("after the kill, a %s send to %s %s answers %v, want ENETUNREACH as measured", kind, target, binding, err)
				case !refused && kind == "TCP" && errors.Is(err, unix.ENETUNREACH), !refused && kind != "TCP" && err != nil:
					t.Errorf("after the kill, a %s send to %s %s answers %v, want it to leave by U", kind, target, binding, err)
				}
			}
		}
	}
	unannounced("after the kill")
	if got := askRoute(t, killEndpoint, u4); got != u4 {
		t.Errorf("RTM_GET for the endpoint %s scoped to U answers interface %d, want %d", killEndpoint, got, u4)
	}
	if err := killPacketInfo(killEndpoint, u4); err != nil {
		t.Errorf("a datagram to the endpoint %s with packet info naming U answers %v, want it sent", killEndpoint, err)
	}
	if err := killSend(t, "UDP", killEndpoint, killBinding{index: u4}); err != nil {
		t.Errorf("a datagram to the endpoint %s scoped to U answers %v, want it sent", killEndpoint, err)
	}

	logs := captureKernelLogs(t)
	second := newKillRig(t, killRigOptions{fallback: FallbackNone})
	second.pass(t, "the takeover's pass")
	if warned := killWarnings(logs.String()); len(warned) > 0 {
		t.Errorf("the takeover warned:\n%s", strings.Join(warned, "\n"))
	}
	if got := switchReads(second.reconcile); got != string(FallbackHolding) {
		t.Errorf("the takeover's switch is %s, want holding", got)
	}
	second.leave()
	loops = killLoops(t, loopback)
	killLoopsHold(t, loops, rejectKeys, true, "reject")
	killLoopsHold(t, loops, held, true, "hold")

	third := newKillRig(t, killRigOptions{fallback: FallbackUplink})
	third.pass(t, "the pass under uplink")
	loops = killLoops(t, loopback)
	killLoopsHold(t, loops, rejectKeys, false, "reject")
	killLoopsHold(t, loops, held, true, "hold")
	third.stop(t)
	killLoopsHold(t, killLoops(t, loopback), held, false, "hold")
}

// At a full-length overlay prefix the mesh announces, M's route goes in as a
// host route beside the hold on lo0, and an unbound send there ends at M's
// route while the helper lives. SIGKILL takes M's route and leaves the hold,
// which then refuses an unbound send there with ENETUNREACH. The helper runs
// under fallback = "uplink", so no reject of the switch's refuses it.
func TestDarwinFullLengthHoldOutlivesACrash(t *testing.T) {
	requireNetTest(t)
	killLeavesTheHost(t, killFull...)
	loopback := interfaceIndex(t, Loopback)
	holder, name, index := killStartHelper(t, killHelperFull)
	killLoopsHold(t, killLoops(t, loopback), killFull, true, "hold")
	for _, full := range killFull {
		target := full.Addr()
		if got := askRoute(t, target, 0); got != index {
			t.Errorf("while the helper lives an unbound RTM_GET for %s answers interface %d, want M's %d", target, got, index)
		}
		if err := killSend(t, "UDP", target, killBinding{}); err != nil {
			t.Errorf("while the helper lives an unbound datagram to %s answers %v, want it sent into M", target, err)
		}
	}

	killHelper(t, holder, name, index)
	killLoopsHold(t, killLoops(t, loopback), killFull, true, "hold")
	for _, full := range killFull {
		for _, kind := range []string{"UDP", "TCP"} {
			if err := killSend(t, kind, full.Addr(), killBinding{}); !errors.Is(err, unix.ENETUNREACH) {
				t.Errorf("after the kill, an unbound %s send to %s answers %v, want ENETUNREACH at the hold", kind, full.Addr(), err)
			}
		}
	}
}

// A reconciler under Run with the mesh routing a full-length prefix of the
// overlay in each family and an IPv6 /128 outside it reads its own host routes
// back, the IPv6 ones marked RTF_LLINFO by XNU, so its passes settle with
// none skipped and none runs after. Once the mesh withdraws them each leaves
// the utun and the hold beneath the overlay's refuses an unbound send again.
func TestDarwinRunReadsItsHostRoutesBack(t *testing.T) {
	requireNetTest(t)
	routed := append(slices.Clone(killFull), prefix("2001:db8:dd::5/128"))
	killLeavesTheHost(t, append(overlayKeys(killOverlay), routed...)...)
	name, _ := createUTUNWithFD(t)
	setInterfaceUp(t, name)
	index := interfaceIndex(t, name)
	mesh := netstack.NewRouteTable()
	table := Table{ID: DefaultTable, Proto: DefaultProtocol, Addresses: killAddresses, Reconcile: schema.Duration(time.Minute)}
	reconciler, err := New(table, Runtime{Interface: name, OwnsDevice: true, Overlay: killFullOverlay}, mesh)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range routed {
		mesh.Set(netip.Prefix{}, key, nil)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- reconciler.Run(ctx) }()
	running := true
	t.Cleanup(func() {
		if running {
			cancel()
			<-done
		}
	})
	select {
	case <-reconciler.FirstPass():
	case <-time.After(killReady):
		t.Fatalf("the reconciler's first pass did not end within %s", killReady)
	}
	passes := []Stats{reconciler.Stats()}
	for deadline := time.Now().Add(2 * killQuiet); time.Now().Before(deadline); time.Sleep(killPoll) {
		if stats := reconciler.Stats(); !stats.At.Equal(passes[len(passes)-1].At) {
			passes = append(passes, stats)
		}
	}
	for i, stats := range passes {
		if stats.Skipped != 0 || stats.Err != "" {
			t.Errorf("pass %d skipped %d routes with err %q, want none", i, stats.Skipped, stats.Err)
		}
	}
	if last := passes[len(passes)-1]; time.Since(last.At) < killQuiet || len(passes) > 3 {
		t.Errorf("%d passes ran in %s from the first, the last at %s, want the passes settled within %s", len(passes), 2*killQuiet, last.At.Format(time.StampMilli), killQuiet)
	}
	for _, key := range routed {
		if !modeHolds(modeRowsOn(t, index), key, false) {
			t.Errorf("M holds no route at %s unscoped", key)
		}
	}

	for _, key := range routed {
		mesh.Remove(netip.Prefix{}, key)
	}
	left := routed
	for deadline := time.Now().Add(killWake); len(left) > 0 && time.Now().Before(deadline); time.Sleep(killPoll) {
		rows := modeRowsOn(t, index)
		left = slices.DeleteFunc(slices.Clone(routed), func(key netip.Prefix) bool { return !modeHolds(rows, key, false) })
	}
	if len(left) > 0 {
		t.Errorf("M still holds %v %s after the mesh withdrew them", left, killWake)
	}
	loopback := interfaceIndex(t, Loopback)
	for _, full := range killFull {
		if got := askRoute(t, full.Addr(), 0); got != loopback {
			t.Errorf("after the withdrawal an unbound RTM_GET for %s answers interface %d, want lo0's %d at the hold", full.Addr(), got, loopback)
		}
	}
	cancel()
	running = false
	if err := <-done; err != nil {
		t.Errorf("the stop: %v", err)
	}
}

// A reconciler under Run on a utun holding a /32 and a /128 of the overlay
// that the mesh originates writes no hold at either, since XNU rewrites a host
// route out of the utun at an address of the utun's, so its passes settle,
// the last adding none and skipping none, and none runs after. The table then
// holds no reject at either address, out of M or on lo0, and a datagram from
// the host to each address arrives. The test hands a packet to either address
// that comes out of M back up through M, as the mesh hands up a packet for an
// address of the node's own, an IPv6 one with the transport checksum lo0's
// offload left unfinished completed, as the mesh completes it.
func TestDarwinRunWritesNoHoldAtItsOwnAddresses(t *testing.T) {
	requireNetTest(t)
	killLeavesTheHost(t, overlayKeys(killOverlay)...)
	name, fd := createUTUNWithFD(t)
	setInterfaceUp(t, name)
	mesh := netstack.NewRouteTable()
	for _, own := range killOwn {
		mesh.Set(netip.Prefix{}, own, netstack.Local)
	}
	table := Table{ID: DefaultTable, Proto: DefaultProtocol, Addresses: prefixes(killOwn...), Reconcile: schema.Duration(time.Minute)}
	reconciler, err := New(table, Runtime{Interface: name, OwnsDevice: true, Overlay: killOverlay}, mesh)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- reconciler.Run(ctx) }()
	running := true
	t.Cleanup(func() {
		if running {
			cancel()
			<-done
		}
	})
	select {
	case <-reconciler.FirstPass():
	case <-time.After(killReady):
		t.Fatalf("the reconciler's first pass did not end within %s", killReady)
	}
	passes := []Stats{reconciler.Stats()}
	for deadline := time.Now().Add(2 * killQuiet); time.Now().Before(deadline); time.Sleep(killPoll) {
		if stats := reconciler.Stats(); !stats.At.Equal(passes[len(passes)-1].At) {
			passes = append(passes, stats)
		}
	}
	for i, stats := range passes {
		if stats.Skipped != 0 || stats.Err != "" {
			t.Errorf("pass %d skipped %d routes with err %q, want none", i, stats.Skipped, stats.Err)
		}
	}
	// the route monitor wakes on the first pass's own writes, so a second pass
	// follows it, and the last pass read below is that one or a later one
	if len(passes) < 2 {
		t.Fatalf("one pass ran in %s from the first, want a second woken by the first pass's own writes", 2*killQuiet)
	}
	last := passes[len(passes)-1]
	if time.Since(last.At) < killQuiet || len(passes) > 3 {
		t.Errorf("%d passes ran in %s from the first, the last at %s, want the passes settled within %s", len(passes), 2*killQuiet, last.At.Format(time.StampMilli), killQuiet)
	}
	if last.Added != 0 || last.Skipped != 0 {
		t.Errorf("the last pass added %d routes and skipped %d, want none", last.Added, last.Skipped)
	}
	for _, rm := range dumpedRoutes(t) {
		if destination, ok := dumpedPrefix(rm); ok && slices.Contains(killOwn, destination) && rm.Flags&unix.RTF_REJECT != 0 {
			t.Errorf("the table holds a reject at %s on interface %d with flags %#x", destination, rm.Index, rm.Flags)
		}
	}
	waitHoleDAD(t, name)
	for _, own := range killOwn {
		if err := killOwnArrives(t, fd, own.Addr()); err != nil {
			t.Errorf("a datagram from the host to %s, its own %s address: %v", own.Addr(), familyOf(own.Addr()), err)
		}
	}
	cancel()
	running = false
	if err := <-done; err != nil {
		t.Errorf("the stop: %v", err)
	}
}

// killOwnArrives sends one datagram from an unbound socket to a socket bound
// to address, an address of the utun at fd, while it writes each packet to
// address that comes out of the utun back into it. It is the error the
// connect, the send or the read met.
func killOwnArrives(t *testing.T, fd int, address netip.Addr) error {
	t.Helper()
	network := "udp6"
	if address.Is4() {
		network = "udp4"
	}
	server, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(netip.AddrPortFrom(address, 0)))
	if err != nil {
		t.Fatalf("listen on %s: %v", address, err)
	}
	defer server.Close()
	client, err := net.DialUDP(network, nil, server.LocalAddr().(*net.UDPAddr))
	if err != nil {
		return err
	}
	defer client.Close()
	drainTUN(fd)
	stop := make(chan struct{})
	reflected := make(chan struct{})
	go func() {
		defer close(reflected)
		killReflect(fd, address, stop)
	}()
	defer func() {
		close(stop)
		<-reflected
	}()
	sent := []byte("own address")
	if _, err := client.Write(sent); err != nil {
		return err
	}
	if err := server.SetReadDeadline(time.Now().Add(killWake)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := server.Read(buf)
	if err != nil {
		return err
	}
	if string(buf[:n]) != string(sent) {
		return fmt.Errorf("the socket read %q, want %q", buf[:n], sent)
	}
	return nil
}

// killReflect writes each packet to address that comes out of the utun at fd
// back into it, its four byte address family kept and an IPv6 transport
// checksum completed as the mesh completes it (completeOwnChecksum), until
// stop closes
func killReflect(fd int, address netip.Addr, stop <-chan struct{}) {
	buf := make([]byte, 2048)
	for {
		select {
		case <-stop:
			return
		default:
		}
		n, err := unix.Read(fd, buf)
		if err != nil || n <= 4 {
			time.Sleep(killPoll)
			continue
		}
		if killDestination(buf[4:n]) == address {
			completeOwnChecksum(buf[4:n])
			_, _ = unix.Write(fd, buf[:n])
		}
	}
}

// killDestination is the destination of one IP packet, invalid where the
// packet is too short to name one
func killDestination(packet []byte) netip.Addr {
	switch {
	case len(packet) >= 20 && packet[0]>>4 == 4:
		return netip.AddrFrom4([4]byte(packet[16:20]))
	case len(packet) >= 40 && packet[0]>>4 == 6:
		return netip.AddrFrom16([16]byte(packet[24:40]))
	}
	return netip.Addr{}
}

// A running reconciler holding the switch wakes on another writer's delete of
// a reject or a hold on lo0 and writes each again within one wake, long before
// the periodic pass a minute out. No exit is live, so no capture's grace wakes
// a pass either. Its stop removes the rejects and the holds.
func TestDarwinSwitchWritesADeletedRejectAgainAtOnce(t *testing.T) {
	requireNetTest(t)
	killLeavesTheHost(t, slices.Concat(overlayKeys(killOverlay), rejectKeys)...)
	loopback := interfaceIndex(t, Loopback)
	rig := newKillRig(t, killRigOptions{fallback: FallbackNone})
	rig.stopped = true
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rig.reconcile.Run(ctx) }()
	running := true
	t.Cleanup(func() {
		if running {
			cancel()
			<-done
		}
	})
	select {
	case <-rig.reconcile.FirstPass():
	case <-time.After(killReady):
		t.Fatalf("the reconciler's first pass did not end within %s", killReady)
	}
	time.Sleep(killQuiet)
	if got := switchReads(rig.reconcile); got != string(FallbackHolding) {
		t.Fatalf("the switch is %s, want holding", got)
	}
	loops := killLoops(t, loopback)
	killLoopsHold(t, loops, rejectKeys, true, "reject")
	killLoopsHold(t, loops, overlayKeys(killOverlay), true, "hold")

	deleted := []netip.Prefix{prefix("128.0.0.0/1"), prefix("8000::/1"), overlayKeys(killOverlay)[0]}
	for _, key := range deleted {
		if !loops[key] {
			t.Fatalf("lo0 holds no reject or hold at %s, and a delete by its key would take whatever route holds it", key)
		}
	}
	sock := killSocket(t)
	began := time.Now()
	for _, key := range deleted {
		message, err := loopMessage(unix.RTM_DELETE, key)
		if err == nil {
			err = sock.WriteRoute(message)
		}
		if err != nil {
			t.Fatalf("delete the route at %s: %v", key, err)
		}
	}
	back := false
	for deadline := began.Add(killWake); !back && time.Now().Before(deadline); time.Sleep(killPoll) {
		loops := killLoops(t, loopback)
		back = !slices.ContainsFunc(deleted, func(key netip.Prefix) bool { _, ok := loops[key]; return !ok })
	}
	if !back {
		t.Errorf("the routes at %v another writer deleted on lo0 were not written again within %s", deleted, killWake)
	}

	cancel()
	running = false
	if err := <-done; err != nil {
		t.Errorf("the stop: %v", err)
	}
	loops = killLoops(t, loopback)
	killLoopsHold(t, loops, rejectKeys, false, "reject")
	killLoopsHold(t, loops, overlayKeys(killOverlay), false, "hold")
}

// A reload into fallback = "none" with a session live, from "uplink" and then
// from mode off, makes no write, a reject's among them, while the table in
// force asks for the switch and an unbound lookup of an address under a key of
// the switch's ends past M and lo0: from "uplink" each member's halves go in
// before the member leaves and the reject takes its key after it, and from
// mode off the rejects go in, read back, before the table takes effect. A
// reload from mode off whose reject at a key fails once, or meets a loopback
// route of another shape at a key, is not taken, mode off staying in force and
// its pass deleting the rejects that went in, until the next try once the
// write answers or the route leaves. Each reload's pass ends passing, with the
// halves on M and a reject at each key.
func TestDarwinReloadToNoneLeavesNoLookupToTheUplink(t *testing.T) {
	requireNetTest(t)
	killLeavesTheHost(t, slices.Concat(overlayKeys(killOverlay), rejectKeys)...)
	loopback := interfaceIndex(t, Loopback)
	rig := newKillRig(t, killRigOptions{fallback: FallbackUplink, live: 1})
	rig.pass(t, "the pass under uplink")
	var targets []netip.Addr
	for _, key := range rejectKeys {
		for _, half := range halves(key) {
			targets = append(targets, half.Addr())
		}
	}
	for _, target := range targets {
		if got := askRoute(t, target, 0); got != rig.index {
			t.Skipf("under uplink an unbound lookup of %s answers interface %d, not M's member at %d, so the host routes it apart", target, got, rig.index)
		}
	}
	plat := rig.reconcile.plat.(*routePlatform)
	table := rig.reconcile.Table()
	reload := func(mode *ExitMode, step string) {
		t.Helper()
		if err := rig.reconcile.SetTable(table.WithMode(mode), killOverlay, nil); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		if !rig.reconcile.adopt() {
			t.Fatalf("%s was not taken", step)
		}
	}
	sock := killSocket(t)
	turn := func(step string, fail, taken netip.Prefix) {
		t.Helper()
		watch := &killWatch{rtSocket: plat.sock, t: t, targets: targets, mesh: rig.index, loopback: loopback, strict: strictInForce(rig.reconcile), fail: fail}
		plat.sock = watch
		defer func() { plat.sock = watch.rtSocket }()
		if taken.IsValid() {
			if err := killOut(sock, unix.RTM_ADD, loopback, taken); err != nil {
				t.Fatalf("%s: add a loopback route at %s: %v", step, taken, err)
			}
			t.Cleanup(func() {
				if err := killOut(sock, unix.RTM_DELETE, loopback, taken); err != nil && !gone(err) {
					t.Errorf("the loopback route at %s was left behind: %v", taken, err)
				}
			})
		}
		if err := rig.reconcile.SetTable(table.WithMode(&ExitMode{Fallback: FallbackNone}), killOverlay, nil); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		if fail.IsValid() || taken.IsValid() {
			if rig.reconcile.adopt() {
				t.Fatalf("%s was taken though a reject could not stand", step)
			}
			if mode := rig.reconcile.Table().Mode(); mode != nil {
				t.Errorf("%s left the table in force at mode %+v, want mode off", step, *mode)
			}
			rig.pass(t, step+", its pass in mode off")
			if taken.IsValid() {
				if err := killOut(sock, unix.RTM_DELETE, loopback, taken); err != nil {
					t.Fatalf("%s: delete the loopback route at %s: %v", step, taken, err)
				}
			}
			killLoopsHold(t, killLoops(t, loopback), rejectKeys, false, "reject")
		}
		if !rig.reconcile.adopt() {
			t.Fatalf("%s was not taken", step)
		}
		rig.pass(t, step)
		if len(watch.bare) > 0 {
			t.Errorf("%s wrote a route while a lookup ended past M and lo0 at %d steps, the first %s", step, len(watch.bare), watch.bare[0])
		}
		if got := switchReads(rig.reconcile); got != string(FallbackPassing) {
			t.Errorf("%s leaves the switch %s, want passing", step, got)
		}
		killHalvesOn(t, rig.index, true)
		killLoopsHold(t, killLoops(t, loopback), rejectKeys, true, "reject")
	}
	turn("the reload from uplink", netip.Prefix{}, netip.Prefix{})
	reload(nil, "the reload into mode off")
	rig.pass(t, "the pass in mode off")
	killLoopsHold(t, killLoops(t, loopback), rejectKeys, false, "reject")
	turn("the reload from mode off", netip.Prefix{}, netip.Prefix{})
	reload(nil, "the second reload into mode off")
	rig.pass(t, "the second pass in mode off")
	turn("the reload from mode off whose first reject fails once", rejectKeys[0], netip.Prefix{})
	reload(nil, "the third reload into mode off")
	rig.pass(t, "the third pass in mode off")
	turn("the reload from mode off while a loopback route holds a key", netip.Prefix{}, rejectKeys[1])
	rig.stop(t)
}

// killWatch is the platform's routing socket asking, around each write while
// strict says the table in force asks for the switch, where an unbound lookup
// of each of targets ends, and recording each write before or after which one
// ends past M and lo0. The first add of a reject at fail, where valid, answers
// ENOBUFS and writes nothing.
type killWatch struct {
	rtSocket
	t        *testing.T
	targets  []netip.Addr
	mesh     int
	loopback int
	strict   func() bool
	fail     netip.Prefix
	bare     []string
}

func (w *killWatch) WriteRoute(message *route.RouteMessage) error {
	write := fmt.Sprintf("the write of type %d", message.Type)
	destination, ok := dumpedPrefix(message)
	if ok {
		write += " at " + destination.String()
	}
	if ok && destination == w.fail && message.Type == unix.RTM_ADD && message.Flags&unix.RTF_REJECT != 0 {
		w.fail = netip.Prefix{}
		return unix.ENOBUFS
	}
	w.look("before " + write)
	err := w.rtSocket.WriteRoute(message)
	w.look("after " + write)
	return err
}

// look records when with the first of targets whose unbound lookup ends past
// M and lo0, while the table in force asks for the switch
func (w *killWatch) look(when string) {
	if !w.strict() {
		return
	}
	for _, target := range w.targets {
		if got := askRoute(w.t, target, 0); got != w.mesh && got != w.loopback {
			w.bare = append(w.bare, fmt.Sprintf("%s an unbound lookup of %s answers interface %d", when, target, got))
			return
		}
	}
}

// The start with no reconciler deletes the rejects and the holds a reconciler
// that ended without its stop left on lo0.
func TestDarwinStartWithNoReconcilerDeletesWhatACrashLeft(t *testing.T) {
	requireNetTest(t)
	killLeavesTheHost(t, slices.Concat(overlayKeys(killOverlay), rejectKeys)...)
	loopback := interfaceIndex(t, Loopback)
	rig := newKillRig(t, killRigOptions{fallback: FallbackNone, live: 1})
	rig.pass(t, "the pass")
	rig.leave()
	loops := killLoops(t, loopback)
	killLoopsHold(t, loops, rejectKeys, true, "reject")
	killLoopsHold(t, loops, overlayKeys(killOverlay), true, "hold")
	DeleteFallback(killOverlay)
	loops = killLoops(t, loopback)
	killLoopsHold(t, loops, rejectKeys, false, "reject")
	killLoopsHold(t, loops, overlayKeys(killOverlay), false, "hold")
}

// U2, a second test utun, holds a route at one half of a member of each
// family, a host route longer than /0, and the mesh announces a route at the
// same key, which row L6 scopes beneath it. Under the switch the member goes
// in as its other half alone, the half at the mesh's key withheld, and with
// the switch off as the member whole beside the mesh's scoped route. No pass
// skips a route.
func TestDarwinSwitchWithholdsAHalfBeneathAHostRoute(t *testing.T) {
	requireNetTest(t)
	members := []netip.Prefix{prefix("128.0.0.0/1"), prefix("8000::/1")}
	killLeavesTheHost(t, append(slices.Concat(overlayKeys(killOverlay), rejectKeys), halves(members[0])[0], halves(members[1])[0])...)
	loopback := interfaceIndex(t, Loopback)
	u2Name, _ := createUTUNWithFD(t)
	setInterfaceUp(t, u2Name)
	u2 := interfaceIndex(t, u2Name)
	for _, address := range killOther {
		if err := (runningKernel{}).Assign(true, u2Name, address); err != nil {
			t.Fatalf("assign %s to %s: %v", address, u2Name, err)
		}
	}
	waitHoleDAD(t, u2Name)
	sock := killSocket(t)
	for _, member := range members {
		host := halves(member)[0]
		if err := killOut(sock, unix.RTM_ADD, u2, host); err != nil {
			t.Fatalf("add %s out of U2: %v", host, err)
		}
		t.Cleanup(func() {
			if err := killOut(sock, unix.RTM_DELETE, u2, host); err != nil && !gone(err) {
				t.Errorf("the route %s out of U2 was left behind: %v", host, err)
			}
		})
	}
	rig := newKillRig(t, killRigOptions{fallback: FallbackNone, live: 1, selection: true})
	for _, member := range members {
		rig.table.Set(netip.Prefix{}, halves(member)[0], nil)
	}
	for _, switched := range []bool{true, false} {
		if !switched {
			if err := rig.reconcile.SetTable(rig.reconcile.Table().WithMode(&ExitMode{Fallback: FallbackUplink}), killOverlay, nil); err != nil {
				t.Fatal(err)
			}
			if !rig.reconcile.adopt() {
				t.Fatal("the reload to uplink was not taken")
			}
		}
		for pass := range 2 {
			rig.pass(t, fmt.Sprintf("pass %d with the switch asked for %v", pass, switched))
			if stats := rig.reconcile.Stats(); stats.Skipped != 0 {
				t.Errorf("pass %d with the switch asked for %v skipped %d routes, want none", pass, switched, stats.Skipped)
			}
		}
		routes, err := rig.reconcile.plat.Routes()
		if err != nil {
			t.Fatal(err)
		}
		at := func(key netip.Prefix) []Route {
			return slices.DeleteFunc(slices.Clone(routes), func(r Route) bool { return r.Destination != key })
		}
		loops := killLoops(t, loopback)
		for _, member := range members {
			split := halves(member)
			if got := at(split[0]); len(got) != 1 || got[0].Cover || !got[0].Scoped {
				t.Errorf("with the switch asked for %v M holds %v at %s, want the mesh's route scoped alone", switched, got, split[0])
			}
			whole, other := at(member), at(split[1])
			if switched && (len(whole) != 0 || len(other) != 1 || !other[0].Cover || other[0].Scoped) {
				t.Errorf("under the switch M holds %v at %s and %v at %s, want nothing and the other half unscoped", whole, member, other, split[1])
			}
			if !switched && (len(whole) != 1 || !whole[0].Cover || whole[0].Scoped || len(other) != 0) {
				t.Errorf("with the switch off M holds %v at %s and %v at %s, want the member unscoped and nothing", whole, member, other, split[1])
			}
			if _, ok := loops[member]; ok != switched {
				t.Errorf("with the switch asked for %v lo0 holds a reject at %s %v", switched, member, ok)
			}
		}
	}
	rig.stop(t)
}

// A socket toward a nameserver's port 53, dialed with underlay.Bound over the
// real selection as its Control, the daemon's prepare for an endpoint query
// outside the overlay, leaves by U, the interface the host's own default of the
// family leaves by, to a nameserver under each family's cover and under the
// NAT64 member: while the switch passes, while it holds, and after SIGKILL of
// the helper holding it. Each datagram is sent and no TCP connect is refused
// with ENETUNREACH, the socket's option names U, and RTM_GET scoped to U
// answers U. An unbound send to the same nameserver ends at M while the switch
// passes, and is refused with ENETUNREACH while it holds and after the kill. A
// nameserver only a second test utun routes, as another program's tun routes
// its own resolver, takes that utun in each state.
func TestDarwinBoundNameserverSocketLeavesByTheSelectedInterface(t *testing.T) {
	requireNetTest(t)
	killLeavesTheHost(t, slices.Concat(killOtherNameservers, rejectKeys)...)
	u4, _, err := lookupDefault(runningKernel{}, 0, netip.IPv4Unspecified())
	if err != nil {
		t.Skipf("this host has no IPv4 default to fall back on: %v", err)
	}
	u6 := hostDefault6(t, 0)
	other, destroy := destroyableUTUN(t)
	t.Cleanup(func() { _ = destroy() })
	setInterfaceUp(t, other)
	otherIndex := interfaceIndex(t, other)
	for _, address := range killOther {
		if err := (runningKernel{}).Assign(true, other, address); err != nil {
			t.Fatalf("assign %s to %s: %v", address, other, err)
		}
	}
	waitHoleDAD(t, other)
	sock := killSocket(t)
	for _, nameserver := range killOtherNameservers {
		if err := killOut(sock, unix.RTM_ADD, otherIndex, nameserver); err != nil {
			t.Fatalf("add %s out of %s: %v", nameserver, other, err)
		}
	}
	// bound checks each query of the state leaves by the interface the selection answers, and reports nothing about unbound sends
	bound := func(t *testing.T, selection *Selection) {
		t.Helper()
		if err := selection.read(); err != nil {
			t.Fatal(err)
		}
		prepare := underlay.Bound(selection.Interface)
		want := map[netip.Addr]int{}
		for _, nameserver := range killNameservers {
			want[nameserver] = u6
			if nameserver.Is4() {
				want[nameserver] = u4
			}
		}
		for _, nameserver := range killOtherNameservers {
			want[nameserver.Addr()] = otherIndex
		}
		for nameserver, index := range want {
			if got := askRoute(t, nameserver, index); got != index {
				t.Errorf("RTM_GET for %s scoped to %d answers interface %d", nameserver, index, got)
			}
			for _, kind := range []string{"udp", "tcp"} {
				scope, err := killQuery(t, kind, nameserver, prepare)
				if scope != index {
					t.Errorf("the %s query to %s is scoped to %d, want %d", kind, nameserver, scope, index)
				}
				if (kind == "udp" && err != nil) || errors.Is(err, unix.ENETUNREACH) {
					t.Errorf("the %s query to %s scoped to %d answers %v, want it to leave", kind, nameserver, index, err)
				}
			}
		}
	}
	refused := func(t *testing.T) {
		t.Helper()
		for _, nameserver := range killNameservers {
			for _, kind := range []string{"UDP", "TCP"} {
				if err := killSend(t, kind, nameserver, killBinding{}); !errors.Is(err, unix.ENETUNREACH) {
					t.Errorf("an unbound %s send to %s answers %v, want ENETUNREACH", kind, nameserver, err)
				}
			}
		}
	}

	rig := newKillRig(t, killRigOptions{fallback: FallbackNone, live: 1, selection: true})
	rig.pass(t, "the first pass")
	waitHoleDAD(t, rig.name)
	t.Run("passing", func(t *testing.T) {
		if got := switchReads(rig.reconcile); got != string(FallbackPassing) {
			t.Fatalf("the switch is %s, want passing", got)
		}
		bound(t, rig.selection)
		for _, nameserver := range killNameservers {
			if got := askRoute(t, nameserver, 0); got != rig.index {
				t.Errorf("an unbound RTM_GET for %s answers interface %d, want M's %d", nameserver, got, rig.index)
			}
			if !arrivesUnbound(t, rig.fd, nameserver) {
				t.Errorf("an unbound datagram to %s did not come out of M", nameserver)
			}
		}
	})
	t.Run("holding", func(t *testing.T) {
		rig.live.Store(0)
		rig.pass(t, "the pass that finds the session gone")
		rig.later(2 * MinCaptureGrace)
		rig.pass(t, "the pass after the grace")
		if got := switchReads(rig.reconcile); got != string(FallbackHolding) {
			t.Fatalf("the switch is %s, want holding", got)
		}
		bound(t, rig.selection)
		refused(t)
	})
	rig.stop(t)

	t.Run("after the crash", func(t *testing.T) {
		holder, name, index := killStartHelper(t, killHelperPlain)
		killHelper(t, holder, name, index)
		killLoopsHold(t, killLoops(t, interfaceIndex(t, Loopback)), rejectKeys, true, "reject")
		bound(t, openTestSelection(t, nil, ""))
		refused(t)
	})
}

// killQuery dials one query of kind, udp or tcp, to nameserver's port 53 as
// the resolver dials a query to a nameserver outside the overlay, with prepare
// in the dialer's Control, and sends one datagram where kind is udp. It is the
// interface the socket's IP_BOUND_IF or IPV6_BOUND_IF names once prepare ran,
// and the error the dial or the send met, nil where a TCP connect had no
// answer within killConnectWait.
func killQuery(t *testing.T, kind string, nameserver netip.Addr, prepare underlay.Prepare) (int, error) {
	t.Helper()
	to := netip.AddrPortFrom(nameserver, 53)
	level, option := unix.IPPROTO_IP, unix.IP_BOUND_IF
	if nameserver.Is6() {
		level, option = unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF
	}
	scope := 0
	dialer := net.Dialer{Timeout: killConnectWait, Control: func(network, _ string, raw syscall.RawConn) error {
		if err := prepare(network, to, raw); err != nil {
			return err
		}
		var readErr error
		if err := raw.Control(func(fd uintptr) { scope, readErr = unix.GetsockoptInt(int(fd), level, option) }); err != nil {
			return err
		}
		return readErr
	}}
	conn, err := dialer.Dial(kind, to.String())
	var timeout net.Error
	if kind == "tcp" && errors.As(err, &timeout) && timeout.Timeout() {
		return scope, nil
	}
	if err != nil {
		return scope, err
	}
	defer conn.Close()
	if kind == "udp" {
		_, err = conn.Write([]byte("query"))
	}
	return scope, err
}

// killLeavesTheHost skips where lo0 holds a reject the sweep would delete
// (loopbackRejects) or where the host routes one of keys unscoped, the keys at
// which the test puts a route of its own and reads it (routedElsewhere). It
// reads the host's table and defaults, and once every later cleanup of the
// test has run deletes any reject on lo0 at the switch's keys, the overlay's
// or killOwn's that an arm left, scoped or not, and then waits for the table
// and the defaults to be as they were, but for ARP, NDP and cloned rows and
// the rows killMade leaves out
func killLeavesTheHost(t *testing.T, keys ...netip.Prefix) {
	t.Helper()
	if rows := loopbackRejects(t); len(rows) > 0 {
		t.Skipf("lo0 holds a reject at %s already, which this test would delete", rows[0])
	}
	dump := dumpRoutes(t)
	for _, key := range keys {
		if index, ok := routedElsewhere(dump, key, 0); ok {
			t.Skipf("the host routes %s unscoped out of interface %d, a key at which this test puts a route of its own, so the test cannot be measured here", key, index)
		}
	}
	loopback := interfaceIndex(t, Loopback)
	defaults := defaultRoutesOnHost(t)
	links := map[int]bool{}
	interfaces, err := refetched(net.Interfaces)
	if err != nil {
		t.Fatal(err)
	}
	for _, link := range interfaces {
		links[link.Index] = true
	}
	table := killMade(t, hostRows(t), links)
	t.Cleanup(func() {
		var gone, added []string
		same := false
		for deadline := time.Now().Add(killGone); ; time.Sleep(killPoll) {
			same = sameDefaults(defaults, defaultRoutesOnHost(t))
			gone, added = rowsDiff(table, killMade(t, hostRows(t), links))
			if same && len(gone) == 0 && len(added) == 0 || time.Now().After(deadline) {
				break
			}
		}
		if !same {
			t.Error("the host's default routes changed over the test")
		}
		if len(gone) > 0 || len(added) > 0 {
			t.Errorf("the host's table differs from the one before the test\ngone:  %q\nadded: %q", gone, added)
		}
	})
	t.Cleanup(func() { killSweep(t, loopback) })
}

// killMade is the rows of hostRows a test could have made: a row a program
// wrote through a routing socket, which carries RTF_STATIC as every route the
// platform and this file write does, or a row out of an interface not among
// links, the host's at the test's start. A route the kernel adds on a link the
// host had, as one an RA or DHCP brings while the test runs, is neither.
func killMade(t *testing.T, rows []string, links map[int]bool) []string {
	t.Helper()
	return slices.DeleteFunc(slices.Clone(rows), func(row string) bool {
		_, tail, _ := strings.Cut(row, " on index ")
		var index int
		var flags uint
		if _, err := fmt.Sscanf(tail, "%d flags %v", &index, &flags); err != nil {
			t.Fatalf("read the interface and flags of the row %q: %v", row, err)
		}
		return links[index] && flags&unix.RTF_STATIC == 0
	})
}

// killSweep deletes each reject on lo0 at a key of the switch's or the
// overlay's or at an address of killOwn, the scoped ones by their scope, since
// RTM_DELETE finds a scoped route only under its interface
func killSweep(t *testing.T, loopback int) {
	t.Helper()
	sock, err := routeSocket(runningKernel{})
	if err != nil {
		t.Errorf("open a routing socket to delete what an arm left: %v", err)
		return
	}
	defer sock.Close()
	for _, rm := range dumpedRoutes(t) {
		destination, own, ok := killSwept(rm, loopback)
		if !ok {
			continue
		}
		var message *route.RouteMessage
		var err error
		if own {
			message = killOwnDelete(rm, destination)
		} else if message, err = loopMessage(unix.RTM_DELETE, destination); err == nil && rm.Flags&unix.RTF_IFSCOPE != 0 {
			message.Flags, message.Index = message.Flags|unix.RTF_IFSCOPE, loopback
		}
		if err == nil {
			err = sock.WriteRoute(message)
		}
		if err != nil && !gone(err) {
			t.Errorf("delete the reject at %s an arm left: %v", destination, err)
		}
	}
}

// killSwept reports a dumped route killSweep deletes, a reject on lo0 at a key
// of the switch's or the overlay's or at an address of killOwn, with its key
// and whether that is one of killOwn's
func killSwept(rm *route.RouteMessage, loopback int) (netip.Prefix, bool, bool) {
	destination, ok := dumpedPrefix(rm)
	own := slices.Contains(killOwn, destination)
	keys := slices.Concat(rejectKeys, overlayKeys(killFullOverlay))
	return destination, own, ok && rm.Index == loopback && rm.Flags&unix.RTF_REJECT != 0 && (own || slices.Contains(keys, destination))
}

// loopbackRejects is each reject on lo0 killSweep would delete, or at one of
// keys, as its key and scope. Read before a test writes one, such a reject is
// another instance's. A reconciler's first pass deletes one at the switch's
// keys whoever wrote it (applyFallback), and a reconciler takes one at a key of
// its overlay for its own hold and withdraws it (heldApart), so a rig passes
// its overlay's keys.
func loopbackRejects(t *testing.T, keys ...netip.Prefix) []string {
	t.Helper()
	loopback := interfaceIndex(t, Loopback)
	var rows []string
	for _, rm := range dumpedRoutes(t) {
		destination, _, swept := killSwept(rm, loopback)
		if swept || rm.Index == loopback && rm.Flags&unix.RTF_REJECT != 0 && slices.Contains(keys, destination) {
			row := destination.String()
			if rm.Flags&unix.RTF_IFSCOPE != 0 {
				row += " scoped"
			}
			rows = append(rows, row)
		}
	}
	slices.Sort(rows)
	return rows
}

// keepLoopbackRejects fails the test where a reject loopbackRejects reads at
// its start is gone at its end. Registered before the test writes anything,
// so it reads the end after every other cleanup.
func keepLoopbackRejects(t *testing.T, keys ...netip.Prefix) {
	t.Helper()
	before := loopbackRejects(t, keys...)
	t.Cleanup(func() {
		if gone, _ := rowsDiff(before, loopbackRejects(t, keys...)); len(gone) > 0 {
			t.Errorf("lo0 held rejects at %q at the test's start and does not at its end", gone)
		}
	})
}

// killOwnDelete is the RTM_DELETE of a reject at an address of a utun's that
// XNU moved onto lo0 from the utun, which keeps the platform's shape of a hold
// out of the utun: a host route whose gateway is the utun's link, and scoped
// to the utun where the dump reports it scoped. The move changes the route's
// interface and leaves its gateway's index and its key's scope as they were
// (nd6.c:2969-3020), so the utun's index is read from the gateway.
func killOwnDelete(rm *route.RouteMessage, destination netip.Prefix) *route.RouteMessage {
	link := &route.LinkAddr{}
	if len(rm.Addrs) > unix.RTAX_GATEWAY {
		if gateway, ok := rm.Addrs[unix.RTAX_GATEWAY].(*route.LinkAddr); ok {
			link = &route.LinkAddr{Index: gateway.Index}
		}
	}
	addrs := make([]route.Addr, unix.RTAX_MAX)
	addrs[unix.RTAX_DST] = routeAddr(destination.Addr())
	addrs[unix.RTAX_GATEWAY] = link
	return &route.RouteMessage{Type: unix.RTM_DELETE, Flags: unix.RTF_UP | unix.RTF_STATIC | unix.RTF_HOST | rm.Flags&unix.RTF_IFSCOPE, Index: link.Index, Addrs: addrs}
}

// killLoops is each key lo0 holds a route of the rejects' shape at
func killLoops(t *testing.T, loopback int) map[netip.Prefix]bool {
	t.Helper()
	loops, err := loopRows(runningKernel{}, loopback)
	if err != nil {
		t.Fatal(err)
	}
	return loops
}

// killLoopsHold checks that loops holds a route at each of keys, or at none
func killLoopsHold(t *testing.T, loops map[netip.Prefix]bool, keys []netip.Prefix, want bool, what string) {
	t.Helper()
	for _, key := range keys {
		if _, ok := loops[key]; ok != want {
			t.Errorf("lo0 holds a %s at %s %v, want %v", what, key, ok, want)
		}
	}
}

// killHalvesOn checks that the interface at index holds both halves of every
// member of the cover unscoped and no member whole, or no half at all
func killHalvesOn(t *testing.T, index int, want bool) {
	t.Helper()
	rows := modeRowsOn(t, index)
	for _, member := range rejectKeys {
		if modeHolds(rows, member, false) {
			t.Errorf("M holds the member %s whole beside its reject", member)
		}
		for _, half := range halves(member) {
			if got := modeHolds(rows, half, false); got != want {
				t.Errorf("M holds the half %s unscoped %v, want %v", half, got, want)
			}
		}
	}
}

// killWarnings is each record at WARN among the JSON records of logs
func killWarnings(logs string) []string {
	var out []string
	for line := range strings.Lines(logs) {
		if strings.Contains(line, `"level":"WARN"`) {
			out = append(out, strings.TrimSpace(line))
		}
	}
	return out
}

// killStartHelper runs the test binary again as the crash helper of mode,
// killHelperEnv's value, and waits for its reconciler's first pass, killing it
// when the test ends
func killStartHelper(t *testing.T, mode string) (*exec.Cmd, string, int) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("find the test binary: %v", err)
	}
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	helper := exec.Command(self, "-test.run=^TestDarwinSwitchCrashHelper$", "-test.count=1")
	helper.Env = append(os.Environ(), killHelperEnv+"="+mode)
	helper.Stdout, helper.Stderr = write, write
	if err := helper.Start(); err != nil {
		_ = read.Close()
		_ = write.Close()
		t.Fatalf("start the helper: %v", err)
	}
	_ = write.Close()
	t.Cleanup(func() {
		_ = helper.Process.Kill()
		_ = helper.Wait()
		_ = read.Close()
	})
	lines := make(chan string, 64)
	go func() {
		defer close(lines)
		scanner := bufio.NewScanner(read)
		for scanner.Scan() {
			lines <- scanner.Text()
		}
	}()
	var said []string
	deadline := time.After(killReady)
	for {
		select {
		case line, ok := <-lines:
			if !ok {
				t.Fatalf("the helper exited before it held the switch: %q", said)
			}
			said = append(said, line)
			var name string
			var index int
			if _, err := fmt.Sscanf(line, "switch helper ready %s %d", &name, &index); err == nil {
				return helper, name, index
			}
		case <-deadline:
			t.Fatalf("the helper did not hold the switch within %s: %q", killReady, said)
		}
	}
}

// killHelper kills the helper with SIGKILL and waits for its utun and every
// route out of it to go
func killHelper(t *testing.T, helper *exec.Cmd, name string, index int) {
	t.Helper()
	if err := helper.Process.Kill(); err != nil {
		t.Fatalf("kill the helper: %v", err)
	}
	_ = helper.Wait()
	for deadline := time.Now().Add(killGone); ; time.Sleep(killPoll) {
		if _, err := net.InterfaceByIndex(index); err != nil && len(modeRowsOn(t, index)) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s or its routes outlived the helper by %s", name, killGone)
		}
	}
}

func killSocket(t *testing.T) rtSocket {
	t.Helper()
	sock, err := routeSocket(runningKernel{})
	if err != nil {
		t.Fatalf("open a routing socket: %v", err)
	}
	t.Cleanup(func() { _ = sock.Close() })
	return sock
}

// killOut writes one unscoped route out of the interface at index, as another
// program's route there
func killOut(sock rtSocket, kind, index int, destination netip.Prefix) error {
	mask, ok := prefixMask(destination)
	if !ok {
		return fmt.Errorf("%s has no netmask", destination)
	}
	addrs := make([]route.Addr, unix.RTAX_MAX)
	addrs[unix.RTAX_DST] = routeAddr(destination.Addr())
	addrs[unix.RTAX_GATEWAY] = &route.LinkAddr{Index: index}
	addrs[unix.RTAX_NETMASK] = routeAddr(mask)
	return sock.WriteRoute(&route.RouteMessage{Type: kind, Flags: unix.RTF_UP | unix.RTF_STATIC, Index: index, Addrs: addrs})
}

// killSourceOf is an address of the family on the interface at index that is
// not link-local, invalid where it holds none
func killSourceOf(t *testing.T, index int, is4 bool) netip.Addr {
	t.Helper()
	for _, address := range addressesOf(t, index) {
		if address.Is4() == is4 && !address.IsLinkLocalUnicast() {
			return address
		}
	}
	return netip.Addr{}
}

// killBinding ties a send's socket to the uplink: bound to its address where
// source is valid, scoped to its index with IP_BOUND_IF or IPV6_BOUND_IF where
// index is nonzero, and neither where both are zero
type killBinding struct {
	source netip.Addr
	index  int
}

func (b killBinding) String() string {
	switch {
	case b.source.IsValid():
		return "bound to U's " + b.source.String()
	case b.index != 0:
		return fmt.Sprintf("scoped to U at %d", b.index)
	}
	return "unbound"
}

// killSend opens one socket of kind, ICMP, UDP or TCP, toward target, ties it
// as binding says, connects it and sends one echo or datagram where kind
// carries one. It is the error the connect or the send met, nil where the send
// went or a TCP connect had no answer within killConnectWait, and a socket
// that cannot be set up fails the test.
func killSend(t *testing.T, kind string, target netip.Addr, binding killBinding) error {
	t.Helper()
	v6 := target.Is6()
	domain, sockType, protocol, port := unix.AF_INET, unix.SOCK_DGRAM, unix.IPPROTO_UDP, killPort
	level, option := unix.IPPROTO_IP, unix.IP_BOUND_IF
	if v6 {
		domain, level, option = unix.AF_INET6, unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF
	}
	payload := []byte("switch test")
	switch kind {
	case "ICMP":
		protocol, port, payload = unix.IPPROTO_ICMP, 0, killEcho(v6)
		if v6 {
			protocol = unix.IPPROTO_ICMPV6
		}
	case "TCP":
		sockType, protocol = unix.SOCK_STREAM, unix.IPPROTO_TCP
	}
	fd, err := unix.Socket(domain, sockType, protocol)
	if err != nil {
		t.Fatalf("open a %s socket toward %s: %v", kind, target, err)
	}
	defer unix.Close(fd)
	switch {
	case binding.source.IsValid():
		if err := unix.Bind(fd, killSockaddr(binding.source, 0)); err != nil {
			t.Fatalf("bind a %s socket to %s: %v", kind, binding.source, err)
		}
	case binding.index != 0:
		if err := unix.SetsockoptInt(fd, level, option, binding.index); err != nil {
			t.Fatalf("scope a %s socket to %d: %v", kind, binding.index, err)
		}
	}
	to := killSockaddr(target, port)
	if kind == "TCP" {
		return killConnect(t, fd, to)
	}
	if err := unix.Connect(fd, to); err != nil {
		return err
	}
	_, err = unix.Write(fd, payload)
	return err
}

// killConnect connects fd without blocking and waits killConnectWait for an
// answer, which a documentation target never gives
func killConnect(t *testing.T, fd int, to unix.Sockaddr) error {
	t.Helper()
	if err := unix.SetNonblock(fd, true); err != nil {
		t.Fatal(err)
	}
	if err := unix.Connect(fd, to); !errors.Is(err, unix.EINPROGRESS) {
		return err
	}
	ready := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
	n, err := unix.Poll(ready, int(killConnectWait.Milliseconds()))
	for errors.Is(err, unix.EINTR) {
		n, err = unix.Poll(ready, int(killConnectWait.Milliseconds()))
	}
	if err != nil {
		t.Fatalf("wait for a connect: %v", err)
	}
	if n == 0 {
		return nil
	}
	code, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR)
	if err != nil {
		t.Fatalf("read a connect's answer: %v", err)
	}
	if code != 0 {
		return unix.Errno(code)
	}
	return nil
}

// killPacketInfo sends one datagram as the underlay's shared socket does,
// unconnected with the packet info naming index
func killPacketInfo(target netip.Addr, index int) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, unix.IPPROTO_UDP)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	control := (&ipv4.ControlMessage{IfIndex: index}).Marshal()
	_, err = unix.SendmsgN(fd, []byte("switch test"), control, killSockaddr(target, killPort), 0)
	return err
}

func killSockaddr(address netip.Addr, port int) unix.Sockaddr {
	if address.Is4() {
		return &unix.SockaddrInet4{Addr: address.As4(), Port: port}
	}
	return &unix.SockaddrInet6{Addr: address.As16(), Port: port}
}

// killEcho is an ICMP or ICMPv6 echo request with no data. The kernel sums an
// ICMPv6 message itself.
func killEcho(v6 bool) []byte {
	echo := []byte{8, 0, 0, 0, 0x52, 0x33, 0, 1}
	if v6 {
		echo[0] = 128
		return echo
	}
	var sum uint32
	for i := 0; i < len(echo); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(echo[i:]))
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	binary.BigEndian.PutUint16(echo[2:], ^uint16(sum))
	return echo
}

// retryDarwin counts landed writes independently of a competing exclusive
// attempt. Its errors are returned before touching the routing socket.
type retryDarwin struct {
	*routePlatform
	sock                        rtSocket
	foreign                     int
	contested, other            netip.Prefix
	failDump, failAdd, inserted atomic.Bool
	attempts, landed            atomic.Int64
}

func (p *retryDarwin) Routes() ([]Route, error) {
	if p.failDump.CompareAndSwap(true, false) {
		return nil, errors.New("scripted routing table dump failure")
	}
	return p.routePlatform.Routes()
}

func (p *retryDarwin) AddRoute(r Route) error {
	p.attempts.Add(1)
	if r.Destination == p.contested && p.inserted.CompareAndSwap(false, true) {
		if err := killOut(p.sock, unix.RTM_ADD, p.foreign, p.contested); err != nil {
			return err
		}
	}
	if r.Destination == p.other && p.failAdd.CompareAndSwap(true, false) {
		return errors.New("scripted unrelated route add failure")
	}
	err := p.routePlatform.AddRoute(r)
	if err == nil {
		p.landed.Add(1)
	}
	return err
}

func (p *retryDarwin) DelRoute(r Route) error {
	err := p.routePlatform.DelRoute(r)
	if err == nil {
		p.landed.Add(1)
	}
	return err
}

func (p *retryDarwin) AddAddr(a netip.Prefix) error {
	err := p.routePlatform.AddAddr(a)
	if err == nil {
		p.landed.Add(1)
	}
	return err
}

func (p *retryDarwin) DelAddr(a netip.Prefix) error {
	err := p.routePlatform.DelAddr(a)
	if err == nil {
		p.landed.Add(1)
	}
	return err
}

func (p *retryDarwin) writeFallback(s fallbackSets, remake bool) error {
	err := p.routePlatform.writeFallback(s, remake)
	if err == nil {
		p.landed.Add(1)
	}
	return err
}

func (p *retryDarwin) deleteFallback() error {
	err := p.routePlatform.deleteFallback()
	if err == nil {
		p.landed.Add(1)
	}
	return err
}

// The second test utun takes one unscoped key after M's owned dump. A failed
// dump and an unrelated failed add are retried without losing the switch,
// the overlay holds or the other utun's route.
func TestDarwinReconcileRetryKeepsForeignRoute(t *testing.T) {
	requireNetTest(t)
	contested := prefix("203.0.113.128/25")
	other := prefix("203.0.113.0/25")
	killLeavesTheHost(t, append(slices.Concat(overlayKeys(killOverlay), rejectKeys), contested, other)...)
	name, _ := createUTUNWithFD(t)
	setInterfaceUp(t, name)
	foreign := interfaceIndex(t, name)
	if err := (runningKernel{}).Assign(true, name, killOther[0]); err != nil {
		t.Fatal(err)
	}
	waitHoleDAD(t, name)
	sock := killSocket(t)
	rig := newKillRig(t, killRigOptions{fallback: FallbackNone, live: 1})
	platform := &retryDarwin{routePlatform: rig.reconcile.plat.(*routePlatform), sock: sock, foreign: foreign, contested: contested, other: other}
	platform.failDump.Store(true)
	platform.failAdd.Store(true)
	t.Cleanup(func() {
		if platform.inserted.Load() {
			if err := killOut(sock, unix.RTM_DELETE, foreign, contested); err != nil {
				t.Errorf("remove the test-owned foreign route: %v", err)
			}
		}
	})
	rig.table.Set(netip.Prefix{}, contested, nil)
	rig.table.Set(netip.Prefix{}, other, nil)
	rig.reconcile.use(platform)
	rig.stopped = true
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rig.reconcile.Run(ctx) }()
	running := true
	t.Cleanup(func() {
		if running {
			cancel()
			<-done
		}
	})
	select {
	case <-rig.reconcile.FirstPass():
	case <-time.After(killReady):
		t.Fatalf("the first pass did not finish in %s", killReady)
	}
	if got := rig.reconcile.Stats(); got.Err == "" {
		t.Fatalf("failed route dump reported a clean pass: %+v", got)
	}
	if got := switchReads(rig.reconcile); got == string(FallbackNotHolding) || got == "off" {
		t.Errorf("failed route dump left the requested switch unguarded: %s", got)
	}
	waitFor(t, func() bool {
		stats := rig.reconcile.Stats()
		return stats.Err == "" && stats.Skipped >= 1 && platform.inserted.Load() && !platform.failAdd.Load()
	})
	if !modeHolds(modeRowsOn(t, foreign), contested, false) {
		t.Fatalf("the second utun lost the contested route at %s", contested)
	}
	loops := killLoops(t, interfaceIndex(t, Loopback))
	killLoopsHold(t, loops, rejectKeys, true, "reject")
	killLoopsHold(t, loops, overlayKeys(killOverlay), true, "hold")
	if got := switchReads(rig.reconcile); got == string(FallbackNotHolding) {
		t.Fatalf("the switch did not read back after the retries: %s", got)
	}
	if !modeHolds(modeRowsOn(t, rig.index), other, false) {
		t.Fatalf("the unrelated route was not installed at %s", other)
	}
	landed, attempts, at := platform.landed.Load(), platform.attempts.Load(), rig.reconcile.Stats().At
	rig.reconcile.network <- struct{}{}
	waitFor(t, func() bool { return rig.reconcile.Stats().At.After(at) })
	if platform.landed.Load() != landed {
		t.Errorf("the terminal pass landed %d writes", platform.landed.Load()-landed)
	}
	if platform.attempts.Load() != attempts+1 || rig.reconcile.Stats().Skipped < 1 {
		t.Errorf("the occupied route was not retried once and skipped")
	}
	cancel()
	running = false
	if err := <-done; err != nil {
		t.Errorf("reconciler stop: %v", err)
	}
	if !modeHolds(modeRowsOn(t, foreign), contested, false) {
		t.Errorf("the foreign route was deleted by cleanup")
	}
}
