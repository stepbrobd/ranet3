// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"syscall"
	"testing"
	"time"
)

// netlink is opened only after the root fixture enters an empty private namespace
func nativePolicy(t *testing.T, keyed bool) (*Reconciler, *netlinkPlatform) {
	t.Helper()
	p := rootRulePlatform(t, "tunwitness0")
	setLinkFlags(t, p.conn.(*nlConn), p.index, syscall.IFF_UP)
	r, _, _ := sourcedMirrorHarness(t)
	r.rt.Interface = "tunwitness0"
	if !keyed {
		r.table.Sourced = nil
	}
	r.inForce.Store(&r.table)
	p.retable(r.table)
	r.use(p)
	t.Cleanup(func() {
		r.DropHold()
		if err := r.withdraw(errStopped); err != nil {
			t.Errorf("withdraw native policy: %v", err)
		}
	})
	return r, p
}

func runNativePolicy(t *testing.T, r *Reconciler) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { ended <- r.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-ended })
	select {
	case <-r.FirstPass():
		if err := r.FirstPassError(); err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("first native pass did not finish")
	}
}

func TestNativeAcceptedTableDoesNotFollowWorkingAdoption(t *testing.T) {
	r, p := nativePolicy(t, true)
	r.use(&nativeSourcedFault{netlinkPlatform: p})
	r.table = r.table.Normalized()
	runNativePolicy(t, r)
	first := r.Table()
	candidate := first
	candidate.Reconcile *= 2
	if err := r.SetTable(candidate, nil, nil); err != nil {
		t.Fatal(err)
	}
	published := r.Table()
	later := published
	later.Reconcile *= 2
	r.next.Store(&accepted{table: later, done: make(chan error, 1)})
	if !r.adopt() {
		t.Fatal("later keyed adoption did not start")
	}
	if got := r.Table(); got.Reconcile != published.Reconcile {
		t.Fatalf("unaccepted working interval reached published table: got %v, accepted %v", got.Reconcile, published.Reconcile)
	}
}

type nativeSourcedFault struct {
	*netlinkPlatform
	failStanding, failAfterStanding, failRemoval, failOrdinary bool

	triggers chan string
}

func (p *nativeSourcedFault) standSourced(r *Reconciler, n passNetwork) error {
	if p.triggers != nil {
		p.triggers <- r.trigger
	}
	if p.failStanding {
		return syscall.EIO
	}
	if err := p.netlinkPlatform.standSourced(r, n); err != nil {
		return err
	}
	if p.failAfterStanding && r.activeReload != nil {
		p.failAfterStanding = false
		return syscall.EIO
	}
	return nil
}

func (p *nativeSourcedFault) AddRule(rule Rule) error {
	if p.failOrdinary && rule.Priority == priorityMain {
		return syscall.EIO
	}
	return p.netlinkPlatform.AddRule(rule)
}
func (*nativeSourcedFault) Notify() <-chan struct{} { return nil }
func (*nativeSourcedFault) Close() error            { return nil }
func (p *nativeSourcedFault) removeSourcedKey(r *Reconciler) error {
	if p.failRemoval {
		return syscall.EIO
	}
	return p.netlinkPlatform.removeSourcedKey(r)
}

func TestNativeLinkMaskChangeWakesModeOffCarve(t *testing.T) {
	r, p := nativePolicy(t, true)
	named := r.table.Sourced.To[0]
	r.table.Sourced = nil
	p.retable(r.table)
	r.rt.Overlay = append(r.rt.Overlay, named)
	conn := p.conn.(*nlConn)
	if err := createLink(conn, "lanwitness0", "dummy"); err != nil {
		t.Fatal(err)
	}
	link, err := conn.link(0, "lanwitness0")
	if err != nil {
		t.Fatal(err)
	}
	setLinkFlags(t, conn, link.index, syscall.IFF_UP)
	t.Cleanup(func() {
		held, err := conn.link(0, "lanwitness0")
		if err != nil || held.index != link.index {
			t.Errorf("native fixture link changed before cleanup: %v", err)
			return
		}
		body := make([]byte, syscall.SizeofIfInfomsg)
		binary.NativeEndian.PutUint32(body[4:], held.index)
		if _, err := conn.execute(syscall.RTM_DELLINK, syscall.NLM_F_ACK, body); err != nil {
			t.Errorf("withdraw native fixture link: %v", err)
		}
	})
	old := netip.PrefixFrom(named.Prefix.Addr().Next(), named.Prefix.Bits()+1)
	newer := netip.PrefixFrom(old.Addr(), old.Bits()+1)
	flags := uint16(syscall.NLM_F_CREATE | syscall.NLM_F_EXCL | syscall.NLM_F_ACK)
	body := addressMessage(link.index, old.Addr(), old.Addr(), uint8(old.Bits()), 0x02, false).Data
	if _, err := conn.execute(syscall.RTM_NEWADDR, flags, body); err != nil {
		t.Fatal(err)
	}
	reader := hostReader{conn: conn, mesh: p.index}
	before, err := reader.read()
	if err != nil {
		t.Fatal(err)
	}
	r.rt.Network = func() NetworkState { return before }
	if err := r.reconcile(); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.execute(syscall.RTM_DELADDR, syscall.NLM_F_ACK, body); err != nil {
		t.Fatal(err)
	}
	body = addressMessage(link.index, newer.Addr(), newer.Addr(), uint8(newer.Bits()), 0x02, false).Data
	if _, err := conn.execute(syscall.RTM_NEWADDR, flags, body); err != nil {
		t.Fatal(err)
	}
	after, err := reader.read()
	if err != nil {
		t.Fatal(err)
	}
	change := NetworkChange{Before: before, After: after}
	if families := change.Families(); len(families) != 1 || !families[0].LinksMoved() || families[0].PathMoved() {
		t.Fatal("native mask-only change did not isolate the carve-out wake")
	}
	r.NetworkChanged(change)
	select {
	case <-r.network:
	default:
		t.Fatal("mode-off mask change left the native route pass asleep")
	}
}

func TestNativeEarlySourcedFailureDoesNotRepeatRouteWrites(t *testing.T) {
	r, p := nativePolicy(t, true)
	key := r.table.Sourced
	r.table.Sourced = nil
	r.rt.Overlay = append(r.rt.Overlay, key.To[0])
	if err := r.reconcile(); err != nil {
		t.Fatal(err)
	}
	r.table.Sourced = key
	p.retable(r.table)
	before := r.Stats()
	if before.Added == 0 {
		t.Fatal("first native pass installed no route")
	}
	r.use(&nativeSourcedFault{netlinkPlatform: p, failStanding: true})
	if err := r.reconcile(); !errors.Is(err, syscall.EIO) {
		t.Fatalf("early sourced refusal returned %v", err)
	}
	if got := r.Stats(); got.Added != 0 || got.Removed != 0 || got.At.Equal(before.At) || got.Err == "" {
		t.Fatalf("early failure counted prior route writes: before %+v, after %+v", before, got)
	}
}

func TestNativeOutstandingRuleWriteSurvivesEarlySourcedFailure(t *testing.T) {
	r, p := nativePolicy(t, true)
	r.rt.Overlay = append(r.rt.Overlay, r.table.Sourced.To[0])
	fault := &nativeSourcedFault{netlinkPlatform: p, failOrdinary: true}
	r.use(fault)
	if err := r.reconcile(); !errors.Is(err, syscall.EIO) {
		t.Fatalf("ordinary rule failure did not create an outstanding write: %v", err)
	}
	owed := slices.Clone(r.Stats().Owed)
	if len(owed) == 0 {
		t.Fatal("failed native ordinary rule wrote no pending obligation")
	}
	fault.failOrdinary, fault.failStanding = false, true
	if err := r.reconcile(); !errors.Is(err, syscall.EIO) {
		t.Fatalf("sourced early failure was not reported: %v", err)
	}
	if got := r.Stats().Owed; !slices.Equal(got, owed) {
		t.Fatalf("early sourced failure lost the outstanding rule write: before %v, after %v", owed, got)
	}
}

func TestNativeFirstKeyFailedRemovalRetainsCleanupOwner(t *testing.T) {
	r, p := nativePolicy(t, false)
	config, _, _ := sourcedMirrorHarness(t)
	fault := &nativeSourcedFault{netlinkPlatform: p, failAfterStanding: true, failRemoval: true}
	r.use(fault)
	r.table = r.table.Normalized()
	t.Cleanup(func() {
		p.retable(config.table)
		_ = p.clearSourcedStanding()
	})
	runNativePolicy(t, r)
	keyed := r.Table()
	keyed.Sourced = config.table.Sourced
	if err := r.SetTable(keyed, nil, nil); err == nil {
		t.Fatal("first-key failure injection was not reached")
	}
	if r.Table().Sourced != nil {
		t.Fatal("failed first key did not restore the accepted keyless table")
	}
	fault.failRemoval = false
	before := r.Stats().At
	r.network <- struct{}{}
	waitSyntheticSourcedPass(t, r, before)
	rules, err := p.SourcedRules()
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(rules, func(rule DumpedRule) bool { return sourcedPriority(rule.Priority) && rule.Protocol == p.table.Proto }) {
		t.Fatal("recoverable first-key residue has no cleanup owner")
	}
}

func TestNativeReenableRefusesExpandedSourceTopology(t *testing.T) {
	r, p := nativePolicy(t, true)
	if err := r.reconcile(); err != nil {
		t.Fatal(err)
	}
	if err := r.withdraw(errStopped); err != nil {
		t.Fatal(err)
	}
	conn := p.conn.(*nlConn)
	if err := createLink(conn, "lanwitness0", "dummy"); err != nil {
		t.Fatal(err)
	}
	link, err := conn.link(0, "lanwitness0")
	if err != nil {
		t.Fatal(err)
	}
	setLinkFlags(t, conn, link.index, syscall.IFF_UP)
	t.Cleanup(func() {
		held, err := conn.link(0, "lanwitness0")
		if err != nil || held.index != link.index {
			t.Errorf("native fixture link changed before cleanup: %v", err)
			return
		}
		body := make([]byte, syscall.SizeofIfInfomsg)
		binary.NativeEndian.PutUint32(body[4:], held.index)
		if _, err := conn.execute(syscall.RTM_DELLINK, syscall.NLM_F_ACK, body); err != nil {
			t.Errorf("withdraw native fixture link: %v", err)
		}
	})
	flags := uint16(syscall.NLM_F_CREATE | syscall.NLM_F_EXCL | syscall.NLM_F_ACK)
	for i := range sourcedPairLimit + 1 {
		address := netip.MustParsePrefix(fmt.Sprintf("2001:db8:%x::1/64", i+100))
		message := addressMessage(link.index, address.Addr(), address.Addr(), 64, 0x02, false)
		if _, err := conn.execute(syscall.RTM_NEWADDR, flags, message.Data); err != nil {
			t.Fatal(err)
		}
	}
	network, err := (hostReader{conn: conn, mesh: p.index}).read()
	if err != nil {
		t.Fatal(err)
	}
	if count := len(r.table.sourcedSources(func() NetworkState { return network }, nil)); count <= sourcedPairLimit {
		t.Fatalf("native links expose only %d sources", count)
	}
	r.rt.Network = func() NetworkState { return network }
	r.trigger = "enable"
	if err := r.reconcile(); err == nil {
		t.Fatal("re-enable admitted native sources beyond the initial standing limit")
	}
}

func TestNativeExclusiveCaptureCollisionDoesNotReportPassing(t *testing.T) {
	p, r, sets := holdingSwitch(t)
	setLinkFlags(t, p.conn.(*nlConn), p.index, syscall.IFF_UP)
	capture := Route{Destination: netip.MustParsePrefix("::/0"), Metric: defaultIPv6Metric}
	foreign := p.sourcedRouteView(r.table.ID)
	foreign.table.Proto++
	if err := foreign.AddRoute(capture); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = foreign.DelRoute(capture) })
	r.capture = true
	if err := r.applyRoutes([]Route{capture}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	installed, err := p.Routes()
	if err != nil || slices.Contains(installed, capture) {
		t.Fatalf("exclusive collision installed an owned capture: %v, %v", installed, err)
	}
	status, err := r.applyFallback(sets, true)
	if err != nil {
		t.Fatal(err)
	}
	if status != nil && status.State == FallbackPassing {
		t.Fatal("switch reported passing without installed capture")
	}
}
