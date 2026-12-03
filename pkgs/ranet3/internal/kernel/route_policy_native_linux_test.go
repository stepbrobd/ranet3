// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"context"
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
