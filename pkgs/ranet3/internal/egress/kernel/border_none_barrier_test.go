// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux

package kernel

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/netstack"
)

const fillBarrierTimeout = 5 * time.Second

type pausedBorderFill struct {
	*fakeBorder
	started chan struct{}
	resume  chan struct{}
}

func (b *pausedBorderFill) Fill(rules []BorderRule, was, sets borderSets) error {
	close(b.started)
	<-b.resume
	return b.fakeBorder.Fill(rules, was, sets)
}

func TestRoutesHoldLANWhileNoneFillIsPaused(t *testing.T) {
	table := netstack.NewRouteTable()
	fake := &fakeBorder{}
	be := &pausedBorderFill{
		fakeBorder: fake,
		started:    make(chan struct{}),
		resume:     make(chan struct{}),
	}
	f := orderFilter(t, table, be, nil)
	src := f.Routes(table)
	lan := netip.MustParsePrefix("198.51.100.32/27")
	host := lan.Addr().Next()
	if !noneHolds(fake, host) {
		t.Fatal("setup: the none set does not admit the learned LAN")
	}
	orderLearn(table, lan)
	f.trigger = "routes"

	result := make(chan error, 1)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		result <- f.reconcile()
	}()
	var resumeOnce sync.Once
	resume := func() { resumeOnce.Do(func() { close(be.resume) }) }
	t.Cleanup(func() {
		resume()
		select {
		case <-finished:
		case <-time.After(fillBarrierTimeout):
			t.Error("the fill pass did not finish after it resumed")
		}
	})

	select {
	case <-be.started:
	case err := <-result:
		t.Fatalf("the pass finished before Fill: %v", err)
	case <-time.After(fillBarrierTimeout):
		t.Fatal("the pass did not reach Fill")
	}
	if !noneHolds(fake, host) {
		t.Fatal("setup: Fill changed the stored none set before resuming")
	}
	during := src.Snapshot()
	resume()
	if err := <-result; err != nil {
		t.Fatalf("the fill pass failed: %v", err)
	}
	if !hands(during, lan, true) {
		t.Fatalf("during Fill the route source handed %v, want an unreachable hold at %s", during, lan)
	}
	if noneHolds(fake, host) {
		t.Fatalf("after Fill and readback the none set still admits %s", host)
	}
	if got := src.Snapshot(); len(got) != 1 || !hands(got, lan, false) {
		t.Fatalf("after Fill and readback the route source handed %v, want the learned route %s", got, lan)
	}
}
