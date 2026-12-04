// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package userspace

import (
	"net/netip"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestReadinessRejectsASelectionMovedBetweenRouteAndHeld(t *testing.T) {
	testReadinessRejectsMovedSelection(t, 1)
}

func TestReadinessRejectsASelectionMovedAfterHeld(t *testing.T) {
	testReadinessRejectsMovedSelection(t, 2)
}

func testReadinessRejectsMovedSelection(t *testing.T, moveAt int) {
	t.Helper()
	class := netip.MustParseAddr("198.51.100.9")
	p := &fakePlatform{routes4: true, held: []netip.Addr{class}}
	platform := p.platform()
	generation := uint64(1)
	platform.selectionGeneration = func(netip.Addr) uint64 { return generation }
	lookup := platform.Route
	routes := 0
	platform.Route = func(address netip.Addr) (Link, bool, error) {
		routes++
		return lookup(address)
	}
	holds := platform.Held
	reads := 0
	platform.Held = func(address netip.Addr, link string) bool {
		reads++
		if reads == moveAt {
			p.routes4 = false
			generation++
		}
		return holds(address, link)
	}
	cfg := egress.Egress{
		Advertise: []schema.Prefix{schema.MustPrefix("0.0.0.0/0")},
		Translate: []egress.Class{{From: schema.MustPrefix("0.0.0.0/0"), To: egress.Translation{Addr: class}}},
	}
	x := &Exit{cfg: cfg, rt: Runtime{Platform: platform, Hooks: unheard}}
	x.Shell = egress.NewShell(&x.rt.Hooks)
	x.pass()
	if status := x.stats.Load(); status.Ready4 || status.At.IsZero() {
		t.Errorf("ready after the selection moved: %+v", status)
	}
	if got := x.Announce(); len(got) != 0 {
		t.Errorf("announced %v after the selection moved", got)
	}
	if routes != 2 || reads != 2 {
		t.Errorf("%d routes and %d held reads, want a fresh route after two held reads", routes, reads)
	}
}
