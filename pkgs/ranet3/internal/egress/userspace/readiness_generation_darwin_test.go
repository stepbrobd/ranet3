// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin && !ios

package userspace

import (
	"net"
	"net/netip"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestDarwinReadinessRejectsASelectionMovedBeforeHeld(t *testing.T) {
	loopback, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Skipf("no lo0: %v", err)
	}
	class := netip.MustParseAddr("198.51.100.9")
	index, generation := loopback.Index, uint64(1)
	routes := 0
	p := Darwin(func(netip.Addr) (int, uint64) {
		routes++
		return index, generation
	}, func(address netip.Addr, link string) bool {
		index = 0
		generation++
		return address == class && (link == "" || link == loopback.Name)
	}, nil)
	cfg := egress.Egress{
		Advertise: []schema.Prefix{schema.MustPrefix("0.0.0.0/0")},
		Translate: []egress.Class{{From: schema.MustPrefix("0.0.0.0/0"), To: egress.Translation{Addr: class}}},
	}
	x := &Exit{cfg: cfg, rt: Runtime{Platform: p, Hooks: unheard}}
	x.Shell = egress.NewShell(&x.rt.Hooks)
	x.pass()
	if status := x.stats.Load(); status.Ready4 || status.At.IsZero() {
		t.Errorf("ready after the selection moved: %+v", status)
	}
	if got := x.Announce(); len(got) != 0 {
		t.Errorf("announced %v after the selection moved", got)
	}
	if routes < 4 {
		t.Errorf("selection read %d times, want a fresh route after the move", routes)
	}
}
