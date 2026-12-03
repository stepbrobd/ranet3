// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"net/netip"
	"os"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/nftables"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestGuardDoesNotAdoptAnotherOwnersTable(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the netlink network needs root in an empty namespace")
	}
	netnstest.EnterEmpty(t)
	cfg := egress.Egress{
		Advertise: []schema.Prefix{schema.MustPrefix("0.0.0.0/0")},
		Translate: []egress.Class{{From: schema.MustPrefix("0.0.0.0/0"), To: egress.Translation{Addr: netip.MustParseAddr("198.51.100.7")}}},
	}
	rt := Runtime{Interface: "ranet0", Steered: true, Forwarding: func() (*bool, *bool) { return new(true), new(true) }, Sysctl: readsNothing, Hooks: unheard}
	rules := newTranslator(cfg, rt, &fakeBackend{}).desired()
	old, err := newSourceGuard(cfg.Translated(rt.Steered))
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	t.Cleanup(func() {
		if !closed {
			_ = old.Close()
		}
	})
	if err := old.Apply(rules); err != nil {
		t.Fatal(err)
	}
	be, err := newBackend(cfg, rt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = be.Close() })
	n := be.(*natTables)
	applyErr := be.Apply(rules, false)
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	closed = true
	guard, err := nftables.Tables(n.conn, guardTable)
	if err != nil {
		t.Fatal(err)
	}
	translator, err := nftables.Tables(n.conn, nftables.Table)
	if err != nil {
		t.Fatal(err)
	}
	_, guarded := guard[unix.NFPROTO_INET]
	_, ready := translator[unix.NFPROTO_INET]
	if applyErr == nil && (!guarded || !ready || !n.guard.started) {
		t.Fatalf("translator admitted with guard present %t, translator table present %t, guard started %t", guarded, ready, n.guard.started)
	}
	if applyErr != nil && (ready || n.guard.started) {
		t.Fatalf("refused guard admitted translator: %v, table present %t, guard started %t", applyErr, ready, n.guard.started)
	}
}
