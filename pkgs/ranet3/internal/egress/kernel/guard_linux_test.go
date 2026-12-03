// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"bytes"
	_ "embed"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/nftables"
	"ranet3.com/pkgs/ranet3/schema"
)

//go:embed testdata/guard.golden
var guardGolden []byte

func TestGuardBatchAndStoppedLines(t *testing.T) {
	families := []uint8{egress.FamilyIPv4, egress.FamilyIPv6}
	rules := everyTranslation()
	var out bytes.Buffer
	for _, owner := range []bool{true, false} {
		batch, err := guardBatch(families, rules, owner)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&out, "owner %t\n", owner)
		for _, request := range batch {
			fmt.Fprintf(&out, "  kind %#06x flags %#06x body %x\n", request.Kind, request.Flags, request.Body)
		}
	}
	if *update {
		if err := os.WriteFile(filepath.Join("testdata", "guard.golden"), out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	} else if !bytes.Equal(out.Bytes(), guardGolden) {
		t.Errorf("guard transaction differs from testdata/guard.golden")
	}
	cfg := egress.Egress{Advertise: []schema.Prefix{schema.MustPrefix("0.0.0.0/0"), schema.MustPrefix("::/0")}, Translate: []egress.Class{{From: schema.MustPrefix("192.0.2.0/24"), To: egress.Translation{None: true}}}}
	rt := Runtime{Interface: "ranet3", MeshAddresses: []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}}
	translator := newTranslator(cfg, rt, &fakeBackend{})
	desired, stopped := translator.desired(), translator.stopped()
	running, err := guardLines(desired)
	if err != nil {
		t.Fatal(err)
	}
	inactive, err := guardLines(stopped)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.EqualFunc(running, inactive, func(a, b nftables.Line) bool {
		return a.Spec == b.Spec && slices.EqualFunc(a.Expressions, b.Expressions, bytes.Equal)
	}) {
		t.Errorf("the guard's lines changed at a stop")
	}
	if len(running) == 0 {
		t.Fatal("guard has no lines")
	}
}

func TestGuardAmbiguousWriteReadback(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the netlink network needs root in an empty namespace")
	}
	for _, committed := range []bool{false, true} {
		name := "not committed"
		if committed {
			name = "committed"
		}
		t.Run(name, func(t *testing.T) {
			netnstest.EnterEmpty(t)
			rt := Runtime{Interface: "ranet0", Steered: true, Forwarding: func() (*bool, *bool) { return new(true), new(true) }, Sysctl: readsNothing, Hooks: unheard}
			be, err := newBackend(egress.Egress{}, rt)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = be.Close() })
			n := be.(*natTables)
			rules := newTranslator(egress.Egress{}, rt, be).desired()
			actual := n.guard.batch
			calls := 0
			n.guard.batch = func(requests []nftables.Request) error {
				calls++
				if calls == 1 {
					if committed {
						if err := actual(requests); err != nil {
							return err
						}
					}
					return unix.ENOBUFS
				}
				return actual(requests)
			}
			err = be.Apply(rules, false)
			if committed {
				if err != nil {
					t.Fatalf("committed guard write was not recovered: %v", err)
				}
			} else {
				if err == nil || n.guard.started {
					t.Fatalf("uncommitted guard write admitted the translator: %v", err)
				}
				if err := be.Apply(rules, false); err != nil {
					t.Fatalf("guard did not recover on retry: %v", err)
				}
			}
			if calls != 1 && committed || calls != 2 && !committed {
				t.Fatalf("guard wrote %d times", calls)
			}
			if fault, err := n.guard.Read(n.conn, rules); err != nil || fault != "" {
				t.Fatalf("guard readback fault %q (%v)", fault, err)
			}
			tables, err := nftables.Tables(n.conn, nftables.Table)
			if err != nil {
				t.Fatal(err)
			}
			if _, present := tables[unix.NFPROTO_INET]; !present {
				t.Fatal("translator rules were not installed")
			}
		})
	}
}

func TestGuardRetryAfterCommittedWriteWithFailedReadback(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the netlink network needs root in an empty namespace")
	}
	for _, changed := range []bool{false, true} {
		name := "adopt"
		if changed {
			name = "replace"
		}
		t.Run(name, func(t *testing.T) {
			netnstest.EnterEmpty(t)
			rt := Runtime{Interface: "ranet0", Steered: true, Forwarding: func() (*bool, *bool) { return new(true), new(true) }, Sysctl: readsNothing, Hooks: unheard}
			be, err := newBackend(egress.Egress{}, rt)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = be.Close() })
			n := be.(*natTables)
			rules := newTranslator(egress.Egress{}, rt, be).desired()
			actual := n.guard.batch
			writes := 0
			n.guard.batch = func(requests []nftables.Request) error {
				writes++
				if err := actual(requests); err != nil {
					return err
				}
				if writes == 1 {
					return unix.ENOBUFS
				}
				return nil
			}
			reads := 0
			n.guard.read = func(conn *nftables.Conn, desired []Rule) (string, error) {
				reads++
				if reads == 1 {
					return "", unix.ENOBUFS
				}
				return n.guard.Read(conn, desired)
			}
			if err := be.Apply(rules, false); err == nil || n.guard.started {
				t.Fatalf("failed guard readback admitted translation: %v", err)
			}
			if changed {
				if err := n.guard.conn.Batch([]nftables.Request{guardChains[1].Flush(unix.NFPROTO_INET)}); err != nil {
					t.Fatal(err)
				}
			}
			if err := be.Apply(rules, false); err != nil {
				t.Fatalf("guard retry did not admit translation: %v", err)
			}
			wantWrites := 1
			if changed {
				wantWrites++
			}
			if !n.guard.started || reads != 2 || writes != wantWrites {
				t.Fatalf("guard started %t, read %d times, wrote %d times", n.guard.started, reads, writes)
			}
			if fault, err := n.guard.Read(n.conn, rules); err != nil || fault != "" {
				t.Fatalf("guard readback fault %q (%v)", fault, err)
			}
			tables, err := nftables.Tables(n.conn, nftables.Table)
			if err != nil {
				t.Fatal(err)
			}
			if _, present := tables[unix.NFPROTO_INET]; !present {
				t.Fatal("translator rules were not installed")
			}
		})
	}
}

func TestGuardDoesNotReplaceUnownedTable(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the netlink network needs root in an empty namespace")
	}
	netnstest.EnterEmpty(t)
	conn, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	requests, err := guardBatch([]uint8{egress.FamilyIPv4, egress.FamilyIPv6}, everyTranslation(), false)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Batch(requests); err != nil {
		t.Fatal(err)
	}
	rt := Runtime{Interface: "ranet0", Steered: true, Forwarding: func() (*bool, *bool) { return new(true), new(true) }, Sysctl: readsNothing, Hooks: unheard}
	be, err := newBackend(egress.Egress{}, rt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = be.Close() })
	n := be.(*natTables)
	rules := newTranslator(egress.Egress{}, rt, be).desired()
	if err := be.Apply(rules, false); err == nil || n.guard.started {
		t.Fatalf("unowned guard table admitted translation: %v", err)
	}
	tables, err := nftables.Tables(conn, guardTable)
	if err != nil || tables[unix.NFPROTO_INET] != 0 {
		t.Fatalf("unowned guard table changed: %v (%v)", tables, err)
	}
}

// An unowned table from a crashed exit is replaced, and a clean close
// removes its replacement without touching the translator's main table.
func TestUnownedGuardReplacesStaleTableAndCloses(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the netlink network needs root in an empty namespace")
	}
	netnstest.EnterEmpty(t)
	families := []uint8{egress.FamilyIPv4, egress.FamilyIPv6}
	conn, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	stale, err := guardBatch(families, everyTranslation(), false)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Batch(stale); err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	rt := Runtime{Interface: "ranet0", Steered: true, Forwarding: func() (*bool, *bool) { return new(true), new(true) }, Sysctl: readsNothing, Hooks: unheard}
	be, err := newBackend(egress.Egress{}, rt)
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	t.Cleanup(func() {
		if !closed {
			_ = be.Close()
		}
	})
	n := be.(*natTables)
	n.guard.owner = false
	rules := newTranslator(egress.Egress{}, rt, be).desired()
	if err := be.Apply(rules, false); err != nil {
		t.Fatal(err)
	}
	if fault, err := n.guard.Read(n.conn, rules); err != nil || fault != "" {
		t.Fatalf("replaced source guard reads back with fault %q (%v)", fault, err)
	}
	if err := be.Close(); err != nil {
		t.Fatal(err)
	}
	closed = true
	reader, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	tables, err := nftables.Tables(reader, guardTable)
	if err != nil {
		t.Fatal(err)
	}
	if _, present := tables[unix.NFPROTO_INET]; present {
		t.Fatal("unowned source guard survived clean close")
	}
}
