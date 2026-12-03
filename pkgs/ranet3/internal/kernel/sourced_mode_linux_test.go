// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

const sourcedModeQuiet = 25 * time.Millisecond

func TestSourcedDeliveryModeFallbackMatrix(t *testing.T) {
	for _, mode := range []int{0, 2, 3} {
		for _, fallback := range []Fallback{FallbackUplink, FallbackNone} {
			for _, keyed := range []bool{false, true} {
				t.Run(fmt.Sprintf("mode%d/%s/key%t", mode, fallback, keyed), func(t *testing.T) {
					if os.Getuid() != 0 {
						t.Skip("the packet path needs root in an isolated namespace")
					}
					netnstest.EnterEmpty(t)
					const device = "tunmode0"
					fd := createTUN(t, device)
					if err := unix.SetNonblock(fd, true); err != nil {
						t.Fatal(err)
					}
					source := prefix("2001:db8:40::/48")
					host := netip.PrefixFrom(source.Addr().Next(), 128)
					destination := schema.MustPrefix("2001:db8:64::/96")
					table, runtime := platformFor(device)
					table.Addresses = []schema.Prefix{schema.PrefixFrom(host)}
					table.ownAnnounced = []netip.Prefix{source}
					if keyed {
						table.Sourced = &Sourced{To: []schema.Prefix{destination}, ID: 201}
					}
					if mode != 0 {
						exit := &ExitMode{Fallback: fallback}
						if mode == 3 {
							exit.Via = []schema.Addr{{Addr: host.Addr().Next()}}
						}
						table = table.WithMode(exit).WithPathSource(host.Addr())
					}
					table = table.Normalized()
					runtime.Overlay = []schema.Prefix{schema.PrefixFrom(source)}
					runtime.Announced = []netip.Prefix{source}
					runtime.Sessions = func() int { return 1 }
					opened, err := newPlatform(table, runtime)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = opened.Close() })
					p := opened.(*netlinkPlatform)
					setLinkFlags(t, p.conn.(*nlConn), p.index, unix.IFF_UP)
					mesh := netstack.NewRouteTable()
					mesh.Set(source, destination.Prefix, &netstack.Peer{ID: "gateway"})
					r := newReconciler(table, runtime, table.Assigned(runtime.Announced), mesh, p)
					t.Cleanup(func() {
						r.DropHold()
						if err := r.withdraw(errStopped); err != nil {
							t.Errorf("withdraw mode policy: %v", err)
						}
					})
					for range 2 {
						if err := r.reconcile(); err != nil {
							t.Fatal(err)
						}
					}
					socket, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
					if err != nil {
						t.Fatal(err)
					}
					defer unix.Close(socket)
					if err := unix.Bind(socket, &unix.SockaddrInet6{Addr: host.Addr().As16()}); err != nil {
						t.Fatal(err)
					}
					payload := []byte("sourced mode delivery")
					sendErr := unix.Sendto(socket, payload, 0, &unix.SockaddrInet6{Addr: destination.Addr().Next().As16(), Port: 4242})
					if keyed && sendErr != nil {
						t.Fatalf("protected mode send: %v", sendErr)
					}
					budget := sourcedModeQuiet
					if keyed {
						budget = waitBudget
					}
					seen := false
					packet := make([]byte, 2048)
					for until := time.Now().Add(budget); time.Now().Before(until); {
						poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
						if _, err := unix.Poll(poll, max(1, int(time.Until(until)/time.Millisecond))); err != nil && err != unix.EINTR {
							t.Fatal(err)
						}
						n, err := unix.Read(fd, packet)
						if err == unix.EAGAIN || err == unix.EINTR {
							continue
						}
						if err != nil {
							t.Fatal(err)
						}
						if n >= 48 && packet[0]>>4 == 6 && bytes.Equal(packet[48:n], payload) {
							seen = true
							break
						}
					}
					if seen != keyed {
						t.Fatalf("tunnel carriage = %t with sourced key %t", seen, keyed)
					}
				})
			}
		}
	}
}

type failedSourcedRetirement struct{ *netlinkPlatform }

func (*failedSourcedRetirement) retireSourced(*Reconciler, []Route, bool) error {
	return unix.ENOBUFS
}

func TestSourcedFailureStillRepairsNativeFallback(t *testing.T) {
	const device, uplink = "ranetsw0", "ranetup0"
	plat := rootRulePlatform(t, device)
	table, runtime := fallbackNoneOverUplink(t, device, uplink)
	table.Sourced = &Sourced{To: []schema.Prefix{schema.MustPrefix("3fff:db8:20::/64")}, ID: 201}
	plat.retable(table)
	r := newReconciler(table, runtime, table.Assigned(nil), netstack.NewRouteTable(), &failedSourcedRetirement{plat})
	exit, _ := r.exitPass(nil, nil, r.readNetwork())
	sets, asked := r.fallbackFor(exit, nil)
	if !asked {
		t.Fatal("the mode does not ask for the switch")
	}
	if err := r.reconcile(); !errors.Is(err, unix.ENOBUFS) {
		t.Fatalf("the sourced failure was lost: %v", err)
	}
	if read, err := plat.readFallback(sets); err != nil || read.fault != "" {
		t.Fatalf("failed sourced pass left the switch unreadable: %+v, %v", read, err)
	}
	if err := sendFrom(t, netip.MustParseAddr("192.0.2.200"), 9, ""); !errors.Is(err, unix.EPERM) {
		t.Errorf("failed sourced pass allowed traffic beyond the LAN: %v", err)
	}
	rules, err := plat.SourcedRules()
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(rules, func(rule DumpedRule) bool { return rule.Priority == prioritySourcedPeer }) {
		t.Fatal("failed sourced pass left an admitted peer rule")
	}
}
