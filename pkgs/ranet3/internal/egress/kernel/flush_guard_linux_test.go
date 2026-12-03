// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel_test

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/egress/egresstest"
	kernelexit "ranet3.com/pkgs/ranet3/internal/egress/kernel"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/nftables"
	"ranet3.com/pkgs/ranet3/schema"
)

const flushQuiet = 250 * time.Millisecond

// TestExternalFlushKeepsMeshSourceOffUplink holds the run in its ready hook
// while another socket flushes the ruleset, before the monitor can wake it.
func TestExternalFlushKeepsMeshSourceOffUplink(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the netlink network needs root in an empty namespace")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skipf("the external writer needs nft: %v", err)
	}
	for _, reload := range []bool{false, true} {
		name := "flush"
		if reload {
			name = "firewall reload"
		}
		t.Run(name, func(t *testing.T) {
			netnstest.EnterEmpty(t)
			network := egresstest.Namespaces(t)
			host := network.Exit()
			host.Done = host.Lanes.Done()
			family := network.Family(false)
			entered, leave, withdrawn, resume, recovered := make(chan struct{}), make(chan struct{}), make(chan struct{}, 1), make(chan struct{}), make(chan struct{}, 1)
			release := sync.OnceFunc(func() { close(leave) })
			continuePass := sync.OnceFunc(func() { close(resume) })
			t.Cleanup(func() { release(); continuePass() })
			first := true
			hooks := egress.Hooks{
				Ready: func(v4, v6, _ bool) {
					host.Lanes.SetEgressReady(v4, v6)
					host.Lanes.SetAdvertisedReady(v4, v6)
					if v4 && v6 && first {
						first = false
						close(entered)
						<-leave
					} else if !v4 && !first {
						select {
						case withdrawn <- struct{}{}:
						default:
						}
						<-resume
					} else if v4 && v6 {
						select {
						case recovered <- struct{}{}:
						default:
						}
					}
				},
				Republish: func() {},
			}
			cfg := egress.Egress{Advertise: []schema.Prefix{schema.MustPrefix("0.0.0.0/0"), schema.MustPrefix("::/0")}, Sweep: schema.Duration(time.Hour)}
			exit := newKernelExit(t, host, cfg, hooks).(*kernelexit.Translator)
			downCarry(network, func() *kernelexit.Translator { return exit })
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- exit.Run(ctx) }()
			t.Cleanup(func() {
				release()
				continuePass()
				cancel()
				host.Lanes.Close()
				select {
				case err := <-done:
					if err != nil {
						t.Errorf("exit run: %v", err)
					}
				case <-time.After(kernelexit.PassWait):
					t.Error("exit run did not stop")
				}
			})
			select {
			case <-entered:
			case <-time.After(kernelexit.PassWait):
				t.Fatal("exit did not become ready")
			}
			control := flushFlow(t, network, family, 10431, 40831)
			fresh := flushFlow(t, network, family, 10432, 40832)
			later := flushFlow(t, network, family, 10433, 40833)
			if from := control.sent(t, "before flush"); from.Addr() != family.Uplink {
				t.Fatalf("before flush: source %s, want the uplink", from)
			}
			script := "flush ruleset\n"
			if reload {
				script += "add table ip foreign\nadd chain ip foreign keep { type nat hook postrouting priority srcnat; policy accept; }\n"
			}
			if _, err := nftIn(host, "nft", script, "-f", "-"); err != nil {
				t.Fatalf("external flush: %v", err)
			}
			for _, flow := range []*downFlow{control, fresh} {
				if _, err := flow.leafUDP.Write([]byte("window")); err != nil {
					t.Fatal(err)
				}
				from, arrived := flow.arrived("window", flushQuiet)
				if arrived && from.Addr() == family.Leaf {
					t.Fatalf("mesh source left untranslated after %s", name)
				}
				if flow == control && (!arrived || from.Addr() != family.Uplink) {
					t.Fatalf("established flow after %s: %s, arrived %t", name, from, arrived)
				}
				if flow == fresh && arrived {
					t.Fatalf("fresh flow passed the guard after %s: %s", name, from)
				}
			}
			// An owned table must survive another socket's flush.
			if err := host.Do(func() error {
				conn, err := nftables.Dial()
				if err != nil {
					return err
				}
				defer conn.Close()
				flags, err := nftables.Tables(conn, "ranet3guard")
				if err != nil {
					return err
				}
				if flags[unix.NFPROTO_INET]&0x2 == 0 {
					return fmt.Errorf("guard table has no owner flag")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if err := host.Do(func() error {
				conn, err := nftables.Dial()
				if err != nil {
					return err
				}
				defer conn.Close()
				rules, err := nftables.TableRules(conn, unix.NFPROTO_INET, "ranet3guard")
				if err != nil {
					return err
				}
				for _, rule := range rules {
					if rule.Packets > 0 {
						return nil
					}
				}
				return fmt.Errorf("guard counter did not move")
			}); err != nil {
				t.Fatal(err)
			}
			release()
			select {
			case <-withdrawn:
			case <-time.After(kernelexit.PassWait):
				t.Fatal("exit did not withdraw readiness")
			}
			continuePass()
			select {
			case <-recovered:
			case <-time.After(kernelexit.PassWait):
				t.Fatal("exit did not recover")
			}
			for _, flow := range []*downFlow{fresh, later} {
				if from := flow.sent(t, "after recovery"); from.Addr() != family.Uplink {
					t.Errorf("flow after recovery left from %s, want the uplink", from)
				}
			}
		})
	}
}

func flushFlow(t *testing.T, network egresstest.Network, family egresstest.Family, port, local uint16) *downFlow {
	t.Helper()
	flow := &downFlow{family: family}
	to := netip.AddrPortFrom(family.Server, port)
	if err := network.Server(func() (err error) {
		flow.server, err = net.ListenUDP("udp", net.UDPAddrFromAddrPort(to))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = flow.server.Close() })
	if err := network.Leaf(func() (err error) {
		flow.leafUDP, err = net.DialUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(family.Leaf, local)), net.UDPAddrFromAddrPort(to))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = flow.leafUDP.Close() })
	return flow
}
