// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package egresstest

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

func TestICMPNotCarriedRejectsInformationForwarding(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("network namespaces need root")
	}
	if mode := os.Getenv("EGRESSTEST_INFORMATION_FORWARD"); mode != "" {
		fakeRows(t, Arm{New: func(t testing.TB, host Host, cfg egress.Egress, hooks egress.Hooks) egress.Exit {
			return &informationForwarder{
				fakeExit: fake{maps: true}.build(t, host, cfg, hooks).(*fakeExit),
				t:        t, mode: mode, source: plans[0].uplink.Addr(), leaf: plans[0].leaf.Addr(), server: plans[0].served[0].Addr(),
			}
		}, Holds: fakeTables}, func(t *testing.T, r *rows) {
			if !r.v6() {
				r.network = withoutQuench{r.network}
				t.Run("icmp a nat does not carry", r.icmpNotCarried)
			}
		})
		return
	}
	for _, step := range []struct{ mode, want string }{
		{"out-16", "the server read the leaf's information reply"},
		{"in-15", "the server's information request"},
		{"in-16", "the server's information reply"},
	} {
		t.Run(step.mode, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestICMPNotCarriedRejectsInformationForwarding$")
			cmd.Env = append(os.Environ(), "EGRESSTEST_INFORMATION_FORWARD="+step.mode)
			out, err := cmd.CombinedOutput()
			if err == nil || !strings.Contains(string(out), step.want) {
				t.Fatalf("the forwarding exit was not rejected for %s: %v\n%s", step.mode, err, out)
			}
		})
	}
}

type withoutQuench struct{ Network }

func (n withoutQuench) Back() [][]byte {
	return slices.DeleteFunc(slices.Clone(n.Network.Back()), func(packet []byte) bool {
		p, ok := parse(packet)
		return ok && p.protocol == syscall.IPPROTO_ICMP && len(p.payload) > 0 && p.payload[0] == 4
	})
}

type informationForwarder struct {
	*fakeExit
	t                    testing.TB
	mode                 string
	source, leaf, server netip.Addr
}

func (f *informationForwarder) Run(ctx context.Context) error {
	if f.mode == "out-16" {
		return f.fakeExit.Run(ctx)
	}
	var conn *net.IPConn
	if err := f.host.Do(func() (err error) {
		conn, err = net.ListenIP("ip4:icmp", &net.IPAddr{IP: f.source.AsSlice()})
		return err
	}); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, readSize)
		for {
			n, from, err := conn.ReadFromIP(buf)
			if err != nil {
				return
			}
			kind := byte(15)
			if f.mode == "in-16" {
				kind = 16
			}
			if n > 0 && buf[0] == kind && from.IP.Equal(f.server.AsSlice()) {
				f.host.Write([][]byte{Headroomed(ipPacket(f.server, f.leaf, syscall.IPPROTO_ICMP, leafTTL, nil, buf[:n]))}, nil)
			}
		}
	}()
	err := f.fakeExit.Run(ctx)
	_ = conn.Close()
	<-done
	return err
}

func (f *informationForwarder) Egress(frames [][]byte, hold netstack.Hold) {
	for _, frame := range frames {
		packet := frame[netstack.TUNHeadroom:]
		p, ok := parse(packet)
		if ok && p.protocol == syscall.IPPROTO_ICMP && len(p.payload) > 0 {
			if p.payload[0] == 4 || p.payload[0] == 15 || p.payload[0] == 16 {
				if f.mode == "out-16" && p.payload[0] == 16 {
					if err := f.host.Do(func() error {
						conn, err := net.ListenIP("ip4:icmp", &net.IPAddr{IP: f.source.AsSlice()})
						if err != nil {
							return err
						}
						defer conn.Close()
						_, err = conn.WriteToIP(p.payload, &net.IPAddr{IP: p.dst.AsSlice()})
						return err
					}); err != nil {
						f.t.Errorf("forward ICMP type 16: %v", err)
					}
				}
				continue
			}
		}
		f.fakeExit.Egress([][]byte{frame}, hold)
	}
}
