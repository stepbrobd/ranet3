// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestTUNSourcedForwardedIngressDeliversAndWithdraws(t *testing.T) {
	source := netip.MustParsePrefix("fd5e:db8:10:1::2/64")
	gateway := netip.MustParsePrefix("fd5e:db8:10:1::1/64")
	destination := netip.MustParsePrefix("fd5e:db8:10:2::3/128")
	route := netip.MustParsePrefix("fd5e:db8:10:2::/96")
	nodes := startLab(t, []labSpec{
		{announce: []string{source.Masked().String()}, dial: []int{1}, forwards: true, change: func(cfg *config.Config) {
			cfg.Cap.Table = &kernel.Table{Sourced: &kernel.Sourced{To: []schema.Prefix{schema.PrefixFrom(route)}}}
		}},
		{hosts: []netip.Prefix{destination}, forwards: true, change: func(cfg *config.Config) {
			cfg.Cap.Route = &babel.Routes{Announce: []schema.Announce{{Prefix: schema.PrefixFrom(route), From: schema.PrefixFrom(netip.MustParsePrefix("fd5e:db8:10::/48"))}}}
		}},
	}, []labLink{{places: [2]int{0, 1}, ends: pathLinks[0].ends}})
	here, far := nodes[0], nodes[1]
	t.Cleanup(func() {
		for _, node := range nodes {
			node.client.Close()
		}
	})
	uplink := pathUplink(t, here, pathUplinks[pathLeaf])
	ends := [2][2]netip.Prefix{
		{netip.MustParsePrefix("192.0.2.246/31"), gateway},
		{netip.MustParsePrefix("192.0.2.247/31"), source},
	}
	neighbor := labForwardingNeighbor(t, here, "ingress", 0, 2, ends, []netip.Prefix{route})
	peerState := t.TempDir()
	if err := far.ns.Do(func() error { return far.client.SetStateDir(peerState) }); err != nil {
		t.Fatalf("open peer state for withdrawal: %v", err)
	}
	run(t, here.loopbackNode, far.loopbackNode)
	waitFor(t, convergeBudget, "the sourced peer route", func() bool {
		_, verdict, _ := here.client.Mesh.Routes.Resolve(source.Addr(), destination.Addr())
		return verdict == netstack.RoutePeer
	})
	var routes *kernel.Reconciler
	if err := here.ns.Do(func() (err error) {
		routes, err = kernel.New(*here.cfg.ReconcilerTable(), here.client.KernelRuntime(), here.client.Mesh.Routes)
		return err
	}); err != nil {
		t.Fatalf("open sourced reconciler: %v", err)
	}
	here.client.SetReconciler(ReconcilerOf(routes))
	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	runner := netnstest.JoinThread(t, here.ns.Path)
	running.Go(func() {
		if err := runner.Do(func() error { return routes.Run(ctx) }); err != nil {
			t.Errorf("sourced reconciliation: %v", err)
		}
	})
	t.Cleanup(func() { routes.DropHold(); cancel(); running.Wait() })
	select {
	case <-routes.FirstPass():
	case <-time.After(convergeBudget):
		t.Fatal("sourced admission did not complete")
	}
	if err := routes.FirstPassError(); err != nil {
		t.Fatalf("sourced admission failed: %v", err)
	}
	var receiver, sender *net.UDPConn
	if err := far.ns.Do(func() (err error) {
		receiver, err = net.ListenUDP("udp6", net.UDPAddrFromAddrPort(netip.AddrPortFrom(destination.Addr(), lineListen)))
		return err
	}); err != nil {
		t.Fatalf("listen on peer: %v", err)
	}
	defer receiver.Close()
	if err := neighbor.ns.Do(func() (err error) {
		sender, err = net.ListenUDP("udp6", &net.UDPAddr{IP: source.Addr().AsSlice()})
		return err
	}); err != nil {
		t.Fatalf("listen on ingress neighbor: %v", err)
	}
	defer sender.Close()
	peer := net.UDPAddrFromAddrPort(netip.AddrPortFrom(destination.Addr(), lineListen))
	payload := []byte("forwarded sourced ingress")
	if _, err := sender.WriteToUDP(payload, peer); err != nil {
		t.Fatalf("send from the separate ingress link: %v", err)
	}
	if err := receiver.SetReadDeadline(time.Now().Add(convergeBudget)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 256)
	n, from, err := receiver.ReadFromUDP(got)
	if err != nil || !bytes.Equal(got[:n], payload) || from.AddrPort().Addr() != source.Addr() {
		t.Fatalf("forwarded ingress did not reach the sourced peer: payload %q, source %v, error %v", got[:n], from, err)
	}
	if err := far.ns.Do(func() error {
		_, err := far.client.Down(context.Background())
		return err
	}); err != nil {
		t.Fatalf("withdraw the peer: %v", err)
	}
	waitFor(t, convergeBudget, "the sourced peer to withdraw", func() bool {
		_, verdict, _ := here.client.Mesh.Routes.Resolve(source.Addr(), destination.Addr())
		status, ok := routes.SourcedStatus()
		return verdict != netstack.RoutePeer && ok && len(status.Answers) == 1 &&
			!status.Answers[0].From.IsValid() && status.Answers[0].Kind == "refused"
	})
	var lookup error
	if err := here.ns.Do(func() error {
		_, lookup = kernel.RouteGet(source.Addr(), destination.Addr(), "vac")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(lookup, unix.ENETUNREACH) && !errors.Is(lookup, unix.EHOSTUNREACH) {
		t.Errorf("withdrawn forwarded source was not refused: %v", lookup)
	}
	_, err = sender.WriteToUDP([]byte("withdrawn forwarded ingress"), peer)
	if err != nil && !errors.Is(err, unix.ENETUNREACH) && !errors.Is(err, unix.EHOSTUNREACH) {
		t.Fatalf("send after withdrawal: %v", err)
	}
	if err := receiver.SetReadDeadline(time.Now().Add(3 * labRetry)); err != nil {
		t.Fatal(err)
	}
	n, _, err = receiver.ReadFromUDP(got)
	if err == nil || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("withdrawn forwarded ingress reached the peer: %q, error %v", got[:n], err)
	}
	if leaked := pathToward(uplink, destination.Addr()); leaked != 0 {
		t.Errorf("%d withdrawn forwarded sourced packets escaped to the uplink", leaked)
	}
}
