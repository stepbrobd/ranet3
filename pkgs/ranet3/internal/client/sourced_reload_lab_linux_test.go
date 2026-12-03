// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestTUNSourcedReloadProtectsNewAnnouncedForwardedSource(t *testing.T) {
	oldSource := netip.MustParsePrefix("2001:db8:40::1/128")
	newSource := netip.MustParsePrefix("2001:db8:41::1/128")
	destination := netip.MustParseAddr("2001:db8:99::9")
	nodes := startLab(t, []labSpec{{announce: []string{oldSource.String()}, forwards: true, change: func(cfg *config.Config) {
		cfg.Cap.Table = &kernel.Table{Sourced: &kernel.Sourced{To: []schema.Prefix{schema.MustPrefix("2001:db8:99::/96")}}}
	}}, {}}, []labLink{{places: [2]int{0, 1}, ends: pathLinks[0].ends}})
	node := nodes[0]
	t.Cleanup(func() {
		for _, peer := range nodes {
			peer.client.Close()
		}
	})
	uplink := pathUplink(t, node, pathUplinks[pathLeaf])
	neighbor := vethHost(t, node.ns, "sourcein", "sourceout", pathNeighbors[pathForwarded])
	hostDefaults(t, neighbor, "sourceout", pathNeighbors[pathForwarded][0][0].Addr(), pathNeighbors[pathForwarded][0][1].Addr())
	if err := neighbor.Do(func() error {
		link, err := netnstest.OpenNetlink()
		if err != nil {
			return err
		}
		defer link.Close()
		return link.AddAddresses("lo", newSource)
	}); err != nil {
		t.Fatalf("give the neighboring host its announced source: %v", err)
	}
	var routes *kernel.Reconciler
	if err := node.ns.Do(func() (err error) {
		routes, err = kernel.New(*node.client.config().ReconcilerTable(), node.client.KernelRuntime(), node.client.Mesh.Routes)
		return err
	}); err != nil {
		t.Fatalf("start sourced reconciliation: %v", err)
	}
	node.client.SetReconciler(ReconcilerOf(routes))
	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	runner := netnstest.JoinThread(t, node.ns.Path)
	running.Go(func() {
		if err := runner.Do(func() error { return routes.Run(ctx) }); err != nil {
			t.Errorf("sourced reconciliation: %v", err)
		}
	})
	t.Cleanup(func() { cancel(); running.Wait() })
	waitFor(t, convergeBudget, "the first sourced pass", func() bool {
		status, ok := routes.SourcedStatus()
		return ok && status.State != "failing" && status.Supported > 0
	})
	send := func() {
		t.Helper()
		if err := neighbor.Do(func() (err error) {
			conn, err := net.DialUDP("udp6", net.UDPAddrFromAddrPort(netip.AddrPortFrom(newSource.Addr(), 0)),
				net.UDPAddrFromAddrPort(netip.AddrPortFrom(destination, 9000)))
			if err != nil {
				return err
			}
			defer conn.Close()
			_, err = conn.Write([]byte("forwarded sourced reload"))
			return err
		}); err != nil {
			t.Fatalf("send from the separate ingress: %v", err)
		}
	}
	forwarded := false
	for deadline := time.Now().Add(convergeBudget); time.Now().Before(deadline); {
		send()
		if pathToward(uplink, destination) > 0 {
			forwarded = true
			break
		}
	}
	if !forwarded {
		var route kernel.MatchedRoute
		err := node.ns.Do(func() (err error) {
			route, err = kernel.RouteGet(newSource.Addr(), destination, "sourcein")
			return err
		})
		t.Fatalf("the unannounced source did not forward by the uplink before reload: lookup %+v, %v", route, err)
	}
	next := *node.client.config()
	next.Cap.Route = &babel.Routes{Announce: announce(oldSource.String(), newSource.String())}
	writeConfig(t, node.configPath, &next)
	if err := node.ns.Do(func() error { return node.client.ReloadFrom(node.configPath) }); err != nil {
		t.Fatalf("reload the new announcement: %v", err)
	}
	send()
	if got := pathToward(uplink, destination); got != 0 {
		t.Errorf("%d datagrams from the newly announced source were forwarded out of the uplink after reload", got)
	}
	var lookup error
	if err := node.ns.Do(func() error {
		_, lookup = kernel.RouteGet(newSource.Addr(), destination, "sourcein")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(lookup, unix.ENETUNREACH) {
		t.Errorf("the forwarded sourced lookup was not refused after reload: %v", lookup)
	}
	after, ok := routes.SourcedStatus()
	if !ok || after.State != "active" {
		t.Errorf("sourced readback after reload: %+v, present %v", after, ok)
	}
}
