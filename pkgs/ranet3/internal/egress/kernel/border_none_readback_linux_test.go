// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/egress"
	meshkernel "ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/nftables"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestBorderNoneSetReadbackAfterAdmissionAndClose(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the native none-set path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	benchOpenTun(t, orderTun)

	routes := netstack.NewRouteTable()
	overlay := []schema.Prefix{schema.MustPrefix("203.0.113.0/24")}
	cfg := &egress.Border{Overlay: overlay}
	rt := egress.BorderRuntime{
		Tun:    orderTun,
		Inside: []string{orderTun, "lo"},
		Routes: routes.Changes(),
		Sets:   orderSets(orderBlockClasses(), routes),
	}
	filter, err := NewBorderFilter(cfg, rt)
	if err != nil {
		t.Fatalf("start the border filter: %v", err)
	}
	t.Cleanup(func() {
		if err := filter.Close(); err != nil {
			t.Errorf("close the border filter: %v", err)
		}
	})

	source := &heldSource{RouteSource: filter.Routes(routes)}
	meshTable := meshkernel.Table{Addresses: []schema.Prefix{schema.MustPrefix("203.0.113.1/32")}}
	router, err := meshkernel.New(meshTable, meshkernel.Runtime{Interface: orderTun}, source)
	if err != nil {
		t.Fatalf("start the route reconciler: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	routeDone := make(chan error, 1)
	go func() { routeDone <- router.Run(ctx) }()
	routerStopped := false
	stopRouter := func() {
		if routerStopped {
			return
		}
		cancel()
		if err := <-routeDone; err != nil {
			t.Errorf("stop the route reconciler: %v", err)
		}
		routerStopped = true
	}
	t.Cleanup(stopRouter)
	select {
	case <-router.FirstPass():
		if err := router.FirstPassError(); err != nil {
			t.Fatalf("the first route pass: %v", err)
		}
	case <-time.After(orderWait):
		t.Fatal("the first route pass did not end")
	}

	lab := &orderLab{t: t, source: source}
	before := lab.installed()
	lan := netip.MustParsePrefix("198.51.100.0/28")
	routes.Set(netip.Prefix{}, lan, &netstack.Peer{ID: "example/router"})
	filter.trigger = "routes"
	if err := filter.reconcile(); err != nil {
		t.Fatalf("admit the learned route: %v", err)
	}
	lab.awaitInstalled("the learned route", before+1)
	if !filter.Stats().Ready {
		t.Fatal("the filter is not ready after admitting the route")
	}

	reader, err := nftables.Dial()
	if err != nil {
		t.Fatalf("open a native set reader: %v", err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	set := borderSet(noneSet + "4")
	actual, err := set.Elements(reader, unix.NFPROTO_INET)
	if err != nil {
		t.Fatalf("read the installed none set: %v", err)
	}
	_, desired, _ := filter.desired()
	want := intervals(desired[set.Name])
	if !slices.EqualFunc(want, actual, func(a, b nftables.Interval) bool {
		return bytes.Equal(a.First, b.First) && bytes.Equal(a.Last, b.Last)
	}) {
		t.Error("the installed none set differs from the admitted route state")
	}

	stopRouter()
	if err := filter.Close(); err != nil {
		t.Fatalf("close the border filter: %v", err)
	}
	// close deletes the table and the set in it, so the read that found the
	// set above answers ENOENT once it is withdrawn
	actual, err = set.Elements(reader, unix.NFPROTO_INET)
	if err != nil && !errors.Is(err, unix.ENOENT) {
		t.Fatalf("read the none set after close: %v", err)
	}
	if len(actual) != 0 {
		t.Error("the none set still has elements after close")
	}
	tables, err := nftables.Tables(reader, nftables.Table)
	if err != nil {
		t.Fatalf("read the filter table after close: %v", err)
	}
	if len(tables) != 0 {
		t.Error("the filter table remains after close")
	}
}
