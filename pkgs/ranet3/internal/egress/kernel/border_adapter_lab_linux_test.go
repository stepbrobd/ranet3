// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"net/netip"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/netstack"
)

func TestTUNBorderRouteAdapterHoldsUntilArrivalCanBeFiltered(t *testing.T) {
	lab := startOrderLab(t, orderBlockClasses())
	prefix := netip.MustParsePrefix("198.51.100.80/28")
	host := prefix.Addr().Next()
	before := lab.installed()
	lab.moveGeneration()
	lab.be.holdRules.Store(int64(orderHold))
	lab.routes.Set(netip.Prefix{}, prefix, lab.peer)
	lab.awaitHold("route before the none set is written", prefix)
	if got := lab.installed(); got != before {
		t.Fatalf("the real route adapter installed %d routes before the filter admitted the route, want %d", got, before)
	}
	if entered, dropped := lab.send(host); entered || dropped != 0 {
		t.Fatalf("packet arrived before the route was admitted: tun %v, drops %d", entered, dropped)
	}
	lab.awaitInstalled("route after the none set is written", before+1)
	if entered, dropped := lab.send(host); entered || dropped != 1 {
		t.Fatalf("packet missed the entry filter after the route arrived: tun %v, drops %d", entered, dropped)
	}
	if _, verdict, _ := lab.routes.Resolve(netip.Addr{}, host); verdict != netstack.RoutePeer {
		t.Fatalf("the admitted packet had no learned peer route: %v", verdict)
	}
}
