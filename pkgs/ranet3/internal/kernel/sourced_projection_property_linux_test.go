// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"math/rand/v2"
	"net/netip"
	"testing"

	"ranet3.com/pkgs/ranet3/schema"
)

// The oracle orders the original pairs directly, without the projection's
// clipping, deduplication or production winner helper.
func sourcedOracle(routes []Route, source, target netip.Addr) int {
	best := -1
	for i, route := range routes {
		if route.Cover || route.Destination.Bits() == 0 || !route.Destination.Contains(target) ||
			route.Source.IsValid() && !route.Source.Contains(source) {
			continue
		}
		if best < 0 || route.Destination.Bits() > routes[best].Destination.Bits() ||
			route.Destination.Bits() == routes[best].Destination.Bits() &&
				(max(0, route.Source.Bits()) > max(0, routes[best].Source.Bits()) ||
					max(0, route.Source.Bits()) == max(0, routes[best].Source.Bits()) && route.Metric < routes[best].Metric) {
			best = i
		}
	}
	if best < 0 {
		return 0
	}
	if routes[best].Unreachable {
		return 1
	}
	if routes[best].Throw {
		return 2
	}
	return 3
}

func TestSourcedProjectionPreservesDestinationThenSourceOrdering(t *testing.T) {
	random := rand.New(rand.NewPCG(73, 119))
	source, destination := prefix("2001:db8:40::/124"), prefix("2001:db8:64::/124")
	at := func(base netip.Addr, n int) netip.Addr {
		for range n {
			base = base.Next()
		}
		return base
	}
	for fixture := range 128 {
		routes := []Route{{Destination: netip.PrefixFrom(destination.Addr(), 120), Metric: defaultIPv6Metric}}
		for i := 1; i < 9; i++ {
			bits := 120
			switch random.IntN(3) {
			case 1:
				bits = 122
			case 2:
				bits = 126
			}
			route := Route{Destination: netip.PrefixFrom(at(destination.Addr(), random.IntN(16)), bits).Masked()}
			switch random.IntN(5) {
			case 1:
				route.Source = netip.PrefixFrom(source.Addr(), 120)
			case 2:
				route.Source = source
			case 3:
				route.Source = netip.PrefixFrom(at(source.Addr(), random.IntN(16)), 126).Masked()
			case 4:
				route.Source = prefix("2001:db8:42::/124")
			}
			switch random.IntN(3) {
			case 1:
				route.Unreachable = true
			case 2:
				route.Throw = true
			}
			route.Metric = routeMetric(route.Destination, route.Unreachable || route.Throw)
			routes = append(routes, route)
		}
		for shape := range 3 {
			sources := map[netip.Prefix]struct{}{}
			switch shape {
			case 0:
				sources[source] = struct{}{}
				sources[netip.PrefixFrom(at(source.Addr(), 4), 126)] = struct{}{}
			case 1:
				sources[netip.PrefixFrom(source.Addr(), 126)] = struct{}{}
				sources[netip.PrefixFrom(at(source.Addr(), 8), 126)] = struct{}{}
			case 2:
				sources[netip.PrefixFrom(at(source.Addr(), 7), 128)] = struct{}{}
			}
			r := &Reconciler{table: Table{Sourced: &Sourced{To: []schema.Prefix{schema.PrefixFrom(destination)}}}, sourcedSources: sources}
			projected := r.sourcedProjection(routes)
			if len(projected) > 2*len(routes) {
				t.Fatal("source-root expansion exceeded two rows per mesh key")
			}
			for s := source.Addr(); source.Contains(s); s = s.Next() {
				supported := false
				for region := range sources {
					supported = supported || region.Contains(s)
				}
				if !supported {
					continue
				}
				for d := destination.Addr(); destination.Contains(d); d = d.Next() {
					want := sourcedOracle(routes, s, d)
					if got := sourcedOracle(projected, s, d); got != want {
						t.Fatalf("fixture %d shape %d changed a prefix-pair decision: got %d want %d", fixture, shape, got, want)
					}
				}
			}
		}
	}
}
