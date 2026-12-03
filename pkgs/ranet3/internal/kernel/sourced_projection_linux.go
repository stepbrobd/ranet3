// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"net/netip"
	"slices"
)

// Two fixed nonzero roots replace only wildcard sources. Admission rules, not
// mirror geometry, select the supported sources. Link and foreign FIB changes
// therefore cannot expand this representation.
var sourcedSourceRoots = [2]netip.Prefix{
	netip.PrefixFrom(netip.IPv6Unspecified(), 1),
	netip.PrefixFrom(netip.AddrFrom16([16]byte{0x80}), 1),
}

// source clipping gives every plain sibling a nonzero fallback source. A
// clipped key retains the original source preference before metric preference.
func (r *Reconciler) sourcedProjection(desired []Route) []Route {
	type key struct{ destination, source netip.Prefix }
	type selection struct{ index, bits int }
	selected := make(map[key]selection)
	var out []Route
	for original := range sourcedMirrors(r.table.Sourced.To, desired, r.rt.Overlay) {
		for _, region := range sourcedSourceRoots {
			if original.Source.IsValid() && !original.Source.Overlaps(region) {
				continue
			}
			route := original
			route.Source = region
			if original.Source.Bits() > region.Bits() {
				route.Source = original.Source
			}
			cell := key{route.Destination, route.Source}
			bits := max(0, original.Source.Bits())
			if previous, exists := selected[cell]; exists {
				if bits > previous.bits || bits == previous.bits && route.Metric < out[previous.index].Metric {
					out[previous.index] = route
					selected[cell] = selection{previous.index, bits}
				}
				continue
			}
			selected[cell] = selection{len(out), bits}
			out = append(out, route)
		}
	}
	slices.SortFunc(out, compareRoutes)
	return out
}

func sourcedAnchor(destination netip.Prefix) Route {
	return Route{Destination: destination, Metric: holdMetric - 1, Unreachable: true}
}
