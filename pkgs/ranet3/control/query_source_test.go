// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"net/netip"
	"strings"
	"testing"
)

func TestCoveringOrdersSourcesForWhois(t *testing.T) {
	address := netip.MustParseAddr("2001:db8:1::1")
	destination := netip.MustParsePrefix("2001:db8:1::/48")
	broad := netip.MustParsePrefix("2001:db8::/32")
	narrow := netip.MustParsePrefix("2001:db8:1::/48")
	routes := []Route{
		{Destination: destination, Via: "example/unsourced@0"},
		{Destination: destination, From: broad, Via: "example/broad@0"},
		{Destination: destination, From: narrow, Via: "example/narrow@0"},
	}

	covering := Covering(routes, address)
	want := []struct {
		from netip.Prefix
		via  string
	}{
		{narrow, "example/narrow@0"},
		{broad, "example/broad@0"},
		{netip.Prefix{}, "example/unsourced@0"},
	}
	if len(covering) != len(want) {
		t.Fatalf("matched %d routes, want %d", len(covering), len(want))
	}
	for i, route := range covering {
		if route.Destination != destination || route.From != want[i].from || route.Via != want[i].via {
			t.Errorf("match %d is %+v, want destination %s, source %s via %s", i, route, destination, want[i].from, want[i].via)
		}
	}

	var out strings.Builder
	RenderWhois(&out, address, covering)
	if first := address.String() + " is in " + destination.String() + " via example/narrow@0\n"; !strings.HasPrefix(out.String(), first) {
		t.Errorf("whois begins with %q, want %q", out.String(), first)
	}
}
