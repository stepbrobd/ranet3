// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"net/netip"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestAnnouncementKeepsRouteDefaultBesideEgressSID(t *testing.T) {
	cfg := &config.Config{
		Cap: config.Caps{
			Route: &babel.Routes{Announce: []schema.Announce{{Prefix: schema.MustPrefix("0.0.0.0/0")}}},
		},
	}
	egressNode(cfg, egressSegment("3fff:b:0:106::3", "3fff:a::/32"))
	if err := checkTrustBase(cfg); err != nil {
		t.Fatalf("Linux refused the configuration: %v", err)
	}

	c := &Client{}
	c.egressServes.Store(true)
	routes := c.announced(cfg, nil)
	defaultRoute := netip.MustParsePrefix("0.0.0.0/0")
	if !slices.ContainsFunc(routes, func(route babel.OriginatedRoute) bool { return route.Destination == defaultRoute }) {
		t.Errorf("announced %v without the cap.route default", routes)
	}
	sid := netip.MustParsePrefix("3fff:b:0:106::3/128")
	if !slices.ContainsFunc(routes, func(route babel.OriginatedRoute) bool { return route.Destination == sid }) {
		t.Errorf("announced %v without the egress SID", routes)
	}
}
