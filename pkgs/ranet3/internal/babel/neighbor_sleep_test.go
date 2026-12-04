// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"net/netip"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/netstack"
)

const simulatedSleep = 4 * time.Second

func TestNeighborSleepWithdrawsStaleRoutes(t *testing.T) {
	for _, tc := range []struct {
		name          string
		helloInterval uint16
		ihuInterval   uint16
		wantTimedOut  bool
	}{
		{"hello", 100, 1000, true},
		{"ihu", 1000, 100, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, n, _ := captureSpeaker(t, Config{})
			dest := netip.MustParsePrefix("2001:db8:1::/48")
			s.Receive(n.peer, buildPacket(n.addr, multicastGroup, EncodePacket([]RawTLV{
				EncodeHello(Hello{Seqno: 1, Interval: tc.helloInterval}),
				EncodeIHU(IHU{RxCost: 96, Interval: tc.ihuInterval}),
			})))
			s.Receive(n.peer, routePacket(dest, 1, 96, 6000))
			if peer, verdict, _ := s.mesh.Routes.Resolve(netip.MustParseAddr("192.0.2.1"), dest.Addr()); verdict != netstack.RoutePeer || peer != n.peer {
				t.Fatalf("fresh neighbor did not install its route: %v", s.mesh.Routes.Debug())
			}

			neighborWallNow = func(now time.Time) time.Time { return now.Round(0).Add(simulatedSleep) }
			defer func() { neighborWallNow = func(now time.Time) time.Time { return now.Round(0) } }()
			s.mu.Lock()
			s.sweepExpiredLocked(time.Now())
			cost := n.linkCost(time.Now(), s.cost)
			timedOut := n.helloTimedOut
			s.mu.Unlock()
			if cost != MetricInfinity || timedOut != tc.wantTimedOut {
				t.Errorf("after sleep: cost = %d, hello timed out = %v, want infinity and %v", cost, timedOut, tc.wantTimedOut)
			}
			if peer, verdict, _ := s.mesh.Routes.Resolve(netip.MustParseAddr("192.0.2.1"), dest.Addr()); verdict == netstack.RoutePeer && peer == n.peer {
				t.Error("stale route still forwards to the vanished neighbor")
			}
		})
	}
}
