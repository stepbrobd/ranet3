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

			boot := neighborHoldNow
			at := boot()
			neighborHoldNow = func() time.Duration { return at + simulatedSleep }
			t.Cleanup(func() { neighborHoldNow = boot })
			s.mu.Lock()
			beforeSweep := n.linkCost(time.Now(), s.cost)
			s.sweepExpiredLocked(time.Now())
			cost := n.linkCost(time.Now(), s.cost)
			timedOut := n.helloTimedOut
			s.mu.Unlock()
			if beforeSweep != MetricInfinity {
				t.Errorf("first check after sleep: cost = %d, want infinity", beforeSweep)
			}
			if cost != MetricInfinity || timedOut != tc.wantTimedOut {
				t.Errorf("after sleep: cost = %d, hello timed out = %v, want infinity and %v", cost, timedOut, tc.wantTimedOut)
			}
			if peer, verdict, _ := s.mesh.Routes.Resolve(netip.MustParseAddr("192.0.2.1"), dest.Addr()); verdict == netstack.RoutePeer && peer == n.peer {
				t.Error("stale route still forwards to the vanished neighbor")
			}
		})
	}
}

func TestNeighborWallStepKeepsLiveRoute(t *testing.T) {
	s, n, _ := captureSpeaker(t, Config{})
	dest := netip.MustParsePrefix("2001:db8:1::/48")
	s.Receive(n.peer, buildPacket(n.addr, multicastGroup, EncodePacket([]RawTLV{
		EncodeHello(Hello{Seqno: 1, Interval: 100}),
		EncodeIHU(IHU{RxCost: 96, Interval: 100}),
	})))
	s.Receive(n.peer, routePacket(dest, 1, 96, 6000))
	if peer, verdict, _ := s.mesh.Routes.Resolve(netip.MustParseAddr("192.0.2.1"), dest.Addr()); verdict != netstack.RoutePeer || peer != n.peer {
		t.Fatal("fresh neighbor did not install its route")
	}

	s.mu.Lock()
	s.sweepExpiredLocked(time.Now().Round(0).Add(simulatedSleep))
	cost := n.linkCost(time.Now(), s.cost)
	timedOut := n.helloTimedOut
	s.mu.Unlock()
	if timedOut || cost == MetricInfinity {
		t.Errorf("wall step withdrew live neighbor: timed out = %v, cost = %d", timedOut, cost)
	}
	if peer, verdict, _ := s.mesh.Routes.Resolve(netip.MustParseAddr("192.0.2.1"), dest.Addr()); verdict != netstack.RoutePeer || peer != n.peer {
		t.Error("wall step withdrew live route")
	}
}
