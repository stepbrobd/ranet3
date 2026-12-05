// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"net/netip"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/netstack"
)

func TestLinkCostRTTThresholdSelectsOnlyFiniteRoutes(t *testing.T) {
	now := time.Now()
	params := DefaultCostParams()
	params.Quality = LinkQualityNone
	key := routeKey{dest: netip.MustParsePrefix("192.0.2.0/24")}

	for _, tc := range []struct {
		name     string
		reported uint16
		rtt      time.Duration
		extra    uint16
		want     uint16
	}{
		{"below RTT ceiling", 64510, 1024 * time.Millisecond, 0, 65534},
		{"at RTT ceiling", 64511, 1024 * time.Millisecond, 0, MetricInfinity},
		{"past RTT ceiling", 65000, 1024 * time.Millisecond, 0, MetricInfinity},
		{"same reported cost at minimum RTT", 65000, 10 * time.Millisecond, 0, 65000},
		{"extra keeps a finite cost finite", 64510, 1024 * time.Millisecond, 1, 65534},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := &neighborState{
				peer: &netstack.Peer{ID: "peer"}, alive: true,
				lastHelloTime: now, lastHelloHold: neighborHoldNow(), helloInterval: time.Minute,
				haveReportedCost: true, reportedCost: tc.reported,
				ihuExpiry: now.Add(time.Minute), ihuHoldExpiry: neighborHoldNow() + time.Minute,
				haveRTT: true, measuredRTT: tc.rtt, extra: tc.extra,
			}
			if got := n.linkCost(now, params); got != tc.want {
				t.Fatalf("link cost = %d, want %d", got, tc.want)
			}
			var installed routeSelection
			rt := newRouteTable(func(got routeKey, sel routeSelection) {
				if got != key {
					t.Fatalf("installed route %v, want %v", got, key)
				}
				installed = sel
			})
			rt.cost = params
			rt.update(n, key, advertisement{routerID: [8]byte{1}, seqno: 1}, time.Minute, now)
			wantSelected := tc.want != MetricInfinity
			if got := rt.entries[key].selected; (got.neighbor == n) != wantSelected || (installed.neighbor == n) != wantSelected {
				t.Fatalf("selected %+v, installed %+v, want selectable %t", got, installed, wantSelected)
			}
		})
	}
}
