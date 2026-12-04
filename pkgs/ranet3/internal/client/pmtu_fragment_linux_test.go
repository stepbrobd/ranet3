// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"errors"
	"math"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/esp"
	"ranet3.com/pkgs/ranet3/transport"
)

const fragmentRetryWait = 2 * time.Second

func TestFragmentRefusalKeepsPathDegradedUntilRetry(t *testing.T) {
	for _, initial := range []bool{true, false} {
		name := "after a report"
		if initial {
			name = "at start"
		}
		t.Run(name, func(t *testing.T) {
			r := probingRig(t, loopbackHub(t), "127.0.0.1:4500", driverProbeTimeout, carrying(math.MaxInt))
			var attempts atomic.Int32
			var refused atomic.Bool
			refused.Store(true)
			r.driver.fragment = func(on bool) error {
				if on && refused.Load() {
					attempts.Add(1)
					return unix.EPERM
				}
				return r.mux.Fragment(on)
			}
			if initial {
				r.serve(t, 1400, esp.Inner(1300, 20))
			} else {
				r.serve(t, 1402, math.MaxInt)
				r.waitBudget(t, 1402)
				r.driver.reports <- &transport.PathMTUError{Endpoint: r.mux.Endpoint(), MTU: 1300}
			}
			waitFor(t, fragmentRetryWait, "fragmentation to be retried", func() bool { return attempts.Load() >= 2 })
			if got := searchRecord(r.bus); slices.Contains(got, "under the floor true") {
				t.Fatalf("failed fragmentation recorded floor: %q", got)
			}
			if got := r.driver.peer.MTU(); got == floor {
				t.Errorf("failed fragmentation published the floor budget %d", got)
			}
			if !r.mux.DontFragment() {
				t.Error("failed fragmentation changed the socket mode")
			}
			if err := r.driver.transmit([][]byte{make([]byte, floor)}); !errors.Is(err, errPathDegraded) {
				t.Errorf("the degraded path sent without fragmentation or returned %v, want %v", err, errPathDegraded)
			}
			refused.Store(false)
			waitFor(t, pathWait, "fragmentation to enable and publish the floor", func() bool {
				return !r.mux.DontFragment() && r.driver.peer.MTU() == floor &&
					slices.Contains(searchRecord(r.bus), "under the floor true") &&
					slices.ContainsFunc(searchRecord(r.bus), func(record string) bool { return strings.HasSuffix(record, "to 1280 by floor") })
			})
			var floors, budgets int
			for _, record := range searchRecord(r.bus) {
				if record == "under the floor true" {
					floors++
				}
				if strings.HasSuffix(record, "to 1280 by floor") {
					budgets++
				}
			}
			if floors != 1 || budgets != 1 {
				t.Errorf("successful fragmentation recorded %d floor entries and %d floor budgets, want one each", floors, budgets)
			}
		})
	}
}
