// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin && !ios

package main

import (
	"errors"
	"math"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/egress/userspace"
)

func TestExitLimitsUsesGoLimitWhenPhysicalMemoryReadFails(t *testing.T) {
	readErr := errors.New("physical memory unavailable")
	called := false
	limits, err := exitLimits(1<<30, 256<<20, 1<<20, func() (userspace.Memory, error) {
		called = true
		return userspace.Memory{}, readErr
	})
	if err != nil {
		t.Fatal(err)
	}
	if called {
		t.Error("read physical memory despite the given Go limit")
	}
	if limits.From != userspace.FromGoLimit || limits.Budget != 384<<20 {
		t.Errorf("budget %d from %s, want 384 MiB from Go's limit", limits.Budget, limits.From)
	}
}

func TestExitLimitsRefusesWithoutEitherMemorySource(t *testing.T) {
	readErr := errors.New("physical memory unavailable")
	for _, c := range []struct {
		name  string
		limit int64
		read  func() (userspace.Memory, error)
		want  error
	}{
		{"unset limit and failed read", math.MaxInt64, func() (userspace.Memory, error) { return userspace.Memory{}, readErr }, readErr},
		{"zero limit and failed read", 0, func() (userspace.Memory, error) { return userspace.Memory{}, readErr }, readErr},
		{"unset limit and no physical memory", math.MaxInt64, func() (userspace.Memory, error) { return userspace.Memory{}, nil }, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			limits, err := exitLimits(c.limit, 0, 1<<20, c.read)
			if limits != (userspace.Limits{}) {
				t.Errorf("refused with limits %+v, want none", limits)
			}
			if c.want != nil {
				if !errors.Is(err, c.want) {
					t.Errorf("refused with %v, want physical read error", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "neither Go's memory limit nor the host's physical memory") {
				t.Errorf("refused with %v, want neither memory source", err)
			}
		})
	}
}
