// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux

package client

import (
	"errors"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestSourcedPlatformCheckLinux(t *testing.T) {
	cfg := &config.Config{Cap: config.Caps{Table: &kernel.Table{Sourced: &kernel.Sourced{To: []schema.Prefix{schema.MustPrefix("2001:db8:ffff::/48")}}}}}
	if err := refuseExitModeHere(cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Cap.Table.Sourced = nil
	if err := refuseExitModeHere(cfg); err != nil {
		t.Fatal(err)
	}
}

func TestReloadSourcedOwnAnnouncementIsReconciledOrRefused(t *testing.T) {
	first := schema.MustPrefix("2001:db8:40::1/128")
	second := schema.MustPrefix("2001:db8:41::1/128")
	for name, nextAnnouncements := range map[string][]schema.Announce{
		"another source": announce(first.String(), second.String()),
		"same destination, source-specific": {
			{Prefix: first, From: schema.MustPrefix("2001:db8:42::/64")},
		},
	} {
		for _, refuse := range []bool{false, true} {
			t.Run(name+"/refuse="+map[bool]string{false: "no", true: "yes"}[refuse], func(t *testing.T) {
				c, path, reconciler, bus := reloadOf(t, func(cfg *config.Config) {
					cfg.Cap.Table = &kernel.Table{Sourced: &kernel.Sourced{To: []schema.Prefix{schema.MustPrefix("2001:db8:99::/96")}}}
					cfg.Cap.Route = &babel.Routes{Announce: []schema.Announce{{Prefix: first}}}
				})
				old := c.config()
				next := *old
				next.Cap.Route = &babel.Routes{Announce: nextAnnouncements}
				before := c.speaker.Stats().Originated
				refusal := errors.New("kernel: sourced policy refused")
				if refuse {
					reconciler.refusal = refusal
				}
				writeConfig(t, path, &next)
				err := c.ReloadFrom(path)
				if len(reconciler.tables) != 1 || !slices.Equal(reconciler.announced[0], next.Routes().Announced()) {
					t.Fatalf("the sourced inputs did not reach the reconciler: tables %d, announcements %v", len(reconciler.tables), reconciler.announced)
				}
				if refuse {
					if !errors.Is(err, refusal) || c.config() != old || c.speaker.Stats().Originated != before ||
						lastReload(t, bus)["stage"] != "retable" {
						t.Errorf("refused sourced update changed serving state: error %v, config %v, originations %d, reload %v",
							err, c.config() == old, c.speaker.Stats().Originated, lastReload(t, bus))
					}
				} else if err != nil || c.config() == old {
					t.Errorf("accepted sourced update was not served: error %v, config changed %v", err, c.config() != old)
				}
			})
		}
	}
}
