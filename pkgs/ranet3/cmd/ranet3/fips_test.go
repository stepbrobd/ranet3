// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"crypto/fips140"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/logtest"
)

func TestFIPSOnlyCheck(t *testing.T) {
	if !errors.Is(checkFIPSOnly(true), errFIPSOnly) {
		t.Error("enforced FIPS-only did not return its named refusal")
	}
	if err := checkFIPSOnly(false); err != nil {
		t.Errorf("unenforced FIPS returned %v", err)
	}
}

func TestFIPSOnlyRefusesBeforeStartup(t *testing.T) {
	if !fips140.Enforced() {
		t.Skip("requires GOFIPS140 and GODEBUG=fips140=only")
	}
	var written strings.Builder
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(&written, nil)))
	loaded := false
	s := stages{load: func(string) (*config.Config, error) {
		loaded = true
		return nil, errors.New("config load reached")
	}}
	code := startDaemon(options{}, s)
	if code != 1 || loaded {
		t.Errorf("start returned %d and loaded config %v, want refusal before any startup work", code, loaded)
	}
	cmd := daemonCommand(func(opts options) int { return startDaemon(opts, s) })
	cmd.SilenceErrors = true
	cmd.SilenceUsage = true
	cmd.SetArgs([]string{"--config", "missing.toml"})
	if err := cmd.Execute(); err == nil || !errors.Is(err, exitCode(1)) || loaded {
		t.Errorf("daemon command returned %v and loaded config %v, want the same refusal", err, loaded)
	}
	for _, part := range []string{"fips140=only", "SHA-1 NAT detection", "AES-GCM arbitrary IV", "no FIPS-only path is supported"} {
		if !strings.Contains(written.String(), part) {
			t.Errorf("startup refusal %q does not name %q", written.String(), part)
		}
	}
}
