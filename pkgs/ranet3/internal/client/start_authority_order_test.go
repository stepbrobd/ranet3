// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/events"
)

func TestNewRefusesEmptyAuthorityBeforeCreatingStateDirectory(t *testing.T) {
	cfg, key, document := runtimeFixture(t)
	dir := signedRuntimeFixture(t, cfg, key, document)
	cfg.Auth.Authority = nil
	stateDir := filepath.Join(dir, "state")

	_, err := New(cfg, stateDir, events.New())
	if err == nil || err.Error() != "config: auth.authority must contain at least one key" {
		t.Fatalf("New error = %v, want empty authority refusal", err)
	}
	if _, err := os.Stat(stateDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("state directory stat error = %v, want not exist", err)
	}
}
