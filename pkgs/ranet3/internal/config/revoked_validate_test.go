// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package config

import (
	"crypto/ed25519"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/identity"
)

func TestValidateRevokedKeys(t *testing.T) {
	cfg := Config{
		Node: identity.MustParse("example/laptop"),
		Auth: Auth{Key: "key.pem", Trust: "trust.json"},
		Link: Link{Port: 13000, Endpoints: []Endpoint{{Serial: "0", Family: "ip4"}}},
		Dial: Dial{All: true},
	}
	keys := make([]RevokedKey, 65)
	for i := range keys {
		seed := make([]byte, ed25519.SeedSize)
		seed[0] = byte(i)
		keys[i] = RevokedKey{Key: authorityText(t, ed25519.NewKeyFromSeed(seed).Public()), Height: 1}
	}

	cfg.Auth.Revoked = keys[:64]
	if err := cfg.Validate(); err != nil {
		t.Fatalf("64 distinct revoked keys: %v", err)
	}
	cfg.Auth.Revoked = keys
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "auth.revoked") {
		t.Fatalf("accepted 65 distinct revoked keys: %v", err)
	}
	cfg.Auth.Revoked = []RevokedKey{{Key: "not base64", Height: 1}}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "auth.revoked") {
		t.Fatalf("accepted invalid revoked key: %v", err)
	}
}
