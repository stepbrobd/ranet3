// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package esp

import (
	"strings"
	"testing"
)

func TestNewESPAEADRejectsWrongKeyLengths(t *testing.T) {
	for _, suite := range []struct {
		name     string
		id, bits uint16
		keyLen   int
	}{
		{"aes-128", ENCRAESGCM16, 128, 16 + 4},
		{"aes-192", ENCRAESGCM16, 192, 24 + 4},
		{"aes-256", ENCRAESGCM16, 256, 32 + 4},
		{"chacha-0", ENCRChaCha20Poly1305, 0, 32 + 4},
		{"chacha-256", ENCRChaCha20Poly1305, 256, 32 + 4},
	} {
		t.Run(suite.name, func(t *testing.T) {
			for _, length := range []struct {
				name  string
				delta int
			}{{"short", -1}, {"long", 1}} {
				t.Run(length.name, func(t *testing.T) {
					aead, _, err := newESPAEAD(suite.id, suite.bits, make([]byte, suite.keyLen+length.delta))
					if err == nil || !strings.Contains(err.Error(), "key length") || aead != nil {
						t.Errorf("key of %d bytes returned error %v, want key length error and no AEAD", suite.keyLen+length.delta, err)
					}
				})
			}
		})
	}
}
