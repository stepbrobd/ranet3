// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"strings"
	"testing"
)

func TestSKRejectsWrongKeyLengths(t *testing.T) {
	for _, test := range []struct {
		name     string
		id, bits uint16
		keyLen   int
	}{
		{"aes-128", ENCR_AES_GCM_16, 128, 16 + 4},
		{"aes-192", ENCR_AES_GCM_16, 192, 24 + 4},
		{"aes-256", ENCR_AES_GCM_16, 256, 32 + 4},
		{"chacha-0", ENCR_CHACHA20_POLY1305, 0, 32 + 4},
		{"chacha-256", ENCR_CHACHA20_POLY1305, 256, 32 + 4},
	} {
		t.Run(test.name, func(t *testing.T) {
			suite := SASuite{EncrID: test.id, EncrKeyBits: test.bits}
			raw, err := encryptMessageIV(suite, make([]byte, test.keyLen), Header{}, nil, nil, make([]byte, 8))
			if err != nil {
				t.Fatal(err)
			}
			message, err := DecodeMessage(raw)
			if err != nil {
				t.Fatal(err)
			}
			for _, length := range []struct {
				name  string
				delta int
			}{{"short", -1}, {"long", 1}} {
				t.Run(length.name, func(t *testing.T) {
					key := make([]byte, test.keyLen+length.delta)
					t.Run("seal", func(t *testing.T) {
						sealed, err := sealMessage(suite, key, Header{}, nil, PayloadSK, []byte{0, 0, 0, 0}, []byte{0}, make([]byte, 8))
						if err == nil || !strings.Contains(err.Error(), "key length") || sealed != nil {
							t.Errorf("key of %d bytes returned error %v, want key length error and no message", len(key), err)
						}
					})
					t.Run("decrypt", func(t *testing.T) {
						first, plain, err := decryptMessagePlaintext(suite, key, raw, message)
						if err == nil || !strings.Contains(err.Error(), "key length") || first != PayloadNone || plain != nil {
							t.Errorf("key of %d bytes returned payload %d and error %v, want key length error and no plaintext", len(key), first, err)
						}
					})
				})
			}
		})
	}
}
