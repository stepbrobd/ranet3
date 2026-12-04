// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"testing"
)

func TestSignedPayloadRejectsOverlongWireWidths(t *testing.T) {
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x54}, ed25519.SeedSize))
	der, err := x509.MarshalPKIXPublicKey(private.Public())
	if err != nil {
		t.Fatal(err)
	}
	mesh := MeshID{6: 0x70, 8: 0x80}
	for _, test := range []struct {
		name     string
		height   uint64
		previous []byte
		mesh     []byte
		want     string
	}{
		{"mesh", 1, nil, append(mesh[:], 0x42), "trust: signed payload: trust: mesh has 17 bytes, want 16"},
		{"previous", 2, bytes.Repeat([]byte{0x42}, 33), mesh[:], "trust: signed payload: trust: previous has 33 bytes, want 32"},
	} {
		t.Run(test.name, func(t *testing.T) {
			body, err := marshalCBOR(payloadWire{
				Height:   test.height,
				Previous: test.previous,
				Mesh:     test.mesh,
				Document: cborDocument{Nodes: []cborNode{{Name: "example/a", Key: der, Endpoints: []Endpoint{}}}},
			})
			if err != nil {
				t.Fatal(err)
			}
			file, authority := signTestFile(t, body, private, algorithmEd25519)
			if _, err := AuthenticateSignedFile(file, []AuthorityKey{authority}); err == nil || err.Error() != test.want {
				t.Fatalf("authenticated malformed wire: %v, want %q", err, test.want)
			}
		})
	}
}

func TestReadJSONRejectsEscapedDuplicateNames(t *testing.T) {
	const body = `{"nodes":[],"\u006eodes":[]}`
	if _, err := ReadJSON([]byte(body)); err == nil {
		t.Fatal("accepted duplicate JSON member after unescaping its name")
	}
}
