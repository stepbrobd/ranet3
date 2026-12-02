// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package trust

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/pbt"
)

func TestConflictSignedRoundTrip(t *testing.T) {
	signer := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pbt.Check(t, func(ht *hegel.T) {
		height := uint64(hegel.Draw(ht, pbt.Spanning(1, 24)))
		successor := hegel.Draw(ht, pbt.Spanning(0, 1)) == 1
		payload, _ := payloadExample(t)
		payload.Height = height
		if height > 1 {
			payload.Previous = new([32]byte)
		}
		body, err := encodePayload(payload)
		if err != nil {
			t.Fatal(err)
		}
		held, key := signTestFile(t, body, signer, algorithmEd25519)
		first, err := VerifySignedFile(held, []AuthorityKey{key})
		if err != nil {
			t.Fatal(err)
		}
		if successor {
			payload.Height++
			payload.Previous = new([32]byte)
		} else {
			payload.Document.Nodes = []Node{{Name: "example/other", Endpoints: []Endpoint{}}}
		}
		offered, err := SignPayload(payload, signer)
		if err != nil {
			t.Fatal(err)
		}
		second, err := VerifySignedFile(offered, []AuthorityKey{key})
		if err != nil {
			t.Fatal(err)
		}
		evidence := ConflictEvidence{
			Held:    StoreImage{Signed: held, Signer: key, Verified: &first},
			Offered: StoreImage{Signed: offered, Signer: key, Verified: &second},
		}
		raw, err := EncodeConflict(evidence)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := DecodeConflict(raw)
		if err != nil || !bytes.Equal(decoded.Held.Signed, held) || !bytes.Equal(decoded.Offered.Signed, offered) {
			t.Fatalf("evidence changed signed bytes: %v", err)
		}
		raw[len(raw)-1] ^= 1
		if _, err := DecodeConflict(raw); err == nil {
			t.Fatal("accepted corrupted signed evidence")
		}
		evidence.Offered = evidence.Held
		if _, err := EncodeConflict(evidence); err == nil {
			t.Fatal("reported matching snapshots as a conflict")
		}
	})
}
