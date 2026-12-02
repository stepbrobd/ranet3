// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import "errors"

// ConflictEvidence keeps both signed snapshots and their verifying keys.
type ConflictEvidence struct {
	Held, Offered StoreImage
}

type conflictWire struct {
	Held    []byte `cbor:"1,keyasint"`
	Offered []byte `cbor:"2,keyasint"`
}

func (e ConflictEvidence) validate() error {
	if e.Held.Verified == nil || e.Offered.Verified == nil {
		return errors.New("trust: conflict evidence needs two verified snapshots")
	}
	held, offered := e.Held.Verified, e.Offered.Verified
	if held.Payload.Mesh == offered.Payload.Mesh &&
		(held.Payload.Height == offered.Payload.Height && held.Digest != offered.Digest ||
			offered.Payload.Height == held.Payload.Height+1 && offered.Payload.Previous != nil && *offered.Payload.Previous != held.Digest) {
		return nil
	}
	return errors.New("trust: snapshots do not demonstrate a conflict or wrong parent")
}

// EncodeConflict writes one bounded pair, without any unsigned inventory.
func EncodeConflict(evidence ConflictEvidence) ([]byte, error) {
	if err := evidence.validate(); err != nil {
		return nil, err
	}
	held, err := EncodeStore(evidence.Held)
	if err != nil {
		return nil, err
	}
	offered, err := EncodeStore(evidence.Offered)
	if err != nil {
		return nil, err
	}
	return marshalCBOR(conflictWire{Held: held, Offered: offered})
}

// DecodeConflict verifies both stored signatures before exposing their payloads.
func DecodeConflict(raw []byte) (ConflictEvidence, error) {
	var evidence ConflictEvidence
	if len(raw) > MaxConflictBytes {
		return evidence, errors.New("trust: conflict evidence exceeds its size limit")
	}
	var wire conflictWire
	if err := unmarshalCBOR(raw, &wire); err != nil {
		return evidence, err
	}
	var err error
	evidence.Held, err = DecodeStore(wire.Held)
	if err != nil {
		return evidence, err
	}
	evidence.Offered, err = DecodeStore(wire.Offered)
	if err != nil {
		return evidence, err
	}
	return evidence, evidence.validate()
}
