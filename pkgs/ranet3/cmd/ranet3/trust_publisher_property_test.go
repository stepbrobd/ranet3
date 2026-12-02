// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package main

import (
	"encoding/binary"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/pbt"
)

func TestTrustPublisherJournalReservationModel(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		count := hegel.Draw(ht, pbt.Spanning(1, 24))
		burns := hegel.Draw(ht, pbt.Spanning(0, 7))
		var raw []byte
		appendRecord := func(state byte, height uint64, digest [32]byte) {
			var record [41]byte
			record[0] = state
			binary.BigEndian.PutUint64(record[1:9], height)
			copy(record[9:], digest[:])
			raw = append(raw, record[:]...)
		}
		var height uint64
		used := make(map[uint64]bool)
		for step := range count {
			height++
			if used[height] {
				t.Fatal("model reused a reservation")
			}
			used[height] = true
			digest := [32]byte{byte(step + 1)}
			appendRecord('p', height, digest)
			burn := step > 0 && burns&(1<<uint(step%3)) != 0
			state := byte('c')
			if burn {
				state = 'b'
			}
			appendRecord(state, height, digest)
			parsed, err := parsePublisherJournal(raw)
			if err != nil || parsed.height != height || parsed.state != state {
				t.Fatalf("valid reservations rejected: %+v %v", parsed, err)
			}
			duplicate := append([]byte(nil), raw...)
			duplicate = append(duplicate, raw[len(raw)-82:len(raw)-41]...)
			if _, err := parsePublisherJournal(duplicate); err == nil {
				t.Fatal("accepted a second reservation at a used height")
			}
			if burn {
				height++
			}
		}
		if _, err := parsePublisherJournal(raw[:len(raw)-1]); err == nil {
			t.Fatal("accepted a torn issuance record")
		}
	})
}
