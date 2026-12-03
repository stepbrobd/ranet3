// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package pf

import "testing"

func TestSkippedListingRefusesIncompleteEvidence(t *testing.T) {
	for _, listing := range []string{
		"lo0 (skip)\nif1 (sk",
		"lo0 (skip)\nif1",
		"lo0 (skip)\nif1 (skip)",
		"",
	} {
		t.Run(listing, func(t *testing.T) {
			ctl := Ctl{run: func(_ string, _ ...string) (string, error) { return listing, nil }}
			if skipped, err := ctl.Skipped(); err == nil {
				t.Errorf("incomplete interface listing %q accepted as %q", listing, skipped)
			}
		})
	}
}
