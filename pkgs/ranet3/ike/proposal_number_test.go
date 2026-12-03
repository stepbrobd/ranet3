// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import "testing"

func TestSelectIKEProposalRejectsNonsequentialNumbers(t *testing.T) {
	supported := Proposal{Protocol: ProtoIKE, Transforms: []Transform{encrAES128, prfSHA256, dhX25519}}
	unsupported := Proposal{Number: 1, Protocol: ProtoESP, Transforms: supported.Transforms}
	for _, tc := range []struct {
		name      string
		proposals []Proposal
	}{
		{"first is seven", []Proposal{{Number: 7, Protocol: supported.Protocol, Transforms: supported.Transforms}}},
		{"gap before supported proposal", []Proposal{unsupported, {Number: 3, Protocol: supported.Protocol, Transforms: supported.Transforms}}},
		{"duplicate", []Proposal{unsupported, {Number: 1, Protocol: supported.Protocol, Transforms: supported.Transforms}}},
		{"zero", []Proposal{{Number: 0, Protocol: supported.Protocol, Transforms: supported.Transforms}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if chosen, _, err := selectIKEProposal(EncodeSA(tc.proposals), DH_CURVE25519, Suites{}, false); err == nil {
				t.Fatalf("selected proposal %d from incorrectly numbered offer", chosen.Number)
			}
		})
	}

	supported.Number = 2
	chosen, _, err := selectIKEProposal(EncodeSA([]Proposal{unsupported, supported}), DH_CURVE25519, Suites{}, false)
	if err != nil || chosen.Number != 2 {
		t.Fatalf("numbered offer selected %d, %v, want proposal 2", chosen.Number, err)
	}
}
