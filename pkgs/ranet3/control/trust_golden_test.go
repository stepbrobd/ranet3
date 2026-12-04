// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"strings"
	"testing"

	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

func TestTrustRendersAsTheGoldenFiles(t *testing.T) {
	height, refusedHeight := uint64(3), uint64(4)
	nodes, organizations, shared := 2, 1, 1
	info := TrustDebug{
		Path:          trustPath,
		Height:        &height,
		Previous:      "0a0b",
		Digest:        "0c0d",
		Algorithm:     "Ed25519",
		Key:           "SHA256:AAAA",
		ReadAt:        "2026-12-04T12:00:00Z",
		Nodes:         &nodes,
		Organizations: &organizations,
		Shared:        &shared,
		Document:      &trustdoc.Document{Nodes: []trustdoc.Node{}},
		Refused: &TrustRefusalView{
			Reason:     "older",
			At:         "2026-12-04T12:01:00Z",
			Height:     &refusedHeight,
			Digest:     "0e0f",
			HeldHeight: &height,
			HeldDigest: "0c0d",
		},
	}

	goldenJSON(t, "trust.json", info)
	var out strings.Builder
	RenderTrustDebug(&out, info)
	golden(t, "trust.txt", []byte(out.String()))
}
