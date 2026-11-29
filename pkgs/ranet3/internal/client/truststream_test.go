// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"ranet3.com/pkgs/ranet3/identity"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// two nodes take one signed stream, one by reload and one by a start from its store each time,
// and each is offered the height it missed after it has moved past it
func TestTrustTwoNodesOnOneSignedStreamTakeGapsAndRefuseOlderOffers(t *testing.T) {
	running := localTrustFixtureOf(t)
	restarting := localTrustFixtureOf(t)
	restarting.cfg.Node = identity.MustParse("example/gateway")
	restarting.cfg.Link.Endpoints[0].Serial = "1"
	restarting.cfg.Dial.To = []identity.Identity{identity.MustParse("example/local:0")}
	stream := map[uint64][]byte{1: running.first}
	proofs := map[uint64]trustdoc.Verified{1: running.firstProof}
	streamDir := t.TempDir()
	for height := uint64(2); height <= 4; height++ {
		parent := &TrustHeld{Verified: proofs[height-1]}
		path := filepath.Join(streamDir, fmt.Sprintf("height-%d.cose", height))
		signedSuccessor(t, path, parent, parent.Verified.Payload.Document)
		signed, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		proof, err := trustdoc.VerifySignedFile(signed, []trustdoc.AuthorityKey{running.oldKey})
		if err != nil || proof.Payload.Height != height {
			t.Fatalf("height %d: %+v, %v", height, proof.Payload, err)
		}
		stream[height], proofs[height] = signed, proof
	}
	type offer struct {
		height, holds uint64
		row           trustdoc.Row
	}
	for _, node := range []struct {
		name   string
		f      localTrustFixture
		starts bool
		offers []offer
	}{
		{"running", running, false, []offer{{1, 1, trustdoc.D2}, {2, 2, trustdoc.D7}, {4, 4, trustdoc.D8}, {3, 4, trustdoc.D4}}},
		{"restarting", restarting, true, []offer{{1, 1, trustdoc.D2}, {3, 3, trustdoc.D8}, {4, 4, trustdoc.D7}, {2, 4, trustdoc.D4}}},
	} {
		t.Run(node.name, func(t *testing.T) {
			storePath := filepath.Join(node.f.dir, trustStoreName)
			var record *TrustRecord
			var serving *TrustHeld
			for i, step := range node.offers {
				if err := os.WriteFile(node.f.cfg.Auth.Trust, stream[step.height], 0600); err != nil {
					t.Fatal(err)
				}
				before, err := os.ReadFile(storePath)
				if err != nil && !errors.Is(err, fs.ErrNotExist) {
					t.Fatal(err)
				}
				if node.starts || i == 0 {
					record, serving = nil, nil
				}
				result, err := LoadTrust(node.f.cfg, node.f.dir, record, serving, nil)
				if err != nil || result.Row != step.row || !result.Applies || result.Index == nil {
					t.Fatalf("offer of height %d: row %s, applies %t, failure %q, %v", step.height, result.Row, result.Applies, result.Failure, err)
				}
				held := result.Prepared
				if held == nil {
					held = result.Held
				}
				if held == nil {
					t.Fatalf("offer of height %d: holds no snapshot", step.height)
				}
				if held.Verified.Digest != proofs[step.holds].Digest {
					t.Fatalf("offer of height %d: holds height %d, want %d", step.height, held.Verified.Payload.Height, step.holds)
				}
				image, _, err := readTrustStore(storePath)
				if err != nil || image.Verified == nil || image.Verified.Digest != proofs[step.holds].Digest || !bytes.Equal(image.Signed, stream[step.holds]) {
					t.Fatalf("offer of height %d: store does not hold height %d, %v", step.height, step.holds, err)
				}
				if step.holds == step.height {
					if result.Prepared == nil || result.Refused != nil || len(result.Events) != 1 || result.Events[0].Kind != "trust.accepted" {
						t.Fatalf("offer of height %d not taken: prepared %t, refused %+v, events %+v", step.height, result.Prepared != nil, result.Refused, result.Events)
					}
				} else {
					after, err := os.ReadFile(storePath)
					if err != nil || !bytes.Equal(after, before) || result.Refused == nil || result.Refused.Reason != "older" || len(result.Events) != 1 || result.Events[0].Kind != "trust.refused" {
						t.Fatalf("older offer of height %d: refused %+v, events %+v, store unchanged %t, %v", step.height, result.Refused, result.Events, bytes.Equal(after, before), err)
					}
				}
				record, serving = result.Record, held
			}
		})
	}
	first, err := os.ReadFile(filepath.Join(running.dir, trustStoreName))
	if err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile(filepath.Join(restarting.dir, trustStoreName))
	if err != nil || !bytes.Equal(first, second) {
		t.Fatalf("stores differ after one stream: %v", err)
	}
}
