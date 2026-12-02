// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"

	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

func TestTrustConflictEvidenceSurvivesRestart(t *testing.T) {
	for _, successor := range []bool{false, true} {
		t.Run(map[bool]string{false: "conflict", true: "parent"}[successor], func(t *testing.T) {
			f := localTrustFixtureOf(t)
			first, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
			if err != nil || first.Prepared == nil {
				t.Fatalf("initial membership: %v", err)
			}
			payload := f.firstProof.Payload
			if successor {
				payload.Height = 2
				payload.Previous = new([32]byte)
			} else {
				payload.Document.Nodes = slices.Clone(payload.Document.Nodes)
				payload.Document.Nodes[1].Name = "example/other"
			}
			offered, err := trustdoc.SignPayload(payload, f.oldPrivate)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(f.cfg.Auth.Trust, offered, 0600); err != nil {
				t.Fatal(err)
			}
			refused, err := LoadTrust(f.cfg, f.dir, first.Record, first.Prepared, nil)
			if err != nil || refused.Prepared != nil || refused.Applies {
				t.Fatalf("conflict changed membership: %+v %v", refused, err)
			}
			path := filepath.Join(f.dir, trustConflictName)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			evidence, err := trustdoc.DecodeConflict(raw)
			if err != nil || !bytes.Equal(evidence.Held.Signed, f.first) || !bytes.Equal(evidence.Offered.Signed, offered) {
				t.Fatalf("signed evidence: %+v %v", evidence, err)
			}
			if _, err := LoadTrust(f.cfg, f.dir, nil, nil, nil); err != nil {
				t.Fatal(err)
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(raw, after) {
				t.Fatalf("restart replaced evidence: %v", err)
			}
		})
	}
}

func TestTrustConflictReplacesUndecodableEvidence(t *testing.T) {
	for _, tc := range []struct {
		name      string
		successor bool
		oversized bool
	}{
		{"conflict/malformed", false, false},
		{"conflict/oversized", false, true},
		{"parent/malformed", true, false},
		{"parent/oversized", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := localTrustFixtureOf(t)
			first, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
			if err != nil || first.Prepared == nil {
				t.Fatalf("initial membership: %v", err)
			}
			path := filepath.Join(f.dir, trustConflictName)
			if err := os.WriteFile(path, []byte{0xff}, 0600); err != nil {
				t.Fatal(err)
			}
			if tc.oversized {
				if err := os.Truncate(path, int64(trustdoc.MaxConflictBytes)+1); err != nil {
					t.Fatal(err)
				}
			}
			payload := f.firstProof.Payload
			if tc.successor {
				payload.Height = 2
				payload.Previous = new([32]byte)
			} else {
				payload.Document.Nodes = slices.Clone(payload.Document.Nodes)
				payload.Document.Nodes[1].Name = "example/other"
			}
			offered, err := trustdoc.SignPayload(payload, f.oldPrivate)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(f.cfg.Auth.Trust, offered, 0600); err != nil {
				t.Fatal(err)
			}
			refused, err := LoadTrust(f.cfg, f.dir, first.Record, first.Prepared, nil)
			row := trustdoc.D5
			if tc.successor {
				row = trustdoc.D6
			}
			if err != nil || refused.Row != row || refused.Applies || refused.Prepared != nil ||
				len(refused.Events) != 2 || refused.Events[0].Kind != "trust.refused" ||
				refused.Events[1].Kind != "trust.evidence" {
				t.Fatalf("conflict changed membership or lost evidence event: %+v %v", refused, err)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			evidence, err := trustdoc.DecodeConflict(raw)
			if err != nil || !bytes.Equal(evidence.Held.Signed, f.first) || !bytes.Equal(evidence.Offered.Signed, offered) {
				t.Fatalf("replacement evidence: %+v %v", evidence, err)
			}
		})
	}
}

func TestTrustConflictPersistenceFailureStillRefuses(t *testing.T) {
	f := localTrustFixtureOf(t)
	first, err := LoadTrust(f.cfg, f.dir, nil, nil, nil)
	if err != nil || first.Prepared == nil {
		t.Fatalf("initial membership: %v", err)
	}
	payload := f.firstProof.Payload
	payload.Document.Nodes = slices.Clone(payload.Document.Nodes)
	payload.Document.Nodes[1].Name = "example/other"
	offered, err := trustdoc.SignPayload(payload, f.oldPrivate)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.cfg.Auth.Trust, offered, 0600); err != nil {
		t.Fatal(err)
	}
	persistence := trustPersistence{
		replace: func(string, []byte) error { return os.ErrPermission },
		syncDir: func(string) error { return os.ErrPermission },
	}
	refused, err := loadTrust(f.cfg, f.dir, first.Record, first.Prepared, nil, persistence)
	if err != nil || refused.Row != trustdoc.D5 || refused.Applies || refused.Prepared != nil {
		t.Fatalf("failed evidence write changed refusal: %+v %v", refused, err)
	}
	for _, event := range refused.Events {
		if event.Kind == "trust.evidence_failed" && event.Attrs["reason"] != "" {
			return
		}
	}
	t.Fatal("evidence failure was not reported")
}
