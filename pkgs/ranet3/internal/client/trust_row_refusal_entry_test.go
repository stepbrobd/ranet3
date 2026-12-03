// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"os"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/events"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

func TestTrustRefusingRowsAreNotPublishedAtClientEntrypoints(t *testing.T) {
	for _, row := range []trustdoc.Row{trustdoc.D5, trustdoc.D6} {
		t.Run(string(row)+"/start", func(t *testing.T) {
			f := localTrustFixtureOf(t)
			f.writeStore(t, f.oldKey, f.first, f.firstProof, nil)
			if err := os.WriteFile(f.cfg.Auth.Trust, trustRefusalOffer(t, f, row), 0600); err != nil {
				t.Fatal(err)
			}

			node, err := New(f.cfg, f.dir, events.New())
			if node != nil {
				t.Cleanup(func() { node.Close() })
			}
			want := "trust: start refused: " + string(row) + ":"
			if node != nil || err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("start returned client %v and error %v, want refusal %q", node, err, want)
			}
		})

		t.Run(string(row)+"/reload", func(t *testing.T) {
			f := localTrustFixtureOf(t)
			f.writeStore(t, f.oldKey, f.first, f.firstProof, nil)
			first, key, err := loadStartTrust(f.cfg, f.dir, syncedTrustStore)
			if err != nil || !first.Applies || first.Held == nil {
				t.Fatalf("start trust: row %s, error %v", first.Row, err)
			}
			node := testClientOf(t, f.cfg, key, first.Held.Verified.Payload.Document)
			setSignedServing(node, f.cfg, f.dir, first)
			previous := node.index()
			if previous == nil {
				t.Fatal("start published no index")
			}
			if err := os.WriteFile(f.cfg.Auth.Trust, trustRefusalOffer(t, f, row), 0600); err != nil {
				t.Fatal(err)
			}

			err = node.ReloadFrom(f.configPath)
			want := "trust: reload refused: " + string(row) + ":"
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("reload returned %v, want refusal %q", err, want)
			}
			if got := node.index(); got != previous {
				t.Fatalf("refused reload served index %p, want previous index %p", got, previous)
			}
		})
	}
}

func trustRefusalOffer(t *testing.T, f localTrustFixture, row trustdoc.Row) []byte {
	t.Helper()
	payload := f.firstProof.Payload
	switch row {
	case trustdoc.D5:
		payload.Document.Nodes = slices.Clone(payload.Document.Nodes)
		payload.Document.Nodes[1].Name = "example/other"
	case trustdoc.D6:
		payload.Height = 2
		wrong := f.newProof.Digest
		payload.Previous = &wrong
	default:
		t.Fatalf("unsupported refusal row %s", row)
	}
	signed, err := trustdoc.SignPayload(payload, f.oldPrivate)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}
