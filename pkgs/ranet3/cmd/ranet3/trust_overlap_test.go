// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTrustSigningRejectsAuthorityDeviceKey(t *testing.T) {
	keyPath, input, public := trustSigningFixture(t)
	otherPath := filepath.Join(t.TempDir(), "other.pem")
	_, other := writeTrustTestKey(t, otherPath, 0x43)
	parent := filepath.Join(t.TempDir(), "parent.cose")
	if _, stderr, err := runTrustAtPublisher(publisherTestArgs(t), "trust", "init", "--key", keyPath, "--out", parent, input); err != nil {
		t.Fatalf("init parent: %s: %v", stderr, err)
	}

	for _, tc := range []struct {
		name, verb, nodeKey string
		authorities         []string
	}{
		{"init", "init", public, nil},
		{"sign signer", "sign", public, []string{public}},
		{"sign second key first", "sign", other, []string{other, public}},
		{"sign second key last", "sign", other, []string{public, other}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			document := `{"nodes":[{"endpoints":[],"key":"` + tc.nodeKey + `","name":"example/gateway"}]}`
			if err := os.WriteFile(input, []byte(document), 0600); err != nil {
				t.Fatal(err)
			}
			output := filepath.Join(t.TempDir(), "signed.cose")
			args := []string{"trust", tc.verb, "--key", keyPath, "--out", output}
			if tc.verb == "sign" {
				args = append(args, "--previous", parent)
				for _, authority := range tc.authorities {
					args = append(args, "--authority", authority)
				}
			}
			out, stderr, err := runTrustCommand(append(args, input)...)
			want := input + ": trust: authority key also belongs to node \"example/gateway\"\n"
			if err == nil || out != "" || stderr != want {
				t.Fatalf("accepted overlap: stdout %q, stderr %q, error %v", out, stderr, err)
			}
			if _, err := os.Lstat(output); !os.IsNotExist(err) {
				t.Fatalf("overlap left signed output: %v", err)
			}
		})
	}
}
