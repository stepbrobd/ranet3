// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTrustSigningRequiresNamedSources(t *testing.T) {
	key, input, _ := trustSigningFixture(t)
	paths := publisherTestArgs(t)
	parent := filepath.Join(t.TempDir(), "parent.cose")
	if _, _, err := runTrustAtPublisher(paths, "trust", "init", "--key", key, "--out", parent, input); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(t.TempDir(), "successor.cose")
	backup := t.TempDir()
	for _, test := range []struct {
		name string
		args []string
		want string
	}{
		{"sign mesh", []string{"sign", "--key", key, "--previous", parent, "--out", output}, "--mesh is required\n"},
		{"sign previous", append([]string{"sign", "--key", key, "--out", output}, paths...), "--previous is required\n"},
		{"init mesh", []string{"init", "--key", key, "--backup", backup, "--out", output}, "--mesh is required\n"},
		{"init signer", []string{"init", "--mesh", "other", "--admin-dir", paths[1], "--backup", backup, "--out", output}, "--type or --key is required\n"},
		{"init both signers", []string{"init", "--mesh", "other", "--admin-dir", paths[1], "--type", "ed25519", "--key", key, "--backup", backup, "--out", output}, "--type and --key exclude each other\n"},
		{"init backup", []string{"init", "--mesh", "other", "--admin-dir", paths[1], "--key", key, "--out", output}, "--backup is required\n"},
		{"mesh name", []string{"init", "--mesh", "../other", "--admin-dir", paths[1], "--key", key, "--backup", backup, "--out", output}, "--mesh \"../other\" is not 1 to 64 lowercase letters, digits, '.', '_' or '-' starting with a letter or digit\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			out, stderr, err := runTrustCommand(append(append([]string{"trust"}, test.args...), input)...)
			if err == nil || out != "" || stderr != test.want {
				t.Fatalf("%s: stdout %q, stderr %q, error %v", test.name, out, stderr, err)
			}
			if _, err := os.Lstat(output); !os.IsNotExist(err) {
				t.Fatalf("%s published output: %v", test.name, err)
			}
			if _, err := os.Lstat(filepath.Join(paths[1], "other")); !os.IsNotExist(err) {
				t.Fatalf("%s created an admin state: %v", test.name, err)
			}
		})
	}
}
