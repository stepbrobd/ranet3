// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func publisherTestArgs(t *testing.T) []string {
	t.Helper()
	return []string{"--publisher", t.TempDir(), "--backup", t.TempDir()}
}

func TestTrustPublisherRetryAndStaleParent(t *testing.T) {
	key, input, public := trustSigningFixture(t)
	paths := publisherTestArgs(t)
	parent := filepath.Join(t.TempDir(), "parent.cose")
	if _, stderr, err := runTrustCommand(append([]string{"trust", "init", "--key", key, "--out", parent, input}, paths...)...); err != nil {
		t.Fatalf("init: %s %v", stderr, err)
	}
	output := filepath.Join(t.TempDir(), "successor.cose")
	args := append([]string{"--key", key, "--previous", parent, "--authority", public, "--out", output, input}, paths...)
	fault := errors.New("delivery failed")
	var committed []byte
	publish := func(_ string, raw []byte, _ fs.FileMode) error {
		committed = bytes.Clone(raw)
		for _, dir := range []string{paths[1], paths[3]} {
			head, err := os.ReadFile(filepath.Join(dir, "head"))
			if err != nil || !bytes.Equal(head, raw) {
				t.Fatalf("distribution preceded durable head: %v", err)
			}
		}
		return fault
	}
	if _, _, err := runTrustWithPublisher("sign", publish, args...); !errors.Is(err, fault) {
		t.Fatalf("delivery failure: %v", err)
	}
	if _, stderr, err := runTrustCommand(append([]string{"trust", "sign"}, args...)...); err != nil {
		t.Fatalf("retry: %s %v", stderr, err)
	}
	raw, err := os.ReadFile(output)
	if err != nil || !bytes.Equal(raw, committed) {
		t.Fatalf("retry changed signed bytes: %v", err)
	}
	if _, stderr, err := runTrustCommand(append([]string{"trust", "sign"}, args...)...); err != nil {
		t.Fatalf("identical existing delivery: %s %v", stderr, err)
	}
	if err := os.WriteFile(input, []byte(`{"nodes":[{"endpoints":[],"name":"example/other"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runTrustCommand(append([]string{"trust", "sign"}, args...)...); err == nil {
		t.Fatal("reused a committed height for different membership")
	}
}

func TestTrustPublisherBurnAndStateLoss(t *testing.T) {
	key, input, public := trustSigningFixture(t)
	paths := publisherTestArgs(t)
	parent := filepath.Join(t.TempDir(), "parent.cose")
	if _, _, err := runTrustCommand(append([]string{"trust", "init", "--key", key, "--out", parent, input}, paths...)...); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(t.TempDir(), "recovery.cose")
	args := append([]string{"trust", "sign", "--key", key, "--previous", parent, "--authority", public, "--out", output, "--burn-through", "2", input}, paths...)
	if _, stderr, err := runTrustCommand(args...); err != nil || !strings.HasPrefix(stderr, "height 4\n") {
		t.Fatalf("burn recovery: %s %v", stderr, err)
	}
	if _, _, err := runTrustCommand(append(args, "--burn-through", "100")...); err == nil {
		t.Fatal("retry ignored a newly requested uncertain height")
	}
	for _, dir := range []string{paths[1], paths[3]} {
		if err := os.Rename(filepath.Join(dir, "journal"), filepath.Join(dir, "lost-journal")); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := runTrustCommand(args...); err == nil {
		t.Fatal("issued without journal evidence")
	}
}

func TestTrustPublisherSerialization(t *testing.T) {
	key, input, public := trustSigningFixture(t)
	paths := publisherTestArgs(t)
	parent := filepath.Join(t.TempDir(), "parent.cose")
	if _, _, err := runTrustCommand(append([]string{"trust", "init", "--key", key, "--out", parent, input}, paths...)...); err != nil {
		t.Fatal(err)
	}
	args := append([]string{"--key", key, "--previous", parent, "--authority", public, "--out", filepath.Join(t.TempDir(), "next.cose"), input}, paths...)
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, _, err := runTrustWithPublisher("sign", func(path string, raw []byte, mode fs.FileMode) error {
			close(entered)
			<-release
			return os.WriteFile(path, raw, mode)
		}, args...)
		done <- err
	}()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("first writer failed before delivery: %v", err)
	}
	_, _, err := runTrustCommand(append([]string{"trust", "sign"}, args...)...)
	close(release)
	if first := <-done; first != nil {
		t.Fatal(first)
	}
	if err == nil {
		t.Fatal("second writer entered the publisher")
	}
}

func TestTrustPublisherCrashRecovery(t *testing.T) {
	key, input, public := trustSigningFixture(t)
	source := publisherTestArgs(t)
	parent := filepath.Join(t.TempDir(), "parent.cose")
	if _, _, err := runTrustAtPublisher(source, "trust", "init", "--key", key, "--out", parent, input); err != nil {
		t.Fatal(err)
	}
	first, err := os.ReadFile(parent)
	if err != nil {
		t.Fatal(err)
	}
	next := filepath.Join(t.TempDir(), "next.cose")
	if _, _, err := runTrustAtPublisher(source, "trust", "sign", "--key", key, "--previous", parent, "--authority", public, "--out", next, input); err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile(next)
	if err != nil {
		t.Fatal(err)
	}
	journal, err := os.ReadFile(filepath.Join(source[1], "journal"))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name            string
		primary, backup int
		headA, headB    []byte
		expected, want  string
	}{
		{"before reservation", 82, 82, first, first, parent, "height 2\n"},
		{"one reservation", 123, 82, first, first, parent, "height 4\n"},
		{"torn second reservation", 123, 90, first, first, parent, "height 4\n"},
		{"one head", 123, 123, second, first, next, "height 3\n"},
		{"both heads", 123, 123, second, second, next, "height 3\n"},
		{"one commit", 164, 123, second, second, next, "height 3\n"},
		{"missing head bytes", 123, 123, nil, nil, parent, ""},
		{"torn journals", 90, 90, first, first, parent, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			paths := publisherTestArgs(t)
			for i, count := range []int{test.primary, test.backup} {
				dir := paths[2*i+1]
				if err := os.WriteFile(filepath.Join(dir, "journal"), journal[:count], 0600); err != nil {
					t.Fatal(err)
				}
				head := test.headA
				if i == 1 {
					head = test.headB
				}
				if head != nil {
					if err := os.WriteFile(filepath.Join(dir, "head"), head, 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			output := filepath.Join(t.TempDir(), "recovered.cose")
			_, stderr, err := runTrustAtPublisher(paths, "trust", "sign", "--key", key, "--previous", test.expected, "--authority", public, "--out", output, input)
			if test.want == "" {
				if err == nil {
					t.Fatal("issued without recoverable publisher evidence")
				}
			} else if err != nil || !strings.HasPrefix(stderr, test.want) {
				t.Fatalf("recovery: %s %v", stderr, err)
			}
		})
	}
}
