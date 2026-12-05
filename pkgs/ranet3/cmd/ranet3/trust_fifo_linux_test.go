// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestTrustMissingSourceDoesNotOpenInput(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "blocked.cose")
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(directory, "empty.toml")
	configuration := "node = \"example/laptop\"\n[auth]\nkey = \"key.pem\"\ntrust = \"trust.cose\"\n[link]\nport = 13000\nendpoints = [{serial = \"0\", family = \"ip4\"}]\n[dial]\nall = true\n"
	if err := os.WriteFile(configPath, []byte(configuration), 0600); err != nil {
		t.Fatal(err)
	}
	type refusal struct {
		name string
		args []string
		want string
	}
	cases := map[string][]refusal{}
	for _, verb := range []string{"show", "verify"} {
		cases[verb] = []refusal{
			{"absent", []string{path}, "--authority or --config"},
			{"empty configuration", []string{"--config", configPath, path}, "no authority key"},
			{"invalid key", []string{"--authority", "not base64", path}, "invalid --authority key"},
		}
	}
	// sign reads the parent's authorities from the admin state, so a missing
	// selection or state refuses before the parent is opened
	sign := []string{"--key", "absent.pem", "--previous", path, "--out", "absent.cose"}
	cases["sign"] = []refusal{
		{"absent mesh", append(sign, "absent.json"), "--mesh is required"},
		{"absent admin state", append(sign, "--mesh", "absent", "--admin-dir", directory, "absent.json"), "no admin state for this mesh"},
	}
	for verb, refusals := range cases {
		for _, source := range refusals {
			t.Run(verb+"/"+source.name, func(t *testing.T) {
				fd, err := syscall.InotifyInit1(syscall.IN_NONBLOCK | syscall.IN_CLOEXEC)
				if err != nil {
					t.Fatal(err)
				}
				defer syscall.Close(fd)
				if _, err := syscall.InotifyAddWatch(fd, path, syscall.IN_OPEN); err != nil {
					t.Fatal(err)
				}
				out, stderr, err := runTrustCommand(append([]string{"trust", verb}, source.args...)...)
				if err == nil || out != "" || !strings.Contains(stderr, source.want) {
					t.Fatalf("%s returned stdout %q, stderr %q, error %v", verb, out, stderr, err)
				}
				var events [syscall.SizeofInotifyEvent]byte
				n, err := syscall.Read(fd, events[:])
				if n > 0 || err != syscall.EAGAIN {
					t.Fatalf("command opened the signed file before selecting a key: %d event bytes, error %v", n, err)
				}
			})
		}
	}
}
