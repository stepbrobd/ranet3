// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package tree

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func runPipeline(t *testing.T, badGo, badFind bool) (string, error) {
	t.Helper()
	text, err := os.ReadFile("default.nix")
	if err != nil {
		t.Fatal(err)
	}
	_, script, ok := strings.Cut(string(text), "    cd tree\n")
	if !ok {
		t.Fatal("tree check has no directory change")
	}
	script, _, ok = strings.Cut(script, "    taplo format --check")
	if !ok {
		t.Fatal("tree check has no format check")
	}

	tree := t.TempDir()
	bin := filepath.Join(tree, "bin")
	if err := os.Mkdir(bin, 0755); err != nil {
		t.Fatal(err)
	}
	stub := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body), 0755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"deno", "templ", "nixfmt"} {
		stub(name, "exit 0\n")
	}
	goFile := "package fixture\n"
	if badGo {
		goFile = "package fixture\nfunc {\n"
	}
	if err := os.WriteFile(filepath.Join(tree, "fixture.go"), []byte(goFile), 0644); err != nil {
		t.Fatal(err)
	}
	for i := range 16 {
		if err := os.WriteFile(filepath.Join(tree, "file"+string(rune('a'+i))+".nix"), []byte("{}\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}

	env := append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if badFind {
		find, err := exec.LookPath("find")
		if err != nil {
			t.Fatal(err)
		}
		stub("find", "\"$REAL_FIND\" \"$@\"\necho 'injected find failure' >&2\nexit 1\n")
		env = append(env, "REAL_FIND="+find)
	}
	cmd := exec.Command("bash", "-e", "-c", script)
	cmd.Dir = tree
	cmd.Env = env
	output, err := cmd.CombinedOutput()
	return string(output), err
}

func TestUnparseableGoFails(t *testing.T) {
	if out, err := runPipeline(t, false, false); err != nil {
		t.Fatalf("clean tree: %v: %s", err, out)
	}
	out, err := runPipeline(t, true, false)
	if !strings.Contains(out, "fixture.go") || err == nil {
		t.Fatalf("unparseable Go file passed: %v: %s", err, out)
	}
}

func TestPartialFindFails(t *testing.T) {
	if out, err := runPipeline(t, false, false); err != nil {
		t.Fatalf("clean tree: %v: %s", err, out)
	}
	out, err := runPipeline(t, false, true)
	if !strings.Contains(out, "injected find failure") || err == nil {
		t.Fatalf("partial find passed: %v: %s", err, out)
	}
}
