// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// A module go.mod replaces with a directory ships under its own path, and
// its license is in that directory rather than in the module cache.
func TestDirectoryReplacementShipsUnderThePathItReplaces(t *testing.T) {
	listed := "/tmp/ranet3-notices-1/linux-amd64: go1.26.8\n" +
		"\tpath\tranet3.com/pkgs/ranet3/cmd/ranet3\n" +
		"\tmod\tranet3.com/pkgs/ranet3\t(devel)\t\n" +
		"\tdep\tgithub.com/BurntSushi/toml\tv1.6.0\th1:dRaEfpa2VI55EwlIW72hMRHdWouJeRF7TPYhI+AUQjk=\n" +
		"\tdep\tranet3.com/pkgs/wireguard\tv0.0.0-00010101000000-000000000000\n" +
		"\t=>\t../wireguard\t(devel)\t\n" +
		"\tbuild\t-buildmode=exe\n"
	modules, err := modulesOf(listed)
	if err != nil {
		t.Fatal(err)
	}
	want := []module{
		{path: "github.com/BurntSushi/toml", version: "v1.6.0"},
		{path: "ranet3.com/pkgs/wireguard", version: "v0.0.0-00010101000000-000000000000", dir: "../wireguard"},
	}
	if !slices.Equal(modules, want) {
		t.Errorf("modules %+v, want %+v", modules, want)
	}
}

// A module go.mod replaces with a fork ships under its own path as well, its
// license read from the fork in the module cache and its notice naming it
// modified and the fork that replaces it.
func TestForkShipsUnderThePathItReplacesAsModified(t *testing.T) {
	listed := "/tmp/ranet3-notices-1/linux-amd64: go1.26.8\n" +
		"\tpath\tranet3.com/pkgs/ranet3/cmd/ranet3\n" +
		"\tdep\tgvisor.dev/gvisor\tv0.0.0-20261008000517-3b87f090dbda\th1:AAAA\n" +
		"\t=>\tgithub.com/stepbrobd/gvisor\tv0.0.0-20261108000000-0123456789ab\th1:BBBB\n" +
		"\tbuild\t-buildmode=exe\n"
	modules, err := modulesOf(listed)
	if err != nil {
		t.Fatal(err)
	}
	fork := module{path: "gvisor.dev/gvisor", version: "v0.0.0-20261008000517-3b87f090dbda", fork: "github.com/stepbrobd/gvisor", forkVersion: "v0.0.0-20261108000000-0123456789ab"}
	if !slices.Equal(modules, []module{fork}) {
		t.Fatalf("modules %+v, want %+v", modules, []module{fork})
	}
	cache := t.TempDir()
	dir := filepath.Join(cache, "github.com", "stepbrobd", "gvisor@"+fork.forkVersion)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "LICENSE"), []byte("Apache License\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	text, from, err := license(cache, fork)
	if err != nil {
		t.Fatal(err)
	}
	want := "gvisor.dev/gvisor v0.0.0-20261008000517-3b87f090dbda, modified: the fork github.com/stepbrobd/gvisor v0.0.0-20261108000000-0123456789ab replaces it, from `LICENSE`"
	if text != "Apache License\n" || from != want {
		t.Errorf("text %q from %q, want the fork's license from %q", text, from, want)
	}
}

func TestCachedModuleCarriesNotice(t *testing.T) {
	cache := t.TempDir()
	m := module{path: "example.com/yaml/v3", version: "v3.0.6"}
	dir := filepath.Join(cache, m.path+"@"+m.version)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "LICENSE"), []byte("Apache License\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "NOTICE"), []byte("Copyright 2011-2016 Example Ltd.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	text, from, err := license(cache, m)
	if err != nil {
		t.Fatal(err)
	}
	if want := "Apache License\n\nNOTICE\n\nCopyright 2011-2016 Example Ltd.\n"; text != want {
		t.Errorf("text %q, want %q", text, want)
	}
	if want := "example.com/yaml/v3 v3.0.6, from `LICENSE` and `NOTICE`"; from != want {
		t.Errorf("from %q, want %q", from, want)
	}
}

// The notice covers both daemons, so it lists a module either one links, a
// module both link once, in the order of the paths
func TestUnionListsEveryModuleEitherBinaryLinksOnce(t *testing.T) {
	toml := module{path: "github.com/BurntSushi/toml", version: "v1.6.0"}
	wireguard := module{path: "ranet3.com/pkgs/wireguard", version: "v0.0.0-00010101000000-000000000000", dir: "../wireguard"}
	sys := module{path: "golang.org/x/sys", version: "v0.49.0"}
	stack := module{path: "gvisor.dev/gvisor", version: "v0.0.0-20261008000517-3b87f090dbda"}
	linux := []module{toml, sys, wireguard}
	darwin := []module{toml, stack, sys, wireguard}
	want := []module{toml, sys, stack, wireguard}
	if got := union(linux, darwin); !slices.Equal(got, want) {
		t.Errorf("union %+v, want %+v", got, want)
	}
	if got := union(darwin, linux); !slices.Equal(got, want) {
		t.Errorf("union in the other order %+v, want %+v", got, want)
	}
}

// A copy's LICENSE names no holder, so its notice carries each holder that
// REUSE.toml gives a file under LICENSE's license, once and in the order the
// file names them, and no holder of a file under another license.
func TestCopiedModuleCarriesTheHoldersOfItsLicense(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "LICENSE"), []byte("Permission is hereby granted.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "NOTICE"), []byte("Copyright 2017-2025 Upstream LLC\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	reuse := `version = 1

[[annotations]]
path = ["LICENSE", "go.mod"]
SPDX-FileCopyrightText = "2017-2025 Upstream LLC"
SPDX-License-Identifier = "MIT"

[[annotations]]
path = "tun/fork.go"
SPDX-FileCopyrightText = "Fork Inc"
SPDX-License-Identifier = "MIT"

[[annotations]]
path = ["tun/both.go", "tun/both_test.go"]
SPDX-FileCopyrightText = ["2017-2025 Upstream LLC", "Both Ltd"]
SPDX-License-Identifier = "MIT"

[[annotations]]
path = "gomod2nix.toml"
SPDX-FileCopyrightText = "2026 Builder"
SPDX-License-Identifier = "FSL-1.1-ALv2"
`
	if err := os.WriteFile(filepath.Join(dir, "REUSE.toml"), []byte(reuse), 0o644); err != nil {
		t.Fatal(err)
	}
	text, from, err := license("", module{path: "example.com/copy", version: "v0.0.0-00010101000000-000000000000", dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	want := "Copyright (c) 2017-2025 Upstream LLC\nCopyright (c) Fork Inc\nCopyright (c) Both Ltd\n\nPermission is hereby granted.\n\nNOTICE\n\nCopyright 2017-2025 Upstream LLC\n"
	if text != want {
		t.Errorf("text\n%s\nwant\n%s", text, want)
	}
	if want := "example.com/copy in `" + dir + "`, from `LICENSE` and the holders `REUSE.toml` names and `NOTICE`"; from != want {
		t.Errorf("from %q, want %q", from, want)
	}
}
