// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build unix

package statefile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestReplaceSyncedStagingPreservesExistingSymlink(t *testing.T) {
	for _, target := range []string{"store", "other"} {
		t.Run(target, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "trust.store")
			other := filepath.Join(dir, "other.store")
			if err := os.WriteFile(path, []byte("prior image"), mode); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(other, []byte("unrelated image"), mode); err != nil {
				t.Fatal(err)
			}
			linkTarget := other
			if target == "store" {
				linkTarget = path
			}
			if err := os.Symlink(linkTarget, path+tempSuffix); err != nil {
				t.Fatal(err)
			}
			if err := ReplaceSynced(path, []byte("replacement image")); err != nil {
				t.Fatal(err)
			}
			assertStagingEntry(t, path, "replacement image")
			assertStagingEntry(t, other, "unrelated image")
			assertStagingLink(t, path+tempSuffix, linkTarget)
			assertStagingEntries(t, dir, 3)
		})
	}
}

func TestReplaceSyncedStagingRefusalPreservesExistingEntries(t *testing.T) {
	failure := errors.New("injected failure")
	for _, entry := range []string{"store link", "other link", "regular"} {
		for _, stage := range []string{"write", "file sync", "rename", "directory sync"} {
			t.Run(entry+"/"+stage, func(t *testing.T) {
				dir := t.TempDir()
				path := filepath.Join(dir, "trust.store")
				other := filepath.Join(dir, "other.store")
				tmp := path + tempSuffix
				if err := os.WriteFile(path, []byte("prior image"), mode); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(other, []byte("unrelated image"), mode); err != nil {
					t.Fatal(err)
				}
				if entry == "regular" {
					if err := os.WriteFile(tmp, []byte("prior staging"), mode); err != nil {
						t.Fatal(err)
					}
				} else {
					linkTarget := other
					if entry == "store link" {
						linkTarget = path
					}
					if err := os.Symlink(linkTarget, tmp); err != nil {
						t.Fatal(err)
					}
				}
				ops := replaceOps{}
				switch stage {
				case "write":
					ops.write = func(*os.File, []byte) (int, error) { return 0, failure }
				case "file sync":
					ops.fileSync = func(*os.File) error { return failure }
				case "rename":
					ops.rename = func(string, string) error { return failure }
				case "directory sync":
					ops.dirSync = func(*os.File) error { return failure }
				}
				err := replaceSynced(path, []byte("replacement image"), ops)
				if !errors.Is(err, failure) {
					t.Fatalf("replacement error %v, want injected failure", err)
				}
				wantPath := "prior image"
				if stage == "directory sync" {
					var staged *ReplaceError
					if !errors.As(err, &staged) || staged.Stage != StageDirectorySync || !staged.Renamed {
						t.Fatalf("directory sync error = %v, want renamed image", err)
					}
					wantPath = "replacement image"
				}
				assertStagingEntry(t, path, wantPath)
				assertStagingEntry(t, other, "unrelated image")
				if entry == "regular" {
					assertStagingEntry(t, tmp, "prior staging")
				} else {
					linkTarget := other
					if entry == "store link" {
						linkTarget = path
					}
					assertStagingLink(t, tmp, linkTarget)
				}
				assertStagingEntries(t, dir, 3)
			})
		}
	}
}

func assertStagingEntry(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || string(got) != want {
		t.Errorf("entry %s = %q, %v, want %q", filepath.Base(path), got, err, want)
	}
}

func assertStagingLink(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.Readlink(path)
	if err != nil || got != want {
		t.Errorf("link %s = %q, %v, want %q", filepath.Base(path), got, err, want)
	}
}

func assertStagingEntries(t *testing.T, dir string, want int) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != want {
		t.Errorf("staging directory entries = %v, %v, want %d", entries, err, want)
	}
}
