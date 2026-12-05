// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/statefile"
	"ranet3.com/pkgs/ranet3/trust"
)

const gatewayDocument = `{"nodes":[{"endpoints":[],"name":"example/gateway"}]}`

func TestTrustAdminGeneratedSigner(t *testing.T) {
	_, input, _ := trustSigningFixture(t)
	admin, backup := t.TempDir(), t.TempDir()
	dir := filepath.Join(admin, "home")
	out, stderr, err := runTrustCommand("trust", "init", "--admin-dir", admin, "--mesh", "home", "--type", "ed25519", "--backup", backup, input)
	if err != nil {
		t.Fatalf("init: stdout %q, stderr %q, error %v", out, stderr, err)
	}
	key, err := trust.ParseAuthorityKey(strings.TrimSuffix(out, "\n"))
	if err != nil || strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
		t.Fatalf("init stdout %q is not one authority line: %v", out, err)
	}
	first := filepath.Join(dir, "snapshots", "1.cose")
	for _, want := range []string{
		"written " + first + " (",
		"admin state " + dir + "\n",
		"notice: back up " + filepath.Join(dir, "authority.key") + " once to offline storage",
		"notice: two copies on one disk guard against a torn or corrupt write in one copy, not against losing that disk, so keep " + backup + " on another device\n",
	} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("init stderr %q lacks %q", stderr, want)
		}
	}
	for path, mode := range map[string]fs.FileMode{
		dir:                                 fs.ModeDir | 0700,
		filepath.Join(dir, "authority.key"): 0600,
		filepath.Join(dir, "authority.pub"): 0600,
		filepath.Join(dir, "admin.json"):    0600,
		first:                               0600,
	} {
		if info, err := os.Stat(path); err != nil || info.Mode() != mode {
			t.Fatalf("%s: %v, want mode %v", path, err, mode)
		}
	}
	record, err := os.ReadFile(filepath.Join(dir, "admin.json"))
	if want := fmt.Sprintf("{\"backup\":%q,\"out\":%q}\n", backup, filepath.Join(dir, "snapshots")); err != nil || string(record) != want {
		t.Fatalf("admin record %q, want %q: %v", record, want, err)
	}
	if _, err := trust.ReadSignedFile(first, []trust.AuthorityKey{key}); err != nil {
		t.Fatalf("first snapshot: %v", err)
	}
	if err := os.WriteFile(input, []byte(gatewayDocument), 0600); err != nil {
		t.Fatal(err)
	}
	// the admin state's own signer and recorded output directory serve sign
	out, stderr, err = runTrustCommand("trust", "sign", "--admin-dir", admin, "--mesh", "home", "--previous", first, input)
	second := filepath.Join(dir, "snapshots", "2.cose")
	if err != nil || out != "" || !strings.Contains(stderr, "written "+second+" (") {
		t.Fatalf("sign: stdout %q, stderr %q, error %v", out, stderr, err)
	}
	if verified, err := trust.ReadSignedFile(second, []trust.AuthorityKey{key}); err != nil || verified.Payload.Height != 2 {
		t.Fatalf("second snapshot: %+v, %v", verified, err)
	}
	for _, name := range []string{"journal", "head"} {
		primary, errPrimary := os.ReadFile(filepath.Join(dir, "publisher", name))
		copied, errBackup := os.ReadFile(filepath.Join(backup, name))
		if errPrimary != nil || errBackup != nil || !bytes.Equal(primary, copied) {
			t.Fatalf("%s copies differ: %v, %v", name, errPrimary, errBackup)
		}
	}
}

func TestTrustAdminExternalSigner(t *testing.T) {
	keyPath, input, public := trustSigningFixture(t)
	paths := publisherTestArgs(t)
	dir := filepath.Join(paths[1], paths[3])
	first := filepath.Join(t.TempDir(), "first.cose")
	if out, stderr, err := runTrustAtPublisher(paths, "trust", "init", "--key", keyPath, "--out", first, input); err != nil || out != public+"\n" {
		t.Fatalf("init: stdout %q, stderr %q, error %v", out, stderr, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "authority.key")); !os.IsNotExist(err) {
		t.Fatalf("init copied the external signer: %v", err)
	}
	if list, err := os.ReadFile(filepath.Join(dir, "authority.pub")); err != nil || string(list) != public+"\n" {
		t.Fatalf("authority list %q: %v", list, err)
	}
	second := filepath.Join(t.TempDir(), "second.cose")
	out, stderr, err := runTrustAtPublisher(paths, "trust", "sign", "--previous", first, "--out", second, input)
	if err == nil || out != "" || stderr != dir+" keeps its signer outside the admin state: supply --key\n" {
		t.Fatalf("signed without the external key: stdout %q, stderr %q, error %v", out, stderr, err)
	}
	if out, stderr, err := runTrustAtPublisher(paths, "trust", "sign", "--key", keyPath, "--previous", first, "--out", second, input); err != nil || out != "" || !strings.HasPrefix(stderr, "height 2\n") {
		t.Fatalf("sign with the external key: stdout %q, stderr %q, error %v", out, stderr, err)
	}
}

func TestTrustAdminRepeatInit(t *testing.T) {
	_, input, _ := trustSigningFixture(t)
	admin, backup := t.TempDir(), t.TempDir()
	request := func(extra ...string) []string {
		return append(append([]string{"trust", "init", "--admin-dir", admin, "--mesh", "home", "--type", "ed25519", "--backup", backup}, extra...), input)
	}
	authority, _, err := runTrustCommand(request()...)
	if err != nil {
		t.Fatal(err)
	}
	first := filepath.Join(admin, "home", "snapshots", "1.cose")
	signed, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	if out, stderr, err := runTrustCommand(request()...); err != nil || out != authority {
		t.Fatalf("identical init: stdout %q, stderr %q, error %v", out, stderr, err)
	}
	elsewhere := filepath.Join(t.TempDir(), "copy.cose")
	if _, stderr, err := runTrustCommand(request("--out", elsewhere)...); err != nil {
		t.Fatalf("identical init to another output: %s %v", stderr, err)
	}
	for _, path := range []string{first, elsewhere} {
		if raw, err := os.ReadFile(path); err != nil || !bytes.Equal(raw, signed) {
			t.Fatalf("%s holds other bytes than the recorded snapshot: %v", path, err)
		}
	}
	other := filepath.Join(t.TempDir(), "other.json")
	if err := os.WriteFile(other, []byte(gatewayDocument), 0600); err != nil {
		t.Fatal(err)
	}
	moved := t.TempDir()
	for _, test := range []struct {
		name string
		args []string
		want string
	}{
		{"other document", []string{"trust", "init", "--admin-dir", admin, "--mesh", "home", "--type", "ed25519", "--backup", backup, other}, "publisher: expected parent differs from head 1 "},
		{"other backup", []string{"trust", "init", "--admin-dir", admin, "--mesh", "home", "--type", "ed25519", "--backup", moved, input}, "admin state exists with backup " + backup + "\n"},
		{"other type", []string{"trust", "init", "--admin-dir", admin, "--mesh", "home", "--type", "p256", "--backup", backup, input}, "admin state exists with signer type ed25519\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			out, stderr, err := runTrustCommand(test.args...)
			if err == nil || out != "" || !strings.Contains(stderr, test.want) {
				t.Fatalf("stdout %q, stderr %q, error %v", out, stderr, err)
			}
			if _, err := os.Lstat(filepath.Join(admin, "home", "snapshots", "2.cose")); !os.IsNotExist(err) {
				t.Fatalf("refused init issued a height: %v", err)
			}
		})
	}
}

func TestTrustAdminInitInterrupted(t *testing.T) {
	_, input, _ := trustSigningFixture(t)
	// the writes init makes through its writer, in order
	writes := []string{"authority.key", "authority.pub", "admin.json", "1.cose"}
	for failed, name := range writes {
		t.Run(name, func(t *testing.T) {
			admin, backup := t.TempDir(), t.TempDir()
			args := []string{"--admin-dir", admin, "--mesh", "home", "--type", "ed25519", "--backup", backup, input}
			fault := errors.New("interrupted")
			calls := 0
			publish := func(path string, raw []byte, mode fs.FileMode) error {
				if calls == len(writes) || filepath.Base(path) != writes[calls] {
					t.Fatalf("write %d is %s", calls, path)
				}
				calls++
				if calls == failed+1 {
					return fault
				}
				return statefile.PublishNew(path, raw, mode)
			}
			if _, stderr, err := runTrustWithPublisher("init", publish, args...); !errors.Is(err, fault) {
				t.Fatalf("interrupted init: %s %v", stderr, err)
			}
			first := filepath.Join(admin, "home", "snapshots", "1.cose")
			out, stderr, err := runTrustCommand(append([]string{"trust", "init"}, args...)...)
			if name != "1.cose" {
				// nothing was recorded, so the partial admin state stays refused
				if err == nil || out != "" {
					t.Fatalf("partial admin state accepted: stdout %q, stderr %q", out, stderr)
				}
				if _, err := os.Lstat(first); !os.IsNotExist(err) {
					t.Fatalf("partial admin state delivered a snapshot: %v", err)
				}
				return
			}
			// the first snapshot was recorded before its delivery failed
			head, headErr := os.ReadFile(filepath.Join(admin, "home", "publisher", "head"))
			delivered, deliveredErr := os.ReadFile(first)
			if err != nil || headErr != nil || deliveredErr != nil || !bytes.Equal(head, delivered) {
				t.Fatalf("repeated init: stderr %q, error %v, head %v, delivery %v", stderr, err, headErr, deliveredErr)
			}
		})
	}
}

func TestTrustAdminLostState(t *testing.T) {
	keyPath, input, _ := trustSigningFixture(t)
	paths := publisherTestArgs(t)
	parent := filepath.Join(t.TempDir(), "parent.cose")
	if _, _, err := runTrustAtPublisher(paths, "trust", "init", "--key", keyPath, "--out", parent, input); err != nil {
		t.Fatal(err)
	}
	admin := paths[1]
	output := filepath.Join(t.TempDir(), "successor.cose")
	out, stderr, err := runTrustCommand("trust", "sign", "--admin-dir", admin, "--mesh", "lost", "--key", keyPath, "--previous", parent, "--out", output, input)
	if err == nil || out != "" || stderr != filepath.Join(admin, "lost")+": no admin state for this mesh\n" {
		t.Fatalf("signed without an admin state: stdout %q, stderr %q, error %v", out, stderr, err)
	}
	if entries, err := os.ReadDir(admin); err != nil || len(entries) != 1 {
		t.Fatalf("a refused sign created admin files: %v, %v", entries, err)
	}
	sign := []string{"trust", "sign", "--admin-dir", admin, "--mesh", "test", "--key", keyPath, "--previous", parent, "--out", output, input}
	// a lost copy stops issuance until it is restored
	for _, dir := range publisherDirs(paths) {
		journal := filepath.Join(dir, "journal")
		if err := os.Rename(journal, journal+".kept"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := runTrustCommand(sign...); err == nil {
			t.Fatalf("issued with %s missing", journal)
		}
		if err := os.Rename(journal+".kept", journal); err != nil {
			t.Fatal(err)
		}
	}
	// a moved backup is named for one call, and an empty one stops issuance
	moved := filepath.Join(t.TempDir(), "moved")
	if err := os.Rename(paths[5], moved); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runTrustCommand(sign...); err == nil {
		t.Fatal("issued with the recorded backup gone")
	}
	if _, _, err := runTrustCommand(append(sign, "--backup", t.TempDir())...); err == nil {
		t.Fatal("issued with an empty backup")
	}
	if _, stderr, err := runTrustCommand(append(sign, "--backup", moved)...); err != nil || !strings.HasPrefix(stderr, "height 2\n") {
		t.Fatalf("sign with the moved backup: %s %v", stderr, err)
	}
	if _, err := os.Lstat(filepath.Join(paths[5], "journal")); !os.IsNotExist(err) {
		t.Fatalf("sign recreated the recorded backup: %v", err)
	}
}

func TestTrustAdminStaleParentAndRestoredState(t *testing.T) {
	keyPath, input, _ := trustSigningFixture(t)
	paths := publisherTestArgs(t)
	directory := t.TempDir()
	first := filepath.Join(directory, "first.cose")
	if _, _, err := runTrustAtPublisher(paths, "trust", "init", "--key", keyPath, "--out", first, input); err != nil {
		t.Fatal(err)
	}
	saved := map[string][]byte{}
	for _, dir := range publisherDirs(paths) {
		for _, name := range []string{"journal", "head"} {
			raw, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			saved[filepath.Join(dir, name)] = raw
		}
	}
	if err := os.WriteFile(input, []byte(gatewayDocument), 0600); err != nil {
		t.Fatal(err)
	}
	second := filepath.Join(directory, "second.cose")
	if _, stderr, err := runTrustAtPublisher(paths, "trust", "sign", "--key", keyPath, "--previous", first, "--out", second, input); err != nil {
		t.Fatalf("sign: %s %v", stderr, err)
	}
	// an edit made against height 1 does not land on height 2
	if err := os.WriteFile(input, []byte(`{"nodes":[{"endpoints":[],"name":"example/relay"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	third := filepath.Join(directory, "third.cose")
	out, stderr, err := runTrustAtPublisher(paths, "trust", "sign", "--key", keyPath, "--previous", first, "--out", third, input)
	if err == nil || out != "" || !strings.Contains(stderr, "publisher: expected parent differs from head 2 ") {
		t.Fatalf("stale edit: stdout %q, stderr %q, error %v", out, stderr, err)
	}
	// both copies restored to height 1, against the snapshot nodes hold
	for path, raw := range saved {
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	out, stderr, err = runTrustAtPublisher(paths, "trust", "sign", "--key", keyPath, "--previous", second, "--out", third, input)
	if err == nil || out != "" || !strings.Contains(stderr, "publisher: expected parent differs from head 1 ") {
		t.Fatalf("restored older state: stdout %q, stderr %q, error %v", out, stderr, err)
	}
	if _, err := os.Lstat(third); !os.IsNotExist(err) {
		t.Fatalf("a refused sign delivered: %v", err)
	}
}

func TestTrustAdminDefaultRoot(t *testing.T) {
	_, input, _ := trustSigningFixture(t)
	state, home := t.TempDir(), t.TempDir()
	for _, test := range []struct {
		name, xdg, home, want string
	}{
		{"state home", state, home, filepath.Join(state, "ranet3", "trust", "home")},
		{"relative state home", "relative", home, filepath.Join(home, ".local", "state", "ranet3", "trust", "home")},
		{"neither", "", "", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("XDG_STATE_HOME", test.xdg)
			t.Setenv("HOME", test.home)
			output := filepath.Join(t.TempDir(), "first.cose")
			_, stderr, err := runTrustCommand("trust", "init", "--mesh", "home", "--type", "ed25519", "--backup", t.TempDir(), "--out", output, input)
			if test.want == "" {
				if err == nil || stderr != "no admin directory: supply --admin-dir or set XDG_STATE_HOME or HOME\n" {
					t.Fatalf("init without a home: stderr %q, error %v", stderr, err)
				}
				return
			}
			if err != nil || !strings.Contains(stderr, "admin state "+test.want+"\n") {
				t.Fatalf("init: stderr %q, error %v", stderr, err)
			}
			if info, err := os.Stat(test.want); err != nil || !info.IsDir() {
				t.Fatalf("admin state %s: %v", test.want, err)
			}
		})
	}
}

func TestTrustAdminRefusesDaemonStateAndOpenModes(t *testing.T) {
	_, input, _ := trustSigningFixture(t)
	for _, root := range []string{
		defaultStateDir,
		filepath.Join(defaultStateDir, "admin"),
		filepath.Join(defaultStateDir, "..", filepath.Base(defaultStateDir), "admin"),
	} {
		dir := filepath.Join(root, "home")
		_, before := os.Lstat(dir)
		out, stderr, err := runTrustCommand("trust", "init", "--admin-dir", root, "--mesh", "home", "--type", "ed25519", "--backup", t.TempDir(), input)
		want := filepath.Clean(dir) + ": an admin state stays outside the daemon state directory " + defaultStateDir + "\n"
		if err == nil || out != "" || stderr != want {
			t.Fatalf("init under %s: stdout %q, stderr %q, error %v", root, out, stderr, err)
		}
		if _, after := os.Lstat(dir); os.IsNotExist(before) && !os.IsNotExist(after) {
			t.Fatalf("a refused init created %s", dir)
		}
	}
	if within(defaultStateDir+"-admin", defaultStateDir) || !within(defaultStateDir, defaultStateDir) {
		t.Fatal("within reads a sibling name as inside or the directory itself as outside")
	}
	admin, backup := t.TempDir(), t.TempDir()
	dir := filepath.Join(admin, "home")
	if _, stderr, err := runTrustCommand("trust", "init", "--admin-dir", admin, "--mesh", "home", "--type", "ed25519", "--backup", backup, input); err != nil {
		t.Fatalf("init: %s %v", stderr, err)
	}
	first := filepath.Join(dir, "snapshots", "1.cose")
	sign := []string{"trust", "sign", "--admin-dir", admin, "--mesh", "home", "--previous", first, "--out", filepath.Join(t.TempDir(), "next.cose"), input}
	for _, test := range []struct {
		path string
		mode fs.FileMode
		want string
	}{
		{dir, 0750, dir + ": admin state is open to group or other, make it mode 0700\n"},
		{filepath.Join(dir, "authority.key"), 0640, filepath.Join(dir, "authority.key") + ": signer is open to group or other, make it mode 0600\n"},
	} {
		info, err := os.Stat(test.path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(test.path, test.mode); err != nil {
			t.Fatal(err)
		}
		out, stderr, err := runTrustCommand(sign...)
		if err == nil || out != "" || stderr != test.want {
			t.Fatalf("signed with %s at %o: stdout %q, stderr %q, error %v", test.path, test.mode, out, stderr, err)
		}
		if err := os.Chmod(test.path, info.Mode().Perm()); err != nil {
			t.Fatal(err)
		}
	}
	if _, stderr, err := runTrustCommand(sign...); err != nil {
		t.Fatalf("sign after the modes were restored: %s %v", stderr, err)
	}
}
