// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build unix

package pf

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestReferenceListingRefusesIncompleteEvidence(t *testing.T) {
	for _, listing := range []string{
		"", " \n", "TOKENS:\n", "PID      Process Name                 TOKEN                    TIMESTAMP\n",
		"TOKENS:\nPID      Process Name                 TOKEN                    TIMESTAMP\n7 test 42 0 days 00:00:01",
		"TOKENS:\nPID      Process Name                 TOKEN                    TIMESTAMP\n7 test 42 0 days 00:99:01\n",
	} {
		t.Run(listing, func(t *testing.T) {
			ctl := Ctl{run: func(_ string, _ ...string) (string, error) { return listing, nil }}
			if refs, err := ctl.References(); err == nil {
				t.Errorf("incomplete reference listing %q accepted as %+v", listing, refs)
			}
		})
	}
}

func TestUnreadableReferenceListingKeepsHeldTokenAndRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pf.json")
	f := &fakeReferences{}
	r, err := take(f.ctl(), path, f.start)
	if err != nil {
		t.Fatal(err)
	}
	original := ours(r)
	ctl := f.ctl()
	r.ctl = Ctl{run: func(in string, args ...string) (string, error) {
		if slices.Equal(args, []string{"-s", "References"}) {
			return "", nil
		}
		return ctl.run(in, args...)
	}}
	if err := r.Release(); err == nil {
		t.Error("release accepted an empty reference listing")
	}
	if !f.holds(original.Token) || !slices.Equal(recorded(t, path), []held{original}) {
		t.Errorf("release left pf holding %+v with record %+v", f.held, recorded(t, path))
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	before := len(f.calls)
	_, err = Clear(r.ctl, path, "com.apple/ranet3")
	if err == nil || !f.holds(original.Token) || !slices.Equal(recorded(t, path), []held{original}) {
		t.Errorf("clear returned %v, pf holding %+v, record %+v", err, f.held, recorded(t, path))
	}
	if slices.Contains(f.calls[before:], fmt.Sprintf("-X %d", original.Token)) {
		t.Error("clear released an unknown reference")
	}
}

func TestUnreadableStoredRecordRefusesTakeAndClear(t *testing.T) {
	for _, body := range []string{
		`{"held":`, "", "null", `{"unknown":[{"token":"42","pid":7}]}`,
		`{"held":null}`, `{"held":[{"token":"0","pid":7}]}`,
		`{"held":[{"token":"42","pid":7}],"held":[]}`,
		`{"held":[{"token":"42","token":"43","pid":7}]}`,
		`{"held":[{"token":"42","\u0074oken":"43","pid":7}]}`,
		`{"held":[{"token":"42","pid":7,"pid":8}]}`,
		`{"held":[{"token":"42","pid":7,"extra":{"a":1,"a":2}}]}`,
	} {
		t.Run(body, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "pf.json")
			writeRecord(t, path, body)
			f := &fakeReferences{held: []Enabler{{PID: 7, Name: "other", Token: 42}}}
			if r, err := take(f.ctl(), path, f.start); err == nil {
				_ = r.Close()
				t.Error("take accepted an unreadable record")
			}
			if len(f.calls) != 0 {
				t.Errorf("take ran %q", f.calls)
			}
			cleared, err := Clear(f.ctl(), path, "com.apple/ranet3")
			if err == nil || cleared || len(f.calls) != 0 || !f.holds(42) {
				t.Errorf("clear returned %v (%v), calls %q, pf holding %+v", cleared, err, f.calls, f.held)
			}
			got, err := os.ReadFile(path)
			if err != nil || string(got) != body {
				t.Errorf("record changed to %q (%v)", got, err)
			}
		})
	}
}
