// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package nftables

import (
	"errors"
	"os"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netnstest"
)

func TestNftablesRetireKeepsReplacedSet(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	owner, peer := dial(t), dial(t)
	set := Set{Table: Table, Name: "own4", ID: 1, KeyType: TypeIPv4Addr, KeyLen: 4}
	made, err := set.Create(unix.NFPROTO_INET)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := set.Fill(unix.NFPROTO_INET, []Interval{Key([]byte{192, 0, 2, 1})})
	if err != nil {
		t.Fatal(err)
	}
	if err := owner.Batch(append([]Request{NewTable(unix.NFPROTO_INET, Table), made}, initial...)); err != nil {
		t.Fatalf("make the old set: %v", err)
	}
	leftovers, err := Leftovers(owner, nil, Scope{Sets: []string{set.Name}}, Scope{})
	if err != nil {
		t.Fatal(err)
	}
	if len(leftovers) != 1 || leftovers[0].Kind != "set" || leftovers[0].Name != set.Name || leftovers[0].HeldBy != "" {
		t.Fatalf("the old set reads as %+v, want one unheld set", leftovers)
	}
	if err := peer.Batch([]Request{set.Delete(unix.NFPROTO_INET)}); err != nil {
		t.Fatalf("peer deletes the old set: %v", err)
	}
	replacement := []Interval{Key([]byte{192, 0, 2, 2})}
	filled, err := set.Fill(unix.NFPROTO_INET, replacement)
	if err != nil {
		t.Fatal(err)
	}
	if err := peer.Batch(append([]Request{made}, filled...)); err != nil {
		t.Fatalf("peer makes its set under the retired name: %v", err)
	}
	current, err := Leftovers(peer, nil, Scope{Sets: []string{set.Name}}, Scope{})
	if err != nil || len(current) != 1 || current[0].Handle == leftovers[0].Handle {
		t.Fatalf("the replacement reads as %+v (%v), want a different handle from %+v", current, err, leftovers)
	}
	if got, err := set.Elements(peer, unix.NFPROTO_INET); err != nil || !reflect.DeepEqual(got, replacement) {
		t.Fatalf("the peer's set holds %v (%v), want %v", got, err, replacement)
	}
	if err := owner.Batch(Retire(leftovers)); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("retire the replaced set: %v, want the missing old handle", err)
	}
	if got, err := set.Elements(peer, unix.NFPROTO_INET); err != nil || !reflect.DeepEqual(got, replacement) {
		t.Fatalf("retirement changed the peer's set: %v (%v), want %v", got, err, replacement)
	}
}
