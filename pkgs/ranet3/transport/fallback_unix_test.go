// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package transport

import (
	"bytes"
	"testing"

	"golang.org/x/sys/unix"
)

func TestFallbackKeepsTheWinningRefusal(t *testing.T) {
	control := []byte{1}
	var first pinFallback
	if !first.unpin(unix.EADDRNOTAVAIL) || first.unpin(unix.EHOSTUNREACH) || first.arrival(control) != nil {
		t.Fatal("a later unrouted refusal extended an address fallback's hold")
	}

	for range 64 {
		var f pinFallback
		start := make(chan struct{})
		type outcome struct {
			errno unix.Errno
			won   bool
		}
		results := make(chan outcome, 2)
		for _, errno := range []unix.Errno{unix.EADDRNOTAVAIL, unix.EHOSTUNREACH} {
			go func() {
				<-start
				results <- outcome{errno, f.unpin(errno)}
			}()
		}
		close(start)
		a, b := <-results, <-results
		if a.won == b.won {
			t.Fatalf("concurrent refusals won %v and %v, want exactly one", a.won, b.won)
		}
		winner := a.errno
		if !a.won {
			winner = b.errno
		}
		if held := bytes.Equal(f.arrival(control), control); held != (winner == unix.EHOSTUNREACH) {
			t.Fatalf("the winning refusal was %s, but the arrival held its pin %v", unix.ErrnoName(winner), held)
		}
	}
}
