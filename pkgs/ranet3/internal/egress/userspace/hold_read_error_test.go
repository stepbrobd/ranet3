// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package userspace

import (
	"errors"
	"slices"
	"syscall"
	"testing"
	"time"
)

func TestHostHoldUnreadableAtKeep(t *testing.T) {
	h, clock, start := holdOn(t, newFakeHostSockets(hostClosed))
	h.platform.state = func(syscall.RawConn) (hostState, error) {
		return hostClosed, errors.New("state read failed")
	}
	aborts := countingAborts(h)
	conn, server := hostPair(t)
	h.flows.admit(leaf4)
	if !h.keep(leaf4, conn, nil) {
		t.Fatal("an unreadable socket lost its slot before the abort margin")
	}
	if got := phases(h); !slices.Equal(got, []holdPhase{holdMargin}) || aborts.Load() != 1 {
		t.Fatalf("an unreadable socket has phases %v and %d aborts, want the margin and one abort", got, aborts.Load())
	}
	if err := peerSaw(server, exitWait); !reset(err) {
		t.Errorf("the server read %v, want the abort's reset", err)
	}
	sweepAt(h, clock, start.Add(fakeMargin-time.Nanosecond))
	if held := h.flows.heldCount(); held != 1 {
		t.Errorf("short of the margin %d slots are held, want one", held)
	}
	sweepAt(h, clock, start.Add(fakeMargin))
	if held, open := h.flows.heldCount(), h.flows.open; held != 0 || open != 0 || listed(h) != 0 {
		t.Errorf("at the margin %d slots are held, %d flows open and %d listed, want none", held, open, listed(h))
	}
}

func TestHostHoldUnreadableAfterWatchedState(t *testing.T) {
	for _, c := range []struct {
		name  string
		state hostState
	}{
		{"closing", hostClosing},
		{"last ack", hostLastAck},
		{"fin wait", hostFinWait},
	} {
		t.Run(c.name, func(t *testing.T) {
			fake := newFakeHostSockets(c.state)
			h, clock, start := holdOn(t, fake)
			aborts := countingAborts(h)
			conn, server := hostPair(t)
			h.flows.admit(leaf4)
			if !h.keep(leaf4, conn, nil) {
				t.Fatal("the readable socket was not held")
			}
			sweepAt(h, clock, start.Add(time.Second))
			if aborts.Load() != 0 {
				t.Fatal("the readable socket was aborted")
			}
			h.platform.state = func(syscall.RawConn) (hostState, error) {
				return hostClosed, errors.New("state read failed")
			}
			failed := start.Add(2 * time.Second)
			sweepAt(h, clock, failed)
			if err := peerSaw(server, exitWait); !reset(err) {
				t.Errorf("the server read %v, want the abort's reset", err)
			}
			if got := phases(h); !slices.Equal(got, []holdPhase{holdMargin}) || aborts.Load() != 1 || h.flows.heldCount() != 1 {
				t.Fatalf("after the failed read phases %v, %d aborts and %d slots, want the margin, one abort and one slot", got, aborts.Load(), h.flows.heldCount())
			}
			if err := stillOpen(conn); err == nil {
				t.Error("the socket remains open after the failed read")
			}
			sweepAt(h, clock, failed.Add(fakeMargin-time.Nanosecond))
			if held := h.flows.heldCount(); held != 1 {
				t.Errorf("short of the margin %d slots are held, want one", held)
			}
			sweepAt(h, clock, failed.Add(fakeMargin))
			if held, open := h.flows.heldCount(), h.flows.open; held != 0 || open != 0 || listed(h) != 0 {
				t.Errorf("at the margin %d slots are held, %d flows open and %d listed, want none", held, open, listed(h))
			}
		})
	}
}
