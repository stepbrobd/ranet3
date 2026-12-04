// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/ike"
)

func TestSessionSetMissingTransportDoesNotHoldPath(t *testing.T) {
	set := newSessionSet()
	set.active = func(*ike.Session) bool { return true }
	set.live["path"] = &liveSession{session: &ike.Session{}, preferred: true}
	if set.holds("path", false) {
		t.Fatal("a session with no transport stood down the dialer")
	}
}

func TestSessionSetReplacesEndedPreferredSessionBeforeRelease(t *testing.T) {
	set := newSessionSet()
	first, competing, replacement := &ike.Session{}, &ike.Session{}, &ike.Session{}
	var closed []*ike.Session
	set.close = func(sess *ike.Session) { closed = append(closed, sess) }
	set.active = func(*ike.Session) bool { return true }
	firstEnded := false
	set.ended = func(sess *ike.Session) bool { return sess == first && firstEnded }

	firstRelease, adopted := set.adoptPreferred(t, "path", first, true, nil)
	if !adopted {
		t.Fatal("the preferred session was not adopted")
	}
	competingRelease, adopted := set.adoptPreferred(t, "path", competing, false, nil)
	competingRelease()
	if adopted || set.live["path"].session != first || !slices.Equal(closed, []*ike.Session{competing}) {
		t.Fatal("an open preferred session did not keep its path against a nonpreferred one")
	}
	if !set.holds("path", false) {
		t.Error("an open preferred session did not stand down the nonpreferred dialer")
	}

	// the mux is closed, but serveSession has not run its deferred release
	firstEnded = true
	if set.holds("path", false) {
		t.Error("an ended preferred session stood down the nonpreferred dialer")
	}
	replacementRelease, adopted := set.adoptPreferred(t, "path", replacement, false, nil)
	if !adopted {
		t.Fatal("an ended preferred session blocked its replacement")
	}
	if set.live["path"].session != replacement || !slices.Equal(closed, []*ike.Session{competing, first}) {
		t.Error("the replacement did not take the path from the ended session")
	}
	firstRelease()
	if set.live["path"].session != replacement {
		t.Error("the delayed release removed the replacement")
	}
	replacementRelease()
	if set.live["path"] != nil {
		t.Error("the replacement's release left the path held")
	}
}
