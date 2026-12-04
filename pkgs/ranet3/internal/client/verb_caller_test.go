// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"testing"

	"ranet3.com/pkgs/ranet3/ike"
)

func TestRefusedVerbWithoutCallerHasNoIdentity(t *testing.T) {
	c := writable(t)
	if _, err := c.Redial(context.Background(), "nobody", false); err == nil {
		t.Fatal("redial of an unknown peer succeeded")
	}
	verbs := recorded(c.events, "control.verb")
	if len(verbs) != 1 {
		t.Fatalf("redial was recorded %d times, want once", len(verbs))
	}
	verb := verbs[0]
	if verb.Peer != "" || verb.Attrs["verb"] != "redial" || verb.Attrs["peer"] != "nobody" || verb.Attrs["err"] == "" {
		t.Errorf("refused redial was recorded as %+v", verb)
	}
	if _, ok := verb.Attrs["uid"]; ok {
		t.Errorf("refused redial without a caller was recorded with uid: %+v", verb)
	}
	if _, ok := verb.Attrs["pid"]; ok {
		t.Errorf("refused redial without a caller was recorded with pid: %+v", verb)
	}
}

func TestActedVerbWithoutCallerHasNoIdentity(t *testing.T) {
	c := writable(t)
	c.sessions.close = func(*ike.Session) {}
	c.sessions.active = func(*ike.Session) bool { return true }
	c.sessions.rekey = func(*ike.Session) error { return nil }
	const path = "example/gateway:1@0"
	c.sessions.adoptPreferred(t, path, &ike.Session{}, true, nil)

	result, err := c.Rekey(context.Background(), "", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Acted) != 1 || result.Acted[0] != path {
		t.Fatalf("rekey acted on %v, want %s", result.Acted, path)
	}
	verbs := recorded(c.events, "control.verb")
	if len(verbs) != 1 {
		t.Fatalf("rekey was recorded %d times, want once", len(verbs))
	}
	verb := verbs[0]
	if verb.Peer != path || verb.Attrs["verb"] != "rekey" || verb.Attrs["all"] != "true" {
		t.Errorf("rekey of every session was recorded as %+v", verb)
	}
	if _, ok := verb.Attrs["uid"]; ok {
		t.Errorf("rekey without a caller was recorded with uid: %+v", verb)
	}
	if _, ok := verb.Attrs["pid"]; ok {
		t.Errorf("rekey without a caller was recorded with pid: %+v", verb)
	}
}
