// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"testing"
	"time"
)

func TestIdleCookieRotationAcceptsPreviousGeneration(t *testing.T) {
	hub := listenHub(t)
	endpoint := observedEndpoint(t, hub, 1)
	oldSecret := [cookieSecretLen]byte{1}
	oldVersion := uint8(7)
	r := &Responder{
		cfg:           ResponderConfig{Hub: hub},
		cookieSecret:  oldSecret,
		cookieVersion: oldVersion,
		cookieRotated: time.Now().Add(-cookieLifetime - time.Second),
	}
	nonce := bytes.Repeat([]byte{7}, 32)
	cookie := cookieValue(oldSecret, oldVersion, nonce, 2, endpoint)

	required, err := r.admit(&Message{}, bytes.Repeat([]byte{8}, 32), 1, endpoint)
	if err != nil || required {
		t.Fatalf("idle admission required a cookie: %v", err)
	}
	if r.cookieVersion != oldVersion+1 || !r.previousValid || r.previousSecret != oldSecret || r.cookieSecret == oldSecret {
		t.Fatalf("idle admission did not rotate the cookie secret: version=%d, previous valid=%v", r.cookieVersion, r.previousValid)
	}

	r.halfOpen = cookieThreshold
	request := &Message{Payloads: []RawPayload{
		{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_COOKIE, Data: cookie})},
	}}
	required, err = r.admit(request, nonce, 2, endpoint)
	if err != nil || required {
		t.Fatalf("a cookie from the preceding generation was refused: required=%v, err=%v", required, err)
	}
}
