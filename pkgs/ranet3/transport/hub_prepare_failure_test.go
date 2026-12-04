// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package transport

import (
	"errors"
	"testing"
)

func TestNewHubReturnsNilOnPrepareFailure(t *testing.T) {
	refusal := errors.New("refused by the test")
	recording := &recordingPrepare{refuse: refusal}
	hub, err := NewHub(0, Runtime{Prepare: recording.prepare})
	if hub != nil {
		t.Fatalf("NewHub returned a hub with Prepare error %v", err)
	}
	if !errors.Is(err, refusal) {
		t.Fatalf("NewHub answered %v, want the Prepare refusal", err)
	}
}
