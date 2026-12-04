// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

// RFC 7296 section 2.8: "the Delete payload to delete itself MUST be the last request sent over the old IKE SA."
func TestQueuedChildSARequestDoesNotFollowIKESADelete(t *testing.T) {
	bubble.Run(testQueuedChildSARequestDoesNotFollowIKESADelete)(t)
}

func testQueuedChildSARequestDoesNotFollowIKESADelete(t *testing.T) {
	h := newResponderHarness(t, nil)
	var watching atomic.Bool
	var hold atomic.Bool
	hold.Store(true)
	var first sync.Once
	deleteHeld := make(chan struct{})
	childSent := make(chan struct{}, 1)
	cfg := h.peerConfig()
	cfg.RemotePort = relay(t, h.remotePort, func(fromInitiator bool, header *Header, _ []byte) bool {
		if !watching.Load() || !fromInitiator || header == nil || header.IsResponse() {
			return true
		}
		switch header.ExchangeType {
		case INFORMATIONAL:
			if hold.Load() {
				first.Do(func() { close(deleteHeld) })
				return false
			}
		case CREATE_CHILD_SA:
			select {
			case childSent <- struct{}{}:
			default:
			}
			return false
		}
		return true
	})
	initiator, responder := dialPaused(t, h, cfg)
	initiator.requests = make(chan *localRequest, 1)
	runSession(t, responder)
	runSession(t, initiator)
	if !waitUntil(initiator.serving.Load) {
		t.Fatal("Run never served the session")
	}

	watching.Store(true)
	deleteDone := make(chan error, 1)
	go func() {
		_, err := initiator.request(INFORMATIONAL, deleteIKEPayloads())
		deleteDone <- err
	}()
	select {
	case <-deleteHeld:
	case <-time.After(answerBudget):
		t.Fatal("no Delete of the IKE SA went out")
	}

	child := &localRequest{exchange: CREATE_CHILD_SA, result: make(chan requestResult, 1)}
	initiator.requests <- child
	if len(initiator.requests) != 1 {
		t.Fatal("the Child SA request was not queued while the Delete was held")
	}
	hold.Store(false)
	select {
	case err := <-deleteDone:
		if err != nil {
			t.Fatalf("the Delete of the IKE SA failed: %v", err)
		}
	case <-time.After(answerBudget):
		t.Fatal("the held Delete of the IKE SA was not answered")
	}
	select {
	case result := <-child.result:
		if result.err == nil || result.err.Error() != "ike: the IKE SA's Delete was sent" {
			t.Fatalf("the queued Child SA request failed with %v, want the IKE SA's Delete refusal", result.err)
		}
	case <-childSent:
		t.Fatal("the queued Child SA request went out after the Delete of the IKE SA")
	case <-time.After(answerBudget):
		t.Fatal("the queued Child SA request was neither refused nor sent")
	}
}
