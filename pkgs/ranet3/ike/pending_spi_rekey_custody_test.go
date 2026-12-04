// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"encoding/binary"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

func TestPendingLocalSPICollisionRefusesPeerIKERekey(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		h := newResponderHarness(t, nil)
		var holdAnswer atomic.Bool
		heldAnswer := make(chan []byte, 1)
		peerAnswer := make(chan []byte, 1)
		cfg := h.peerConfig()
		cfg.RemotePort = relay(t, h.remotePort, func(fromInitiator bool, header *Header, raw []byte) bool {
			if header == nil {
				return true
			}
			if fromInitiator && header.IsResponse() && header.ExchangeType == CREATE_CHILD_SA && holdAnswer.Load() {
				select {
				case heldAnswer <- bytes.Clone(raw):
				default:
				}
				return false
			}
			if !fromInitiator && header.IsResponse() && header.ExchangeType == CREATE_CHILD_SA {
				select {
				case peerAnswer <- bytes.Clone(raw):
				default:
				}
			}
			return true
		})
		initiator, responder := dialPaused(t, h, cfg)
		_ = runSession(t, initiator)
		_ = runSession(t, responder)
		oldInitiator := onOneIKESA(t, initiator, responder)
		oldResponder := responder.currentContext()
		children := initiator.Child()

		holdAnswer.Store(true)
		rekeyDone := make(chan error, 1)
		go func() { rekeyDone <- responder.RekeyIKE() }()
		var localAnswer []byte
		select {
		case localAnswer = <-heldAnswer:
		case <-time.After(answerBudget):
			t.Fatal("the responder's IKE rekey answer was not held")
		}

		responder.stateMu.RLock()
		local := responder.localRekey
		pendingSPI := uint64(0)
		if local != nil {
			pendingSPI = local.spiI
		}
		current := responder.current
		msgID := oldResponder.nextPeerMID
		responder.stateMu.RUnlock()
		if pendingSPI == 0 || local == nil || current != oldResponder {
			t.Fatal("the real IKE rekey has no pending local SPI on the original SA")
		}

		_, request := newPeerRekey(t, ikeProposal().Transforms, bytes.Repeat([]byte{7}, 32))
		proposal := findType(request, PayloadSA)
		proposals, err := DecodeSA(proposal.Body)
		if err != nil || len(proposals) != 1 {
			t.Fatalf("decode the peer rekey proposal: %v", err)
		}
		proposals[0].SPI = binary.BigEndian.AppendUint64(nil, pendingSPI)
		proposal.Body = EncodeSA(proposals)
		raw, err := EncryptMessage(oldInitiator.suite, oldInitiator.localEncryptionKey(), Header{
			SPIInitiator: oldInitiator.spiI,
			SPIResponder: oldInitiator.spiR,
			ExchangeType: CREATE_CHILD_SA,
			Flags:        FlagInitiator,
			MessageID:    msgID,
		}, nil, request)
		if err != nil {
			t.Fatal(err)
		}
		if err := initiator.Mux().SendIKE(raw); err != nil {
			t.Fatalf("send the peer rekey with the pending local SPI: %v", err)
		}

		var answer []byte
		select {
		case answer = <-peerAnswer:
		case <-time.After(answerBudget):
			t.Fatal("the peer rekey received no answer")
		}
		message, err := DecodeMessage(answer)
		if err != nil {
			t.Fatalf("decode the peer rekey answer: %v", err)
		}
		inner, err := DecryptMessage(oldResponder.suite, oldResponder.localEncryptionKey(), answer, message)
		if err != nil {
			t.Fatalf("decrypt the peer rekey answer: %v", err)
		}
		refused := message.Header.IsResponse() && message.Header.ExchangeType == CREATE_CHILD_SA && message.Header.MessageID == msgID
		if notifyPayload := findType(inner, PayloadN); notifyPayload == nil {
			refused = false
		} else if notify, err := DecodeNotify(notifyPayload.Body); err != nil || notify.Type != N_NO_PROPOSAL_CHOSEN {
			refused = false
		}
		if findType(inner, PayloadSA) != nil {
			refused = false
		}
		if !refused {
			t.Errorf("the pending-SPI peer rekey answer was not N_NO_PROPOSAL_CHOSEN without an SA")
		}

		responder.stateMu.RLock()
		stillPending := responder.localRekey != nil && responder.localRekey.spiI == pendingSPI
		stillCurrent := responder.current == oldResponder
		noCollision := responder.collision == nil
		responder.stateMu.RUnlock()
		if !stillPending || !stillCurrent || !noCollision {
			t.Errorf("the refused peer rekey changed the pending rekey or current IKE SA")
		}
		if err := espPasses(initiator, responder); err != nil {
			t.Errorf("authenticated ESP from the initiator failed during rekey: %v", err)
		}
		if err := espPasses(responder, initiator); err != nil {
			t.Errorf("authenticated ESP from the responder failed during rekey: %v", err)
		}

		holdAnswer.Store(false)
		if err := initiator.Mux().SendIKE(localAnswer); err != nil {
			t.Fatalf("release the real IKE rekey answer: %v", err)
		}
		select {
		case err := <-rekeyDone:
			if err != nil {
				t.Fatalf("complete the real IKE rekey: %v", err)
			}
		case <-time.After(answerBudget):
			t.Fatal("the real IKE rekey did not complete")
		}
		if refused {
			onOneIKESA(t, initiator, responder)
			carriesBothWays(t, initiator, responder, children)
		}
	})(t)
}
