// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"errors"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

// a link with a nonzero Protocol ID and an empty SPI is the link all the same, so the peer's IKE SA and Child SA chains finish on it
// RFC 7296 section 3.10 on a notify's Protocol ID: "If the SPI field is empty, this field MUST be sent as zero and MUST be ignored on receipt."
func TestFollowupIgnoresLinkProtocolWithoutSPI(t *testing.T) {
	for _, path := range []struct {
		name  string
		child bool
	}{{"peer IKE SA", false}, {"peer Child SA", true}} {
		t.Run(path.name, bubble.Run(func(t *testing.T) {
			s, _ := answeringChain(t, chainSuite, chainLists)
			ctx, oldChild := s.current, s.Child()
			var peer *peerRekey
			var request []RawPayload
			if path.child {
				peer, request = newPeerChildRekey(t, s, childOffer, drawnOctets(t, 32))
				peer.rekey(t, s.handleChildRekey, ctx, request)
			} else {
				peer, request = newPeerRekey(t, hybridOffer, drawnOctets(t, 32))
				peer.rekey(t, s.handleIKERekey, ctx, request)
			}
			followup, decapsulate := followupRequest(t, ML_KEM_768, nil)
			link := RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_ADDITIONAL_KEY_EXCHANGE, Protocol: ProtoESP, Data: peer.link})}
			raw, err := s.handleFollowup(ctx, 0, append(followup, link))
			if err != nil || raw == nil {
				t.Fatalf("the link with Protocol ID %d and no SPI drew %v, %v, want KEr", ProtoESP, raw, err)
			}
			answer := sealedAnswer(t, ctx, raw.whole)
			if findType(answer, PayloadKE) == nil {
				t.Fatalf("the link with Protocol ID %d and no SPI drew %v, want KEr", ProtoESP, payloadTypes(answer))
			}
			peer.take(t, answer, ML_KEM_768, decapsulate)
			if path.child {
				if got := s.Child(); !peer.installed(s) || s.retiringChild().LocalSPI != oldChild.LocalSPI {
					t.Errorf("the responder holds the Child SA of SPIs %08x and %08x, want %08x and %08x from the chain", got.LocalSPI, got.RemoteSPI, peer.espR, peer.espI)
				}
			} else if current, _ := s.contexts(); current == ctx || current.spiI != peer.spiI || current.spiR != peer.spiR || current.suite != chainSuite || !sameKeys(current, peer.keys(t, ctx, chainSuite)) {
				t.Error("the responder is not current on the SA of the chain")
			}
		}))
	}
}

func TestFollowupRejectsNonzeroLinkSPISize(t *testing.T) {
	testFollowupRejectsMalformedLinkField(t, func(link []byte) RawPayload {
		return RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_ADDITIONAL_KEY_EXCHANGE, SPI: []byte{0, 0, 0, 1}, Data: link})}
	})
}

func testFollowupRejectsMalformedLinkField(t *testing.T, malformed func([]byte) RawPayload) {
	t.Helper()
	for _, path := range []struct {
		name  string
		child bool
	}{{"peer IKE SA", false}, {"peer Child SA", true}} {
		t.Run(path.name, bubble.Run(func(t *testing.T) {
			mux, other := lifecycleMuxes(t)
			s := answeringSession(t, mux, chainSuite, ChildSA{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 128, LocalSPI: 21, RemoteSPI: 22}, 0, chainLists)
			keyLen := int(chainSuite.EncrKeyBits)/8 + 4
			s.current.skei, s.current.sker = drawnOctets(t, keyLen), drawnOctets(t, keyLen)
			ctx, oldChild := s.current, s.Child()
			oldKey := append([]byte(nil), ctx.skD...)
			var peer *peerRekey
			var request []RawPayload
			if path.child {
				peer, request = newPeerChildRekey(t, s, childOffer, drawnOctets(t, 32))
				peer.rekey(t, s.handleChildRekey, ctx, request)
			} else {
				peer, request = newPeerRekey(t, hybridOffer, drawnOctets(t, 32))
				peer.rekey(t, s.handleIKERekey, ctx, request)
			}
			if len(peer.link) != followupLinkLen {
				t.Fatalf("the peer's rekey carries a link of %d octets, want %d", len(peer.link), followupLinkLen)
			}
			followup, _ := followupRequest(t, ML_KEM_768, nil)
			raw, err := s.handleFollowup(ctx, 0, append(followup, malformed(peer.link)))
			if _, ok := errors.AsType[invalidSyntaxSent](err); !ok || raw == nil || !notified(sealedAnswer(t, ctx, raw.whole), N_INVALID_SYNTAX, nil) {
				t.Errorf("the malformed link drew %v, %v, want INVALID_SYNTAX", raw, err)
			}
			if current, retained := s.contexts(); current != ctx || retained != nil || !bytes.Equal(ctx.skD, oldKey) {
				t.Error("the malformed link changed the IKE SA")
			}
			gotChild := s.Child()
			if gotChild.LocalSPI != oldChild.LocalSPI || gotChild.RemoteSPI != oldChild.RemoteSPI || !bytes.Equal(gotChild.InboundKey, oldChild.InboundKey) || !bytes.Equal(gotChild.OutboundKey, oldChild.OutboundKey) || s.retiringChild().LocalSPI != 0 {
				t.Error("the malformed link installed or retired a Child SA")
			}
			if path.child {
				if err := other.RegisterESP(peer.espR); err != nil {
					t.Errorf("the malformed link registered the Child SA SPI: %v", err)
				}
			} else if err := other.RegisterIKE(peer.spiI); err != nil {
				t.Errorf("the malformed link registered the IKE SA SPI: %v", err)
			}
		}))
	}
}
