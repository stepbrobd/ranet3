// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// followupChain is a peer's rekey this end answered with its additional key exchange still to run in an IKE_FOLLOWUP_KE exchange
type followupChain struct {
	// ctx is the IKE SA the chain's exchange runs on
	ctx      *ikeContext
	link     [followupLinkLen]byte
	deadline time.Time
	// method is the additional key exchange the IKE_FOLLOWUP_KE runs
	method uint16
	// shared is SK(0), the secret of the CREATE_CHILD_SA
	shared []byte
	ni, nr []byte
	// made is the SA the chain makes
	made peerSA
	// done is closed when the chain ends, however it ends
	done chan struct{}
}

// peerSA is the SA a peer's rekey or creation makes, at the answer or once its chain's IKE_FOLLOWUP_KE ends
type peerSA interface {
	// kind names the SA as the events' sa attribute does
	kind() string
	// install makes the SA under ctx from shared, SK(0), and added, the secret of the additional key exchange or nil, with the nonces ni and nr, puts it in place and ends the peer's chain
	// it reports false where this end's own rekey superseded the SA and nothing was put in place
	install(s *Session, ctx *ikeContext, shared, added, ni, nr []byte) (bool, error)
}

// peerIKE is the IKE SA a peer's rekey makes
type peerIKE struct {
	suite      SASuite
	spiI, spiR uint64
	localSPI   *localIKESPI
}

func (*peerIKE) kind() string { return "ike" }

// peerChild is the Child SA a peer's creation or rekey makes, keyed by the key exchanges of entry
type peerChild struct {
	encr                Transform
	localSPI, remoteSPI uint32
	entry               kexEntry
}

func (*peerChild) kind() string { return "child" }

// newFollowupChain is the chain of a peer's rekey answered now, with the link of its IKE_FOLLOWUP_KE drawn and the wait for it started
// RFC 9370 section 2.2.4: "The responder MUST include this notification in a CREATE_CHILD_SA or IKE_FOLLOWUP_KE response message in case the next IKE_FOLLOWUP_KE exchange is expected, filling it with some data that would allow linking the current exchange to the next one."
func newFollowupChain(ctx *ikeContext, made peerSA, method uint16, shared, ni, nr []byte) *followupChain {
	c := &followupChain{ctx: ctx, method: method, shared: shared, ni: ni, nr: nr, made: made, deadline: time.Now().Add(followupWait), done: make(chan struct{})}
	rand.Read(c.link[:])
	return c
}

// links reports whether data is the link of the IKE_FOLLOWUP_KE, in a time that tells nothing of where the two differ
func (c *followupChain) links(data []byte) bool {
	return subtle.ConstantTimeCompare(c.link[:], data) == 1
}

func (c *followupChain) linkPayload() RawPayload {
	return linkPayload(c.link[:])
}

// linkPayload is the ADDITIONAL_KEY_EXCHANGE notify carrying data
// RFC 9370 section 2.2.4: "Its Notify Message Type value is 16441, and the Protocol ID and SPI Size are both set to 0."
func linkPayload(data []byte) RawPayload {
	return RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_ADDITIONAL_KEY_EXCHANGE, Data: data})}
}

// linkOf returns the data of the sole correctly framed ADDITIONAL_KEY_EXCHANGE notify, or nil if absent
// one with an SPI fails, and the Protocol ID of one without is ignored
// RFC 7296 section 3.10, of the Protocol ID: "If the SPI field is empty, this field MUST be sent as zero and MUST be ignored on receipt."
func linkOf(payloads []RawPayload) ([]byte, error) {
	var link []byte
	for _, payload := range payloads {
		if payload.Type != PayloadN {
			continue
		}
		notify, err := DecodeNotify(payload.Body)
		if err != nil {
			return nil, err
		}
		if notify.Type != N_ADDITIONAL_KEY_EXCHANGE {
			continue
		}
		if len(notify.SPI) != 0 || link != nil {
			return nil, errors.New("ike: invalid ADDITIONAL_KEY_EXCHANGE link")
		}
		link = append([]byte{}, notify.Data...)
	}
	return link, nil
}

// takeChainLocked ends the peer's chain and returns it, nil where none is open
// it must be called with stateMu held
func (s *Session) takeChainLocked() *followupChain {
	c := s.peerChain
	if c != nil {
		s.peerChain = nil
		close(c.done)
	}
	return c
}

// dropped tells of a chain this end dropped before its IKE_FOLLOWUP_KE, once
func (s *Session) dropped(c *followupChain, reason string) {
	slog.Info("ike dropped the peer's additional key exchange", "sa", c.made.kind(), "reason", reason)
	s.emit("ike.followup.dropped", slog.String("sa", c.made.kind()), slog.String("reason", reason))
}

// dropChain ends the peer's chain where why gives a reason to, and tells of it
// why runs with stateMu held and gives "" to keep the chain
func (s *Session) dropChain(why func(c *followupChain) string) {
	s.stateMu.Lock()
	var c *followupChain
	reason := ""
	if open := s.peerChain; open != nil {
		if reason = why(open); reason != "" {
			c = s.takeChainLocked()
			if made, ok := c.made.(*peerIKE); ok {
				s.releaseIKESPI(made.localSPI)
				made.localSPI = nil
			}
		}
	}
	s.stateMu.Unlock()
	if c != nil {
		s.dropped(c, reason)
	}
}

// superseded drops any chain, as a peer's new rekey or creation of an SA does, the peer running one at a time
func superseded(*followupChain) string { return "superseded" }

// expireChain drops the peer's chain once its wait ran out, or once the IKE SA it runs on is no longer current
func (s *Session) expireChain(now time.Time) {
	s.dropChain(func(c *followupChain) string {
		switch {
		case !now.Before(c.deadline):
			return "expired"
		case c.ctx != s.current:
			return "superseded"
		}
		return ""
	})
}

// nextChainExpiry is when the peer's chain runs out of time, for Run to wake at
func (s *Session) nextChainExpiry() (time.Time, bool) {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	if s.peerChain == nil {
		return time.Time{}, false
	}
	return s.peerChain.deadline, true
}

// chainKind names the SA the peer's open chain makes, "" where none is open
func (s *Session) chainKind() string {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return s.chainKindLocked()
}

// chainKindLocked is chainKind with stateMu held
func (s *Session) chainKindLocked() string {
	if s.peerChain == nil {
		return ""
	}
	return s.peerChain.made.kind()
}

// handleFollowup answers a peer's IKE_FOLLOWUP_KE on ctx
func (s *Session) handleFollowup(ctx *ikeContext, msgID uint32, inner []RawPayload) (*outbound, error) {
	link, err := linkOf(inner)
	if err != nil {
		return s.refuseRequest(ctx, msgID, IKE_FOLLOWUP_KE, err)
	}
	s.stateMu.RLock()
	c := s.peerChain
	linked := c != nil && c.ctx == ctx && ctx == s.current && link != nil && c.links(link)
	s.stateMu.RUnlock()
	// RFC 9370 section 2.2.4: "If the responder receives an IKE_FOLLOWUP_KE message for which it does not have a key exchange state, it MUST send back a new error type notification called "STATE_NOT_FOUND"."
	if !linked {
		// on the SA this end's rekey replaced, right after the answer its record keeps, that answer takes the kept answer's place as it does past the retention
		s.keepsStateNotFound(ctx, msgID)
		return s.responseNotify(ctx, msgID, IKE_FOLLOWUP_KE, N_STATE_NOT_FOUND)
	}
	// RFC 7296 section 2.25.2: "If a peer receives a request to rekey an IKE SA that it is currently trying to close, it SHOULD reply with TEMPORARY_FAILURE."
	// section 2.25.1: "If a peer receives a request to rekey a Child SA that it is currently trying to close, it SHOULD reply with TEMPORARY_FAILURE."
	// and a Child SA closes with its IKE SA
	// an IKE SA past its lifetime is closing as well, and the chain is kept for a peer that asks again before the close
	if s.closing.Load() || s.ikeExpired(ctx) {
		return s.responseNotify(ctx, msgID, IKE_FOLLOWUP_KE, N_TEMPORARY_FAILURE)
	}
	key, err := keData(inner, c.method)
	if err != nil {
		return s.refuseRequest(ctx, msgID, IKE_FOLLOWUP_KE, err)
	}
	secret, ciphertext, err := encapsulateKEM(c.method, key)
	if err != nil {
		// draft-ietf-ipsecme-ikev2-mlkem-09 section 2.2: "If the checks fail, the responder MUST reject the initiator's improper public key and SHOULD send a Notify payload of type INVALID_SYNTAX as a response to the request to prevent resource exhaustion or denial of service risks."
		rejected := &kexRejection{exchange: exchangeName(IKE_FOLLOWUP_KE), method: c.method, side: "key", err: err}
		s.emit("ike.kex.rejected", rejected.attrs()...)
		return s.refuseRequest(ctx, msgID, IKE_FOLLOWUP_KE, rejected)
	}
	return s.finishChain(ctx, msgID, c, secret, []RawPayload{{Type: PayloadKE, Body: EncodeKE(c.method, ciphertext)}})
}

// finishChain makes the SA of the peer's chain c from added, the secret of its IKE_FOLLOWUP_KE that ctx carried at msgID, and answers that exchange with answer where the SA is in place
// a failure of this end's keeps the SA the chain would replace, as handleIKERekey and handleChildRekey keep it
func (s *Session) finishChain(ctx *ikeContext, msgID uint32, c *followupChain, added []byte, answer []RawPayload) (*outbound, error) {
	placed, err := c.made.install(s, ctx, c.shared, added, c.ni, c.nr)
	switch {
	case err != nil:
		slog.Warn("ike cannot answer a peer rekey", "sa", c.made.kind(), "err", err)
	case !placed:
		// this end's own rekey won the simultaneous rekey, so the peer's chain was to stop before this exchange
		s.dropped(c, "superseded")
	default:
		return s.response(ctx, msgID, IKE_FOLLOWUP_KE, answer)
	}
	return s.responseNotify(ctx, msgID, IKE_FOLLOWUP_KE, N_TEMPORARY_FAILURE)
}

// install makes the Child SA and puts it in place, replacing the one the peer rekeys where it rekeys one
// RFC 9370 section 2.2.4: "KEYMAT = prf+ (SK_d, SK(0) | Ni | Nr | SK(1) |  ... SK(n))"
func (made *peerChild) install(s *Session, ctx *ikeContext, shared, added, ni, nr []byte) (bool, error) {
	s.stateMu.Lock()
	s.takeChainLocked()
	s.stateMu.Unlock()
	initKey, respKey, err := childSAKeymat(ctx.suite.PRFID, ctx.skD, shared, ni, nr, made.encr.ID, made.encr.KeyLengthBits, added)
	if err == nil {
		err = s.replaceKeyedChild(ChildSA{EncrID: made.encr.ID, EncrKeyBits: made.encr.KeyLengthBits, LocalSPI: made.localSPI, RemoteSPI: made.remoteSPI, InboundKey: initKey, OutboundKey: respKey}, made.entry, true)
	}
	return err == nil, err
}

// install makes the IKE SA and switches to it, or holds it as the collision's candidate
// RFC 9370 section 2.2.4: "SKEYSEED = prf(SK_d, SK(0) | Ni | Nr | SK(1) | ... SK(n))"
func (made *peerIKE) install(s *Session, ctx *ikeContext, shared, added, ni, nr []byte) (bool, error) {
	s.stateMu.Lock()
	reservation := made.localSPI
	made.localSPI = nil
	s.stateMu.Unlock()
	newContext, err := rekeyedContext(ctx, made.suite, shared, added, ni, nr, made.spiI, made.spiR, true)
	if err == nil {
		// the SPI map is shared by every mux on the hub
		// so a peer holding two sessions with this node can name an SPI already taken
		err = s.mux.RegisterIKE(made.spiI)
	}
	// the chain gives way to its SA under one lock, so this end's own rekey reads either as the rekey it collides with
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	s.takeChainLocked()
	if err != nil {
		s.releaseIKESPI(reservation)
		return false, err
	}
	newContext.localSPI = reservation
	placed := s.placePeerIKELocked(ctx, newContext, ni, nr, added != nil)
	return placed, nil
}

// awaitPeerRekey waits for the peer's chain on old, which won a simultaneous rekey this end's own lost, to replace old, and fails when the chain ends without replacing it or the IKE SA starts to close
func (s *Session) awaitPeerRekey(old *ikeContext, c *followupChain) error {
	select {
	case <-c.done:
	// a teardown's Delete waits for this rekey, and a closing IKE SA answers the chain's next exchange TEMPORARY_FAILURE, which would leave the chain open to its deadline
	case <-s.closingSignal():
		return errors.New("ike: IKE SA rekey: the IKE SA is closing")
	case <-s.mux.Done():
		return errors.New("ike: session closed")
	}
	if s.currentContext() == old {
		return fmt.Errorf("ike: IKE SA rekey: the peer's rekey that won the simultaneous rekey ended without replacing the IKE SA")
	}
	return nil
}
