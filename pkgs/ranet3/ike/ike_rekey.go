// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

package ike

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"
)

// saEnding is a rekey failure that ends the IKE SA
// reason names why as ike.sa.closed does
// noDelete forbids the old-SA teardown Delete when the candidate's Delete went unanswered
type saEnding struct {
	reason   string
	err      error
	noDelete bool
}

func (e *saEnding) Error() string { return e.err.Error() }
func (e *saEnding) Unwrap() error { return e.err }

// RekeyIKE replaces the IKE SA while retaining the current Child SAs
// Run must be serving the IKE requests it sends
// a failure it returns as a *saEnding ends the IKE SA, with a Delete unless the candidate's went unanswered
// it fails while the peer's rekey of either SA runs its additional key exchange
func (s *Session) RekeyIKE() (err error) {
	s.requestMu.Lock()
	defer s.requestMu.Unlock()
	// the SA this rekey places displaces a retained IKE SA under stateMu, whose end is told once the lock is released
	defer s.tellRetired()
	s.emit("ike.rekey.started", slog.String("sa", "ike"))
	defer func() { s.rekeyEnded("ike", err) }()
	defer func() {
		if !rejectedWith(err, N_STATE_NOT_FOUND) {
			s.stateNotFounds = 0
		}
	}()
	// the peer refuses this end's rekey while its own rekey of either SA runs its chain, for the reasons handleIKERekey refuses the peer's, so this end starts none then and the schedule retries after its backoff
	if s.chainKind() != "" {
		return errors.New("ike: IKE SA rekey: the peer's own rekey runs its additional key exchange")
	}
	ni := make([]byte, nonceLen)
	if err := s.ikeRekeyNonce(ni); err != nil {
		return fmt.Errorf("ike: generate IKE SA rekey nonce: %w", err)
	}
	lists := s.lists()
	// the SA is read under the lock that records the rekey, so a peer's rekey answered before it made the SA this one replaces, and one answered after it collides with this one
	s.stateMu.Lock()
	old := s.current
	if !lists.holdsPRF(old.suite.PRFID) {
		s.stateMu.Unlock()
		return fmt.Errorf("ike: IKE SA rekey: %w", ErrPRFUnlisted)
	}
	// neither SPI of the SA being replaced
	// it stays routed by both until its Delete completes
	// and the Delete unregisters what it named
	reservation := reserveIKESPI(func() uint64 {
		spi := randUint64Nonzero()
		if spi == old.spiI || spi == old.spiR {
			return 0
		}
		return spi
	})
	s.ownIKESPI(reservation)
	spiI := reservation.value
	local := &ikeRekey{old: old, spiI: spiI, nonce: ni}
	s.localRekey = local
	s.stateMu.Unlock()
	defer func() {
		s.stateMu.Lock()
		defer s.stateMu.Unlock()
		if s.localRekey == local {
			s.localRekey = nil
		}
		if (s.current == nil || s.current.localSPI != reservation) && (s.old == nil || s.old.localSPI != reservation) && (s.collision == nil || s.collision.localSPI != reservation) {
			s.releaseIKESPI(reservation)
		}
		// a candidate left in the slot waits for the peer's Delete from here, and an earlier bound stands
		if s.collision != nil {
			if by := s.retainedUntil(s.collision, time.Now()); s.collisionBy.IsZero() || by.Before(s.collisionBy) {
				s.collisionBy = by
			}
		}
		s.crossing = nil
	}()
	entries := lists.rekeyable(old.suite.entry())
	// RFC 7296 section 1.3: "The Diffie-Hellman group of the KEi MUST be an element of the group the initiator expects the responder to accept (additional Diffie-Hellman groups can be proposed)."
	// the peer took the IKE SA's group in the exchange that made the SA
	group := old.suite.DHGroup
	if !slices.ContainsFunc(entries, func(entry kexEntry) bool { return entry.group == group }) {
		group = entries[0].group
	}
	if slices.ContainsFunc(entries, func(entry kexEntry) bool { return !entry.classical() }) {
		s.quiet.Store(true)
	}
	defer s.quiet.Store(false)
	spi := make([]byte, 8)
	binary.BigEndian.PutUint64(spi, spiI)
	var (
		offer    []Proposal
		dh       *DHKeyPair
		response []RawPayload
		// answered is when the answer came, which the peer's wait for the IKE_FOLLOWUP_KE runs from
		answered time.Time
	)
	for attempt := range 2 {
		offer = lists.ikeRekeyProposals(spi, old.suite, group)
		dh, err = GenerateDH(group)
		if err != nil {
			return fmt.Errorf("ike: generate IKE SA rekey DH key: %w", err)
		}
		// the request names old, so a peer's Delete that made its own rekey of old current meanwhile fails the request rather than sending it on that SA
		response, err = s.requestOnLocked(old, CREATE_CHILD_SA, []RawPayload{
			{Type: PayloadSA, Body: EncodeSA(offer)},
			{Type: PayloadNonce, Body: EncodeNonce(ni)},
			{Type: PayloadKE, Body: EncodeKE(group, dh.PublicBytes())},
		})
		if err != nil {
			if s.adopted(local) {
				return nil
			}
			return fmt.Errorf("ike: IKE SA rekey request: %w", err)
		}
		answered = time.Now()

		var invalidKE *Notify
		for i := range response {
			if response[i].Type != PayloadN {
				continue
			}
			notify, err := DecodeNotify(response[i].Body)
			if err != nil {
				return fmt.Errorf("ike: invalid IKE SA rekey notify: %w", err)
			}
			if notify.Type == N_INVALID_KE_PAYLOAD {
				invalidKE = &notify
				break
			}
		}
		if invalidKE == nil {
			break
		}
		// an INVALID_KE_PAYLOAD this end does not retry refuses the request as any other error notify does
		refused := &rejectedError{exchange: "IKE SA rekey", notify: *invalidKE}
		if len(invalidKE.Data) != 2 {
			return s.refusedIKERekey(local, fmt.Errorf("%w with %d octets of data", refused, len(invalidKE.Data)))
		}
		retryGroup := binary.BigEndian.Uint16(invalidKE.Data)
		if attempt != 0 {
			return s.refusedIKERekey(local, fmt.Errorf("%w again, requesting DH group %d", refused, retryGroup))
		}
		if !slices.Contains(transformsOf(offer), Transform{Type: TransDH, ID: retryGroup}) {
			return s.refusedIKERekey(local, fmt.Errorf("%w, requesting unoffered DH group %d", refused, retryGroup))
		}
		// RFC 7296 section 1.3: "In the case of such a rejection, the CREATE_CHILD_SA exchange fails, and the initiator will probably retry the exchange with a Diffie-Hellman proposal and KEi in the group that the responder gave in the INVALID_KE_PAYLOAD Notify payload."
		group = retryGroup
	}

	answer, err := readIKERekeyAnswer(response, offer, group, dh)
	if err != nil {
		return s.refusedIKERekey(local, err)
	}
	chained := answer.link != nil
	// candidate is the SA this end's exchange made at the peer, which an answer running an additional key exchange makes only at its IKE_FOLLOWUP_KE
	var candidate *ikeContext
	if !chained {
		if candidate, err = rekeyedContext(old, answer.suite, answer.shared, nil, ni, answer.nonce, spiI, answer.spiR, false); err != nil {
			return fmt.Errorf("ike: derive IKE SA rekey keys: %w", err)
		}
		candidate.localSPI = reservation
		if err := s.mux.RegisterIKE(spiI); err != nil {
			return fmt.Errorf("ike: register rekeyed IKE SA: %w", err)
		}
	}
	// a peer's rekey collides with this one once this end answered it, with an SA made or with a chain still open, and the nonces of the exchange that made each settle it
	s.stateMu.Lock()
	// only peerDeletedIKE clears the rekey before its end
	if s.localRekey != local {
		s.stateMu.Unlock()
		// RFC 7296 section 2.8.2: "If the peer that did notice the simultaneous rekey gets the delete request from the other peer for the old IKE SA, it knows that the other peer did not detect the simultaneous rekey, and the first peer can forget its own rekey attempt."
		// the peer's SA is current already, and the SA this end's exchange made goes as a redundant one
		_ = s.yieldIKERekey(old, candidate, nil, nil)
		return nil
	}
	if local.collisionExpired {
		// requestMu excludes a caller's Delete until the candidate's Delete is confirmed
		s.oldDeleteBlocked.Store(true)
		s.stateMu.Unlock()
		deleted := s.yieldIKERekey(old, candidate, nil, nil)
		if deleted == nil {
			s.oldDeleteBlocked.Store(false)
		}
		return &saEnding{
			reason:   "collision expired",
			err:      errors.New("ike: peer IKE SA rekey candidate expired before the crossing was settled"),
			noDelete: deleted != nil,
		}
	}
	collision, chain := s.collision, s.peerChain
	if collision != s.crossing {
		collision = nil
	}
	// a peer's chain opened as this rekey started collides with it only where it rekeys the IKE SA
	if s.chainKindLocked() != "ike" {
		chain = nil
	}
	peerNi, peerNr := local.peerNonce, local.peerResponseNonce
	if chain != nil {
		peerNi, peerNr = chain.ni, chain.nr
	}
	lost := (collision != nil || chain != nil) && lowestNonceBelongsToFirst(ni, answer.nonce, peerNi, peerNr)
	local.lost, local.chain = lost, !lost && chained
	// the decision and what rekeyTakenLocked reads of it are written in one section of the lock
	if !lost && !chained {
		s.replaceLocked(old, candidate)
		s.recordCollisionLocked(old, local)
	}
	s.stateMu.Unlock()
	if lost {
		slog.Info("ike simultaneous rekey selected peer candidate")
		// the peer's SA is current from here where its exchange made it, so the rekey has taken effect whatever the Delete of this end's does
		_ = s.yieldIKERekey(old, candidate, collision, local)
		if collision != nil {
			return nil
		}
		// RFC 9370 section 2.2.4: "if additional key exchanges are negotiated in the CREATE_CHILD_SA exchange in which the smallest nonce is used, then, because there is nothing to delete yet, the initiator of this exchange just stops the rekeying process, and it MUST NOT initiate the IKE_FOLLOWUP_KE exchange."
		// the winner is the peer's chain, which makes its SA at its IKE_FOLLOWUP_KE, and Run starts nothing on old until then, since strongSwan destroys an IKE SA that takes any other request while it waits for IKE_FOLLOWUP_KE
		s.quiet.Store(true)
		return s.awaitPeerRekey(old, chain)
	}
	if collision != nil || chain != nil {
		// RFC 7296 section 2.8.2: "The new IKE SA containing the lowest nonce SHOULD be deleted by the node that created it, and the other surviving new IKE SA MUST inherit all the Child SAs."
		// the peer created the redundant SA here, and a Delete of it from this end as well would cross the peer's, whose answer from this end retires the SA its own Delete runs on
		// it stays registered for the peer's Delete to be answered, and expireRetainedContexts gives up on a Delete that never comes
		// a peer's chain that lost stops before its IKE_FOLLOWUP_KE, and Run drops it once this end's SA is current
		slog.Info("ike simultaneous rekey selected local candidate")
	}
	if chained {
		added, err := s.followup(old, answer.suite.Addition, answer.link, answered)
		if err != nil {
			if s.adopted(local) {
				return nil
			}
			// RFC 9370 section 2.2.4: "If the responder receives an IKE_FOLLOWUP_KE message for which it does not have a key exchange state, it MUST send back a new error type notification called "STATE_NOT_FOUND"."
			// the peer holds no chain of this exchange then and makes no SA of it, so a candidate its own completed chain made, held here, is the SA both ends keep, as where the CREATE_CHILD_SA is refused
			// RFC 9370 section 2.2.4: "if additional key exchanges are negotiated in the CREATE_CHILD_SA exchange in which the smallest nonce is used, then, because there is nothing to delete yet, the initiator of this exchange just stops the rekeying process, and it MUST NOT initiate the IKE_FOLLOWUP_KE exchange."
			// so a peer whose chain sent its IKE_FOLLOWUP_KE did not give way and runs on the SA it made, while a classical candidate may be one the peer gave way on and deletes, which is not taken
			// the IKE SA a taken candidate replaces goes with the peer's Delete, and otherwise the refusal ends the rekey as before, the third in a row with none held the IKE SA
			if rejectedWith(err, N_STATE_NOT_FOUND) && s.heldFromPeersChain(local) {
				return s.refusedIKERekey(local, err)
			}
			return err
		}
		replacement, err := rekeyedContext(old, answer.suite, answer.shared, added, ni, answer.nonce, spiI, answer.spiR, false)
		if err != nil {
			return &saEnding{reason: "local failure", err: fmt.Errorf("ike: derive IKE SA rekey keys: %w", err)}
		}
		replacement.localSPI = reservation
		if err := s.mux.RegisterIKE(spiI); err != nil {
			return fmt.Errorf("ike: register rekeyed IKE SA: %w", err)
		}
		s.stateMu.Lock()
		s.replaceLocked(old, replacement)
		s.recordCollisionLocked(old, local)
		s.stateMu.Unlock()
	}

	// RFC 7296 section 2.8: "After the new equivalent IKE SA is created, the initiator deletes the old IKE SA, and the Delete payload to delete itself MUST be the last request sent over the old IKE SA."
	// the replacement is current from here, so the rekey has taken effect whatever this exchange does, a peer's own Delete of the old SA arriving first and a refusal among them
	deleted := s.sendOwnDeleteLocked(old)
	if deleted != nil {
		slog.Info("ike replaced IKE SA was not deleted by this end", "spi", old.spiI, "err", deleted)
		if errors.Is(deleted, errReplacedKept) {
			return nil
		}
	}
	s.retireOwn(old, deleted)
	return nil
}

// heldFromPeersChain reports whether the peer's rekey held as local's collision was made by the peer's chain
func (s *Session) heldFromPeersChain(local *ikeRekey) bool {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return local.peerChained
}

// adopted reports whether the peer's Delete of the SA local rekeys made the peer's candidate current, after which local's exchange on that SA fails and the rekey ends as a lost crossing ends, with nil
// RFC 7296 section 2.8.2: "If the peer that did notice the simultaneous rekey gets the delete request from the other peer for the old IKE SA, it knows that the other peer did not detect the simultaneous rekey, and the first peer can forget its own rekey attempt."
func (s *Session) adopted(local *ikeRekey) bool {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return local.adopted
}

// retireOwn ends ctx, an IKE SA this end deleted, where the session still holds it once deleted, the outcome of that Delete, is known
func (s *Session) retireOwn(ctx *ikeContext, deleted error) {
	reason := retiredAnswered
	if deleted != nil {
		reason = retiredUnanswered
	}
	s.stateMu.Lock()
	switch {
	case s.old == ctx:
		s.retireLocked(ctx, reason, "")
		s.old = nil
	case s.collision == ctx:
		s.retireLocked(ctx, reason, "")
		s.collision = nil
	}
	if !s.routedLocked(ctx.spiI) {
		s.forgetRecordLocked(ctx)
	}
	s.releaseSPILocked(ctx.spiI)
	s.releaseContextSPILocked(ctx)
	s.stateMu.Unlock()
	s.tellRetired()
}

// replaceLocked makes replacement, the SA this end's rekey of old made, current, and keeps old for this end's Delete of it, retained from now, with stateMu held
// an answer that made no SA to the peer's rekey of old, a refusal or one that opened a chain this end's rekey won over, sent while old was current and with no later request of the peer's taken there, is recorded from now, as one sent on old once replaced is
// the peer resends that rekey on old until the answer or this end's Delete reaches it, and its later request would show it took the answer
func (s *Session) replaceLocked(old, replacement *ikeContext) {
	old.ownDelete, old.replacedAt = true, time.Now()
	s.retainOldLocked(old)
	s.current = replacement
	if !old.refusedAt.IsZero() && old.nextPeerMID <= old.refusedRekey+1 && !s.ikeExpired(old) {
		s.recordLocked(old, replacement, old.refusedRekey, old.refusedAt, old.replacedAt)
	}
}

// yieldIKERekey ends this end's rekey of old in favor of a peer's rekey of it, making winner current where it is the SA the peer's exchange made
// candidate is the SA this end's exchange made at the peer, nil where its additional key exchange never ran, and it goes with a Delete of its own
// local is this end's rekey, which holds the peer's rekey that made winner, nil with no winner
// it returns the candidate Delete's outcome. Outside a closing session, a failed Delete does not undo the winning rekey
func (s *Session) yieldIKERekey(old, candidate, winner *ikeContext, local *ikeRekey) error {
	// the winner and the redundant context both stay visible to dispatch while the Delete is outstanding
	s.stateMu.Lock()
	// the peer's Delete of old made winner current and released old already where it was adopted, so neither is placed or recorded again
	if winner != nil && !local.adopted {
		s.retainOldLocked(old)
		s.current, s.collision = winner, nil
		s.recordCollisionLocked(old, local)
	}
	if candidate != nil {
		candidate.ownDelete = true
		s.retainCollisionLocked(candidate)
	}
	s.stateMu.Unlock()
	if candidate == nil {
		return nil
	}
	// the redundant SA goes whether or not the peer answers
	// one left in s.collision refuses every later peer rekey
	// and the next rekey of this end's would collide with it, with no peer nonce to settle on
	deleted := s.sendOwnDeleteLocked(candidate)
	if deleted != nil {
		slog.Info("ike redundant IKE SA was not deleted by this end", "spi", candidate.spiI, "err", deleted)
	}
	// released only while nothing else routes by it
	// unregistering the SA the session is current on leaves the control channel deaf while ESP flows
	s.retireOwn(candidate, deleted)
	return deleted
}

// sendOwnDeleteLocked is called with requestMu held
func (s *Session) sendOwnDeleteLocked(ctx *ikeContext) error {
	answer, err := s.requestOnLocked(ctx, INFORMATIONAL, deleteIKEPayloads())
	if err == nil {
		err = refusal("INFORMATIONAL", answer)
	}
	return err
}

// errReplacedKept ends this end's Delete of the IKE SA its rekey replaced where keepReplaced keeps that SA
var errReplacedKept = errors.New("ike: the Delete of the replaced IKE SA went unanswered, and the SA is kept for the peer's requests")

// keepReplaced decides, as Run deems a Delete of ctx from this end failed, whether the session keeps ctx, and reports whether it does
// RFC 7296 section 2.8.2: "when the peer that did not notice the simultaneous rekey gets the request to rekey the IKE SA that it has already successfully rekeyed, it SHOULD return TEMPORARY_FAILURE"
// a peer whose crossing rekey this end refused, or answered and then won against, runs on the SA this end's rekey replaced until that answer or the Delete reaches it, so the record of the answer holds that SA to the record's end, which its lifetime caps, and each resend draws the kept answer
// with no record the SA stays to the earlier of its lifetime and retainedContextDeadline after the rekey
// past its lifetime it answers none, so it goes with its Delete then, and a peer's rekey of the current SA or this end's next rekey replaces it as it would an SA nothing kept
func (s *Session) keepReplaced(ctx *ikeContext) bool {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	if ctx != s.old || !ctx.ownDelete || s.ikeExpired(ctx) {
		return false
	}
	ctx.kept = true
	if ends := ctx.established.Add(s.timing.IKERekeyInterval); s.timing.IKERekeyInterval > 0 && ends.Before(s.oldBy) {
		s.oldBy = ends
	}
	return true
}

// rekeyedContext is the IKE SA a rekey of old makes in suite between spiI and spiR, keyed by the shared secret of its CREATE_CHILD_SA and added, that of its additional key exchange or nil, the responder's where responder holds
func rekeyedContext(old *ikeContext, suite SASuite, shared, added, ni, nr []byte, spiI, spiR uint64, responder bool) (*ikeContext, error) {
	keys, err := DeriveRekeyedIKEKeys(old.suite.PRFID, old.skD, suite, shared, ni, nr, spiI, spiR, added)
	if err != nil {
		return nil, err
	}
	return &ikeContext{suite: suite, skD: keys.SKd, skei: keys.SKei, sker: keys.SKer, skpi: keys.SKpi, skpr: keys.SKpr, spiI: spiI, spiR: spiR, responder: responder, established: time.Now()}, nil
}

// followup runs on old the IKE_FOLLOWUP_KE exchange of method, echoing link of the answer that came at answered, and returns its secret
func (s *Session) followup(old *ikeContext, method uint16, link []byte, answered time.Time) ([]byte, error) {
	pair, err := generateKEM(method)
	if err != nil {
		return nil, &saEnding{reason: "local failure", err: err}
	}
	// RFC 9370 section 2.2.4: "The initiator MUST send back this notification intact in the request message of the next IKE_FOLLOWUP_KE exchange."
	// the peer's wait runs from the answer, and followupWait is scaled to the timeout Run resends on
	result := s.awaitLocked(&localRequest{exchange: IKE_FOLLOWUP_KE, inner: []RawPayload{{Type: PayloadKE, Body: EncodeKE(method, pair.PublicBytes())}, linkPayload(link)},
		context: old, result: make(chan requestResult, 1), lateFrom: answered.Add(s.retransmitAfter * (followupWait / requestTimeout))})
	if result.err != nil {
		return nil, fmt.Errorf("ike: IKE_FOLLOWUP_KE: %w", result.err)
	}
	answer := result.inner
	if err := refusal("IKE_FOLLOWUP_KE", answer); err != nil {
		return nil, s.refusedFollowup(err, result.late)
	}
	// RFC 9370 section 2.2.4: "The responder MUST include this notification in a CREATE_CHILD_SA or IKE_FOLLOWUP_KE response message in case the next IKE_FOLLOWUP_KE exchange is expected, filling it with some data that would allow linking the current exchange to the next one."
	// a link in the last answer, well formed or not, tells of a peer that may hold a chain waiting on this end, so the IKE SA ends as readIKERekeyAnswer ends it
	if link, err := linkOf(answer); err != nil || link != nil {
		if err == nil {
			err = errors.New("ike: IKE_FOLLOWUP_KE answer carried ADDITIONAL_KEY_EXCHANGE after the last key exchange")
		}
		return nil, &saEnding{reason: "rekey answer refused", err: err}
	}
	ciphertext, err := keData(answer, method)
	var secret []byte
	if err == nil {
		secret, err = pair.SharedSecret(ciphertext)
	}
	if err != nil {
		// draft-ietf-ipsecme-ikev2-mlkem-09 section 2.2: "If the error occurs in the CREATE_CHILD_SA or IKE_FOLLOWUP_KE exchanges, the initiator MUST delete the existing IKE SA and send a Delete payload in a new INFORMATIONAL exchange for the responder to also remove it."
		// a missing KE and another method end it alike, since the two ends then hold different state
		rejected := &kexRejection{exchange: exchangeName(IKE_FOLLOWUP_KE), method: method, side: "ciphertext", err: err}
		slog.Warn("ike rejected the responder's ML-KEM ciphertext", "err", rejected)
		s.emit("ike.kex.rejected", rejected.attrs()...)
		return nil, &saEnding{reason: "kex rejected", err: rejected}
	}
	return secret, nil
}

// refusedFollowup is how a rekey ends whose IKE_FOLLOWUP_KE the peer refused with err, late where the refusal came after a send past the peer's wait
// RFC 9370 section 2.2.4: "If the initiator receives this notification in response to an IKE_FOLLOWUP_KE exchange performing an additional key exchange, it MUST cancel this exchange and MUST treat the whole series of exchanges started from the CREATE_CHILD_SA exchange as having failed."
// RFC 9370 section 2.2.4: "If the initiator continues to receive STATE_NOT_FOUND notifications after several retries, it MUST treat this situation as a fatal error and delete the IKE SA by sending a DELETE payload."
// a late STATE_NOT_FOUND may tell only that the peer's wait ran out while the path lost the sends, so it is no sign of lost state and is not counted
func (s *Session) refusedFollowup(err error, late bool) error {
	if !rejectedWith(err, N_STATE_NOT_FOUND) || late {
		return err
	}
	if s.stateNotFounds++; s.stateNotFounds >= stateNotFoundLimit {
		return &saEnding{reason: "state not found", err: fmt.Errorf("ike: %d IKE SA rekeys in a row were answered STATE_NOT_FOUND: %w", s.stateNotFounds, err)}
	}
	return err
}

// refusedIKERekey is how local, this end's IKE SA rekey, ends where its CREATE_CHILD_SA drew a refusal or an answer this end does not take, err saying which, nil where it takes the peer's rekey of the same SA held for it in its place or where the peer's Delete of that SA took it already
// RFC 7296 section 2.8.2, of a peer that stops its rekey at an error notify: "Because the other peer has already rekeyed the exchange, doing so does not have any ill effects."
// RFC 7296 section 2.25: "A TEMPORARY_FAILURE notification SHOULD be sent when a peer receives a request that cannot be completed due to a temporary condition such as a rekeying operation."
// RFC 9370 section 2.2.4: "In this case, a TEMPORARY_FAILURE notification MUST be sent in response to such a request."
// a crossing should draw TEMPORARY_FAILURE, yet a peer that refused this end's request with any notify made no SA of it, and it installs the SA of its own rekey as it reads this end's answer, so the SA held here is the one both ends keep whatever notify the refusal carries
// an answer this end does not take tells nothing of what the peer made
// the peer's nonces are recorded only where its rekey of the SA was held for this one, and a collision without them is the redundant SA of an earlier crossing
func (s *Session) refusedIKERekey(local *ikeRekey, err error) error {
	s.stateMu.Lock()
	// the rekey ends with the decision, so a peer's rekey of the SA that ends after it is placed as one with no rekey of this end's in flight
	if s.localRekey == local {
		s.localRekey = nil
	}
	// an adoption on the peer's Delete of local.old settled the rekey as a lost crossing, whatever the refusal says
	if local.adopted {
		s.stateMu.Unlock()
		return nil
	}
	if _, refused := errors.AsType[*rejectedError](err); !refused || s.collision == nil || s.collision != s.crossing || local.peerNonce == nil {
		s.stateMu.Unlock()
		return err
	}
	s.retainOldLocked(local.old)
	s.current, s.collision = s.collision, nil
	s.recordCollisionLocked(local.old, local)
	s.stateMu.Unlock()
	slog.Info("ike simultaneous rekey selected peer candidate")
	return nil
}

func rejectedWith(err error, notifyType NotifyType) bool {
	rejected, ok := errors.AsType[*rejectedError](err)
	return ok && rejected.notify.Type == notifyType
}

// ikeRekeyAnswer is the peer's answer to this end's IKE SA rekey
type ikeRekeyAnswer struct {
	suite  SASuite
	nonce  []byte
	spiR   uint64
	shared []byte
	// link is the data of the answer's ADDITIONAL_KEY_EXCHANGE notify, which the IKE_FOLLOWUP_KE echoes, nil without one
	link []byte
}

// readIKERekeyAnswer reads the answer to an IKE SA rekey offering offer, with its KE payload of dh in group
// an answer refused after it selected an additional key exchange or carried a link, even a malformed one, fails as a *saEnding since the peer may hold a chain that waits on this end
// RFC 9370 section 2.2.1: "If the responder's message contains one or more duplicated choices, the initiator should log the error and MUST treat the exchange as failed. The initiator MUST NOT initiate any IKE_INTERMEDIATE (or IKE_FOLLOWUP_KE) exchanges so that no new SA is created. If this happens in the CREATE_CHILD_SA exchange, then the initiator MAY delete the IKE SA over which the invalid message was received by sending a Delete payload."
func readIKERekeyAnswer(response []RawPayload, offer []Proposal, group uint16, dh *DHKeyPair) (ikeRekeyAnswer, error) {
	if err := refusal("IKE SA rekey", response); err != nil {
		return ikeRekeyAnswer{}, err
	}
	var sa, nonce, ke *RawPayload
	for i := range response {
		switch response[i].Type {
		case PayloadSA:
			sa = &response[i]
		case PayloadNonce:
			nonce = &response[i]
		case PayloadKE:
			ke = &response[i]
		}
	}
	// refusal decoded every notify
	link, linkErr := linkOf(response)
	chained := link != nil || linkErr != nil || sa != nil && selectsAddition(sa.Body)
	refuse := func(err error) (ikeRekeyAnswer, error) {
		if chained {
			return ikeRekeyAnswer{}, &saEnding{reason: "rekey answer refused", err: err}
		}
		return ikeRekeyAnswer{}, err
	}
	if linkErr != nil {
		return refuse(linkErr)
	}
	if sa == nil || nonce == nil || ke == nil {
		return refuse(fmt.Errorf("ike: incomplete IKE SA rekey response"))
	}
	props, err := DecodeSA(sa.Body)
	// RFC 7296 section 3.3.6: "The initiator of an exchange MUST check that the accepted offer is consistent with one of its proposals, and if not MUST terminate the exchange."
	// suiteFromProposal holds the answer to the proposal of the offer it names
	if err != nil || len(props) != 1 || props[0].Protocol != ProtoIKE || len(props[0].SPI) != 8 {
		return refuse(fmt.Errorf("ike: invalid IKE SA rekey proposal"))
	}
	selectedProposal := props[0]
	selectedProposal.SPI = nil
	suite, err := suiteFromProposal(selectedProposal, offer, true)
	if err != nil {
		return refuse(fmt.Errorf("ike: invalid IKE SA rekey transforms: %w", err))
	}
	if suite.DHGroup != group {
		return refuse(fmt.Errorf("ike: IKE SA rekey chose DH group %d, want %d", suite.DHGroup, group))
	}
	// RFC 7296 section 2.10: "MUST be at least half the key size of the negotiated pseudorandom function (PRF)"
	if !validNonceFor(nonce.Body, suite.PRFID) {
		return refuse(fmt.Errorf("ike: IKE SA rekey nonce length %d is short for the negotiated PRF", len(nonce.Body)))
	}
	spiR := binary.BigEndian.Uint64(props[0].SPI)
	if spiR == 0 {
		return refuse(fmt.Errorf("ike: IKE SA rekey returned zero SPI"))
	}
	peerGroup, peerPublic, err := DecodeKE(ke.Body)
	if err != nil || peerGroup != group {
		return refuse(fmt.Errorf("ike: IKE SA rekey KE group mismatch (got %d, used %d)", peerGroup, group))
	}
	shared, err := dh.SharedSecret(peerPublic)
	if err != nil {
		return refuse(fmt.Errorf("ike: IKE SA rekey shared secret: %w", err))
	}
	// RFC 9370 section 2.2.4: "The responder MUST include this notification in a CREATE_CHILD_SA or IKE_FOLLOWUP_KE response message in case the next IKE_FOLLOWUP_KE exchange is expected, filling it with some data that would allow linking the current exchange to the next one."
	// and after an answer with no additional key exchange none is expected
	added := !suite.entry().classical()
	if added && link == nil {
		return refuse(errors.New("ike: IKE SA rekey answer selected an additional key exchange and carried no ADDITIONAL_KEY_EXCHANGE"))
	}
	if !added && link != nil {
		return refuse(errors.New("ike: IKE SA rekey answer carried ADDITIONAL_KEY_EXCHANGE and selected no additional key exchange"))
	}
	return ikeRekeyAnswer{suite: suite, nonce: nonce.Body, spiR: spiR, shared: shared, link: link}, nil
}

// selectsAddition reports whether an SA payload selects a method in an ADDKE type
func selectsAddition(body []byte) bool {
	props, err := DecodeSA(body)
	return err == nil && slices.ContainsFunc(props, func(proposal Proposal) bool {
		return slices.ContainsFunc(proposal.Transforms, func(transform Transform) bool { return additional(transform.Type) && transform.ID != 0 })
	})
}

// handleIKERekey answers a peer's IKE SA rekey under ctx
// the new context is current from the answer on, or from the IKE_FOLLOWUP_KE of a rekey with an additional key exchange
// ctx stays until the peer deletes it
func (s *Session) handleIKERekey(ctx *ikeContext, msgID uint32, inner []RawPayload) (*outbound, error) {
	s.stateMu.RLock()
	// an SA kept after this end's Delete of it serves only a peer still on it, so it gives way to a peer's rekey of the current SA
	// an SA this end does not delete itself waits for the peer's Delete, which a peer that rekeys the current SA may still owe, and the record of it gives way alike
	accept := !s.rekeyTakenLocked(ctx) && (s.old == nil || s.old.kept || s.localRekey != nil || !s.old.ownDelete) && s.collision == nil
	childChain := s.chainKindLocked() == "child"
	s.stateMu.RUnlock()
	// RFC 7296 section 2.25.1: "If a peer receives a request to rekey the IKE SA, and it is currently creating, rekeying, or closing a Child SA of that IKE SA, it SHOULD reply with TEMPORARY_FAILURE."
	// a peer's creation or rekey of the Child SA runs at this end until its chain ends
	// section 2.25.2: "If a peer receives a request to rekey an IKE SA that it is currently trying to close, it SHOULD reply with TEMPORARY_FAILURE."
	// RFC 9370 section 2.2.4: "a situation may occur when, due to packet loss, one of the peers receives the CREATE_CHILD_SA message requesting the rekey of an SA that is already being rekeyed by this peer (i.e., the CREATE_CHILD_SA exchange initiated by this peer has already been completed, and the series of IKE_FOLLOWUP_KE exchanges is in progress). In this case, a TEMPORARY_FAILURE notification MUST be sent in response to such a request."
	if !accept || childChain || s.closing.Load() || s.childRekeying.Load() || s.retiringChild().LocalSPI != 0 || s.ikeExpired(ctx) {
		return s.refuseIKERekey(ctx, msgID, N_TEMPORARY_FAILURE, nil)
	}
	// the peer runs one rekey of the IKE SA at a time, so a new one ends the chain of the last
	s.dropChain(superseded)
	malformed := func(err error) (*outbound, error) { return s.refuseRequest(ctx, msgID, CREATE_CHILD_SA, err) }
	payloads, err := parseChildExchangePayloads(inner)
	if err != nil {
		return malformed(err)
	}
	// RFC 7296 section 1.3.2 gives the request as "HDR, SK {SA, Ni, KEi}", and section 2.10: "Nonces used in IKEv2 MUST be randomly chosen, MUST be at least 128 bits in size, and MUST be at least half the key size of the negotiated pseudorandom function (PRF)."
	// a rekey keeps the IKE SA's PRF, as ikeRekeyProposals offers it, so the nonce is held to that PRF before a proposal is chosen
	if payloads.tsi != nil || payloads.tsr != nil || payloads.sa == nil || payloads.nonce == nil || payloads.ke == nil || !validNonceFor(payloads.nonce.Body, ctx.suite.PRFID) {
		return malformed(errors.New("ike: IKE SA rekey request is not an SA, a nonce and a KE"))
	}
	props, err := decodeRequestSA(payloads.sa.Body)
	if err != nil {
		return malformed(err)
	}
	group, peerPublic, err := decodeRequestKE(payloads.ke.Body)
	if err != nil {
		return malformed(err)
	}
	props = slices.DeleteFunc(props, func(proposal Proposal) bool {
		// RFC 7296 section 2.18: "In other words, an initiator MUST NOT propose the value "NONE" for the Diffie-Hellman transform, and a responder MUST NOT accept such a proposal."
		// a proposal that lists NONE among its Diffie-Hellman transforms proposes it, whatever else it lists
		return proposal.Number == 0 || proposal.Protocol != ProtoIKE || len(proposal.SPI) != 8 || binary.BigEndian.Uint64(proposal.SPI) == 0 ||
			slices.ContainsFunc(proposal.Transforms, func(transform Transform) bool { return transform.Type == TransDH && transform.ID == 0 })
	})
	lists := s.lists()
	// RFC 7296 section 3.3.4: "The implementation MUST reject SA proposals that are not authorized by these IKE suite controls."
	// a rekey keeps the PRF
	// so no PRF is authorized once ike prf left out the one in use
	chosen, retry, ok := chooseIKE(props, lists.ikeCiphers(), lists.rekeyPRFs(ctx.suite.PRFID), lists.rekeyEntries(ctx.suite.entry(), group), group)
	if retry != 0 {
		// RFC 7296 section 1.3: "If the responder selects a proposal using a different Diffie-Hellman group (other than NONE), the responder MUST reject the request and indicate its preferred Diffie-Hellman group in the INVALID_KE_PAYLOAD Notify payload."
		return s.refuseIKERekey(ctx, msgID, N_INVALID_KE_PAYLOAD, invalidKENotifyData(retry))
	}
	if !ok {
		// an offer refused over lists that left out a transform of this SA's suite replaces or rekeys the SA as a reload does
		s.SuitesChanged()
		return s.refuseIKERekey(ctx, msgID, N_NO_PROPOSAL_CHOSEN, nil)
	}
	suite := chosen.suite
	// checked once the offer is settled and before the key exchange and the derivation, the work minPeerIKERekeyInterval limits
	// so a rekey answered INVALID_KE_PAYLOAD leaves the limit to the retry it asks for
	if !s.allowPeerIKERekey() {
		return s.refuseIKERekey(ctx, msgID, N_TEMPORARY_FAILURE, nil)
	}
	spiI := binary.BigEndian.Uint64(chosen.offered.SPI)
	// RFC 7296 section 2.6: "Each endpoint chooses one of the two SPIs and MUST choose them so as to be unique identifiers of an IKE SA."
	// an SPI this session routes registers again on the same mux, and the Delete of the replaced SA would then unregister the SPI another SA is reached by
	// the SPI of a local rekey in flight is refused alike, since this end's request published it, and the losing branch of RekeyIKE would unregister it under the winner
	s.stateMu.RLock()
	taken := s.routedLocked(spiI) || (s.localRekey != nil && s.localRekey.spiI == spiI)
	s.stateMu.RUnlock()
	if taken || spiI == ctx.spiI || spiI == ctx.spiR {
		return s.refuseIKERekey(ctx, msgID, N_NO_PROPOSAL_CHOSEN, nil)
	}
	// RFC 7296 section 1.3.1: "A failed attempt to create a Child SA SHOULD NOT tear down the IKE SA: there is no reason to lose the work done to set up the IKE SA."
	// the IKE SA a rekey would replace is kept the same way, and an error returned from here would end it, so a failure of this end's answers TEMPORARY_FAILURE
	dh, err := GenerateDH(group)
	if err != nil {
		slog.Warn("ike cannot answer a peer IKE rekey", "err", err)
		return s.refuseIKERekey(ctx, msgID, N_TEMPORARY_FAILURE, nil)
	}
	shared, err := dh.SharedSecret(peerPublic)
	if err != nil {
		return malformed(err)
	}
	nr := make([]byte, nonceLen)
	if err := s.ikeRekeyNonce(nr); err != nil {
		slog.Warn("ike cannot answer a peer IKE rekey", "err", err)
		return s.refuseIKERekey(ctx, msgID, N_TEMPORARY_FAILURE, nil)
	}
	ni := append([]byte(nil), payloads.nonce.Body...)
	reservation := reserveIKESPI(func() uint64 {
		spi := randUint64Nonzero()
		if spi == ctx.spiI || spi == ctx.spiR {
			return 0
		}
		return spi
	})
	s.ownIKESPI(reservation)
	spiR := reservation.value
	spi := make([]byte, 8)
	binary.BigEndian.PutUint64(spi, spiR)
	answer := []RawPayload{
		{Type: PayloadSA, Body: EncodeSA([]Proposal{{Number: chosen.offered.Number, Protocol: ProtoIKE, SPI: spi, Transforms: chosen.transforms}})},
		{Type: PayloadNonce, Body: EncodeNonce(nr)},
		{Type: PayloadKE, Body: EncodeKE(group, dh.PublicBytes())},
	}
	made := &peerIKE{suite: suite, spiI: spiI, spiR: spiR, localSPI: reservation}
	handedOff := false
	defer func() {
		if !handedOff {
			s.releaseIKESPI(made.localSPI)
		}
	}()
	// RFC 9370 section 2.2.4: "If the initiator includes any ADDKE Transform Types in the SA payload (along with Transform Type 4), and if the responder agrees to perform additional key exchanges, then the additional key exchanges are performed in a series of new IKE_FOLLOWUP_KE exchanges that follow the CREATE_CHILD_SA exchange."
	// so the new SA waits for the one IKE_FOLLOWUP_KE of its additional key exchange, and nothing is registered or switched until then
	if suite.Addition != 0 {
		c := newFollowupChain(ctx, made, suite.Addition, shared, ni, nr)
		s.stateMu.Lock()
		// this end's own rekey may have taken ctx while the answer was made
		if s.rekeyTakenLocked(ctx) {
			s.stateMu.Unlock()
			return s.refuseIKERekey(ctx, msgID, N_TEMPORARY_FAILURE, nil)
		}
		// the chain dropped above was the last one open, since only Run's goroutine opens one
		s.peerChain = c
		handedOff = true
		// the answer makes no SA until the chain's IKE_FOLLOWUP_KE, which a peer whose chain loses to this end's rekey never sends, so it is marked as a refusal is
		ctx.refusedRekey, ctx.refusedAt = msgID, time.Now()
		s.stateMu.Unlock()
		return s.response(ctx, msgID, CREATE_CHILD_SA, append(answer, c.linkPayload()))
	}
	placed, err := made.install(s, ctx, shared, nil, ni, nr)
	if err != nil {
		slog.Warn("ike cannot answer a peer IKE rekey", "err", err)
		return s.refuseIKERekey(ctx, msgID, N_TEMPORARY_FAILURE, nil)
	}
	if !placed {
		return s.refuseIKERekey(ctx, msgID, N_TEMPORARY_FAILURE, nil)
	}
	return s.response(ctx, msgID, CREATE_CHILD_SA, answer)
}

// refuseIKERekey answers the peer's rekey of ctx at msgID with an answer that makes no SA, a notify of type notify carrying data, with stateMu not held
// a peer whose rekey is refused resends it until the answer or this end's Delete reaches it, so the answer is kept for those resends as an answer that made an SA is
// on the SA this end's own rekey replaced it is recorded now, and on the current SA it is marked, for this end's rekey that replaces the SA to record it then
// this end's decision can replace ctx after handleIKERekey's first check and after this answer, so the answer reads the slots when it is sent and the replacement reads the mark
func (s *Session) refuseIKERekey(ctx *ikeContext, msgID uint32, notify NotifyType, data []byte) (*outbound, error) {
	s.stateMu.Lock()
	switch {
	case ctx == s.old && ctx.ownDelete && !s.ikeExpired(ctx):
		s.recordLocked(ctx, s.current, msgID, time.Now(), ctx.replacedAt)
	// the crossing's candidate takes no rekey until it is current, and once current this end's rekey may replace it
	case ctx == s.current || ctx == s.collision:
		ctx.refusedRekey, ctx.refusedAt = msgID, time.Now()
	}
	s.stateMu.Unlock()
	return s.responseNotifyData(ctx, msgID, CREATE_CHILD_SA, notify, data)
}

// rekeyTakenLocked reports whether ctx is not the current IKE SA, or this end's rekey of it won and has its additional key exchange to run before it replaces ctx, with stateMu held
// RFC 7296 section 2.8.2: "when the peer that did not notice the simultaneous rekey gets the request to rekey the IKE SA that it has already successfully rekeyed, it SHOULD return TEMPORARY_FAILURE because it is an IKE SA that it is currently trying to close"
// a peer's rekey checked before this end's decision and placed after it is such a request, since that decision counted no collision
// the SA that rekey made once its additional key exchange ran is not taken, so a peer's rekey of it is answered as after a classical rekey
func (s *Session) rekeyTakenLocked(ctx *ikeContext) bool {
	return ctx != s.current || s.localRekey != nil && s.localRekey.old == ctx && s.localRekey.chain
}

// placePeerIKELocked makes made, the IKE SA a peer's rekey of ctx made with the nonces ni and nr, current, or holds it as the collision's candidate while this end's own rekey of ctx has not taken its decision, until RekeyIKE returns and dates the slot
// chained says the peer's chain made it, at the IKE_FOLLOWUP_KE this end answers
// it reports false where rekeyTakenLocked holds, and then places nothing and releases made's SPI
// it must be called with stateMu held
func (s *Session) placePeerIKELocked(ctx, made *ikeContext, ni, nr []byte, chained bool) bool {
	switch local := s.localRekey; {
	case s.rekeyTakenLocked(ctx):
		s.releaseSPILocked(made.spiI)
		s.releaseContextSPILocked(made)
		return false
	case local != nil && local.old == ctx && !local.lost:
		made.unconfirmed = true
		local.peerNonce, local.peerResponseNonce = ni, nr
		local.peerMID, local.peerAnswered, local.peerChained = ctx.nextPeerMID, time.Now(), chained
		s.retainCollisionLocked(made)
		// this end's rekey settles the crossing whenever its answer comes, so the candidate waits for it, bounded by its own lifetime alone
		s.crossing, s.collisionBy = made, time.Time{}
		if s.timing.IKERekeyInterval > 0 {
			s.collisionBy = made.established.Add(s.timing.IKERekeyInterval)
		}
	// with no rekey of this end's on ctx, or one that lost a simultaneous rekey and stopped, the peer's replaces the SA as one with no collision does
	default:
		s.retainOldLocked(ctx)
		s.current, made.unconfirmed = made, true
		// placement runs while the peer's request at ctx.nextPeerMID is handled, before keepAnswer keeps its answer and moves the window past it
		now := time.Now()
		s.recordLocked(ctx, made, ctx.nextPeerMID, now, now)
	}
	return true
}

// recordCollisionLocked makes the record of old, which s.current replaced once local, this end's rekey of old, settled a crossing with the peer's rekey of old either way, with stateMu held
// the peer resends its rekey until it takes the answer this end kept on old for it, whichever end's SA survives, and nothing is made where no peer rekey crossed local
// Run places the peer's SA as it answers the peer's rekey and keeps the answer after, so the crossing may settle between the two, and the record is made only where old keeps that answer
// keepAnswer moves old's window past the peer's rekey once it keeps the answer, so a window still at it marks the answer, with this decision's time, for keepAnswer to record, and one past it with another answer kept makes nothing
func (s *Session) recordCollisionLocked(old *ikeContext, local *ikeRekey) {
	if local == nil || local.peerAnswered.IsZero() {
		return
	}
	if old.lastPeer.response == nil || old.lastPeerResponseID != local.peerMID {
		// the decision falls inside the dispatch that placed the peer's SA and keeps its answer, so no real path has the window past that request with its answer unkept, and this check leaves that case without a record
		if old.nextPeerMID == local.peerMID {
			old.recordDue = &recordDue{mid: local.peerMID, sent: local.peerAnswered, at: time.Now()}
		}
		return
	}
	s.recordLocked(old, s.current, local.peerMID, local.peerAnswered, time.Now())
}

func randomIKERekeyNonce(nonce []byte) error {
	_, err := rand.Read(nonce)
	return err
}

// lowestNonceBelongsToFirst reports whether the lowest of the four nonces is
// from the first rekey exchange, whose candidate must therefore be deleted.
func lowestNonceBelongsToFirst(firstI, firstR, secondI, secondR []byte) bool {
	lowest := firstI
	first := true
	for _, candidate := range []struct {
		nonce []byte
		first bool
	}{{firstR, true}, {secondI, false}, {secondR, false}} {
		if bytes.Compare(candidate.nonce, lowest) < 0 {
			lowest, first = candidate.nonce, candidate.first
		}
	}
	return first
}
