// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

package ike

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"ranet3.com/pkgs/ranet3/esp"
	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/transport"
)

// PeerConfig is one peer this node dials and everything an IKEv2 SA with it takes
// raw Ed25519 pubkey auth (RFC 7427) under the DN or an ID Aliases gives, a 0.0.0.0/0::/0 tunnel-mode Child SA and forced UDP encapsulation are fixed
// Suites picks which of the transforms the package doc lists it proposes and accepts
type PeerConfig struct {
	Local           identity.Identity
	LocalPrivateKey ed25519.PrivateKey

	Remote          identity.Identity
	RemotePublicKey ed25519.PublicKey

	// Aliases gives the ID this node sends as IDi and the one it asks for in IDr
	// and the endpoint each ID the responder may send as IDr names, which has to be Remote
	Aliases Aliases

	RemoteAddr net.IP
	RemotePort int // the peer's one port, which IKE and ESP alike use
	// Hub is required, and the session's mux is made on it
	Hub *transport.Hub

	RekeyTiming

	// Suites gives the lists in force
	// the session reads them at each exchange
	// nil runs the zero Suites
	Suites func() Suites

	// Events records the session's state changes
	// nil records nothing
	Events Recorder

	// InitialContact decides whether the IKE_AUTH request carries INITIAL_CONTACT, asked once as it is built, with the session and Remote
	// nil sends none
	InitialContact func(*Session, identity.Identity) bool

	// pathMTU stands in for the mux's PathMTU, and nil reads the mux
	pathMTU func() (int, error)
}

// Recorder takes one state change of a session, with the session's two ends
// both ends are zero where no peer has authenticated yet
type Recorder func(local, remote identity.Identity, kind string, attrs ...slog.Attr)

// ChildSA is the negotiated ESP keying material and parameters handed to
// the esp package after a successful handshake.
type ChildSA = esp.ChildSA

// recordDue is the Message ID and the send of the answer to the peer's crossing rekey, with the time of the decision that settled the crossing before that answer was kept
type recordDue struct {
	mid  uint32
	sent time.Time
	at   time.Time
}

// ikeContext contains the state bound to one IKE SA's SPI pair. During an IKE
// SA rekey, Session keeps the replaced context until its transition completes.
type ikeContext struct {
	suite SASuite
	skD   []byte
	skei  []byte
	sker  []byte
	skpi  []byte
	skpr  []byte
	spiI  uint64
	spiR  uint64
	// localSPI is the SPI this endpoint chose for this IKE SA
	localSPI    *localIKESPI
	responder   bool // local endpoint is the responder for this IKE SA
	established time.Time
	// ownDelete marks an IKE SA this end's rekey replaced or left over, whose Delete this end sends, and stateMu guards it
	ownDelete bool
	// kept marks a replaced IKE SA keepReplaced kept once this end's Delete of it went unanswered, and stateMu guards it
	kept bool
	// replacedAt is when this end's rekey replaced the SA or the session made the record of it, zero for an SA neither holds, and stateMu guards it
	replacedAt time.Time
	// refusedRekey is the Message ID of the peer's rekey of the SA that this end answered with no SA while the SA was current or held as the crossing's candidate, a refusal or the answer that opened the rekey's chain, and refusedAt when, zero for none, and stateMu guards both
	// this end's rekey that replaces the SA records that answer from them
	refusedRekey uint32
	refusedAt    time.Time
	// recordDue is the answer to the peer's crossing rekey that this end's rekey settled before keepAnswer kept it, nil for none, which keepAnswer records once it keeps it, and stateMu guards it
	recordDue *recordDue
	// stateNotFoundKept marks the answer kept at lastPeerResponseID, where it is the Message ID after the record's, as the STATE_NOT_FOUND keepsStateNotFound let take the kept answer's place, and stateMu guards it
	stateNotFoundKept bool
	// unconfirmed marks an SA a peer's rekey made that no fresh authenticated request of the peer's has reached while it was current, and stateMu guards it
	// the handshake's SA and one this end's own rekey made start confirmed, since the handshake and the peer's answer to that rekey prove the peer holds them
	unconfirmed bool
	// answeredAuth marks the SA whose IKE_AUTH this end answered, where the peer's request at authMID+1 is the INFORMATIONAL exchange immediately following it
	answeredAuth bool
	// authMID is the Message ID of the IKE_AUTH that made the SA, one past its IKE_INTERMEDIATE exchange where it ran one, and zero for an SA a rekey made
	// RFC 9242 section 3.2: "The Message ID for the first pair of IKE_AUTH messages is one more than the value used in the last IKE_INTERMEDIATE exchange."
	authMID uint32
	sendIV  atomic.Uint64

	// localMIDMu guards nextLocalMID across the whole allocate-send-consume
	// step. Run allocates there on its own goroutine while a caller tearing
	// the session down can be sending a Delete directly, and requestMu does
	// not serialize the two: it orders callers queueing work for Run, not Run
	// itself.
	localMIDMu         sync.Mutex
	nextLocalMID       uint32 // next Message ID we allocate for a local request
	nextPeerMID        uint32 // next Message ID expected from a peer request
	lastPeerResponseID uint32
	// lastPeer is the request of the peer's at lastPeerResponseID and its answer, as a repeat of the request is read against
	lastPeer answeredRequest

	// requestFragments gathers the peer's request and responseFragments its response to this end's while either arrives in fragments
	requestFragments, responseFragments reassembly
}

type trafficProof struct {
	mono, boot time.Duration
}

// Session is an established IKE SA: it owns the shared UDP mux and can
// still service the peer's INFORMATIONAL exchanges (DPD liveness checks,
// deletes) for as long as the ESP Child SA is in use.
type Session struct {
	mux *transport.Mux
	// hub is the hub mux is on, which carries what the session sends on purpose once mux closed
	hub     *transport.Hub
	stateMu sync.RWMutex
	current *ikeContext
	old     *ikeContext
	// localSPIMu guards ownership against closure without Run and rekeys in flight
	localSPIMu        sync.Mutex
	localSPIs         []*localIKESPI
	localSPIEnd       bool
	localSPICloseHook bool
	// collision retains the candidate of a simultaneous rekey that is not
	// current: the peer's while this end's own rekey has yet to settle the
	// collision, then the losing one, this end's until its own Delete of it
	// or the peer's until the peer deletes it. The normal current/old pair
	// retains the winning candidate and the SA it replaces.
	collision *ikeContext
	// oldBy and collisionBy bound how long each is kept for the Delete that
	// ends it, the peer's or this end's, as retainedUntil gives, and
	// collisionBy the candidate's own lifetime alone while crossing names it.
	oldBy       time.Time
	collisionBy time.Time
	// crossing is the peer's candidate held in collision while this end's rekey of the SA both rekeys replace runs, undated where no IKE SA lifetime caps it, nil once RekeyIKE dated the slot at its return, and stateMu guards it
	crossing *ikeContext
	// recovery is the record of the SA in old while it serves, and stateMu guards it
	recovery recoveryRecord
	// retiredIKE holds the ends of retained IKE SAs retireLocked queued for tellRetired, and stateMu guards it
	retiredIKE    []ikeRetirement
	localRekey    *ikeRekey
	ikeRekeyNonce func([]byte) error
	// peerChain is the peer's rekey whose additional key exchange this end answers, nil while none is open, and stateMu guards it
	peerChain *followupChain
	// stateNotFounds counts the IKE SA rekeys in a row whose IKE_FOLLOWUP_KE the peer answered STATE_NOT_FOUND, and requestMu guards it
	stateNotFounds int
	// quiet is set while this end's IKE SA rekey may run an additional key exchange, or waits for the peer's after losing a simultaneous rekey, and Run starts no request of its own meanwhile
	// strongSwan destroys an IKE SA that takes any other request while it waits for IKE_FOLLOWUP_KE (ike_rekey.c)
	quiet atomic.Bool
	// oldDeleteBlocked stays set after an unanswered Delete of this end's expired-crossing candidate: a Delete on the old SA could make the peer adopt that candidate
	oldDeleteBlocked atomic.Bool

	requestMu sync.Mutex // IKEv2 permits only one outstanding local request.
	// terminalDeleteClaimed covers both caller and Run requests
	terminalDeleteClaimed atomic.Bool
	// deleteIKEOnce protects the result returned to concurrent callers
	deleteIKEOnce sync.Once
	deleteIKEErr  error
	requests      chan *localRequest
	// probes holds at most the one probe Run has not acted on
	probes chan struct{}
	// childRekeyEnded holds at most the one end of a Child SA rekey Run has not looked at, since Run settles every one on the Child SA schedule and one running at the Child SA's lifetime decides whether the IKE SA closes
	childRekeyEnded chan struct{}
	// childSpent holds at most the one spent sequence space Run has not looked at, and spentSPI names the Child SA it belongs to by its inbound SPI
	childSpent chan struct{}
	spentSPI   atomic.Uint32
	// childFailed holds at most the one dataplane failure Run has not looked at, and one is enough to close the IKE SA
	childFailed chan error
	// suites is the configuration's lists, nil for a session whose lists never change
	suites func() Suites
	// rechecks holds at most the one change of the lists Run has not checked the SAs against
	rechecks chan struct{}
	// sendFailures counts failed IKE sends since the last that went out, and only Run's goroutine touches it
	sendFailures int
	// answeredInvalidSyntax is set once the peer answers a request on the current IKE SA with INVALID_SYNTAX, after which Run returns, and only Run's goroutine touches it
	answeredInvalidSyntax bool
	// endedBy is the first reason the session ended for, an ending of Run's own or a message of the peer's that closed the mux, which Run returns in place of the mux's own error, and only Run's goroutine touches it
	endedBy error
	// fragments tells whether both ends sent IKEV2_FRAGMENTATION_SUPPORTED in the IKE_SA_INIT that opened the session, which each IKE SA a rekey makes inherits
	fragments bool
	// pathMTU stands in for the mux's PathMTU, and nil reads the mux
	pathMTU func() (int, error)
	// waitingAuth is nil outside tests, which observe retained state after an intermediate answer
	waitingAuth func(chain intAuth, initialResponse, nonce []byte)
	// invalidSPIReports counts the INVALID_SPI notifies Run sent, which the sessions view reads off Run's goroutine
	invalidSPIReports atomic.Uint64

	childMu          sync.RWMutex
	child            ChildSA
	childEstablished time.Time
	// childGeneration counts the Child SAs installed, which tells two apart that one clock reading cannot
	childGeneration uint64
	// pendingChildSPI owns the mux route until the local exchange installs or releases it
	pendingChildSPI uint32
	// childKex is the kex entry of the key exchanges whose secrets keyed the Child SA holding its SPI
	childKex  keyedEntry
	withdrawn []uint32
	retiring  ChildSA
	// retiringEnds is where the replaced SA's lifetime ends, which its drain does not pass
	retiringEnds time.Time
	// retiringKex is the replaced SA's childKex, which it takes back where the peer deletes its replacement before outbound traffic moved to it
	retiringKex keyedEntry
	// childRestored marks a replaced SA made current again, for Run's loop to rearm the Child SA schedule on, and only Run's goroutine touches it, where the peer's Delete that sets it is dispatched
	childRestored bool
	// retiringBy bounds how long the replaced SA waits for the peer's Delete.
	retiringBy       time.Time
	retiringDeleting bool
	// Run expires replaced inbound SAs after an overlap period, allowing
	// queued and reordered ESP to finish after the Delete acknowledgment.
	retired          []childRetirement
	childRetireDelay time.Duration
	// halfClosed holds the inbound SPIs of the Child SAs whose Delete the peer refused, for the life of the session
	halfClosed []uint32

	handlerMu     sync.RWMutex
	onChild       func(ChildSA) error
	onRetire      func(uint32) error
	onHold        func(ChildSA) error
	onTake        func(uint32)
	onCancel      func(uint32) bool
	trafficSeen   atomic.Pointer[trafficProof]
	childRekeying atomic.Bool
	childRetry    childRetry
	// serving is true while Run is draining the request queue. Nothing else
	// drains it, so a local exchange started when this is false would wait out
	// its caller's patience and send nothing.
	serving atomic.Bool
	// serveMu orders Run's start against a caller's claim of the IKE SA's Delete
	// a caller waiting for Run holds requestMu, so Run takes no lock but this one, whose holders never wait for Run
	serveMu sync.Mutex
	// closing is set from the decision to close the IKE SA and never cleared, so each IKE SA current from then is one this end is trying to close
	closing atomic.Bool
	// closed is closed with closing set, for a wait that ends there, and closedMu guards it
	closedMu sync.Mutex
	closed   chan struct{}
	// initialContact is whether the peer's IKE_AUTH carried INITIAL_CONTACT, written before the session is handed out
	initialContact bool
	// contacted holds at most the one ending EndAtInitialContact asked for that Run has not acted on
	contacted chan struct{}
	// started fixes the origin lastActive is measured from. newSession writes
	// it, and an answering end writes it again with the instant before its
	// IKE_SA_INIT response left, both before the session is handed to anyone.
	started time.Time
	// lastActive is how long after started the peer last proved it is still
	// there, in nanoseconds, plus one so that zero still reads as never: the
	// moment the SA was established, then every piece of authenticated
	// traffic and every answered exchange after it.
	//
	// An offset rather than a wall timestamp keeps Idle and DPD unaffected
	// by wall clock steps. Active uses a separate suspend-inclusive proof.
	lastActive     atomic.Int64
	lastActiveBoot atomic.Int64
	activeClock    func() time.Duration
	// lastPeerChildRekey is when the last peer-initiated Child SA rekey was
	// accepted, on the same clock and with the same plus-one as lastActive.
	lastPeerChildRekey atomic.Int64
	// lastPeerIKERekey is the same for the IKE SA. See minPeerIKERekeyInterval.
	lastPeerIKERekey atomic.Int64

	timing            RekeyTiming
	rekeyJitterSource func(time.Duration) (time.Duration, error)
	// clock is read once for each pass of Run's loop
	clock func() time.Time
	// temporary is run's alone
	temporary temporaryStreak
	// dpdEvery is how long a session goes without an authenticated message before it probes
	dpdEvery time.Duration
	// retransmitAfter is the first retransmission timeout of Run's requests
	retransmitAfter time.Duration

	// events is the configuration's Recorder, set with the two ends before the session is handed out
	events        Recorder
	local, remote identity.Identity
}

func (s *Session) emit(kind string, attrs ...slog.Attr) {
	if s.events != nil {
		s.events(s.local, s.remote, kind, attrs...)
	}
}

type ikeRekey struct {
	old *ikeContext
	// spiI is the SPI this end drew for the SA it is creating. It goes out in
	// the request, so a peer that answers with a rekey of its own has seen it:
	// handleIKERekey refuses it for the reason given there.
	spiI              uint64
	nonce             []byte
	peerNonce         []byte
	peerResponseNonce []byte
	// peerMID and peerAnswered are the Message ID of the peer's rekey held as the collision and when this end answered it, and peerChained marks one the peer's chain made at its IKE_FOLLOWUP_KE
	peerMID      uint32
	peerAnswered time.Time
	peerChained  bool
	// chain is set once the rekey's CREATE_CHILD_SA selected an additional key exchange this end then runs, and lost once the rekey lost a simultaneous rekey and stopped
	chain, lost bool
	// adopted is set once the peer's Delete of old made the peer's candidate current, which settles the crossing as a lost one does, and stateMu guards it
	adopted bool
	// collisionExpired marks expiry of the peer's candidate while this rekey was outstanding, not its Delete, and stateMu guards it
	collisionExpired bool
}

func (s *Session) Mux() *transport.Mux { return s.mux }

func (s *Session) contexts() (current, old *ikeContext) {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return s.current, s.old
}

func (s *Session) currentContext() *ikeContext {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return s.current
}

func (s *Session) nextPeerMessageID(ctx *ikeContext) uint32 {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return ctx.nextPeerMID
}

// retainOldLocked keeps the SA a rekey replaced reachable for the Delete that
// ends it, the peer's or this end's. It must be called with stateMu held.
// Whatever it displaces is released rather than dropped: a context held
// nowhere is one expireRetainedContexts can never reach, and its SPI stays in
// the hub's map for the life of the session.
func (s *Session) retainOldLocked(ctx *ikeContext) {
	displaced := s.old
	s.old, s.oldBy = ctx, s.retainedUntil(ctx, time.Now())
	s.releaseDisplacedLocked(displaced, false)
}

// RFC 7296 section 2.8: "After the new equivalent IKE SA is created, the initiator deletes the old IKE SA, and the Delete payload to delete itself MUST be the last request sent over the old IKE SA."
// a retained IKE SA waits for the peer's Delete no longer than its lifetime, and one this end deletes is kept for that Delete, which keepReplaced bounds again once it is over
func (s *Session) retainedUntil(ctx *ikeContext, now time.Time) time.Time {
	by := now.Add(retainedContextDeadline)
	if ends := ctx.established.Add(s.timing.IKERekeyInterval); s.timing.IKERekeyInterval > 0 && !ctx.ownDelete && ends.Before(by) {
		return ends
	}
	return by
}

// retainCollisionLocked does the same for the candidate a simultaneous rekey
// decided against. It must be called with stateMu held.
func (s *Session) retainCollisionLocked(ctx *ikeContext) {
	displaced := s.collision
	s.collision, s.collisionBy = ctx, s.retainedUntil(ctx, time.Now())
	s.releaseDisplacedLocked(displaced, true)
}

// releaseSPILocked stops routing an SPI no slot dispatches on any more. Every
// release goes through it, and every caller reassigns its slot first, so the
// question is asked of the state the mux is about to serve rather than the one
// it is leaving. It runs under stateMu, so a peer rekey cannot register the
// same SPI between the answer and the call. The mux takes only its own lock.
func (s *Session) releaseSPILocked(spi uint64) {
	if !s.routedLocked(spi) {
		s.mux.UnregisterIKE(spi)
	}
}

// releaseDisplacedLocked is the same for a context a second rekey displaced,
// which is the one release nothing in the session asked for.
// collision says the context was the collision's, and its end is queued for tellRetired, which dispatch and RekeyIKE, the callers that place an IKE SA, run once stateMu is released
func (s *Session) releaseDisplacedLocked(displaced *ikeContext, collision bool) {
	if displaced == nil {
		return
	}
	s.releaseContextSPILocked(displaced)
	if s.routedLocked(displaced.spiI) {
		return
	}
	s.queueRetiredLocked(displaced, collision, retiredDisplaced, "")
	recorded := s.recovery.replaced == displaced
	s.forgetRecordLocked(displaced)
	switch {
	case recorded:
		slog.Info("ike dropping a replaced IKE SA kept for the peer's resends of its rekey, which a later rekey replaced", "spi", displaced.spiI)
	case displaced.kept:
		slog.Info("ike dropping a replaced IKE SA kept after this end's unanswered Delete, which a later rekey replaced", "spi", displaced.spiI)
	default:
		slog.Warn("ike dropping an IKE SA a second rekey displaced", "spi", displaced.spiI)
	}
	s.releaseSPILocked(displaced.spiI)
}

// routedLocked reports whether any slot this session dispatches from is reached
// by spi. Unregistering one the session still routes leaves the control channel
// deaf while ESP keeps flowing, so every release consults this first. Two slots
// can hold the same context, which is why this asks about the SPI rather than
// about a pointer. It must be called with stateMu held.
func (s *Session) routedLocked(spi uint64) bool {
	for _, held := range []*ikeContext{s.current, s.old, s.collision} {
		if held != nil && held.spiI == spi {
			return true
		}
	}
	return false
}

// keptToRetention is the label of a kept IKE SA, or one a recoveryRecord held, dropped at the retention's bound rather than at its lifetime
var keptToRetention = retainedContextDeadline.String() + " after the rekey"

// recordToAnswer is the label of an SA a recoveryRecord held, dropped at the record's bound from the send of the answer it kept, rather than from the retention or at its lifetime
var recordToAnswer = busyRequestBudget.String() + " after the answer to the peer's rekey"

// candidateToReturn is the label of a peer's candidate dropped at the bound this end's crossing rekey gave it at its return rather than at its lifetime
var candidateToReturn = retainedContextDeadline.String() + " after this end's crossing rekey ended"

// retainedFromAnswer names the bound of an SA a peer's rekey replaced, kept for the peer's Delete from the last send of the answer to that rekey once the peer's switch ended its record
var retainedFromAnswer = retainedContextDeadline.String() + " after the answer to the peer's rekey last went out"

// expireRetainedContexts drops a retained IKE SA whose Delete never arrived,
// and a replaced IKE SA whose Delete the peer owes once that SA's lifetime
// ends. Its SPI leaves the mux with it, so a later datagram naming it is
// answered the way any other unknown SA is.
func (s *Session) expireRetainedContexts(now time.Time) {
	// keptTo names the deadline keepReplaced kept ctx to, which is the one that drops it, and is empty for an SA it did not keep
	// it is read with the slots, so the lines below, written once stateMu is released, read nothing stateMu guards
	// recordTo names the same for an SA a recoveryRecord held, candidate marks a peer's candidate the collision slot held, and fromAnswer marks an SA a peer's rekey replaced, held past the retention counted from the rekey because the peer's switch counted it from the answer's last send, which confirm does for no SA this end's own rekey replaced
	type drop struct {
		ctx                   *ikeContext
		keptTo, recordTo      string
		candidate, fromAnswer bool
	}
	s.stateMu.Lock()
	var dropped []drop
	// An undated context is dated here rather than dropped: the zero time
	// means the deadline has not been set yet, not that it has passed.
	for _, held := range []struct {
		ctx *ikeContext
		by  *time.Time
		out **ikeContext
	}{{s.old, &s.oldBy, &s.old}, {s.collision, &s.collisionBy, &s.collision}} {
		switch {
		case held.ctx == nil:
		// the candidate held for this end's running rekey stays undated until RekeyIKE dates it at its return
		case held.by.IsZero() && held.ctx == s.crossing:
		case held.by.IsZero():
			*held.by = s.retainedUntil(held.ctx, now)
		case !now.Before(*held.by):
			atLifetime := s.timing.IKERekeyInterval > 0 && !held.ctx.established.Add(s.timing.IKERekeyInterval).After(*held.by)
			keptTo, recordTo := "", ""
			if r := &s.recovery; r.replaced == held.ctx && (s.liveRecordLocked() == r || heldByStateNotFoundLocked(held.ctx, r)) {
				switch {
				case atLifetime:
					recordTo = "its lifetime"
				case !r.until.After(held.ctx.replacedAt.Add(retainedContextDeadline)):
					recordTo = keptToRetention
				default:
					recordTo = recordToAnswer
				}
			}
			if held.ctx.kept {
				keptTo = keptToRetention
				if atLifetime {
					keptTo = "its lifetime"
				}
			}
			reason := retiredBound
			if atLifetime || s.ikeExpired(held.ctx) {
				reason = retiredLifetime
			}
			s.queueRetiredLocked(held.ctx, held.out == &s.collision, reason, "")
			if held.ctx == s.crossing && s.localRekey != nil {
				s.localRekey.collisionExpired = true
			}
			fromAnswer := held.out == &s.old && recordTo == "" && !held.ctx.kept && !held.ctx.ownDelete && !held.ctx.replacedAt.IsZero() && held.by.After(held.ctx.replacedAt.Add(retainedContextDeadline))
			dropped, *held.out = append(dropped, drop{held.ctx, keptTo, recordTo, held.out == &s.collision && !held.ctx.ownDelete, fromAnswer}), nil
		}
	}
	for _, d := range dropped {
		s.forgetRecordLocked(d.ctx)
		s.releaseSPILocked(d.ctx.spiI)
		s.releaseContextSPILocked(d.ctx)
	}
	s.stateMu.Unlock()
	s.tellRetired()
	for _, d := range dropped {
		ctx := d.ctx
		if d.recordTo != "" {
			slog.Info("ike dropping a replaced IKE SA kept for the peer's resends of its rekey", "spi", ctx.spiI, "at", d.recordTo)
			continue
		}
		if d.keptTo != "" {
			slog.Info("ike dropping a replaced IKE SA kept after this end's unanswered Delete", "spi", ctx.spiI, "at", d.keptTo)
			continue
		}
		if s.ikeExpired(ctx) {
			slog.Warn("ike dropping a replaced IKE SA at its lifetime", "spi", ctx.spiI, "lifetime", s.timing.IKERekeyInterval)
			continue
		}
		if d.candidate {
			slog.Warn("ike dropping an IKE SA the peer never deleted", "spi", ctx.spiI, "at", candidateToReturn)
			continue
		}
		if d.fromAnswer {
			slog.Warn("ike dropping an IKE SA the peer never deleted", "spi", ctx.spiI, "at", retainedFromAnswer)
			continue
		}
		slog.Warn("ike dropping an IKE SA the peer never deleted",
			"spi", ctx.spiI, "after", retainedContextDeadline)
	}
}

// nextRetainedExpiry is when the earliest retained IKE SA may be dropped, so
// the control loop can wait for it rather than poll for it.
func (s *Session) nextRetainedExpiry() (time.Time, bool) {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	var earliest time.Time
	if s.old != nil {
		earliest = s.oldBy
	}
	if s.collision != nil && !s.collisionBy.IsZero() && (earliest.IsZero() || s.collisionBy.Before(earliest)) {
		earliest = s.collisionBy
	}
	return earliest, !earliest.IsZero()
}

// retire drops ctx when the session retains it as a replaced or
// redundant IKE SA, with any record of it, tells ike.sa.retired with reason and failure, and reports whether the session lives on without ctx: false only where ctx is the current IKE SA, true as well where no slot holds ctx any more, which this end dropped since the caller found it. Its SPI stays registered while
// another context is routed by it, since unregistering it would make that one
// deaf, which is a session that keeps sending ESP into a peer that answers
// nothing until its own liveness check expires.
func (s *Session) retire(ctx *ikeContext, reason, failure string) bool {
	s.stateMu.Lock()
	if s.old != ctx && s.collision != ctx {
		lives := ctx != s.current
		s.stateMu.Unlock()
		return lives
	}
	s.retireRetainedLocked(ctx, reason, failure)
	s.stateMu.Unlock()
	s.tellRetired()
	return true
}

// retireRetainedLocked drops ctx, which the old or the collision slot holds, with any record of it, queues its end for tellRetired and releases its SPI where no other slot routes it, with stateMu held
func (s *Session) retireRetainedLocked(ctx *ikeContext, reason, failure string) {
	s.retireLocked(ctx, reason, failure)
	if s.old == ctx {
		s.old = nil
	} else {
		s.collision = nil
	}
	if s.recovery.replaced == ctx {
		s.recovery = recoveryRecord{}
	}
	s.releaseSPILocked(ctx.spiI)
	s.releaseContextSPILocked(ctx)
}

// peerDeletedIKE takes the peer's Delete of ctx, the IKE SA it came on, and reports whether the session lives on
// a ctx the session retains, replaced or a candidate, is retired with any record of it, its SPI released where no other slot routes it, and its end told as deleted once stateMu is released
// a ctx no slot holds any more is one this end dropped since dispatch found it, and its Delete changes nothing
// RFC 7296 section 2.8.2: "If the peer that did notice the simultaneous rekey gets the delete request from the other peer for the old IKE SA, it knows that the other peer did not detect the simultaneous rekey, and the first peer can forget its own rekey attempt."
// so while this end's own rekey of ctx runs, a current ctx gives way to the peer's candidate held beside it, which becomes current, ctx's SPI is released where no other slot routes it, and that rekey is marked adopted
// the Delete of the current IKE SA in any other state ends the session
// the cases read the slots in one hold of stateMu, since RekeyIKE's goroutine moves a current ctx to the old slot under that lock, and cases read in two holds could each miss it
func (s *Session) peerDeletedIKE(ctx *ikeContext) bool {
	s.stateMu.Lock()
	switch {
	case s.old == ctx || s.collision == ctx:
		s.retireRetainedLocked(ctx, retiredDeleted, "")
		s.stateMu.Unlock()
		s.tellRetired()
		return true
	case ctx != s.current:
		s.stateMu.Unlock()
		return true
	case s.collision != nil && s.crossing == s.collision && !s.collision.ownDelete && s.localRekey != nil && s.localRekey.old == ctx:
		// a rekey that decided it lost writes the line itself once stateMu is released
		logged := !s.localRekey.lost
		s.localRekey.adopted = true
		s.current, s.collision, s.localRekey = s.collision, nil, nil
		s.releaseSPILocked(ctx.spiI)
		s.releaseContextSPILocked(ctx)
		s.stateMu.Unlock()
		if logged {
			slog.Info("ike simultaneous rekey selected peer candidate")
		}
		return true
	}
	s.stateMu.Unlock()
	return false
}

// contextRetired reports an IKE SA this session no longer holds in any role.
func (s *Session) contextRetired(ctx *ikeContext) bool {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return ctx != s.current && ctx != s.old && ctx != s.collision
}

// newSession is the session on mux, which hub carries, holding current, under timing and the lists suites gives, both ends of it having said whether they support IKE fragmentation in fragments
// pathMTU stands in for the mux's PathMTU, and nil reads the mux
func newSession(mux *transport.Mux, hub *transport.Hub, current *ikeContext, timing RekeyTiming, suites func() Suites, fragments bool, pathMTU func() (int, error)) *Session {
	return &Session{
		started:           time.Now(),
		childRetireDelay:  childRetireDelay,
		mux:               mux,
		hub:               hub,
		current:           current,
		requests:          make(chan *localRequest, 1),
		probes:            make(chan struct{}, 1),
		childRekeyEnded:   make(chan struct{}, 1),
		childSpent:        make(chan struct{}, 1),
		childFailed:       make(chan error, 1),
		suites:            suites,
		rechecks:          make(chan struct{}, 1),
		contacted:         make(chan struct{}, 1),
		fragments:         fragments,
		pathMTU:           pathMTU,
		timing:            timing,
		rekeyJitterSource: randomRekeyJitter,
		ikeRekeyNonce:     randomIKERekeyNonce,
		clock:             time.Now,
		dpdEvery:          defaultDPDInterval,
		retransmitAfter:   requestTimeout,
	}
}

// NoteTraffic records successfully authenticated ESP traffic for the DPD
// policy. RFC 7296 section 2.4 treats it as proof that the IKE SA is alive.
// Run consumes the newest proof in each interval.
func (s *Session) NoteTraffic() {
	boot := s.activeTime()
	proof := &trafficProof{time.Since(s.started), boot}
	for {
		old := s.trafficSeen.Load()
		if old != nil && (proof.boot < old.boot || proof.boot == old.boot && proof.mono <= old.mono) {
			return
		}
		if s.trafficSeen.CompareAndSwap(old, proof) {
			return
		}
	}
}

// RFC 7296 section 2.6 bounds a cookie to 1..64 octets.
const maxCookieLength = 64

// RFC 7296 section 2.6 requires locally chosen SPIs to be unique across concurrent IKE SAs
var localIKESPIs = struct {
	sync.Mutex
	held map[uint64]*localIKESPI
}{held: make(map[uint64]*localIKESPI)}

type localIKESPI struct{ value uint64 }

func reserveIKESPI(draw func() uint64) *localIKESPI {
	if draw == nil {
		draw = randUint64Nonzero
	}
	for {
		value := draw()
		if value == 0 {
			continue
		}
		localIKESPIs.Lock()
		if localIKESPIs.held[value] == nil {
			reservation := &localIKESPI{value: value}
			localIKESPIs.held[value] = reservation
			localIKESPIs.Unlock()
			return reservation
		}
		localIKESPIs.Unlock()
	}
}

func (spi *localIKESPI) release() {
	localIKESPIs.Lock()
	if localIKESPIs.held[spi.value] == spi {
		delete(localIKESPIs.held, spi.value)
	}
	localIKESPIs.Unlock()
}

func (s *Session) ownIKESPI(spi *localIKESPI) {
	s.localSPIMu.Lock()
	if s.localSPIEnd {
		s.localSPIMu.Unlock()
		spi.release()
		return
	}
	s.localSPIs = append(s.localSPIs, spi)
	if s.localSPICloseHook || s.mux == nil {
		s.localSPIMu.Unlock()
		return
	}
	s.localSPICloseHook = true
	s.localSPIMu.Unlock()
	s.mux.OnClose(s.releaseIKESPIs)
}

func (s *Session) releaseIKESPI(spi *localIKESPI) {
	if spi == nil {
		return
	}
	s.localSPIMu.Lock()
	for i, held := range s.localSPIs {
		if held == spi {
			s.localSPIs[i] = s.localSPIs[len(s.localSPIs)-1]
			s.localSPIs[len(s.localSPIs)-1] = nil
			s.localSPIs = s.localSPIs[:len(s.localSPIs)-1]
			spi.release()
			break
		}
	}
	s.localSPIMu.Unlock()
}

// releaseContextSPILocked releases the local SPI when no routed slot retains ctx
func (s *Session) releaseContextSPILocked(ctx *ikeContext) {
	if ctx != nil && ctx != s.current && ctx != s.old && ctx != s.collision {
		s.releaseIKESPI(ctx.localSPI)
	}
}

func (s *Session) releaseIKESPIs() {
	s.localSPIMu.Lock()
	defer s.localSPIMu.Unlock()
	s.localSPIEnd = true
	for _, spi := range s.localSPIs {
		spi.release()
	}
	s.localSPIs = nil
}

func randUint64Nonzero() uint64 {
	for {
		var b [8]byte
		rand.Read(b[:])
		v := binary.BigEndian.Uint64(b[:])
		if v != 0 {
			return v
		}
	}
}

// newChildSPI draws the inbound SPI of a Child SA this end makes, other than replaced, the inbound SPI of the SA it replaces, which is 0 where it replaces none
// RFC 4303 section 2.1: "The set of SPI values in the range 1 through 255 are reserved by the Internet Assigned Numbers Authority (IANA) for future use" and "The SPI value of zero (0) is reserved for local, implementation-specific use and MUST NOT be sent on the wire."
func newChildSPI(replaced uint32) uint32 {
	for {
		var b [4]byte
		rand.Read(b[:])
		v := binary.BigEndian.Uint32(b[:])
		if v > 255 && v != replaced {
			return v
		}
	}
}

func (s *Session) newChildSPI(replaced uint32) uint32 {
	s.childMu.RLock()
	defer s.childMu.RUnlock()
	for {
		spi := newChildSPI(replaced)
		if spi != s.pendingChildSPI {
			return spi
		}
	}
}

// InitiateContext runs IKE_SA_INIT, an IKE_INTERMEDIATE exchange for the
// additional key exchange of RFC 9370 where the responder took one, then IKE_AUTH
// against cfg.RemoteAddr:RemotePort and returns an established Session with
// one Child SA. Every IKE message, from IKE_SA_INIT onward, carries the
// non-ESP marker. There is no NAT-T floating to a separate port,
// certificates, EAP, or MOBIKE.
//
// ctx cancels only the handshake's mux
// it neither closes the hub nor binds the established session's lifetime to ctx
// Session.Run owns that lifetime
// a cancel once IKE_AUTH is under way waits canceledAuthWait for the answer and deletes the SA an answer in that time established
func InitiateContext(ctx context.Context, cfg PeerConfig) (session *Session, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if cfg.Hub == nil {
		return nil, fmt.Errorf("ike: initiator needs a hub")
	}
	if err := cfg.RekeyTiming.validate(); err != nil {
		return nil, err
	}
	mux, err := cfg.Hub.NewMux(cfg.RemoteAddr, cfg.RemotePort)
	if err != nil {
		return nil, err
	}

	stopCancel := context.AfterFunc(ctx, func() { _ = mux.Close() })
	defer func() {
		stopCancel()
		// a cancel after the session is handed over is the caller's to answer
		// so only a handshake it cut short reports it
		if session == nil && ctx.Err() != nil {
			_ = mux.Close()
			err = ctx.Err()
		}
	}()

	reservation := reserveIKESPI(nil)
	defer func() {
		if reservation != nil {
			reservation.release()
		}
	}()
	spiI := reservation.value
	lists := current(cfg.Suites)
	group := lists.kexEntries()[0].group

	var (
		req     []byte
		respRaw []byte
		resp    *Message
		dh      *DHKeyPair
		ni      []byte
		offer   []Proposal
	)

	// RFC 7296 section 2.6.1: "if the responder includes the KEi payloads in cookie calculation, it will reject the request by sending a new cookie."
	// section 2.6.1: "Implementations SHOULD support this shorter exchange, but MUST NOT fail if other implementations do not support this shorter exchange."
	// the loop takes one group change and one cookie for each group it tries, so it ends whatever the far end sends
	var (
		cookie         []byte
		cookieForGroup bool
		groupRetried   bool
	)
	// hashed once, since a responder that folds the request into its cookie
	// refuses a retry whose hash moved and hands out a new cookie every time
	var fakeAddr [4]byte
	rand.Read(fakeAddr[:])
	srcHash := natDetectionHash(spiI, 0, net.IP(fakeAddr[:]), 0)
	for {
		if dh == nil {
			dh, err = GenerateDH(group)
			if err != nil {
				mux.Close()
				return nil, err
			}
		}
		if ni == nil {
			// the nonce holds for the whole exchange
			// a responder whose cookie hashes it would answer a retry under a new one with a fresh cookie every time
			ni = make([]byte, nonceLen)
			rand.Read(ni)
		}

		hdr := Header{SPIInitiator: spiI, ExchangeType: IKE_SA_INIT, Flags: FlagInitiator, MessageID: 0}
		hashAlgos := make([]byte, 2)
		binary.BigEndian.PutUint16(hashAlgos, HashIdentity)
		offer = lists.ikeProposals(group)
		payloads := []RawPayload{
			{Type: PayloadSA, Body: EncodeSA(offer)},
			{Type: PayloadKE, Body: EncodeKE(group, dh.PublicBytes())},
			{Type: PayloadNonce, Body: EncodeNonce(ni)},
			{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_SIGNATURE_HASH_ALGORITHMS, Data: hashAlgos})},
		}
		if lists.asksIntermediate() {
			payloads = append(payloads, RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_INTERMEDIATE_EXCHANGE_SUPPORTED})})
		}
		// RFC 7296 section 2.23: "The recipient of either the NAT_DETECTION_SOURCE_IP or NAT_DETECTION_DESTINATION_IP notification MAY compare the supplied value to a SHA-1 hash of the SPIs, source or recipient IP address, and port (respectively), and if they don't match, it SHOULD enable NAT traversal."
		// the source hash is of a random address, as strongSwan's force_encap makes it, and the responder then always encapsulates ESP in UDP
		payloads = append(payloads, RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_NAT_DETECTION_SOURCE_IP, Data: srcHash})})
		dstHash := natDetectionHash(spiI, 0, cfg.RemoteAddr, uint16(cfg.RemotePort))
		payloads = append(payloads, RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_NAT_DETECTION_DESTINATION_IP, Data: dstHash})})
		// RFC 7383 section 2.3: "The initiator indicates its support for IKE fragmentation and willingness to use it by including a Notification payload of type IKEV2_FRAGMENTATION_SUPPORTED in the IKE_SA_INIT request message."
		payloads = append(payloads, RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_IKEV2_FRAGMENTATION_SUPPORTED})})

		if cookie != nil {
			// RFC 7296 section 2.6: "If the IKE_SA_INIT response includes the COOKIE notification, the initiator MUST then retry the IKE_SA_INIT request, and include the COOKIE notification containing the received data as the first payload, and all other payloads unchanged."
			payloads = append([]RawPayload{{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_COOKIE, Data: cookie})}}, payloads...)
		}

		m := &Message{Header: hdr, Payloads: payloads}
		req = m.Encode()

		haveCookie, haveGroup := cookieForGroup, groupRetried
		refused := false
		respRaw, err = sendRecv(mux, req, func(raw []byte) bool {
			m, err := DecodeMessage(raw)
			if err != nil {
				return false
			}
			if m.find(PayloadSA) != nil {
				if m.Header.SPIResponder == 0 {
					return false
				}
				// RFC 7296 section 2.21.1: "In an IKE_SA_INIT exchange, any error notification causes the exchange to fail."
				// section 2.21.1: "Because all error notifications are completely unauthenticated, the recipient should continue trying for some time before giving up."
				// a notify that does not decode may be one
				_, failed, err := firstErrorNotify(m.Payloads)
				return err == nil && !failed
			}
			_, ok := usefulInitNotify(m, haveCookie, haveGroup, transformsOf(offer))
			refused = refused || carriesNotify(m, N_NO_PROPOSAL_CHOSEN)
			return ok
		})
		if err != nil {
			mux.Close()
			if refused {
				return nil, fmt.Errorf("%w, and the responder answered NO_PROPOSAL_CHOSEN", err)
			}
			return nil, err
		}
		resp, err = DecodeMessage(respRaw)
		if err != nil {
			mux.Close()
			return nil, fmt.Errorf("ike: decode IKE_SA_INIT response: %w", err)
		}
		if resp.find(PayloadSA) != nil {
			break
		}
		// sendRecv returns no notify-only answer the accept above refused
		// so this finds the one it took
		notify, _ := usefulInitNotify(resp, haveCookie, haveGroup, transformsOf(offer))
		switch notify.Type {
		case N_COOKIE:
			cookie, cookieForGroup = notify.Data, true
		case N_INVALID_KE_PAYLOAD:
			group, groupRetried, cookieForGroup, dh = binary.BigEndian.Uint16(notify.Data[:2]), true, false, nil
		}
	}
	if unsupported, found := firstUnsupportedCritical(resp.Payloads); found {
		mux.Close()
		return nil, fmt.Errorf("ike: response marks unsupported payload type %d critical", unsupported)
	}

	spiR := resp.Header.SPIResponder
	supportsIdentity, err := supportsSignatureHash(resp.Payloads, HashIdentity)
	if err != nil {
		mux.Close()
		return nil, err
	}
	if !supportsIdentity {
		mux.Close()
		return nil, fmt.Errorf("ike: responder did not advertise Ed25519 Identity hash support")
	}
	saPl := resp.find(PayloadSA)
	kePl := resp.find(PayloadKE)
	noncePl := resp.find(PayloadNonce)
	if saPl == nil || kePl == nil || noncePl == nil {
		mux.Close()
		return nil, fmt.Errorf("ike: incomplete IKE_SA_INIT response")
	}
	props, err := DecodeSA(saPl.Body)
	if err != nil {
		mux.Close()
		return nil, fmt.Errorf("ike: bad SA in IKE_SA_INIT response: %w", err)
	}
	if len(props) != 1 {
		mux.Close()
		return nil, fmt.Errorf("ike: IKE_SA_INIT response has %d proposals, want 1", len(props))
	}
	// RFC 9242 section 3.2: "If both peers indicated their support for the Intermediate Exchange, the initiator may use one or more these exchanges to transfer additional data."
	intermediate := lists.asksIntermediate() && carriesNotify(resp, N_INTERMEDIATE_EXCHANGE_SUPPORTED)
	suite, err := suiteFromProposal(props[0], offer, intermediate)
	if err != nil {
		mux.Close()
		return nil, err
	}
	peerGroup, peerPub, err := DecodeKE(kePl.Body)
	if err != nil {
		mux.Close()
		return nil, fmt.Errorf("ike: decode KE in IKE_SA_INIT response: %w", err)
	}
	if peerGroup != group || peerGroup != suite.DHGroup {
		mux.Close()
		return nil, fmt.Errorf("ike: KE group mismatch (got %d, used %d)", peerGroup, group)
	}
	nr := DecodeNonce(noncePl.Body)
	if !validNonceFor(nr, suite.PRFID) {
		mux.Close()
		return nil, fmt.Errorf("ike: responder nonce length %d is short for the negotiated PRF", len(nr))
	}

	shared, err := dh.SharedSecret(peerPub)
	if err != nil {
		mux.Close()
		return nil, err
	}
	keys, err := DeriveIKEKeys(suite, shared, ni, nr, spiI, spiR)
	if err != nil {
		mux.Close()
		return nil, err
	}

	authMID := suite.authMID()
	current := &ikeContext{suite: suite,
		skD: keys.SKd, skei: keys.SKei, sker: keys.SKer, skpi: keys.SKpi, skpr: keys.SKpr,
		spiI: spiI, spiR: spiR, localSPI: reservation, authMID: authMID, nextLocalMID: authMID + 1, established: time.Now()}
	// RFC 7383 section 2.3: "If the responder also supports this extension and is willing to use it, it includes this notification in the response message."
	sess := newSession(mux, cfg.Hub, current, cfg.RekeyTiming, cfg.Suites, carriesNotify(resp, N_IKEV2_FRAGMENTATION_SUPPORTED), cfg.pathMTU)
	sess.ownIKESPI(reservation)
	reservation = nil
	sess.events, sess.local, sess.remote = cfg.Events, cfg.Local, cfg.Remote
	// a cancel during IKE_INTERMEDIATE closes the mux under it, as one during IKE_SA_INIT does, since the responder holds a half-open SA alone
	chain, err := sess.runIntermediate(ni, nr)
	if err != nil {
		mux.Close()
		return nil, err
	}
	// from IKE_AUTH on the responder may hold the SA
	// so a cancel no longer closes the mux under the answer
	if !stopCancel() {
		return nil, ctx.Err()
	}
	// a cancel from here on leaves every exchange under way canceledAuthWait to end
	// the mux closes under the ones that have not
	endWait := sync.OnceFunc(func() { time.AfterFunc(canceledAuthWait, func() { _ = mux.Close() }) })
	stopWait := context.AfterFunc(ctx, endWait)
	defer stopWait()
	if err := sess.completeIKEAuth(cfg, req, respRaw, ni, nr, chain); err != nil {
		mux.Close()
		return nil, err
	}
	// stopped before ctx is read
	// so the wait never closes the mux of a session handed over
	stopWait()
	if ctx.Err() != nil {
		// an answer that authenticated after the cancel left the responder an SA, deleted within the wait
		endWait()
		_ = sess.deleteAuthenticatedIKE()
		mux.Close()
		return nil, ctx.Err()
	}
	sess.noteEstablished()
	return sess, nil
}

func supportsSignatureHash(payloads []RawPayload, wanted uint16) (bool, error) {
	found := false
	for _, payload := range payloads {
		if payload.Type != PayloadN {
			continue
		}
		notify, err := DecodeNotify(payload.Body)
		if err != nil {
			return false, err
		}
		if notify.Type != N_SIGNATURE_HASH_ALGORITHMS {
			continue
		}
		if len(notify.Data) == 0 || len(notify.Data)%2 != 0 {
			return false, fmt.Errorf("ike: malformed signature hash algorithms notification")
		}
		for i := 0; i < len(notify.Data); i += 2 {
			if binary.BigEndian.Uint16(notify.Data[i:i+2]) == wanted {
				found = true
			}
		}
	}
	return found, nil
}

// suiteFromProposal reads the answer to an offer of offered, which this end built, so each proposal holds one transform of each key exchange type it names
// addke tells whether the exchange negotiated ADDKE Transform Types
// RFC 7296 section 3.3.1: "When a proposal is accepted, the proposal number in the SA payload MUST match the number on the proposal sent that was accepted."
// RFC 7296 section 2.7: "The accepted cryptographic suite MUST contain exactly one transform of each type included in the proposal."
// RFC 7296 section 3.3.6: "The initiator of an exchange MUST check that the accepted offer is consistent with one of its proposals, and if not MUST terminate the exchange."
// RFC 9370 section 2.2.1: "If the IKE_INTERMEDIATE exchange is not negotiated, then the peers MUST treat any ADDKE Transform Types in the IKE_SA_INIT exchange messages as unknown transform types and skip the proposals they appear in."
func suiteFromProposal(p Proposal, offered []Proposal, addke bool) (SASuite, error) {
	at := slices.IndexFunc(offered, func(proposal Proposal) bool { return proposal.Number == p.Number })
	if at < 0 || p.Protocol != ProtoIKE || len(p.SPI) != 0 {
		return SASuite{}, fmt.Errorf("ike: invalid selected IKE proposal shape")
	}
	proposal := offered[at]
	selected := make(map[TransformType]Transform, len(p.Transforms))
	for _, transform := range p.Transforms {
		known := transform.Type == TransEncr || transform.Type == TransPRF || transform.Type == TransDH || additional(transform.Type) && addke
		if !known {
			return SASuite{}, fmt.Errorf("ike: unexpected selected transform type %d", transform.Type)
		}
		if _, duplicate := selected[transform.Type]; duplicate {
			return SASuite{}, fmt.Errorf("ike: duplicate selected transform type %d", transform.Type)
		}
		if !slices.Contains(proposal.Transforms, transform) {
			return SASuite{}, fmt.Errorf("ike: responder selected unoffered transform %d/%d in proposal %d", transform.Type, transform.ID, p.Number)
		}
		selected[transform.Type] = transform
	}
	for _, transform := range proposal.Transforms {
		if _, ok := selected[transform.Type]; !ok {
			return SASuite{}, fmt.Errorf("ike: incomplete selected IKE proposal, without transform type %d", transform.Type)
		}
	}
	// a proposal of entryProposals offers one additional key exchange at most, in ADDKE1, so the answer selects one at most, and the answer chooseIKE gives selects one in whichever type carries it
	var addition uint16
	if at := slices.IndexFunc(p.Transforms, func(transform Transform) bool { return additional(transform.Type) && transform.ID != 0 }); at >= 0 {
		addition = p.Transforms[at].ID
	}
	return SASuite{
		EncrID:      selected[TransEncr].ID,
		EncrKeyBits: selected[TransEncr].KeyLengthBits,
		PRFID:       selected[TransPRF].ID,
		DHGroup:     selected[TransDH].ID,
		Addition:    addition,
	}, nil
}

func transformsOf(proposals []Proposal) []Transform {
	var transforms []Transform
	for _, proposal := range proposals {
		transforms = append(transforms, proposal.Transforms...)
	}
	return transforms
}

func (s *Session) completeIKEAuth(cfg PeerConfig, realMessage1, realMessage2, ni, nr []byte, chain intAuth) error {
	authenticated, err := s.doIKEAuth(cfg, realMessage1, realMessage2, ni, nr, chain)
	if err == nil {
		return nil
	}
	if authenticated {
		// RFC 7296 section 2.21.2 on an IKE SA whose Child SA failed: "The initiator MAY, of course, for reasons of policy later delete such an IKE SA."
		// an IKE SA carries nothing here without its Child SA
		if deleteErr := s.deleteAuthenticatedIKE(); deleteErr != nil {
			return fmt.Errorf("%w; additionally failed to delete authenticated IKE SA: %v", err, deleteErr)
		}
		return err
	}
	if refusal, ok := errors.AsType[*authRefusal](err); ok {
		// RFC 7296 section 2.21.2: "If the error occurs on the initiator, the notification MAY be returned in a separate INFORMATIONAL exchange, usually with no other payloads."
		if informErr := s.informAfterAuth([]RawPayload{{Type: PayloadN, Body: EncodeNotify(refusal.notify)}}); informErr != nil {
			return fmt.Errorf("%w; additionally failed to tell the responder: %v", err, informErr)
		}
	}
	return err
}

// RFC 7296 section 2.21.2: "All errors that occur in an IKE_AUTH exchange, causing the authentication to fail for whatever reason (invalid shared secret, invalid ID, untrusted certificate issuer, revoked or expired certificate, etc.) SHOULD result in an AUTHENTICATION_FAILED notification."
type authRefusal struct {
	notify Notify
	err    error
}

func (r *authRefusal) Error() string { return r.err.Error() }
func (r *authRefusal) Unwrap() error { return r.err }

func refuse(notify NotifyType, data []byte, err error) error {
	return &authRefusal{notify: Notify{Type: notify, Data: data}, err: err}
}

func (s *Session) deleteAuthenticatedIKE() error {
	return s.informAfterAuth(deleteIKEPayloads())
}

func (s *Session) informAfterAuth(inner []RawPayload) error {
	ctx := s.current
	header := Header{SPIInitiator: ctx.spiI, SPIResponder: ctx.spiR, ExchangeType: INFORMATIONAL, Flags: FlagInitiator, MessageID: ctx.nextLocalMID}
	request, err := s.sealRequest(ctx, header, inner)
	if err != nil {
		return fmt.Errorf("ike: build INFORMATIONAL request: %w", err)
	}
	_, response, responseInner, _, err := s.encryptedExchange(ctx, request, teardownRetransmits, func(raw []byte, source transport.Endpoint) bool { return s.answerAfterAuth(ctx, raw, source) })
	// RFC 7296 section 2.25.2: "If a peer receives a request to close an IKE SA that it is currently trying to close, it SHOULD reply as usual, and forget about its own close request."
	if errors.Is(err, errOvertaken) {
		return nil
	}
	if response == nil && s.mux.IsClosed() {
		// the responder holds its SA until told, so the request goes out once more whether or not it left before
		// the closed mux sends nothing, so this send goes through the hub to the mux's endpoint
		// RFC 7296 section 2.1: "A retransmission from the initiator MUST be bitwise identical to the original request."
		// RFC 7383 section 2.5.2: "it MUST start from larger values and refragment the original message"
		_, _ = s.resend(request, 0, func(datagram []byte) error { return s.hub.SendIKETo(datagram, s.mux.Endpoint()) })
	}
	if err != nil {
		return err
	}
	if unsupported, found := firstUnsupportedCritical(response.Payloads, responseInner); found {
		return fmt.Errorf("ike: response marks unsupported payload type %d critical", unsupported)
	}
	if err := refusal("INFORMATIONAL after IKE_AUTH", responseInner); err != nil {
		return err
	}
	// RFC 7296 section 1.4.1: "The response to a request that deletes the IKE SA is an empty INFORMATIONAL response."
	// section 2.5: "If the critical flag is not set and the payload type is unsupported, that payload MUST be ignored."
	// section 3.10.1: "Notify payloads with status types MAY be added to any message and MUST be ignored if not recognized."
	if slices.ContainsFunc(responseInner, func(payload RawPayload) bool { return payload.Type != PayloadN && supportedPayloadType(payload.Type) }) {
		return fmt.Errorf("ike: INFORMATIONAL response after IKE_AUTH is not empty")
	}
	return nil
}

// answerAfterAuth takes raw, a request of the peer's from source while ctx's exchange after IKE_AUTH is out, and reports whether it settles that exchange
func (s *Session) answerAfterAuth(ctx *ikeContext, raw []byte, source transport.Endpoint) bool {
	hdr, err := decodeHeader(raw)
	if err != nil || hdr.IsInitiator() != ctx.responder || hdr.SPIInitiator != ctx.spiI || hdr.SPIResponder != ctx.spiR {
		return false
	}
	message, err := DecodeMessage(raw)
	if err != nil {
		return false
	}
	// RFC 7383 section 5: "In either case, the receiver SHOULD drop the connection and discard all the received fragments."
	// the IKE SA going ends with the exchange, for a request's fragments and for a repeat's from another address alike
	repeat, err := s.answerAgain(ctx, hdr, raw, message, source)
	if repeat || err != nil || hdr.MessageID != ctx.nextPeerMID {
		return err != nil
	}
	request, err := s.open(ctx, &ctx.requestFragments, raw, message)
	if err != nil {
		return true
	}
	if request == nil {
		return false
	}
	response, ends, err := s.answerInWait(ctx, hdr, request.outer.Payloads, request.innerFirst, request.plaintext)
	if err != nil {
		return false
	}
	sent, err := s.keepAnswer(ctx, hdr.MessageID, response, request)
	if err != nil {
		return false
	}
	// RFC 7296 section 2.11: "MUST respond to the address and port from which the request was received."
	_ = s.sendTo(sent.datagrams, source)
	return ends
}

// the IKE SA going carries no Child SA, so an INFORMATIONAL request whose Delete payloads decode is answered empty
// RFC 7296 section 2.25.1: "If a peer receives a request to close a Child SA that does not exist, it SHOULD reply without a Delete payload."
func (s *Session) answerInWait(ctx *ikeContext, hdr *Header, cleartext []RawPayload, first PayloadType, plain []byte) (*outbound, bool, error) {
	inner, err := decodeMessagePlaintext(first, plain)
	if err != nil {
		// RFC 7296 section 2.21.3: "After the IKE SA is authenticated, all requests having errors MUST result in a response notifying the other end of the error."
		// section 2.21.3: "If a peer parsing a request notices that it is badly formatted (after it has passed the message authentication code checks and window checks) and it returns an INVALID_SYNTAX notification, then this error notification is considered fatal in both peers, meaning that the IKE SA is deleted without needing an explicit Delete payload."
		response, err := s.responseNotify(ctx, hdr.MessageID, hdr.ExchangeType, N_INVALID_SYNTAX)
		return response, true, err
	}
	if response, rejected, err := s.rejectUnsupportedCritical(ctx, hdr, cleartext, inner); rejected {
		return response, false, err
	}
	switch hdr.ExchangeType {
	case INFORMATIONAL:
		for _, payload := range inner {
			if payload.Type != PayloadD {
				continue
			}
			if _, err := DecodeDelete(payload.Body); err != nil {
				// as Run answers a Delete payload that does not decode, which ends the IKE SA
				response, err := s.responseNotify(ctx, hdr.MessageID, INFORMATIONAL, N_INVALID_SYNTAX)
				return response, true, err
			}
		}
		response, err := s.response(ctx, hdr.MessageID, INFORMATIONAL, nil)
		return response, deletesIKE(inner), err
	case CREATE_CHILD_SA:
		// RFC 7296 section 2.25.2: "If a peer receives a request to rekey an IKE SA that it is currently trying to close, it SHOULD reply with TEMPORARY_FAILURE."
		// the IKE SA going takes no new Child SA either
		response, err := s.responseNotify(ctx, hdr.MessageID, CREATE_CHILD_SA, N_TEMPORARY_FAILURE)
		return response, false, err
	case IKE_FOLLOWUP_KE:
		// RFC 9370 section 2.2.4: "If the responder receives an IKE_FOLLOWUP_KE message for which it does not have a key exchange state, it MUST send back a new error type notification called "STATE_NOT_FOUND"."
		response, err := s.responseNotify(ctx, hdr.MessageID, IKE_FOLLOWUP_KE, N_STATE_NOT_FOUND)
		return response, false, err
	}
	// as Run answers an exchange it does not take, which ends the IKE SA
	response, err := s.responseNotify(ctx, hdr.MessageID, hdr.ExchangeType, N_INVALID_SYNTAX)
	return response, true, err
}

// RFC 7296 section 3.11: "Deletion of the IKE SA is indicated by a protocol ID of 1 (IKE) but no SPIs."
func deleteIKEPayloads() []RawPayload {
	return []RawPayload{{Type: PayloadD, Body: EncodeDelete(Delete{Protocol: ProtoIKE})}}
}

func deletesIKE(payloads []RawPayload) bool {
	return slices.ContainsFunc(payloads, func(payload RawPayload) bool {
		if payload.Type != PayloadD {
			return false
		}
		deleted, err := DecodeDelete(payload.Body)
		return err == nil && deleted.Protocol == ProtoIKE
	})
}

// RFC 7296 section 2.1: "The responder MUST never retransmit a response unless it receives a retransmission of the request. In that event, the responder MUST ignore the retransmitted request except insofar as it causes a retransmission of the response."
// it reports whether raw, decoded as m, from source, is at the Message ID of such a retransmission, which answerRepeat answers as the half-open wait's rule says, the dial's endpoint standing for the origin
// and it returns answerRepeat's error once a repeat's fragments pass reassemblyLimit
func (s *Session) answerAgain(ctx *ikeContext, hdr *Header, raw []byte, m *Message, source transport.Endpoint) (bool, error) {
	if ctx.lastPeer.response == nil || hdr.MessageID != ctx.lastPeerResponseID || hdr.MessageID+1 != ctx.nextPeerMID {
		return false, nil
	}
	return true, s.answerRepeat(ctx, raw, m, source)
}

// doIKEAuth reports true once it accepts the responder's AUTH and IDr in an answer carrying none of the notifies that leave the IKE SA uncreated, and returns an *authRefusal for a decrypted answer it refuses before then, other than one failed at the responder
func (s *Session) doIKEAuth(cfg PeerConfig, realMessage1, realMessage2, ni, nr []byte, chain intAuth) (bool, error) {
	mySPI := newChildSPI(0)
	spiBuf := make([]byte, 4)
	binary.BigEndian.PutUint32(spiBuf, mySPI)
	// the responder holds the Child SA once it answers and may send on it before the answer arrives
	// so the SPI routes to this session from the start, and never reaches the hub as unknown, until an exchange that installs no SA with it lets it go
	if err := s.mux.RegisterESP(mySPI); err != nil {
		return false, err
	}
	installed := false
	defer func() {
		if !installed {
			s.mux.UnregisterESP(mySPI)
		}
	}()

	idiBody, err := cfg.Aliases.presented(cfg.Remote)
	if err != nil {
		return false, err
	}
	if idiBody == nil {
		if idiBody, err = encodeID(cfg.Local); err != nil {
			return false, err
		}
	}
	inner := []RawPayload{{Type: PayloadIDi, Body: idiBody}}
	// RFC 7296 section 1.2: "The optional payload IDr enables the initiator to specify to which of the responder's identities it wants to talk."
	// and "This is useful when the machine on which the responder is running is hosting multiple identities at the same IP address."
	// an IDr naming the dialed endpoint is how a responder with several endpoints in one family knows which was dialed
	// of several IDs naming it none is sent, since the responder may hold only one and refuses a wrong one
	asking, err := cfg.Aliases.Remote.naming(cfg.Remote)
	if err != nil {
		return false, err
	}
	switch len(asking) {
	case 0:
		idrBody, err := encodeID(cfg.Remote)
		if err != nil {
			return false, err
		}
		inner = append(inner, RawPayload{Type: PayloadIDr, Body: idrBody})
	case 1:
		inner = append(inner, RawPayload{Type: PayloadIDr, Body: asking[0]})
	}
	// RFC 7296 section 2.4: "The INITIAL_CONTACT notification, if sent, MUST be in the first IKE_AUTH request or response, not as a separate exchange afterwards"
	if cfg.InitialContact != nil && cfg.InitialContact(s, cfg.Remote) {
		inner = append(inner, RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_INITIAL_CONTACT})})
	}

	macedIDForI := prf(s.current.suite.PRFID, s.current.skpi, idiBody)
	signedOctets := slices.Concat(realMessage1, nr, macedIDForI, chain.octets(s.current.authMID))
	authBody := BuildAuth(cfg.LocalPrivateKey, signedOctets)

	offer := s.lists().espProposal(spiBuf)
	tsv4, tsv6 := FullRangeV4(), FullRangeV6()
	inner = append(inner,
		RawPayload{Type: PayloadAUTH, Body: authBody},
		RawPayload{Type: PayloadSA, Body: EncodeSA([]Proposal{offer})},
		RawPayload{Type: PayloadTSi, Body: EncodeTS([]TrafficSelector{tsv4, tsv6})},
		RawPayload{Type: PayloadTSr, Body: EncodeTS([]TrafficSelector{tsv4, tsv6})},
	)
	hdr := Header{SPIInitiator: s.current.spiI, SPIResponder: s.current.spiR, ExchangeType: IKE_AUTH, Flags: FlagInitiator, MessageID: s.current.authMID}
	req, err := s.sealRequest(s.current, hdr, inner)
	if err != nil {
		return false, err
	}

	resp, respInner, err := s.encryptedRoundTrip(s.current, req)
	if resp == nil {
		return false, err
	}
	if err != nil {
		return false, refuse(N_INVALID_SYNTAX, nil, err)
	}
	if unsupported, found := firstUnsupportedCritical(resp.Payloads, respInner); found {
		return false, refuse(N_UNSUPPORTED_CRITICAL_PAYLOAD, []byte{byte(unsupported)},
			fmt.Errorf("ike: IKE_AUTH response marks unsupported payload type %d critical", unsupported))
	}
	notify, failed, err := firstErrorNotify(respInner)
	if err != nil {
		return false, refuse(N_INVALID_SYNTAX, nil, err)
	}
	// RFC 7296 section 2.21.2: "In an IKE_AUTH exchange, or in the INFORMATIONAL exchange immediately following it (in case an error happened when processing a response to IKE_AUTH), the UNSUPPORTED_CRITICAL_PAYLOAD, INVALID_SYNTAX, and AUTHENTICATION_FAILED notifications are the only ones to cause the IKE SA to be deleted or not created, without a Delete payload."
	// an answer carrying one failed at the responder, which has nothing to be told
	if failure, found := authFailure(respInner); found {
		return false, fmt.Errorf("ike: IKE_AUTH rejected inside SK: notify type %d", failure)
	}
	respMsg := &Message{Header: resp.Header, Payloads: respInner}

	idrRecv := respMsg.find(PayloadIDr)
	authRecv := respMsg.find(PayloadAUTH)
	saRecv := respMsg.find(PayloadSA)
	tsiRecv := respMsg.find(PayloadTSi)
	tsrRecv := respMsg.find(PayloadTSr)
	if idrRecv == nil || authRecv == nil {
		// an answer carrying another error and no IDr or AUTH failed at the responder too
		if failed {
			return false, fmt.Errorf("ike: IKE_AUTH rejected inside SK: notify type %d", notify.Type)
		}
		return false, refuse(N_AUTHENTICATION_FAILED, nil, fmt.Errorf("ike: incomplete IKE_AUTH response"))
	}
	macedIDForR := prf(s.current.suite.PRFID, s.current.skpr, idrRecv.Body)
	responderSigned := slices.Concat(realMessage2, ni, macedIDForR, chain.octets(s.current.authMID))
	if err := VerifyAuth(cfg.RemotePublicKey, responderSigned, authRecv.Body); err != nil {
		return false, refuse(N_AUTHENTICATION_FAILED, nil, err)
	}
	// AUTH above signed the bytes as received, and one endpoint reaches the wire in several encodings, a DN whose strings ranet and strongSwan type differently and each alias of it, which leaves the endpoint they name to check
	responder, err := cfg.Aliases.resolve(idrRecv.Body)
	if err != nil {
		return false, refuse(N_AUTHENTICATION_FAILED, nil, err)
	}
	if responder.endpoint != cfg.Remote {
		return false, refuse(N_AUTHENTICATION_FAILED, nil, fmt.Errorf("ike: the responder's IDr names %s, and this node dialed %s", responder.endpoint, cfg.Remote))
	}
	s.emit("ike.id.resolved", responder.attrs(idiBody)...)
	_, s.initialContact = findNotify(respInner, N_INITIAL_CONTACT)

	// RFC 7296 section 2.21.2: "a responder may include all the payloads associated with authentication (IDr, CERT, and AUTH) while sending error notifications for the piggybacked exchanges (FAILED_CP_REQUIRED, NO_PROPOSAL_CHOSEN, and so on), and the initiator MUST NOT fail the authentication because of this."
	// section 3.10.1: "An implementation receiving a Notify payload with one of these types that it does not recognize in a response MUST assume that the corresponding request has failed entirely."
	if failed {
		return true, fmt.Errorf("ike: Child SA rejected: notify type %d", notify.Type)
	}
	if saRecv == nil || tsiRecv == nil || tsrRecv == nil {
		return true, fmt.Errorf("ike: incomplete IKE_AUTH response")
	}
	if err := validateFullRangeSelectors(tsiRecv, tsrRecv); err != nil {
		return true, err
	}

	_, encr, remoteSPI, err := decodeChildProposal(saRecv.Body, offer.Transforms)
	if err != nil {
		return true, fmt.Errorf("ike: bad child SA in IKE_AUTH response: %w", err)
	}

	initKey, respKey, err := ChildSAKeymat(s.current.suite.PRFID, s.current.skD, ni, nr, encr.ID, encr.KeyLengthBits)
	if err != nil {
		return true, err
	}
	if err := s.replaceChild(ChildSA{
		EncrID: encr.ID, EncrKeyBits: encr.KeyLengthBits,
		LocalSPI: mySPI, RemoteSPI: remoteSPI,
		InboundKey: respKey, OutboundKey: initKey,
	}); err != nil {
		return true, err
	}
	installed = true
	return true, nil
}

// usefulInitNotify finds the one unauthenticated IKE_SA_INIT notify worth acting on
// RFC 7296 section 2.6: "If the IKE_SA_INIT response includes the COOKIE notification, the initiator MUST then retry the IKE_SA_INIT request, and include the COOKIE notification containing the received data as the first payload, and all other payloads unchanged."
// a COOKIE is echoed once for each group tried
// an INVALID_KE_PAYLOAD names a group of offered to retry in, once
func usefulInitNotify(m *Message, cookieUsed, groupUsed bool, offered []Transform) (Notify, bool) {
	// RFC 7296 section 2.5: "If the critical flag is set and the payload type is unrecognized, the message MUST be rejected"
	if _, found := firstUnsupportedCritical(m.Payloads); found {
		return Notify{}, false
	}
	for _, payload := range m.Payloads {
		if payload.Type != PayloadN {
			continue
		}
		notify, err := DecodeNotify(payload.Body)
		if err != nil {
			continue
		}
		switch {
		case notify.Type == N_COOKIE && !cookieUsed:
			// RFC 7296 section 2.6: "The data associated with this notification MUST be between 1 and 64 octets in length"
			// an echo of any length turns one spoofed datagram into a retry of that length at the peer for each retransmission
			if len(notify.Data) == 0 || len(notify.Data) > maxCookieLength {
				continue
			}
			return notify, true
		case notify.Type == N_INVALID_KE_PAYLOAD && !groupUsed && len(notify.Data) >= 2:
			// a group the offer left out would end the dial
			// and no unauthenticated notify may end it
			if !slices.Contains(offered, Transform{Type: TransDH, ID: binary.BigEndian.Uint16(notify.Data[:2])}) {
				continue
			}
			return notify, true
		}
	}
	return Notify{}, false
}

func carriesNotify(m *Message, notifyType NotifyType) bool {
	for _, payload := range m.Payloads {
		if payload.Type != PayloadN {
			continue
		}
		if notify, err := DecodeNotify(payload.Body); err == nil && notify.Type == notifyType {
			return true
		}
	}
	return false
}

// firstErrorNotify returns the first notify of an error type in payloads, and fails on a notify that does not decode
// RFC 7296 section 3.10.1: "Types in the range 0 - 16383 are intended for reporting errors."
func firstErrorNotify(payloads []RawPayload) (Notify, bool, error) {
	for _, payload := range payloads {
		if payload.Type != PayloadN {
			continue
		}
		notify, err := DecodeNotify(payload.Body)
		if err != nil {
			return Notify{}, false, err
		}
		if notify.Type < 16384 {
			return notify, true, nil
		}
	}
	return Notify{}, false, nil
}

// refusal is the failure an answer to this end's request reports, an error notify or a notify that does not decode, and nil for an answer that reports none
// RFC 7296 section 3.10.1: "An implementation receiving a Notify payload with one of these types that it does not recognize in a response MUST assume that the corresponding request has failed entirely."
func refusal(exchange string, answer []RawPayload) error {
	notify, failed, err := firstErrorNotify(answer)
	if err != nil {
		return fmt.Errorf("ike: invalid %s response: %w", exchange, err)
	}
	if failed {
		return &rejectedError{exchange: exchange, notify: notify}
	}
	return nil
}

// Active reports whether this session has recently proved the peer is still
// there. A session that is merely installed proves nothing: after a peer
// reboots, the SA on this side stays in place, looking established, until dead
// peer detection reaps it a minute or more later.
//
// A freshly established SA counts as active without having carried anything
// yet, because a handshake that just completed is the same proof. Deciding
// from Run instead would make a session read as dead for as long as it takes
// its own control loop to start, and two nodes resolving a simultaneous open
// in that window could keep different sessions.
func (s *Session) Active() bool {
	if s.lastActive.Load() == 0 {
		return false
	}
	return s.activeTime()-time.Duration(s.lastActiveBoot.Load()) < activeDPDIntervals*s.dpdEvery
}

// noteActive records that the peer has just proved it is still there.
func (s *Session) noteActive() {
	s.lastActiveBoot.Store(int64(s.activeTime()))
	s.lastActive.Store(int64(time.Since(s.started)) + 1)
}

func (s *Session) noteActiveAt(mono, boot time.Duration) {
	s.lastActiveBoot.Store(max(s.lastActiveBoot.Load(), int64(boot)))
	s.lastActive.Store(max(s.lastActive.Load(), int64(mono)+1))
}

func (s *Session) activeTime() time.Duration {
	if s.activeClock != nil {
		return s.activeClock()
	}
	return bootTime()
}

// StartedAt is when this end made the session, before the peer holds any
// message of this end's it could decide INITIAL_CONTACT from: as the IKE_SA_INIT
// exchange ended where this end dialed, and before its IKE_SA_INIT response left
// where it answered. It is written once by newSession and once more where this
// end answered, both before the session is handed to anyone, so it needs no
// lock.
func (s *Session) StartedAt() time.Time { return s.started }

// InitialContact reports whether the peer's IKE_AUTH carried INITIAL_CONTACT
func (s *Session) InitialContact() bool { return s.initialContact }

// Idle is how long since the peer last proved it is still there, which is the
// quantity dead peer detection acts on. It reports the session's whole age
// when nothing has arrived yet, so a session that never carried anything does
// not read as one that was busy a moment ago.
func (s *Session) Idle() time.Duration {
	age := time.Since(s.started)
	last := s.lastActive.Load()
	if last == 0 {
		return age
	}
	return age - time.Duration(last-1)
}

// allowPeerChildRekey reports whether to take on another peer-initiated Child
// SA rekey, and records it when it does.
func (s *Session) allowPeerChildRekey() bool {
	return allowPeerRekey(&s.lastPeerChildRekey, s.started, minPeerChildRekeyInterval)
}

// allowPeerIKERekey is allowPeerChildRekey for the IKE SA.
func (s *Session) allowPeerIKERekey() bool {
	return allowPeerRekey(&s.lastPeerIKERekey, s.started, minPeerIKERekeyInterval)
}

// allowPeerRekey is the shared body. The stored value is nanoseconds since the
// session started plus one, so zero still means "never", and it comes off the
// monotonic clock: on the wall clock a step backwards turns the limit off for
// the length of the step.
func allowPeerRekey(last *atomic.Int64, started time.Time, interval time.Duration) bool {
	now := int64(time.Since(started))
	if previous := last.Load(); previous != 0 && now-(previous-1) < int64(interval) {
		return false
	}
	last.Store(now + 1)
	return true
}

// noteEstablished starts the liveness clock at the end of the handshake.
func (s *Session) noteEstablished() { s.noteActive() }
