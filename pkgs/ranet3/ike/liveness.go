// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

package ike

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"slices"
	"sync"
	"time"

	"ranet3.com/pkgs/ranet3/transport"
)

const maxMessageID = ^uint32(0)

var errMessageIDExhausted = errors.New("ike: Message ID space exhausted")

var errAnsweredInvalidSyntax = errors.New("ike: the peer answered INVALID_SYNTAX, which ends the IKE SA without a Delete")

var errPeerDeletedIKE = errors.New("ike: the peer deleted the IKE SA")

var errInitialContact = errors.New("ike: the peer's INITIAL_CONTACT on a newer IKE SA of this path ended the IKE SA without a Delete")

var errOldDeleteBlocked = errors.New("ike: the old IKE SA cannot be deleted while the peer may hold its abandoned rekey candidate")
var errTerminalDeleteClaimed = errors.New("ike: the IKE SA's Delete was already claimed")

type localRequest struct {
	exchange ExchangeType
	inner    []RawPayload
	context  *ikeContext
	result   chan requestResult
	dpd      bool
	teardown bool
	// lateFrom, where set, is when the peer may have dropped the state the request needs, so a send from then on may reach a peer without it
	lateFrom time.Time
}

type requestResult struct {
	inner []RawPayload
	err   error
	// late reports an answer that came after a send at or past the request's lateFrom
	late bool
}

type pendingRequest struct {
	localRequest
	transmission
	context  *ikeContext
	msgID    uint32
	attempts int
	// sent counts transmissions. attempts drives the backoff and stops
	// growing at maxRetransmits, so it cannot also bound the exchange.
	sent int
	// lastSent is when the request last went out, a probe's resend among the sends
	lastSent time.Time
	deadline time.Time
}

type rekeySchedule struct {
	name        string
	sa          string
	interval    time.Duration
	run         func() error
	established func() (time.Time, bool)
	// current is the SA the schedule rekeys
	current  func() any
	timer    *time.Timer
	deadline time.Time
	// counted owns the failure count and deadline
	counted  any
	due      bool
	failures uint
	lastErr  error
	// forced marks a rekey the lists asked for, which runs only while they still leave out its SA
	forced bool
	// waiting belongs to a Child worker until settlement supersedes it or the slot opens
	waiting bool
}

// RFC 7296 section 2.8: "When the lifetime of a Security Association expires, the Security Association MUST NOT be used."
func (r *rekeySchedule) lifetimeEnd() (time.Time, bool) {
	established, ok := r.established()
	return established.Add(r.interval), ok
}

func (r *rekeySchedule) outlived(now time.Time) bool {
	end, ok := r.lifetimeEnd()
	return ok && !now.Before(end)
}

func (r *rekeySchedule) replaced() bool {
	return r.current() != r.counted
}

type scheduledChildRekey struct {
	session *Session
	// run selects no other target until it has received this worker's result
	target uint64
}

func (w *scheduledChildRekey) schedule() (*rekeySchedule, error) {
	s := w.session
	current := func() any { return s.currentChildGeneration() }
	r, err := s.newRekeySchedule("Child SA", "child", s.timing.ChildRekeyInterval, w.run, s.childEstablishedAt, current)
	if err == nil && r == nil {
		r = retryOnly("Child SA", "child", w.run, current)
	}
	return r, err
}

func (w *scheduledChildRekey) selectTarget(schedule *rekeySchedule) bool {
	// a replacement during the suite check must not inherit that check's authorization
	target := w.session.currentChildGeneration()
	child, _, _ := w.session.unlisted()
	if (schedule.forced || schedule.counted != target) && child == "" {
		return false
	}
	w.target = target
	return true
}

func (w *scheduledChildRekey) run() error {
	return w.session.rekeyChild(false, &w.target)
}

func (s *Session) settleScheduledChild(schedule *rekeySchedule, err error) error {
	if err == errScheduledChildReplaced && schedule.waiting && !s.closing.Load() && !s.childRekeying.Load() {
		return s.rearm(schedule)
	}
	return nil
}

func (s *Session) pollChildRekeySlot(schedule, running *rekeySchedule) {
	if schedule.waiting && running == nil && !s.closing.Load() && !s.childRekeying.Load() {
		schedule.waiting, schedule.due = false, true
	}
}

func (s *Session) childEstablishedAt() (time.Time, bool) {
	s.childMu.RLock()
	defer s.childMu.RUnlock()
	return s.childEstablished, s.child.LocalSPI != 0
}

func (s *Session) currentChildGeneration() uint64 {
	s.childMu.RLock()
	defer s.childMu.RUnlock()
	return s.childGeneration
}

func (s *Session) childWithGeneration() (ChildSA, uint64) {
	s.childMu.RLock()
	defer s.childMu.RUnlock()
	return s.child, s.childGeneration
}

func (s *Session) ikeEstablishedAt() (time.Time, bool) { return s.currentContext().established, true }

// an IKE SA past its lifetime is one this end is closing
func (s *Session) ikeExpired(ctx *ikeContext) bool {
	return s.timing.IKERekeyInterval > 0 && !time.Now().Before(ctx.established.Add(s.timing.IKERekeyInterval))
}

// temporaryStreak is a run of TEMPORARY_FAILURE refusals, with the IKE SA and the Child SA generation it began under
type temporaryStreak struct {
	on    *ikeContext
	child uint64
	since time.Time
}

func temporaryRefusal(err error) bool {
	rejected, ok := errors.AsType[*rejectedError](err)
	return ok && rejected.notify.Type == N_TEMPORARY_FAILURE
}

func (t *temporaryStreak) outlasted(on *ikeContext, child uint64, err error, now time.Time) bool {
	if !temporaryRefusal(err) {
		return false
	}
	// RFC 7296 section 2.25: "If a peer continues to receive TEMPORARY_FAILURE on the same IKE SA after several minutes, it SHOULD conclude that the state information is out of sync and close the IKE SA."
	if t.on != on || t.child != child {
		*t = temporaryStreak{on: on, child: child, since: now}
		return false
	}
	return !now.Before(t.since.Add(temporaryFailureSpan))
}

type rekeyScheduleResult struct {
	schedule *rekeySchedule
	err      error
}

func findType(payloads []RawPayload, t PayloadType) *RawPayload {
	for i := range payloads {
		if payloads[i].Type == t {
			return &payloads[i]
		}
	}
	return nil
}

func randomRekeyJitter(max time.Duration) (time.Duration, error) {
	if max == 0 {
		return 0, nil
	}
	limit := new(big.Int).Add(big.NewInt(int64(max)), big.NewInt(1))
	v, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return 0, err
	}
	return time.Duration(v.Int64()), nil
}

func (s *Session) drawRekeyJitter() (time.Duration, error) {
	jitter, err := s.rekeyJitterSource(s.timing.RekeyJitter)
	if err != nil {
		return 0, fmt.Errorf("ike: generate rekey jitter: %w", err)
	}
	if jitter < 0 || jitter > s.timing.RekeyJitter {
		return 0, fmt.Errorf("ike: invalid rekey jitter %s", jitter)
	}
	return jitter, nil
}

// a scheduled rekey counts from its SA's establishment, so the margin is the time it has before the SA's lifetime however late Run starts or settles the last one
func (s *Session) rekeyDue(interval time.Duration, established time.Time) (time.Time, error) {
	jitter, err := s.drawRekeyJitter()
	if err != nil {
		return time.Time{}, err
	}
	lead := interval - s.timing.RekeyMargin - jitter
	if lead <= 0 {
		return time.Time{}, fmt.Errorf("ike: nonpositive rekey delay")
	}
	return established.Add(lead), nil
}

// an SA not yet made counts from now
func (s *Session) scheduledDelay(r *rekeySchedule) (time.Duration, error) {
	from, ok := r.established()
	if !ok {
		from = time.Now()
	}
	due, err := s.rekeyDue(r.interval, from)
	if err != nil {
		return 0, err
	}
	return max(time.Until(due), 0), nil
}

// rekeyRetryDelay backs off exponentially and then spreads the result over the
// upper half of that window. The spread breaks a simultaneous rekey:
// both ends of a collision fail at the same instant and reset the same
// deterministic backoff, so an unjittered retry reproduces the phase
// difference that caused the collision and collides again, forever. RFC 7296
// section 2.8.1 asks for the jitter for that reason.
func (s *Session) rekeyRetryDelay(failures uint) time.Duration {
	delay := s.timing.RekeyRetryInitial
	for failures > 1 {
		if delay >= s.timing.RekeyRetryMax/2 {
			delay = s.timing.RekeyRetryMax
			break
		}
		delay *= 2
		failures--
	}
	// A retry that cannot draw randomness is still better run unjittered.
	jitter, err := s.rekeyJitterSource(delay / 2)
	if err != nil || jitter < 0 || jitter > delay/2 {
		return delay
	}
	return delay - jitter
}

// the SA is read before the delay its establishment gives, so one a rekey installs between the two reads is one the schedule finds replaced
func (s *Session) newRekeySchedule(name, sa string, interval time.Duration, run func() error, established func() (time.Time, bool), current func() any) (*rekeySchedule, error) {
	if interval <= 0 {
		return nil, nil
	}
	schedule := &rekeySchedule{name: name, sa: sa, interval: interval, run: run, established: established, current: current, counted: current()}
	delay, err := s.scheduledDelay(schedule)
	if err != nil {
		return nil, err
	}
	schedule.timer, schedule.deadline = time.NewTimer(delay), time.Now().Add(delay)
	return schedule, nil
}

// retryOnly is a schedule with no interval, which falls due only for a rekey the lists force or to retry a rekey that failed
// an SA with no interval has no lifetime
func retryOnly(name, sa string, run func() error, current func() any) *rekeySchedule {
	timer := time.NewTimer(0)
	timer.Stop()
	return &rekeySchedule{name: name, sa: sa, run: run, timer: timer, counted: current(),
		established: func() (time.Time, bool) { return time.Time{}, false }, current: current}
}

func (r *rekeySchedule) poll() {
	select {
	case <-r.timer.C:
		r.deadline = time.Time{}
		r.due = true
	default:
	}
}

func (r *rekeySchedule) reset(delay time.Duration) {
	r.timer.Reset(delay)
	r.deadline = time.Now().Add(delay)
	r.due, r.waiting = false, false
}

// a forced or retry deadline does not carry over to a replacement
func (s *Session) rearm(schedule *rekeySchedule) error {
	schedule.forced, schedule.failures, schedule.lastErr = false, 0, nil
	counted := schedule.current()
	if schedule.interval == 0 {
		schedule.timer.Stop()
		schedule.deadline = time.Time{}
		schedule.due, schedule.waiting = false, false
		schedule.counted = counted
		return nil
	}
	delay, err := s.scheduledDelay(schedule)
	if err != nil {
		return err
	}
	schedule.reset(delay)
	schedule.counted = counted
	return nil
}

func (s *Session) settleRekey(schedule *rekeySchedule, child uint64, err error) (time.Time, error) {
	if err == nil {
		slog.Info("ike rekey completed", "sa", schedule.name)
		return time.Time{}, s.rearm(schedule)
	}
	schedule.failures, schedule.lastErr = schedule.failures+1, err
	if s.temporary.outlasted(s.currentContext(), child, err, time.Now()) {
		return time.Time{}, &saEnding{reason: "temporary failure", err: fmt.Errorf("ike: the peer answered TEMPORARY_FAILURE for %s: %w", temporaryFailureSpan, err)}
	}
	failures := schedule.failures
	if schedule.sa == "child" {
		_, unsent := errors.AsType[childUnsentError](err)
		failures = s.childRetry.failed(!unsent)
	}
	delay := s.rekeyRetryDelay(failures)
	next := time.Now().Add(delay)
	schedule.reset(delay)
	slog.Warn("ike rekey failed, retrying", "sa", schedule.name, "err", err, "retry_in", delay)
	return next, nil
}

func (s *Session) settleChildRekeys(schedule *rekeySchedule, ended []childOutcome) (bool, error) {
	if s.closing.Load() {
		if len(ended) != 0 {
			s.childRetry.settled(len(ended), time.Time{})
		}
		return false, nil
	}
	generation := s.currentChildGeneration()
	changed := schedule.counted != generation || s.childRestored
	// a local replacement still owes the old SA's Delete while its worker holds the slot
	if changed && !s.childRestored && s.childRekeying.Load() {
		return false, nil
	}
	s.childRestored = false
	if changed {
		if err := s.rearm(schedule); err != nil {
			return false, err
		}
		generation = schedule.counted.(uint64)
	}
	var next time.Time
	for _, outcome := range ended {
		var until time.Time
		switch {
		case outcome.err == nil:
			slog.Info("ike rekey completed", "sa", schedule.name)
		case errors.Is(outcome.err, errChildReplaced):
			// a preflight abort cannot consume an already due attempt
			if schedule.waiting && schedule.deadline.IsZero() {
				schedule.due = true
			}
			continue
		case outcome.rekeyed != generation:
			// a stale failure extends only the session's admission wait
			_, unsent := errors.AsType[childUnsentError](outcome.err)
			until = time.Now().Add(s.rekeyRetryDelay(s.childRetry.failed(!unsent)))
		default:
			var err error
			until, err = s.settleRekey(schedule, generation, outcome.err)
			if err != nil {
				return false, err
			}
		}
		if until.After(next) {
			next = until
		}
	}
	if len(ended) != 0 {
		s.childRetry.settled(len(ended), next)
	}
	return changed || len(ended) != 0, nil
}

// wake is the earlier of deadline and the time the loop wakes for r, its timer's deadline or its SA's lifetime while that is ahead of now
func (r *rekeySchedule) wake(deadline, now time.Time) time.Time {
	if !r.deadline.IsZero() && r.deadline.Before(deadline) {
		deadline = r.deadline
	}
	if lifetime, ok := r.lifetimeEnd(); ok && now.Before(lifetime) && lifetime.Before(deadline) {
		deadline = lifetime
	}
	return deadline
}

func nextDueRekey(schedules []*rekeySchedule, running *rekeySchedule) *rekeySchedule {
	if running != nil {
		return nil
	}
	for _, schedule := range schedules {
		if schedule.due {
			schedule.due = false
			return schedule
		}
	}
	return nil
}

// Run is the sole post-handshake IKE receiver. It dispatches authenticated
// peer requests and correlated local responses while also driving DPD.
func (s *Session) Run(ctx context.Context) error { return s.run(ctx, nil) }

func (s *Session) run(ctx context.Context, ending error) (err error) {
	if ending != nil {
		s.keepReason(ending)
		s.startClosing()
	}
	var rekeys sync.WaitGroup
	defer func() {
		_ = s.mux.Close() // unblock pending exchanges before joining them
		rekeys.Wait()
		// a concurrent Close may mark the mux closed before its hook runs
		s.releaseIKESPIs()
	}()
	stop := context.AfterFunc(ctx, func() { _ = s.mux.Close() })
	defer stop()
	s.serveMu.Lock()
	preRunDelete := s.terminalDeleteClaimed.Load()
	if !preRunDelete {
		s.serving.Store(true)
	}
	s.serveMu.Unlock()
	if preRunDelete {
		return errTerminalDeleteClaimed
	}
	defer s.serving.Store(false)
	lastAuthenticated := time.Now()
	if s.timing.RekeyRetryInitial == 0 && s.timing.RekeyRetryMax == 0 {
		s.timing.RekeyRetryInitial = DefaultRetryFirst
		s.timing.RekeyRetryMax = DefaultRetryMax
	}
	var pending *pendingRequest
	var ender *pendingRequest
	// RFC 7296 section 2.8: "the Delete payload to delete itself MUST be the last request sent over the old IKE SA."
	deleted := false
	childWork := scheduledChildRekey{session: s}
	childSchedule, err := childWork.schedule()
	if err != nil {
		return err
	}
	defer childSchedule.timer.Stop()
	ikeCurrent := func() any { return s.currentContext() }
	ikeSchedule, err := s.newRekeySchedule("IKE SA", "ike", s.timing.IKERekeyInterval, s.RekeyIKE, s.ikeEstablishedAt, ikeCurrent)
	if err != nil {
		return err
	}
	// a disabled interval still runs the rekeys the lists force
	if ikeSchedule == nil {
		ikeSchedule = retryOnly("IKE SA", "ike", s.RekeyIKE, ikeCurrent)
	}
	defer ikeSchedule.timer.Stop()
	schedules := []*rekeySchedule{childSchedule, ikeSchedule}
	rekeyResult := make(chan rekeyScheduleResult, 1)
	var running *rekeySchedule
	startRekey := func(schedule *rekeySchedule) {
		running = schedule
		schedule.waiting = schedule == childSchedule
		slog.Info("ike scheduled rekey starting", "sa", schedule.name)
		rekeys.Go(func() { rekeyResult <- rekeyScheduleResult{schedule, schedule.run()} })
	}
	// replaced carries how the Delete of an IKE SA whose PRF the lists left out came out
	// the session ends with it
	replaced := make(chan error, 1)
	replacing := false
	// the IKE SA is gone once its Delete is sent, however the session then ends
	// a peer replacing it as well sends a Delete that crosses this end's and closes the session first
	defer func() {
		if replacing && !errors.Is(err, ErrPRFUnlisted) {
			err = fmt.Errorf("%w, and the session ended before its Delete was answered: %v", ErrPRFUnlisted, err)
		}
	}()
	end := func(schedule *rekeySchedule, reason string, err error, noDelete bool) {
		// as in tellClosed, a reason found once the mux has closed did not end the session, which ended for the reason that
		// closed it, so it records nothing and deletes nothing
		if s.mux.IsClosed() {
			return
		}
		ending = err
		s.keepReason(err)
		s.startClosing()
		message := "ike deleting the IKE SA"
		if noDelete {
			message = "ike closing the IKE SA without a Delete"
		} else if s.oldDeleteBlocked.Load() {
			message = "ike closing the IKE SA, candidate Delete unconfirmed"
		}
		slog.Warn(message, "sa", schedule.name, "reason", reason, "err", err)
		s.emit("ike.sa.closed", slog.String("sa", schedule.sa), slog.String("reason", reason), slog.String("err", err.Error()))
	}
	// RFC 7296 section 2.4: "In this case, an IKE endpoint SHOULD send a Delete payload indicating that it has closed the IKE SA unless the other endpoint is no longer responding."
	fail := func(schedule *rekeySchedule, err error) {
		if ending != nil {
			return
		}
		if ended, ok := errors.AsType[*saEnding](err); ok {
			end(schedule, ended.reason, err, ended.noDelete)
			return
		}
		end(schedule, "local failure", err, false)
	}
	resuiteDue := false
	startDueRekey := func() {
		if ending != nil || replacing || s.closing.Load() {
			return
		}
		for schedule := nextDueRekey(schedules, running); schedule != nil; schedule = nextDueRekey(schedules, running) {
			var start bool
			if schedule == childSchedule {
				start = childWork.selectTarget(schedule)
				if start {
					if opens, now := s.childRetry.opens(), time.Now(); now.Before(opens) {
						schedule.reset(opens.Sub(now))
						continue
					}
				}
			} else {
				_, ikeSA, _ := s.unlisted()
				start = (!schedule.forced && !schedule.replaced()) || ikeSA != ""
			}
			if start {
				startRekey(schedule)
				return
			}
			if err := s.rearm(schedule); err != nil {
				end(schedule, "local failure", err, false)
				return
			}
		}
	}
	// RFC 7296 section 2.8.1: "To reduce the probability of this happening, the timing of rekeying requests SHOULD be jittered (delayed by a random amount of time after the need for rekeying is noticed)."
	// two ends reloading the same lists at once would otherwise rekey the SA at once and refuse each other's rekey
	// a schedule backing off from a failed rekey retries on its timer with the lists in force then
	force := func(schedule *rekeySchedule, sa, suite string) error {
		if suite == "" || schedule == running || schedule.due || schedule.forced || schedule.failures > 0 {
			return nil
		}
		delay, err := s.drawRekeyJitter()
		if err != nil {
			return err
		}
		// a forced rekey starts no later than the rekey its schedule holds, which keeps the margin before the SA's lifetime
		if !schedule.deadline.IsZero() {
			delay = min(delay, max(time.Until(schedule.deadline), 0))
		}
		schedule.forced = true
		schedule.reset(delay)
		s.emit("ike.suite.unlisted", slog.String("sa", sa), slog.String("suite", suite), slog.String("action", "rekey"))
		return nil
	}
	resuite := func() (*rekeySchedule, error) {
		if ending != nil || replacing || s.closing.Load() {
			return nil, nil
		}
		child, ikeSA, prf := s.unlisted()
		if prf {
			// RFC 7296 section 1.4.1: "Deleting an IKE SA implicitly closes any remaining Child SAs negotiated under it."
			// no rekey changes the PRF
			// so the IKE SA goes and a new handshake under the lists in force replaces it
			replacing = true
			s.emit("ike.suite.unlisted", slog.String("sa", "ike"), slog.String("suite", ikeSA), slog.String("action", "replace"))
			rekeys.Go(func() { replaced <- s.DeleteIKE() })
			return nil, nil
		}
		if err := force(ikeSchedule, "ike", ikeSA); err != nil {
			return ikeSchedule, err
		}
		// RFC 7296 section 2.17: "KEYMAT = prf+(SK_d, Ni | Nr)"
		// a Child SA rekeys once the IKE SA it takes SK_d from holds listed transforms
		// or once that IKE SA's rekey failed
		if ikeSA == "" || ikeSchedule.failures > 0 {
			if err := force(childSchedule, "child", child); err != nil {
				return childSchedule, err
			}
		}
		return nil, nil
	}
	if _, err := resuite(); err != nil {
		return err
	}
	// RFC 7296 section 2.3: "An IKE endpoint MUST wait for a response to each of its messages before sending a subsequent message unless it has received a SET_WINDOW_SIZE Notify message from its peer informing it that the peer is prepared to maintain state for multiple outstanding messages in order to allow greater throughput."
	// section 1.4.1: "To delete an SA, an INFORMATIONAL exchange with one or more Delete payloads is sent listing the SPIs (as they would be expected in the headers of inbound packets) of the SAs to be deleted." and "Similar to ESP and AH SAs, IKE SAs are also deleted by sending an INFORMATIONAL exchange."
	// this end keeps one request outstanding whatever window the peer offers, so the Delete that closes an expired SA waits on the exchange outstanding at its lifetime
	// until then an expired IKE SA carries that exchange, its answers to the peer and its Delete, and starts nothing else
	expired := func() bool { return s.ikeExpired(s.currentContext()) }
	// while this end's rekey may run an additional key exchange, or waits for the peer's, the requests on the IKE SA are the rekey's alone
	// and a closing IKE SA keeps its window for its Delete
	livenessHeld := func() bool { return expired() || deleted || s.quiet.Load() || s.closing.Load() }
	// NoteTraffic only sets an edge and never wakes the loop, so lastAuthenticated is stale until a reader folds it
	foldTraffic := func() {
		if proof := s.trafficSeen.Swap(nil); proof != nil {
			lastAuthenticated = time.Now()
			s.noteActiveAt(proof.mono, proof.boot)
		}
	}
	livenessDue := func() time.Time {
		foldTraffic()
		if livenessHeld() {
			return time.Now().Add(s.dpdEvery)
		}
		return lastAuthenticated.Add(s.dpdEvery)
	}
	// an exchange its IKE SA carries past its lifetime has a silent peer's budget whatever traffic the peer keeps up
	peerAlive := func(request *pendingRequest) bool {
		foldTraffic()
		return time.Since(lastAuthenticated) < s.dpdEvery && !s.ikeExpired(request.context)
	}
	closeSignal := s.closingSignal()
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		if ender != nil && pending != ender {
			s.mux.Close()
			return s.endedBy
		}
		// the sweeps and the lifetime and retirement deadlines of a pass take this one reading, so a lifetime a sweep did not reach is one the wait below is offered
		// every other reading in the pass takes time.Now itself, where a stale reading would do no harm
		now := s.clock()
		if err := s.expireChild(now); err != nil {
			fail(childSchedule, err)
		}
		if err := s.expireRetiredChildren(now); err != nil {
			fail(childSchedule, err)
		}
		if child, ok := s.overdueRetiring(now); ok {
			rekeys.Go(func() { s.deleteOverdueChild(child) })
		}
		s.expireRetainedContexts(now)
		s.expireChain(now)
		fragmentsExpire, fragmentsHeld := s.expireFragments(now)
		// the slot holder publishes its outcome before releasing the slot
		s.pollChildRekeySlot(childSchedule, running)
		changed, err := s.settleChildRekeys(childSchedule, s.childRetry.unsettled())
		if err != nil {
			fail(childSchedule, err)
		}
		resuiteDue = resuiteDue || changed
		// a check the lists asked for runs here, taken here or by the wait below, which may take a datagram that came after it first
		// so a peer's Delete crossing this end's own finds the IKE SA's replacement under way, and the session ends for a new handshake
		select {
		case <-s.rechecks:
			resuiteDue = true
		default:
		}
		if resuiteDue {
			resuiteDue = false
			if schedule, err := resuite(); err != nil {
				fail(schedule, err)
			}
		}
		select {
		case result := <-rekeyResult:
			running = nil
			// once the candidate Delete went unanswered, even an earlier ending or a replacement must close without an old-SA Delete
			if ended, ok := errors.AsType[*saEnding](result.err); ok {
				earlier := ending != nil || replacing
				if !earlier {
					end(result.schedule, ended.reason, result.err, ended.noDelete)
				}
				if ended.noDelete {
					if earlier {
						slog.Warn("ike closing the IKE SA without a Delete", "sa", result.schedule.name, "reason", ended.reason, "err", result.err)
					}
					s.keepReason(result.err)
					s.mux.Close()
					return s.endedBy
				}
				continue
			}
			var settleErr error
			if result.schedule == childSchedule {
				settleErr = s.settleScheduledChild(childSchedule, result.err)
			} else if ending == nil {
				_, settleErr = s.settleRekey(result.schedule, s.currentChildGeneration(), result.err)
			}
			if settleErr != nil {
				fail(result.schedule, settleErr)
			}
			resuiteDue = true
			continue
		default:
		}
		for _, schedule := range schedules {
			schedule.poll()
			// RFC 7296 section 2.8: "If an SA has expired or is about to expire and rekeying attempts using the mechanisms described here fail, an implementation MUST close the IKE SA and any associated Child SAs and then MAY start new ones."
			// a rekey running at the lifetime may yet replace the SA, so its result decides, and with none running nothing can
			// a Child SA rekey started outside the schedule, as a proactive one is, counts as the scheduled one does
			rekeying := schedule == running || schedule == childSchedule && s.childRekeying.Load()
			spent := schedule == childSchedule && s.currentChildSpent()
			if ending == nil && !rekeying && (spent || schedule.outlived(now)) {
				reason, err := "lifetime", fmt.Errorf("ike: the %s reached its lifetime of %s before a rekey replaced it", schedule.name, schedule.interval)
				if spent {
					reason, err = "sequence space", errors.New("ike: the Child SA ran out of sequence numbers before a rekey replaced it")
				}
				if schedule.lastErr != nil {
					err = fmt.Errorf("%w: %w", err, schedule.lastErr)
				}
				end(schedule, reason, err, false)
			}
		}
		startDueRekey()
		// a session ending once a caller's Delete of the IKE SA has gone out sends no Delete of its own, and the replacement's ends the session through replaced
		// it follows every check that can start the ending in the same pass, a lifetime among them, so an ending started there sends none either
		if ending != nil && deleted && pending == nil && !replacing {
			s.mux.Close()
			return s.endedBy
		}
		// the replacement's Delete ends the IKE SA in place of this one
		if ending != nil && running == nil && pending == nil && ender == nil && !replacing {
			if s.oldDeleteBlocked.Load() {
				s.mux.Close()
				return s.endedBy
			}
			last := &localRequest{exchange: INFORMATIONAL, inner: deleteIKEPayloads(), result: make(chan requestResult, 1), teardown: true}
			// a caller that claimed the Delete may have queued it behind the exchange outstanding as the ending began, and it goes as the last request in place of Run's
			if !s.terminalDeleteClaimed.CompareAndSwap(false, true) {
				if last = s.queuedDelete(); last == nil {
					s.mux.Close()
					return s.endedBy
				}
			}
			started, err := s.startRequest(last)
			if err != nil {
				last.result <- requestResult{err: err}
				s.mux.Close()
				return fmt.Errorf("%w, and its Delete could not be sent: %v", s.endedBy, err)
			}
			deleted = true
			pending, ender, closeSignal = started, started, nil
		}
		if pending == nil {
			select {
			case req := <-s.requests:
				var err error
				deletes := deletesIKE(req.inner)
				// the close's own send is for the request outstanding as the close began, so a request taken once it began drops the signal
				closingSeen := s.closing.Load()
				if closingSeen {
					closeSignal = nil
				}
				switch {
				case deletes && s.oldDeleteBlocked.Load() && (req.context == nil || req.context == s.currentContext()):
					err = errOldDeleteBlocked
				case deleted:
					err = errors.New("ike: the IKE SA's Delete was sent")
				// an expired IKE SA still carries its Delete, which while replacing is the replacement's
				case expired() && !deletes:
					err = errors.New("ike: the IKE SA is past its lifetime")
				// a closing IKE SA takes no request but a Delete of an IKE SA, so a rekey holding requestMu gives it up at its next request
				// unless that request is its Delete of the IKE SA it replaced or of a redundant one, which still goes, section 2.8 making it that SA's last request
				case closingSeen && !deletes:
					err = errors.New("ike: the IKE SA is closing")
				default:
					pending, err = s.startRequest(req)
					deleted = err == nil && deletes && pending.context == s.currentContext()
				}
				if err != nil {
					if req.exchange == CREATE_CHILD_SA {
						err = childUnsentError{err}
					}
					req.result <- requestResult{err: err}
					if errors.Is(err, errMessageIDExhausted) {
						s.mux.Close()
						if s.endedBy != nil {
							return s.endedBy
						}
						return err
					}
				}
			default:
			}
		}

		deadline := livenessDue()
		if pending != nil {
			deadline = pending.deadline
		}
		for _, schedule := range schedules {
			deadline = schedule.wake(deadline, now)
		}
		// the sweeps at the top of the loop run only when the loop wakes, so it waits for their deadlines too
		if retire, ok := s.nextRetirement(now); ok && retire.Before(deadline) {
			deadline = retire
		}
		if expiry, ok := s.nextRetainedExpiry(); ok && expiry.Before(deadline) {
			deadline = expiry
		}
		if expiry, ok := s.nextChainExpiry(); ok && expiry.Before(deadline) {
			deadline = expiry
		}
		if fragmentsHeld && fragmentsExpire.Before(deadline) {
			deadline = fragmentsExpire
		}

		// ESP does not wake the select, so no wait outlasts one interval and the readers take its edge in within one
		timer.Reset(min(max(time.Until(deadline), 0), s.dpdEvery))
		// a nil channel takes no local request while an exchange is outstanding, the window of one above
		var requests <-chan *localRequest
		if pending == nil {
			requests = s.requests
		}
		// the window of one keeps the IKE SA's Delete behind the request outstanding as the close begins, so that request's next send goes at once and its answer frees the window within a round trip of the close
		// a request whose sends are spent keeps its last wait
		var closeNow <-chan struct{}
		if pending != nil && !pendingRetransmitsExhausted(pending, peerAlive(pending)) {
			closeNow = closeSignal
		}
		select {
		case datagram := <-s.mux.IKE():
			if s.dispatch(datagram.Raw, datagram.Endpoint, &pending) {
				lastAuthenticated = time.Now()
				// an authenticated exchange proves the peer alive as ESP does, and on a link that carries nothing else it is the only proof
				s.noteActive()
			}
			if s.answeredInvalidSyntax {
				if s.endedBy != nil {
					return s.endedBy
				}
				return errAnsweredInvalidSyntax
			}
			continue
		case <-s.mux.Done():
			err := s.mux.Err()
			if s.endedBy != nil {
				err = s.endedBy
			}
			if pending != nil {
				pending.result <- requestResult{err: err}
			}
			return err
		// the top of the loop takes these two, and the cases wake it for them
		// putting a value back never blocks, since each channel holds one element, this loop is its one reader and its one producer has no other value in flight
		case result := <-rekeyResult:
			rekeyResult <- result
			continue
		case req := <-requests:
			s.requests <- req
			continue
		// a Child SA rekey that ended is settled at the top of the loop, where the close rule also reads whether one still runs and a scheduled rekey waiting for the slot falls due
		case <-s.childRekeyEnded:
			continue
		case <-s.childSpent:
			continue
		case <-closeNow:
			closeSignal = nil
			s.sendPending(pending)
			continue
		case err := <-s.childFailed:
			fail(childSchedule, err)
			continue
		case <-s.probes:
			// a quiet session's rekey or the peer's chain it waits on proves the path, and a liveness check beside them is a request the peer may destroy the IKE SA for
			if pending == nil && livenessHeld() {
				continue
			}
			probed, err := s.probe(pending)
			if err != nil {
				s.mux.Close()
				if s.endedBy != nil {
					return s.endedBy
				}
				return err
			}
			pending = probed
			continue
		// a report is held as a liveness check is, and dropped with a request outstanding, since the session keeps one request of its own outstanding at a time
		// it is dropped too for an SPI a Child SA took or let go of since the hub handed it on
		// the hub hands the session another on ESP after its interval
		case spi := <-s.mux.InvalidSPI():
			if pending != nil || livenessHeld() || s.mux.KnowsSPI(spi) {
				continue
			}
			reported, err := s.startLiveness(invalidSPINotify(spi))
			if err != nil {
				s.mux.Close()
				if s.endedBy != nil {
					return s.endedBy
				}
				return err
			}
			s.invalidSPIReports.Add(1)
			s.emit("ike.notify.invalid_spi", slog.String("spi", fmt.Sprintf("%08x", spi)))
			pending = reported
			continue
		case <-s.rechecks:
			resuiteDue = true
			continue
		// RFC 7296 section 2.4: "An endpoint MUST conclude that the other endpoint has failed only when repeated attempts to contact it have gone unanswered for a timeout period or when a cryptographically protected INITIAL_CONTACT notification is received on a different IKE SA to the same authenticated identity."
		// the IKE SA ends with its Child SAs and sends no Delete, its end recorded as initial contact
		case <-s.contacted:
			s.tellClosed("initial contact", errInitialContact)
			s.closeFor(errInitialContact)
			continue
		case err := <-replaced:
			if err != nil {
				return fmt.Errorf("%w, and its Delete failed: %v", ErrPRFUnlisted, err)
			}
			return fmt.Errorf("%w, so the session deleted the IKE SA for a new handshake", ErrPRFUnlisted)
		case <-timer.C:
		}
		// an exchange whose IKE SA has gone is never answered, and while it is pending no later local request starts
		if pending != nil && s.contextRetired(pending.context) {
			pending.result <- requestResult{err: fmt.Errorf("ike: the IKE SA carrying this exchange was replaced")}
			pending = nil
			continue
		}
		if pending != nil && !time.Now().Before(pending.deadline) {
			// RFC 7296 section 2.1: "the initiator MUST retransmit a request until it either receives a corresponding response or deems the IKE SA to have failed."
			if pendingRetransmitsExhausted(pending, peerAlive(pending)) {
				// section 2.1 goes on: "In the latter case, the initiator discards all state associated with the IKE SA and any Child SAs that were negotiated using that IKE SA."
				// section 2.8: "An IKE SA so created inherits all of the original IKE SA's Child SAs", so a retained IKE SA holds none and is deemed failed alone
				if deletesIKE(pending.inner) && s.keepReplaced(pending.context) {
					pending.result <- requestResult{err: errReplacedKept}
					pending = nil
					continue
				}
				if s.retire(pending.context, retiredUnanswered, "") {
					pending.result <- requestResult{err: fmt.Errorf("ike: IKE SA %d deemed failed after %d unanswered attempts", pending.context.spiI, pending.sent)}
					pending = nil
					continue
				}
				s.mux.Close()
				if s.endedBy != nil {
					return s.endedBy
				}
				return fmt.Errorf("ike: peer unresponsive after %d attempts", pending.sent)
			}
			// RFC 7296 section 2.1: "A retransmission from the initiator MUST be bitwise identical to the original request."
			// RFC 7383 section 2.5.2: "it MUST start from larger values and refragment the original message"
			// RFC 7296 section 2.4: "an endpoint MUST NOT conclude that the other endpoint has failed based on any routing information (e.g., ICMP messages)"
			// so a send that fails locally ends nothing and only the attempt count above does
			s.sendPending(pending)
			continue
		}
		// RFC 7296 section 2.4 asks for a check only "if no cryptographically protected messages have been received"
		if pending == nil && !time.Now().Before(livenessDue()) {
			started, err := s.startLiveness()
			if err != nil {
				s.mux.Close()
				return err
			}
			pending = started
		}
		continue
	}
}

// startLiveness sends the INFORMATIONAL request of RFC 7296 section 2.4, empty or carrying inner
// section 2.4: "Receipt of a fresh cryptographically protected message on an IKE SA or any of its Child SAs ensures liveness of the IKE SA and all of its Child SAs."
// so a request carrying a notify is a liveness check as well, and its answer is read as one
func (s *Session) startLiveness(inner ...RawPayload) (*pendingRequest, error) {
	pending, err := s.startRequest(&localRequest{exchange: INFORMATIONAL, inner: inner, result: make(chan requestResult, 1), dpd: true})
	if err != nil {
		return nil, fmt.Errorf("ike: start a liveness check: %w", err)
	}
	return pending, nil
}

// Probe asks Run to prove the path to the peer now, and never blocks
// probes Run has not acted on yet count as one
func (s *Session) Probe() {
	select {
	case s.probes <- struct{}{}:
	default:
	}
}

// probe starts a liveness check, or sends the outstanding request again now
// a resend that cut the request again counts as the retransmission that starts its backoff over, and any other leaves the request's attempts and backoff to their schedule, so a probe that cuts nothing can neither end an exchange early nor keep it alive
// no probe counts toward stepDownSends, and one after the backoff's stepDownSends sends under the request's cut steps it down to its family's floor
func (s *Session) probe(pending *pendingRequest) (*pendingRequest, error) {
	if pending == nil {
		started, err := s.startLiveness()
		if err != nil {
			return nil, err
		}
		s.emit("ike.probe", slog.String("action", "liveness check"), slog.Uint64("message_id", uint64(started.msgID)))
		return started, nil
	}
	pending.lastSent = time.Now()
	again, err := s.resend(&pending.transmission, 0, s.mux.SendIKE)
	if again {
		s.counted(pending, true)
	}
	s.noteSend(err)
	s.emit("ike.probe", slog.String("action", "retransmission"), slog.Uint64("message_id", uint64(pending.msgID)))
	return pending, nil
}

// request starts a serialized local exchange through Run.
func (s *Session) request(exchange ExchangeType, inner []RawPayload) ([]RawPayload, error) {
	s.requestMu.Lock()
	defer s.requestMu.Unlock()
	return s.requestLocked(exchange, inner)
}

// requestLocked sends a local request while requestMu is held.
func (s *Session) requestLocked(exchange ExchangeType, inner []RawPayload) ([]RawPayload, error) {
	return s.requestOnLocked(s.currentContext(), exchange, inner)
}

func (s *Session) requestOnLocked(context *ikeContext, exchange ExchangeType, inner []RawPayload) ([]RawPayload, error) {
	result := s.awaitLocked(&localRequest{exchange: exchange, inner: inner, context: context, result: make(chan requestResult, 1)})
	return result.inner, result.err
}

// awaitLocked hands req to Run and waits for its answer while requestMu is held
func (s *Session) awaitLocked(req *localRequest) requestResult {
	select {
	case s.requests <- req:
	case <-s.mux.Done():
		err := fmt.Errorf("ike: session closed")
		if req.exchange == CREATE_CHILD_SA {
			err = childUnsentError{err}
		}
		return requestResult{err: err}
	}
	select {
	case result := <-req.result:
		return result
	case <-s.mux.Done():
		// Run may have supplied a specific failure immediately before closing.
		select {
		case result := <-req.result:
			return result
		default:
		}
		return requestResult{err: fmt.Errorf("ike: session closed")}
	}
}

func (s *Session) startRequest(req *localRequest) (*pendingRequest, error) {
	s.stateMu.RLock()
	context := req.context
	if context == nil {
		context = s.current
	}
	retired := context != s.current
	s.stateMu.RUnlock()
	// a peer rekey may replace the context after a local caller queued work, and an SA the peer is deleting takes no new negotiation
	if req.exchange == CREATE_CHILD_SA && retired {
		return nil, fmt.Errorf("ike: IKE SA changed before Child SA exchange started")
	}
	context.localMIDMu.Lock()
	defer context.localMIDMu.Unlock()
	// the last 32-bit value stays unused so the next local ID never wraps
	// RFC 7296 section 2.2: "In the unlikely event that Message IDs grow too large to fit in 32 bits, the IKE SA MUST be closed or rekeyed."
	if context.nextLocalMID == maxMessageID {
		return nil, errMessageIDExhausted
	}
	msgID := context.nextLocalMID
	flags := uint8(0)
	if !context.responder {
		flags = FlagInitiator
	}
	hdr := Header{SPIInitiator: context.spiI, SPIResponder: context.spiR, ExchangeType: req.exchange, Flags: flags, MessageID: msgID}
	sent, err := s.sealRequest(context, hdr, req.inner)
	if err != nil {
		return nil, err
	}
	// the request owns its Message ID even when this send fails, which spends an attempt as an unanswered one does
	pending := &pendingRequest{localRequest: *req, transmission: *sent, context: context, msgID: msgID}
	context.nextLocalMID++
	s.sendPending(pending)
	return pending, nil
}

// sendPending counts one attempt against the budget whether or not it goes out
func (s *Session) sendPending(pending *pendingRequest) {
	pending.lastSent = time.Now()
	again, err := s.retransmit(&pending.transmission, s.mux.SendIKE)
	s.counted(pending, again)
	s.noteSend(err)
}

// counted takes one send of pending into its budget, again telling whether the send cut the request again
// RFC 7383 section 2.5.2: "When starting a new probe, the node MUST reset its retransmission timers so that if it employs exponential back-off the timers will start over."
func (s *Session) counted(pending *pendingRequest, again bool) {
	if again {
		pending.attempts = 0
	}
	pending.sent++
	pending.attempts = min(pending.attempts+1, maxRetransmits)
	pending.deadline = time.Now().Add(retransmitDelay(s.retransmitAfter, pending.attempts))
}

// noteSend warns at the first failed send of an outage and records when the outage starts and ends
func (s *Session) noteSend(err error) {
	if err == nil {
		if s.sendFailures > 0 {
			slog.Info("ike can send to the peer again", "peer", s.mux.Endpoint(), "failed", s.sendFailures)
			s.emit("ike.send.recovered", slog.Int("failed", s.sendFailures))
			s.sendFailures = 0
		}
		return
	}
	s.sendFailures++
	if s.sendFailures > 1 {
		slog.Debug("ike send failed again", "peer", s.mux.Endpoint(), "err", err, "failed", s.sendFailures)
		return
	}
	slog.Warn("ike cannot send to the peer", "peer", s.mux.Endpoint(), "err", err,
		"detail", "the session holds until a request's retransmission budget runs out")
	s.emit("ike.send.failed", slog.String("err", err.Error()))
}

func pendingRetransmitsExhausted(pending *pendingRequest, peerAlive bool) bool {
	// RFC 7296 section 2.1: "If the responder receives a retransmitted request for which it has already forgotten the response, it MUST ignore the request"
	// a peer that took a Delete of an IKE SA has deleted the SA and answers no resend, so every such Delete has the teardown's budget
	if deletesIKE(pending.inner) {
		return pending.sent >= teardownRetransmits
	}
	// a split again starts the backoff over, and the sends of a busy peer's exchange bound one all the same
	if pending.attempts < maxRetransmits {
		return pending.sent >= maxRetransmitsWhileBusy
	}
	if pending.dpd || !peerAlive {
		return true
	}
	// a peer that keeps authenticated traffic flowing gets more room, bounded since this exchange holds the one outstanding request and a peer answering ESP alone would hold it forever
	// RFC 7296 section 2.1: "IKE is a reliable protocol: the initiator MUST retransmit a request until it either receives a corresponding response or deems the IKE SA to have failed."
	return pending.sent >= maxRetransmitsWhileBusy
}

func retransmitDelay(first time.Duration, attempt int) time.Duration {
	if attempt <= 1 {
		return first
	}
	return first << min(attempt-1, maxRetransmits-1)
}

// dispatch reports whether raw is a fresh authenticated message on an IKE SA other than one keepReplaced kept, which Run takes as the peer alive
// an authenticated repeat may draw the kept response but neither refreshes dead peer detection nor moves the endpoint, and neither does any message on a kept IKE SA, which the session no longer runs on
// a request on a kept IKE SA that dispatch fails ends that SA alone and never the session, while a Child SA a Delete on it names that the dataplane refuses to close fails the session as one named on the current IKE SA does
// a request on a replaced IKE SA that a record held, past retainedContextDeadline from that SA's retention, is taken by requestPastRetention, and neither it nor a repeat on that SA moves the endpoint or counts as the peer alive
func (s *Session) dispatch(raw []byte, source transport.Endpoint, pending **pendingRequest) bool {
	// a peer's rekey placed here displaces a retained IKE SA under stateMu, whose end is told once the lock is released
	defer s.tellRetired()
	hdr, err := decodeHeader(raw)
	if err != nil || higherVersion(s.mux.SendIKETo, hdr, source) {
		return false
	}
	if hdr.MajorVersion != 2 || hdr.Length != uint32(len(raw)) {
		return false
	}
	ctx := s.contextForHeader(hdr)
	if ctx == nil {
		return false
	}
	kept := s.keptContext(ctx)
	var matching *pendingRequest
	if hdr.IsResponse() {
		matching = *pending
		if hdr.IsInitiator() != ctx.responder || matching == nil || matching.context != ctx ||
			hdr.MessageID != matching.msgID || hdr.ExchangeType != matching.exchange {
			return false
		}
	} else if hdr.IsInitiator() != ctx.responder {
		return false
	}
	outer, err := DecodeMessage(raw)
	if err != nil {
		return false
	}
	queue := &ctx.responseFragments
	var nextPeerMID uint32
	if matching == nil {
		s.stateMu.RLock()
		nextPeerMID = ctx.nextPeerMID
		lastPeerResponseID := ctx.lastPeerResponseID
		s.stateMu.RUnlock()
		if hdr.MessageID != nextPeerMID {
			if nextPeerMID == 0 || hdr.MessageID != nextPeerMID-1 || lastPeerResponseID != hdr.MessageID {
				return false
			}
			// past its retention a replaced IKE SA answers the repeat of the rekey its record keeps the answer to, or of the IKE_FOLLOWUP_KE it answered STATE_NOT_FOUND there, and no other
			past := s.pastRetention(ctx)
			if past && !s.servesRepeat(ctx, hdr.MessageID) {
				dropPastRetention(ctx, hdr.MessageID, "a repeat its record does not serve")
				return false
			}
			// a replay can come from any address, so this send says nothing about the path to the peer
			sent, err := s.repeatAnswer(ctx, raw, outer, source)
			if err != nil {
				s.fragmentLimit(ctx, hdr.MessageID, err)
				return !kept && !past
			}
			if sent {
				s.repeatAnswered(ctx, hdr.MessageID)
			}
			return false
		}
		queue = &ctx.requestFragments
	}
	message, err := s.open(ctx, queue, raw, outer)
	if err != nil {
		s.fragmentLimit(ctx, hdr.MessageID, err)
		return !kept && !s.pastRetention(ctx)
	}
	if message == nil {
		return false
	}
	// a request in fragments is read in the window of its last fragment's arrival, which is now
	if matching == nil && s.pastRetention(ctx) {
		s.requestPastRetention(ctx, hdr, outer, message, nextPeerMID, source)
		return false
	}
	outer, innerFirst, plaintext := message.outer, message.innerFirst, message.plaintext
	// RFC 7296 section 2.2: "In the unlikely event that Message IDs grow too large to fit in 32 bits, the IKE SA MUST be closed or rekeyed."
	// a request at the last Message ID leaves no next one to expect, so the IKE SA closes rather than take it
	if matching == nil && nextPeerMID == maxMessageID {
		if kept {
			s.endKept(ctx, errMessageIDExhausted, failedMessageID)
			return false
		}
		s.closeFor(errMessageIDExhausted)
		return true
	}
	if matching == nil {
		s.confirm(ctx)
	}
	// RFC 7296 section 2.23: "SHOULD send all packets (including retransmission packets) to the IP address and port in the validated packet, and SHOULD store this as the new address and port combination for the SA"
	// and: "dynamic address update should only be done in response to a new packet"
	// and: "otherwise, an attacker can revert the addresses with old replayed packets."
	// a request is new at the Message ID the window expects, and an answer is new because it matched the one request outstanding, which the match consumes
	packet := "request"
	if matching != nil {
		packet = "response"
	}
	if !kept && s.mux.AdoptEndpoint(source) {
		s.emit("ike.endpoint.moved", slog.String("endpoint", source.String()), slog.String("packet", packet))
	}
	inner, err := decodeMessagePlaintext(innerFirst, plaintext)
	if err != nil {
		// section 2.21.3's "the IKE SA is deleted" names the IKE SA the message came on, so a retained one ends alone, as when the peer answers INVALID_SYNTAX on it
		// an answer's SA goes before its request ends, since the rekey waiting on that request releases the SA once it ends, and the SA would then not read as retained here
		lives := s.retire(ctx, retiredFailed, failedSyntax)
		if matching != nil {
			matching.result <- requestResult{err: fmt.Errorf("ike: malformed authenticated response: %w", err)}
			*pending = nil
		} else if response, _ := s.refuseRequest(ctx, hdr.MessageID, hdr.ExchangeType, err); response != nil {
			s.answer(response, message.form, source)
		}
		if lives {
			return !kept
		}
		// RFC 7296 section 2.21.3: "If a peer parsing a request notices that it is badly formatted (after it has passed the message authentication code checks and window checks) and it returns an INVALID_SYNTAX notification, then this error notification is considered fatal in both peers, meaning that the IKE SA is deleted without needing an explicit Delete payload."
		// section 2.21.3 on a response with errors: "Because sending such error messages as an INFORMATIONAL exchange might lead to further errors that could cause loops, such errors SHOULD NOT be sent."
		// and: "If errors are seen that indicate that the peers do not have the same state, it might be good to delete the IKE SA to clean up state and start over."
		s.closeFor(fmt.Errorf("ike: the peer's message at Message ID %d does not decode: %w", hdr.MessageID, err))
		return true
	}
	if matching != nil {
		if unsupported, found := firstUnsupportedCritical(outer.Payloads, inner); found {
			matching.result <- requestResult{err: fmt.Errorf("ike: response marks unsupported payload type %d critical", unsupported)}
			*pending = nil
			return true
		}
		if _, found := findNotify(inner, N_INVALID_SYNTAX); found {
			*pending = nil
			s.endAtInvalidSyntax(ctx, matching, inner)
			return true
		}
		// RFC 7296 section 2.4: "Receipt of a fresh cryptographically protected message on an IKE SA or any of its Child SAs ensures liveness of the IKE SA and all of its Child SAs."
		// so a liveness check refused with any other error proves the peer is there and changes nothing, and the IKE SA a refused Delete ends is gone here all the same
		// nothing reads the answers to these two requests of Run's own, so a refusal is told here
		if matching.dpd || matching.teardown {
			if refused := refusal("INFORMATIONAL", inner); refused != nil && matching.dpd {
				slog.Warn("ike the peer refused a liveness check", "err", refused)
			} else if refused != nil {
				slog.Warn("ike the peer refused the Delete that ends the IKE SA", "err", refused)
			}
		}
		matching.result <- requestResult{inner: inner, late: !matching.lateFrom.IsZero() && !matching.lastSent.Before(matching.lateFrom)}
		*pending = nil
		return true
	}
	response, err := s.handleRequest(ctx, hdr, outer.Payloads, inner)
	if err != nil {
		if response != nil {
			s.answer(response, message.form, source)
		}
		if _, refused := errors.AsType[invalidSyntaxSent](err); refused && s.retire(ctx, retiredFailed, failedSyntax) {
			return !kept
		}
		if kept {
			s.endKept(ctx, err, failedRequest)
			return false
		}
		s.closeFor(err)
		return true
	}
	sent, err := s.keepAnswer(ctx, hdr.MessageID, response, message)
	if err != nil {
		err = fmt.Errorf("ike: keep the answer at Message ID %d: %w", hdr.MessageID, err)
		if kept {
			s.endKept(ctx, err, failedAnswer)
			return false
		}
		s.closeFor(err)
		return true
	}
	s.answeredOn(ctx)
	// a failed reply keeps the session, since the peer retransmits and is answered from the reply kept above
	// a kept IKE SA's reply goes to the request's source, which need not be the endpoint the record of sends is about, so it neither ends an outage of sends there nor starts one
	err = s.sendTo(sent.datagrams, source)
	if !kept {
		s.noteSend(err)
	}
	return !kept
}

// endKept warns that the kept IKE SA ctx ends for err, a request on it that failed, and removes ctx through retire where the session still holds it, ending nothing else, so the session runs on over its current IKE SA
// dispatch calls it in place of closing the session for a request on a kept IKE SA at the last Message ID, one whose handling fails other than by an INVALID_SYNTAX refusal on an SA the session still holds, and one whose answer it cannot keep
// failure is the kind ike.sa.retired gives the end
func (s *Session) endKept(ctx *ikeContext, err error, failure string) {
	slog.Warn("ike dropping a replaced IKE SA kept after this end's unanswered Delete, since a request on it failed", "spi", ctx.spiI, "err", err)
	s.retire(ctx, retiredFailed, failure)
}

// fragmentLimit ends ctx's IKE SA, alone where it is not the current one, once the peer's fragments of one message at mid passed reassemblyLimit
// RFC 7383 section 5: "If the peer sends so many fragments that the above condition is not met, the receiver can consider this situation to be either an attack or a broken sender implementation. In either case, the receiver SHOULD drop the connection and discard all the received fragments."
func (s *Session) fragmentLimit(ctx *ikeContext, mid uint32, err error) {
	slog.Warn("ike the peer's fragments of one message passed the reassembly limit, which ends the IKE SA", "message_id", mid, "limit", reassemblyLimit)
	if s.retire(ctx, retiredFailed, failedFragments) {
		return
	}
	s.tellClosed("fragment limit", err)
	s.closeFor(err)
}

// tellClosed records that the IKE SA ends without a Delete, for reason and err
// an IKE SA this end is closing has its end told already, and one whose mux has closed ends for the reason that closed it
func (s *Session) tellClosed(reason string, err error) {
	if !s.closing.Load() && !s.mux.IsClosed() {
		s.emit("ike.sa.closed", slog.String("sa", "ike"), slog.String("reason", reason), slog.String("err", err.Error()))
	}
}

// closeFor closes the mux for err, which Run returns unless an earlier reason is kept
// a message Run's goroutine takes once the mux has closed says nothing of why the session ended
func (s *Session) closeFor(err error) {
	if !s.mux.IsClosed() {
		s.keepReason(err)
	}
	s.mux.Close()
}

// keepReason keeps err as why the session ended where no earlier reason is kept
func (s *Session) keepReason(err error) {
	if s.endedBy == nil {
		s.endedBy = err
	}
}

func (s *Session) contextForHeader(hdr *Header) *ikeContext {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	if hdr.SPIInitiator == s.current.spiI && hdr.SPIResponder == s.current.spiR {
		return s.current
	}
	// past its lifetime a retained IKE SA answers no request, and takes only the answer to this end's own Delete on it
	for _, retained := range []*ikeContext{s.old, s.collision} {
		if retained != nil && hdr.SPIInitiator == retained.spiI && hdr.SPIResponder == retained.spiR && (hdr.IsResponse() || !s.ikeExpired(retained)) {
			return retained
		}
	}
	return nil
}

// keptContext reports whether ctx is a replaced IKE SA keepReplaced kept
func (s *Session) keptContext(ctx *ikeContext) bool {
	s.stateMu.RLock()
	defer s.stateMu.RUnlock()
	return ctx.kept
}

func (s *Session) handleRequest(ctx *ikeContext, hdr *Header, cleartext, inner []RawPayload) (*outbound, error) {
	if response, rejected, err := s.rejectUnsupportedCritical(ctx, hdr, cleartext, inner); rejected {
		return response, err
	}
	if hdr.ExchangeType == INFORMATIONAL {
		// RFC 7296 section 2.21.2: "In an IKE_AUTH exchange, or in the INFORMATIONAL exchange immediately following it (in case an error happened when processing a response to IKE_AUTH), the UNSUPPORTED_CRITICAL_PAYLOAD, INVALID_SYNTAX, and AUTHENTICATION_FAILED notifications are the only ones to cause the IKE SA to be deleted or not created, without a Delete payload."
		if ctx.answeredAuth && hdr.MessageID == ctx.authMID+1 {
			if notify, ok := authFailure(inner); ok {
				response, err := s.response(ctx, hdr.MessageID, INFORMATIONAL, nil)
				if err != nil {
					return nil, err
				}
				return response, fmt.Errorf("ike: peer ended the IKE SA with notify type %d", notify)
			}
		}
		logInvalidSPIs(inner)
		// RFC 7296 section 1.4.1: "To delete an SA, an INFORMATIONAL exchange with one or more Delete payloads is sent listing the SPIs (as they would be expected in the headers of inbound packets) of the SAs to be deleted."
		// the ESP SPIs of every Delete payload of the message are one set: a replaced SA and its replacement close together wherever each is named
		var remoteSPIs []uint32
		for _, p := range inner {
			if p.Type != PayloadD {
				continue
			}
			d, err := DecodeDelete(p.Body)
			if err != nil {
				return s.refuseRequest(ctx, hdr.MessageID, INFORMATIONAL, err)
			}
			if d.Protocol == ProtoIKE {
				response, err := s.response(ctx, hdr.MessageID, INFORMATIONAL, nil)
				if err != nil {
					return nil, err
				}
				if s.peerDeletedIKE(ctx) {
					return response, nil
				}
				return response, errPeerDeletedIKE
			}
			if d.Protocol != ProtoESP {
				continue
			}
			for _, spi := range d.SPIs {
				remoteSPIs = append(remoteSPIs, binary.BigEndian.Uint32(spi))
			}
		}
		// a message that deletes no Child SA, a liveness check among them, is answered without the Child SA lock an install holds across its dataplane callback
		if len(remoteSPIs) == 0 {
			return s.response(ctx, hdr.MessageID, INFORMATIONAL, nil)
		}
		// RFC 7296 section 1.4.1: "Deleting an IKE SA implicitly closes any remaining Child SAs negotiated under it."
		// a Child SA the dataplane refuses to close is left out of the answer, and the IKE SA's Delete that follows it closes every Child SA
		localSPIs, err := s.deleteChildren(remoteSPIs)
		if err != nil {
			s.ChildFailed(fmt.Errorf("ike: close a Child SA the peer deleted: %w", err))
		}
		var responseSPIs [][]byte
		for _, localSPI := range localSPIs {
			spi := make([]byte, 4)
			binary.BigEndian.PutUint32(spi, localSPI)
			responseSPIs = append(responseSPIs, spi)
		}
		var responsePayloads []RawPayload
		if len(responseSPIs) > 0 {
			responsePayloads = []RawPayload{{Type: PayloadD, Body: EncodeDelete(Delete{Protocol: ProtoESP, SPIs: responseSPIs})}}
		}
		return s.response(ctx, hdr.MessageID, INFORMATIONAL, responsePayloads)
	}
	if hdr.ExchangeType == CREATE_CHILD_SA {
		if sa := findType(inner, PayloadSA); sa != nil {
			props, err := DecodeSA(sa.Body)
			if err == nil && len(props) > 0 && props[0].Protocol == ProtoIKE {
				return s.handleIKERekey(ctx, hdr.MessageID, inner)
			}
		}
		return s.handleChildRekey(ctx, hdr.MessageID, inner)
	}
	if hdr.ExchangeType == IKE_FOLLOWUP_KE {
		return s.handleFollowup(ctx, hdr.MessageID, inner)
	}
	return s.refuseRequest(ctx, hdr.MessageID, hdr.ExchangeType, fmt.Errorf("ike: unsupported exchange type %d", hdr.ExchangeType))
}

// refuseRequest answers a request with INVALID_SYNTAX, and the error it returns, why, ends the IKE SA
// RFC 7296 section 2.21.3: "If a peer parsing a request notices that it is badly formatted (after it has passed the message authentication code checks and window checks) and it returns an INVALID_SYNTAX notification, then this error notification is considered fatal in both peers, meaning that the IKE SA is deleted without needing an explicit Delete payload."
// section 3.10.1 on INVALID_SYNTAX: "To aid debugging, more detailed error information should be written to a console or log."
func (s *Session) refuseRequest(ctx *ikeContext, msgID uint32, exchange ExchangeType, why error) (*outbound, error) {
	response, err := s.responseNotify(ctx, msgID, exchange, N_INVALID_SYNTAX)
	if err != nil {
		return nil, err
	}
	slog.Warn("ike answered a request with INVALID_SYNTAX and ends the IKE SA", "exchange", exchange, "err", why)
	return response, invalidSyntaxSent{why}
}

// invalidSyntaxSent is why refuseRequest answered INVALID_SYNTAX, which tells dispatch to end the IKE SA the request came on
type invalidSyntaxSent struct{ error }

func (e invalidSyntaxSent) Unwrap() error { return e.error }

// endAtInvalidSyntax deletes ctx, whose peer answered this end's request with INVALID_SYNTAX, with no Delete: a retained IKE SA here, and the current one as Run returns
// RFC 7296 section 2.21.3: "If a peer parsing a request notices that it is badly formatted (after it has passed the message authentication code checks and window checks) and it returns an INVALID_SYNTAX notification, then this error notification is considered fatal in both peers, meaning that the IKE SA is deleted without needing an explicit Delete payload."
// a retained IKE SA is one this end is deleting already, and its request reads the answer as any other refusal
func (s *Session) endAtInvalidSyntax(ctx *ikeContext, request *pendingRequest, answer []RawPayload) {
	slog.Warn("ike the peer answered INVALID_SYNTAX, which ends the IKE SA without a Delete", "exchange", request.exchange, "spi", ctx.spiI)
	if s.retire(ctx, retiredUnanswered, "") {
		request.result <- requestResult{inner: answer}
		return
	}
	request.result <- requestResult{err: errAnsweredInvalidSyntax}
	s.tellClosed("invalid syntax", errAnsweredInvalidSyntax)
	s.answeredInvalidSyntax = true
}

func authFailure(payloads []RawPayload) (NotifyType, bool) {
	return findNotify(payloads, N_UNSUPPORTED_CRITICAL_PAYLOAD, N_INVALID_SYNTAX, N_AUTHENTICATION_FAILED)
}

// findNotify returns the type of the first notify in payloads that is one of types, passing over a notify that does not decode
func findNotify(payloads []RawPayload, types ...NotifyType) (NotifyType, bool) {
	for _, payload := range payloads {
		if payload.Type != PayloadN {
			continue
		}
		if notify, err := DecodeNotify(payload.Body); err == nil && slices.Contains(types, notify.Type) {
			return notify.Type, true
		}
	}
	return 0, false
}

// RFC 7296 section 3.2 on the critical bit: "MUST be ignored by the recipient if the recipient understands the payload type code."
// section 3.2: "The reasoning behind not setting the critical bit for payloads defined in this document is that all implementations MUST understand all payload types defined in this document and therefore must ignore the critical bit's value."
// section 4: "If the critical bit is set in an unsupported payload header, all implementations MUST reject the messages containing those payloads."
// the types defined there run from SA to EAP, and this end skips the ones it does not act on: CERT, CERTREQ, V, CP and EAP
// RFC 7383 section 2.5: "The Encrypted Fragment payload is denoted SKF{...}, and its payload type is 53."
// SKF is a type this end reassembles and so understands
func supportedPayloadType(payloadType PayloadType) bool {
	return payloadType >= PayloadSA && payloadType <= PayloadEAP || payloadType == PayloadSKF
}

// RFC 7296 section 2.5: "If the critical flag is set and the payload type is unrecognized, the message MUST be rejected and the response to the IKE request containing that payload MUST include a Notify payload UNSUPPORTED_CRITICAL_PAYLOAD, indicating an unsupported critical payload was included. In that Notify payload, the Notification Data contains the one-octet payload type."
func (s *Session) rejectUnsupportedCritical(ctx *ikeContext, hdr *Header, cleartext, inner []RawPayload) (*outbound, bool, error) {
	unsupported, found := firstUnsupportedCritical(cleartext, inner)
	if !found {
		return nil, false, nil
	}
	response, err := s.responseNotifyData(ctx, hdr.MessageID, hdr.ExchangeType, N_UNSUPPORTED_CRITICAL_PAYLOAD, []byte{byte(unsupported)})
	return response, true, err
}

func (s *Session) response(ctx *ikeContext, msgID uint32, exchange ExchangeType, inner []RawPayload) (*outbound, error) {
	flags := uint8(FlagResponse)
	if !ctx.responder {
		flags |= FlagInitiator
	}
	hdr := Header{SPIInitiator: ctx.spiI, SPIResponder: ctx.spiR, ExchangeType: exchange, Flags: flags, MessageID: msgID}
	message, err := ctx.seal(ctx.localEncryptionKey(), hdr, inner)
	if err != nil {
		return nil, fmt.Errorf("ike: build response: %w", err)
	}
	return message, nil
}

func (ctx *ikeContext) localEncryptionKey() []byte {
	if ctx.responder {
		return ctx.sker
	}
	return ctx.skei
}

func (ctx *ikeContext) peerEncryptionKey() []byte {
	if ctx.responder {
		return ctx.skei
	}
	return ctx.sker
}

func (s *Session) responseNotify(ctx *ikeContext, msgID uint32, exchange ExchangeType, notifyType NotifyType) (*outbound, error) {
	return s.responseNotifyData(ctx, msgID, exchange, notifyType, nil)
}

func (s *Session) responseNotifyData(ctx *ikeContext, msgID uint32, exchange ExchangeType, notifyType NotifyType, data []byte) (*outbound, error) {
	return s.response(ctx, msgID, exchange, []RawPayload{{Type: PayloadN, Body: EncodeNotify(Notify{Type: notifyType, Data: data})}})
}

func (s *Session) responseNotifySA(ctx *ikeContext, msgID uint32, exchange ExchangeType, notifyType NotifyType, protocol ProtocolID, spi []byte) (*outbound, error) {
	return s.response(ctx, msgID, exchange, []RawPayload{{Type: PayloadN, Body: EncodeNotify(Notify{Protocol: protocol, SPI: spi, Type: notifyType})}})
}

// DeleteIKE ends the IKE SA with a Delete and returns the peer's refusal of it, after which the IKE SA is gone here all the same
// RFC 7296 section 1.4.1: "Deleting an IKE SA implicitly closes any remaining Child SAs negotiated under it."
// the caller bounds how long the exchange may take
func (s *Session) DeleteIKE() error {
	s.deleteIKEOnce.Do(func() {
		s.deleteIKEErr = s.deleteIKE()
		if s.deleteIKEErr != nil && s.deleteIKEErr != errTerminalDeleteClaimed {
			_ = s.mux.Close()
		}
	})
	return s.deleteIKEErr
}

func (s *Session) deleteIKE() error {
	// a rekey that lost to the peer's chain holds requestMu until the IKE SA starts to close, so the close starts before the wait for requestMu
	s.startClosing()
	s.requestMu.Lock()
	defer s.requestMu.Unlock()
	s.serveMu.Lock()
	if !s.terminalDeleteClaimed.CompareAndSwap(false, true) {
		s.serveMu.Unlock()
		return errTerminalDeleteClaimed
	}
	payloads := deleteIKEPayloads()
	if s.serving.Load() {
		s.serveMu.Unlock()
		answer, err := s.requestLocked(INFORMATIONAL, payloads)
		if err != nil {
			return err
		}
		if err := refusal("INFORMATIONAL", answer); err != nil {
			slog.Warn("ike the peer refused the Delete that ends the IKE SA", "err", err)
			return err
		}
		return nil
	}
	// before Run serves the session nothing drains the request queue, so a Delete sent through it would never go out
	// a Run starting meanwhile finds the claim and closes the mux, so serveMu stays held until this Delete is out
	defer s.serveMu.Unlock()
	return s.sendUnansweredRequestLocked(payloads)
}

// queuedDelete takes the Delete of the current IKE SA a caller queued, nil where the queue holds none
// a request of any other kind it takes is refused, since the IKE SA is closing
func (s *Session) queuedDelete() *localRequest {
	select {
	case req := <-s.requests:
		if deletesIKE(req.inner) && req.context == s.currentContext() {
			return req
		}
		err := error(errors.New("ike: the IKE SA is closing"))
		if req.exchange == CREATE_CHILD_SA {
			err = childUnsentError{err}
		}
		req.result <- requestResult{err: err}
	default:
	}
	return nil
}

// EndAtInitialContact has Run end the session without a Delete, for a newer IKE SA on its path whose IKE_AUTH carried the peer's INITIAL_CONTACT
// RFC 7296 section 2.4: "the recipient MAY use this information to delete any other IKE SAs it has to the same authenticated identity without waiting for a timeout"
// it never blocks
func (s *Session) EndAtInitialContact() {
	select {
	case s.contacted <- struct{}{}:
	default:
	}
}

// closingSignal is closed once the IKE SA starts to close
func (s *Session) closingSignal() chan struct{} {
	s.closedMu.Lock()
	defer s.closedMu.Unlock()
	if s.closed == nil {
		s.closed = make(chan struct{})
	}
	return s.closed
}

// startClosing marks the IKE SA closing and wakes what waits on closingSignal
func (s *Session) startClosing() {
	s.closing.Store(true)
	closed := s.closingSignal()
	s.closedMu.Lock()
	defer s.closedMu.Unlock()
	select {
	case <-closed:
	default:
		close(closed)
	}
}

// sendUnansweredRequest sends one encrypted request and waits for no response
func (s *Session) sendUnansweredRequest(inner []RawPayload) error {
	s.requestMu.Lock()
	defer s.requestMu.Unlock()
	return s.sendUnansweredRequestLocked(inner)
}

func (s *Session) sendUnansweredRequestLocked(inner []RawPayload) error {
	if deletesIKE(inner) && s.oldDeleteBlocked.Load() {
		return errOldDeleteBlocked
	}
	ctx := s.currentContext()
	ctx.localMIDMu.Lock()
	defer ctx.localMIDMu.Unlock()
	flags := uint8(0)
	if !ctx.responder {
		flags = FlagInitiator
	}
	header := Header{
		SPIInitiator: ctx.spiI,
		SPIResponder: ctx.spiR,
		ExchangeType: INFORMATIONAL,
		Flags:        flags,
		MessageID:    ctx.nextLocalMID,
	}
	sent, err := s.sealRequest(ctx, header, inner)
	if err != nil {
		return fmt.Errorf("ike: build IKE Delete: %w", err)
	}
	ctx.nextLocalMID++
	return s.send(sent.datagrams)
}
