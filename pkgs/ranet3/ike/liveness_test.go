// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

package ike

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/logtest"
	"ranet3.com/pkgs/ranet3/transport"
)

func TestSessionRunStopsOnContextCancellation(t *testing.T) {
	bubble.Run(testSessionRunStopsOnContextCancellation)(t)
}

func testSessionRunStopsOnContextCancellation(t *testing.T) {
	mux, _ := lifecycleMuxes(t)
	s := seamed(&Session{mux: mux})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Session.Run did not stop after context cancellation")
	}
}

// a dialed session whose peer stays silent sends its liveness check defaultDPDInterval after Run starts, and sends it again requestTimeout later
func TestDialedSessionChecksASilentPeerOnTheIntervalsItRuns(t *testing.T) {
	bubble.Run(testDialedSessionChecksASilentPeerOnTheIntervalsItRuns)(t)
}

func testDialedSessionChecksASilentPeerOnTheIntervalsItRuns(t *testing.T) {
	_, responder, _ := silentPeerSession(t, nil)
	started := time.Now()
	var sends []time.Duration
	for range 2 {
		if _, err := recvIKEUntil(responder.Mux(), started.Add(defaultDPDInterval+requestTimeout+quietPeriod)); err != nil {
			t.Fatalf("the silent peer received %d sends of a liveness check: %v", len(sends), err)
		}
		sends = append(sends, time.Since(started))
	}
	if want := []time.Duration{defaultDPDInterval, defaultDPDInterval + requestTimeout}; !slices.Equal(sends, want) {
		t.Errorf("the liveness check went out at %v after Run started, want %v", sends, want)
	}
}

func TestRequestReturnsWhenTransportCloses(t *testing.T) {
	for _, waitingForResponse := range []bool{false, true} {
		t.Run(fmt.Sprint(waitingForResponse), bubble.Run(func(t *testing.T) {
			mux, _ := lifecycleMuxes(t)
			s := &Session{mux: mux, current: &ikeContext{}, requests: make(chan *localRequest)}
			done := make(chan error, 1)
			go func() {
				_, err := s.request(CREATE_CHILD_SA, nil)
				done <- err
			}()
			if waitingForResponse {
				<-s.requests
			}
			mux.Close()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("request succeeded after transport closed")
				}
			case <-time.After(time.Second):
				t.Fatal("request remained blocked after transport closed")
			}
		}))
	}
}

func TestNextDueRekeyPreservesChildPriority(t *testing.T) {
	child := &rekeySchedule{name: "Child SA", due: true}
	ike := &rekeySchedule{name: "IKE SA", due: true}
	if got := nextDueRekey([]*rekeySchedule{child, ike}, nil); got != child {
		t.Fatalf("first due schedule = %v, want Child SA", got)
	}
	if got := nextDueRekey([]*rekeySchedule{child, ike}, child); got != nil {
		t.Fatalf("selected %v while another rekey was running", got)
	}
	if got := nextDueRekey([]*rekeySchedule{child, ike}, nil); got != ike {
		t.Fatalf("second due schedule = %v, want IKE SA", got)
	}
}

func localChildSchedule(t *testing.T, interval time.Duration) (*scheduledChildRekey, *rekeySchedule) {
	t.Helper()
	// With no remote SPI even a worker that starts stops before negotiation.
	s := &Session{
		child:             ChildSA{LocalSPI: 1, EncrID: ENCR_AES_GCM_16, EncrKeyBits: 128},
		current:           &ikeContext{},
		childEstablished:  time.Now().Add(-interval),
		timing:            RekeyTiming{ChildRekeyInterval: interval},
		rekeyJitterSource: unjittered,
	}
	work := &scheduledChildRekey{session: s}
	schedule, err := work.schedule()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { schedule.timer.Stop() })
	return work, schedule
}

func advanceScheduledChild(s *Session) {
	s.childMu.Lock()
	defer s.childMu.Unlock()
	s.child.LocalSPI++
	s.childGeneration++
	s.childEstablished = time.Now()
}

func wantLocalChildPreflightOutcome(t *testing.T, s *Session, generation uint64, err error) {
	t.Helper()
	got := s.childRetry.unsettled()
	if len(got) != 1 || got[0].rekeyed != generation || err == nil || err.Error() != "ike: no Child SA to rekey" || got[0].err != err {
		t.Fatalf("worker returned %v with outcomes %v, want one preflight failure on generation %d", err, got, generation)
	}
}

func TestScheduledChildRekeySkipsReplacedTarget(t *testing.T) {
	work, schedule := localChildSchedule(t, time.Hour)
	s := work.session
	var started bool
	s.events = onEvent("ike.rekey.started", func() { started = true })
	<-schedule.timer.C
	if !work.selectTarget(schedule) {
		t.Fatal("the original target was not selected")
	}
	launched, release := make(chan struct{}), make(chan struct{})
	done := make(chan error)
	go func() {
		close(launched)
		<-release
		done <- schedule.run()
	}()
	<-launched
	advanceScheduledChild(s)
	close(release)
	err := <-done
	if got := s.childRetry.unsettled(); len(got) != 0 {
		t.Fatalf("worker started on generation %d after its target changed: %v", got[0].rekeyed, err)
	}
	if started || err != errScheduledChildReplaced {
		t.Errorf("worker recorded a start %t and returned %v, want no start on the replacement", started, err)
	}
}

func TestScheduledChildRekeyKeepsReplacementDueTime(t *testing.T) {
	for _, armed := range []bool{false, true} {
		t.Run(fmt.Sprintf("retry_already_armed_%t", armed), bubble.Run(func(t *testing.T) {
			work, r := localChildSchedule(t, time.Hour)
			s := work.session
			<-r.timer.C
			if !work.selectTarget(r) {
				t.Fatal("the original target was not selected")
			}
			r.waiting = true
			advanceScheduledChild(s)
			replacement := s.currentChildGeneration()
			delay := r.interval
			var failures uint
			if armed {
				delay = time.Minute
				failures = 1
				r.counted, r.failures = replacement, failures
				r.reset(delay)
			}
			want := time.Now().Add(delay)
			err := r.run()
			if err != errScheduledChildReplaced {
				t.Fatalf("worker returned %v after its target changed", err)
			}
			if !armed {
				before := r.deadline
				s.childRekeying.Store(true)
				if err := s.settleScheduledChild(r, err); err != nil {
					t.Fatal(err)
				}
				if !r.waiting || !r.deadline.Equal(before) {
					t.Fatalf("the stale worker rearmed the timer while an independent worker held the slot: %v", r.deadline)
				}
				s.childRekeying.Store(false)
			}
			if err := s.settleScheduledChild(r, err); err != nil {
				t.Fatal(err)
			}
			s.pollChildRekeySlot(r, nil)
			if r.waiting || r.due || !r.deadline.Equal(want) || r.counted != replacement || r.failures != failures {
				t.Fatalf("replacement counted %v, deadline %v, due %t, waiting %t, failures %d, want due at %v", r.counted, r.deadline, r.due, r.waiting, r.failures, want)
			}
			if at := <-r.timer.C; !at.Equal(want) || !work.selectTarget(r) {
				t.Fatalf("replacement was not selected at %v, timer fired at %v", want, at)
			}
			wantLocalChildPreflightOutcome(t, s, replacement, r.run())
		}))
	}
}

func TestScheduledChildRekeySelectsTargetAtSlotRelease(t *testing.T) {
	for _, change := range []string{"unchanged", "while held", "after selection"} {
		t.Run(change, func(t *testing.T) {
			work, r := localChildSchedule(t, time.Hour)
			s := work.session
			<-r.timer.C
			if !work.selectTarget(r) {
				t.Fatal("the original target was not selected")
			}
			r.waiting = true
			s.childRekeying.Store(true)
			err := r.run()
			if err == nil || len(s.childRetry.unsettled()) != 0 {
				t.Fatalf("worker started with the slot taken: %v", err)
			}
			if err := s.settleScheduledChild(r, err); err != nil {
				t.Fatal(err)
			}
			s.pollChildRekeySlot(r, nil)
			if !r.waiting || r.due {
				t.Fatal("schedule did not wait for the slot")
			}
			if change == "while held" {
				advanceScheduledChild(s)
			}
			s.childRekeying.Store(false)
			s.pollChildRekeySlot(r, nil)
			if nextDueRekey([]*rekeySchedule{r}, nil) != r {
				t.Fatal("no operation was due at slot release")
			}
			if selected := work.selectTarget(r); selected != (change != "while held") {
				t.Fatalf("selected a target at slot release: %t", selected)
			}
			switch change {
			case "unchanged":
				wantLocalChildPreflightOutcome(t, s, 0, r.run())
			case "after selection":
				advanceScheduledChild(s)
				if err := r.run(); err != errScheduledChildReplaced || len(s.childRetry.unsettled()) != 0 {
					t.Fatalf("worker took the replacement at slot release: %v", err)
				}
			}
		})
	}
}

func TestScheduledChildRekeySelectsForcedAndRetryTargets(t *testing.T) {
	for _, tt := range []struct {
		name     string
		forced   bool
		counted  any
		unlisted bool
		want     bool
	}{
		{"forced unlisted", true, nil, true, true},
		{"forced listed", true, uint64(1), false, false},
		{"retry counted", false, uint64(1), false, true},
		{"retry replaced", false, uint64(0), false, false},
		{"retry unlisted replacement", false, uint64(0), true, true},
	} {
		for _, move := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/moved_%t", tt.name, move), func(t *testing.T) {
				work, r := localChildSchedule(t, 0)
				s := work.session
				advanceScheduledChild(s)
				r.forced, r.counted = tt.forced, tt.counted
				if !r.forced {
					r.failures = 1
				}
				if tt.unlisted {
					s.suites = func() Suites {
						return Suites{espCipher: []Transform{{Type: TransEncr, ID: ENCR_AES_GCM_16, KeyLengthBits: 256}}}
					}
				}
				if selected := work.selectTarget(r); selected != tt.want {
					t.Fatalf("selected a target: %t, want %t", selected, tt.want)
				}
				if !tt.want {
					return
				}
				if !move {
					wantLocalChildPreflightOutcome(t, s, 1, r.run())
					return
				}
				advanceScheduledChild(s)
				if err := r.run(); err != errScheduledChildReplaced || len(s.childRetry.unsettled()) != 0 {
					t.Fatalf("worker started on the replacement: %v", err)
				}
			})
		}
	}
}

func TestScheduledChildRekeyDoesNotTakeTargetInstalledDuringSuiteCheck(t *testing.T) {
	work, r := localChildSchedule(t, time.Hour)
	s := work.session
	<-r.timer.C
	s.suites = func() Suites {
		advanceScheduledChild(s)
		return Suites{}
	}
	if !work.selectTarget(r) {
		t.Fatal("the original target was not selected during the suite check")
	}
	if err := r.run(); err != errScheduledChildReplaced || len(s.childRetry.unsettled()) != 0 {
		t.Fatalf("worker took a target installed during the suite check: %v", err)
	}
}

func TestChildRekeyKeepsScheduledTargetAcrossStart(t *testing.T) {
	for _, path := range []string{"scheduled", "independent", "proactive"} {
		t.Run(path, func(t *testing.T) {
			work, r := localChildSchedule(t, time.Hour)
			s := work.session
			s.events = onEvent("ike.rekey.started", func() { advanceScheduledChild(s) })
			run, want := s.RekeyChild, uint64(1)
			switch path {
			case "scheduled":
				<-r.timer.C
				if !work.selectTarget(r) {
					t.Fatal("the original target was not selected")
				}
				run, want = r.run, 0
			case "proactive":
				run = s.RekeyChildProactively
			}
			wantLocalChildPreflightOutcome(t, s, want, run())
		})
	}
}

func TestStaleChildRekeyOutcomeLeavesTheReplacementSchedule(t *testing.T) {
	for _, after := range []bool{false, true} {
		for _, closing := range []bool{false, true} {
			t.Run(fmt.Sprintf("after_snapshot_%t/closing_%t", after, closing), bubble.Run(func(t *testing.T) {
				const (
					interval = time.Hour
					lead     = 23 * time.Second
					step     = time.Second
				)
				work, r := localChildSchedule(t, interval)
				s := work.session
				s.timing.RekeyMargin = interval - lead
				s.timing.RekeyRetryInitial, s.timing.RekeyRetryMax = DefaultRetryFirst, DefaultRetryMax
				original := s.currentChildGeneration()
				failure := errors.New("local rekey failure")
				s.childRetry.end(childOutcome{original, failure})
				if _, err := s.settleChildRekeys(r, s.childRetry.unsettled()); err != nil {
					t.Fatal(err)
				}
				if at := <-r.timer.C; !at.Equal(s.childRetry.opens()) || r.failures != 1 || !work.selectTarget(r) {
					t.Fatal("the original generation's one-failure retry was not due")
				}
				r.waiting = true
				release, returned := make(chan struct{}), make(chan error, 1)
				go func(wait <-chan struct{}) {
					<-wait
					returned <- r.run()
				}(release)
				defer func() {
					if release != nil {
						close(release)
						<-returned
					}
				}()
				var started int
				s.events = onEvent("ike.rekey.started", func() { started++ })
				reason := errors.New("local close")
				if closing {
					s.keepReason(reason)
					s.startClosing()
				}
				time.Sleep(step)
				advanceScheduledChild(s)
				s.childMu.Lock()
				s.child.InboundKey, s.child.OutboundKey = []byte{1}, []byte{2}
				s.childMu.Unlock()
				made, _ := s.childEstablishedAt()
				wantChild := s.Child()
				wantChild.InboundKey, wantChild.OutboundKey = []byte{1}, []byte{2}
				replacement := s.currentChildGeneration()
				time.Sleep(step)
				publish := func() {
					s.childRetry.end(childOutcome{original, failure})
					close(release)
					release = nil
				}
				if !after {
					publish()
				}
				ended := s.childRetry.unsettled()
				if after {
					publish()
				}
				if _, err := s.settleChildRekeys(r, ended); err != nil {
					t.Fatal(err)
				}
				err := <-returned
				if err != errScheduledChildReplaced {
					t.Fatalf("the stale worker returned %v", err)
				}
				if err := s.settleScheduledChild(r, err); err != nil {
					t.Fatal(err)
				}
				s.pollChildRekeySlot(r, nil)
				if _, err := s.settleChildRekeys(r, s.childRetry.unsettled()); err != nil {
					t.Fatal(err)
				}
				if !closing {
					if until := s.childRetry.opens(); !s.childRetry.held(time.Now()) || time.Until(until) != 2*DefaultRetryFirst {
						t.Fatalf("stale failure opened the session at %v, want its second retry delay", until)
					}
				}
				child, generation := s.childWithGeneration()
				if started != 0 || generation != replacement || child.LocalSPI != wantChild.LocalSPI ||
					child.RemoteSPI != wantChild.RemoteSPI || child.EncrID != wantChild.EncrID ||
					!bytes.Equal(child.InboundKey, wantChild.InboundKey) || !bytes.Equal(child.OutboundKey, wantChild.OutboundKey) {
					t.Fatalf("stale worker started %d times and left generation %d, Child SA %08x/%08x", started, generation, child.LocalSPI, child.RemoteSPI)
				}
				if closing {
					if s.endedBy != reason || r.failures != 1 || r.counted != original || !r.waiting || !r.deadline.Equal(s.childRetry.opens()) {
						t.Fatalf("close kept reason %v, count %d and deadline %v", s.endedBy, r.failures, r.deadline)
					}
					if err := s.RekeyChild(); err == nil || started != 0 {
						t.Fatalf("independent rekey while closing returned %v and started %d times", err, started)
					}
					return
				}
				if want := made.Add(lead); r.failures != 0 || r.counted != replacement || !r.deadline.Equal(want) || r.waiting || r.due {
					t.Fatalf("replacement has count %d, generation %v, deadline %v, want 0, %d, %v", r.failures, r.counted, r.deadline, replacement, want)
				}
				time.Sleep(time.Until(s.childRetry.opens()))
				wantLocalChildPreflightOutcome(t, s, replacement, s.RekeyChild())
				if _, err := s.settleChildRekeys(r, s.childRetry.unsettled()); err != nil {
					t.Fatal(err)
				}
				s.childRetry.mu.Lock()
				count := s.childRetry.failures
				s.childRetry.mu.Unlock()
				if count != 2 || time.Until(s.childRetry.opens()) != 2*DefaultRetryFirst {
					t.Fatalf("no-request preflight left session count %d and admission %v, want count two and its unchanged 10-second delay",
						count, time.Until(s.childRetry.opens()))
				}
				retry := r.deadline
				s.childRetry.end(childOutcome{original, failure})
				s.childRetry.end(childOutcome{original, nil})
				if _, err := s.settleChildRekeys(r, s.childRetry.unsettled()); err != nil {
					t.Fatal(err)
				}
				if r.failures != 1 || r.counted != replacement || !r.deadline.Equal(retry) {
					t.Fatalf("stale outcomes left %d failures of generation %v due at %v, want 1 of %d at %v", r.failures, r.counted, r.deadline, replacement, retry)
				}
			}))
		}
	}
}

func TestRunSettlesStaleChildRekeyOutcomes(t *testing.T) {
	for _, after := range []bool{false, true} {
		for _, closing := range []bool{false, true} {
			t.Run(fmt.Sprintf("after_snapshot_%t/closing_%t", after, closing), bubble.Run(func(t *testing.T) {
				const (
					interval             = time.Hour
					lead                 = 23 * time.Second
					step                 = time.Second
					missedRetryPassLimit = 8
				)
				lines := recordLines(t)
				mux, peer := lifecycleMuxes(t)
				start := time.Now()
				context := testContext()
				context.suite.DHGroup = DH_CURVE25519
				s := seamed(&Session{
					mux: mux, current: context, rechecks: make(chan struct{}, 1),
					child:            ChildSA{LocalSPI: 1, EncrID: ENCR_AES_GCM_16, EncrKeyBits: 128},
					childEstablished: start, dpdEvery: interval,
					timing: RekeyTiming{
						ChildRekeyInterval: interval, RekeyMargin: interval - lead,
						RekeyRetryInitial: DefaultRetryFirst, RekeyRetryMax: DefaultRetryMax,
					},
					rekeyJitterSource: unjittered,
				})
				original := s.currentChildGeneration()
				failure := errors.New("local rekey failure")
				s.childRetry.end(childOutcome{original, failure})
				selected, release, publishedReady := make(chan struct{}), make(chan struct{}), make(chan struct{})
				var releaseOnce sync.Once
				defer func() {
					mux.Close()
					releaseOnce.Do(func() { close(release) })
				}()
				var selecting, published atomic.Bool
				reason := errors.New("local close")
				missed := make(chan struct{}, 1)
				passes := 0
				s.clock = func() time.Time {
					now := time.Now()
					if !now.Before(start.Add(lead)) && !selecting.Load() {
						passes++
						if passes == missedRetryPassLimit {
							missed <- struct{}{}
						}
					}
					return now
				}
				s.suites = func() Suites {
					if selecting.Load() && after && published.CompareAndSwap(false, true) {
						s.childRetry.end(childOutcome{original, failure})
						if closing {
							s.keepReason(reason)
							s.startClosing()
						} else {
							s.SuitesChanged()
						}
						close(publishedReady)
					}
					return Suites{}
				}
				starts := make(chan time.Time, 2)
				s.events = onEvent("ike.rekey.started", func() {
					if selecting.CompareAndSwap(false, true) {
						close(selected)
						<-release
					} else {
						starts <- time.Now()
					}
				})
				done := runSession(t, s)
				select {
				case <-selected:
				case <-missed:
					t.Fatalf("the original generation's failure was not settled before %d overdue passes", missedRetryPassLimit)
				case <-time.After(DefaultRetryFirst + lead):
					t.Fatalf("the original generation's one-failure retry did not start; scheduled starts %d", len(lines.said(slog.LevelInfo, "ike scheduled rekey starting", "sa")))
				}
				time.Sleep(step)
				advanceScheduledChild(s)
				made, _ := s.childEstablishedAt()
				replacement := s.currentChildGeneration()
				if !after {
					s.childRetry.end(childOutcome{original, failure})
					published.Store(true)
					if closing {
						s.keepReason(reason)
						s.startClosing()
					}
				}
				s.SuitesChanged()
				if after {
					select {
					case <-publishedReady:
					case <-time.After(step):
						t.Fatal("the session did not reach the post-snapshot suite check")
					}
				}
				releaseOnce.Do(func() { close(release) })
				if closing {
					time.Sleep(step)
					mux.Close()
					select {
					case <-done:
					case <-time.After(step):
						t.Fatal("the closing session did not finish its scheduled worker")
					}
					if s.endedBy != reason || len(starts) != 0 {
						t.Fatalf("close kept reason %v and started %d Child rekeys", s.endedBy, len(starts))
					}
				} else {
					select {
					case at := <-starts:
						if want := made.Add(lead); !at.Equal(want) {
							t.Fatalf("replacement rekey started at %v, want the establishment deadline %v", at, want)
						}
					case <-time.After(lead + step):
						t.Fatal("the replacement did not start at its establishment deadline")
					}
				}
				if !closing {
					time.Sleep(step)
				}
				if got := lines.said(slog.LevelInfo, "ike scheduled rekey starting", "sa"); len(got) != 1+map[bool]int{false: 1, true: 0}[closing] {
					t.Fatalf("scheduled starts = %v, want one old attempt and one replacement only while open", got)
				}
				if !published.Load() {
					t.Fatal("the stale failure was not published")
				}
				if got := s.childRetry.unsettled(); len(got) != 0 {
					t.Fatalf("the session left %d Child outcomes unsettled", len(got))
				}
				if child, generation := s.childWithGeneration(); generation != replacement || child.LocalSPI != 2 {
					t.Fatalf("the session left Child generation %d, SPI %08x", generation, child.LocalSPI)
				}
				select {
				case request := <-peer.IKE():
					t.Fatalf("the stale worker sent a request: %v", request)
				default:
				}
			}))
		}
	}
}

func TestPendingStaleChildFailureHoldsEachRekeyPath(t *testing.T) {
	for _, path := range []string{"scheduled", "proactive", "peer deleted", "ranet3 rekey"} {
		t.Run(path, bubble.Run(func(t *testing.T) {
			old := ChildSA{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 128, LocalSPI: 1, RemoteSPI: 2}
			s := newRekeyableSession(t, old)
			s.childEstablished = time.Now()
			s.timing = RekeyTiming{
				ChildRekeyInterval: time.Hour, RekeyMargin: time.Hour - time.Second,
				RekeyRetryInitial: DefaultRetryFirst, RekeyRetryMax: DefaultRetryMax,
			}
			s.rekeyJitterSource = unjittered
			work := scheduledChildRekey{session: s}
			r, err := work.schedule()
			if err != nil {
				t.Fatal(err)
			}
			defer r.timer.Stop()
			previous := s.currentChildGeneration()
			advanceScheduledChild(s)
			if path == "peer deleted" {
				s.childMu.Lock()
				s.child = ChildSA{}
				s.childMu.Unlock()
			}
			if err := s.rearm(r); err != nil {
				t.Fatal(err)
			}
			if path == "scheduled" {
				if at := <-r.timer.C; !at.Equal(r.deadline) || !work.selectTarget(r) {
					t.Fatal("the replacement's due rekey was not selected")
				}
				r.waiting = true
			}
			s.childRetry.end(childOutcome{previous, errors.New("old local rekey failed")})
			if !s.childRetry.opens().IsZero() {
				t.Fatal("the session wait was installed before settlement")
			}
			started := make(chan struct{}, 1)
			s.events = onEvent("ike.rekey.started", func() { started <- struct{}{} })
			run := s.RekeyChild
			switch path {
			case "scheduled":
				run = work.run
			case "proactive":
				run = s.RekeyChildProactively
			}
			done := make(chan error, 1)
			go func() { done <- run() }()
			select {
			case request := <-s.requests:
				request.result <- requestResult{err: errors.New("unexpected early Child exchange")}
				<-done
				t.Fatalf("%s started an exchange before the pending stale failure was settled", path)
			case err := <-done:
				if path == "proactive" {
					if err != nil {
						t.Fatalf("proactive ask returned %v, want no exchange", err)
					}
				} else if err == nil || !strings.Contains(err.Error(), "waits out the retry delay") {
					t.Fatalf("%s returned %v, want session admission refusal", path, err)
				}
			case <-time.After(time.Second):
				t.Fatalf("%s did not return while the old outcome was pending", path)
			}
			if len(started) != 0 || len(s.childRetry.unsettled()) != 1 {
				t.Fatalf("%s started %d rekeys with %d pending outcomes", path, len(started), len(s.childRetry.unsettled()))
			}
			if path == "scheduled" {
				s.pollChildRekeySlot(r, nil)
				if !r.due || r.waiting {
					t.Fatalf("the scheduled worker lost its due attempt: due %t, waiting %t", r.due, r.waiting)
				}
			}
			now := time.Now()
			if _, err := s.settleChildRekeys(r, s.childRetry.unsettled()); err != nil {
				t.Fatal(err)
			}
			opens := s.childRetry.opens()
			if got := opens.Sub(now); got != DefaultRetryFirst || len(s.childRetry.unsettled()) != 0 {
				t.Fatalf("the pending failure settled to %v with %d outcomes remaining, want the first retry delay", got, len(s.childRetry.unsettled()))
			}
			if path == "scheduled" {
				if !r.due || r.waiting {
					t.Fatalf("settlement lost the scheduled attempt: due %t, waiting %t", r.due, r.waiting)
				}
				time.Sleep(time.Until(opens))
				done := make(chan error, 1)
				go func() { done <- work.run() }()
				select {
				case request := <-s.requests:
					request.result <- requestResult{err: errors.New("scheduled attempt reached the peer")}
					<-done
				case err := <-done:
					t.Fatalf("the scheduled attempt never reached the peer after admission opened: %v", err)
				case <-time.After(time.Second):
					t.Fatal("the scheduled attempt remained blocked after admission opened")
				}
			}
		}))
	}
}

func TestChildNotFoundThenUnsentCreationCountsTheFirstRequest(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		old := ChildSA{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 128, LocalSPI: 0x10203040, RemoteSPI: 0x50607080}
		s := newRekeyableSession(t, old)
		s.current = testContext()
		s.childEstablished = time.Now()
		s.timing = RekeyTiming{ChildRekeyInterval: time.Hour, RekeyRetryInitial: DefaultRetryFirst, RekeyRetryMax: DefaultRetryMax}
		s.rekeyJitterSource = unjittered
		r, err := (&scheduledChildRekey{session: s}).schedule()
		if err != nil {
			t.Fatal(err)
		}
		defer r.timer.Stop()
		done := make(chan error, 1)
		go func() { done <- s.RekeyChild() }()
		var first *localRequest
		select {
		case first = <-s.requests:
		case <-time.After(time.Second):
			t.Fatal("the first CREATE_CHILD_SA was not queued")
		}
		if first.exchange != CREATE_CHILD_SA {
			t.Fatalf("first exchange = %d, want CREATE_CHILD_SA", first.exchange)
		}
		pending, err := s.startRequest(first)
		if err != nil || pending == nil || s.current.nextLocalMID != 1 {
			t.Fatalf("first Child request took no Message ID: pending %v, error %v, next ID %d",
				pending, err, s.current.nextLocalMID)
		}
		s.childMu.Lock()
		s.retiring = old
		s.childMu.Unlock()
		first.result <- requestResult{inner: []RawPayload{{Type: PayloadN,
			Body: EncodeNotify(Notify{Protocol: ProtoESP, SPI: binary.BigEndian.AppendUint32(nil, old.LocalSPI), Type: N_CHILD_SA_NOT_FOUND})}}}
		select {
		case err = <-done:
			if err == nil || !strings.Contains(err.Error(), "still awaiting retirement") {
				t.Fatalf("second negotiation returned %v, want a no-request retirement refusal", err)
			}
		case <-time.After(time.Second):
			t.Fatal("the second negotiation did not return at its preflight")
		}
		select {
		case request := <-s.requests:
			t.Fatalf("the second negotiation sent request %v", request)
		default:
		}
		now := time.Now()
		if _, err := s.settleChildRekeys(r, s.childRetry.unsettled()); err != nil {
			t.Fatal(err)
		}
		s.childRetry.mu.Lock()
		count := s.childRetry.failures
		s.childRetry.mu.Unlock()
		if count != 1 || s.childRetry.opens().Sub(now) != DefaultRetryFirst {
			t.Fatalf("the first sent request followed by an unsent second left count %d and wait %v, want one and %v",
				count, s.childRetry.opens().Sub(now), DefaultRetryFirst)
		}
	})(t)
}

func TestStaleUnsentChildFailureHoldsAdmissionWithoutBackoffGrowth(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		work, r := localChildSchedule(t, time.Hour)
		s := work.session
		s.timing.RekeyRetryInitial, s.timing.RekeyRetryMax = DefaultRetryFirst, DefaultRetryMax
		generation := s.currentChildGeneration()
		wantLocalChildPreflightOutcome(t, s, generation, s.RekeyChild())
		advanceScheduledChild(s)
		now := time.Now()
		if _, err := s.settleChildRekeys(r, s.childRetry.unsettled()); err != nil {
			t.Fatal(err)
		}
		s.childRetry.mu.Lock()
		count := s.childRetry.failures
		s.childRetry.mu.Unlock()
		if count != 0 || s.childRetry.opens().Sub(now) != DefaultRetryFirst || r.failures != 0 {
			t.Fatalf("stale unsent failure left session count %d, wait %v and replacement count %d; want zero, %v and zero",
				count, s.childRetry.opens().Sub(now), r.failures, DefaultRetryFirst)
		}
	})(t)
}

func TestClosedMuxChildRegistrationRefusalDoesNotChargeSessionRetry(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		old := ChildSA{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 128, LocalSPI: 0x10203040, RemoteSPI: 0x50607080}
		s := newRekeyableSession(t, old)
		s.timing.RekeyRetryInitial, s.timing.RekeyRetryMax = DefaultRetryFirst, DefaultRetryMax
		s.rekeyJitterSource = unjittered
		r, err := (&scheduledChildRekey{session: s}).schedule()
		if err != nil {
			t.Fatal(err)
		}
		defer r.timer.Stop()
		if err := s.mux.Close(); err != nil {
			t.Fatal(err)
		}
		err = s.RekeyChild()
		if !errors.Is(err, transport.ErrClosed) {
			t.Fatalf("registration on a closed mux returned %v, want transport.ErrClosed", err)
		}
		var unsent childUnsentError
		if !errors.As(err, &unsent) {
			t.Fatalf("the closed-mux registration error %v has no pre-Message-ID mark", err)
		}
		select {
		case req := <-s.requests:
			t.Fatalf("closed-mux registration queued CREATE_CHILD_SA request %v", req)
		default:
		}
		if s.current.nextLocalMID != 0 {
			t.Fatalf("closed-mux registration took Message ID %d, want none", s.current.nextLocalMID)
		}
		now := time.Now()
		if _, err := s.settleChildRekeys(r, s.childRetry.unsettled()); err != nil {
			t.Fatal(err)
		}
		s.childRetry.mu.Lock()
		count := s.childRetry.failures
		s.childRetry.mu.Unlock()
		if count != 0 || s.childRetry.opens().Sub(now) != DefaultRetryFirst {
			t.Fatalf("closed-mux refusal left session count %d and recorded wait %v; want zero and %v",
				count, s.childRetry.opens().Sub(now), DefaultRetryFirst)
		}
	})(t)
}

func TestOpenPeerChainRefusesChildRetryWithoutChargingAnExchange(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		var requests atomic.Int32
		failed := make(chan struct{}, 2)
		p := dialOutbound(t, outboundCase{askerIsInitiator: true, delay: outboundDelay,
			watch: func(fromAsker bool, h *Header) {
				if !fromAsker && h.ExchangeType == CREATE_CHILD_SA && !h.IsResponse() {
					requests.Add(1)
				}
			},
			seed: func(_, answerer *Session) {
				answerer.timing.ChildRekeyInterval = 0
				answerer.timing.RekeyRetryInitial, answerer.timing.RekeyRetryMax = DefaultRetryFirst, DefaultRetryMax
				answerer.rekeyJitterSource = unjittered
				answerer.events = func(_, _ identity.Identity, kind string, _ ...slog.Attr) {
					if kind == "ike.rekey.failed" {
						failed <- struct{}{}
					}
				}
			},
		})
		p.answerer.stateMu.Lock()
		p.answerer.peerChain = &followupChain{ctx: p.answerer.current, made: &peerChild{}, deadline: time.Now().Add(followupWait), done: make(chan struct{})}
		p.answerer.stateMu.Unlock()
		if err := p.answerer.RekeyChild(); err == nil || !strings.Contains(err.Error(), "additional key exchange") {
			t.Fatalf("chain-open attempt returned %v, want a pre-request refusal", err)
		}
		synctest.Wait()
		select {
		case <-failed:
		case <-time.After(time.Second):
			t.Fatal("the first chain-open refusal did not emit ike.rekey.failed")
		}
		for attempt := range 2 {
			if attempt != 0 {
				time.Sleep(time.Until(p.answerer.childRetry.opens()))
				select {
				case <-failed:
				case <-time.After(time.Second):
					t.Fatal("the scheduled chain-open retry did not fail")
				}
			}
			synctest.Wait()
			p.answerer.childRetry.mu.Lock()
			count := p.answerer.childRetry.failures
			p.answerer.childRetry.mu.Unlock()
			if requests.Load() != 0 || count != 0 || time.Until(p.answerer.childRetry.opens()) != DefaultRetryFirst {
				t.Fatalf("chain-open attempt %d sent %d requests, count %d and wait %v; want none, zero and %v",
					attempt+1, requests.Load(), count, time.Until(p.answerer.childRetry.opens()), DefaultRetryFirst)
			}
		}
	})(t)
}

func TestQueuedChildRekeyOnReplacedIKEWaitsWithoutChargingAnExchange(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		var paused atomic.Bool
		loopReady, releaseLoop := make(chan struct{}, 1), make(chan struct{}, 1)
		started := make(chan struct{}, 1)
		var requests atomic.Int32
		p := dialOutbound(t, outboundCase{askerIsInitiator: true, delay: outboundDelay,
			watch: func(fromAsker bool, h *Header) {
				if !fromAsker && h.ExchangeType == CREATE_CHILD_SA && !h.IsResponse() {
					requests.Add(1)
				}
			},
			seed: func(_, answerer *Session) {
				paused.Store(true)
				answerer.timing.ChildRekeyInterval, answerer.timing.IKERekeyInterval = 0, 0
				answerer.timing.RekeyRetryInitial, answerer.timing.RekeyRetryMax = DefaultRetryFirst, DefaultRetryMax
				answerer.rekeyJitterSource = unjittered
				answerer.events = func(_, _ identity.Identity, kind string, _ ...slog.Attr) {
					if kind == "ike.rekey.started" {
						started <- struct{}{}
					}
				}
				answerer.clock = func() time.Time {
					if paused.CompareAndSwap(true, false) {
						loopReady <- struct{}{}
						<-releaseLoop
					}
					return time.Now()
				}
			},
		})
		t.Cleanup(func() {
			select {
			case releaseLoop <- struct{}{}:
			default:
			}
		})
		select {
		case <-loopReady:
		case <-time.After(time.Second):
			t.Fatal("the session did not pause before receiving a queued request")
		}
		done := make(chan error, 1)
		go func() { done <- p.answerer.RekeyChild() }()
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("the Child rekey did not start while Run was paused")
		}
		synctest.Wait()
		p.answerer.stateMu.Lock()
		old := p.answerer.current
		p.answerer.current = &ikeContext{
			suite: old.suite, skD: old.skD, skei: old.skei, sker: old.sker, skpi: old.skpi, skpr: old.skpr,
			spiI: old.spiI, spiR: old.spiR, responder: old.responder, established: old.established,
		}
		p.answerer.stateMu.Unlock()
		releaseLoop <- struct{}{}
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "IKE SA changed before Child SA exchange started") {
				t.Fatalf("queued rekey returned %v, want the retired IKE SA refusal", err)
			}
		case <-time.After(time.Second):
			t.Fatal("the queued Child SA request did not return")
		}
		synctest.Wait()
		p.answerer.childRetry.mu.Lock()
		count := p.answerer.childRetry.failures
		p.answerer.childRetry.mu.Unlock()
		if requests.Load() != 0 || count != 0 || time.Until(p.answerer.childRetry.opens()) != DefaultRetryFirst {
			t.Fatalf("Run refused a queued request after %d sends, count %d and wait %v; want zero, zero and %v",
				requests.Load(), count, time.Until(p.answerer.childRetry.opens()), DefaultRetryFirst)
		}
	})(t)
}

func TestChildRekeyAdmissionSurvivesReplacement(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		work, r := localChildSchedule(t, time.Hour)
		s := work.session
		s.started = time.Now()
		s.timing.RekeyRetryInitial, s.timing.RekeyRetryMax = DefaultRetryFirst, DefaultRetryMax
		refusal := &rejectedError{notify: Notify{Type: N_TEMPORARY_FAILURE}}
		original := s.currentChildGeneration()
		s.childRetry.end(childOutcome{original, refusal})
		settle := func() error {
			_, err := s.settleChildRekeys(r, s.childRetry.unsettled())
			return err
		}
		if err := settle(); err != nil {
			t.Fatal(err)
		}
		if !s.allowPeerChildRekey() {
			t.Fatal("the first peer rekey was refused")
		}
		opens := s.childRetry.opens()
		var starts int
		s.events = onEvent("ike.rekey.started", func() { starts++ })
		for range 3 {
			advanceScheduledChild(s)
			s.childRetry.end(childOutcome{original, errors.New("local rekey failure")})
			if err := settle(); err != nil {
				t.Fatal(err)
			}
			if s.allowPeerChildRekey() {
				t.Fatal("replacement reopened peer admission")
			}
			if err := s.RekeyChild(); err == nil || starts != 0 || r.failures != 0 {
				t.Fatalf("replacement left %d failures and admitted %d local starts with error %v", r.failures, starts, err)
			}
		}
		time.Sleep(minPeerChildRekeyInterval)
		if !s.allowPeerChildRekey() {
			t.Fatal("peer admission did not reopen at its floor")
		}
		time.Sleep(time.Until(opens))
		generation := s.currentChildGeneration()
		s.childRetry.end(childOutcome{original, refusal})
		if err := s.RekeyChild(); err == nil || starts != 0 {
			t.Fatalf("unsettled refusal on a replaced SA admitted a local start: %v", err)
		}
		if err := settle(); err != nil || r.failures != 0 || s.temporary.child != original {
			t.Fatalf("stale refusal changed the replacement or streak: count %d, streak %+v, error %v", r.failures, s.temporary, err)
		}
		if err := s.RekeyChild(); err == nil || starts != 0 {
			t.Fatalf("settled refusal on a replaced SA admitted a local start: %v", err)
		}
		time.Sleep(time.Until(s.childRetry.opens()))
		wantLocalChildPreflightOutcome(t, s, generation, s.RekeyChild())
		if err := settle(); err != nil {
			t.Fatal(err)
		}
		s.childRetry.end(childOutcome{generation, refusal})
		if err := settle(); err != nil || s.temporary.child != generation {
			t.Fatalf("the replacement did not start its own refusal streak: %+v, error %v", s.temporary, err)
		}
		time.Sleep(temporaryFailureSpan)
		s.childRetry.end(childOutcome{generation, refusal})
		if ended, ok := errors.AsType[*saEnding](settle()); !ok || ended.reason != "temporary failure" {
			t.Fatalf("refusals on the same generation past the streak did not close it: %v", ended)
		}
	})(t)
}

func TestScheduledChildRekeyWaitsForSessionAdmission(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		const lead = time.Second
		mux, _ := lifecycleMuxes(t)
		start := time.Now()
		s := seamed(&Session{
			mux:              mux,
			child:            ChildSA{LocalSPI: 1},
			childEstablished: start,
			current:          &ikeContext{},
			dpdEvery:         time.Hour,
			timing: RekeyTiming{
				ChildRekeyInterval: time.Hour,
				RekeyMargin:        time.Hour - lead,
			},
			rekeyJitterSource: unjittered,
		})
		opens := start.Add(DefaultRetryFirst)
		s.childRetry.settled(0, opens)
		started, early := make(chan time.Time, 1), make(chan struct{})
		s.events = onEvent("ike.rekey.started", func() { started <- time.Now() })
		passes := 0
		s.clock = func() time.Time {
			now := time.Now()
			if now.Equal(start.Add(lead)) {
				passes++
				if passes == 2 {
					close(early)
				}
			}
			return now
		}
		runSession(t, s)
		select {
		case got := <-started:
			if !got.Equal(opens) {
				t.Errorf("scheduled rekey started at %v, want %v", got, opens)
			}
		case <-early:
			t.Fatal("the due rekey woke the loop again before admission opened")
		case <-time.After(DefaultRetryFirst + lead):
			t.Fatal("the due rekey never started after admission opened")
		}
	})(t)
}

func TestChildRekeyReportsInstallAndRetirementFailureSeparately(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		old := ChildSA{LocalSPI: 1, RemoteSPI: 2, EncrID: ENCR_AES_GCM_16, EncrKeyBits: 128}
		s := newRekeyableSession(t, old)
		s.rekeyJitterSource = unjittered
		r, err := (&scheduledChildRekey{session: s}).schedule()
		if err != nil {
			t.Fatal(err)
		}
		defer r.timer.Stop()
		events := &recorder{}
		var retireErr string
		s.events = func(local, remote identity.Identity, kind string, attrs ...slog.Attr) {
			events.record(local, remote, kind, attrs...)
			if kind == "ike.rekey.retire_failed" {
				for _, attr := range attrs {
					if attr.Key == "err" {
						retireErr = attr.Value.String()
					}
				}
			}
		}
		s.timing.RekeyRetryInitial, s.timing.RekeyRetryMax = DefaultRetryFirst, DefaultRetryMax
		s.childRetry.end(childOutcome{s.currentChildGeneration(), errors.New("previous local rekey failed")})
		if _, err := s.settleChildRekeys(r, s.childRetry.unsettled()); err != nil {
			t.Fatal(err)
		}
		opens := s.childRetry.opens()
		time.Sleep(DefaultRetryFirst)
		failed := errors.New("retirement failed")
		err = driveChildRekey(t, s, old, func(remove *localRequest) {
			remove.result <- requestResult{err: failed}
		})
		if !errors.Is(err, failed) {
			t.Fatalf("the caller received %v, want the retirement error", err)
		}
		if retireErr != err.Error() {
			t.Fatalf("retirement event error = %q, want %q", retireErr, err)
		}
		if _, err := s.settleChildRekeys(r, s.childRetry.unsettled()); err != nil {
			t.Fatal(err)
		}
		if replacement := s.Child(); replacement.LocalSPI == old.LocalSPI || replacement.RemoteSPI != old.RemoteSPI+1 ||
			r.failures != 0 || !s.childRetry.opens().Equal(opens) {
			t.Fatalf("replacement SPI %08x/%08x, failures %d, admission %v, want unchanged %v", replacement.LocalSPI, replacement.RemoteSPI, r.failures, s.childRetry.opens(), opens)
		}
		want := []string{
			"ike.rekey.started > sa=child",
			"ike.rekey.completed > sa=child suite=aes128gcm",
			"ike.rekey.retire_failed > sa=child",
		}
		if got := events.recorded(); !slices.Equal(got, want) {
			t.Fatalf("rekey events = %q, want %q", got, want)
		}
		s.childRetry.end(childOutcome{s.currentChildGeneration(), errors.New("next local rekey failed")})
		now := time.Now()
		if _, err := s.settleChildRekeys(r, s.childRetry.unsettled()); err != nil {
			t.Fatal(err)
		}
		if got := r.deadline.Sub(now); got != DefaultRetryFirst {
			t.Fatalf("retry after a locally installed replacement = %v, want %v", got, DefaultRetryFirst)
		}
	})(t)
}

// RFC 7296 section 3.2: "all implementations MUST understand all payload types defined in this document"
// this end understands every payload type RFC 7296 defines and the Encrypted Fragment payload of RFC 7383, and no other
func TestSupportedPayloadTypeNamesEveryTypeThisEndUnderstands(t *testing.T) {
	understood := []PayloadType{PayloadSA, PayloadKE, PayloadIDi, PayloadIDr, PayloadCERT, PayloadCERTREQ, PayloadAUTH, PayloadNonce,
		PayloadN, PayloadD, PayloadV, PayloadTSi, PayloadTSr, PayloadSK, PayloadCP, PayloadEAP, PayloadSKF}
	for value := range 256 {
		payloadType := PayloadType(value)
		if got := supportedPayloadType(payloadType); got != slices.Contains(understood, payloadType) {
			t.Errorf("payload type %d is understood %v", payloadType, got)
		}
	}
}

func TestStaleChildFailuresBackOffTheSessionAcrossGenerations(t *testing.T) {
	for _, row := range []struct {
		name string
		err  error
	}{
		{"ordinary", errors.New("local rekey failure")},
		{"temporary failure", &rejectedError{notify: Notify{Type: N_TEMPORARY_FAILURE}}},
	} {
		t.Run(row.name, bubble.Run(func(t *testing.T) {
			work, r := localChildSchedule(t, time.Hour)
			s := work.session
			s.timing.RekeyRetryInitial, s.timing.RekeyRetryMax = DefaultRetryFirst, DefaultRetryMax
			for _, want := range []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second} {
				previous := s.currentChildGeneration()
				advanceScheduledChild(s)
				current := s.currentChildGeneration()
				s.childRetry.end(childOutcome{previous, row.err})
				now := time.Now()
				if _, err := s.settleChildRekeys(r, s.childRetry.unsettled()); err != nil {
					t.Fatal(err)
				}
				if got := s.childRetry.opens().Sub(now); got != want {
					t.Fatalf("after stale failure on generation %d with replacement %d, admission opens in %v, want %v", previous, current, got, want)
				}
				if r.failures != 0 || r.counted != current || r.lastErr != nil || r.due || r.waiting {
					t.Fatalf("replacement %d inherits count %d, counted %v, error %v, due %t, waiting %t", current, r.failures, r.counted, r.lastErr, r.due, r.waiting)
				}
				time.Sleep(want)
			}
		}))
	}
}

func TestStaleChildFailureCountsOnlyTowardSessionBackoff(t *testing.T) {
	for _, stale := range []struct {
		name string
		err  error
	}{
		{"ordinary", errors.New("old generation failed")},
		{"temporary failure", &rejectedError{notify: Notify{Type: N_TEMPORARY_FAILURE}}},
	} {
		for _, staleFirst := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stale_first_%t", stale.name, staleFirst), bubble.Run(func(t *testing.T) {
				work, r := localChildSchedule(t, time.Hour)
				s := work.session
				s.timing.RekeyRetryInitial, s.timing.RekeyRetryMax = DefaultRetryFirst, DefaultRetryMax
				previous := s.currentChildGeneration()
				advanceScheduledChild(s)
				current := s.currentChildGeneration()
				failure := errors.New("replacement rekey failed")
				outcomes := []childOutcome{{current, failure}, {previous, stale.err}}
				if staleFirst {
					outcomes[0], outcomes[1] = outcomes[1], outcomes[0]
				}
				for _, outcome := range outcomes {
					s.childRetry.end(outcome)
				}
				now := time.Now()
				if _, err := s.settleChildRekeys(r, s.childRetry.unsettled()); err != nil {
					t.Fatal(err)
				}
				wantSchedule := now.Add(DefaultRetryFirst)
				if staleFirst {
					wantSchedule = now.Add(2 * DefaultRetryFirst)
				}
				wantAdmission := now.Add(2 * DefaultRetryFirst)
				if r.failures != 1 || r.counted != current || r.lastErr != failure ||
					!r.deadline.Equal(wantSchedule) || r.due || r.waiting || !s.childRetry.opens().Equal(wantAdmission) || s.temporary.child != 0 {
					t.Fatalf("replacement %d has count %d, error %v, deadline %v, due %t, waiting %t, admission %v, streak %+v, want one failure due %v and session opens %v",
						r.counted, r.failures, r.lastErr, r.deadline, r.due, r.waiting, s.childRetry.opens(), s.temporary, wantSchedule, wantAdmission)
				}
				time.Sleep(2 * DefaultRetryFirst)
				s.childRetry.end(childOutcome{current, failure})
				now = time.Now()
				if _, err := s.settleChildRekeys(r, s.childRetry.unsettled()); err != nil {
					t.Fatal(err)
				}
				if want := now.Add(4 * DefaultRetryFirst); r.failures != 2 || !r.deadline.Equal(want) || !s.childRetry.opens().Equal(want) {
					t.Fatalf("the next failure left %d replacement failures, deadline %v and admission %v, want two failures and %v", r.failures, r.deadline, s.childRetry.opens(), want)
				}
			}))
		}
	}
}

func TestChildRetryBackoffAccumulatesMixedFailures(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		work, r := localChildSchedule(t, time.Hour)
		s := work.session
		s.timing.RekeyRetryInitial, s.timing.RekeyRetryMax = DefaultRetryFirst, DefaultRetryMax
		ordinary := errors.New("local rekey failure")
		refusal := &rejectedError{notify: Notify{Type: N_TEMPORARY_FAILURE}}
		for i, err := range []error{ordinary, refusal, ordinary} {
			advanceScheduledChild(s)
			generation := s.currentChildGeneration()
			now := time.Now()
			s.childRetry.end(childOutcome{generation, err})
			if _, settled := s.settleChildRekeys(r, s.childRetry.unsettled()); settled != nil {
				t.Fatal(settled)
			}
			want := DefaultRetryFirst << i
			if got := r.deadline.Sub(now); got != want || !s.childRetry.opens().Equal(r.deadline) {
				t.Fatalf("generation %d failed with %v: retry %v, admission %v, want both after %v", generation, err, got, s.childRetry.opens(), want)
			}
			if r.failures != 1 || r.counted != generation || r.lastErr != err {
				t.Fatalf("generation %d inherited count %d on %v with error %v", generation, r.failures, r.counted, r.lastErr)
			}
			time.Sleep(want)
		}
	})(t)
}

func TestChildRetryBackoffSurvivesRepeatedPeerRekeys(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		work, r := localChildSchedule(t, time.Hour)
		s := work.session
		s.timing.RekeyRetryInitial, s.timing.RekeyRetryMax = DefaultRetryFirst, DefaultRetryMax
		refusal := &rejectedError{notify: Notify{Type: N_TEMPORARY_FAILURE}}
		first := time.Now()
		for _, want := range []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second, 80 * time.Second, 160 * time.Second, 5 * time.Minute} {
			advanceScheduledChild(s)
			generation := s.currentChildGeneration()
			now := time.Now()
			s.childRetry.end(childOutcome{generation, refusal})
			if _, err := s.settleChildRekeys(r, s.childRetry.unsettled()); err != nil {
				t.Fatal(err)
			}
			if got := r.deadline.Sub(now); got != want {
				t.Fatalf("generation %d refused at %v: retry in %v, want %v", generation, now, got, want)
			}
			if r.failures != 1 || r.counted != generation || !s.childRetry.opens().Equal(r.deadline) {
				t.Fatalf("generation %d: count %d on %v, deadline %v, session admission %v", generation, r.failures, r.counted, r.deadline, s.childRetry.opens())
			}
			if s.temporary.child != generation || !s.temporary.since.Equal(now) {
				t.Fatalf("generation %d: refusal streak %+v, want this generation from %v", generation, s.temporary, now)
			}
			if generation == 7 && now.Sub(first) < temporaryFailureSpan {
				t.Fatalf("the seventh refusal happened after %v, want past the refusal span", now.Sub(first))
			}
			time.Sleep(want)
		}
	})(t)
}

func TestRekeyRetryDelay(t *testing.T) {
	s := &Session{
		timing:            RekeyTiming{RekeyRetryInitial: 5 * time.Second, RekeyRetryMax: time.Minute},
		rekeyJitterSource: func(time.Duration) (time.Duration, error) { return 0, nil },
	}
	for _, test := range []struct {
		failures uint
		want     time.Duration
	}{
		{1, 5 * time.Second},
		{2, 10 * time.Second},
		{3, 20 * time.Second},
		{4, 40 * time.Second},
		{5, time.Minute},
		{6, time.Minute},
	} {
		if got := s.rekeyRetryDelay(test.failures); got != test.want {
			t.Errorf("retry delay after %d failures = %s, want %s", test.failures, got, test.want)
		}
	}
}

// Two ends of a simultaneous rekey fail at the same instant and reset the same
// backoff, so an unjittered retry collides again on every attempt.
func TestRekeyRetryDelayIsSpreadOverUpperHalfOfWindow(t *testing.T) {
	s := seamed(&Session{timing: RekeyTiming{RekeyRetryInitial: 5 * time.Second, RekeyRetryMax: time.Minute}})
	seen := make(map[time.Duration]bool)
	for range 64 {
		got := s.rekeyRetryDelay(3)
		if got < 10*time.Second || got > 20*time.Second {
			t.Fatalf("retry delay = %s, want it within 10s..20s", got)
		}
		seen[got] = true
	}
	if len(seen) < 32 {
		t.Fatalf("64 draws produced %d distinct delays, want a spread", len(seen))
	}
}

func TestRequestRetransmitDelayIsExponential(t *testing.T) {
	want := []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 32 * time.Second}
	for i, delay := range want {
		if got := retransmitDelay(requestTimeout, i+1); got != delay {
			t.Fatalf("attempt %d delay = %v, want %v", i+1, got, delay)
		}
	}
}

// a Delete the peer retransmits until an unanswered exchange gives up still finds the replaced IKE SA it names
func TestRetainedIKESAOutlastsAnUnansweredExchange(t *testing.T) {
	var budget time.Duration
	for attempt := range maxRetransmits {
		budget += retransmitDelay(requestTimeout, attempt+1)
	}
	if retainedContextDeadline <= budget {
		t.Errorf("a replaced IKE SA is kept %s, within the %s an unanswered exchange retransmits for", retainedContextDeadline, budget)
	}
}

func silentPeerSession(t *testing.T, setup func(*Session)) (*Session, *Session, <-chan error) {
	t.Helper()
	h := newResponderHarness(t, nil)
	s, peer := dialPaused(t, h, h.peerConfig())
	s.activeClock = func() time.Duration { return time.Since(s.started) }
	s.noteActive()
	t.Cleanup(func() {
		s.Mux().Close()
		peer.Mux().Close()
	})
	if setup != nil {
		setup(s)
	}
	run := runSession(t, s)
	synctest.Wait()
	return s, peer, run
}

func countUnansweredChildRekey(t *testing.T, s, peer *Session, run <-chan error, tick <-chan time.Time, onTick func(), onSend func(int)) int {
	t.Helper()
	const timeout = 10 * time.Minute
	rekey := make(chan error, 1)
	go func() { rekey <- s.RekeyChild() }()
	t.Cleanup(func() {
		s.Mux().Close()
		<-rekey
	})
	deadline := time.After(timeout)
	sends := 0
	for {
		select {
		case <-tick:
			onTick()
		case <-peer.Mux().IKE():
			sends++
			if onSend != nil {
				onSend(sends)
			}
		case <-run:
			return sends
		case <-deadline:
			t.Fatal("unanswered request did not end the session")
		}
	}
}

func TestRunCountsTrafficBeforeRequestBudget(t *testing.T) {
	const trafficInterval = time.Second
	// the limits page allows at most 10 seconds before the loop notices ESP
	const noticeWithin = 10 * time.Second
	for _, test := range []struct {
		name    string
		traffic bool
		sends   int
		elapsed time.Duration
	}{
		// the limits page gives an unanswered request 20 sends over 542 seconds with traffic, or 5 over 62 without
		{"busy", true, 20, 542 * time.Second},
		{"silent", false, 5, 62 * time.Second},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			passes := 0
			// allow the initial idle pass and local-request wake besides sends and interval wakes
			passLimit := 2 + test.sends + int(test.elapsed/noticeWithin)
			s, peer, run := silentPeerSession(t, func(s *Session) {
				s.clock = func() time.Time {
					passes++
					if passes > passLimit {
						s.Mux().Close()
					}
					return time.Now()
				}
			})
			started := time.Now()
			ticker := time.NewTicker(trafficInterval)
			defer ticker.Stop()
			sends := countUnansweredChildRekey(t, s, peer, run, ticker.C, func() {
				if test.traffic {
					s.NoteTraffic()
					synctest.Wait()
					if !s.Active() {
						t.Errorf("session inactive at %s while ESP flowed", time.Since(started))
					}
					if age := time.Since(s.started) - time.Duration(s.lastActive.Load()-1); age > noticeWithin {
						t.Errorf("traffic sampled %s ago, beyond %s", age, noticeWithin)
					}
				}
			}, nil)
			if sends != test.sends {
				t.Errorf("sent %d requests, want %d", sends, test.sends)
			}
			if elapsed := time.Since(started); elapsed != test.elapsed {
				t.Errorf("failed after %s, want %s", elapsed, test.elapsed)
			}
		}))
	}
}

func TestRunChecksAndEndsASilentPeerWithinTheDocumentedTimes(t *testing.T) {
	const slack = time.Second
	for _, at := range []time.Duration{0, time.Nanosecond, 10*time.Second - time.Nanosecond} {
		t.Run(at.String(), bubble.Run(func(t *testing.T) {
			s, peer, run := silentPeerSession(t, nil)
			started := time.Now()
			// the limits page gives a check after 10 seconds without authenticated IKE,
			// failure after 72 and a live window of 20 from the last proof
			wantFirst, wantEnd, wantLive := 10*time.Second, 72*time.Second, 20*time.Second
			if at > 0 {
				time.Sleep(at)
				s.NoteTraffic()
				// ESP between wakes puts the check and failure bounds at 20 and 82 seconds
				wantFirst, wantEnd, wantLive = 20*time.Second, 82*time.Second, at+20*time.Second
			}
			if _, err := recvIKEUntil(peer.Mux(), started.Add(wantFirst+slack)); err != nil {
				t.Fatal(err)
			}
			first := time.Now()
			if elapsed := first.Sub(started.Add(at)); elapsed != wantFirst-at {
				t.Errorf("first check after %s of silence, want %s", elapsed, wantFirst-at)
			}
			time.Sleep(time.Until(started.Add(wantLive - time.Nanosecond)))
			if !s.Active() {
				t.Error("session became inactive before its live window ended")
			}
			time.Sleep(time.Nanosecond)
			if s.Active() {
				t.Error("session stayed active past its live window")
			}
			for range maxRetransmits - 1 {
				if _, err := recvIKEUntil(peer.Mux(), started.Add(wantEnd+slack)); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case <-run:
				if elapsed := time.Since(started.Add(at)); elapsed != wantEnd-at {
					t.Errorf("session ended after %s of silence, want %s", elapsed, wantEnd-at)
				}
			case <-time.After(time.Until(started.Add(wantEnd + slack))):
				t.Fatal("silent peer did not exhaust its liveness check")
			}
		}))
	}
}

func TestRunKeepsRequestAliveOnlyWithRecentlyTakenTraffic(t *testing.T) {
	// a wake between the interval ticks shifts the next pass off their grid
	const wakeAfter = 12 * time.Second
	// the limits page says ESP younger than 10 seconds always keeps the longer schedule
	const recent = 10 * time.Second
	// ESP at least 20 seconds old never keeps that schedule
	const stale = 20 * time.Second
	for _, test := range []struct {
		name  string
		wake  time.Duration
		age   time.Duration
		sends int
	}{
		{"recent", wakeAfter, recent - time.Nanosecond, 20},
		{"past-recent", wakeAfter, recent + time.Nanosecond, 5},
		{"taken-within-interval", wakeAfter + time.Nanosecond, stale - 2*time.Nanosecond, 20},
		{"taken-too-early", wakeAfter + time.Nanosecond, stale, 5},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			s, peer, run := silentPeerSession(t, nil)
			var lastTraffic time.Time
			sends := countUnansweredChildRekey(t, s, peer, run, nil, nil, func(sends int) {
				if sends < maxRetransmits {
					return
				}
				sent := time.Now()
				wake := sent.Add(test.wake)
				traffic := sent.Add(retransmitDelay(requestTimeout, maxRetransmits) - test.age)
				note := func() {
					time.Sleep(time.Until(traffic))
					s.NoteTraffic()
					lastTraffic = time.Now()
				}
				if traffic.Before(wake) {
					note()
				}
				time.Sleep(time.Until(wake))
				// checking unchanged suites shifts the next pass without authenticating traffic
				s.SuitesChanged()
				synctest.Wait()
				if !traffic.Before(wake) {
					note()
				}
			})
			if age := time.Since(lastTraffic); age != test.age {
				t.Errorf("last ESP was %s before the decision, want %s", age, test.age)
			}
			if sends != test.sends {
				t.Errorf("sent %d requests with ESP %s before the decision, want %d", sends, test.age, test.sends)
			}
		}))
	}
}

func TestNoteTrafficCoalescesPacketsUntilRunConsumesThem(t *testing.T) {
	var s Session
	for range 1000 {
		s.NoteTraffic()
	}
	if s.trafficSeen.Swap(nil) == nil {
		t.Fatal("authenticated traffic was not recorded")
	}
	if s.trafficSeen.Swap(nil) != nil {
		t.Fatal("traffic indication was not consumed")
	}
	s.NoteTraffic()
	if s.trafficSeen.Swap(nil) == nil {
		t.Fatal("traffic after consumption was not recorded")
	}
}

// a request whose first send fails is pending with that attempt spent
func TestStartRequestConsumesMessageIDWhetherOrNotItsSendGoesOut(t *testing.T) {
	bubble.Run(testStartRequestConsumesMessageIDWhetherOrNotItsSendGoesOut)(t)
}

func testStartRequestConsumesMessageIDWhetherOrNotItsSendGoesOut(t *testing.T) {
	mux, _ := lifecycleMuxes(t)
	ctx := &ikeContext{
		suite: SASuite{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 128},
		skei:  make([]byte, 20), spiI: 1, spiR: 2, nextLocalMID: 7,
	}
	s := seamed(&Session{mux: mux, current: ctx})
	if _, err := s.startRequest(&localRequest{exchange: INFORMATIONAL}); err != nil {
		t.Fatal(err)
	}
	if ctx.nextLocalMID != 8 {
		t.Fatalf("Message ID after successful send = %d, want 8", ctx.nextLocalMID)
	}

	failedCtx := &ikeContext{
		suite: SASuite{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 128},
		skei:  make([]byte, 20), spiI: 3, spiR: 4, nextLocalMID: 11,
	}
	failed := seamed(&Session{mux: unsendableMux(t), current: failedCtx})
	pending, err := failed.startRequest(&localRequest{exchange: INFORMATIONAL})
	if err != nil {
		t.Fatalf("a request whose send failed was refused rather than left pending: %v", err)
	}
	if failedCtx.nextLocalMID != 12 || pending.msgID != 11 {
		t.Fatalf("the request took Message ID %d and left %d next, want 11 and 12", pending.msgID, failedCtx.nextLocalMID)
	}
	if pending.sent != 1 || pending.attempts != 1 || failed.sendFailures != 1 {
		t.Errorf("the failed send counted %d sends and %d attempts with %d failures, want one of each", pending.sent, pending.attempts, failed.sendFailures)
	}
}

// unsendableMux sends to port zero, which linux and darwin both refuse
func unsendableMux(t *testing.T) *transport.Mux {
	t.Helper()
	mux, err := listenHub(t).NewMux(net.IPv4(127, 0, 0, 1), 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := mux.SendIKE([]byte("refused")); err == nil {
		t.Fatal("a send to port zero went out, so this mux proves nothing")
	}
	return mux
}

func TestMessageIDExhaustionCannotWrap(t *testing.T) {
	t.Run("local request", bubble.Run(func(t *testing.T) {
		mux, _ := lifecycleMuxes(t)
		ctx := &ikeContext{nextLocalMID: maxMessageID}
		s := seamed(&Session{mux: mux, current: ctx, requests: make(chan *localRequest, 1)})
		runDone := make(chan error, 1)
		go func() { runDone <- s.Run(context.Background()) }()
		if _, err := s.request(INFORMATIONAL, nil); !errors.Is(err, errMessageIDExhausted) {
			t.Fatalf("request error = %v", err)
		}
		if ctx.nextLocalMID != maxMessageID {
			t.Fatalf("local Message ID wrapped to %d", ctx.nextLocalMID)
		}
		if err := <-runDone; !errors.Is(err, errMessageIDExhausted) {
			t.Fatalf("Run error = %v", err)
		}
		if !mux.IsClosed() {
			t.Fatal("IKE SA remained open at local Message ID exhaustion")
		}
	}))

	t.Run("peer request", bubble.Run(func(t *testing.T) {
		mux, elsewhere := lifecycleMuxes(t)
		configured := mux.Endpoint().String()
		suite := SASuite{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 128}
		ctx := &ikeContext{
			suite: suite, spiI: 1, spiR: 2, sker: make([]byte, 20),
			nextPeerMID: maxMessageID,
		}
		moves := &recorder{}
		s := &Session{mux: mux, current: ctx, events: moves.record}
		request, err := EncryptMessage(suite, ctx.sker, Header{
			SPIInitiator: 1, SPIResponder: 2, ExchangeType: INFORMATIONAL,
			MessageID: maxMessageID,
		}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		var pending *pendingRequest
		if !s.dispatch(request, elsewhere.Endpoint(), &pending) {
			t.Fatal("exhausting peer request was not authenticated")
		}
		if ctx.nextPeerMID != maxMessageID {
			t.Fatalf("peer Message ID wrapped to %d", ctx.nextPeerMID)
		}
		if !mux.IsClosed() {
			t.Fatal("IKE SA remained open at peer Message ID exhaustion")
		}
		if got := recordedMoves(moves); len(got) != 0 || mux.Endpoint().String() != configured {
			t.Errorf("the closing request moved the session to %s and recorded the moves %q, want %s and none", mux.Endpoint(), got, configured)
		}
	}))
}

// acceptedMux is the mux a responder makes from a datagram configured sent
func acceptedMux(t *testing.T, configured *transport.MemoryConn, spiI uint64) *transport.Mux {
	t.Helper()
	hub := listenHub(t)
	unclaimed := hub.Listen()
	opening := make([]byte, 28)
	binary.BigEndian.PutUint64(opening[:8], spiI)
	to := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: hub.LocalAddr().(*net.UDPAddr).Port}
	if _, err := configured.WriteToUDP(withNonESPMarker(opening), to); err != nil {
		t.Fatal(err)
	}
	select {
	case first := <-unclaimed:
		mux, err := hub.NewMuxTo(first.Endpoint)
		if err != nil {
			t.Fatal(err)
		}
		return mux
	case <-time.After(answerBudget):
		t.Fatal("the opening datagram never arrived")
		return nil
	}
}

func recordedKind(r *recorder, kind string) int {
	count := 0
	for _, line := range r.recorded() {
		if strings.HasPrefix(line, kind+" ") {
			count++
		}
	}
	return count
}

func TestReplayedRequestDoesNotRefreshOrAdoptEndpoint(t *testing.T) {
	bubble.Run(testReplayedRequestDoesNotRefreshOrAdoptEndpoint)(t)
}

func testReplayedRequestDoesNotRefreshOrAdoptEndpoint(t *testing.T) {
	configured := listenPeer(t)
	rebound := listenPeer(t)

	ikeCtx := testContext()
	mux := acceptedMux(t, configured, ikeCtx.spiI)
	defer mux.Close()
	moves := &recorder{}
	s := &Session{mux: mux, current: ikeCtx, events: moves.record}
	if err := mux.RegisterIKE(ikeCtx.spiI); err != nil {
		t.Fatal(err)
	}

	dst := muxLoopback(mux)
	dispatchFrom := func(peer *transport.MemoryConn, request []byte) bool {
		t.Helper()
		if _, err := peer.WriteToUDP(withNonESPMarker(request), dst); err != nil {
			t.Fatal(err)
		}
		raw, source, err := mux.RecvIKEFromUntil(time.Now().Add(answerBudget))
		if err != nil {
			t.Fatal(err)
		}
		var pending *pendingRequest
		return s.dispatch(raw, source, &pending)
	}

	request, err := EncryptMessage(ikeCtx.suite, ikeCtx.sker, Header{
		SPIInitiator: ikeCtx.spiI,
		SPIResponder: ikeCtx.spiR,
		ExchangeType: INFORMATIONAL,
		MessageID:    0,
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !dispatchFrom(configured, request) {
		t.Fatal("fresh request was not reported as peer activity")
	}
	response := readFrom(t, configured)
	if got := recordedMoves(moves); len(got) != 0 {
		t.Errorf("a request from where the session already sends recorded the moves %q", got)
	}

	if dispatchFrom(rebound, request) {
		t.Fatal("replayed request was reported as fresh peer activity")
	}
	if replayResponse := readFrom(t, rebound); !bytes.Equal(replayResponse, response) {
		t.Fatal("replayed request did not receive the cached response")
	}
	if err := mux.SendIKE([]byte("probe")); err != nil {
		t.Fatal(err)
	}
	if got := readFrom(t, configured); string(got) != "probe" {
		t.Fatalf("packet after replay = %q, want configured endpoint", got)
	}

	freshRequest, err := EncryptMessage(ikeCtx.suite, ikeCtx.sker, Header{
		SPIInitiator: ikeCtx.spiI,
		SPIResponder: ikeCtx.spiR,
		ExchangeType: INFORMATIONAL,
		MessageID:    1,
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !dispatchFrom(rebound, freshRequest) {
		t.Fatal("fresh request from rebound endpoint was not reported as peer activity")
	}
	_ = readFrom(t, rebound)
	if err := mux.SendIKE([]byte("future")); err != nil {
		t.Fatal(err)
	}
	if got := readFrom(t, rebound); string(got) != "future" {
		t.Fatalf("packet after fresh request = %q, want rebound endpoint", got)
	}
	if got, want := recordedMoves(moves), []string{movedTo(rebound, "request")}; !slices.Equal(got, want) {
		t.Errorf("the session recorded the moves %q, want %q, the one a fresh request from a new endpoint made", got, want)
	}
}

// recordedMoves is the attributes of each ike.endpoint.moved r recorded
func recordedMoves(r *recorder) []string {
	var moves []string
	for _, line := range r.recorded() {
		if fields := strings.Fields(line); fields[0] == "ike.endpoint.moved" {
			moves = append(moves, strings.Join(fields[2:], " "))
		}
	}
	return moves
}

// movedTo is the attributes of a move to peer that a packet of the kind made
func movedTo(peer *transport.MemoryConn, packet string) string {
	return "endpoint=" + peer.LocalAddr().String() + " packet=" + packet
}

// answeredSession is a session on the network in memory that sends to configured and asks its peer, who answers from wherever a test says
type answeredSession struct {
	s          *Session
	ctx        *ikeContext
	configured *transport.MemoryConn
	moves      *recorder
	pending    *pendingRequest
}

func newAnsweredSession(t *testing.T) *answeredSession {
	t.Helper()
	configured := listenPeer(t)
	ctx := testContext()
	mux := acceptedMux(t, configured, ctx.spiI)
	t.Cleanup(func() { mux.Close() })
	if err := mux.RegisterIKE(ctx.spiI); err != nil {
		t.Fatal(err)
	}
	moves := &recorder{}
	return &answeredSession{s: seamed(&Session{mux: mux, current: ctx, fragments: true, events: moves.record}), ctx: ctx, configured: configured, moves: moves}
}

// ask starts a liveness check, which configured reads
func (a *answeredSession) ask(t *testing.T) {
	t.Helper()
	pending, err := a.s.startRequest(&localRequest{exchange: INFORMATIONAL, context: a.ctx, dpd: true, result: make(chan requestResult, 1)})
	if err != nil {
		t.Fatal(err)
	}
	a.pending = pending
	readFrom(t, a.configured)
}

// answer is the peer's empty answer at mid
func (a *answeredSession) answer(t *testing.T, mid uint32) []byte {
	t.Helper()
	raw, err := EncryptMessage(a.ctx.suite, a.ctx.sker, a.answerHeader(mid), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (a *answeredSession) answerHeader(mid uint32) Header {
	return Header{SPIInitiator: a.ctx.spiI, SPIResponder: a.ctx.spiR, ExchangeType: INFORMATIONAL, Flags: FlagResponse, MessageID: mid}
}

// arrive hands dispatch raw as it came from peer, and reports whether dispatch took it as a fresh message
func (a *answeredSession) arrive(t *testing.T, peer *transport.MemoryConn, raw []byte) bool {
	t.Helper()
	if _, err := peer.WriteToUDP(withNonESPMarker(raw), muxLoopback(a.s.mux)); err != nil {
		t.Fatal(err)
	}
	got, source, err := a.s.mux.RecvIKEFromUntil(time.Now().Add(answerBudget))
	if err != nil {
		t.Fatal(err)
	}
	return a.s.dispatch(got, source, &a.pending)
}

// sendsTo fails the test unless the session's next send reaches peer
func (a *answeredSession) sendsTo(t *testing.T, peer *transport.MemoryConn) {
	t.Helper()
	if err := a.s.mux.SendIKE([]byte("next")); err != nil {
		t.Fatal(err)
	}
	if got := readFrom(t, peer); string(got) != "next" {
		t.Fatalf("%s read %q, want the session's next send", peer.LocalAddr(), got)
	}
}

// readFrom is the IKE message peer reads next
func readFrom(t *testing.T, peer *transport.MemoryConn) []byte {
	t.Helper()
	buf := make([]byte, 65536)
	if err := peer.SetReadDeadline(time.Now().Add(answerBudget)); err != nil {
		t.Fatal(err)
	}
	n, _, err := peer.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("%s read nothing: %v", peer.LocalAddr(), err)
	}
	return slices.Clone(buf[NonESPMarkerLen:n])
}

// RFC 7296 section 2.23: "SHOULD send all packets (including retransmission packets) to the IP address and port in the validated packet"
// the authenticated answer to this end's own request is such a packet, and moves the session as a fresh request does
func TestAnswerFromANewAddressMovesTheSession(t *testing.T) {
	bubble.Run(testAnswerFromANewAddressMovesTheSession)(t)
}

func testAnswerFromANewAddressMovesTheSession(t *testing.T) {
	a := newAnsweredSession(t)
	rebound := listenPeer(t)
	a.ask(t)
	if !a.arrive(t, rebound, a.answer(t, a.pending.msgID)) || a.pending != nil {
		t.Fatal("the answer to the liveness check was not taken")
	}
	a.sendsTo(t, rebound)
	if got, want := recordedMoves(a.moves), []string{movedTo(rebound, "response")}; !slices.Equal(got, want) {
		t.Errorf("the session recorded the moves %q, want %q", got, want)
	}
}

// a retained or colliding IKE SA shares the session's mux with the current one, so the authenticated answer to this end's own request on it moves the session as one on the current IKE SA does
func TestAnswerOnARetainedIKESAMovesTheSession(t *testing.T) {
	for name, retain := range map[string]func(*Session, *ikeContext){
		"old":       func(s *Session, ctx *ikeContext) { s.old = ctx },
		"collision": func(s *Session, ctx *ikeContext) { s.collision = ctx },
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			a := newAnsweredSession(t)
			rebound := listenPeer(t)
			retained := testContext()
			retained.spiI, retained.spiR = 0x2122232425262728, 0x3132333435363738
			if err := a.s.mux.RegisterIKE(retained.spiI); err != nil {
				t.Fatal(err)
			}
			retain(a.s, retained)
			a.ctx = retained
			a.ask(t)
			if !a.arrive(t, rebound, a.answer(t, a.pending.msgID)) || a.pending != nil {
				t.Fatal("the answer on the retained IKE SA was not taken")
			}
			a.sendsTo(t, rebound)
			if got, want := recordedMoves(a.moves), []string{movedTo(rebound, "response")}; !slices.Equal(got, want) {
				t.Errorf("the session recorded the moves %q, want %q", got, want)
			}
		}))
	}
}

// RFC 7296 section 2.23: "dynamic address update should only be done in response to a new packet"
// an answer is new only as the match for the one request outstanding, so an answer again after the match, one that does not authenticate and one at another Message ID move nothing
func TestAnswerToNothingMovesNothing(t *testing.T) {
	for name, stale := range map[string]func(*testing.T, *answeredSession) []byte{
		"answer again after its request cleared": func(t *testing.T, a *answeredSession) []byte {
			answer := a.answer(t, a.pending.msgID)
			if !a.arrive(t, a.configured, answer) || a.pending != nil {
				t.Fatal("the answer to the liveness check was not taken")
			}
			return answer
		},
		"answer with a flipped ICV": func(t *testing.T, a *answeredSession) []byte {
			forged := a.answer(t, a.pending.msgID)
			forged[len(forged)-1] ^= 1
			return forged
		},
		"answer at another Message ID": func(t *testing.T, a *answeredSession) []byte {
			return a.answer(t, a.pending.msgID+1)
		},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			a := newAnsweredSession(t)
			elsewhere := listenPeer(t)
			a.ask(t)
			if a.arrive(t, elsewhere, stale(t, a)) {
				t.Error("dispatch took the answer as a fresh message")
			}
			a.sendsTo(t, a.configured)
			if got := recordedMoves(a.moves); len(got) != 0 {
				t.Errorf("the session recorded the moves %q, want none", got)
			}
		}))
	}
}

// a fragmented answer authenticates only whole, so it moves the session once it completes, to where the fragment that completed it came from
func TestFragmentedAnswerMovesOnceWhole(t *testing.T) {
	bubble.Run(testFragmentedAnswerMovesOnceWhole)(t)
}

func testFragmentedAnswerMovesOnceWhole(t *testing.T) {
	a := newAnsweredSession(t)
	between, rebound := listenPeer(t), listenPeer(t)
	a.ask(t)
	cut := cutInto(t, a.ctx.suite, a.ctx.sker, a.answerHeader(a.pending.msgID), []RawPayload{bulkyStatus(2000)}, 839)
	if len(cut) != 3 {
		t.Fatalf("the answer went in %d fragments, want 3", len(cut))
	}
	for i, from := range []*transport.MemoryConn{a.configured, between} {
		if a.arrive(t, from, cut[i]) || a.pending == nil {
			t.Fatalf("fragment %d of 3 completed the answer", i+1)
		}
		a.sendsTo(t, a.configured)
	}
	if !a.arrive(t, rebound, cut[2]) || a.pending != nil {
		t.Fatal("the last fragment did not complete the answer")
	}
	a.sendsTo(t, rebound)
	if got, want := recordedMoves(a.moves), []string{movedTo(rebound, "response")}; !slices.Equal(got, want) {
		t.Errorf("the session recorded the moves %q, want %q", got, want)
	}
}

// RFC 7296 section 2.3: "This Notify message MUST NOT be sent in a response" and "the invalid request MUST NOT be acknowledged."
// a request at a Message ID ahead of the window is dropped unanswered and moves the window nowhere, so the request at its next Message ID is the one answered
func TestRequestAheadOfTheWindowIsNotAcknowledged(t *testing.T) {
	bubble.Run(testRequestAheadOfTheWindowIsNotAcknowledged)(t)
}

func testRequestAheadOfTheWindowIsNotAcknowledged(t *testing.T) {
	s, peer, _ := probedSession(t)
	held := s.current
	if err := s.mux.RegisterIKE(held.spiI); err != nil {
		t.Fatal(err)
	}
	runSession(t, s)
	request := func(id uint32) {
		t.Helper()
		raw, err := EncryptMessage(held.suite, held.sker, Header{SPIInitiator: held.spiI, SPIResponder: held.spiR, ExchangeType: INFORMATIONAL, MessageID: id}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := peer.WriteToUDP(withNonESPMarker(raw), muxLoopback(s.mux)); err != nil {
			t.Fatal(err)
		}
	}
	request(1)
	buf := make([]byte, 2048)
	if err := peer.SetReadDeadline(time.Now().Add(quietPeriod)); err != nil {
		t.Fatal(err)
	}
	if n, _, err := peer.ReadFromUDP(buf); err == nil {
		t.Fatalf("a request ahead of the window drew %x, want no answer", buf[NonESPMarkerLen:n])
	}
	if next := s.nextPeerMessageID(held); next != 0 {
		t.Errorf("a request ahead of the window moved it to Message ID %d", next)
	}
	request(0)
	if err := peer.SetReadDeadline(time.Now().Add(answerBudget)); err != nil {
		t.Fatal(err)
	}
	n, _, err := peer.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("the request at the window's next Message ID went unanswered: %v", err)
	}
	if header, err := decodeHeader(buf[NonESPMarkerLen:n]); err != nil || !header.IsResponse() || header.MessageID != 0 {
		t.Errorf("the request at Message ID 0 drew %+v (%v), want its answer", header, err)
	}
}

// a dialed session follows its peer to where a fresh request that passed its integrity check came from, RFC 7296 section 2.23,
// and leaves by the kernel's choice of source rather than the address the request arrived on
// linux holds all of 127.0.0.0/8 and chooses 127.0.0.1 to reach any of it, which tells the two apart
// so it runs on loopback, whose endpoints keep the address a datagram arrived on where the network in memory keeps none
func TestDialedSessionFollowsItsPeerFromTheKernelsSource(t *testing.T) {
	movedTo, arrival := net.IPv4(127, 0, 0, 1), net.IPv4(127, 0, 0, 1)
	if runtime.GOOS == "linux" {
		movedTo, arrival = net.IPv4(127, 0, 0, 2), net.IPv4(127, 0, 0, 3)
	}
	configured, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { configured.Close() })
	moved, err := net.ListenUDP("udp4", &net.UDPAddr{IP: movedTo})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { moved.Close() })
	hub, err := transport.NewHub(0, transport.Runtime{Prepare: testPrepare()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { hub.Close() })
	configuredAddr := configured.LocalAddr().(*net.UDPAddr)
	mux, err := hub.NewMux(configuredAddr.IP, configuredAddr.Port)
	if err != nil {
		t.Fatal(err)
	}
	ikeCtx := testContext()
	moves := &recorder{}
	s := &Session{mux: mux, current: ikeCtx, events: moves.record}
	if err := mux.RegisterIKE(ikeCtx.spiI); err != nil {
		t.Fatal(err)
	}
	request, err := EncryptMessage(ikeCtx.suite, ikeCtx.sker, Header{SPIInitiator: ikeCtx.spiI, SPIResponder: ikeCtx.spiR,
		ExchangeType: INFORMATIONAL}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	arrive := func(raw []byte) bool {
		t.Helper()
		if _, err := moved.WriteToUDP(withNonESPMarker(raw), &net.UDPAddr{IP: arrival, Port: muxLoopback(mux).Port}); err != nil {
			t.Fatal(err)
		}
		received, source, err := mux.RecvIKEFromUntil(time.Now().Add(answerBudget))
		if err != nil {
			t.Fatal(err)
		}
		var pending *pendingRequest
		return s.dispatch(received, source, &pending)
	}
	dialedTo := mux.Endpoint().String()
	forged := append([]byte(nil), request...)
	forged[len(forged)-1] ^= 1
	if arrive(forged) || mux.Endpoint().String() != dialedTo {
		t.Fatalf("a request that failed its integrity check moved the session to %s", mux.Endpoint())
	}
	if !arrive(request) {
		t.Fatal("a fresh request was not taken")
	}
	read := func() (string, *net.UDPAddr) {
		t.Helper()
		buf := make([]byte, 2048)
		if err := moved.SetReadDeadline(time.Now().Add(answerBudget)); err != nil {
			t.Fatal(err)
		}
		n, from, err := moved.ReadFromUDP(buf)
		if err != nil {
			t.Fatal(err)
		}
		return string(buf[NonESPMarkerLen:n]), from
	}
	if _, from := read(); !from.IP.Equal(arrival) {
		t.Errorf("the reply came from %s, want the address the request arrived on", from)
	}
	if err := mux.SendIKE([]byte("next")); err != nil {
		t.Fatal(err)
	}
	if got, from := read(); got != "next" || !from.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Errorf("the peer read %q from %s where it moved, want the next request from the kernel's choice of 127.0.0.1", got, from)
	}
	if got := recordedMoves(moves); len(got) != 1 {
		t.Errorf("the session recorded the moves %q, want one", got)
	}
}

// testContext is an SA this node dialed, keyed with zeros
func testContext() *ikeContext {
	return &ikeContext{suite: SASuite{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 128, PRFID: PRF_HMAC_SHA2_256},
		spiI: 0x0102030405060708, spiR: 0x1112131415161718, skei: make([]byte, 20), sker: make([]byte, 20)}
}

func TestAuthenticatedMalformedRequestGetsInvalidSyntax(t *testing.T) {
	bubble.Run(testAuthenticatedMalformedRequestGetsInvalidSyntax)(t)
}

func testAuthenticatedMalformedRequestGetsInvalidSyntax(t *testing.T) {
	peer := listenPeer(t)
	peerAddr := peer.LocalAddr().(*net.UDPAddr)
	mux, err := testNetwork(t).Dial(peerAddr.IP, peerAddr.Port)
	if err != nil {
		t.Fatal(err)
	}
	defer mux.Close()

	const spiI = 0x0102030405060708
	const spiR = 0x1112131415161718
	suite := SASuite{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 128, PRFID: PRF_HMAC_SHA2_256}
	ikeCtx := &ikeContext{
		suite: suite,
		spiI:  spiI,
		spiR:  spiR,
		skei:  make([]byte, 20),
		sker:  make([]byte, 20),
	}
	s := &Session{mux: mux, current: ikeCtx}
	if err := mux.RegisterIKE(spiI); err != nil {
		t.Fatal(err)
	}

	// The authenticated plaintext contains a generic payload whose declared
	// length is shorter than its four-byte header, followed by zero padding.
	request, err := encryptMessagePlaintextIV(suite, ikeCtx.sker, Header{
		SPIInitiator: spiI,
		SPIResponder: spiR,
		ExchangeType: INFORMATIONAL,
		MessageID:    0,
	}, nil, PayloadN, []byte{0, 0, 0, 3, 0}, make([]byte, 8))
	if err != nil {
		t.Fatal(err)
	}
	dst := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: mux.LocalAddr().(*net.UDPAddr).Port}
	if _, err := peer.WriteToUDP(withNonESPMarker(request), dst); err != nil {
		t.Fatal(err)
	}
	raw, source, err := mux.RecvIKEFromUntil(time.Now().Add(answerBudget))
	if err != nil {
		t.Fatal(err)
	}
	var pending *pendingRequest
	if !s.dispatch(raw, source, &pending) {
		t.Fatal("authenticated malformed request was not handled")
	}

	buf := make([]byte, 2048)
	if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	n, _, err := peer.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	responseRaw := buf[4:n]
	response, err := DecodeMessage(responseRaw)
	if err != nil {
		t.Fatal(err)
	}
	inner, err := DecryptMessage(suite, ikeCtx.skei, responseRaw, response)
	if err != nil {
		t.Fatal(err)
	}
	if len(inner) != 1 || inner[0].Type != PayloadN {
		t.Fatalf("response payloads = %#v, want INVALID_SYNTAX", inner)
	}
	notify, err := DecodeNotify(inner[0].Body)
	if err != nil || notify.Type != N_INVALID_SYNTAX {
		t.Fatalf("response notify = %#v, %v", notify, err)
	}
	if !mux.IsClosed() {
		t.Fatal("IKE SA remained open after fatal INVALID_SYNTAX")
	}
}

// RFC 7296 section 3.1: "An Encrypted payload MUST be the last payload in a packet and an Encrypted payload MUST NOT contain another Encrypted payload."
// section 2.21.3: "If a peer parsing a request notices that it is badly formatted (after it has passed the message authentication code checks and window checks) and it returns an INVALID_SYNTAX notification, then this error notification is considered fatal in both peers, meaning that the IKE SA is deleted without needing an explicit Delete payload."
// a request whose SK carries an SK payload after a Delete of the Child SA draws INVALID_SYNTAX and ends the IKE SA, and the Delete is not acted on
func TestSessionRefusesAnSKPayloadInsideAnotherWithInvalidSyntax(t *testing.T) {
	bubble.Run(testSessionRefusesAnSKPayloadInsideAnotherWithInvalidSyntax)(t)
}

func testSessionRefusesAnSKPayloadInsideAnotherWithInvalidSyntax(t *testing.T) {
	peer := listenPeer(t)
	peerAddr := peer.LocalAddr().(*net.UDPAddr)
	mux, err := testNetwork(t).Dial(peerAddr.IP, peerAddr.Port)
	if err != nil {
		t.Fatal(err)
	}
	defer mux.Close()
	held := testContext()
	s := &Session{mux: mux, current: held, child: ChildSA{LocalSPI: 0x01020304, RemoteSPI: 0x50607080}}
	if err := mux.RegisterIKE(held.spiI); err != nil {
		t.Fatal(err)
	}
	header := Header{SPIInitiator: held.spiI, SPIResponder: held.spiR, ExchangeType: INFORMATIONAL, MessageID: 0}
	request, err := EncryptMessage(held.suite, held.sker, header, nil, []RawPayload{
		{Type: PayloadD, Body: EncodeDelete(Delete{Protocol: ProtoESP, SPIs: [][]byte{binary.BigEndian.AppendUint32(nil, 0x50607080)}})},
		{Type: PayloadSK, Body: make([]byte, 24)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := peer.WriteToUDP(withNonESPMarker(request), muxLoopback(mux)); err != nil {
		t.Fatal(err)
	}
	raw, source, err := mux.RecvIKEFromUntil(time.Now().Add(answerBudget))
	if err != nil {
		t.Fatal(err)
	}
	var pending *pendingRequest
	if !s.dispatch(raw, source, &pending) {
		t.Fatal("the request was not taken as a fresh authenticated request")
	}
	buf := make([]byte, 2048)
	_ = peer.SetReadDeadline(time.Now().Add(answerBudget))
	n, _, err := peer.ReadFromUDP(buf)
	if err != nil || n <= 4 {
		t.Fatalf("the request drew no answer: %d bytes, %v", n, err)
	}
	answer, err := DecodeMessage(buf[4:n])
	if err != nil {
		t.Fatal(err)
	}
	inner, err := DecryptMessage(held.suite, held.skei, buf[4:n], answer)
	if err != nil || answer.Header.MessageID != 0 || !notified(inner, N_INVALID_SYNTAX, nil) {
		t.Errorf("the request drew %v at Message ID %d (%v), want INVALID_SYNTAX at 0", inner, answer.Header.MessageID, err)
	}
	if !mux.IsClosed() || s.child.LocalSPI != 0x01020304 {
		t.Errorf("the IKE SA is closed %v and the Child SA is %08x, want the IKE SA ended and the Child SA as it was", mux.IsClosed(), s.child.LocalSPI)
	}
}

// RFC 7296 section 3.10.1 on INVALID_SYNTAX: "Indicates the IKE message that was received was invalid because some type, length, or value was out of range or because the request was rejected for policy reasons."
// and: "To avoid leaking information to someone probing a node, this status MUST be sent in response to any error not covered by one of the other status types."
// section 2.21.3: "If a peer parsing a request notices that it is badly formatted (after it has passed the message authentication code checks and window checks) and it returns an INVALID_SYNTAX notification, then this error notification is considered fatal in both peers, meaning that the IKE SA is deleted without needing an explicit Delete payload."
// section 1.3.2 gives an IKE SA rekey request as "HDR, SK {SA, Ni, KEi}", and section 1.3.3 a Child SA rekey request as "HDR, SK {N(REKEY_SA), SA, Ni, [KEi,] TSi, TSr}"
// section 2.7: "An SA payload consists of one or more proposals."
// section 2.9: "Each TS payload contains one or more Traffic Selectors."
// section 3.9: "The size of the Nonce Data MUST be between 16 and 256 octets, inclusive."
// section 2.18 on NONE for the Diffie-Hellman transform of an IKE SA rekey: "a responder MUST NOT accept such a proposal."
// a CREATE_CHILD_SA request outside its figure, or with a payload that does not decode, an SA payload of no proposal or a TS payload of no selector, draws INVALID_SYNTAX and ends the IKE SA
// one that parses and asks for what this end does not take draws the notify that says so, and the IKE SA and its Child SA stay
func TestSessionAnswersAMalformedCreateChildSAWithInvalidSyntax(t *testing.T) {
	child := ChildSA{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 128, LocalSPI: 0x10203040, RemoteSPI: 0x50607080}
	with := func(base []RawPayload, more ...RawPayload) []RawPayload { return append(slices.Clone(base), more...) }
	without := func(base []RawPayload, gone PayloadType) []RawPayload {
		return slices.DeleteFunc(slices.Clone(base), func(payload RawPayload) bool { return payload.Type == gone })
	}
	// replaced has payload in place of the first payload of its type
	replaced := func(base []RawPayload, payload RawPayload) []RawPayload {
		out := slices.Clone(base)
		out[slices.IndexFunc(out, func(held RawPayload) bool { return held.Type == payload.Type })] = payload
		return out
	}
	rekeySA := func(protocol ProtocolID, spi []byte) RawPayload {
		return RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_REKEY_SA, Protocol: protocol, SPI: spi})}
	}
	childSA := func(transforms ...Transform) RawPayload {
		return RawPayload{Type: PayloadSA, Body: EncodeSA([]Proposal{{Number: 1, Protocol: ProtoESP, SPI: binary.BigEndian.AppendUint32(nil, 0x90a0b0c0), Transforms: transforms}})}
	}
	ke := func(group uint16, value []byte) RawPayload {
		return RawPayload{Type: PayloadKE, Body: EncodeKE(group, value)}
	}
	dh, err := GenerateDH(DH_CURVE25519)
	if err != nil {
		t.Fatal(err)
	}
	aes, noESN := Transform{Type: TransEncr, ID: ENCR_AES_GCM_16, KeyLengthBits: 128}, Transform{Type: TransESN, ID: ESN_NO}
	rekey, ikeRekey := childRekeyRequest(child.RemoteSPI), ikeRekeyRequest(t)
	// a Child SA rekey asking for a Curve25519 exchange, whose KE payload each row gives
	pfs := replaced(rekey, childSA(aes, noESN, Transform{Type: TransDH, ID: DH_CURVE25519}))
	undecodable := RawPayload{Type: PayloadN, Body: []byte{0, 0, 0}}
	// an IKE SA rekey offer whose one PRF is not the one the IKE SA keeps
	otherPRF := RawPayload{Type: PayloadSA, Body: EncodeSA([]Proposal{ikeRekeyProposal(binary.BigEndian.AppendUint64(nil, 0x2122232425262728), PRF_HMAC_SHA2_384)})}
	// an IKE SA rekey offer whose one Diffie-Hellman transform is NONE
	noneDH := ikeRekeyProposal(binary.BigEndian.AppendUint64(nil, 0x2122232425262728), PRF_HMAC_SHA2_256)
	noneDH.Transforms = append(slices.DeleteFunc(noneDH.Transforms, func(transform Transform) bool { return transform.Type == TransDH }), Transform{Type: TransDH})
	offersNoneDH := RawPayload{Type: PayloadSA, Body: EncodeSA([]Proposal{noneDH})}
	// and one that lists NONE beside Curve25519, the group of ikeRekey's KE payload
	noneBeside := noneDH
	noneBeside.Transforms = append(slices.Clone(noneDH.Transforms), Transform{Type: TransDH, ID: DH_CURVE25519})
	offersNoneBesideAGroup := RawPayload{Type: PayloadSA, Body: EncodeSA([]Proposal{noneBeside})}
	answered := func(t *testing.T, s *Session, ctx *ikeContext, response *outbound, err error, want NotifyType) Notify {
		t.Helper()
		if ended := err != nil; ended != (want == N_INVALID_SYNTAX) {
			t.Errorf("the IKE SA ended %v (%v), want %v", ended, err, want == N_INVALID_SYNTAX)
		}
		if response == nil {
			t.Fatal("the request drew no answer")
		}
		message, decodeErr := DecodeMessage(response.whole)
		if decodeErr != nil {
			t.Fatalf("the request drew no answer: %v", decodeErr)
		}
		inner, decryptErr := DecryptMessage(ctx.suite, ctx.skei, response.whole, message)
		if decryptErr != nil || message.Header.ExchangeType != CREATE_CHILD_SA || message.Header.MessageID != 5 || len(inner) != 1 || inner[0].Type != PayloadN {
			t.Fatalf("the request drew exchange %d at Message ID %d carrying %v (%v), want one notify at 5", message.Header.ExchangeType, message.Header.MessageID, inner, decryptErr)
		}
		notify, decodeErr := DecodeNotify(inner[0].Body)
		if decodeErr != nil || notify.Type != want {
			t.Errorf("the request drew notify type %d (%v), want %d", notify.Type, decodeErr, want)
		}
		if got := s.Child(); got.LocalSPI != child.LocalSPI || got.RemoteSPI != child.RemoteSPI || s.currentContext() != ctx {
			t.Errorf("the Child SA is %08x and %08x and the IKE SA current %v, want both as they were", got.LocalSPI, got.RemoteSPI, s.currentContext() == ctx)
		}
		return notify
	}
	shortSelectors := undersizedUnknownSelectorBodies()
	for name, test := range map[string]struct {
		inner []RawPayload
		want  NotifyType
	}{
		"Child SA rekey with a notify that does not decode":             {with(rekey, undecodable), N_INVALID_SYNTAX},
		"Child SA rekey with two SA payloads":                           {with(rekey, rekey[1]), N_INVALID_SYNTAX},
		"Child SA rekey with two nonces":                                {with(rekey, rekey[2]), N_INVALID_SYNTAX},
		"Child SA rekey with two TSi payloads":                          {with(rekey, rekey[3]), N_INVALID_SYNTAX},
		"Child SA rekey with two KE payloads":                           {with(pfs, ke(DH_CURVE25519, dh.PublicBytes()), ke(DH_CURVE25519, dh.PublicBytes())), N_INVALID_SYNTAX},
		"Child SA rekey with no SA payload":                             {without(rekey, PayloadSA), N_INVALID_SYNTAX},
		"Child SA rekey with no nonce":                                  {without(rekey, PayloadNonce), N_INVALID_SYNTAX},
		"Child SA rekey with no TSr payload":                            {without(rekey, PayloadTSr), N_INVALID_SYNTAX},
		"Child SA rekey with a nonce of 15 octets":                      {replaced(rekey, RawPayload{Type: PayloadNonce, Body: make([]byte, 15)}), N_INVALID_SYNTAX},
		"Child SA rekey with a nonce of 257 octets":                     {replaced(rekey, RawPayload{Type: PayloadNonce, Body: make([]byte, 257)}), N_INVALID_SYNTAX},
		"Child SA rekey whose REKEY_SA names the IKE SA":                {replaced(rekey, rekeySA(ProtoIKE, binary.BigEndian.AppendUint32(nil, child.RemoteSPI))), N_INVALID_SYNTAX},
		"Child SA rekey whose REKEY_SA SPI is 8 octets":                 {replaced(rekey, rekeySA(ProtoESP, binary.BigEndian.AppendUint64(nil, uint64(child.RemoteSPI)<<32))), N_INVALID_SYNTAX},
		"Child SA rekey whose SA payload does not decode":               {replaced(rekey, RawPayload{Type: PayloadSA, Body: []byte{0}}), N_INVALID_SYNTAX},
		"Child SA rekey whose SA payload carries no proposal":           {replaced(rekey, RawPayload{Type: PayloadSA}), N_INVALID_SYNTAX},
		"Child SA rekey whose TSi payload does not decode":              {replaced(rekey, RawPayload{Type: PayloadTSi, Body: []byte{1, 0, 0, 0}}), N_INVALID_SYNTAX},
		"Child SA rekey whose TSr payload carries no selector":          {replaced(rekey, RawPayload{Type: PayloadTSr, Body: EncodeTS(nil)}), N_INVALID_SYNTAX},
		"Child SA rekey whose TSi carries only an unknown selector":     {replaced(rekey, RawPayload{Type: PayloadTSi, Body: []byte{1, 0, 0, 0, 10, 0, 0, 5, 0xa5}}), N_TS_UNACCEPTABLE},
		"Child SA rekey whose TSr carries only unknown selectors":       {replaced(rekey, RawPayload{Type: PayloadTSr, Body: []byte{2, 0, 0, 0, 10, 0, 0, 4, 9, 0, 0, 4}}), N_TS_UNACCEPTABLE},
		"Child SA rekey whose unknown selector length is zero":          {replaced(rekey, RawPayload{Type: PayloadTSi, Body: shortSelectors[0]}), N_INVALID_SYNTAX},
		"Child SA rekey whose unknown selector length is one":           {replaced(rekey, RawPayload{Type: PayloadTSi, Body: shortSelectors[1]}), N_INVALID_SYNTAX},
		"Child SA rekey whose unknown selector length is two":           {replaced(rekey, RawPayload{Type: PayloadTSi, Body: shortSelectors[2]}), N_INVALID_SYNTAX},
		"Child SA rekey whose unknown selector length is three":         {replaced(rekey, RawPayload{Type: PayloadTSi, Body: shortSelectors[3]}), N_INVALID_SYNTAX},
		"Child SA rekey whose KE payload does not decode":               {with(pfs, RawPayload{Type: PayloadKE, Body: []byte{0, 31}}), N_INVALID_SYNTAX},
		"Child SA rekey with a KE payload in group 0":                   {with(pfs, ke(0, dh.PublicBytes())), N_INVALID_SYNTAX},
		"Child SA rekey with a KE payload in group 14 carrying nothing": {with(pfs, ke(14, nil)), N_INVALID_SYNTAX},
		"Child SA rekey with a Curve25519 value of 31 octets":           {with(pfs, ke(DH_CURVE25519, make([]byte, 31))), N_INVALID_SYNTAX},
		"Child SA rekey offering a cipher this end does not implement":  {replaced(rekey, childSA(Transform{Type: TransEncr, ID: 3}, noESN)), N_NO_PROPOSAL_CHOSEN},
		"Child SA rekey with selectors narrower than this end takes":    {replaced(rekey, RawPayload{Type: PayloadTSi, Body: narrowSelectors()}), N_TS_UNACCEPTABLE},
		"Child SA rekey whose TSr is narrower than this end takes":      {replaced(rekey, RawPayload{Type: PayloadTSr, Body: narrowSelectors()}), N_TS_UNACCEPTABLE},
		"Child SA rekey whose REKEY_SA names an AH SA":                  {replaced(rekey, rekeySA(ProtoAH, binary.BigEndian.AppendUint32(nil, child.RemoteSPI))), N_CHILD_SA_NOT_FOUND},
		"IKE SA rekey with a notify that does not decode":               {with(ikeRekey, undecodable), N_INVALID_SYNTAX},
		"IKE SA rekey with two SA payloads":                             {with(ikeRekey, ikeRekey[0]), N_INVALID_SYNTAX},
		"IKE SA rekey with two nonces":                                  {with(ikeRekey, ikeRekey[1]), N_INVALID_SYNTAX},
		"IKE SA rekey with two KE payloads":                             {with(ikeRekey, ikeRekey[2]), N_INVALID_SYNTAX},
		"IKE SA rekey with a TSi payload":                               {with(ikeRekey, RawPayload{Type: PayloadTSi, Body: fullRangeSelectors()}), N_INVALID_SYNTAX},
		"IKE SA rekey with a TSr payload":                               {with(ikeRekey, RawPayload{Type: PayloadTSr, Body: fullRangeSelectors()}), N_INVALID_SYNTAX},
		"IKE SA rekey with no nonce":                                    {without(ikeRekey, PayloadNonce), N_INVALID_SYNTAX},
		"IKE SA rekey with no KE payload":                               {without(ikeRekey, PayloadKE), N_INVALID_SYNTAX},
		"IKE SA rekey with a nonce of 15 octets":                        {replaced(ikeRekey, RawPayload{Type: PayloadNonce, Body: make([]byte, 15)}), N_INVALID_SYNTAX},
		"IKE SA rekey with a nonce of 257 octets":                       {replaced(ikeRekey, RawPayload{Type: PayloadNonce, Body: make([]byte, 257)}), N_INVALID_SYNTAX},
		"IKE SA rekey whose KE payload does not decode":                 {replaced(ikeRekey, RawPayload{Type: PayloadKE, Body: []byte{0, 31}}), N_INVALID_SYNTAX},
		"IKE SA rekey with a KE payload in group 0":                     {replaced(ikeRekey, ke(0, dh.PublicBytes())), N_INVALID_SYNTAX},
		"IKE SA rekey with a KE payload in group 14 carrying nothing":   {replaced(ikeRekey, ke(14, nil)), N_INVALID_SYNTAX},
		"IKE SA rekey with a Curve25519 value of 31 octets":             {replaced(ikeRekey, ke(DH_CURVE25519, make([]byte, 31))), N_INVALID_SYNTAX},
		"IKE SA rekey offering a PRF this end does not keep":            {replaced(ikeRekey, otherPRF), N_NO_PROPOSAL_CHOSEN},
		"IKE SA rekey offering NONE for Diffie-Hellman":                 {replaced(ikeRekey, offersNoneDH), N_NO_PROPOSAL_CHOSEN},
		"IKE SA rekey offering NONE beside Curve25519":                  {replaced(ikeRekey, offersNoneBesideAGroup), N_NO_PROPOSAL_CHOSEN},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			mux, _ := lifecycleMuxes(t)
			ctx := testContext()
			s := &Session{mux: mux, current: ctx, child: child}
			raw, err := s.handleRequest(ctx, &Header{ExchangeType: CREATE_CHILD_SA, MessageID: 5}, nil, test.inner)
			notify := answered(t, s, ctx, raw, err, test.want)
			// section 2.25: "The SA that the initiator attempted to rekey is indicated by the SPI field in the Notify payload, which is copied from the SPI field in the REKEY_SA notification."
			if test.want == N_CHILD_SA_NOT_FOUND && (notify.Protocol != ProtoAH || !bytes.Equal(notify.SPI, binary.BigEndian.AppendUint32(nil, child.RemoteSPI))) {
				t.Errorf("CHILD_SA_NOT_FOUND names protocol %d SPI %x, want the REKEY_SA's AH and %08x", notify.Protocol, notify.SPI, child.RemoteSPI)
			}
		}))
	}
	// handleRequest takes an SA payload that does not decode or carries no proposal for a Child SA's, so the IKE SA rekey's own refusals are reached directly
	for name, body := range map[string][]byte{"does not decode": {0}, "carries no proposal": nil} {
		t.Run("IKE SA rekey whose SA payload "+name, bubble.Run(func(t *testing.T) {
			mux, _ := lifecycleMuxes(t)
			ctx := testContext()
			s := &Session{mux: mux, current: ctx, child: child}
			raw, err := s.handleIKERekey(ctx, 5, replaced(ikeRekey, RawPayload{Type: PayloadSA, Body: body}))
			answered(t, s, ctx, raw, err, N_INVALID_SYNTAX)
		}))
	}
	// section 2.10's "half the key size of the negotiated pseudorandom function", under an IKE SA whose PRF is HMAC-SHA2-384 and an offer that keeps it
	for _, size := range []int{16, 23} {
		t.Run(fmt.Sprintf("IKE SA rekey under PRF_HMAC_SHA2_384 with a nonce of %d octets", size), bubble.Run(func(t *testing.T) {
			mux, _ := lifecycleMuxes(t)
			ctx := testContext()
			ctx.suite.PRFID = PRF_HMAC_SHA2_384
			s := &Session{mux: mux, current: ctx, child: child}
			raw, err := s.handleRequest(ctx, &Header{ExchangeType: CREATE_CHILD_SA, MessageID: 5}, nil, replaced(replaced(ikeRekey, otherPRF), RawPayload{Type: PayloadNonce, Body: make([]byte, size)}))
			answered(t, s, ctx, raw, err, N_INVALID_SYNTAX)
		}))
	}
}

// section 2.21.3: "If a peer parsing a request notices that it is badly formatted (after it has passed the message authentication code checks and window checks) and it returns an INVALID_SYNTAX notification, then this error notification is considered fatal in both peers, meaning that the IKE SA is deleted without needing an explicit Delete payload."
// a running session answers a CREATE_CHILD_SA request carrying two nonces with INVALID_SYNTAX and ends, and sends nothing after
func TestSessionEndsWithoutADeleteOnceItAnswersInvalidSyntax(t *testing.T) {
	bubble.Run(testSessionEndsWithoutADeleteOnceItAnswersInvalidSyntax)(t)
}

func testSessionEndsWithoutADeleteOnceItAnswersInvalidSyntax(t *testing.T) {
	peer, s := closingAfterAuth(t)
	peer.to = muxLoopback(s.mux)
	done := runSession(t, s)
	request := childRekeyRequest(0x50607080)
	peer.send(t, Header{ExchangeType: CREATE_CHILD_SA, MessageID: 0}, append(request, request[2]))
	if answer := peer.answer(t); answer.Header.ExchangeType != CREATE_CHILD_SA || answer.Header.MessageID != 0 || !notified(answer.inner, N_INVALID_SYNTAX, nil) {
		t.Fatalf("the request drew exchange %d at Message ID %d carrying %v, want INVALID_SYNTAX at 0", answer.Header.ExchangeType, answer.Header.MessageID, answer.inner)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Error("the session ended with no error")
		}
	case <-time.After(answerBudget):
		t.Fatal("the session went on after answering INVALID_SYNTAX")
	}
	if err := peer.conn.SetReadDeadline(time.Now().Add(quietPeriod)); err != nil {
		t.Fatal(err)
	}
	if n, _, err := peer.conn.ReadFromUDP(make([]byte, 2048)); err == nil {
		t.Errorf("the session sent %d more bytes after INVALID_SYNTAX, want nothing", n)
	}
}

// RFC 7296 section 2.21.4: "A peer receiving such an unprotected Notify payload MUST NOT respond and MUST NOT change the state of any existing SAs."
// an INVALID_IKE_SPI in the clear under the IKE SA's SPIs, as the answer to the exchange under way and as a request, settles nothing and draws nothing
func TestSessionTakesNothingFromANotifyInTheClear(t *testing.T) {
	bubble.Run(testSessionTakesNothingFromANotifyInTheClear)(t)
}

func testSessionTakesNothingFromANotifyInTheClear(t *testing.T) {
	peer := listenPeer(t)
	peerAddr := peer.LocalAddr().(*net.UDPAddr)
	mux, err := testNetwork(t).Dial(peerAddr.IP, peerAddr.Port)
	if err != nil {
		t.Fatal(err)
	}
	defer mux.Close()
	held := testContext()
	s := &Session{mux: mux, current: held}
	if err := mux.RegisterIKE(held.spiI); err != nil {
		t.Fatal(err)
	}
	result := make(chan requestResult, 1)
	waiting := &pendingRequest{exchange: INFORMATIONAL, result: result, context: held, msgID: 3}
	pending := waiting
	// INVALID_IKE_SPI, the notify a node sends in the clear about a message under SPIs it does not know
	invalidSPI := []RawPayload{{Type: PayloadN, Body: EncodeNotify(Notify{Type: 4})}}
	for _, flags := range []uint8{FlagResponse, 0} {
		header := Header{SPIInitiator: held.spiI, SPIResponder: held.spiR, ExchangeType: INFORMATIONAL, Flags: flags, MessageID: 3}
		if _, err := peer.WriteToUDP(withNonESPMarker(encodeTestMessage(t, header, invalidSPI)), muxLoopback(mux)); err != nil {
			t.Fatal(err)
		}
		raw, source, err := mux.RecvIKEFromUntil(time.Now().Add(answerBudget))
		if err != nil {
			t.Fatal(err)
		}
		if s.dispatch(raw, source, &pending) {
			t.Errorf("the notify in the clear with flags %#x was taken as a fresh authenticated message", flags)
		}
	}
	if pending != waiting || len(result) != 0 {
		t.Error("a notify in the clear settled the exchange under way")
	}
	_ = peer.SetReadDeadline(time.Now().Add(quietPeriod))
	if _, _, err := peer.ReadFromUDP(make([]byte, 2048)); err == nil {
		t.Error("a notify in the clear drew an answer")
	}
}

// RFC 7296 section 2.21.4: "A node receiving a suspicious message from an IP address (and port, if NAT traversal is used) with which it has an IKE SA SHOULD send an IKE Notify payload in an IKE INFORMATIONAL exchange over that SA."
// section 2.21.4: "The recipient MUST NOT change the state of any SAs as a result"
// section 3.10.1: "Unrecognized error types in a request and status types in a request or response MUST be ignored, and they should be logged."
// an INFORMATIONAL request telling this end of INVALID_SPI for the SPI its Child SA sends with and of INVALID_IKE_SPI, and carrying an error notify and a status notify of types nothing assigns, is answered empty, and the IKE SA and the Child SA stay
// the INVALID_SPI is logged with the SPI it names
func TestSessionChangesNothingForTheErrorNotifiesAPeerSends(t *testing.T) {
	bubble.Run(testSessionChangesNothingForTheErrorNotifiesAPeerSends)(t)
}

func testSessionChangesNothingForTheErrorNotifiesAPeerSends(t *testing.T) {
	lines := recordLines(t)
	peer := listenPeer(t)
	peerAddr := peer.LocalAddr().(*net.UDPAddr)
	mux, err := testNetwork(t).Dial(peerAddr.IP, peerAddr.Port)
	if err != nil {
		t.Fatal(err)
	}
	defer mux.Close()
	held := testContext()
	s := &Session{mux: mux, current: held, child: ChildSA{LocalSPI: 0x01020304, RemoteSPI: 0x50607080}}
	if err := mux.RegisterIKE(held.spiI); err != nil {
		t.Fatal(err)
	}
	header := Header{SPIInitiator: held.spiI, SPIResponder: held.spiR, ExchangeType: INFORMATIONAL, MessageID: 0}
	request, err := EncryptMessage(held.suite, held.sker, header, nil, []RawPayload{
		// INVALID_SPI, whose data section 1.5 gives as "the SPI of the invalid packet"
		{Type: PayloadN, Body: EncodeNotify(Notify{Type: 11, Data: binary.BigEndian.AppendUint32(nil, 0x50607080)})},
		// INVALID_IKE_SPI
		{Type: PayloadN, Body: EncodeNotify(Notify{Type: 4})},
		unrecognizedError,
		unrecognizedStatus,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := peer.WriteToUDP(withNonESPMarker(request), muxLoopback(mux)); err != nil {
		t.Fatal(err)
	}
	raw, source, err := mux.RecvIKEFromUntil(time.Now().Add(answerBudget))
	if err != nil {
		t.Fatal(err)
	}
	var pending *pendingRequest
	if !s.dispatch(raw, source, &pending) {
		t.Fatal("the INFORMATIONAL request was not taken")
	}
	buf := make([]byte, 2048)
	_ = peer.SetReadDeadline(time.Now().Add(answerBudget))
	n, _, err := peer.ReadFromUDP(buf)
	if err != nil || n <= 4 {
		t.Fatalf("the INFORMATIONAL request drew no answer: %d bytes, %v", n, err)
	}
	answer, err := DecodeMessage(buf[4:n])
	if err != nil {
		t.Fatal(err)
	}
	inner, err := DecryptMessage(held.suite, held.skei, buf[4:n], answer)
	if err != nil || answer.Header.MessageID != 0 || !answer.Header.IsResponse() || len(inner) != 0 {
		t.Errorf("the INFORMATIONAL request drew %v at Message ID %d (%v), want an empty answer at 0", inner, answer.Header.MessageID, err)
	}
	if mux.IsClosed() || s.child.LocalSPI != 0x01020304 || s.child.RemoteSPI != 0x50607080 {
		t.Errorf("the IKE SA is closed %v and the Child SA is %08x and %08x after the notifies, want both as they were", mux.IsClosed(), s.child.LocalSPI, s.child.RemoteSPI)
	}
	if told := lines.said(slog.LevelDebug, "ike the peer received ESP on an SPI it holds no Child SA for", "spi"); len(told) != 1 || told[0].String() != "50607080" {
		t.Errorf("the INVALID_SPI was logged with %v, want once with 50607080", told)
	}
}

// RFC 7296 section 2.5: "If an endpoint receives a message with a higher major version number, it MUST drop the message and SHOULD send an unauthenticated Notify message of type INVALID_MAJOR_VERSION containing the highest (closest) version number it supports."
// section 3.1 on the minor version: "They MUST ignore the minor version number of received messages."
// section 2.21.4: "If a response is sent, the response MUST be sent to the IP address and port from where it came with the same IKE SPIs and the Message ID copied."
// a Delete of the IKE SA at major version 3 that authenticates, sent from an address other than the peer's, is answered so in the clear at that address and not acted on, so the request at version 2.1 with the V bit and every X bit set after it takes the same Message ID
func TestSessionAnswersAHigherMajorVersionAndDropsIt(t *testing.T) {
	bubble.Run(testSessionAnswersAHigherMajorVersionAndDropsIt)(t)
}

func testSessionAnswersAHigherMajorVersionAndDropsIt(t *testing.T) {
	peer := listenPeer(t)
	peerAddr := peer.LocalAddr().(*net.UDPAddr)
	mux, err := testNetwork(t).Dial(peerAddr.IP, peerAddr.Port)
	if err != nil {
		t.Fatal(err)
	}
	defer mux.Close()
	held := testContext()
	s := &Session{mux: mux, current: held}
	if err := mux.RegisterIKE(held.spiI); err != nil {
		t.Fatal(err)
	}

	var pending *pendingRequest
	buf := make([]byte, 2048)
	sender := listenPeer(t)
	answer := func(request []byte) (bool, []byte) {
		t.Helper()
		if _, err := sender.WriteToUDP(withNonESPMarker(request), muxLoopback(mux)); err != nil {
			t.Fatal(err)
		}
		raw, source, err := mux.RecvIKEFromUntil(time.Now().Add(answerBudget))
		if err != nil {
			t.Fatal(err)
		}
		taken := s.dispatch(raw, source, &pending)
		if err := sender.SetReadDeadline(time.Now().Add(answerBudget)); err != nil {
			t.Fatal(err)
		}
		n, _, err := sender.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("the request drew no answer: %v", err)
		}
		return taken, slices.Clone(buf[4:n])
	}
	header := Header{SPIInitiator: held.spiI, SPIResponder: held.spiR, ExchangeType: INFORMATIONAL, MessageID: 0}
	deletion := sealedEdited(t, held.suite, held.sker, header, deleteIKEPayloads(), atMajorVersion3)
	taken, reply := answer(deletion)
	if taken {
		t.Fatal("the Delete at major version 3 was taken as a fresh authenticated request")
	}
	wantMajorVersionRefusal(t, reply, header)
	sender = peer
	// section 3.1 on the X bits: "'X' bits MUST be cleared when sending and MUST be ignored on receipt."
	// section 3.1 on the V bit: "Implementations of IKEv2 MUST clear this bit when sending and MUST ignore it in incoming messages."
	taken, reply = answer(sealedEdited(t, held.suite, held.sker, header, nil, atMinorVersion1WithIgnoredFlags))
	// section 2.5: "If it receives a message with a major version that it supports, it MUST respond with that version number."
	if reply[17] != 0x20 {
		t.Errorf("the answer's version octet is %#x, want 2.0", reply[17])
	}
	// section 3.1 on the I bit: "This bit MUST be set in messages sent by the original initiator of the IKE SA and MUST be cleared in messages sent by the original responder."
	if reply[19] != FlagInitiator|FlagResponse {
		t.Errorf("the answer's flags are %#x, want the Initiator and Response bits alone", reply[19])
	}
	message, err := DecodeMessage(reply)
	if err != nil {
		t.Fatal(err)
	}
	inner, err := DecryptMessage(held.suite, held.skei, reply, message)
	if !taken || err != nil || message.Header.MessageID != 0 || len(inner) != 0 {
		t.Errorf("the request at version 2.1 after it drew %v at Message ID %d (%v), want an empty answer at 0", inner, message.Header.MessageID, err)
	}
}

// RFC 7296 section 3.2 on the critical bit: "MUST be ignored by the recipient if the recipient understands the payload type code."
// section 2.5: "If the critical flag is set and the payload type is unrecognized, the message MUST be rejected"
// section 2.5: "If the critical flag is not set and the payload type is unsupported, that payload MUST be ignored."
// section 2.5: "Payloads sent in IKE response messages MUST NOT have the critical flag set."
// a request or response marking every payload critical, its SK payload, a Vendor ID and a Delete the exchange does not take among them, and adding one of a type nothing assigns unmarked, is taken as one marking none, and the answers mark nothing
// one carrying a critical payload of a type nothing assigns is refused, in the clear ahead of SK as inside it
// section 2.21.3 on errors in a response: "Because sending such error messages as an INFORMATIONAL exchange might lead to further errors that could cause loops, such errors SHOULD NOT be sent."
// so the response refused draws nothing
func TestSessionHeedsTheCriticalBitOnlyOnAnUnsupportedType(t *testing.T) {
	bubble.Run(testSessionHeedsTheCriticalBitOnlyOnAnUnsupportedType)(t)
}

func testSessionHeedsTheCriticalBitOnlyOnAnUnsupportedType(t *testing.T) {
	peer := listenPeer(t)
	peerAddr := peer.LocalAddr().(*net.UDPAddr)
	mux, err := testNetwork(t).Dial(peerAddr.IP, peerAddr.Port)
	if err != nil {
		t.Fatal(err)
	}
	defer mux.Close()
	held := testContext()
	held.skD = []byte("test child creation SK_d material")
	s := &Session{mux: mux, current: held}
	if err := mux.RegisterIKE(held.spiI); err != nil {
		t.Fatal(err)
	}

	var pending *pendingRequest
	deliver := func(raw []byte) bool {
		t.Helper()
		if _, err := peer.WriteToUDP(withNonESPMarker(raw), muxLoopback(mux)); err != nil {
			t.Fatal(err)
		}
		got, source, err := mux.RecvIKEFromUntil(time.Now().Add(answerBudget))
		if err != nil {
			t.Fatal(err)
		}
		return s.dispatch(got, source, &pending)
	}
	buf := make([]byte, 2048)
	answer := func() (Header, []RawPayload) {
		t.Helper()
		if err := peer.SetReadDeadline(time.Now().Add(answerBudget)); err != nil {
			t.Fatal(err)
		}
		n, _, err := peer.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("the request drew no answer: %v", err)
		}
		raw := slices.Clone(buf[4:n])
		message, err := DecodeMessage(raw)
		if err != nil {
			t.Fatal(err)
		}
		inner, err := DecryptMessage(held.suite, held.skei, raw, message)
		if err != nil {
			t.Fatal(err)
		}
		if raw[HeaderLen+1]&0x80 != 0 {
			t.Error("the answer marks its SK payload critical")
		}
		for _, payload := range inner {
			if payload.Critical {
				t.Errorf("the answer marks payload type %d critical", payload.Type)
			}
		}
		return message.Header, inner
	}
	marked := func(payloads ...RawPayload) []RawPayload {
		for i := range payloads {
			payloads[i].Critical = true
		}
		return append(payloads, RawPayload{Type: PayloadType(250), Body: []byte{1}})
	}
	vendor := RawPayload{Type: PayloadV, Body: []byte("a vendor this end does not know")}
	deletion := RawPayload{Type: PayloadD, Body: EncodeDelete(Delete{Protocol: ProtoESP, SPIs: [][]byte{{0, 0, 0, 9}}})}

	// a Child SA asked for with no REKEY_SA, which this end creates while it holds none
	create := marked(append(childRekeyRequest(0)[1:], vendor, deletion)...)
	header := Header{SPIInitiator: held.spiI, SPIResponder: held.spiR, ExchangeType: CREATE_CHILD_SA, MessageID: 0}
	if !deliver(sealedEdited(t, held.suite, held.sker, header, create, criticalSK)) {
		t.Fatal("the Child SA request marking every payload critical was not taken")
	}
	if got, inner := answer(); got.MessageID != 0 || len(inner) == 0 || inner[0].Type != PayloadSA {
		t.Errorf("the Child SA request marking every payload critical drew %v at Message ID %d, want the Child SA at 0", inner, got.MessageID)
	}

	header = Header{SPIInitiator: held.spiI, SPIResponder: held.spiR, ExchangeType: INFORMATIONAL, MessageID: 1}
	inTheClear, err := EncryptMessage(held.suite, held.sker, header, []RawPayload{unsupportedCritical}, nil)
	if err != nil {
		t.Fatal(err)
	}
	deliver(inTheClear)
	if got, inner := answer(); got.MessageID != 1 || !notified(inner, N_UNSUPPORTED_CRITICAL_PAYLOAD, []byte{byte(unsupportedCritical.Type)}) {
		t.Errorf("the request with a critical payload in the clear drew %v at Message ID %d, want UNSUPPORTED_CRITICAL_PAYLOAD for type %d at 1", inner, got.MessageID, unsupportedCritical.Type)
	}

	for messageID, response := range []struct {
		inner []RawPayload
		taken bool
	}{
		{marked(RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_INITIAL_CONTACT})}, vendor), true},
		{[]RawPayload{unsupportedCritical}, false},
	} {
		result := make(chan requestResult, 1)
		pending = &pendingRequest{exchange: INFORMATIONAL, result: result, context: held, msgID: uint32(messageID)}
		header := Header{SPIInitiator: held.spiI, SPIResponder: held.spiR, ExchangeType: INFORMATIONAL, Flags: FlagResponse, MessageID: uint32(messageID)}
		deliver(sealedEdited(t, held.suite, held.sker, header, response.inner, criticalSK))
		select {
		case got := <-result:
			if taken := got.err == nil && samePayloads(got.inner, response.inner); taken != response.taken {
				t.Errorf("the response carrying %v was taken %v (%v), want %v", response.inner, taken, got.err, response.taken)
			}
		default:
			t.Errorf("the response carrying %v settled nothing", response.inner)
		}
	}
	_ = peer.SetReadDeadline(time.Now().Add(quietPeriod))
	if n, _, err := peer.ReadFromUDP(buf); err == nil {
		t.Errorf("the responses drew %d bytes", n)
	}
}

// RFC 7296 section 2.5: "If the critical flag is set and the payload type is unrecognized, the message MUST be rejected and the response to the IKE request containing that payload MUST include a Notify payload UNSUPPORTED_CRITICAL_PAYLOAD, indicating an unsupported critical payload was included. In that Notify payload, the Notification Data contains the one-octet payload type."
// a request for a Child SA carrying a critical payload of a type nothing assigns, inside SK or in the clear ahead of it, draws that notify naming the type and creates nothing
func TestSessionRefusesACreateChildSAMarkingAnUnsupportedPayloadCritical(t *testing.T) {
	for placement, request := range map[string]struct{ cleartext, inner []RawPayload }{
		"inside SK":    {nil, append(childRekeyRequest(0)[1:], unsupportedCritical)},
		"in the clear": {[]RawPayload{unsupportedCritical}, childRekeyRequest(0)[1:]},
	} {
		t.Run(placement, bubble.Run(func(t *testing.T) {
			peer := listenPeer(t)
			peerAddr := peer.LocalAddr().(*net.UDPAddr)
			mux, err := testNetwork(t).Dial(peerAddr.IP, peerAddr.Port)
			if err != nil {
				t.Fatal(err)
			}
			defer mux.Close()
			held := testContext()
			held.skD = []byte("test child creation SK_d material")
			s := &Session{mux: mux, current: held}
			if err := mux.RegisterIKE(held.spiI); err != nil {
				t.Fatal(err)
			}
			header := Header{SPIInitiator: held.spiI, SPIResponder: held.spiR, ExchangeType: CREATE_CHILD_SA, MessageID: 0}
			raw, err := EncryptMessage(held.suite, held.sker, header, request.cleartext, request.inner)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := peer.WriteToUDP(withNonESPMarker(raw), muxLoopback(mux)); err != nil {
				t.Fatal(err)
			}
			got, source, err := mux.RecvIKEFromUntil(time.Now().Add(answerBudget))
			if err != nil {
				t.Fatal(err)
			}
			var pending *pendingRequest
			if !s.dispatch(got, source, &pending) {
				t.Fatal("the request was not taken as a fresh authenticated request")
			}
			buf := make([]byte, 2048)
			if err := peer.SetReadDeadline(time.Now().Add(answerBudget)); err != nil {
				t.Fatal(err)
			}
			n, _, err := peer.ReadFromUDP(buf)
			if err != nil {
				t.Fatalf("the request drew no answer: %v", err)
			}
			answer, err := DecodeMessage(buf[4:n])
			if err != nil {
				t.Fatal(err)
			}
			inner, err := DecryptMessage(held.suite, held.skei, buf[4:n], answer)
			if err != nil {
				t.Fatal(err)
			}
			if answer.Header.ExchangeType != CREATE_CHILD_SA || answer.Header.MessageID != 0 || !notified(inner, N_UNSUPPORTED_CRITICAL_PAYLOAD, []byte{byte(unsupportedCritical.Type)}) {
				t.Errorf("the request drew exchange %d Message ID %d carrying %v, want UNSUPPORTED_CRITICAL_PAYLOAD for type %d at 0",
					answer.Header.ExchangeType, answer.Header.MessageID, inner, unsupportedCritical.Type)
			}
			if child := s.Child(); child.LocalSPI != 0 || mux.IsClosed() {
				t.Errorf("the refused request left Child SA %08x and the IKE SA closed %v, want no Child SA and the IKE SA open", child.LocalSPI, mux.IsClosed())
			}
		}))
	}
}

// malformedResponse has peer answer the request at Message ID 3 on ctx with a response that authenticates and whose payloads do not parse, and returns it as mux took it
// its payload is a Notify whose stated length is shorter than its own header, then no padding
func malformedResponse(t *testing.T, peer *transport.MemoryConn, mux *transport.Mux, ctx *ikeContext) ([]byte, transport.Endpoint) {
	t.Helper()
	header := Header{SPIInitiator: ctx.spiI, SPIResponder: ctx.spiR, ExchangeType: INFORMATIONAL, Flags: FlagResponse, MessageID: 3}
	malformed, err := encryptMessagePlaintextIV(ctx.suite, ctx.sker, header, nil, PayloadN, []byte{0, 0, 0, 3, 0}, make([]byte, 8))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := peer.WriteToUDP(withNonESPMarker(malformed), muxLoopback(mux)); err != nil {
		t.Fatal(err)
	}
	raw, source, err := mux.RecvIKEFromUntil(time.Now().Add(answerBudget))
	if err != nil {
		t.Fatal(err)
	}
	return raw, source
}

// RFC 7296 section 2.21.3 on errors in a response: "Because sending such error messages as an INFORMATIONAL exchange might lead to further errors that could cause loops, such errors SHOULD NOT be sent."
// a response to the exchange under way that authenticates and whose payloads do not parse ends that exchange with an error and draws nothing
func TestSessionSaysNothingOfAMalformedResponse(t *testing.T) {
	bubble.Run(testSessionSaysNothingOfAMalformedResponse)(t)
}

func testSessionSaysNothingOfAMalformedResponse(t *testing.T) {
	peer := listenPeer(t)
	peerAddr := peer.LocalAddr().(*net.UDPAddr)
	mux, err := testNetwork(t).Dial(peerAddr.IP, peerAddr.Port)
	if err != nil {
		t.Fatal(err)
	}
	defer mux.Close()
	held := testContext()
	s := &Session{mux: mux, current: held}
	if err := mux.RegisterIKE(held.spiI); err != nil {
		t.Fatal(err)
	}
	result := make(chan requestResult, 1)
	pending := &pendingRequest{exchange: INFORMATIONAL, result: result, context: held, msgID: 3}
	raw, source := malformedResponse(t, peer, mux, held)
	if !s.dispatch(raw, source, &pending) {
		t.Fatal("the malformed response was not taken as an authenticated message")
	}
	select {
	case got := <-result:
		if got.err == nil {
			t.Errorf("the malformed response settled the exchange with %v", got.inner)
		}
	default:
		t.Error("the malformed response settled nothing")
	}
	_ = peer.SetReadDeadline(time.Now().Add(quietPeriod))
	if n, _, err := peer.ReadFromUDP(make([]byte, 2048)); err == nil {
		t.Errorf("the malformed response drew %d bytes", n)
	}
}

// a response on a replaced IKE SA that authenticates and whose payloads do not parse ends that exchange with an error and the replaced SA alone, as a malformed request on it does, since the replacement holds the Child SAs
// RFC 7296 section 2.8: "An IKE SA so created inherits all of the original IKE SA's Child SAs."
func TestMalformedResponseOnAReplacedIKESAEndsItAlone(t *testing.T) {
	bubble.Run(testMalformedResponseOnAReplacedIKESAEndsItAlone)(t)
}

func testMalformedResponseOnAReplacedIKESAEndsItAlone(t *testing.T) {
	peer := listenPeer(t)
	peerAddr := peer.LocalAddr().(*net.UDPAddr)
	mux, err := testNetwork(t).Dial(peerAddr.IP, peerAddr.Port)
	if err != nil {
		t.Fatal(err)
	}
	defer mux.Close()
	replaced, replacement := testContext(), testContext()
	replacement.spiI, replacement.spiR = replaced.spiI+1, replaced.spiR+1
	s := &Session{mux: mux, current: replacement, old: replaced}
	for _, spi := range []uint64{replaced.spiI, replacement.spiI} {
		if err := mux.RegisterIKE(spi); err != nil {
			t.Fatal(err)
		}
	}
	// unbuffered, so dispatch hands the result over while the test reads what it dropped before
	result := make(chan requestResult)
	pending := &pendingRequest{exchange: INFORMATIONAL, result: result, context: replaced, msgID: 3}
	raw, source := malformedResponse(t, peer, mux, replaced)
	taken := make(chan bool, 1)
	go func() { taken <- s.dispatch(raw, source, &pending) }()
	synctest.Wait()
	// the rekey waiting on the request releases the replaced SA once the request ends, so dispatch drops that SA first
	if _, retained := s.contexts(); retained != nil {
		t.Error("the malformed response ends its request while the replaced SA is still retained")
	}
	var got requestResult
	select {
	case got = <-result:
	case <-taken:
		t.Fatal("the malformed response settled nothing")
	}
	if got.err == nil {
		t.Errorf("the malformed response settled the exchange with %v", got.inner)
	}
	if !<-taken {
		t.Fatal("the malformed response was not taken as an authenticated message")
	}
	if mux.IsClosed() {
		t.Fatal("the malformed response on the replaced SA closed the session its replacement carries")
	}
	if current, retained := s.contexts(); current != replacement || retained != nil {
		t.Errorf("after the malformed response the session is current on the replacement %v and still holds the replaced SA %v, want the replacement alone", current == replacement, retained != nil)
	}
}

func TestChildRequestRejectionNotifications(t *testing.T) {
	const unknownSPI = 0x10203040
	suite := SASuite{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 128, PRFID: PRF_HMAC_SHA2_256}
	ikeCtx := &ikeContext{
		suite: suite,
		spiI:  0x0102030405060708,
		spiR:  0x1112131415161718,
		skei:  make([]byte, 20),
		sker:  make([]byte, 20),
	}
	s := &Session{current: ikeCtx, child: ChildSA{RemoteSPI: 0x50607080}}
	newSPI := make([]byte, 4)
	binary.BigEndian.PutUint32(newSPI, 0x90a0b0c0)
	base := []RawPayload{
		{Type: PayloadSA, Body: EncodeSA([]Proposal{{
			Number: 1, Protocol: ProtoESP, SPI: newSPI,
			Transforms: []Transform{{Type: TransEncr, ID: ENCR_AES_GCM_16, KeyLengthBits: 128}, {Type: TransESN, ID: ESN_NO}},
		}})},
		{Type: PayloadNonce, Body: EncodeNonce(make([]byte, 32))},
		{Type: PayloadTSi, Body: fullRangeSelectors()},
		{Type: PayloadTSr, Body: fullRangeSelectors()},
	}

	decodeResponse := func(response *outbound) Notify {
		t.Helper()
		message, err := DecodeMessage(response.whole)
		if err != nil {
			t.Fatal(err)
		}
		inner, err := DecryptMessage(suite, ikeCtx.skei, response.whole, message)
		if err != nil {
			t.Fatal(err)
		}
		if len(inner) != 1 || inner[0].Type != PayloadN {
			t.Fatalf("response payloads = %#v, want one Notify", inner)
		}
		notify, err := DecodeNotify(inner[0].Body)
		if err != nil {
			t.Fatal(err)
		}
		return notify
	}

	dh, err := GenerateDH(DH_CURVE25519)
	if err != nil {
		t.Fatal(err)
	}
	additionalRequest := append([]RawPayload(nil), base[:2]...)
	additionalRequest = append(additionalRequest, RawPayload{Type: PayloadKE, Body: EncodeKE(DH_CURVE25519, dh.PublicBytes())})
	additionalRequest = append(additionalRequest, base[2:]...)
	response, err := s.handleChildRekey(ikeCtx, 1, additionalRequest)
	if err != nil {
		t.Fatal(err)
	}
	additional := decodeResponse(response)
	if additional.Type != N_NO_ADDITIONAL_SAS || additional.Protocol != 0 || len(additional.SPI) != 0 {
		t.Fatalf("additional Child SA rejection = %#v", additional)
	}

	unknown := make([]byte, 4)
	binary.BigEndian.PutUint32(unknown, unknownSPI)
	rekey := append([]RawPayload{{Type: PayloadN, Body: EncodeNotify(Notify{Protocol: ProtoESP, SPI: unknown, Type: N_REKEY_SA})}}, base...)
	response, err = s.handleChildRekey(ikeCtx, 2, rekey)
	if err != nil {
		t.Fatal(err)
	}
	notFound := decodeResponse(response)
	if notFound.Type != N_CHILD_SA_NOT_FOUND || notFound.Protocol != ProtoESP || !bytes.Equal(notFound.SPI, unknown) {
		t.Fatalf("unknown Child SA rejection = %#v", notFound)
	}
}

func TestChildRequestCreatesMissingChild(t *testing.T) {
	bubble.Run(testChildRequestCreatesMissingChild)(t)
}

func testChildRequestCreatesMissingChild(t *testing.T) {
	mux, _ := lifecycleMuxes(t)
	suite := SASuite{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 128, PRFID: PRF_HMAC_SHA2_256}
	ikeCtx := &ikeContext{
		suite: suite,
		spiI:  0x0102030405060708,
		spiR:  0x1112131415161718,
		skei:  make([]byte, 20),
		sker:  make([]byte, 20),
		skD:   []byte("test child creation SK_d material"),
	}
	s := &Session{mux: mux, current: ikeCtx}
	remoteSPI := make([]byte, 4)
	binary.BigEndian.PutUint32(remoteSPI, 0x50607080)
	request := []RawPayload{
		{Type: PayloadSA, Body: EncodeSA([]Proposal{{
			Number: 1, Protocol: ProtoESP, SPI: remoteSPI,
			Transforms: []Transform{{Type: TransEncr, ID: ENCR_AES_GCM_16, KeyLengthBits: 128}, {Type: TransESN, ID: ESN_NO}},
		}})},
		{Type: PayloadNonce, Body: EncodeNonce(make([]byte, 32))},
		{Type: PayloadTSi, Body: fullRangeSelectors()},
		{Type: PayloadTSr, Body: fullRangeSelectors()},
	}
	response, err := s.handleChildRekey(ikeCtx, 1, request)
	if err != nil {
		t.Fatal(err)
	}
	message, err := DecodeMessage(response.whole)
	if err != nil {
		t.Fatal(err)
	}
	inner, err := DecryptMessage(suite, ikeCtx.skei, response.whole, message)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeChildExchangePayloads(inner, PRF_HMAC_SHA2_256); err != nil {
		t.Fatalf("invalid Child SA creation response: %v", err)
	}
	child := s.Child()
	if child.LocalSPI == 0 || child.RemoteSPI != 0x50607080 || len(child.InboundKey) == 0 || len(child.OutboundKey) == 0 {
		t.Fatalf("created Child SA = %#v", child)
	}
}

func TestInformationalDeletesEveryDesignatedChildSA(t *testing.T) {
	bubble.Run(testInformationalDeletesEveryDesignatedChildSA)(t)
}

func testInformationalDeletesEveryDesignatedChildSA(t *testing.T) {
	mux, other := lifecycleMuxes(t)
	current := ChildSA{LocalSPI: 0x10203040, RemoteSPI: 0x50607080}
	retiring := ChildSA{LocalSPI: 0x90a0b0c0, RemoteSPI: 0xd0e0f000}
	if err := mux.RegisterESP(current.LocalSPI); err != nil {
		t.Fatal(err)
	}
	if err := mux.RegisterESP(retiring.LocalSPI); err != nil {
		t.Fatal(err)
	}
	suite := SASuite{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 128, PRFID: PRF_HMAC_SHA2_256}
	ikeCtx := &ikeContext{
		suite: suite,
		spiI:  0x0102030405060708,
		spiR:  0x1112131415161718,
		skei:  make([]byte, 20),
		sker:  make([]byte, 20),
	}
	s := &Session{mux: mux, current: ikeCtx, child: current, retiring: retiring}
	var retired []uint32
	s.SetChildRetireHandler(func(localSPI uint32) error {
		retired = append(retired, localSPI)
		return nil
	})
	spi := func(value uint32) []byte {
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, value)
		return b
	}
	response, err := s.handleRequest(ikeCtx, &Header{ExchangeType: INFORMATIONAL, MessageID: 4}, nil, []RawPayload{
		{Type: PayloadD, Body: EncodeDelete(Delete{Protocol: ProtoESP, SPIs: [][]byte{spi(current.RemoteSPI), spi(0xdeadbeef)}})},
		{Type: PayloadD, Body: EncodeDelete(Delete{Protocol: ProtoESP, SPIs: [][]byte{spi(retiring.RemoteSPI)}})},
	})
	if err != nil {
		t.Fatal(err)
	}
	message, err := DecodeMessage(response.whole)
	if err != nil {
		t.Fatal(err)
	}
	inner, err := DecryptMessage(suite, ikeCtx.skei, response.whole, message)
	if err != nil {
		t.Fatal(err)
	}
	if len(inner) != 1 || inner[0].Type != PayloadD {
		t.Fatalf("Delete response payloads = %#v", inner)
	}
	deleted, err := DecodeDelete(inner[0].Body)
	if err != nil {
		t.Fatal(err)
	}
	// the payloads are one set, in which the replaced SA closes first
	if deleted.Protocol != ProtoESP || len(deleted.SPIs) != 2 || binary.BigEndian.Uint32(deleted.SPIs[0]) != retiring.LocalSPI || binary.BigEndian.Uint32(deleted.SPIs[1]) != current.LocalSPI {
		t.Fatalf("Delete response = %#v", deleted)
	}
	if len(retired) != 2 || retired[0] != retiring.LocalSPI || retired[1] != current.LocalSPI {
		t.Fatalf("retired SPIs = %08x", retired)
	}
	if got := s.Child(); got.LocalSPI != 0 || got.RemoteSPI != 0 {
		t.Fatalf("current Child SA remains: %#v", got)
	}
	if got := s.retiringChild(); got.LocalSPI != 0 || got.RemoteSPI != 0 {
		t.Fatalf("retiring Child SA remains: %#v", got)
	}
	if err := other.RegisterESP(current.LocalSPI); err != nil {
		t.Fatalf("current inbound SPI remains registered: %v", err)
	}
	if err := other.RegisterESP(retiring.LocalSPI); err != nil {
		t.Fatalf("retiring inbound SPI remains registered: %v", err)
	}
}

// RFC 7296 section 2.21.2: "In an IKE_AUTH exchange, or in the INFORMATIONAL exchange immediately following it (in case an error happened when processing a response to IKE_AUTH), the UNSUPPORTED_CRITICAL_PAYLOAD, INVALID_SYNTAX, and AUTHENTICATION_FAILED notifications are the only ones to cause the IKE SA to be deleted or not created, without a Delete payload."
// a responder's session therefore ends on one at the Message ID after its IKE_AUTH on the SA IKE_AUTH made, 2 or one more for each IKE_INTERMEDIATE, and keeps the SA on one anywhere else
func TestAuthenticationFailureEndsOnlyTheSAWhoseIKEAuthItFollows(t *testing.T) {
	notify := func(kind NotifyType, data ...byte) []RawPayload {
		return []RawPayload{{Type: PayloadN, Body: EncodeNotify(Notify{Type: kind, Data: data})}}
	}
	for name, test := range map[string]struct {
		answeredAuth       bool
		authMID, messageID uint32
		inner              []RawPayload
		ends               bool
	}{
		"AUTHENTICATION_FAILED right after IKE_AUTH":                          {true, 1, 2, notify(N_AUTHENTICATION_FAILED), true},
		"INVALID_SYNTAX right after IKE_AUTH":                                 {true, 1, 2, notify(N_INVALID_SYNTAX), true},
		"UNSUPPORTED_CRITICAL_PAYLOAD right after IKE_AUTH":                   {true, 1, 2, notify(N_UNSUPPORTED_CRITICAL_PAYLOAD, byte(PayloadD)), true},
		"AUTHENTICATION_FAILED in a later exchange":                           {true, 1, 3, notify(N_AUTHENTICATION_FAILED), false},
		"AUTHENTICATION_FAILED on an SA a rekey made":                         {false, 0, 2, notify(N_AUTHENTICATION_FAILED), false},
		"another error right after IKE_AUTH":                                  {true, 1, 2, notify(N_NO_PROPOSAL_CHOSEN), false},
		"AUTHENTICATION_FAILED right after an IKE_AUTH at Message ID 2":       {true, 2, 3, notify(N_AUTHENTICATION_FAILED), true},
		"AUTHENTICATION_FAILED at Message ID 2 after an IKE_INTERMEDIATE ran": {true, 2, 2, notify(N_AUTHENTICATION_FAILED), false},
	} {
		t.Run(name, func(t *testing.T) {
			ikeCtx := testContext()
			ikeCtx.responder, ikeCtx.answeredAuth, ikeCtx.authMID = true, test.answeredAuth, test.authMID
			s := &Session{current: ikeCtx}
			response, err := s.handleRequest(ikeCtx, &Header{ExchangeType: INFORMATIONAL, MessageID: test.messageID}, nil, test.inner)
			if ended := err != nil; ended != test.ends {
				t.Errorf("the session ended %v (%v), want %v", ended, err, test.ends)
			}
			if response == nil {
				t.Fatal("the request drew no answer")
			}
			message, err := DecodeMessage(response.whole)
			if err != nil {
				t.Fatalf("the request drew no answer: %v", err)
			}
			inner, err := DecryptMessage(ikeCtx.suite, ikeCtx.sker, response.whole, message)
			if err != nil || len(inner) != 0 || message.Header.MessageID != test.messageID {
				t.Errorf("the answer is %v at Message ID %d (%v), want an empty one at %d", inner, message.Header.MessageID, err, test.messageID)
			}
		})
	}
}

func TestInitialResponseHeaderValidation(t *testing.T) {
	req := &Header{SPIInitiator: 1, SPIResponder: 0, ExchangeType: IKE_SA_INIT, Flags: FlagInitiator, MessageID: 0}
	valid := &Header{SPIInitiator: 1, SPIResponder: 2, MajorVersion: 2, ExchangeType: IKE_SA_INIT, Flags: FlagResponse, MessageID: 0, Length: HeaderLen}
	if !validResponseHeader(req, valid, HeaderLen) {
		t.Fatal("valid initial response rejected")
	}
	initialError := *valid
	initialError.SPIResponder = 0
	if !validResponseHeader(req, &initialError, HeaderLen) {
		t.Fatal("valid initial error response rejected")
	}
	// RFC 7296 section 3.1 on the minor version: "They MUST ignore the minor version number of received messages."
	// and on the V flag: "Implementations of IKEv2 MUST clear this bit when sending and MUST ignore it in incoming messages."
	// and on the X bits: "'X' bits MUST be cleared when sending and MUST be ignored on receipt."
	for name, ignored := range map[string]func(*Header){
		"minor version 1": func(h *Header) { h.MinorVersion = 1 },
		"V flag":          func(h *Header) { h.Flags |= FlagVersion },
		"X bits":          func(h *Header) { h.Flags |= 0xc7 },
	} {
		got := *valid
		ignored(&got)
		if !validResponseHeader(req, &got, HeaderLen) {
			t.Errorf("a response with the %s was rejected", name)
		}
	}
	mutations := []func(*Header){
		func(h *Header) { h.MajorVersion = 3 }, func(h *Header) { h.ExchangeType = IKE_AUTH },
		func(h *Header) { h.Flags |= FlagInitiator },
		func(h *Header) { h.SPIInitiator++ }, func(h *Header) { h.MessageID++ },
		func(h *Header) { h.Length++ },
	}
	for i, mutate := range mutations {
		got := *valid
		mutate(&got)
		if validResponseHeader(req, &got, HeaderLen) {
			t.Errorf("invalid header mutation %d accepted: %+v", i, got)
		}
	}
}

// a timing a session could not run is refused by either end before any packet, and the ones it could run are taken
func TestRekeyTimingIsRefusedBeforeAnyPacket(t *testing.T) {
	bubble.Run(testRekeyTimingIsRefusedBeforeAnyPacket)(t)
}

func testRekeyTimingIsRefusedBeforeAnyPacket(t *testing.T) {
	for _, timing := range []RekeyTiming{{}, {ChildRekeyInterval: time.Hour, IKERekeyInterval: 4 * time.Hour, RekeyMargin: time.Minute, RekeyJitter: time.Minute,
		RekeyRetryInitial: 5 * time.Second, RekeyRetryMax: time.Minute}} {
		if err := timing.validate(); err != nil {
			t.Errorf("%+v is refused: %v", timing, err)
		}
	}
	hub := listenHub(t)
	for _, timing := range []RekeyTiming{
		{ChildRekeyInterval: -time.Second},
		{IKERekeyInterval: -time.Second},
		{RekeyMargin: -time.Second},
		{RekeyJitter: -time.Second},
		{ChildRekeyInterval: time.Hour, RekeyMargin: time.Hour},
		{IKERekeyInterval: time.Hour, RekeyMargin: 30 * time.Minute, RekeyJitter: 30 * time.Minute},
		{RekeyRetryMax: time.Second},
		{RekeyRetryInitial: time.Second},
		{RekeyRetryInitial: -time.Second, RekeyRetryMax: time.Second},
		{RekeyRetryInitial: time.Minute, RekeyRetryMax: time.Second},
	} {
		refused := timing.validate()
		if refused == nil {
			t.Errorf("%+v is accepted", timing)
			continue
		}
		if _, err := InitiateContext(context.Background(), PeerConfig{Hub: hub, RemoteAddr: net.IPv4(127, 0, 0, 1), RemotePort: 500, RekeyTiming: timing}); err == nil || err.Error() != refused.Error() {
			t.Errorf("an initiator with %+v ends with %v, want %v", timing, err, refused)
		}
		if _, err := NewResponder(ResponderConfig{Hub: hub, LocalPrivateKey: make(ed25519.PrivateKey, ed25519.PrivateKeySize), Trust: trustsNobody,
			Local: map[identity.Identity]Family{identity.MustParse("testorg/server:1"): IPv4}, RekeyTiming: timing}); err == nil || err.Error() != refused.Error() {
			t.Errorf("a responder with %+v starts with %v, want %v", timing, err, refused)
		}
	}
}

func TestActiveRekeyRequiresMarginAtConstruction(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		hub := listenHub(t)
		for _, timing := range []RekeyTiming{
			{ChildRekeyInterval: time.Hour},
			{IKERekeyInterval: time.Hour},
		} {
			const want = "ike: rekey margin must be positive when an interval is enabled"
			if err := timing.validate(); err == nil || err.Error() != want {
				t.Errorf("active timing without a margin returned %v, want %s", err, want)
			}
			if _, err := InitiateContext(context.Background(), PeerConfig{Hub: hub, RemoteAddr: net.IPv4(127, 0, 0, 1), RemotePort: 500, RekeyTiming: timing}); err == nil || err.Error() != want {
				t.Errorf("initiator with %+v ended with %v, want %s", timing, err, want)
			}
			if _, err := NewResponder(ResponderConfig{Hub: hub, LocalPrivateKey: make(ed25519.PrivateKey, ed25519.PrivateKeySize), Trust: trustsNobody,
				Local: map[identity.Identity]Family{identity.MustParse("testorg/server:1"): IPv4}, RekeyTiming: timing}); err == nil || err.Error() != want {
				t.Errorf("responder with %+v started with %v, want %s", timing, err, want)
			}
		}
	})(t)
}

// Active compares against a window of seconds, so measuring it on the wall
// clock makes every session on the node flip together on any step larger than
// that: a laptop waking, an NTP correction at boot, a VM resuming. A wall step
// cannot be produced in-process, so pin the representation instead. A unix
// nanosecond timestamp is six orders of magnitude larger than any offset from
// a session's own start.
func TestLivenessClockIsOffsetRatherThanWallTimestamp(t *testing.T) {
	s := seamed(&Session{started: time.Now()})
	s.noteEstablished()
	if got := s.lastActive.Load(); got <= 0 || got > int64(time.Hour) {
		t.Fatalf("lastActive = %d, want a small offset from the session start", got)
	}
	if !s.Active() {
		t.Error("a session that has just been established reads as dead")
	}
}

func TestActiveExpiresAndComesBack(t *testing.T) {
	s := seamed(&Session{started: time.Now().Add(-time.Hour)})
	s.lastActive.Store(1) // last proof of life at the session's start
	s.lastActiveBoot.Store(int64(s.activeTime() - time.Hour))
	if s.Active() {
		t.Fatal("a session last active an hour ago reads as live")
	}
	s.noteActive()
	if !s.Active() {
		t.Error("a session that just proved itself still reads as dead")
	}
}

// An exchange holds the one outstanding local request IKEv2 allows, so while
// it is open there is no rekey, no Delete on teardown and no dead peer
// detection, and the session reports up. A peer that keeps ESP flowing and
// never answers IKE, which RFC 4303 section 2.6 dummy packets alone are enough
// for, must not be able to pin it until the sequence space runs out.
func TestUnansweredExchangeStillEnds(t *testing.T) {
	ordinary := &pendingRequest{}
	for range maxRetransmits {
		ordinary.attempts = min(ordinary.attempts+1, maxRetransmits)
		ordinary.sent++
	}
	if pendingRetransmitsExhausted(ordinary, true) {
		t.Fatal("an exchange gave up at the ordinary limit while the peer was still proving it is there")
	}
	if !pendingRetransmitsExhausted(ordinary, false) {
		t.Fatal("an exchange to a silent peer did not give up at the ordinary limit")
	}
	for ordinary.sent < maxRetransmitsWhileBusy {
		ordinary.sent++
	}
	if !pendingRetransmitsExhausted(ordinary, true) {
		t.Errorf("an exchange retransmitted %d times against a peer that answers ESP and not IKE, with no end in sight", ordinary.sent)
	}

	// Dead peer detection keeps its own tighter bound, because that exchange
	// exists to decide exactly this.
	dpd := &pendingRequest{dpd: true, attempts: maxRetransmits, sent: maxRetransmits}
	if !pendingRetransmitsExhausted(dpd, true) {
		t.Error("a liveness check kept retransmitting because other traffic was arriving")
	}
}

// a Delete of an IKE SA ends after teardownRetransmits sends, whether or not the peer keeps other traffic coming
// the budget goes by what the request deletes, so it is the same whoever sent the Delete, Run's own teardown or a caller
func TestDeleteEndingAnIKESAHasTheTeardownBudget(t *testing.T) {
	ender := &pendingRequest{inner: deleteIKEPayloads()}
	for ender.sent < teardownRetransmits-1 {
		ender.sent++
		ender.attempts++
	}
	for _, alive := range []bool{false, true} {
		if pendingRetransmitsExhausted(ender, alive) {
			t.Fatalf("the Delete gave up after %d of its %d sends, peer alive %v", ender.sent, teardownRetransmits, alive)
		}
	}
	ender.sent++
	ender.attempts++
	for _, alive := range []bool{false, true} {
		if !pendingRetransmitsExhausted(ender, alive) {
			t.Errorf("the Delete went on past its %d sends, peer alive %v", teardownRetransmits, alive)
		}
	}
}

// whichever way the IKE SA ends, its own Delete answered or unanswered or the peer's Delete crossing it, run returns why it was deleting
// an IKE SA rekey that comes due while the Delete is out is not started
func TestRunEndingReturnsWhyItDeletedTheIKESA(t *testing.T) {
	why := errors.New("the reason to delete")
	for _, peerDoes := range []string{"answers", "crosses", "stays silent"} {
		t.Run(peerDoes, bubble.Run(func(t *testing.T) {
			peer, s := closingAfterAuth(t)
			events := &recorder{}
			s.requests, s.events = make(chan *localRequest, 1), events.record
			const due = 100 * time.Millisecond
			s.rekeyJitterSource = func(time.Duration) (time.Duration, error) { return 0, nil }
			s.timing.IKERekeyInterval, s.timing.RekeyMargin = time.Hour, time.Hour-due
			var ended error
			finished := make(chan struct{})
			go func() { defer close(finished); ended = s.run(context.Background(), why) }()
			t.Cleanup(func() {
				s.mux.Close()
				<-finished
			})

			own := peer.read(t)
			if own.Header.ExchangeType != INFORMATIONAL || own.Header.IsResponse() || len(own.inner) != 1 || own.inner[0].Type != PayloadD {
				t.Fatalf("the peer got exchange %d response %v carrying %v, want a Delete request", own.Header.ExchangeType, own.Header.IsResponse(), own.inner)
			}
			if deleted, err := DecodeDelete(own.inner[0].Body); err != nil || deleted.Protocol != ProtoIKE {
				t.Fatalf("the request deletes %+v (%v), want the IKE SA", deleted, err)
			}
			time.Sleep(3 * due)
			switch peerDoes {
			case "answers":
				peer.send(t, Header{ExchangeType: INFORMATIONAL, Flags: FlagResponse, MessageID: own.Header.MessageID}, nil)
			case "crosses":
				peer.send(t, Header{ExchangeType: INFORMATIONAL, MessageID: 0}, deleteIKEPayloads())
				if answer := peer.answer(t); answer.Header.MessageID != 0 {
					t.Errorf("the peer's crossing Delete drew an answer at Message ID %d, want 0", answer.Header.MessageID)
				}
			}
			select {
			case <-finished:
			case <-time.After(answerBudget):
				t.Fatal("run went on after the exchange that ends the IKE SA")
			}
			if !errors.Is(ended, why) {
				t.Errorf("run returned %v, want why it was deleting, %v", ended, why)
			}
			for _, line := range events.recorded() {
				if strings.HasPrefix(line, "ike.rekey.started") {
					t.Errorf("run started a rekey while its Delete of the IKE SA was out: %q", events.recorded())
					break
				}
			}
		}))
	}
}

// Run returns the first reason the session ended for
// a peer's Delete of the IKE SA keeps its reason against a request at the same Message ID after it that would end the IKE SA for another reason, and against the lifetime Run finds after it
// a lifetime keeps its reason against the peer's Delete crossing this end's own
// a local failure keeps its reason against a peer that then leaves the request outstanding unanswered, and a peer's Delete against a request, a probe or an INVALID_SPI report Run takes after it on a spent Message ID space
// a request Run takes once the mux closed from outside leaves the mux's own reason
// RFC 7296 section 2.21.2: "In an IKE_AUTH exchange, or in the INFORMATIONAL exchange immediately following it (in case an error happened when processing a response to IKE_AUTH), the UNSUPPORTED_CRITICAL_PAYLOAD, INVALID_SYNTAX, and AUTHENTICATION_FAILED notifications are the only ones to cause the IKE SA to be deleted or not created, without a Delete payload."
func TestRunReturnsTheFirstReasonItClosedFor(t *testing.T) {
	authFailed := []RawPayload{{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_AUTHENTICATION_FAILED})}}
	t.Run("the peer's Delete, then a request for another reason", bubble.Run(func(t *testing.T) {
		s := firstReasonSession(t)
		for _, inner := range [][]RawPayload{deleteIKEPayloads(), authFailed} {
			dispatchPeerRequest(t, s, inner)
			if !s.mux.IsClosed() {
				t.Fatalf("the request carrying %v left the session open", inner)
			}
		}
		if err := s.Run(context.Background()); !errors.Is(err, errPeerDeletedIKE) {
			t.Errorf("run returned %v, want the peer's Delete, %v", err, errPeerDeletedIKE)
		}
	}))
	t.Run("the peer's Delete, then a lifetime", bubble.Run(func(t *testing.T) {
		s := firstReasonSession(t)
		dispatchPeerRequest(t, s, deleteIKEPayloads())
		pastLifetime(s)
		if err := s.Run(context.Background()); !errors.Is(err, errPeerDeletedIKE) {
			t.Errorf("run returned %v, want the peer's Delete, %v", err, errPeerDeletedIKE)
		}
	}))
	t.Run("a lifetime, then the peer's Delete", bubble.Run(func(t *testing.T) {
		peer, s := closingAfterAuth(t)
		pastLifetime(s)
		ended := runSession(t, s)
		if own := peer.read(t); own.Header.IsResponse() || findType(own.inner, PayloadD) == nil {
			t.Fatalf("the peer got exchange %d response %v carrying %v, want the Delete of the IKE SA", own.Header.ExchangeType, own.Header.IsResponse(), payloadTypes(own.inner))
		}
		peer.send(t, Header{ExchangeType: INFORMATIONAL, MessageID: 0}, deleteIKEPayloads())
		if err := endedWithin(t, ended, "closing"); err == nil || errors.Is(err, errPeerDeletedIKE) || !strings.Contains(err.Error(), "reached its lifetime") {
			t.Errorf("run returned %v, want the lifetime it reached first", err)
		}
	}))
	t.Run("a local failure, then a silent peer", bubble.Run(func(t *testing.T) {
		s, _, _ := probedSession(t)
		// the liveness check runs out of sends on the intervals a session runs
		s.retransmitAfter = requestTimeout
		s.childFailed = make(chan error, 1)
		ended := runSession(t, s)
		s.Probe()
		time.Sleep(time.Second)
		why := errors.New("the reason to delete")
		s.childFailed <- why
		select {
		case err := <-ended:
			if !errors.Is(err, why) {
				t.Errorf("run returned %v, want the local failure it closed for, %v", err, why)
			}
		case <-time.After(5 * time.Minute):
			t.Fatal("run went on after the liveness check ran out of sends")
		}
	}))
	t.Run("the peer's Delete, then a request on a spent Message ID space", bubble.Run(func(t *testing.T) {
		s := firstReasonSession(t)
		dispatchPeerRequest(t, s, deleteIKEPayloads())
		s.current.nextLocalMID = maxMessageID
		s.requests = make(chan *localRequest, 1)
		s.requests <- &localRequest{exchange: INFORMATIONAL, result: make(chan requestResult, 1)}
		if err := s.Run(context.Background()); !errors.Is(err, errPeerDeletedIKE) {
			t.Errorf("run returned %v, want the peer's Delete, %v", err, errPeerDeletedIKE)
		}
	}))
	// the closed mux's Done is ready beside the probe and the report, and select takes either, so each runs selectRuns times
	t.Run("the peer's Delete, then a probe on a spent Message ID space", bubble.Run(func(t *testing.T) {
		for range selectRuns {
			s := firstReasonSession(t)
			dispatchPeerRequest(t, s, deleteIKEPayloads())
			s.current.nextLocalMID = maxMessageID
			s.probes = make(chan struct{}, 1)
			s.Probe()
			if err := s.Run(context.Background()); !errors.Is(err, errPeerDeletedIKE) {
				t.Fatalf("run returned %v, want the peer's Delete, %v", err, errPeerDeletedIKE)
			}
		}
	}))
	t.Run("the peer's Delete, then an INVALID_SPI report on a spent Message ID space", bubble.Run(func(t *testing.T) {
		for range selectRuns {
			s, peer, _ := reportingSession(t)
			s.current.answeredAuth, s.current.authMID, s.current.nextPeerMID = true, 1, 2
			strayESP(t, s, peer, strayedSPI)
			time.Sleep(quietPeriod)
			if held := len(s.mux.InvalidSPI()); held != 1 {
				t.Fatalf("ESP on an unknown SPI left %d reports for the session, want 1", held)
			}
			dispatchPeerRequest(t, s, deleteIKEPayloads())
			s.current.nextLocalMID = maxMessageID
			if err := s.Run(context.Background()); !errors.Is(err, errPeerDeletedIKE) {
				t.Fatalf("run returned %v, want the peer's Delete, %v", err, errPeerDeletedIKE)
			}
		}
	}))
	t.Run("an outside close, then the peer's Delete", bubble.Run(func(t *testing.T) {
		s := firstReasonSession(t)
		s.mux.Close()
		dispatchPeerRequest(t, s, deleteIKEPayloads())
		if err, closed := s.Run(context.Background()), s.mux.Err(); err == nil || err.Error() != closed.Error() {
			t.Errorf("run returned %v, want the mux's own %v", err, closed)
		}
	}))
}

// selectRuns is how many times a case runs whose Run takes one of two ready select cases
const selectRuns = 20

// firstReasonSession holds an IKE SA past IKE_AUTH on a mux to a peer socket, and runs no loop
func firstReasonSession(t *testing.T) *Session {
	t.Helper()
	peer := listenPeer(t)
	peerAddr := peer.LocalAddr().(*net.UDPAddr)
	mux, err := testNetwork(t).Dial(peerAddr.IP, peerAddr.Port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mux.Close() })
	held := testContext()
	held.answeredAuth, held.authMID, held.nextPeerMID = true, 1, 2
	return seamed(&Session{mux: mux, current: held})
}

// dispatchPeerRequest has s take a request of the peer's carrying inner at the Message ID after IKE_AUTH
func dispatchPeerRequest(t *testing.T, s *Session, inner []RawPayload) {
	t.Helper()
	held := s.current
	header := Header{SPIInitiator: held.spiI, SPIResponder: held.spiR, ExchangeType: INFORMATIONAL, MessageID: held.authMID + 1}
	request, err := EncryptMessage(held.suite, held.sker, header, nil, inner)
	if err != nil {
		t.Fatal(err)
	}
	var pending *pendingRequest
	if !s.dispatch(request, s.mux.Endpoint(), &pending) {
		t.Fatalf("the request carrying %v was not taken as a fresh authenticated request", inner)
	}
}

// a message Run takes once the peer's Delete closed the mux records no ike.sa.closed, since the session ends for the Delete
// the fragments of one message past reassemblyLimit and an INVALID_SYNTAX answer to the request outstanding each record one while the mux is open
func TestMessageTakenOnceThePeersDeleteClosedTheMuxRecordsNoClose(t *testing.T) {
	t.Run("fragments past the limit", bubble.Run(func(t *testing.T) {
		events := &recorder{}
		s, _ := fragmentingSession(t, events)
		s.current.answeredAuth, s.current.authMID, s.current.nextPeerMID = true, 1, 2
		dispatchPeerRequest(t, s, deleteIKEPayloads())
		if !s.mux.IsClosed() {
			t.Fatal("the peer's Delete left the session open")
		}
		before := len(events.recorded())
		var pending *pendingRequest
		taken := false
		for _, raw := range peerRequest(t, s, s.current.nextPeerMID, reassemblyLimit, 4000) {
			taken = s.dispatch(raw, s.mux.Endpoint(), &pending) || taken
		}
		if !taken {
			t.Fatal("no fragment past the limit was taken")
		}
		if got := events.recorded()[before:]; len(got) != 0 {
			t.Errorf("fragments past the limit taken once the peer's Delete closed the mux recorded %q, want nothing", got)
		}
	}))
	t.Run("an INVALID_SYNTAX answer", bubble.Run(func(t *testing.T) {
		s, _, events := probedSession(t)
		s.current.answeredAuth, s.current.authMID, s.current.nextPeerMID = true, 1, 2
		pending, err := s.startLiveness()
		if err != nil {
			t.Fatal(err)
		}
		dispatchPeerRequest(t, s, deleteIKEPayloads())
		if !s.mux.IsClosed() {
			t.Fatal("the peer's Delete left the session open")
		}
		before := len(events.recorded())
		held := s.current
		answer, err := EncryptMessage(held.suite, held.peerEncryptionKey(), Header{SPIInitiator: held.spiI, SPIResponder: held.spiR, ExchangeType: INFORMATIONAL, Flags: FlagResponse, MessageID: pending.msgID}, nil, invalidSyntaxAnswer)
		if err != nil {
			t.Fatal(err)
		}
		if !s.dispatch(answer, s.mux.Endpoint(), &pending) {
			t.Fatal("the INVALID_SYNTAX answer was not taken as the answer to the liveness check")
		}
		if got := events.recorded()[before:]; len(got) != 0 {
			t.Errorf("an INVALID_SYNTAX answer taken once the peer's Delete closed the mux recorded %q, want nothing", got)
		}
	}))
}

// a lifetime Run finds once the peer's Delete closed the mux records no ike.sa.closed and warns of no delete, since the session ends for the Delete
func TestLifetimeFoundOnceThePeersDeleteClosedTheMuxRecordsNoClose(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		lines := recordLines(t)
		events := &recorder{}
		s := firstReasonSession(t)
		s.events = events.record
		dispatchPeerRequest(t, s, deleteIKEPayloads())
		if !s.mux.IsClosed() {
			t.Fatal("the peer's Delete left the session open")
		}
		pastLifetime(s)
		if err := s.Run(context.Background()); !errors.Is(err, errPeerDeletedIKE) {
			t.Errorf("run returned %v, want the peer's Delete, %v", err, errPeerDeletedIKE)
		}
		if closed := recordedKind(events, "ike.sa.closed"); closed != 0 {
			t.Errorf("a lifetime Run found once the peer's Delete closed the mux recorded %q, want no ike.sa.closed", events.recorded())
		}
		if warned := lines.said(slog.LevelWarn, "ike deleting the IKE SA", "reason"); len(warned) != 0 {
			t.Errorf("a lifetime Run found once the peer's Delete closed the mux warned of deleting the IKE SA for %v", warned)
		}
	})(t)
}

// pastLifetime puts s's IKE SA at its lifetime of an hour
func pastLifetime(s *Session) {
	s.timing.IKERekeyInterval, s.timing.RekeyMargin = time.Hour, time.Hour-time.Second
	s.current.established = time.Now().Add(-time.Hour)
}

// deleteGrace is how long internal/client's closeSession waits for a session's Delete to be answered before it closes the mux
const deleteGrace = 2 * time.Second

// a close sends the session's Delete within deleteGrace of its start, before the retransmission of a request whose last send was lost would have freed the window
// the request is a liveness check, one already retransmitted, an INVALID_SPI report, a Child SA rekey's CREATE_CHILD_SA, or an IKE SA rekey's CREATE_CHILD_SA or IKE_FOLLOWUP_KE, the rekeys holding requestMu across their exchanges
// RFC 7296 section 2.3: "An IKE endpoint MUST wait for a response to each of its messages before sending a subsequent message unless it has received a SET_WINDOW_SIZE Notify message from its peer informing it that the peer is prepared to maintain state for multiple outstanding messages in order to allow greater throughput."
// so the request goes again as the close begins, and a rekey's next request is refused unless it is an IKE SA rekey's Delete of the IKE SA it replaced, which goes before the session's Delete
// the close begins at the lost send, as DeleteIKE begins it, and DeleteIKE runs once the request's caller has given requestMu up, since a bubble's clock stands still while a goroutine waits for a mutex
func TestCloseSendsItsDeleteBeforeALostRequestIsRetransmitted(t *testing.T) {
	hybrid := Suites{kex: []kexEntry{entry768}}
	probe := func(initiator, _ *Session) error {
		initiator.Probe()
		return nil
	}
	// ESP on an SPI the initiator does not hold, which the relay carries from the responder
	report := func(_, responder *Session) error {
		return responder.Mux().SendESPBatch([][]byte{binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, strayedSPI), 1)})
	}
	rekeyChild := func(initiator, _ *Session) error { return initiator.RekeyChild() }
	rekeyIKE := func(initiator, _ *Session) error { return initiator.RekeyIKE() }
	for _, outstanding := range []struct {
		name     string
		lists    Suites
		exchange ExchangeType
		// lost is how many sends of the request go unanswered, the close beginning at the last of them
		lost  int
		start func(initiator, responder *Session) error
		// informational is how many INFORMATIONAL requests the initiator sends after the request's first send: the session's Delete and, behind an IKE SA rekey that completes, the rekey's Delete of the IKE SA it replaced
		informational int
	}{
		{"a liveness check", classicalLists, INFORMATIONAL, 1, probe, 1},
		{"a liveness check already retransmitted", classicalLists, INFORMATIONAL, 2, probe, 1},
		{"an INVALID_SPI report", classicalLists, INFORMATIONAL, 1, report, 1},
		{"a Child SA rekey", classicalLists, CREATE_CHILD_SA, 1, rekeyChild, 1},
		{"an IKE SA rekey", classicalLists, CREATE_CHILD_SA, 1, rekeyIKE, 2},
		{"an IKE SA rekey that runs IKE_FOLLOWUP_KE next", hybrid, CREATE_CHILD_SA, 1, rekeyIKE, 1},
		{"an IKE SA rekey's IKE_FOLLOWUP_KE", hybrid, IKE_FOLLOWUP_KE, 1, rekeyIKE, 2},
	} {
		t.Run(outstanding.name, bubble.Run(func(t *testing.T) {
			var (
				closer  atomic.Pointer[Session]
				mu      sync.Mutex
				lost    int
				lostKey [2]uint64
				closeAt time.Time
				// the first send of each INFORMATIONAL request after the request's first send, by IKE SA and Message ID
				after = map[[2]uint64]time.Time{}
			)
			h := newResponderHarness(t, nil)
			lists := outstanding.lists
			h.lists.Store(&lists)
			cfg := h.peerConfig()
			cfg.Suites = func() Suites { return lists }
			initiator, responder, _, responderRun := dialSuited(t, h, cfg, func(fromInitiator bool, header *Header, _ []byte) bool {
				if !fromInitiator || header == nil || header.IsResponse() {
					return true
				}
				mu.Lock()
				defer mu.Unlock()
				key := [2]uint64{header.SPIInitiator, uint64(header.MessageID)}
				if s := closer.Load(); s != nil && lost < outstanding.lost && header.ExchangeType == outstanding.exchange && (lost == 0 || key == lostKey) {
					lost, lostKey = lost+1, key
					if lost == outstanding.lost {
						closeAt = time.Now()
						s.startClosing()
					}
					return false
				}
				if _, seen := after[key]; !seen && lost > 0 && header.ExchangeType == INFORMATIONAL && key != lostKey {
					after[key] = time.Now()
				}
				return true
			})
			closer.Store(initiator)
			started := make(chan error, 1)
			go func() { started <- outstanding.start(initiator, responder) }()
			if !waitUntil(func() bool {
				mu.Lock()
				defer mu.Unlock()
				return lost == outstanding.lost
			}) {
				t.Fatalf("the initiator did not send the %d %s requests the test loses", outstanding.lost, exchangeName(outstanding.exchange))
			}
			endedWithin(t, started, outstanding.name)
			if err := initiator.DeleteIKE(); err != nil {
				t.Errorf("the Delete of the IKE SA failed: %v", err)
			}
			if err := endedWithin(t, responderRun, "responder"); !errors.Is(err, errPeerDeletedIKE) {
				t.Errorf("the responder's session ended with %v, want the initiator's Delete, %v", err, errPeerDeletedIKE)
			}
			mu.Lock()
			defer mu.Unlock()
			current := initiator.currentContext().spiI
			var own []time.Duration
			for key, at := range after {
				if key[0] == current {
					own = append(own, at.Sub(closeAt))
				}
			}
			if len(own) != 1 || own[0] >= deleteGrace {
				t.Errorf("the initiator sent INFORMATIONAL requests on its current IKE SA %v after the close, want its Delete alone within %v of it", own, deleteGrace)
			}
			if len(after) != outstanding.informational {
				t.Errorf("the initiator sent %d INFORMATIONAL requests after the request's first send, want %d", len(after), outstanding.informational)
			}
		}))
	}
}

// the close's send of the request outstanding as it begins is one of the request's counted sends, so the backoff goes on from it and the request keeps its budget of maxRetransmits sends
// and a request whose sends are spent as the close begins takes no send past them
func TestCloseSendIsOneOfTheRequestsCountedSends(t *testing.T) {
	for _, test := range []struct {
		name    string
		closeAt time.Duration
		// sends is when each send of the liveness check goes, from its first
		sends []time.Duration
	}{
		{"the close in the first wait", time.Second, []time.Duration{0, time.Second, 5 * time.Second, 13 * time.Second, 29 * time.Second}},
		{"the close after the last send", 31 * time.Second, []time.Duration{0, 2 * time.Second, 6 * time.Second, 14 * time.Second, 30 * time.Second}},
	} {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			s, peer, _ := probedSession(t)
			// the retransmissions run on the intervals a session runs
			s.retransmitAfter = requestTimeout
			ended := runSession(t, s)
			first := time.Now()
			s.Probe()
			go func() {
				time.Sleep(test.closeAt)
				s.startClosing()
			}()
			var sends []time.Duration
			buf := make([]byte, 65536)
			for {
				if err := peer.SetReadDeadline(time.Now().Add(time.Minute)); err != nil {
					t.Fatal(err)
				}
				if _, _, err := peer.ReadFromUDP(buf); err != nil {
					break
				}
				sends = append(sends, time.Since(first))
			}
			if !slices.Equal(sends, test.sends) {
				t.Errorf("the liveness check went at %v, want %v", sends, test.sends)
			}
			if err := endedWithin(t, ended, "closing"); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("after %d attempts", maxRetransmits)) {
				t.Errorf("run returned %v, want the peer deemed unresponsive after %d attempts", err, maxRetransmits)
			}
		}))
	}
}

// a request taken once the close began, as a rekey's Delete of the IKE SA it replaced is, takes no send at the close, so its sends keep their schedule
func TestRequestTakenOnceTheCloseBeganWaitsItsFirstInterval(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		s, peer, _ := reportingSession(t)
		replaced := testContext()
		replaced.spiI, replaced.spiR = 0x2122232425262728, 0x3132333435363738
		s.stateMu.Lock()
		s.old, s.oldBy = replaced, time.Now().Add(time.Hour)
		s.stateMu.Unlock()
		runSession(t, s)
		s.startClosing()
		time.Sleep(quietPeriod)
		go func() {
			s.requestMu.Lock()
			defer s.requestMu.Unlock()
			_, _ = s.requestOnLocked(replaced, INFORMATIONAL, deleteIKEPayloads())
		}()
		if got := peerReads(t, peer, quietPeriod); len(got) != 1 {
			t.Errorf("the Delete of the replaced IKE SA went %d times within %v of its first send, want once", len(got), quietPeriod)
		}
	})(t)
}

// a close that begins within the first send of a request the session took finds that request outstanding as it began, so the request takes its next send at once
// the session records the end of a send outage within the send that ends it, on Run's goroutine, and the close begins there
func TestCloseBegunInATakenRequestsFirstSendSendsItAgainAtOnce(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		s, peer, _ := reportingSession(t)
		s.sendFailures = 1
		s.events = onEvent("ike.send.recovered", s.startClosing)
		runSession(t, s)
		go func() { _, _ = s.request(INFORMATIONAL, nil) }()
		if got := peerReads(t, peer, quietPeriod); len(got) != 2 {
			t.Errorf("the request went %d times within %v of its first send, want its first send and the close's", len(got), quietPeriod)
		}
	})(t)
}

// a closing IKE SA starts no liveness check, not even one a probe asks for, so its window is free for its Delete
func TestClosingIKESAStartsNoLivenessCheck(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		s, peer, _ := reportingSession(t)
		runSession(t, s)
		s.startClosing()
		s.Probe()
		if got := peerReads(t, peer, quietPeriod); len(got) != 0 {
			t.Fatalf("the closing session sent %d datagrams when asked to probe, want none", len(got))
		}
		deleted := make(chan error, 1)
		go func() { deleted <- s.DeleteIKE() }()
		_, header, inner := readOwnRequest(t, s, peer)
		if header.ExchangeType != INFORMATIONAL || findType(inner, PayloadD) == nil {
			t.Errorf("the closing session's first request is exchange %d carrying %v, want its Delete", header.ExchangeType, payloadTypes(inner))
		}
		answerOwnRequest(t, s, peer, header, nil)
		if err := answeredWithin(t, deleted, "the Delete of the IKE SA"); err != nil {
			t.Errorf("the Delete of the IKE SA failed: %v", err)
		}
	})(t)
}

// The retirement sweep used to be reached by a hundred-millisecond poll that
// this series removed, so the loop's own deadline is now the only thing that
// brings it around. Everything else the loop waits for on an idle session is
// dead peer detection ten seconds out, so a replaced inbound SA would sit
// registered until something unrelated happened to wake the loop.
func TestRunLoopWakesForRetirement(t *testing.T) { bubble.Run(testRunLoopWakesForRetirement)(t) }

func testRunLoopWakesForRetirement(t *testing.T) {
	mux, _ := lifecycleMuxes(t)
	retired := make(chan uint32, 1)
	s := seamed(&Session{mux: mux, current: &ikeContext{}, requests: make(chan *localRequest)})
	s.SetChildRetireHandler(func(spi uint32) error { retired <- spi; return nil })
	const spi = uint32(0x11223344)
	s.childMu.Lock()
	s.retired = append(s.retired, childRetirement{spi: spi, expiresAt: time.Now().Add(200 * time.Millisecond)})
	s.childMu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	select {
	case got := <-retired:
		if got != spi {
			t.Fatalf("the sweep retired SPI %08x, which is not the one that expired, %08x", got, spi)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the loop never woke for the retirement, so the replaced keys stay installed")
	}
	cancel()
	<-done
}

// The same wiring for a retained IKE SA. While one is held, handleIKERekey
// answers every peer-initiated rekey with TEMPORARY_FAILURE, so the loop has
// to wake for its deadline rather than leave it to whatever happens next: a
// peer that rekeys once and goes quiet produces no other event at all.
func TestRunLoopWakesForRetainedIKESA(t *testing.T) { bubble.Run(testRunLoopWakesForRetainedIKESA)(t) }

func testRunLoopWakesForRetainedIKESA(t *testing.T) {
	mine, theirs := lifecycleMuxes(t)
	const spi = uint64(0x1122334455667788)
	replaced := &ikeContext{spiI: spi, spiR: 2}
	s := seamed(&Session{mux: mine, current: &ikeContext{spiI: 3, spiR: 4}, requests: make(chan *localRequest)})
	if err := mine.RegisterIKE(spi); err != nil {
		t.Fatal(err)
	}
	s.stateMu.Lock()
	s.old, s.oldBy = replaced, time.Now().Add(200*time.Millisecond)
	s.stateMu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	// Waited for on the SPI rather than on contextRetired: the flag flips
	// under stateMu and the mux is told after the unlock, so polling the flag
	// and then reading the hub reads through that window.
	deadline := time.Now().Add(5 * time.Second)
	for theirs.RegisterIKE(spi) != nil {
		if time.Now().After(deadline) {
			cancel()
			<-done
			t.Fatal("the loop never woke for the deadline, so every later peer rekey stays refused")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !s.contextRetired(replaced) {
		t.Error("the SPI was released while the session still holds the SA it belongs to")
	}
	cancel()
	<-done
}

// captureLevels keeps the level of every record logged until the test ends
func captureLevels(t *testing.T) *[]slog.Level {
	t.Helper()
	levels := new([]slog.Level)
	logtest.SetDefault(t, slog.New(&levelRecorder{levels: levels}))
	return levels
}

func countLevel(levels []slog.Level, level slog.Level) int {
	count := 0
	for _, logged := range levels {
		if logged == level {
			count++
		}
	}
	return count
}

func runSession(t *testing.T, s *Session) <-chan error {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	result, exited := make(chan error, 1), make(chan struct{})
	go func() {
		defer close(exited)
		result <- s.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-exited:
		case <-time.After(answerBudget):
			t.Error("the session's control loop did not return")
		}
	})
	return result
}

// unbuildableSession holds a key encrypt refuses, and with it builds no request
// it answers the error a check it starts ends the session with
func unbuildableSession(t *testing.T, dpdEvery time.Duration) (*Session, string) {
	t.Helper()
	mux, _ := lifecycleMuxes(t)
	ikeCtx := testContext()
	ikeCtx.skei = []byte{1, 2, 3}
	_, refused := EncryptMessage(ikeCtx.suite, ikeCtx.skei, Header{}, nil, nil)
	if refused == nil {
		t.Fatal("encrypt took a three-byte key, so this session proves nothing")
	}
	return seamed(&Session{mux: mux, current: ikeCtx, requests: make(chan *localRequest), probes: make(chan struct{}, 1), dpdEvery: dpdEvery}),
		"ike: start a liveness check: " + refused.Error()
}

// a liveness check that cannot be built ends the session with why
// retrying it would send nothing for as long as the session stood
func TestLivenessCheckThatCannotBeBuiltEndsTheSession(t *testing.T) {
	bubble.Run(testLivenessCheckThatCannotBeBuiltEndsTheSession)(t)
}

func testLivenessCheckThatCannotBeBuiltEndsTheSession(t *testing.T) {
	const interval = 20 * time.Millisecond
	s, want := unbuildableSession(t, interval)
	select {
	case err := <-runSession(t, s):
		if err == nil || err.Error() != want {
			t.Errorf("the session ended with %v, want %s", err, want)
		}
	case <-time.After(answerBudget):
		t.Fatal("a session whose liveness check cannot be built never ended")
	}
	if !s.mux.IsClosed() {
		t.Error("the session ended with its mux open")
	}
}

// a failed send says nothing about the peer, RFC 7296 section 2.4, so only the spent budget ends the session
func TestSessionThatCannotSendEndsAfterItsBudget(t *testing.T) {
	bubble.Run(testSessionThatCannotSendEndsAfterItsBudget)(t)
}

func testSessionThatCannotSendEndsAfterItsBudget(t *testing.T) {
	levels := captureLevels(t)
	const interval, first = 20 * time.Millisecond, 10 * time.Millisecond
	// the check starts an interval in
	// and its attempts wait 1, 2, 4, 8 and 16 times first
	budget := interval + first*(1+2+4+8+16)
	events := &recorder{}
	s := seamed(&Session{mux: unsendableMux(t), current: testContext(), requests: make(chan *localRequest),
		dpdEvery: interval, retransmitAfter: first, events: events.record})
	started := time.Now()
	done := runSession(t, s)
	select {
	case err := <-done:
		if elapsed := time.Since(started); elapsed < budget {
			t.Errorf("the session ended after %s, before its budget of %s ran out: %v", elapsed, budget, err)
		}
		if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("unresponsive after %d attempts", maxRetransmits)) {
			t.Errorf("the session ended with %v, want its budget run out", err)
		}
	case <-time.After(answerBudget):
		t.Fatal("a session that cannot send never ended, so its dialer never dials again")
	}
	if s.sendFailures != maxRetransmits {
		t.Errorf("%d sends failed, want every one of the %d attempts", s.sendFailures, maxRetransmits)
	}
	if got := countLevel(*levels, slog.LevelWarn); got != 1 {
		t.Errorf("%d failed sends warned %d times, want once", maxRetransmits, got)
	}
	if got := countLevel(*levels, slog.LevelDebug); got != maxRetransmits-1 {
		t.Errorf("the failures after the first logged %d debug lines, want %d", got, maxRetransmits-1)
	}
	if failed, recovered := recordedKind(events, "ike.send.failed"), recordedKind(events, "ike.send.recovered"); failed != 1 || recovered != 0 {
		t.Errorf("the outage recorded %d failures and %d recoveries, want one failure", failed, recovered)
	}
}

// an outage of replies is said once and ended by a reply that goes out
// a cached reply goes to the address a replay came from, so it neither adds to an outage nor ends one, and one that cannot go out ends nothing
func TestFailedReplyKeepsTheSession(t *testing.T) { bubble.Run(testFailedReplyKeepsTheSession)(t) }

func testFailedReplyKeepsTheSession(t *testing.T) {
	levels := captureLevels(t)
	peer := listenPeer(t)
	peerAddr := peer.LocalAddr().(*net.UDPAddr)
	mux, err := listenHub(t).NewMux(peerAddr.IP, peerAddr.Port)
	if err != nil {
		t.Fatal(err)
	}
	ikeCtx := testContext()
	events := &recorder{}
	s := &Session{mux: mux, current: ikeCtx, events: events.record}
	if err := mux.RegisterIKE(ikeCtx.spiI); err != nil {
		t.Fatal(err)
	}
	// sends to it are refused as to an arrival address that went away
	unreachable := unsendableMux(t).Endpoint()
	request := func(id uint32) []byte {
		t.Helper()
		raw, err := EncryptMessage(ikeCtx.suite, ikeCtx.sker, Header{SPIInitiator: ikeCtx.spiI, SPIResponder: ikeCtx.spiR,
			ExchangeType: INFORMATIONAL, MessageID: id}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	var pending *pendingRequest
	fromPeer := func(raw []byte) bool {
		t.Helper()
		if _, err := peer.WriteToUDP(withNonESPMarker(raw), muxLoopback(mux)); err != nil {
			t.Fatal(err)
		}
		received, source, err := mux.RecvIKEFromUntil(time.Now().Add(answerBudget))
		if err != nil {
			t.Fatal(err)
		}
		taken := s.dispatch(received, source, &pending)
		buf := make([]byte, 2048)
		if err := peer.SetReadDeadline(time.Now().Add(answerBudget)); err != nil {
			t.Fatal(err)
		}
		if n, _, err := peer.ReadFromUDP(buf); err != nil || ikeCtx.lastPeer.response == nil || len(ikeCtx.lastPeer.response.datagrams) != 1 || !bytes.Equal(buf[NonESPMarkerLen:n], ikeCtx.lastPeer.response.datagrams[0]) {
			t.Fatalf("the peer was not answered with the reply kept for its request: %v", err)
		}
		return taken
	}
	outage := func(step string, failures, warned, failed, recovered int) {
		t.Helper()
		got := [4]int{s.sendFailures, countLevel(*levels, slog.LevelWarn), recordedKind(events, "ike.send.failed"), recordedKind(events, "ike.send.recovered")}
		if want := [4]int{failures, warned, failed, recovered}; got != want {
			t.Errorf("%s: the session counts failures, warnings, recorded failures and recoveries as %v, want %v", step, got, want)
		}
	}

	// a replay is the request bitwise, as RFC 7296 section 2.1 has a retransmission
	first := request(0)
	if !s.dispatch(first, unreachable, &pending) {
		t.Fatal("a fresh request was not taken")
	}
	if mux.IsClosed() {
		t.Fatal("a reply that could not go out ended the session")
	}
	outage("a reply that could not go out", 1, 1, 1, 0)
	if s.dispatch(first, unreachable, &pending) || mux.IsClosed() || ikeCtx.lastPeer.answers != 1 {
		t.Fatalf("a replay whose reply could not go out was taken as fresh or ended the session, after %d answers, want 1", ikeCtx.lastPeer.answers)
	}
	// the session's endpoint moved to the address the fresh request came from, so the peer's own replay draws the reply within the octets it sent
	if fromPeer(first) {
		t.Fatal("a replay was taken as fresh")
	}
	outage("replays answered from the cache", 1, 1, 1, 0)
	if !fromPeer(request(1)) {
		t.Fatal("a fresh request from the peer was not taken")
	}
	outage("a reply that went out", 0, 1, 1, 1)
	if !s.dispatch(request(2), unreachable, &pending) {
		t.Fatal("a fresh request was not taken")
	}
	outage("a second outage", 1, 2, 2, 1)
}

// probedSession dials a peer socket with its timers an hour out
func probedSession(t *testing.T) (*Session, *transport.MemoryConn, *recorder) {
	t.Helper()
	peer := listenPeer(t)
	peerAddr := peer.LocalAddr().(*net.UDPAddr)
	mux, err := listenHub(t).NewMux(peerAddr.IP, peerAddr.Port)
	if err != nil {
		t.Fatal(err)
	}
	events := &recorder{}
	return seamed(&Session{mux: mux, current: testContext(), requests: make(chan *localRequest), probes: make(chan struct{}, 1),
		dpdEvery: time.Hour, retransmitAfter: time.Hour, events: events.record}), peer, events
}

// readRequest checks the session sent an empty INFORMATIONAL request
func readRequest(t *testing.T, s *Session, peer *transport.MemoryConn) []byte {
	t.Helper()
	raw, header, inner := readOwnRequest(t, s, peer)
	if header.ExchangeType != INFORMATIONAL || len(inner) != 0 {
		t.Fatalf("the session sent exchange %d with %d payloads, want a liveness check", header.ExchangeType, len(inner))
	}
	return raw
}

func awaitProbes(t *testing.T, events *recorder, count int) {
	t.Helper()
	for deadline := time.Now().Add(answerBudget); recordedKind(events, "ike.probe") < count; time.Sleep(recordPoll) {
		if time.Now().After(deadline) {
			t.Fatalf("the session acted on %d probes, want %d", recordedKind(events, "ike.probe"), count)
		}
	}
}

// the liveness interval here is an hour
func TestProbeStartsALivenessCheckAtOnce(t *testing.T) {
	bubble.Run(testProbeStartsALivenessCheckAtOnce)(t)
}

func testProbeStartsALivenessCheckAtOnce(t *testing.T) {
	s, peer, events := probedSession(t)
	runSession(t, s)
	s.Probe()
	readRequest(t, s, peer)
	awaitProbes(t, events, 1)
	if got := events.recorded(); !slices.Contains(got, "ike.probe > action=liveness check message_id=0") {
		t.Errorf("the session recorded %q, want the liveness check it sent", got)
	}
}

// the retransmission is due an hour later, and RFC 7296 section 2.1 has it sent bit for bit
func TestProbeRetransmitsTheOutstandingRequestAtOnce(t *testing.T) {
	bubble.Run(testProbeRetransmitsTheOutstandingRequestAtOnce)(t)
}

func testProbeRetransmitsTheOutstandingRequestAtOnce(t *testing.T) {
	s, peer, events := probedSession(t)
	runSession(t, s)
	s.Probe()
	first := readRequest(t, s, peer)
	awaitProbes(t, events, 1)
	s.Probe()
	if again := readRequest(t, s, peer); !bytes.Equal(again, first) {
		t.Error("the probe sent something other than the outstanding request")
	}
	awaitProbes(t, events, 2)
	if got := events.recorded(); !slices.Contains(got, "ike.probe > action=retransmission message_id=0") {
		t.Errorf("the session recorded %q, want the retransmission it sent", got)
	}
}

// a probe of an unchanged cut spends one send without moving its deadline, and a spent cut takes no more
func TestProbeResendsWithinBudgetWithoutMovingDeadline(t *testing.T) {
	bubble.Run(testProbeResendsWithinBudgetWithoutMovingDeadline)(t)
}

func testProbeResendsWithinBudgetWithoutMovingDeadline(t *testing.T) {
	s, peer, _ := probedSession(t)
	pending, err := s.startLiveness()
	if err != nil {
		t.Fatal(err)
	}
	first := readRequest(t, s, peer)
	deadline := pending.deadline
	for range maxRetransmits - 1 {
		if probed, err := s.probe(pending, false); err != nil || probed != pending {
			t.Fatalf("a probe with a request outstanding answered %v, another request %v", err, probed != pending)
		}
		if again := readRequest(t, s, peer); !bytes.Equal(again, first) {
			t.Fatal("a probe sent something other than the outstanding request")
		}
	}
	if _, err := s.probe(pending, false); err != nil {
		t.Fatal(err)
	}
	if got := peerReads(t, peer, time.Millisecond); len(got) != 0 {
		t.Errorf("the spent cut sent %d more datagrams", len(got))
	}
	if pending.sent != maxRetransmits || pending.attempts != maxRetransmits || !pending.deadline.Equal(deadline) {
		t.Errorf("probes left %d sends and %d attempts due at %s, want %d due at %s",
			pending.sent, pending.attempts, pending.deadline, maxRetransmits, deadline)
	}
}

// both ends of a real handshake take probes, which the constructors make room for
func TestProbesRunHasNotGotToAreOne(t *testing.T) { bubble.Run(testProbesRunHasNotGotToAreOne)(t) }

func testProbesRunHasNotGotToAreOne(t *testing.T) {
	answered, dialed := &recorder{}, &recorder{}
	h := newResponderHarness(t, nil, answered.record)
	cfg := h.peerConfig()
	cfg.Events = dialed.record
	ctx, cancel := context.WithTimeout(context.Background(), answerBudget)
	defer cancel()
	initiator, err := InitiateContext(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	responder := <-h.sessions
	<-h.identities
	for range 5 {
		initiator.Probe()
		responder.Probe()
	}
	runSession(t, initiator)
	runSession(t, responder)
	awaitProbes(t, dialed, 1)
	awaitProbes(t, answered, 1)
	time.Sleep(quietPeriod)
	if got := recordedKind(dialed, "ike.probe"); got != 1 {
		t.Errorf("five probes before the dialed session's loop ran were acted on %d times, want once", got)
	}
	if got := recordedKind(answered, "ike.probe"); got != 1 {
		t.Errorf("five probes before the answered session's loop ran were acted on %d times, want once", got)
	}
}

// a probe that cannot build the check it asks for ends the session as that check would
// the liveness interval here is an hour, and only the probe starts a check
func TestProbeThatCannotBuildACheckEndsTheSession(t *testing.T) {
	bubble.Run(testProbeThatCannotBuildACheckEndsTheSession)(t)
}

func testProbeThatCannotBuildACheckEndsTheSession(t *testing.T) {
	s, want := unbuildableSession(t, time.Hour)
	done := runSession(t, s)
	s.Probe()
	select {
	case err := <-done:
		if err == nil || err.Error() != want {
			t.Errorf("the session ended with %v, want %s", err, want)
		}
	case <-time.After(answerBudget):
		t.Fatal("a session whose probe cannot build a check never ended")
	}
	if !s.mux.IsClosed() {
		t.Error("the session ended with its mux open")
	}
}

// probes spend an unanswered exchange's sends without extending its deadline
func TestProbesSpendAnUnansweredExchangeBudget(t *testing.T) {
	bubble.Run(testProbesSpendAnUnansweredExchangeBudget)(t)
}

func testProbesSpendAnUnansweredExchangeBudget(t *testing.T) {
	const first, every = 20 * time.Millisecond, 5 * time.Millisecond
	events := &recorder{}
	s := seamed(&Session{mux: unsendableMux(t), current: testContext(), requests: make(chan *localRequest), probes: make(chan struct{}, 1),
		dpdEvery: time.Hour, retransmitAfter: first, events: events.record})
	done := runSession(t, s)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		tick := time.NewTicker(every)
		defer tick.Stop()
		for {
			s.Probe()
			select {
			case <-stop:
				return
			case <-tick.C:
			}
		}
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("unresponsive after %d attempts", maxRetransmits)) {
			t.Errorf("the exchange ended with %v, want its send budget spent", err)
		}
	case <-time.After(answerBudget):
		t.Fatal("probes kept an exchange the peer never answers alive")
	}
	if s.sendFailures != maxRetransmits {
		t.Errorf("the exchange spent %d sends, want %d", s.sendFailures, maxRetransmits)
	}
	if !slices.Contains(events.recorded(), "ike.probe > action=retransmission message_id=0") {
		t.Error("no probe spent a send of the outstanding exchange")
	}
}

// RFC 7296 section 2.3: "An IKE endpoint MUST wait for a response to each of its messages before sending a subsequent message unless it has received a SET_WINDOW_SIZE Notify message from its peer informing it that the peer is prepared to maintain state for multiple outstanding messages in order to allow greater throughput."
// a request queued while a liveness check is out goes out only once the check is answered, at the next Message ID
func TestLocalRequestWaitsForTheOutstandingExchange(t *testing.T) {
	bubble.Run(testLocalRequestWaitsForTheOutstandingExchange)(t)
}

func testLocalRequestWaitsForTheOutstandingExchange(t *testing.T) {
	s, peer, _ := probedSession(t)
	s.requests = make(chan *localRequest, 1)
	held := s.current
	if err := s.mux.RegisterIKE(held.spiI); err != nil {
		t.Fatal(err)
	}
	runSession(t, s)
	answer := func(raw []byte) {
		t.Helper()
		header, err := decodeHeader(raw)
		if err != nil {
			t.Fatal(err)
		}
		response, err := EncryptMessage(held.suite, held.sker, Header{SPIInitiator: held.spiI, SPIResponder: held.spiR,
			ExchangeType: INFORMATIONAL, Flags: FlagResponse, MessageID: header.MessageID}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := peer.WriteToUDP(withNonESPMarker(response), muxLoopback(s.mux)); err != nil {
			t.Fatal(err)
		}
	}
	s.Probe()
	check := readRequest(t, s, peer)
	requested := make(chan error, 1)
	go func() {
		_, err := s.request(INFORMATIONAL, nil)
		requested <- err
	}()
	if err := peer.SetReadDeadline(time.Now().Add(quietPeriod)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	if n, _, err := peer.ReadFromUDP(buf); err == nil {
		t.Fatalf("the session sent %x while its liveness check was out, want nothing", buf[NonESPMarkerLen:n])
	}
	answer(check)
	next := readRequest(t, s, peer)
	if header, err := decodeHeader(next); err != nil || header.MessageID != 1 {
		t.Fatalf("the queued request went out as %+v (%v), want Message ID 1", header, err)
	}
	answer(next)
	select {
	case err := <-requested:
		if err != nil {
			t.Errorf("the queued request ended with %v, want its answer", err)
		}
	case <-time.After(answerBudget):
		t.Fatal("the queued request never ended")
	}
}

// sessions dialed and answered with no rekey retry configured back off from DefaultRetryFirst to DefaultRetryMax once they run
func TestSessionsWithNoRetryConfiguredBackOffByTheDefaults(t *testing.T) {
	bubble.Run(testSessionsWithNoRetryConfiguredBackOffByTheDefaults)(t)
}

func testSessionsWithNoRetryConfiguredBackOffByTheDefaults(t *testing.T) {
	h := newResponderHarness(t, nil)
	initiator, err := h.dial(t)
	if err != nil {
		t.Fatalf("initiate: %v", err)
	}
	defer initiator.Mux().Close()
	var responder *Session
	select {
	case responder = <-h.sessions:
	case <-time.After(answerBudget):
		t.Fatal("the responder produced no session")
	}
	defer responder.Mux().Close()
	for name, s := range map[string]*Session{"initiator": initiator, "responder": responder} {
		s.rekeyJitterSource = func(time.Duration) (time.Duration, error) { return 0, nil }
		done := runSession(t, s)
		s.Mux().Close()
		select {
		case <-done:
		case <-time.After(answerBudget):
			t.Fatalf("the %s's control loop did not return", name)
		}
		if first, last := s.rekeyRetryDelay(1), s.rekeyRetryDelay(64); first != DefaultRetryFirst || last != DefaultRetryMax {
			t.Errorf("the %s backs off from %s to %s, want %s to %s", name, first, last, DefaultRetryFirst, DefaultRetryMax)
		}
	}
}
