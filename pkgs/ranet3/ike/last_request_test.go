// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

// RFC 7296 section 2.8: "the Delete payload to delete itself MUST be the last request sent over the old IKE SA."
// once a Delete of the IKE SA has gone out, a request queued behind it is refused, and neither a probe nor the liveness interval starts a check, so nothing more goes out on that SA
func TestNothingFollowsADeleteOfTheIKESA(t *testing.T) {
	bubble.Run(testNothingFollowsADeleteOfTheIKESA)(t)
}

func testNothingFollowsADeleteOfTheIKESA(t *testing.T) {
	h := newResponderHarness(t, nil)
	var requests atomic.Int32
	cfg := h.peerConfig()
	cfg.RemotePort = relay(t, h.remotePort, func(fromInitiator bool, header *Header, _ []byte) bool {
		if fromInitiator && header != nil && !header.IsResponse() && header.ExchangeType == INFORMATIONAL {
			requests.Add(1)
		}
		return true
	})
	initiator, responder := dialPaused(t, h, cfg)
	runSession(t, responder)
	runSession(t, initiator)
	if !waitUntil(initiator.serving.Load) {
		t.Fatal("Run never served the session")
	}
	if err := initiator.DeleteIKE(); err != nil {
		t.Fatalf("the Delete of the IKE SA failed: %v", err)
	}
	sent := requests.Load()
	if _, err := initiator.request(INFORMATIONAL, nil); err == nil {
		t.Error("a request after the Delete of the IKE SA was answered")
	}
	initiator.Probe()
	// a liveness check would fall due an interval after the Delete's answer
	time.Sleep(defaultDPDInterval + quietPeriod)
	if got := requests.Load() - sent; got != 0 {
		t.Errorf("%d INFORMATIONAL requests went out after the Delete of the IKE SA, want none", got)
	}
}

// RFC 7296 section 2.8 requires the IKE SA's Delete to be its last request
func TestPreRunDeleteIKESendsOnce(t *testing.T) {
	h := newResponderHarness(t, nil)
	initiator, responder := dialPaused(t, h, h.peerConfig())
	t.Cleanup(func() {
		_ = initiator.Mux().Close()
		_ = responder.Mux().Close()
	})

	start := make(chan struct{})
	done := make(chan error, 2)
	for range 2 {
		go func() {
			<-start
			done <- initiator.DeleteIKE()
		}()
	}
	close(start)
	for range 2 {
		if err := answeredWithin(t, done, "the Delete of the IKE SA"); err != nil {
			t.Fatalf("the Delete of the IKE SA failed: %v", err)
		}
	}

	raw, err := recvIKEUntil(responder.Mux(), time.Now().Add(answerBudget))
	if err != nil {
		t.Fatalf("the responder received no Delete of the IKE SA: %v", err)
	}
	message, err := DecodeMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	inner, err := DecryptMessage(responder.current.suite, responder.current.peerEncryptionKey(), raw, message)
	if err != nil {
		t.Fatal(err)
	}
	if message.Header.ExchangeType != INFORMATIONAL || message.Header.IsResponse() || len(inner) != 1 || !deletesIKE(inner) {
		t.Errorf("the first request was exchange %d response %v carrying %v, want one INFORMATIONAL Delete of the IKE SA", message.Header.ExchangeType, message.Header.IsResponse(), inner)
	}
	select {
	case <-responder.Mux().IKE():
		t.Error("another IKE request followed the Delete of the IKE SA")
	case <-responder.Mux().Done():
		t.Error("the responder mux closed before the quiet period")
	case <-time.After(quietPeriod):
	}
}

// RFC 7296 section 2.8 requires a Delete of the IKE SA to remain the last request when Run starts later
func TestPreRunDeleteThenRunChildFailureSendsNoRequest(t *testing.T) {
	h := newResponderHarness(t, nil)
	initiator, responder := dialPaused(t, h, h.peerConfig())
	t.Cleanup(func() {
		_ = initiator.Mux().Close()
		_ = responder.Mux().Close()
	})
	if err := initiator.DeleteIKE(); err != nil {
		t.Fatalf("the Delete of the IKE SA failed: %v", err)
	}
	raw, err := recvIKEUntil(responder.Mux(), time.Now().Add(answerBudget))
	if err != nil {
		t.Fatalf("the responder received no Delete of the IKE SA: %v", err)
	}
	message, err := DecodeMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	inner, err := DecryptMessage(responder.current.suite, responder.current.peerEncryptionKey(), raw, message)
	if err != nil {
		t.Fatal(err)
	}
	if message.Header.ExchangeType != INFORMATIONAL || message.Header.IsResponse() || !deletesIKE(inner) {
		t.Fatalf("the first request was exchange %d response %v carrying %v, want an INFORMATIONAL Delete of the IKE SA", message.Header.ExchangeType, message.Header.IsResponse(), inner)
	}
	run := runSession(t, initiator)
	initiator.ChildFailed(errors.New("dataplane failure"))
	select {
	case <-responder.Mux().IKE():
		t.Error("another IKE request followed the Delete of the IKE SA")
	case <-responder.Mux().Done():
		t.Error("the responder mux closed before the quiet period")
	case <-time.After(quietPeriod):
	}
	endedWithin(t, run, "initiator")
}

// RFC 7296 section 2.1 requires the owner of the last request to retransmit until answered or deemed failed
func TestRunDeleteSurvivesConcurrentDeleteIKE(t *testing.T) {
	h := newResponderHarness(t, nil)
	first, release := make(chan struct{}), make(chan struct{}, 1)
	retransmitted := make(chan struct{}, 1)
	var sends atomic.Int32
	cfg := h.peerConfig()
	cfg.RemotePort = relay(t, h.remotePort, func(fromInitiator bool, header *Header, _ []byte) bool {
		if !fromInitiator || header == nil || header.IsResponse() || header.ExchangeType != INFORMATIONAL {
			return true
		}
		switch sends.Add(1) {
		case 1:
			close(first)
			<-release
			return false
		case 2:
			retransmitted <- struct{}{}
		}
		return true
	})
	t.Cleanup(func() {
		select {
		case release <- struct{}{}:
		default:
		}
	})
	initiator, responder := dialPaused(t, h, cfg)
	t.Cleanup(func() {
		_ = initiator.Mux().Close()
		_ = responder.Mux().Close()
	})
	runSession(t, responder)
	failure := errors.New("dataplane failure")
	run := make(chan error, 1)
	go func() { run <- initiator.run(t.Context(), failure) }()
	select {
	case <-first:
	case <-time.After(answerBudget):
		t.Fatal("Run sent no Delete of the IKE SA")
	}
	deleted := make(chan error, 1)
	go func() { deleted <- initiator.DeleteIKE() }()
	if err := answeredWithin(t, deleted, "the concurrent DeleteIKE"); !errors.Is(err, errTerminalDeleteClaimed) {
		t.Fatalf("the nonclaiming DeleteIKE returned %v, want the claimed Delete error", err)
	}
	select {
	case <-initiator.Mux().Done():
		t.Fatal("the nonclaiming DeleteIKE closed the mux during Run's Delete")
	default:
	}
	stillRunning(t, run)
	release <- struct{}{}
	select {
	case <-retransmitted:
	case <-time.After(answerBudget):
		t.Fatal("Run did not retransmit its lost Delete")
	}
	if err := endedWithin(t, run, "initiator"); !errors.Is(err, failure) {
		t.Errorf("Run ended with %v, want %v", err, failure)
	}
}

// a rekey asked for before Run serves the session holds requestMu while it waits for Run
// so Run, which takes no lock such a caller holds, starts, answers the rekey and answers the peer
// the rekey verb asks every live session, and a session is live before its Run starts
func TestRekeyBeforeRunServesIsAnswered(t *testing.T) {
	for _, c := range []struct {
		name  string
		rekey func(*Session) error
	}{
		{"Child SA", (*Session).RekeyChild},
		{"IKE SA", (*Session).RekeyIKE},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newResponderHarness(t, nil)
			initiator, responder := dialPaused(t, h, h.peerConfig())
			t.Cleanup(func() {
				_ = initiator.Mux().Close()
				_ = responder.Mux().Close()
			})
			runSession(t, responder)
			rekeyed := make(chan error, 1)
			go func() { rekeyed <- c.rekey(initiator) }()
			// the rekey holds requestMu once its request waits in the queue
			if !waitUntil(func() bool { return len(initiator.requests) == 1 || len(rekeyed) == 1 }) {
				t.Fatal("the rekey queued no request")
			}
			if len(rekeyed) == 1 {
				t.Fatalf("the rekey returned %v before Run started", <-rekeyed)
			}
			run := runSession(t, initiator)
			if err := answeredWithin(t, rekeyed, "the rekey asked for before Run"); err != nil {
				t.Fatalf("the rekey asked for before Run failed: %v", err)
			}
			checked := make(chan error, 1)
			go func() {
				_, err := responder.request(INFORMATIONAL, nil)
				checked <- err
			}()
			if err := answeredWithin(t, checked, "the peer's liveness check"); err != nil {
				t.Fatalf("the session did not answer the peer's liveness check: %v", err)
			}
			stillRunning(t, run)
		})
	}
}

// RFC 7296 section 2.4: "In this case, an IKE endpoint SHOULD send a Delete payload indicating that it has closed the IKE SA unless the other endpoint is no longer responding."
// a caller's Delete of the IKE SA waits in the queue behind a liveness check when the session starts ending
// so once the check is answered that Delete goes out as the last request, and the peer's session ends with it
func TestSessionEndingSendsTheDeleteQueuedBehindALivenessCheck(t *testing.T) {
	bubble.Run(testSessionEndingSendsTheDeleteQueuedBehindALivenessCheck)(t)
}

func testSessionEndingSendsTheDeleteQueuedBehindALivenessCheck(t *testing.T) {
	h := newResponderHarness(t, nil)
	events := &recorder{}
	var watching, held atomic.Bool
	// the Message ID of the first INFORMATIONAL request once watching, the liveness check, and -1 before it
	var check atomic.Int64
	check.Store(-1)
	var deletes atomic.Int32
	lost := make(chan struct{})
	var first sync.Once
	cfg := h.peerConfig()
	cfg.Events = events.record
	cfg.RemotePort = relay(t, h.remotePort, func(fromInitiator bool, header *Header, _ []byte) bool {
		if !watching.Load() || !fromInitiator || header == nil || header.IsResponse() || header.ExchangeType != INFORMATIONAL {
			return true
		}
		check.CompareAndSwap(-1, int64(header.MessageID))
		if int64(header.MessageID) != check.Load() {
			deletes.Add(1)
			return true
		}
		if held.Load() {
			first.Do(func() { close(lost) })
			return false
		}
		return true
	})
	initiator, responder := dialPaused(t, h, cfg)
	responderRun := runSession(t, responder)
	run := runSession(t, initiator)
	if !waitUntil(initiator.serving.Load) {
		t.Fatal("Run never served the session")
	}
	held.Store(true)
	watching.Store(true)
	initiator.Probe()
	select {
	case <-lost:
	case <-time.After(answerBudget):
		t.Fatal("no liveness check went out")
	}
	done := make(chan error, 1)
	go func() { done <- initiator.DeleteIKE() }()
	if !waitUntil(func() bool { return len(initiator.requests) == 1 }) {
		t.Fatal("the Delete of the IKE SA did not wait in the queue behind the liveness check")
	}
	failure := errors.New("dataplane failure")
	initiator.ChildFailed(failure)
	if !waitUntil(func() bool {
		return slices.ContainsFunc(events.recorded(), func(line string) bool { return strings.HasPrefix(line, "ike.sa.closed ") })
	}) {
		t.Fatal("the session did not start ending")
	}
	held.Store(false)
	if err := answeredWithin(t, done, "the Delete of the IKE SA"); err != nil {
		t.Fatalf("the queued Delete of the IKE SA failed: %v", err)
	}
	if err := endedWithin(t, run, "initiator"); !errors.Is(err, failure) {
		t.Errorf("the session ended with %v, want %v", err, failure)
	}
	if err := endedWithin(t, responderRun, "responder"); !errors.Is(err, errPeerDeletedIKE) {
		t.Errorf("the responder's session ended with %v, want the initiator's Delete, %v", err, errPeerDeletedIKE)
	}
	if got := deletes.Load(); got != 1 {
		t.Errorf("%d requests followed the liveness check, want the Delete of the IKE SA alone", got)
	}
}

// RFC 7296 section 2.8: "the Delete payload to delete itself MUST be the last request sent over the old IKE SA."
// the session starts ending while a caller's Delete of the IKE SA is out, or reaches a lifetime once that Delete is answered
// so it ends with the ending's error and sends no Delete of its own, whether or not the caller closes the mux once its Delete returns, as closeSession does
func TestSessionEndingBehindADeleteOfTheIKESASendsNoDeleteOfItsOwn(t *testing.T) {
	for name, c := range map[string]struct{ closeAfter, lifetime bool }{
		"the caller keeps the mux":                     {},
		"the caller closes the mux":                    {closeAfter: true},
		"a lifetime falls once the Delete is answered": {lifetime: true},
	} {
		t.Run(name, bubble.Run(func(t *testing.T) {
			h := newResponderHarness(t, nil)
			events := &recorder{}
			var mu sync.Mutex
			var watching atomic.Bool
			// the sends of each request the initiator makes once the Delete is asked for, by exchange and Message ID
			sends := map[[2]uint32]int{}
			// with held set, every send of the Delete is lost
			var held atomic.Bool
			held.Store(!c.lifetime)
			lost := make(chan struct{})
			var first sync.Once
			cfg := h.peerConfig()
			cfg.Events = events.record
			if c.lifetime {
				// the Child SA's rekey falls due well after the Delete is answered and is refused, and its lifetime then falls with no rekey running
				cfg.IKERekeyInterval, cfg.ChildRekeyInterval, cfg.RekeyMargin = time.Hour, 2*time.Second, time.Second
			}
			cfg.RemotePort = relay(t, h.remotePort, func(fromInitiator bool, header *Header, _ []byte) bool {
				if !watching.Load() || !fromInitiator || header == nil || header.IsResponse() {
					return true
				}
				mu.Lock()
				sends[[2]uint32{uint32(header.ExchangeType), header.MessageID}]++
				mu.Unlock()
				if held.Load() {
					first.Do(func() { close(lost) })
					return false
				}
				return true
			})
			initiator, responder := dialPaused(t, h, cfg)
			initiator.rekeyJitterSource = func(time.Duration) (time.Duration, error) { return 0, nil }
			runSession(t, responder)
			run := runSession(t, initiator)
			if !waitUntil(initiator.serving.Load) {
				t.Fatal("Run never served the session")
			}
			watching.Store(true)
			done := make(chan error, 1)
			go func() { done <- initiator.DeleteIKE() }()

			failure := errors.New("dataplane failure")
			if !c.lifetime {
				select {
				case <-lost:
				case <-time.After(answerBudget):
					t.Fatal("no Delete of the IKE SA went out")
				}
				initiator.ChildFailed(failure)
				if !waitUntil(func() bool {
					return slices.ContainsFunc(events.recorded(), func(line string) bool { return strings.HasPrefix(line, "ike.sa.closed ") })
				}) {
					t.Fatal("the session did not start ending")
				}
				held.Store(false)
			}
			if err := answeredWithin(t, done, "the Delete of the IKE SA"); err != nil {
				t.Fatalf("the Delete of the IKE SA failed: %v", err)
			}
			if c.closeAfter {
				_ = initiator.Mux().Close()
			}
			ended := endedWithin(t, run, "initiator")
			switch {
			case c.lifetime && (ended == nil || !strings.Contains(ended.Error(), "the Child SA reached its lifetime")):
				t.Errorf("the session ended with %v, want the Child SA's lifetime", ended)
			case !c.lifetime && !errors.Is(ended, failure):
				t.Errorf("the session ended with %v, want %v", ended, failure)
			}
			// a Delete sent just before Run returned may still be on its way through the relay
			time.Sleep(quietPeriod)
			mu.Lock()
			defer mu.Unlock()
			if len(sends) != 1 {
				t.Errorf("the initiator sent %v by exchange and Message ID, want the Delete of the IKE SA alone", sends)
			}
		}))
	}
}
