// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/esp"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/logtest"
)

func TestChildByteLimitReachesInstalledSA(t *testing.T) {
	mux, _ := lifecycleMuxes(t)
	s := &Session{mux: mux, timing: RekeyTiming{ChildByteLimit: 72}}
	var installed ChildSA
	s.SetChildHandler(func(child ChildSA) error {
		installed = child
		return nil
	})
	if err := s.replaceChild(ChildSA{LocalSPI: 7}); err != nil {
		t.Fatal(err)
	}
	if installed.ByteLimit != 72 || s.Child().ByteLimit != 72 {
		t.Fatalf("the installed Child SA has byte limits %d and %d, want 72", installed.ByteLimit, s.Child().ByteLimit)
	}
}

func TestTimeAndByteLifetimesUseTheEarlierLimit(t *testing.T) {
	started := time.Now()
	child := ChildSA{
		EncrID: esp.ENCRAESGCM16, EncrKeyBits: 128,
		LocalSPI: 7, RemoteSPI: 8,
		OutboundKey: make([]byte, 20), InboundKey: make([]byte, 20),
		ByteLimit: 72,
	}
	for _, tc := range []struct {
		name      string
		byteFirst bool
	}{
		{"bytes first", true}, {"time first", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Session{child: child, childEstablished: started, childSpent: make(chan struct{}, 1),
				timing: RekeyTiming{ChildRekeyInterval: time.Hour, ChildByteLimit: child.ByteLimit}}
			keys := newDataplane(s)
			if tc.byteFirst {
				out, err := esp.NewOutbound(s.Child())
				if err != nil {
					t.Fatal(err)
				}
				for range 2 {
					if _, err := out.Seal(nil, esp.NextHeaderIPv4); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := out.Seal(nil, esp.NextHeaderIPv4); !errors.Is(err, esp.ErrByteLimit) {
					t.Fatalf("byte limit did not stop sending: %v", err)
				}
				s.ChildBytesSpent(child.LocalSPI, child.Serial)
				if !s.currentChildSpent() {
					t.Fatal("the byte lifetime did not end the Child SA")
				}
				if err := s.expireChild(started.Add(time.Minute)); err != nil {
					t.Fatal(err)
				}
				if len(keys.recorded()) != 0 {
					t.Fatal("the later time lifetime withdrew keys before its deadline")
				}
				return
			}
			if err := s.expireChild(started.Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
			if changes := keys.recorded(); len(changes) != 1 || !changes[0].removed || changes[0].spi != child.LocalSPI {
				t.Fatalf("time lifetime did not withdraw keys before the byte limit: %+v", changes)
			}
		})
	}
}

// RFC 7296 section 2.8: "If an SA has expired or is about to expire and rekeying attempts using the mechanisms described here fail, an implementation MUST close the IKE SA and any associated Child SAs and then MAY start new ones."
// the current Child SA's byte lifetime runs out and then the draining SA it replaced reports its own, both before Run reads either, as one receive batch over both SAs does, and with no rekey running the session closes the IKE SA
func TestSpentChildSAClosesTheIKESAThoughTheSAItReplacedReportsAfterIt(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		pair := dialRefusing(t, func(cfg *PeerConfig) {
			cfg.ChildRekeyInterval, cfg.RekeyMargin = time.Hour, time.Minute
			cfg.RekeyRetryInitial, cfg.RekeyRetryMax = time.Hour, time.Hour
		}, func(*Session, *Session) {})
		old := pair.initiator.Child()
		if err := pair.initiator.RekeyChildProactively(); err != nil {
			t.Fatalf("the Child SA rekey ended with %v", err)
		}
		for deadline := time.Now().Add(answerBudget); !draining(pair.initiator, old.LocalSPI); time.Sleep(recordPoll) {
			if time.Now().After(deadline) {
				t.Fatal("the replaced Child SA never began to drain")
			}
		}
		made := pair.initiator.Child()
		// Run reads the marks under childMu, so holding it puts both reports ahead of Run's read
		pair.initiator.childMu.Lock()
		pair.initiator.ChildBytesSpent(made.LocalSPI, made.Serial)
		pair.initiator.ChildBytesSpent(old.LocalSPI, old.Serial)
		pair.initiator.childMu.Unlock()
		err := pair.ended(t, "the session went on with its Child SA's bytes spent and no rekey running once the SA it replaced reported its own")
		if err == nil || !strings.Contains(err.Error(), "before a rekey replaced it") {
			t.Errorf("the session ended with %v, want its spent Child SA closing the IKE SA", err)
		}
	})(t)
}

// draining reports whether s retired the replaced SA whose inbound SPI is spi and still lets its inbound half drain
func draining(s *Session, spi uint32) bool {
	s.childMu.RLock()
	defer s.childMu.RUnlock()
	return s.retiring.LocalSPI == 0 && slices.ContainsFunc(s.retired, func(r childRetirement) bool { return r.spi == spi })
}

// a replaced SA that reports its bytes spent while the peer's rekey waits on it is read as spent once the peer's Delete of the new SA makes it current again, however often Run read the marks before
func TestReplacedSAMadeCurrentAgainStaysSpent(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		s, _, _, old, made, _ := heldSession(t)
		s.ChildBytesSpent(old.LocalSPI, old.Serial)
		if s.currentChildSpent() {
			t.Fatal("the session reads the new SA as spent once the SA it replaced reported its own")
		}
		if spis, err := s.deleteChildren([]uint32{made.RemoteSPI}); err != nil || !slices.Equal(spis, []uint32{made.LocalSPI}) {
			t.Fatalf("the peer's Delete of the SA its rekey made was answered with %08x, %v, want that SA's SPI", spis, err)
		}
		if !s.currentChildSpent() {
			t.Error("the replaced SA made current again lost its spent mark")
		}
	})(t)
}

// a draining SA that goes on refusing packets past its byte lifetime is logged and wakes Run once, however often Run reads the marks between its reports
func TestDrainingSAPastItsByteLifetimeIsLoggedOnce(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		var logged bytes.Buffer
		logtest.SetDefault(t, slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelWarn})))
		mux, _ := lifecycleMuxes(t)
		current, drained := ChildSA{LocalSPI: 0x10203040}, ChildSA{LocalSPI: 0x11213141}
		s := &Session{mux: mux, child: current, retired: []childRetirement{{spi: drained.LocalSPI, expiresAt: time.Now().Add(childRetireDelay)}}, childSpent: make(chan struct{}, 1)}
		wakes := 0
		for range 3 {
			s.ChildBytesSpent(drained.LocalSPI, drained.Serial)
			select {
			case <-s.childSpent:
				wakes++
			default:
			}
			if s.currentChildSpent() {
				t.Fatal("the session reads its current SA as spent once a draining SA reported its own")
			}
		}
		if lines := strings.Count(logged.String(), `msg="ike Child SA reached its byte lifetime"`); lines != 1 || wakes != 1 {
			t.Errorf("the draining SA was logged %d times and woke Run %d times, want once each", lines, wakes)
		}
	})(t)
}

// reuseSPI installs first, has spent see it while it is current, replaces it with a Child SA under another SPI and retires it, then installs a later Child SA under first's SPI, and returns both as the session installed them
func reuseSPI(t *testing.T, s *Session, spent func(first ChildSA)) (first, later ChildSA) {
	t.Helper()
	install := func(child ChildSA) ChildSA {
		t.Helper()
		if err := s.replaceChild(child); err != nil {
			t.Fatal(err)
		}
		return s.Child()
	}
	first = install(ChildSA{LocalSPI: 0x10203040, RemoteSPI: 0x50607080})
	if spent != nil {
		spent(first)
	}
	install(ChildSA{LocalSPI: 0x11213141, RemoteSPI: 0x51617181})
	if err := s.retireChild(first.RemoteSPI); err != nil {
		t.Fatal(err)
	}
	later = install(ChildSA{LocalSPI: first.LocalSPI, RemoteSPI: 0x52627282})
	return first, later
}

// a Child SA that reuses the SPI of a spent SA the session retired starts unspent, though Run read no mark between the retirement and the reuse
func TestLaterChildSAUnderASpentSAsSPIStartsUnspent(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		mux, _ := lifecycleMuxes(t)
		s := &Session{mux: mux, childSpent: make(chan struct{}, 1)}
		first, later := reuseSPI(t, s, func(first ChildSA) { s.ChildBytesSpent(first.LocalSPI, first.Serial) })
		if later.Serial == first.Serial {
			t.Fatalf("the session installed two Child SAs under %08x with serial %d", first.LocalSPI, first.Serial)
		}
		if s.currentChildSpent() {
			t.Error("a later Child SA under a spent SA's SPI reads as spent")
		}
	})(t)
}

// a report the retired SA makes once a later SA took its SPI, as an authenticated packet held across the retirement makes, leaves the later SA unspent
func TestRetiredSAsLateReportLeavesTheSAUnderItsSPIUnspent(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		mux, _ := lifecycleMuxes(t)
		s := &Session{mux: mux, childSpent: make(chan struct{}, 1)}
		first, _ := reuseSPI(t, s, nil)
		s.ChildBytesSpent(first.LocalSPI, first.Serial)
		if s.currentChildSpent() {
			t.Error("a late report from the retired SA marked the later SA under its SPI")
		}
	})(t)
}

// the later SA under a spent SA's SPI is read as spent once it runs out itself
func TestLaterChildSAUnderASpentSAsSPIIsReadSpentOnceItRunsOut(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		mux, _ := lifecycleMuxes(t)
		s := &Session{mux: mux, childSpent: make(chan struct{}, 1)}
		_, later := reuseSPI(t, s, func(first ChildSA) { s.ChildBytesSpent(first.LocalSPI, first.Serial) })
		s.ChildBytesSpent(later.LocalSPI, later.Serial)
		if !s.currentChildSpent() {
			t.Error("the later SA under a spent SA's SPI ran out and is not read as spent")
		}
	})(t)
}

// a session keeps marks only under the SPIs it holds, so a run of spent Child SAs, each replaced and retired in turn, leaves the one mark of the SA it holds
func TestSpentMarksLastNoLongerThanTheirSAs(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		mux, _ := lifecycleMuxes(t)
		s := &Session{mux: mux, childSpent: make(chan struct{}, 1)}
		for i := range uint32(8) {
			if err := s.replaceChild(ChildSA{LocalSPI: 0x10000000 + i, RemoteSPI: 0x20000000 + i}); err != nil {
				t.Fatal(err)
			}
			child := s.Child()
			s.ChildBytesSpent(child.LocalSPI, child.Serial)
			if retiring := s.retiringChild(); retiring.LocalSPI != 0 {
				if err := s.retireChild(retiring.RemoteSPI); err != nil {
					t.Fatal(err)
				}
			}
			if !s.currentChildSpent() {
				t.Fatalf("spent Child SA %d is not read as spent", i)
			}
		}
		s.spentMu.Lock()
		defer s.spentMu.Unlock()
		if len(s.spentSAs) != 1 {
			t.Errorf("the session holds one Child SA and %d spent marks, want one", len(s.spentSAs))
		}
	})(t)
}

// a sequence space report the retired SA makes once a later SA took its SPI is logged with the retired SA's details, never with the later SA's outbound SPI
func TestRetiredSAsLateSequenceReportIsNotLoggedAsTheLaterSA(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		var logged bytes.Buffer
		logtest.SetDefault(t, slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelWarn})))
		mux, _ := lifecycleMuxes(t)
		s := &Session{mux: mux, childSpent: make(chan struct{}, 1)}
		first, later := reuseSPI(t, s, nil)
		s.ChildSequenceSpent(first.LocalSPI, first.Serial)
		if strings.Contains(logged.String(), fmt.Sprintf(" spi=%08x ", later.RemoteSPI)) {
			t.Errorf("the retired SA's spent sequence space was logged with the later SA's outbound SPI: %q", logged.String())
		}
	})(t)
}

// two SPIs taken in turn by sixteen Child SAs, each replaced SA draining and then retired before its SPI comes back, with every SA retired so far reporting late before each read, leave marks for the SAs the session holds and no others, each matched by SPI and serial
func TestReusedSPIsKeepMarksOnlyForTheSAsHeld(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		mux, _ := lifecycleMuxes(t)
		s := &Session{mux: mux, childSpent: make(chan struct{}, 1), childRetireDelay: childRetireDelay}
		var retired []ChildSA
		marks := func(step string, held ...ChildSA) {
			t.Helper()
			for _, late := range retired {
				s.ChildBytesSpent(late.LocalSPI, late.Serial)
			}
			s.currentChildSpent()
			s.spentMu.Lock()
			got := slices.Clone(s.spentSAs)
			s.spentMu.Unlock()
			want := make([]spentChild, 0, len(held))
			for _, sa := range held {
				want = append(want, spentChild{sa.LocalSPI, sa.Serial})
			}
			if len(got) != len(want) || slices.ContainsFunc(want, func(sa spentChild) bool { return !slices.Contains(got, sa) }) {
				t.Fatalf("%s: the session keeps marks %v, want %v", step, got, want)
			}
		}
		spis := [2]uint32{0x10203040, 0x11213141}
		var previous ChildSA
		for i := range uint32(16) {
			if err := s.replaceChild(ChildSA{LocalSPI: spis[i%2], RemoteSPI: 0x20000000 + i}); err != nil {
				t.Fatal(err)
			}
			current := s.Child()
			s.ChildBytesSpent(current.LocalSPI, current.Serial)
			if i == 0 {
				marks("the first SA", current)
				previous = current
				continue
			}
			marks(fmt.Sprintf("SA %d and the SA it replaced", i), current, previous)
			if err := s.retireChild(previous.RemoteSPI); err != nil {
				t.Fatal(err)
			}
			marks(fmt.Sprintf("SA %d and the SA it replaced draining", i), current, previous)
			time.Sleep(childRetireDelay)
			if err := s.expireRetiredChildren(time.Now()); err != nil {
				t.Fatal(err)
			}
			retired = append(retired, previous)
			previous = current
		}
	})(t)
}
