// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/schema"
)

// PassWait is how long a test of this package or of its external tests waits for what it expects, a pass, a retransmission
// or a Run's return, generous for a loaded machine
// passPoll is how often it looks
// sweepEvery is the sweep of a test that waits for one
// stoppedFor is how long a stopped translator is watched for a sweep that installs anything, four of those sweeps
// lateSweep is the sweep of a test in which no sweep may act, out past PassWait
const (
	PassWait   = 30 * time.Second
	passPoll   = 5 * time.Millisecond
	sweepEvery = 100 * time.Millisecond
	stoppedFor = 4 * sweepEvery
	lateSweep  = 2 * PassWait
)

// a pass that rewrote the rules, moved the announcement or failed is recorded, and a quiet one is not
func TestTranslatorRecordsThePassesThatDidSomething(t *testing.T) {
	bus := events.New()
	be := &fakeBackend{}
	forwards := true
	tr := translator(t, egress.Egress{Advertise: prefixes(t, "0.0.0.0/0", "::/0")},
		Runtime{Events: bus, Forwarding: func() (bool, bool) { return forwards, true }}, be)
	tr.trigger = "sweep"
	tr.reconcile()
	tr.reconcile()
	// somebody else flushed the table, so the pass puts the rules back and announces what it announced
	be.held = nil
	tr.reconcile()
	forwards = false
	tr.reconcile()
	be.failApply, be.held = true, nil
	tr.reconcile()

	var got [][]string
	for _, event := range bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "egress.pass" }, 0) {
		if event.Attrs["took"] == "" || event.Attrs["trigger"] != "sweep" {
			t.Errorf("a pass was recorded without its trigger or duration: %+v", event)
		}
		got = append(got, []string{event.Kind, event.Attrs["installed"], event.Attrs["announced"], event.Attrs["err"]})
	}
	// each family's drop of what no flow is tracked for, its limit, its refusals
	// of DCCP and UDP-Lite, and its masquerade with its three timeout rules, and
	// IPv4's four drops of ICMP messages
	want := [][]string{
		{"egress.pass", "20", "2", ""},
		{"egress.pass", "20", "2", ""},
		{"egress.pass", "20", "1", ""},
		{"egress.pass", "0", "0", "install rules: no"},
	}
	if !slices.EqualFunc(got, want, slices.Equal) {
		t.Errorf("the translator recorded %q, want %q", got, want)
	}
}

// a pass whose limit counted refused packets records how many in each family
// since the last pass, from zero where the pass wrote the chains or where the
// counter went back, and a pass the counter did not move for records nothing
func TestTranslatorRecordsThePacketsTheLimitRefused(t *testing.T) {
	bus := events.New()
	be := &fakeBackend{flows: 3}
	tr := translator(t, egress.Egress{Advertise: prefixes(t, "0.0.0.0/0", "::/0")}, Runtime{Events: bus}, be)
	var want []string
	for _, step := range []struct {
		name    string
		flows   uint64
		flushed bool
		since   string
	}{
		{"the first pass, which writes the chains", 3, false, "3"},
		{"a pass the counters did not move for", 3, false, ""},
		{"a pass after two more were refused", 5, false, "2"},
		{"a pass after the counters were reset and one was refused", 1, false, "1"},
		{"a pass after another writer flushed the chains", 4, true, "4"},
	} {
		be.mu.Lock()
		be.flows = step.flows
		if step.flushed {
			be.held = nil
		}
		be.mu.Unlock()
		if err := tr.reconcile(); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if step.since != "" {
			want = append(want, "ipv4 "+step.since, "ipv6 "+step.since)
		}
	}
	var got []string
	for _, event := range bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "egress.refused" }, 0) {
		got = append(got, event.Attrs["family"]+" "+event.Attrs["refused"])
	}
	if !slices.Equal(got, want) {
		t.Errorf("the translator recorded the refused packets %q, want %q", got, want)
	}
}

// a pass that cannot read the rules back keeps the last pass's refusals, drops
// and flows in Status rather than reading as a reset, and the pass after it
// records no refusal a pass before it recorded. A pass that rewrote the chains
// and cannot read them back counts from zero, as the chains it wrote do, and
// the pass after it records the refusals since the rewrite alone.
func TestFailedReadbackKeepsTheLastPassCounts(t *testing.T) {
	bus := events.New()
	be := &fakeBackend{flows: 3}
	tr := translator(t, egress.Egress{Advertise: prefixes(t, "0.0.0.0/0", "::/0")}, Runtime{Events: bus}, be)
	if err := tr.reconcile(); err != nil {
		t.Fatal(err)
	}
	counts := func(s egress.Status) [7]uint64 {
		return [7]uint64{s.Refused4, s.Refused6, s.Dropped4, s.Dropped6, s.Rules.Flows, s.Rules.Bytes, s.Rules.Untranslated}
	}
	want := counts(tr.Status())
	be.mu.Lock()
	be.failRules = true
	be.mu.Unlock()
	if err := tr.reconcile(); err == nil {
		t.Fatal("a pass that could not list the rules reported no error")
	}
	if got := counts(tr.Status()); got != want {
		t.Errorf("after a pass that could not list the rules Status counts %v, want the last pass's %v", got, want)
	}
	be.mu.Lock()
	be.failRules = false
	be.mu.Unlock()
	if err := tr.reconcile(); err != nil {
		t.Fatal(err)
	}
	refusals := func() []string {
		var got []string
		for _, event := range bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "egress.refused" }, 0) {
			got = append(got, event.Attrs["family"]+" "+event.Attrs["refused"])
		}
		return got
	}
	if got, want := refusals(), []string{"ipv4 3", "ipv6 3"}; !slices.Equal(got, want) {
		t.Errorf("the translator recorded the refusals %q, want the first pass's %q alone", got, want)
	}

	be.mu.Lock()
	be.held, be.failReadback = nil, true
	be.mu.Unlock()
	if err := tr.reconcile(); err == nil {
		t.Fatal("a pass that could not read back the chains it wrote reported no error")
	}
	if got := counts(tr.Status()); got != [7]uint64{} {
		t.Errorf("after a pass that rewrote the chains and could not read them back Status counts %v, want zero", got)
	}
	be.mu.Lock()
	be.flows, be.failReadback = 2, false
	be.mu.Unlock()
	if err := tr.reconcile(); err != nil {
		t.Fatal(err)
	}
	if got, want := refusals(), []string{"ipv4 3", "ipv6 3", "ipv4 2", "ipv6 2"}; !slices.Equal(got, want) {
		t.Errorf("the translator recorded the refusals %q, want the first pass's and those since the rewrite, %q", got, want)
	}
}

// a running translator names what woke it for each pass it records, its first pass and the retry of a failed one
func TestTranslatorNamesWhatWokeIt(t *testing.T) {
	bus := events.New()
	tr := translator(t, egress.Egress{Advertise: prefixes(t, "0.0.0.0/0")}, Runtime{Events: bus}, &fakeBackend{failApply: true})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- tr.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	for deadline := time.Now().Add(PassWait); ; time.Sleep(passPoll) {
		var triggers []string
		for _, event := range bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "egress.pass" }, 0) {
			triggers = append(triggers, event.Attrs["trigger"])
		}
		if len(triggers) >= 2 && slices.Equal(triggers[:2], []string{"start", "retry"}) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the translator recorded passes woken by %q, want start and then retry", triggers)
		}
	}
}

// a running translator told to stop retracts its advertisement, then writes the stopped rules once, and holds them across its sweeps
// told to start again it installs its own rules and announces on its next pass
// a sweep may run the pass of a stop or a start before its wake is read, so neither is told by the trigger its pass records
func TestStoppedTranslatorHoldsItsStoppedRulesUntilItIsStartedAgain(t *testing.T) {
	bus := events.New()
	be := &fakeBackend{}
	tr := translator(t, egress.Egress{Advertise: prefixes(t, "0.0.0.0/0"), Sweep: schema.Duration(sweepEvery)}, Runtime{Events: bus}, be)
	var mu sync.Mutex
	appliedWhenRetracted := -1
	tr.rt.Republish = func() {
		if len(tr.Announce()) != 0 {
			return
		}
		be.mu.Lock()
		applied := be.applied
		be.mu.Unlock()
		mu.Lock()
		appliedWhenRetracted = applied
		mu.Unlock()
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- tr.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	applied := func() int {
		be.mu.Lock()
		defer be.mu.Unlock()
		return be.applied
	}
	passes := func() int {
		return len(bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "egress.pass" }, 0))
	}
	await := func(what string, before int, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(PassWait); ; time.Sleep(passPoll) {
			recorded := passes()
			if recorded > before && ok() {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s, the translator recorded %d passes and the host holding %q", what, recorded, be.specs())
			}
		}
	}
	running, stopped := specsOf(tr.desired()), specsOf(tr.stopped())
	await("the first pass", 0, func() bool { return slices.Equal(be.specs(), running) && len(tr.Announce()) == 1 })

	before := passes()
	tr.SetEnabled(false)
	await("the stop", before, func() bool { return slices.Equal(be.specs(), stopped) && applied() == 2 && len(tr.Announce()) == 0 })
	mu.Lock()
	if appliedWhenRetracted != 1 {
		t.Errorf("the advertisement was retracted after %d writes, want after the first pass's alone", appliedWhenRetracted)
	}
	mu.Unlock()
	if stats := tr.lastPass(); stats.Installed != len(stopped) || len(stats.Announced) != 0 {
		t.Errorf("a stopped translator reports %+v, want the %d stopped rules installed and nothing announced", stats, len(stopped))
	}
	time.Sleep(stoppedFor)
	if held, writes := be.specs(), applied(); !slices.Equal(held, stopped) || writes != 2 {
		t.Errorf("the sweeps after the stop left %q after %d writes, want the stopped rules after 2", held, writes)
	}

	before = passes()
	tr.SetEnabled(true)
	await("the start", before, func() bool { return slices.Equal(be.specs(), running) && len(tr.Announce()) == 1 })
}

// a changed table withdraws its advertised default before readiness goes away
// a failed repair cannot advertise it again until a later pass is ready
func TestChangedTableWithdrawsBeforeReportingUnready(t *testing.T) {
	bus := events.New()
	be := &fakeBackend{changed: make(chan struct{}, 1)}
	announced := make(chan []netip.Prefix, 4)
	unready := make(chan []netip.Prefix, 1)
	resume := make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	var tr *Translator
	rt := Runtime{
		Events: bus,
		Ready: func(v4, v6, _ bool) {
			if !v4 && !v6 {
				unready <- tr.Announce()
				<-resume
			}
		},
		Republish: func() { announced <- tr.Announce() },
	}
	tr = translator(t, egress.Egress{Advertise: prefixes(t, "0.0.0.0/0"), Sweep: schema.Duration(lateSweep)}, rt, be)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- tr.Run(ctx) }()
	t.Cleanup(func() {
		release()
		cancel()
		<-done
	})
	select {
	case got := <-announced:
		if len(got) != 1 {
			t.Fatalf("the first pass announced %v, want the default", got)
		}
	case <-time.After(PassWait):
		t.Fatal("the first pass did not announce the default")
	}

	be.mu.Lock()
	be.held = nil
	be.failApply = true
	be.mu.Unlock()
	be.changed <- struct{}{}
	select {
	case got := <-unready:
		if len(got) != 0 {
			t.Errorf("the exit reported unready while still announcing %v", got)
		}
	case <-time.After(PassWait):
		t.Fatal("the changed table did not report unready")
	}
	select {
	case got := <-announced:
		if len(got) != 0 {
			t.Errorf("the changed table republished %v, want a withdrawal", got)
		}
	default:
		t.Error("the changed table did not withdraw before reporting unready")
	}

	release()
	for deadline := time.Now().Add(PassWait); ; time.Sleep(passPoll) {
		passes := bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "egress.pass" }, 0)
		if len(passes) >= 2 {
			if passes[1].Attrs["trigger"] != "changed" || passes[1].Attrs["err"] == "" {
				t.Fatalf("the repair pass was %+v, want a failed changed pass", passes[1])
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the changed table did not run its repair pass")
		}
	}
	if got := tr.Announce(); len(got) != 0 {
		t.Errorf("the failed repair announced %v", got)
	}
	select {
	case got := <-announced:
		t.Errorf("the failed repair republished %v", got)
	default:
	}
	be.mu.Lock()
	be.failApply = false
	be.mu.Unlock()
	be.changed <- struct{}{}
	select {
	case got := <-announced:
		if !slices.Equal(got, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}) {
			t.Errorf("the repaired table announced %v, want the default", got)
		}
	case <-time.After(PassWait):
		t.Fatal("the repaired table did not reannounce the default")
	}
}

// a start whose pass a sweep ran before its wake was read still ends the record of the last stop
// the stop after it then writes the stopped rules over what that pass installed
// enabled is stored without the wake, which is how the select leaves a start whose wake it passed over for the tick
func TestStartTheSweepReachedFirstIsStoppedAgain(t *testing.T) {
	be := &fakeBackend{}
	tr := translator(t, egress.Egress{Advertise: prefixes(t, "0.0.0.0/0"), Sweep: schema.Duration(sweepEvery)}, Runtime{Events: events.New()}, be)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- tr.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	await := awaiting(t, be, tr)
	installed := func() bool { return slices.Equal(be.specs(), specsOf(tr.desired())) && len(tr.Announce()) == 1 }
	stopped := func() bool { return slices.Equal(be.specs(), specsOf(tr.stopped())) && len(tr.Announce()) == 0 }
	await("the first pass", installed)
	tr.SetEnabled(false)
	await("the stop", stopped)
	tr.Enabled.Store(true)
	await("a sweep to install the rules again", installed)
	tr.SetEnabled(false)
	await("the second stop", stopped)
}

// a pass the sweep woke, putting back rules somebody else flushed, is named for the sweep
func TestTranslatorNamesTheSweep(t *testing.T) {
	bus := events.New()
	be := &fakeBackend{}
	tr := translator(t, egress.Egress{Advertise: prefixes(t, "0.0.0.0/0"), Sweep: schema.Duration(sweepEvery)}, Runtime{Events: bus}, be)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- tr.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	held := func() bool {
		be.mu.Lock()
		defer be.mu.Unlock()
		return len(be.held) > 0
	}
	await := func(what, trigger string) {
		t.Helper()
		for deadline := time.Now().Add(PassWait); ; time.Sleep(passPoll) {
			passes := bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "egress.pass" }, 0)
			if len(passes) > 0 && passes[len(passes)-1].Attrs["trigger"] == trigger && held() {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s, the translator recorded %d passes", what, len(passes))
			}
		}
	}
	await("the first pass", "start")
	be.mu.Lock()
	be.held = nil
	be.mu.Unlock()
	await("the sweep to put the rules back", "sweep")
}

// the pass a stop or a start woke is named for it
// the sweep is out past the wait, so only the wake can run either pass
func TestTranslatorNamesTheStopAndTheStart(t *testing.T) {
	bus := events.New()
	tr := translator(t, egress.Egress{Advertise: prefixes(t, "0.0.0.0/0"), Sweep: schema.Duration(lateSweep)}, Runtime{Events: bus}, &fakeBackend{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- tr.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	await := func(want ...string) {
		t.Helper()
		var triggers []string
		for deadline := time.Now().Add(PassWait); time.Now().Before(deadline); time.Sleep(passPoll) {
			triggers = nil
			for _, event := range bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return kind == "egress.pass" }, 0) {
				triggers = append(triggers, event.Attrs["trigger"])
			}
			if len(triggers) >= len(want) {
				break
			}
		}
		if !slices.Equal(triggers, want) {
			t.Fatalf("the translator recorded passes woken by %q, want %q", triggers, want)
		}
	}
	await("start")
	tr.SetEnabled(false)
	await("start", "disable")
	tr.SetEnabled(true)
	await("start", "disable", "enable")
}
