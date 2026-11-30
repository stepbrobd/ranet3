// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package egresstest

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

type takenExit struct {
	announce []netip.Prefix
	taken    []byte
}

func (e *takenExit) Run(ctx context.Context) error {
	<-ctx.Done()
	return nil
}

func (e *takenExit) Close() error { return nil }

func (e *takenExit) SetEnabled(bool) {}

func (e *takenExit) Egress(frames [][]byte, _ netstack.Hold) {
	for _, frame := range frames {
		e.taken = append(e.taken, frame[netstack.TUNHeadroom]>>4)
	}
}

func (e *takenExit) Announce() []netip.Prefix { return e.announce }

func (e *takenExit) Status() egress.Status { return egress.Status{} }

// the hand gives the backend a packet only of a family Ready last held ready
// that Announce's last answer holds a prefix of, as a node's word for an
// advertised prefix holds it, whichever of the two hooks moved last
func TestHandCarriesWhatIsReadyAndAnnounced(t *testing.T) {
	exit := &takenExit{}
	r := &running{Exit: exit}
	packets := [][]byte{
		datagram(netip.MustParseAddrPort("192.0.2.2:40000"), netip.MustParseAddrPort("203.0.113.17:9000"), leafTTL, nil),
		datagram(netip.MustParseAddrPort("[3fff::2]:40000"), netip.MustParseAddrPort("[2001:db8:3::1]:9000"), leafTTL, nil),
	}
	for _, step := range []struct {
		republish bool
		v4, v6    bool
		announce  []netip.Prefix
		want      []byte
	}{
		{v4: true, v6: true},
		{republish: true, announce: defaults, want: []byte{4, 6}},
		{v6: true, announce: defaults, want: []byte{6}},
		{republish: true, announce: defaults[1:], want: []byte{6}},
		{v4: true, v6: true, announce: defaults[1:], want: []byte{6}},
		{republish: true, announce: defaults, want: []byte{4, 6}},
		{v4: true, announce: defaults, want: []byte{4}},
		{announce: defaults},
	} {
		exit.announce, exit.taken = step.announce, nil
		hook := "Ready"
		if step.republish {
			hook = "Republish"
			r.republish()
		} else {
			r.ready(step.v4, step.v6, false)
		}
		r.hand(packets)
		if !slices.Equal(exit.taken, step.want) {
			t.Errorf("after %s with Ready last holding %v %v and Announce answering %v the hand gave the backend IP versions %v, want %v",
				hook, r.ready4, r.ready6, step.announce, exit.taken, step.want)
		}
	}
}

// failures records what a class's end failed
type failures struct {
	mu     sync.Mutex
	failed []string
}

func (f *failures) Errorf(format string, args ...any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failed = append(f.failed, fmt.Sprintf(format, args...))
}

// a backend whose Run never returns once its context ends fails its class
// within the budget, and the class's end returns, so the suite goes on
func TestRunNeverReturningFailsItsClassAndTheSuiteGoesOn(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	r := &running{cancel: cancel, done: make(chan struct{})}
	never := make(chan struct{})
	go func() {
		defer close(r.done)
		<-ctx.Done()
		<-never
	}()
	// Run returns once the test ends, so a class's end that waits for good
	// returns then
	defer close(never)
	f := &failures{}
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		r.end(f, pollInterval)
	}()
	select {
	case <-ended:
	case <-time.After(stepBudget):
		t.Fatalf("the class's end waited %s on a Run that never returns, past its budget of %s", stepBudget, pollInterval)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.failed) != 1 {
		t.Errorf("the class's end failed %q, want one failure naming Run", f.failed)
	}
}

// quotes holds a quote to the addresses, the protocol and the transport header
// RFC 5508 REQ-4 a has a NAT put back, and to nothing a router or the stack an
// error is rebuilt from may change: the TTL or hop limit, the header checksum,
// the IPv4 ID of an atomic datagram and what follows the transport header
func TestQuotesHoldsWhatANATPutsBack(t *testing.T) {
	for _, sent := range [][]byte{
		datagram(netip.MustParseAddrPort("192.0.2.2:40000"), netip.MustParseAddrPort("203.0.113.17:9000"), leafTTL, []byte("a quoted datagram")),
		datagram(netip.MustParseAddrPort("[3fff::2]:40000"), netip.MustParseAddrPort("[2001:db8:3::1]:9000"), leafTTL, []byte("a quoted datagram")),
	} {
		at := headerLength(sent)
		hops, source := 7, 8
		if sent[0]>>4 == 4 {
			hops, source = 8, 12
		}
		changed := func(octets ...int) []byte {
			quote := slices.Clone(sent)
			for _, octet := range octets {
				quote[octet] ^= 1
			}
			return quote
		}
		type quoteCase struct {
			name  string
			quote []byte
			want  bool
		}
		cases := []quoteCase{
			{"as sent", sent, true},
			{"its hops spent", changed(hops), true},
			{"cut after the transport header", sent[:at+8], true},
			{"another payload", changed(at + 8), true},
			{"cut inside the transport header", sent[:at+4], false},
			{"another source", changed(source), false},
			{"another destination port", changed(at + 3), false},
			{"another transport checksum", changed(at + 6), false},
		}
		if sent[0]>>4 == 4 {
			cases = append(cases, quoteCase{"another ID and header checksum", changed(4, 5, 10), true})
		}
		for _, c := range cases {
			if got := quotes(c.quote, sent); got != c.want {
				t.Errorf("a quote %s of the IPv%d datagram quotes it %v, want %v", c.name, sent[0]>>4, got, c.want)
			}
		}
	}
}

// an arm that names no class would have Run run no row, which Run refuses
func TestArmWithNoClassIsRefused(t *testing.T) {
	if err := (Arm{}).check(); err == nil {
		t.Error("an arm with no class was taken")
	}
	if err := (Arm{Classes: []Class{Auto}}).check(); err != nil {
		t.Errorf("an arm with a class was refused: %v", err)
	}
}

// a reordered close is recorded with its reason and a final ACK observer, or
// Run refuses the arm
func TestArmRecordingAReorderedCloseWithoutItsReasonOrFinalACKObserverIsRefused(t *testing.T) {
	if err := (Arm{Classes: []Class{Auto}, ReorderedClose: &Reordered{}}).check(); err == nil {
		t.Error("an arm recording a reordered close without its reason was taken")
	}
	if err := (Arm{Classes: []Class{Auto}, ReorderedClose: &Reordered{Reason: "the platform's reason"}}).check(); err == nil {
		t.Error("an arm recording a reordered close without its final ACK observer was taken")
	}
	if err := (Arm{Classes: []Class{Auto}, ReorderedClose: &Reordered{
		Reason: "the platform's reason", FinalACKTaken: func(*net.TCPConn) (bool, error) { return true, nil },
	}}).check(); err != nil {
		t.Errorf("an arm recording a reordered close with its reason and final ACK observation was refused: %v", err)
	}
}

// a limit or a count that misses flows is declared with its reason and its
// row, or Run refuses the arm
func TestArmDeclaringALimitWithoutItsReasonOrRowIsRefused(t *testing.T) {
	for _, c := range []struct {
		declared Declared
		taken    bool
	}{
		{Declared{}, false},
		{Declared{Reason: "the platform's reason"}, false},
		{Declared{Row: "RFC 4787 section 6"}, false},
		{Declared{Reason: "the platform's reason", Row: "RFC 4787 section 6"}, true},
	} {
		err := (Arm{Classes: []Class{Auto}, Limits: map[Limit]Declared{NoHairpinning: c.declared}}).check()
		if taken := err == nil; taken != c.taken {
			t.Errorf("an arm declaring %s as %+v was taken %v (%v), want %v", NoHairpinning, c.declared, taken, err, c.taken)
		}
		missed := Missed{Reason: c.declared.Reason, LimitsRow: c.declared.Row}
		err = (Arm{Classes: []Class{Auto}, MissesFlows: &missed}).check()
		if taken := err == nil; taken != c.taken {
			t.Errorf("an arm declaring its count misses flows as %+v was taken %v (%v), want %v", missed, taken, err, c.taken)
		}
	}
}
