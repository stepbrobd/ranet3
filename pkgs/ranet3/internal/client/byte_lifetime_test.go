// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/esp"
)

func TestTunnelByteLifetimeAsksOnceAndRefusesAfterHardLimit(t *testing.T) {
	child := tunnelChild(1)
	child.ByteLimit, child.Serial = 72, 5
	var sess handlerSession
	tun, err := sessionTunnel(&sess, child, esp.DefaultReplayWindow, func(error) {})
	if err != nil {
		t.Fatal(err)
	}
	tun.launchAsk = func(ask func()) { ask() }
	for i := range 2 {
		seal, err := tun.reserve(1)
		if err != nil {
			t.Fatal(err)
		}
		packets, err := seal([][]byte{nil}, []byte{esp.NextHeaderIPv4}, nil)
		if err != nil || len(packets) != 1 || len(packets[0]) != 36 {
			t.Fatalf("packet %d: %d ciphertexts, %v", i, len(packets), err)
		}
		if sess.asked != i {
			t.Fatalf("after packet %d, rekey requests = %d, want %d", i, sess.asked, i)
		}
	}
	if _, err := tun.reserve(1); !errors.Is(err, esp.ErrByteLimit) {
		t.Fatalf("reserve past byte lifetime: %v", err)
	}
	if sess.asked != 1 || len(sess.spent) != 1 || sess.spent[0] != child.LocalSPI || !slices.Equal(sess.spentSerials, []uint64{child.Serial}) || len(sess.failed) != 0 {
		t.Fatalf("byte limit requested %d rekeys, reported spent %v with serials %v and failures %v", sess.asked, sess.spent, sess.spentSerials, sess.failed)
	}
}

func TestInboundAndOutboundByteLimitsShareOneRekeyRequest(t *testing.T) {
	child := tunnelChild(1)
	child.ByteLimit = 72
	var sess handlerSession
	tun, err := sessionTunnel(&sess, child, esp.DefaultReplayWindow, func(error) {})
	if err != nil {
		t.Fatal(err)
	}
	tun.launchAsk = func(ask func()) { ask() }
	sender := remoteSA(t, child)
	in := tun.sas.Load().inbound[child.LocalSPI]
	for range 2 {
		packet, err := sender.Seal(nil, esp.NextHeaderIPv4)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := in.Open(packet); err != nil {
			t.Fatal(err)
		}
	}
	if sess.asked != 1 {
		t.Fatalf("inbound byte lifetime requested %d rekeys, want one", sess.asked)
	}
	tun.askedAt.Store(-int64(rekeyAskInterval))
	for range 2 {
		seal, err := tun.reserve(1)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := seal([][]byte{nil}, []byte{esp.NextHeaderIPv4}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if sess.asked != 2 {
		t.Fatalf("both directions requested %d rekeys after refusal, want two", sess.asked)
	}
}

func TestTunnelByteLifetimeRetriesRefusedAsk(t *testing.T) {
	child := tunnelChild(1)
	child.ByteLimit = 720
	sess := &handlerSession{rekeyResults: []error{errSessionRekeyRefused, nil}}
	tun, err := sessionTunnel(sess, child, esp.DefaultReplayWindow, func(error) {})
	if err != nil {
		t.Fatal(err)
	}
	tun.launchAsk = func(ask func()) { ask() }
	send := func() {
		t.Helper()
		seal, err := tun.reserve(1)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := seal([][]byte{nil}, []byte{esp.NextHeaderIPv4}, nil); err != nil {
			t.Fatal(err)
		}
	}
	for range 18 {
		send()
	}
	if sess.asked != 1 {
		t.Fatalf("soft lifetime requested %d rekeys, want one refused attempt", sess.asked)
	}
	tun.askedAt.Store(-int64(rekeyAskInterval))
	send()
	if sess.asked != 2 {
		t.Fatalf("next counted packet requested %d rekeys, want a second attempt", sess.asked)
	}
	tun.askedAt.Store(-int64(rekeyAskInterval))
	send()
	if sess.asked != 2 {
		t.Fatalf("successful request was repeated %d times, want two attempts", sess.asked)
	}
}

func TestTunnelByteLifetimeRetriesAfterSessionHold(t *testing.T) {
	child := tunnelChild(1)
	child.ByteLimit = 720
	sess := &handlerSession{rekeySkips: 1, rekeyResults: []error{nil}}
	var refused []error
	tun, err := sessionTunnel(sess, child, esp.DefaultReplayWindow, func(err error) { refused = append(refused, err) })
	if err != nil {
		t.Fatal(err)
	}
	tun.launchAsk = func(ask func()) { ask() }
	send := func() {
		t.Helper()
		seal, err := tun.reserve(1)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := seal([][]byte{nil}, []byte{esp.NextHeaderIPv4}, nil); err != nil {
			t.Fatal(err)
		}
	}
	for range 18 {
		send()
	}
	if sess.asked != 1 || len(refused) != 0 {
		t.Fatalf("held retry caused %d asks and refusals %v, want one skipped ask", sess.asked, refused)
	}
	tun.askedAt.Store(-int64(rekeyAskInterval))
	send()
	if sess.asked != 2 || len(refused) != 0 {
		t.Fatalf("packet after hold requested %d rekeys and refusals %v, want one new ask", sess.asked, refused)
	}
	tun.askedAt.Store(-int64(rekeyAskInterval))
	send()
	if sess.asked != 2 {
		t.Fatalf("accepted request repeated %d times, want two asks", sess.asked)
	}
}

func TestTunnelByteLifetimeRetriesAfterHeldReplacementCancelled(t *testing.T) {
	child, next := tunnelChild(1), tunnelChild(2)
	child.ByteLimit = 720
	var sess handlerSession
	tun, err := sessionTunnel(&sess, child, esp.DefaultReplayWindow, func(error) {})
	if err != nil {
		t.Fatal(err)
	}
	tun.launchAsk = func(ask func()) { ask() }
	sender := remoteSA(t, child)
	in := tun.sas.Load().inbound[child.LocalSPI]
	if err := tun.hold(next); err != nil {
		t.Fatal(err)
	}
	for range 18 {
		packet, err := sender.Seal(nil, esp.NextHeaderIPv4)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := in.Open(packet); err != nil {
			t.Fatal(err)
		}
	}
	if sess.asked != 0 {
		t.Fatalf("held replacement caused %d rekey requests", sess.asked)
	}
	if !tun.cancel(next.LocalSPI) {
		t.Fatal("held replacement was not cancelled")
	}
	packet, err := sender.Seal(nil, esp.NextHeaderIPv4)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := in.Open(packet); err != nil {
		t.Fatal(err)
	}
	if sess.asked != 1 {
		t.Fatalf("packet after cancellation requested %d rekeys, want one", sess.asked)
	}
}

// RFC 7296 section 2.8: "If an SA has expired or is about to expire and rekeying attempts using the mechanisms described here fail, an implementation MUST close the IKE SA and any associated Child SAs and then MAY start new ones."
// an inbound SA past its byte lifetime tells the session, as an outbound one does, and its soft mark tells it nothing
func TestTunnelInboundByteLimitReportsTheSpentSA(t *testing.T) {
	child := tunnelChild(1)
	child.ByteLimit, child.Serial = 72, 5
	var sess handlerSession
	tun, err := sessionTunnel(&sess, child, esp.DefaultReplayWindow, func(error) {})
	if err != nil {
		t.Fatal(err)
	}
	tun.launchAsk = func(ask func()) { ask() }
	// the peer stands in without a byte lifetime of its own, so only the inbound SA counts
	peer := child
	peer.ByteLimit = 0
	sender := remoteSA(t, peer)
	in := tun.sas.Load().inbound[child.LocalSPI]
	open := func() error {
		t.Helper()
		packet, err := sender.Seal(nil, esp.NextHeaderIPv4)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = in.Open(packet)
		return err
	}
	for i := range 2 {
		if err := open(); err != nil {
			t.Fatalf("packet %d within the byte lifetime: %v", i, err)
		}
	}
	if sess.asked == 0 || len(sess.spent) != 0 {
		t.Fatalf("the soft byte mark requested %d rekeys and reported spent SAs %v, want a request and none spent", sess.asked, sess.spent)
	}
	if err := open(); !errors.Is(err, esp.ErrByteLimit) {
		t.Fatalf("packet past the byte lifetime: %v", err)
	}
	if len(sess.spent) != 1 || sess.spent[0] != child.LocalSPI || !slices.Equal(sess.spentSerials, []uint64{child.Serial}) {
		t.Fatalf("inbound byte exhaustion reported spent SAs %v with serials %v, want %08x with %d", sess.spent, sess.spentSerials, child.LocalSPI, child.Serial)
	}
}

// errByteRekeyInstallRefused is the answering end's dataplane refusing each Child SA its rekeys make
var errByteRekeyInstallRefused = errors.New("the answering end's dataplane refuses the Child SA")

// RFC 7296 section 2.8: "If an SA has expired or is about to expire and rekeying attempts using the mechanisms described here fail, an implementation MUST close the IKE SA and any associated Child SAs and then MAY start new ones."
// a running session's inbound SA reaches its soft byte mark, the rekey it asks for fails and the IKE SA stays, as section 1.3.1 asks, and the packet past the hard limit closes the IKE SA
func TestInboundByteExhaustionClosesTheIKESAAfterFailedRekey(t *testing.T) {
	const packetBytes, packets = 36, 20
	p := dialRestoredSpent(t, packetBytes*packets)
	close(p.refuse)
	child := p.answerer.Child()
	refusedInstall := make(chan struct{})
	var refuseOnce sync.Once
	p.answerer.SetChildHandler(func(esp.ChildSA) error {
		refuseOnce.Do(func() { close(refusedInstall) })
		return errByteRekeyInstallRefused
	})
	asks := make(chan bool, packets+1)
	rekey := p.tun.rekey
	p.tun.rekey = func() bool {
		completed := rekey()
		asks <- completed
		return completed
	}
	// the peer stands in without a byte lifetime of its own, so only the inbound SA counts
	peer := child
	peer.ByteLimit = 0
	sender := remoteSA(t, peer)
	in := p.tun.sas.Load().inbound[child.LocalSPI]
	open := func() error {
		t.Helper()
		packet, err := sender.Seal(nil, esp.NextHeaderIPv4)
		if err != nil || len(packet) != packetBytes {
			t.Fatalf("sealed a packet of %d bytes with %v, want %d bytes", len(packet), err, packetBytes)
		}
		_, _, err = in.Open(packet)
		return err
	}
	// the soft mark is 90 percent of the limit, which the last of these packets reaches
	for i := range packets - 2 {
		if err := open(); err != nil {
			t.Fatalf("packet %d within the byte lifetime: %v", i, err)
		}
	}
	select {
	case completed := <-asks:
		if completed {
			t.Fatal("the rekey asked for at the soft byte mark completed, want it refused")
		}
	case <-time.After(restoredSpentWait):
		t.Fatal("the soft byte mark asked for no rekey")
	}
	select {
	case <-refusedInstall:
	default:
		t.Fatal("the rekey asked for at the soft byte mark ended before its Child SA reached the dataplane")
	}
	select {
	case err := <-p.ended:
		t.Fatalf("the session ended with %v after a failed rekey and before the byte lifetime ran out", err)
	default:
	}
	for i := range 2 {
		if err := open(); err != nil {
			t.Fatalf("packet %d within the byte lifetime: %v", packets-2+i, err)
		}
	}
	if err := open(); !errors.Is(err, esp.ErrByteLimit) {
		t.Fatalf("packet past the byte lifetime: %v", err)
	}
	select {
	case err := <-p.ended:
		if err == nil || !strings.Contains(err.Error(), "before a rekey replaced it") {
			t.Errorf("the session ended with %v, want its spent Child SA closing the IKE SA", err)
		}
	case <-time.After(restoredSpentWait):
		t.Fatal("the session went on with its inbound byte lifetime spent and its rekey failed")
	}
}

func TestByteAskFromReplacedSARekeysNoSuccessor(t *testing.T) {
	for _, inbound := range []bool{false, true} {
		t.Run(map[bool]string{false: "outbound seal after retirement", true: "inbound packet after promotion"}[inbound], func(t *testing.T) {
			old, next := tunnelChild(1), tunnelChild(2)
			old.ByteLimit = 720
			var sess handlerSession
			tun, err := sessionTunnel(&sess, old, esp.DefaultReplayWindow, func(error) {})
			if err != nil {
				t.Fatal(err)
			}
			tun.launchAsk = func(ask func()) { ask() }
			tun.askedAt.Store(-int64(rekeyAskInterval))
			if err := tun.hold(next); err != nil {
				t.Fatal(err)
			}
			// eighteen packets reach the soft byte limit of 720, so the old SA's byte callback asks
			const packets = 18
			if inbound {
				sender := remoteSA(t, old)
				in := tun.sas.Load().inbound[old.LocalSPI]
				tun.take(next.LocalSPI)
				for range packets {
					packet, err := sender.Seal(nil, esp.NextHeaderIPv4)
					if err != nil {
						t.Fatal(err)
					}
					if _, _, err := in.Open(packet); err != nil {
						t.Fatal(err)
					}
				}
			} else {
				// a sealer holds this range once its first retirement check passed
				r, err := tun.sas.Load().outbound.ReserveSequenceRange(packets)
				if err != nil {
					t.Fatal(err)
				}
				if err := tun.retire(old.LocalSPI); err != nil {
					t.Fatal(err)
				}
				if _, err := r.SealBatchInto(make([][]byte, packets), slices.Repeat([]byte{esp.NextHeaderIPv4}, packets), nil); err != nil {
					t.Fatal(err)
				}
			}
			if spi := tun.sas.Load().outboundSPI; spi != next.LocalSPI {
				t.Fatalf("outbound SPI is %08x, want the successor's %08x", spi, next.LocalSPI)
			}
			if sess.asked != 0 {
				t.Fatalf("the replaced SA's byte ask requested %d rekeys of its successor", sess.asked)
			}
			if !tun.requestRekey(nil) || sess.asked != 1 {
				t.Fatalf("the successor's own ask requested %d rekeys, want one", sess.asked)
			}
		})
	}
}

func TestSealRefusedAtTheByteLimitReportsTheSpentSA(t *testing.T) {
	child := tunnelChild(1)
	child.ByteLimit, child.Serial = 72, 9
	var sess handlerSession
	tun, err := sessionTunnel(&sess, child, esp.DefaultReplayWindow, func(error) {})
	if err != nil {
		t.Fatal(err)
	}
	tun.launchAsk = func(ask func()) { ask() }
	// the reservation spends no byte, so only the count in SealBatchInto meets the limit
	seal, err := tun.reserve(3)
	if err != nil {
		t.Fatal(err)
	}
	packets, err := seal(make([][]byte, 3), slices.Repeat([]byte{esp.NextHeaderIPv4}, 3), nil)
	if !errors.Is(err, esp.ErrByteLimit) || len(packets) != 0 {
		t.Fatalf("over-limit batch sealed %d packets with error %v, want ErrByteLimit", len(packets), err)
	}
	if !slices.Equal(sess.spent, []uint32{child.LocalSPI}) || !slices.Equal(sess.spentSerials, []uint64{child.Serial}) || len(sess.failed) != 0 {
		t.Fatalf("over-limit batch reported spent %v with serials %v and failures %v", sess.spent, sess.spentSerials, sess.failed)
	}
}
