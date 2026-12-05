// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/bubble"
)

func TestForcedRekeyRetriesWhileSuiteUnlisted(t *testing.T) {
	for _, due := range []time.Duration{0, forcedDue} {
		name := "no interval"
		if due > 0 {
			name = "a scheduled rekey due " + due.String() + " into the SA"
		}
		t.Run(name, bubble.Run(func(t *testing.T) {
			dialed := &recorder{}
			var rekeys, refusals atomic.Int32
			var refused atomic.Pointer[time.Time]
			record := func(local, remote identity.Identity, kind string, attrs ...slog.Attr) {
				if kind == "ike.rekey.failed" {
					for _, attr := range attrs {
						if attr.Key == "err" && attr.Value.Kind() == slog.KindString && strings.Contains(attr.Value.String(), fmt.Sprintf("notify type %d", N_NO_PROPOSAL_CHOSEN)) {
							if refusals.Add(1) == 1 {
								now := time.Now()
								refused.Store(&now)
							}
						}
					}
				}
				dialed.record(local, remote, kind, attrs...)
			}
			h := newResponderHarness(t, nil)
			aes256 := suitesOf(t, Crypto{IKE: IKESuites{Cipher: []string{"aes256gcm"}}})
			aes256.kex = classicalLists.kex
			h.lists.Store(&aes256)
			cfg, dialing := listedConfig(h, record)
			if due > 0 {
				cfg.IKERekeyInterval, cfg.RekeyMargin = time.Hour, time.Hour-due
			}
			cfg.RekeyRetryInitial, cfg.RekeyRetryMax = forcedRetry, forcedRetry
			cfg.RemotePort = relay(t, h.remotePort, func(fromInitiator bool, header *Header, _ []byte) bool {
				if fromInitiator && header != nil && header.ExchangeType == CREATE_CHILD_SA && !header.IsResponse() {
					rekeys.Add(1)
				}
				return true
			})
			initiator, responder := dialPaused(t, h, cfg)
			initiator.rekeyJitterSource = func(time.Duration) (time.Duration, error) { return 0, nil }
			established := initiator.current.established
			runSession(t, initiator)
			runSession(t, responder)
			if err := responder.RekeyChild(); err != nil {
				t.Fatal(err)
			}
			aes128 := suitesOf(t, Crypto{IKE: IKESuites{Cipher: []string{"aes128gcm"}}})
			dialing.Store(&aes128)
			initiator.SuitesChanged()
			awaitRecorded(t, dialed, "ike.rekey.failed "+dialedPair+" sa=ike")
			if got := refusals.Load(); got != 1 {
				t.Fatalf("the peer refused the forced rekey %d times, want one NO_PROPOSAL_CHOSEN", got)
			}
			// where the subtest schedules a rekey it falls due forcedDue into the SA
			// a first refusal whose retry window closes before then is the forced rekey's, so the counts below see its retries and not the scheduled rekey
			first, window := *refused.Load(), forcedRetry+quietPeriod
			if at := first.Sub(established); at+window >= forcedDue {
				t.Fatalf("the peer first refused a rekey %s into the IKE SA, want it more than %s before a scheduled rekey falls due at %s", at, window, forcedDue)
			}
			time.Sleep(time.Until(first.Add(window)))
			if got := rekeys.Load(); got < 2 {
				t.Errorf("the forced rekey sent %d requests after its retry timer, want at least two", got)
			}
			if got := refusals.Load(); got < 2 {
				t.Errorf("the peer refused %d forced rekeys, want another NO_PROPOSAL_CHOSEN", got)
			}
		}))
	}
}
