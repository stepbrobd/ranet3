// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"testing"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

func TestPeerIKESAInstallAfterReloadToRequiredPQ(t *testing.T) {
	bubble.Run(testPeerIKESAInstallAfterReloadToRequiredPQ)(t)
}

func testPeerIKESAInstallAfterReloadToRequiredPQ(t *testing.T) {
	permitted := Suites{ikeCipher: []Transform{encrAES128}, kex: []kexEntry{entryX25519, entry768}}
	required := Suites{ikeCipher: []Transform{encrAES128}, kex: []kexEntry{entry768}}
	s, _ := answeringChain(t, classicalSuite, permitted)
	lists := permitted
	s.suites = func() Suites { return lists }
	old := s.current
	peer, request := newPeerRekey(t, hybridOffer, drawnOctets(t, 32))
	answer := peer.rekey(t, s.handleIKERekey, old, request)
	if len(peer.link) != followupLinkLen {
		t.Fatalf("the peer's rekey drew %v with link %x, want a chained answer", payloadTypes(answer), peer.link)
	}
	if current, _ := s.contexts(); current != old {
		t.Fatal("the responder installed the peer's SA before its IKE_FOLLOWUP_KE")
	}

	lists = required
	last, err := peer.followup(t, s, old, ML_KEM_768, peer.link)
	if err != nil || findType(last, PayloadKE) == nil {
		t.Fatalf("the peer's IKE_FOLLOWUP_KE drew %v, %v, want KEr", payloadTypes(last), err)
	}
	current, _ := s.contexts()
	if current == old || current.suite != chainSuite || !sameKeys(current, peer.keys(t, old, chainSuite)) {
		t.Fatal("the responder did not install the post-reload PQ SA with the peer's keys")
	}
	s.stateMu.RLock()
	retained := s.old
	s.stateMu.RUnlock()
	if retained != old || old.suite != classicalSuite {
		t.Fatal("the responder did not retain the replaced classical SA for the peer's Delete")
	}

	peerDeletes(t, s, old)
	s.stateMu.RLock()
	current, retained = s.current, s.old
	s.stateMu.RUnlock()
	if current == nil || current.suite != chainSuite || retained != nil {
		t.Error("the peer's Delete did not withdraw the replaced classical SA")
	}
}
