// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package userspace

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/egress"
)

func TestLeafErrorSelectedBeforeWithdrawalIsNotSent(t *testing.T) {
	for _, family := range []struct {
		name         string
		leaf, server netip.Addr
		kind, code   byte
	}{
		{"ipv4", leaf4, netip.MustParseAddr("127.0.0.1"), 3, 3},
		{"ipv6", leaf6, netip.IPv6Loopback(), 1, 4},
	} {
		t.Run(family.name, func(t *testing.T) {
			server := loopbackServer(t, family.server)
			raw := &fakeRaw{}
			h := newRelayHarness(t, func(rt *Runtime, _ *egress.Egress) { rt.Platform.Raw = raw })
			leaf := netip.AddrPortFrom(family.leaf, freeUDPPort(t, family.leaf))
			h.x.udp.take(udpDatagram(leaf, serverAt(server), []byte("request")), false)
			outside := readDatagramFrom(t, server, []byte("request"))
			reply := []byte("reply")
			if _, err := server.WriteToUDPAddrPort(reply, outside); err != nil {
				t.Fatal(err)
			}
			laid := h.waitLaid(t, "reply", func(pkt []byte) bool { return isDatagram(pkt, serverAt(server), leaf, reply) })
			selected, resume, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			release := sync.OnceFunc(func() { close(resume) })
			defer func() {
				release()
				select {
				case <-done:
				case <-time.After(exitWait):
					t.Error("the leaf's error did not finish")
				}
			}()
			h.x.udp.afterLeafErrorSelect = func() {
				close(selected)
				<-resume
			}
			go func() {
				defer close(done)
				h.x.udp.leafError(leafRefusal(leaf.Addr(), family.server, family.kind, family.code, laid))
			}()
			select {
			case <-selected:
			case <-done:
				t.Fatal("the leaf's error selected no mapping")
			case <-time.After(exitWait):
				t.Fatal("the leaf's error did not select a mapping")
			}
			withdrawn := make(chan struct{})
			go func() {
				h.x.udp.withdraw()
				close(withdrawn)
			}()
			select {
			case <-withdrawn:
			case <-time.After(exitWait):
				release()
				<-done
				<-withdrawn
				t.Fatal("withdrawal waited for a selected but unsent error")
			}
			release()
			select {
			case <-done:
			case <-time.After(exitWait):
				t.Fatal("the leaf's error did not finish after withdrawal")
			}
			if sent, dropped := len(raw.sentSoFar()), h.count(false, reasonLeafErrorUnmapped); sent != 0 || dropped != 1 {
				t.Errorf("sent %d errors and dropped %d as unmapped after withdrawal, want zero sent and one dropped", sent, dropped)
			}
		})
	}
}

func TestLeafErrorWouldBlockDoesNotDelayWithdrawal(t *testing.T) {
	for _, family := range []struct {
		name         string
		leaf, server netip.Addr
		kind, code   byte
	}{
		{"ipv4", leaf4, netip.MustParseAddr("127.0.0.1"), 3, 3},
		{"ipv6", leaf6, netip.IPv6Loopback(), 1, 4},
	} {
		t.Run(family.name, func(t *testing.T) {
			server := loopbackServer(t, family.server)
			raw := &fakeRaw{sendErr: unix.EWOULDBLOCK, sendStarted: make(chan struct{})}
			h := newRelayHarness(t, func(rt *Runtime, _ *egress.Egress) { rt.Platform.Raw = raw })
			leaf := netip.AddrPortFrom(family.leaf, freeUDPPort(t, family.leaf))
			h.x.udp.take(udpDatagram(leaf, serverAt(server), []byte("request")), false)
			outside := readDatagramFrom(t, server, []byte("request"))
			if _, err := server.WriteToUDPAddrPort([]byte("reply"), outside); err != nil {
				t.Fatal(err)
			}
			laid := h.waitLaid(t, "reply", func(pkt []byte) bool {
				return isDatagram(pkt, serverAt(server), leaf, []byte("reply"))
			})
			done := make(chan struct{})
			go func() {
				defer close(done)
				h.x.udp.leafError(leafRefusal(leaf.Addr(), family.server, family.kind, family.code, laid))
			}()
			select {
			case <-raw.sendStarted:
			case <-time.After(exitWait):
				t.Fatal("the leaf's error did not reach the raw socket")
			}
			withdrawn := make(chan struct{})
			go func() {
				h.x.udp.withdraw()
				close(withdrawn)
			}()
			select {
			case <-withdrawn:
			case <-time.After(exitWait):
				t.Fatal("withdrawal waited for a would-block raw write")
			}
			select {
			case <-done:
			case <-time.After(exitWait):
				t.Fatal("the leaf's error did not finish")
			}
			if sent, dropped := len(raw.sentSoFar()), h.count(false, reasonLeafErrorUnsent); sent != 0 || dropped != 1 {
				t.Errorf("sent %d errors and dropped %d as unsent, want zero sent and one dropped", sent, dropped)
			}
		})
	}
}
