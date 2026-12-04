// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package userspace

import (
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"syscall"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

func TestDFSizeFailureAnswersAtTheSocketBoundLinkAfterSelectionMoves(t *testing.T) {
	var selected, bound atomic.Int32
	selected.Store(1)
	mtus := map[int]int{1: 1200, 2: 1500}
	h := newRelayHarness(t, func(rt *Runtime, _ *egress.Egress) {
		rt.Platform.Prepare = func(_ string, to netip.AddrPort, _ syscall.RawConn) error {
			if to.IsValid() {
				bound.Store(selected.Load())
			}
			return nil
		}
		rt.Platform.Route = func(netip.Addr) (Link, bool, error) {
			return Link{MTU: mtus[int(selected.Load())]}, true, nil
		}
	})
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	to := netip.MustParseAddrPort("192.0.2.9:4000")
	rawConn, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if err := h.x.rt.Platform.Prepare("udp4", to, rawConn); err != nil {
		t.Fatal(err)
	}
	h.x.udp.boundMTU = func(*net.UDPConn, bool) (int, error) { return mtus[int(bound.Load())], nil }
	selected.Store(2)
	raw := ip4(leaf4, to.Addr(), protoUDP, 1, 0x4000, 64, udpMessage(netip.AddrPortFrom(leaf4, 40000), to, make([]byte, 1300-28)))
	d, ok := readDatagram(raw)
	if !ok {
		t.Fatal("the DF datagram does not read")
	}
	dst := &destination{to: to, conn: conn}
	failure := &net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("write", syscall.EMSGSIZE)}
	dst.mu.Lock()
	end, mtu := h.x.udp.failed(dst, raw, d, failure, 1, true)
	dst.mu.Unlock()
	if end != endTooBig || mtu != mtus[int(bound.Load())] {
		t.Fatalf("a %d-byte DF datagram on the bound link with MTU %d after the route moved to MTU %d took step %d at MTU %d, want too big at the bound MTU", len(raw), mtus[int(bound.Load())], mtus[int(selected.Load())], end, mtu)
	}
	h.x.answers.Answer(raw, netstack.ExitTooBig, mtu)
	answers := h.mesh.answered()
	if len(answers) != 1 || answers[0].kind != netstack.ExitTooBig || answers[0].mtu != mtus[int(bound.Load())] {
		t.Errorf("answered %v, want fragmentation needed at %d", answers, mtus[int(bound.Load())])
	}
}
