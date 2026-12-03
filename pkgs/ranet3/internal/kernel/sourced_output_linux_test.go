// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/nftables"
	"ranet3.com/pkgs/ranet3/schema"
)

// hostSend sends one datagram from the host to target, from source where it
// is valid and with mark where it is not zero. A send the filter drops fails
// EPERM, which is not the test's to read.
func hostSend(t *testing.T, source netip.Addr, mark uint32, target netip.Addr) {
	t.Helper()
	fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if mark != 0 {
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, int(mark)); err != nil {
			t.Fatal(err)
		}
	}
	if source.IsValid() {
		if err := unix.Bind(fd, &unix.SockaddrInet6{Addr: source.As16()}); err != nil {
			t.Fatal(err)
		}
	}
	if err := unix.Sendto(fd, []byte("probe"), 0, &unix.SockaddrInet6{Port: 33434, Addr: target.As16()}); err != nil && !errors.Is(err, unix.EPERM) {
		t.Fatalf("send to %s: %v", target, err)
	}
}

// capturedTo is whether an IPv6 packet to target leaves by the tun fd within
// a quarter second, whatever its source
func capturedTo(t *testing.T, fd int, target netip.Addr) bool {
	t.Helper()
	want := target.AsSlice()
	for until := time.Now().Add(250 * time.Millisecond); time.Now().Before(until); {
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(poll, max(1, int(time.Until(until).Milliseconds())))
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			return false
		}
		var packet [2048]byte
		count, err := unix.Read(fd, packet[:])
		if err != nil {
			t.Fatal(err)
		}
		if count >= 40 && packet[0]>>4 == 6 && bytes.Equal(packet[24:40], want) {
			return true
		}
	}
	return false
}

// A /128 the host cached under main's default for an address of a protected
// destination passes rule 5401's suppressor, and the guard refuses the host's
// own sends through it, from the source and from no source alike
func TestSourcedOutputRefusesHostSendThroughCachedDefaultException(t *testing.T) {
	lab := openSourcedPMTULab(t)
	target := addr("2001:db8:ffff::10")
	lab.cacheDefaultPMTU(t, target, lab.local, "")
	lab.protect(t, schema.MustPrefix("2001:db8:ffff::/96"), prefix("2001:db8:2::/64"))
	if route, err := RouteGet(netip.Addr{}, target, ""); err != nil || route.Table != unix.RT_TABLE_MAIN || !route.Exception {
		t.Fatalf("the host's send did not take the cached default: %+v, %v", route, err)
	}
	before := sourcedCheckCount(t, sourcedDrop)
	for _, source := range []netip.Addr{{}, addr("2001:db8:2::1")} {
		hostSend(t, source, 0, target)
		if capturedTo(t, lab.fd, target) {
			t.Errorf("a host send from %s reached the router through the cached default exception", source)
		}
	}
	if got := sourcedCheckCount(t, sourcedDrop); got != before+2 {
		t.Errorf("host sends through the cached default exception: drops %d, want %d", got, before+2)
	}
}

// The guard leaves the underlay's marked send, a send to the host's own
// address, a send into the tun and a send to an attached address, each to an
// address of the protected destination
func TestSourcedOutputKeepsUnderlayLocalMeshAndDirect(t *testing.T) {
	lab := openSourcedPMTULab(t)
	protected := schema.MustPrefix("2001:db8:ffff::/96")
	own, mesh, attached, uplink := addr("2001:db8:ffff::99"), addr("2001:db8:ffff::20"), addr("2001:db8:ffff::1:5"), addr("2001:db8:ffff::10")
	lo, err := lab.conn.link(0, Loopback)
	if err != nil {
		t.Fatal(err)
	}
	writeBatchAddress(t, lab.conn, lo.index, netip.PrefixFrom(own, 128))
	writeBatchAddress(t, lab.conn, lab.index["lan0"], prefix("2001:db8:ffff::1:1/112"))
	writeBatchRoute(t, lab.conn, unix.RT_TABLE_MAIN, netip.PrefixFrom(mesh, 128), batchHop{index: lab.index["mesh0"]})
	lab.protect(t, protected, prefix("2001:db8:2::/64"))
	// rule 5400's lookup of main for the underlay's mark, past the sourced rules
	if err := lab.p.AddRule(Rule{Family: FamilyIPv6, Priority: 5000, FWMark: schema.UnderlayMark, Table: schema.TableMain}); err != nil {
		t.Fatal(err)
	}
	receiver, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(receiver)
	if err := unix.Bind(receiver, &unix.SockaddrInet6{Port: 33434, Addr: own.As16()}); err != nil {
		t.Fatal(err)
	}
	before := sourcedCheckCount(t, sourcedDrop)
	hostSend(t, netip.Addr{}, schema.UnderlayMark, uplink)
	if !capturedTo(t, lab.fd, uplink) {
		t.Error("the underlay's marked send did not leave by the uplink")
	}
	hostSend(t, netip.Addr{}, 0, own)
	var buf [16]byte
	got := false
	for until := time.Now().Add(250 * time.Millisecond); !got && time.Now().Before(until); time.Sleep(10 * time.Millisecond) {
		_, _, err := unix.Recvfrom(receiver, buf[:], 0)
		got = err == nil
	}
	if !got {
		t.Error("a send to the host's own address did not arrive")
	}
	hostSend(t, netip.Addr{}, 0, mesh)
	if !capturedTo(t, lab.mesh, mesh) {
		t.Error("a send into the tun did not leave by it")
	}
	hostSend(t, netip.Addr{}, 0, attached)
	if !capturedTo(t, lab.lan, attached) {
		t.Error("a send to an attached address did not leave by its link")
	}
	if got := sourcedCheckCount(t, sourcedDrop); got != before {
		t.Errorf("the guard refused a send it keeps: drops %d, want %d", got, before)
	}
}

// Only the underlay's exact mark passes the guard, and the forward chain
// exempts no mark: a forwarded protected packet a rule marks as the
// underlay's is checked as any other
func TestSourcedOutputExemptsOnlyTheExactUnderlayMark(t *testing.T) {
	lab := openSourcedPMTULab(t)
	target := addr("2001:db8:ffff::10")
	lab.protect(t, schema.MustPrefix("2001:db8:ffff::/96"), prefix("2001:db8:2::/64"))
	// the host's lookup of main past rule 5401's suppressor, as rule 5400 sends the underlay's
	if err := lab.p.AddRule(Rule{Family: FamilyIPv6, Priority: 5000, To: schema.MustPrefix("2001:db8:ffff::/96"), Table: schema.TableMain}); err != nil {
		t.Fatal(err)
	}
	before := sourcedCheckCount(t, sourcedDrop)
	for _, c := range []struct {
		mark   uint32
		passes bool
	}{{schema.UnderlayMark, true}, {schema.UnderlayMark + 1, false}, {schema.UnderlayMark | 0x100, false}} {
		hostSend(t, netip.Addr{}, c.mark, target)
		if got := capturedTo(t, lab.fd, target); got != c.passes {
			t.Errorf("a host send marked %#x left by the uplink %v, want %v", c.mark, got, c.passes)
		}
	}
	if got := sourcedCheckCount(t, sourcedDrop); got != before+2 {
		t.Errorf("host sends under other marks: drops %d, want %d", got, before+2)
	}
	const table = "mark"
	pre := nftables.Chain{Table: table, Name: "pre", Type: "filter", Hook: unix.NF_INET_PRE_ROUTING}
	data := netlink.PutAttr(nil, unix.NFTA_IMMEDIATE_DATA|unix.NLA_F_NESTED, netlink.PutAttr(nil, unix.NFTA_DATA_VALUE, binary.NativeEndian.AppendUint32(nil, schema.UnderlayMark)))
	set := nftables.Expression("immediate", nftables.PutAttrBE32(data, unix.NFTA_IMMEDIATE_DREG, unix.NFT_REG_1))
	meta := nftables.PutAttrBE32(nftables.PutAttrBE32(nil, unix.NFTA_META_KEY, unix.NFT_META_MARK), unix.NFTA_META_SREG, unix.NFT_REG_1)
	rule, err := pre.Rule(unix.NFPROTO_INET, "meta mark set 0x72", [][]byte{set, nftables.Expression("meta", meta)})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := nftables.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.Batch([]nftables.Request{nftables.NewTable(unix.NFPROTO_INET, table), pre.Create(unix.NFPROTO_INET), rule}); err != nil {
		t.Fatal(err)
	}
	from := addr("2001:db8:2::5")
	before = sourcedCheckCount(t, sourcedDrop)
	if _, err := unix.Write(lab.lan, routedDatagram(from, target)); err != nil {
		t.Fatal(err)
	}
	if routedCaptured(t, lab.fd, from, target) {
		t.Error("a forwarded protected packet marked as the underlay's reached the router")
	}
	if got := sourcedCheckCount(t, sourcedDrop); got != before+1 {
		t.Errorf("a forwarded protected packet marked as the underlay's: drops %d, want %d", got, before+1)
	}
}
