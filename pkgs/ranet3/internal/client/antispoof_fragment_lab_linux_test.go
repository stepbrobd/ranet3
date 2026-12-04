// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const antispoofFragmentPayloadBytes = 16 * 1024

func TestTUNAntispoofDropsAFragmentedOverlaySource(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("creating a tun needs root on linux")
	}
	lab := startAntispoofLab(t, nil)
	const rule = "drop ipv6 source 3fff::/20"
	lab.holds(t, rule)

	from := netip.MustParseAddr("3fff:0:9::1")
	to := rulesHost[6].uplink.Addr()
	payload := strings.Repeat("x", antispoofFragmentPayloadBytes)
	buf := make([]byte, len(payload))
	if err := lab.far.Do(func() error {
		interfaces, err := net.Interfaces()
		if err != nil {
			return err
		}
		for _, iface := range interfaces {
			if iface.Flags&net.FlagLoopback == 0 && len(payload) <= iface.MTU {
				return fmt.Errorf("datagram does not exceed the link MTU of %d", iface.MTU)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if err := lab.far.Do(func() error { return carveSend(rulesHost[6].gateway.Addr(), to, payload) }); err != nil {
		t.Fatalf("send the fragmented outside-source control: %v", err)
	}
	if err := lab.receiver.SetReadDeadline(time.Now().Add(convergeBudget)); err != nil {
		t.Fatal(err)
	}
	for {
		n, source, err := lab.receiver.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatalf("receive the fragmented outside-source control: %v", err)
		}
		if string(buf[:n]) == antispoofProbe {
			continue
		}
		if source.Addr() != rulesHost[6].gateway.Addr() || string(buf[:n]) != payload {
			t.Fatal("the outside-source control did not arrive whole")
		}
		break
	}

	before := borderDropped(t, lab.leaf, lab.border, rule)
	if err := lab.far.Do(func() error { return carveSend(from, to, payload) }); err != nil {
		t.Fatalf("send the fragmented forged-source datagram: %v", err)
	}
	if err := lab.receiver.SetReadDeadline(time.Now().Add(labQuiet)); err != nil {
		t.Fatal(err)
	}
	for {
		n, _, err := lab.receiver.ReadFromUDPAddrPort(buf)
		if err != nil {
			if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
				t.Fatalf("read the leaf's socket: %v", err)
			}
			break
		}
		if string(buf[:n]) != antispoofProbe {
			t.Error("the leaf's socket took a fragmented forged-source datagram")
		}
	}
	waitFor(t, convergeBudget, "the fragmented forged source to count as dropped", func() bool {
		return borderDropped(t, lab.leaf, lab.border, rule) > before
	})

	before = borderDropped(t, lab.leaf, lab.border, rule)
	if err := lab.far.Do(func() error {
		fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_FRAGMENT)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_TRANSPARENT, 1); err != nil {
			return err
		}
		if err := unix.Bind(fd, &unix.SockaddrInet6{Addr: from.As16()}); err != nil {
			return err
		}
		// offset one leaves no initial fragment to reassemble
		fragment := []byte{unix.IPPROTO_UDP, 0, 0, 8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0}
		return unix.Sendto(fd, fragment, 0, &unix.SockaddrInet6{Addr: to.As16()})
	}); err != nil {
		t.Fatalf("send a lone non-initial fragment: %v", err)
	}
	time.Sleep(antispoofProbeWait)
	if got := borderDropped(t, lab.leaf, lab.border, rule); got <= before {
		t.Fatalf("the lone non-initial forged-source fragment was not dropped: before %d, after %d", before, got)
	}
}
