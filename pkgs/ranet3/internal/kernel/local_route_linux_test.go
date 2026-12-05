// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"ranet3.com/pkgs/ranet3/internal/netlink"
)

// waitLocalRoute is the guard a lookup of an assigned IPv6 address stands behind. linux answers the add of an IPv6 address before
// it inserts the address's local table /128 route, which addrconf_dad_work puts in once it runs, so the guard polls the local table
// through conn until that route is there, and fails the test on a dump or decode error or once waitBudget has passed without it
func waitLocalRoute(tb testing.TB, conn netlinkConn, address netip.Addr) {
	tb.Helper()
	for deadline := time.Now().Add(waitBudget); ; time.Sleep(waitPoll) {
		held, err := localRouteHeld(conn, address)
		if err != nil {
			tb.Fatalf("read the local table for %s: %v", address, err)
		}
		if held {
			return
		}
		if time.Now().After(deadline) {
			tb.Fatalf("no local table /128 route for %s within %s", address, waitBudget)
		}
	}
}

// localRouteHeld reports whether one dump of the IPv6 local table holds the local /128 route of address
func localRouteHeld(conn netlinkConn, address netip.Addr) (bool, error) {
	body := make([]byte, unix.SizeofRtMsg)
	body[0] = unix.AF_INET6
	body = netlink.PutAttrU32(body, unix.RTA_TABLE, unix.RT_TABLE_LOCAL)
	replies, err := conn.execute(unix.RTM_GETROUTE, unix.NLM_F_DUMP, body)
	if err != nil {
		return false, fmt.Errorf("dump: %w", err)
	}
	for _, reply := range replies {
		if reply.Kind != unix.RTM_NEWROUTE || len(reply.Data) < unix.SizeofRtMsg {
			continue
		}
		route, _, err := decodeMatchedRoute(reply)
		if err != nil {
			return false, fmt.Errorf("decode: %w", err)
		}
		if route.Table == unix.RT_TABLE_LOCAL && route.Type == "local" && route.Prefix == netip.PrefixFrom(address, 128) {
			return true, nil
		}
	}
	return false, nil
}

// lookupAnswer is the kernel's answer to the lookup of a packet of this host's own to to: local for a route of the local table,
// the device of the first hop for any other, or the error
func lookupAnswer(conn netlinkConn, to netip.Addr) string {
	route, indexes, err := matchedRoute(conn, netip.Addr{}, to, 0, 0, 0)
	switch {
	case err != nil:
		return "error " + err.Error()
	case route.Table == unix.RT_TABLE_LOCAL:
		return "local"
	case len(indexes) == 0:
		return "no hop"
	}
	hop, err := conn.link(indexes[0], "")
	if err != nil {
		return "error " + err.Error()
	}
	return "dev " + hop.name
}

// localHold puts linux's deferred insertion of the local table route of one IPv6 address on a tun at its latest, where a lookup
// right after the add meets it only on a run on which addrconf_dad_work runs late. Once an add of the address through the socket
// product wraps is answered, the hold waits for the kernel's own /128 local route and takes it out. It puts an equal route of its
// own in only after a dump through the socket guard wraps has found the route missing, and takes that route out again once a
// delete of the address through product is answered, since the kernel then takes out only its own. A lookup no guard stands in
// front of misses the local route on every run
type localHold struct {
	tb testing.TB
	// conn reads and writes the local table for the hold, and is neither of the sockets it wraps
	conn    netlinkConn
	index   uint32
	address netip.Addr
	state   localHoldState
}

// localHoldState is where a hold stands with its address
type localHoldState int

const (
	// localArmed holds the next add of the address
	localArmed localHoldState = iota
	// localHeld has the kernel's route out, waiting for the guard's dump
	localHeld
	// localReleased has the hold's own route in for the kernel's
	localReleased
)

// product wraps the socket the reconciler writes its addresses through
func (h *localHold) product(conn netlinkConn) netlinkConn {
	return &localHoldProduct{netlinkConn: conn, hold: h}
}

// guard wraps the socket the guard reads the local table through
func (h *localHold) guard(conn netlinkConn) netlinkConn {
	return &localHoldGuard{netlinkConn: conn, hold: h}
}

// take waits for the kernel's own local route of the address and takes it out
func (h *localHold) take() {
	h.tb.Helper()
	for deadline := time.Now().Add(waitBudget); ; time.Sleep(waitPoll) {
		held, err := localRouteHeld(h.conn, h.address)
		if err != nil {
			h.tb.Fatalf("hold %s: read the local table: %v", h.address, err)
		}
		if held {
			break
		}
		if time.Now().After(deadline) {
			h.tb.Fatalf("hold %s: the kernel put no local table /128 route in within %s", h.address, waitBudget)
		}
	}
	h.write(unix.RTM_DELROUTE, unix.NLM_F_ACK, unix.RTPROT_KERNEL)
	h.state = localHeld
}

// release puts the hold's own local route of the address in, for the guard's next dump to find, and fails the test where the
// kernel has put its own back meanwhile, since the hold then orders nothing
func (h *localHold) release() {
	h.tb.Helper()
	held, err := localRouteHeld(h.conn, h.address)
	if err != nil {
		h.tb.Fatalf("hold %s: read the local table: %v", h.address, err)
	}
	if held {
		h.tb.Fatalf("hold %s: the kernel put a local table /128 route back on its own", h.address)
	}
	h.write(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK, unix.RTPROT_STATIC)
	h.state = localReleased
}

// write sends one message of kind about the local table /128 route of the address under protocol
func (h *localHold) write(kind, flags uint16, protocol uint8) {
	h.tb.Helper()
	body := make([]byte, unix.SizeofRtMsg)
	body[0], body[1] = unix.AF_INET6, 128
	body[4], body[5], body[6], body[7] = unix.RT_TABLE_LOCAL, protocol, unix.RT_SCOPE_HOST, unix.RTN_LOCAL
	body = netlink.PutAttr(body, unix.RTA_DST, netlink.AddressBytes(h.address))
	body = netlink.PutAttrU32(body, unix.RTA_TABLE, unix.RT_TABLE_LOCAL)
	if kind == unix.RTM_NEWROUTE {
		body = netlink.PutAttrU32(body, unix.RTA_OIF, h.index)
	}
	if _, err := h.conn.execute(kind, flags, body); err != nil {
		h.tb.Fatalf("hold %s: route message %d under protocol %d: %v", h.address, kind, protocol, err)
	}
}

// localHoldProduct is the reconciler's socket under a hold
type localHoldProduct struct {
	netlinkConn
	hold *localHold
}

func (c *localHoldProduct) execute(kind, flags uint16, body []byte) ([]netlink.Message, error) {
	replies, err := c.netlinkConn.execute(kind, flags, body)
	if err != nil || (kind != unix.RTM_NEWADDR && kind != unix.RTM_DELADDR) {
		return replies, err
	}
	h := c.hold
	prefix, ok := (&netlinkPlatform{index: h.index}).decodeAddr(netlink.Message{Kind: unix.RTM_NEWADDR, Data: body})
	if !ok || prefix.Addr() != h.address {
		return replies, err
	}
	switch {
	case kind == unix.RTM_NEWADDR && h.state == localArmed:
		h.take()
	case kind == unix.RTM_DELADDR:
		if h.state == localReleased {
			h.write(unix.RTM_DELROUTE, unix.NLM_F_ACK, unix.RTPROT_STATIC)
		}
		h.state = localArmed
	}
	return replies, err
}

// localHoldGuard is the guard's socket under a hold
type localHoldGuard struct {
	netlinkConn
	hold *localHold
}

func (c *localHoldGuard) execute(kind, flags uint16, body []byte) ([]netlink.Message, error) {
	replies, err := c.netlinkConn.execute(kind, flags, body)
	if err == nil && kind == unix.RTM_GETROUTE && flags&unix.NLM_F_DUMP == unix.NLM_F_DUMP && c.hold.state == localHeld {
		c.hold.release()
	}
	return replies, err
}

// fakeLocalKernel answers what a hold, its guard and a lookup ask of linux about IPv6 addresses on one tun as linux does: an add
// is answered before the address's local table /128 route goes in, which the next request finds in, a delete of the address takes
// out that route of the kernel's own and no other, a dump of the local table lists its routes, and a lookup answers the local
// route where one stands and the address's /128 prefix route through the tun otherwise
type fakeLocalKernel struct {
	index uint32
	name  string
	// addresses holds each address on the tun, true while its local route has yet to go in
	addresses map[netip.Addr]bool
	// local is the local table, the protocol of the /128 route of each address
	local map[netip.Addr]uint8
}

func newFakeLocalKernel(index uint32, name string) *fakeLocalKernel {
	return &fakeLocalKernel{index: index, name: name, addresses: map[netip.Addr]bool{}, local: map[netip.Addr]uint8{}}
}

func (k *fakeLocalKernel) Close() error { return nil }

func (k *fakeLocalKernel) link(index uint32, name string) (linkInfo, error) {
	if index == k.index || (index == 0 && name == k.name) {
		return linkInfo{index: k.index, name: k.name, flags: unix.IFF_UP}, nil
	}
	return linkInfo{}, unix.ENODEV
}

func (k *fakeLocalKernel) execute(kind, flags uint16, body []byte) ([]netlink.Message, error) {
	// the deferred insertion has run by the time the kernel takes the next request
	for address, pending := range k.addresses {
		if pending {
			k.addresses[address], k.local[address] = false, unix.RTPROT_KERNEL
		}
	}
	switch kind {
	case unix.RTM_NEWADDR, unix.RTM_DELADDR:
		prefix, ok := (&netlinkPlatform{index: k.index}).decodeAddr(netlink.Message{Kind: unix.RTM_NEWADDR, Data: body})
		if !ok || !prefix.Addr().Is6() {
			return nil, unix.EINVAL
		}
		address := prefix.Addr()
		_, on := k.addresses[address]
		switch {
		case kind == unix.RTM_NEWADDR && !on:
			k.addresses[address] = true
		case kind == unix.RTM_DELADDR && !on:
			return nil, unix.EADDRNOTAVAIL
		case kind == unix.RTM_DELADDR:
			delete(k.addresses, address)
			if k.local[address] == unix.RTPROT_KERNEL {
				delete(k.local, address)
			}
		}
		return nil, nil
	case unix.RTM_NEWROUTE, unix.RTM_DELROUTE:
		if len(body) < unix.SizeofRtMsg || body[0] != unix.AF_INET6 || body[1] != 128 {
			return nil, unix.EINVAL
		}
		address, table := fakeRouteKey(body)
		if table != unix.RT_TABLE_LOCAL || !address.IsValid() {
			return nil, unix.EINVAL
		}
		protocol, held := k.local[address]
		switch {
		case kind == unix.RTM_NEWROUTE && body[7] != unix.RTN_LOCAL:
			return nil, unix.EINVAL
		case kind == unix.RTM_NEWROUTE && held:
			return nil, unix.EEXIST
		case kind == unix.RTM_NEWROUTE:
			k.local[address] = body[5]
		case !held || (body[5] != 0 && body[5] != protocol):
			return nil, unix.ESRCH
		default:
			delete(k.local, address)
		}
		return nil, nil
	case unix.RTM_GETROUTE:
		if flags&unix.NLM_F_DUMP == unix.NLM_F_DUMP {
			var out []netlink.Message
			for address, protocol := range k.local {
				out = append(out, k.route(address, unix.RT_TABLE_LOCAL, protocol, unix.RTN_LOCAL))
			}
			return out, nil
		}
		address, _ := fakeRouteKey(body)
		if protocol, held := k.local[address]; held {
			return []netlink.Message{k.route(address, unix.RT_TABLE_LOCAL, protocol, unix.RTN_LOCAL)}, nil
		}
		if _, on := k.addresses[address]; on {
			return []netlink.Message{k.route(address, unix.RT_TABLE_MAIN, unix.RTPROT_KERNEL, unix.RTN_UNICAST)}, nil
		}
		return nil, unix.ENETUNREACH
	}
	return nil, unix.EOPNOTSUPP
}

// route is the RTM_NEWROUTE of the /128 route of address through the tun
func (k *fakeLocalKernel) route(address netip.Addr, table, protocol, kind uint8) netlink.Message {
	body := make([]byte, unix.SizeofRtMsg)
	body[0], body[1] = unix.AF_INET6, 128
	body[4], body[5], body[7] = table, protocol, kind
	body = netlink.PutAttrU32(body, unix.RTA_TABLE, uint32(table))
	body = netlink.PutAttr(body, unix.RTA_DST, netlink.AddressBytes(address))
	body = netlink.PutAttrU32(body, unix.RTA_OIF, k.index)
	return netlink.Message{Kind: unix.RTM_NEWROUTE, Data: body}
}

// fakeRouteKey reads the destination and the table of a route message
func fakeRouteKey(body []byte) (netip.Addr, uint32) {
	var address netip.Addr
	table := uint32(body[4])
	for attr, value := range (netlink.Message{Data: body}).Attributes(unix.SizeofRtMsg) {
		switch attr {
		case unix.RTA_DST:
			address, _ = addressFromBytes(value)
		case unix.RTA_TABLE:
			if len(value) == 4 {
				table = binary.NativeEndian.Uint32(value)
			}
		}
	}
	return address, table
}

// The guard alone orders a lookup of an assigned IPv6 address after the kernel's deferred insertion of its local table route,
// without root: with that insertion held at its latest past the add and the re-add of the address through the reconciler's
// socket, the lookup behind the guard answers local each time, and the hold leaves no local route behind once the address is off.
// A guard that returns without waiting has each lookup answer the address's prefix route on the tun. The same hold stands in front
// of the real kernel in TestNetlinkLookupOfAnAssignedAddressAnUplinkHoldsMeetsTheUplink, which needs root
func TestHeldLocalRouteOfAnAssignedIPv6AddressAnswersBehindTheGuard(t *testing.T) {
	const index = 7
	address := prefix("2001:db8::7/128")
	kernel := newFakeLocalKernel(index, stagedMesh)
	hold := &localHold{tb: t, conn: kernel, index: index, address: address.Addr()}
	plat := &netlinkPlatform{index: index, conn: hold.product(kernel)}
	guard := hold.guard(kernel)
	for _, pass := range []string{"the add", "the re-add"} {
		if err := plat.AddAddr(address); err != nil {
			t.Fatalf("%s of %s: %v", pass, address, err)
		}
		waitLocalRoute(t, guard, address.Addr())
		if got := lookupAnswer(kernel, address.Addr()); got != "local" {
			t.Errorf("after %s the lookup of %s answers %s, want local", pass, address.Addr(), got)
		}
		if err := plat.DelAddr(address); err != nil {
			t.Fatalf("take %s off after %s: %v", address, pass, err)
		}
		held, err := localRouteHeld(kernel, address.Addr())
		if err != nil {
			t.Fatalf("read the local table after %s: %v", pass, err)
		}
		if held {
			t.Errorf("with %s off after %s the local table still holds its /128 route", address.Addr(), pass)
		}
	}
}
