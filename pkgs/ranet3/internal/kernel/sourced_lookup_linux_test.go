// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"net/netip"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

func (c *sourcedMirrorConn) packetLookup(body []byte) ([]netlink.Message, error) {
	if c.unreadLookups {
		return nil, unix.EIO
	}
	var source, target netip.Addr
	for attr, value := range (netlink.Message{Data: body}).Attributes(unix.SizeofRtMsg) {
		switch attr {
		case unix.RTA_SRC:
			source, _ = addressFromBytes(value)
		case unix.RTA_DST:
			target, _ = addressFromBytes(value)
		}
	}
	var peer bool
	for _, wire := range c.rules {
		rule, ok := decodeDumpedRule(wire)
		if !ok || !rule.To.Contains(target) || rule.From.IsValid() && !rule.From.Contains(source) {
			continue
		}
		if rule.Priority == prioritySourcedMain {
			if route, ok := c.fixtureWinner(c.main, source, target, rule.To.Bits()); ok && !route.Throw {
				return c.fixtureReply(route, schema.TableMain)
			}
		}
		if rule.Priority == prioritySourcedGuard {
			return nil, unix.ENETUNREACH
		}
		peer = peer || rule.Priority == prioritySourcedPeer
	}
	if peer {
		if route, ok := c.fixtureWinner(c.mirror, source, target, 0); ok {
			return c.fixtureReply(route, 201)
		}
	}
	return nil, unix.ENETUNREACH
}

func (c *sourcedMirrorConn) fixtureWinner(messages []netlink.Message, source, target netip.Addr, minimum int) (Route, bool) {
	var winner Route
	found := false
	destinationBits, sourceBits := -1, -1
	for _, wire := range messages {
		view := c.view.sourcedRouteView(schema.TableID(notificationTable(wire)))
		view.table.Proto = wire.Data[5]
		route, ok := view.decodeRoute(wire)
		if !ok || route.Destination.Bits() < minimum || !route.Destination.Contains(target) ||
			route.Source.IsValid() && !route.Source.Contains(source) {
			continue
		}
		d, s := route.Destination.Bits(), max(0, route.Source.Bits())
		if !found || d > destinationBits || d == destinationBits &&
			(s > sourceBits || s == sourceBits && route.Metric < winner.Metric) {
			winner, found, destinationBits, sourceBits = route, true, d, s
		}
	}
	return winner, found
}

func (c *sourcedMirrorConn) fixtureReply(route Route, table schema.TableID) ([]netlink.Message, error) {
	if route.Unreachable || route.Throw {
		return nil, unix.ENETUNREACH
	}
	view := c.view.sourcedRouteView(table)
	return []netlink.Message{{Kind: unix.RTM_NEWROUTE, Data: view.routeMessage(route, false)}}, nil
}

func sourcedFixtureMesh(r *Reconciler, original []Route) {
	mesh := netstack.NewRouteTable()
	for _, route := range original {
		if route.Cover || route.Destination.Bits() == 0 {
			continue
		}
		peer := &netstack.Peer{ID: "gateway"}
		if route.Unreachable {
			peer = netstack.Unreachable
		} else if route.Throw {
			peer = netstack.Local
		}
		mesh.Set(route.Source, route.Destination, peer)
	}
	r.src = mesh
}
