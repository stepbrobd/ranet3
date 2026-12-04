// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"errors"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestShortOIFFailsClosed(t *testing.T) {
	for _, value := range [][]byte{nil, {2}, {2, 0}, {2, 0, 0}, {2, 0, 0, 0, 0}} {
		body := make([]byte, unix.SizeofRtMsg)
		body[0] = unix.AF_INET
		body[7] = unix.RTN_UNICAST
		body = netlink.PutAttr(body, unix.RTA_OIF, value)
		message := netlink.Message{Kind: unix.RTM_NEWROUTE, Data: body}
		route, indexes, err := decodeMatchedRoute(message)
		if err == nil || !strings.Contains(err.Error(), "RTA_OIF") {
			t.Errorf("RTA_OIF with %d bytes: route %+v, indexes %v, error %v, want a named refusal", len(value), route, indexes, err)
		}
	}
}

func TestRouteGetRefusesUnreadOrShortReply(t *testing.T) {
	dst := netip.MustParseAddr("192.0.2.1")
	for _, tc := range []struct {
		name    string
		replies []netlink.Message
	}{
		{name: "unread"},
		{name: "short", replies: []netlink.Message{{Kind: unix.RTM_NEWROUTE, Data: []byte{unix.AF_INET, 0}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := &fakeNetlink{replies: tc.replies}
			route, indexes, err := matchedRoute(conn, netip.Addr{}, dst, 0, 0, 0)
			if err == nil || !strings.Contains(err.Error(), "was not answered") || !reflect.DeepEqual(route, MatchedRoute{}) || indexes != nil {
				t.Errorf("RouteGet read answered %+v through %v with %v, want an unanswered route refusal", route, indexes, err)
			}

			conn = &fakeNetlink{replies: tc.replies}
			answers, err := routeGetBatch(conn, []RouteRead{{Destination: dst, Reply: true}})
			if err != nil || len(answers) != 1 {
				t.Fatalf("RouteGetBatch answered %d reads with %v, want one per-read refusal", len(answers), err)
			}
			answer := answers[0]
			if answer.Err == nil || !strings.Contains(answer.Err.Error(), "was not answered") ||
				!reflect.DeepEqual(answer.Route, MatchedRoute{}) || answer.ReplyErr == nil ||
				!reflect.DeepEqual(answer.Reply, MatchedRoute{}) || answer.ReplyIIF != "" {
				t.Errorf("RouteGetBatch answered %+v, want an unanswered route and unread reply", answer)
			}
		})
	}
}

// The kernel names the route it took, rather than the host route it would
// cache for the packet, only under RTM_F_FIB_MATCH. A rule selects the table
// by the packet's source, so the source has to reach it, and a packet arriving
// on a device takes the input lookup, which IPv4 refuses with EHOSTUNREACH
// while forwarding is off. A packet to this host's own address takes the local
// route of the local table
func TestNetlinkRouteGetNamesTheMatchedRouteAndTable(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real netlink path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	conn, err := dialNetlink()
	if err != nil {
		t.Fatalf("dial rtnetlink: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	const device = "routeget0"
	createTUN(t, device)
	tun, err := conn.link(0, device)
	if err != nil {
		t.Fatalf("look up %s: %v", device, err)
	}
	writeBatchSysctl(t, "ipv6/conf/"+device+"/accept_dad", "0")
	setLinkFlags(t, conn, tun.index, unix.IFF_UP)
	tbl, rt := platformFor(device)
	opened, err := newPlatform(tbl, rt)
	if err != nil {
		t.Fatalf("open the netlink platform: %v", err)
	}
	t.Cleanup(func() { _ = opened.Close() })
	plat := opened.(*netlinkPlatform)

	for _, address := range []netip.Prefix{prefix("10.99.0.1/32"), prefix("3fff:a:1::1/128")} {
		if err := plat.AddAddr(address); err != nil {
			t.Fatalf("assign %s: %v", address, err)
		}
	}
	for _, route := range []Route{{Destination: prefix("198.18.0.0/15")}, {Destination: prefix("3fff:b::/32"), Metric: defaultIPv6Metric}} {
		if err := plat.AddRoute(route); err != nil {
			t.Fatalf("install %s: %v", route, err)
		}
	}
	for _, rule := range []Rule{
		{Family: FamilyIPv4, From: schema.MustPrefix("10.99.0.0/24"), Table: DefaultTable, Priority: 100},
		{Family: FamilyIPv6, From: schema.MustPrefix("3fff:a:1::/48"), Table: DefaultTable, Priority: 100},
	} {
		if err := plat.AddRule(rule); err != nil {
			t.Fatalf("install %s: %v", rule, err)
		}
	}

	matched := func(destination string) MatchedRoute {
		return MatchedRoute{Prefix: prefix(destination), Table: DefaultTable, Type: "unicast", NextHops: []NextHop{{Device: device}}}
	}
	holds := func(step string, got MatchedRoute, err error, want MatchedRoute) {
		t.Helper()
		if err != nil || got.Prefix != want.Prefix || got.Source != want.Source || got.Table != want.Table ||
			got.Type != want.Type || !slices.Equal(got.NextHops, want.NextHops) {
			t.Fatalf("%s answered %+v (err %v), want %+v", step, got, err, want)
		}
	}
	got, err := RouteGet(netip.MustParseAddr("10.99.0.1"), netip.MustParseAddr("198.18.1.1"), "")
	holds("this host's own IPv4 packet", got, err, matched("198.18.0.0/15"))
	got, err = RouteGet(netip.MustParseAddr("3fff:a:1::1"), netip.MustParseAddr("3fff:b::1"), "")
	holds("this host's own IPv6 packet", got, err, matched("3fff:b::/32"))
	got, err = RouteGet(netip.Addr{}, netip.MustParseAddr("10.99.0.1"), "")
	holds("a packet to this host's own address", got, err,
		MatchedRoute{Prefix: prefix("10.99.0.1/32"), Table: unix.RT_TABLE_LOCAL, Type: "local", NextHops: []NextHop{{Device: device}}})
	unrouted := netip.MustParseAddr("203.0.113.1")
	if got, err := RouteGet(netip.Addr{}, unrouted, ""); !errors.Is(err, unix.ENETUNREACH) || !strings.Contains(err.Error(), unrouted.String()) {
		t.Fatalf("a packet to %s, which no route takes, answered %+v and %v, want ENETUNREACH naming it", unrouted, got, err)
	}

	const arrival = "routeget1"
	createTUN(t, arrival)
	link, err := conn.link(0, arrival)
	if err != nil {
		t.Fatalf("look up %s: %v", arrival, err)
	}
	setLinkFlags(t, conn, link.index, unix.IFF_UP)
	sysctl := func(path, value string) {
		t.Helper()
		if err := os.WriteFile("/proc/sys/net/"+path, []byte(value), 0); err != nil {
			t.Fatalf("set %s to %s: %v", path, value, err)
		}
	}
	// a new namespace takes its IPv4 settings from the host's, forwarding and
	// reverse path filtering among them
	sysctl("ipv4/conf/all/rp_filter", "0")
	sysctl("ipv4/conf/"+arrival+"/rp_filter", "0")
	sysctl("ipv4/ip_forward", "0")
	forwarded := netip.MustParseAddr("10.99.0.7")
	if got, err := RouteGet(forwarded, netip.MustParseAddr("198.18.1.1"), arrival); !errors.Is(err, unix.EHOSTUNREACH) {
		t.Fatalf("a packet arriving on %s with forwarding off answered %+v and %v, want EHOSTUNREACH", arrival, got, err)
	}
	sysctl("ipv4/ip_forward", "1")
	got, err = RouteGet(forwarded, netip.MustParseAddr("198.18.1.1"), arrival)
	holds("a packet arriving with forwarding on", got, err, matched("198.18.0.0/15"))

	// IPv6 decides forwarding after its input lookup rather than in it, so
	// the kernel answers with the route it would forward by either way
	forwarded = netip.MustParseAddr("3fff:a:1::7")
	for _, forwarding := range []string{"0", "1"} {
		sysctl("ipv6/conf/all/forwarding", forwarding)
		got, err = RouteGet(forwarded, netip.MustParseAddr("3fff:b::1"), arrival)
		holds("an IPv6 packet arriving with forwarding "+forwarding, got, err, matched("3fff:b::/32"))
	}
}
