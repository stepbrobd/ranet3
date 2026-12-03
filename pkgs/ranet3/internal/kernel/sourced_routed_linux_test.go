// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/nftables"
	"ranet3.com/pkgs/ranet3/schema"
)

// routedLab is Site B with a router stand-in at 2001:db8:2::fe on lan0 that
// serves no other route: the protected destination 2001:db8:ffff::/96 with
// 2001:db8:ffff::1000:0/112 inside it through the stand-in, and the sources
// 2001:db8:3::/64 on ing0 and the sub-LAN 2001:db8:5::/64 through the
// stand-in
type routedLab struct {
	sourcedPMTULab
	ingress int
	standIn netip.Addr
	routed  netip.Prefix
	sources []netip.Prefix
}

func openRoutedLab(t *testing.T) routedLab {
	t.Helper()
	lab := routedLab{sourcedPMTULab: openSourcedPMTULab(t), standIn: addr("2001:db8:2::fe"), routed: prefix("2001:db8:ffff::1000:0/112"),
		sources: []netip.Prefix{prefix("2001:db8:3::/64"), prefix("2001:db8:5::/64")}}
	lab.ingress = lab.sourcedIngressLink(t)
	writeBatchRoute(t, lab.conn, unix.RT_TABLE_MAIN, lab.routed, batchHop{index: lab.index["lan0"], gateway: lab.standIn})
	writeBatchRoute(t, lab.conn, unix.RT_TABLE_MAIN, prefix("2001:db8:5::/64"), batchHop{index: lab.index["lan0"], gateway: lab.standIn})
	lab.protect(t, schema.MustPrefix("2001:db8:ffff::/96"), lab.sources...)
	return lab
}

// sourcedAnswers is the host's answer for target and the one from source, as
// the observation reads them over the rules and main routes the kernel holds
func (lab routedLab) sourcedAnswers(t *testing.T, source, target netip.Addr) (host, forwarded SourcedAnswer) {
	t.Helper()
	destination := schema.MustPrefix("2001:db8:ffff::/96")
	r := &Reconciler{table: Table{Proto: 99, Sourced: &Sourced{To: []schema.Prefix{destination}}}}
	main, err := lab.p.sourcedMain(r.table.Sourced.To)
	if err != nil {
		t.Fatal(err)
	}
	rules, err := lab.p.SourcedRules()
	if err != nil {
		t.Fatal(err)
	}
	host = sourcedAnswerAt(r, destination, netip.Addr{}, target, main, nil, nil, rules, false, false)
	forwarded = sourcedAnswerAt(r, destination, source, target, main, nil, nil, rules, false, false)
	return host, forwarded
}

// Without a configured authority the check refuses protected delivery through
// a router whatever route chose it, a main route inside the destination for
// forwarded and host packets and a routed sub-LAN for a reply, and status
// reads each refused with main's route
func TestSourcedRoutedDeliveryNeedsConfiguredAuthority(t *testing.T) {
	lab := openRoutedLab(t)
	from, target, reply := addr("2001:db8:3::5"), addr("2001:db8:ffff::1000:5"), addr("2001:db8:5::5")
	if route, err := RouteGet(from, target, "ing0"); err != nil || route.Prefix != lab.routed || len(route.NextHops) != 1 || route.NextHops[0].Gateway != lab.standIn {
		t.Fatalf("the routed main route did not take the forwarded packet: %+v, %v", route, err)
	}
	before := sourcedCheckCount(t, sourcedDrop)
	if _, err := unix.Write(lab.ingress, routedDatagram(from, target)); err != nil {
		t.Fatal(err)
	}
	if capturedTo(t, lab.lan, target) {
		t.Error("a forwarded protected packet reached the stand-in")
	}
	hostSend(t, netip.Addr{}, 0, target)
	if capturedTo(t, lab.lan, target) {
		t.Error("the host's protected packet reached the stand-in")
	}
	if _, err := unix.Write(lab.mesh, routedDatagram(addr("2001:db8:ffff::10"), reply)); err != nil {
		t.Fatal(err)
	}
	if capturedTo(t, lab.lan, reply) {
		t.Error("a protected reply reached the routed sub-LAN's stand-in")
	}
	if got := sourcedCheckCount(t, sourcedDrop); got != before+3 {
		t.Errorf("routed protected delivery: drops %d, want %d", got, before+3)
	}
	host, forwarded := lab.sourcedAnswers(t, from, target)
	for _, answer := range []SourcedAnswer{host, forwarded} {
		if answer.Kind != "refused" || answer.MainPrefix != lab.routed {
			t.Errorf("status reads %+v for delivery the check refuses, want refused through %s", answer, lab.routed)
		}
	}
}

// failingRouteReads fails every route dump, as a pass whose route read fails
type failingRouteReads struct{ netlinkConn }

func (c failingRouteReads) execute(kind, flags uint16, body []byte) ([]netlink.Message, error) {
	if kind == unix.RTM_GETROUTE {
		return nil, unix.EIO
	}
	return c.netlinkConn.execute(kind, flags, body)
}

// deleteMainRoute withdraws main's route to destination
func (lab sourcedPMTULab) deleteMainRoute(t *testing.T, destination netip.Prefix) {
	t.Helper()
	body := make([]byte, unix.SizeofRtMsg)
	body[0], body[1] = unix.AF_INET6, uint8(destination.Bits())
	body = netlink.PutAttrU32(body, unix.RTA_TABLE, unix.RT_TABLE_MAIN)
	body = netlink.PutAttr(body, unix.RTA_DST, netlink.AddressBytes(destination.Addr()))
	if _, err := lab.conn.execute(unix.RTM_DELROUTE, unix.NLM_F_ACK, body); err != nil {
		t.Fatalf("withdraw %s from main: %v", destination, err)
	}
}

// No route read grants delivery: through the routed route's withdrawal, a
// pass whose route read fails, and a new default through the routed route's
// former router, before and after a pass, every protected packet to the
// routed destination is refused, none reaches either router, and the filter
// reads back as the configuration alone writes it
func TestSourcedRouteReadGrantsNothingAcrossWithdrawalAndNewDefault(t *testing.T) {
	lab := openRoutedLab(t)
	destination := schema.MustPrefix("2001:db8:ffff::/96")
	// earlier lookups of main for the forwarded and the host's packets, so each route the phases leave reaches the filter
	for _, rule := range []Rule{
		{Family: FamilyIPv6, Priority: 5000, From: schema.PrefixFrom(prefix("2001:db8:3::/64")), To: destination, Table: schema.TableMain},
		{Family: FamilyIPv6, Priority: 5000, IIF: Loopback, To: destination, Table: schema.TableMain},
	} {
		if err := lab.p.AddRule(rule); err != nil {
			t.Fatal(err)
		}
	}
	filter := sourcedFilter{to: []netip.Prefix{destination.Prefix}, from: append([]netip.Prefix{prefix("2001:db8:2::/64")}, lab.sources...), tun: "mesh0"}
	r := &Reconciler{table: Table{Proto: 99, Sourced: &Sourced{To: []schema.Prefix{destination}}, ownAnnounced: lab.sources}, rt: Runtime{Interface: "mesh0"}}
	network := passNetwork{network: NetworkState{IPv6: NetworkFamily{Default: DefaultRoute{Interface: "up0"}, Links: []Link{{Name: "lan0", Prefixes: []netip.Prefix{prefix("2001:db8:2::1/64")}}}}}}
	from, target := addr("2001:db8:3::5"), addr("2001:db8:ffff::1000:5")
	phase := func(name string, gateway netip.Addr) {
		t.Helper()
		if route, err := RouteGet(from, target, "ing0"); err != nil || len(route.NextHops) != 1 || route.NextHops[0].Gateway != gateway {
			t.Fatalf("%s: the forwarded packet did not take a route through %s: %+v, %v", name, gateway, route, err)
		}
		before := sourcedCheckCount(t, sourcedDrop)
		if _, err := unix.Write(lab.ingress, routedDatagram(from, target)); err != nil {
			t.Fatal(err)
		}
		hostSend(t, netip.Addr{}, 0, target)
		for router, fd := range map[string]int{"the stand-in": lab.lan, "the uplink's router": lab.fd} {
			if capturedTo(t, fd, target) {
				t.Errorf("%s: a protected packet reached %s", name, router)
			}
		}
		if got := sourcedCheckCount(t, sourcedDrop); got != before+2 {
			t.Errorf("%s: drops %d, want %d", name, got, before+2)
		}
		conn, err := nftables.Dial()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		tables, err := nftables.Tables(conn, nftables.Table)
		if err != nil {
			t.Fatal(err)
		}
		read, err := sourcedContents.Read(conn, tables, unix.NFPROTO_INET, sourcedScope)
		if err != nil {
			t.Fatal(err)
		}
		if fault, err := filter.fault(conn, read); fault != "" || err != nil {
			t.Errorf("%s: the filter does not read back as the configuration writes it: %s, %v", name, fault, err)
		}
	}
	phase("routed route installed", lab.standIn)
	lab.deleteMainRoute(t, lab.routed)
	phase("routed route withdrawn", lab.router)
	lab.p.conn = failingRouteReads{lab.conn}
	if err := lab.p.standSourced(r, network); err == nil {
		t.Fatal("a pass whose route read failed succeeded")
	}
	lab.p.conn = lab.conn
	phase("route read failed", lab.router)
	lab.deleteMainRoute(t, prefix("::/0"))
	writeBatchRoute(t, lab.conn, unix.RT_TABLE_MAIN, prefix("::/0"), batchHop{index: lab.index["lan0"], gateway: lab.standIn})
	phase("new default through the former router, no pass", lab.standIn)
	if err := lab.p.standSourced(r, network); err != nil {
		t.Fatal(err)
	}
	phase("new default through the former router, after a pass", lab.standIn)
}
