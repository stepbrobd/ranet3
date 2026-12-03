// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// the column set is the promise the subcommands make
// so a rename is a change an operator's scripts see
// and it belongs in a diff that says so
func TestRenderersKeepTheirColumns(t *testing.T) {
	for name, test := range map[string]struct {
		render func(*strings.Builder)
		want   []string
	}{
		"neighbors": {
			render: func(b *strings.Builder) { RenderNeighbors(b, nil) },
			want:   []string{"Peer", "State", "Cost", "Extra", "Rx cost", "RTT", "Routes", "Expires", "Dropped", "Failed"},
		},
		"routes": {
			render: func(b *strings.Builder) { RenderRoutes(b, nil) },
			want:   []string{"Destination", "From", "Via", "Metric", "Router ID", "Seqno", "Paths"},
		},
		"sessions": {
			render: func(b *strings.Builder) { RenderSessions(b, nil) },
			want:   []string{"Path", "Peer", "Remote", "End", "State", "SPI in/out", "IKE", "Fragments", "ESP", "Age", "Idle", "Invalid SPI"},
		},
		"peers": {
			render: func(b *strings.Builder) { RenderPeers(b, nil) },
			want:   []string{"Path", "Peer", "From", "State"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			var out strings.Builder
			test.render(&out)
			header := strings.Fields(out.String())
			for _, column := range test.want {
				if !strings.Contains(out.String(), column) {
					t.Errorf("the %s header is %q, want it to carry %q", name, header, column)
				}
			}
		})
	}
}

// the session table names each SA's transforms by their cap.crypto names, an entry's key exchanges joined with +
// a Child SA keyed by key exchanges of its own has their kex entry after its cipher
// a session the daemon reported no transforms for reads as a dash
// the path's threshold, the largest IP datagram this end cuts a new IKE message to fit, stands beside its transforms, and no where its ends did not both say they support RFC 7383 fragmentation
// the INVALID_SPI notifies a session sent its peer are counted last
// the End column is the role this node took in the session's IKE_SA_INIT, whichever direction both ends prefer
func TestSessionsRenderAsTheGoldenFiles(t *testing.T) {
	sessions := []Session{
		{Path: "example/gateway:0@0", Peer: "example/gateway", Remote: "192.0.2.7:13000", Preferred: true, Role: "responder", Active: true,
			LocalSPI: 0xc0ffee01, RemoteSPI: 0x0badf00d, IKECipher: "aes256gcm", IKEPRF: "sha384", IKEKex: "x25519", ESPCipher: "aes128gcm",
			StartedAt: time.Date(2026, 10, 4, 12, 20, 1, 0, time.UTC), Age: Duration(90 * time.Minute), Idle: Duration(1200 * time.Millisecond),
			InvalidSPIReports: 2},
		{Path: "example/exit:1@0", Peer: "example/exit", Remote: "[2001:db8::1]:13000", Role: "initiator", LocalSPI: 1, RemoteSPI: 2,
			StartedAt: time.Date(2026, 10, 4, 13, 50, 1, 0, time.UTC), Age: Duration(time.Second), Idle: Duration(time.Second)},
		{Path: "example/relay:0@0", Peer: "example/relay", Remote: "198.51.100.4:13000", Role: "responder", Active: true,
			LocalSPI: 0x5eed0001, RemoteSPI: 0x5eed0002, IKECipher: "aes256gcm", IKEPRF: "sha384", IKEKex: "x25519+mlkem768",
			IKEFragments: true, IKEFragmentThreshold: 1280, ESPCipher: "aes256gcm", ESPKex: "x25519+mlkem768",
			StartedAt: time.Date(2026, 10, 4, 13, 40, 1, 0, time.UTC), Age: Duration(10 * time.Minute), Idle: Duration(300 * time.Millisecond)},
	}
	var out strings.Builder
	RenderSessions(&out, sessions)
	golden(t, "sessions.txt", []byte(out.String()))
	goldenJSON(t, "sessions.json", sessions)
}

// 65535 is infinity and a reader should not have to remember that. An absent
// measurement prints as a dash rather than as a zero, because zero is a cost a
// link can have and a round trip a loopback peer measures.
func TestNeighborsSpellInfinityAndAbsence(t *testing.T) {
	var out strings.Builder
	RenderNeighbors(&out, []Neighbor{{Peer: "example/gateway@0", Cost: 65535}})
	line := out.String()
	if !strings.Contains(line, "inf") {
		t.Errorf("an infinite cost printed as %q", line)
	}
	if strings.Count(line, "-") < 2 {
		t.Errorf("an unmeasured rxcost and rtt printed as %q, want dashes", line)
	}

	cost := uint16(96)
	rtt := Duration(27200 * time.Microsecond)
	out.Reset()
	RenderNeighbors(&out, []Neighbor{{Peer: "example/gateway@0", Alive: true, Cost: 116, ReportedCost: &cost, RTT: &rtt}})
	for _, want := range []string{"up", "116", "96", "27.2ms"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("a measured neighbor printed as %q, want it to carry %q", out.String(), want)
		}
	}
}

// The extra stands beside the cost that holds it, so an operator reads what the link costs apart from what the node charges
func TestNeighborsShowTheExtraApartFromTheCost(t *testing.T) {
	cost := uint16(1120)
	rtt := Duration(27200 * time.Microsecond)
	neighbors := []Neighbor{
		{Peer: "example/gateway:0@0", Alive: true, Cost: 1140, Extra: 1024, ReportedCost: &cost, RTT: &rtt, Routes: 3, Expires: Duration(14 * time.Second)},
		{Peer: "example/alpha:0@0", Alive: true, Cost: 116, ReportedCost: &cost, Routes: 1, Expires: Duration(13 * time.Second)},
	}
	var out strings.Builder
	RenderNeighbors(&out, neighbors)
	golden(t, "neighbors.txt", []byte(out.String()))
	goldenJSON(t, "neighbors.json", neighbors)
}

// A prefix this node originates and one held unreachable are the two rows an
// operator is usually looking for, and neither has a next hop to print.
func TestRoutesNameOriginatedAndUnreachable(t *testing.T) {
	var out strings.Builder
	RenderRoutes(&out, []Route{
		{Destination: netip.MustParsePrefix("2001:db8::/48"), Originated: true},
		{Destination: netip.MustParsePrefix("2001:db8:1::/48"), Metric: 65535},
		{Destination: netip.MustParsePrefix("::/0"), From: netip.MustParsePrefix("2001:db8::/32"), Via: "example/exit@0", Metric: 212},
	})
	for _, want := range []string{"this node", "unreachable", "2001:db8::/32", "example/exit@0"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the route table printed as %q, want it to carry %q", out.String(), want)
		}
	}
}

// ownAndLearned is a route table with a row of each kind: a host prefix this
// node announces and is assigned, a prefix it announces, an address cap.table
// assigns it alone, a prefix held after a retraction, and a learned default
// from a source prefix
func ownAndLearned() []Route {
	return []Route{
		{Destination: netip.MustParsePrefix("203.0.113.10/32"), Originated: true, Assigned: true},
		{Destination: netip.MustParsePrefix("2001:db8::/48"), Originated: true},
		{Destination: netip.MustParsePrefix("2001:db8::5/128"), Assigned: true},
		{Destination: netip.MustParsePrefix("2001:db8:1::/48"), Metric: 65535, Candidates: 1},
		{Destination: netip.MustParsePrefix("::/0"), From: netip.MustParsePrefix("2001:db8::/32"), Via: "example/exit@0",
			Metric: 212, RouterID: "0a1b2c3d4e5f6071", Seqno: 42, Candidates: 2},
	}
}

// Every row this node owns names this node as Via, whether it is
// announced, assigned or both, and the wire form says which.
func TestRoutesRenderAsTheGoldenFiles(t *testing.T) {
	routes := ownAndLearned()
	var out strings.Builder
	RenderRoutes(&out, routes)
	golden(t, "routes.txt", []byte(out.String()))
	goldenJSON(t, "routes.json", routes)
}

// whois answers an address cap.table assigns with its host route as this
// node's, then the prefixes it would fall back to, and names one this node
// announces as well as originated.
func TestWhoisNamesAnAssignedAddressThisNodes(t *testing.T) {
	var out strings.Builder
	for i, address := range []netip.Addr{netip.MustParseAddr("2001:db8::5"), netip.MustParseAddr("203.0.113.10")} {
		if i > 0 {
			out.WriteString("\n")
		}
		RenderWhois(&out, address, Covering(ownAndLearned(), address))
	}
	golden(t, "whois-assigned.txt", []byte(out.String()))
}

// The role line says in words what decides what a node is on a fleet, rather
// than as booleans a reader reassembles, and initiator only of a node with a
// peer to dial.
func TestStatusSaysTheRoleInWords(t *testing.T) {
	var out strings.Builder
	RenderStatus(&out, Status{Node: "example/laptop", Initiator: true, Responder: false, FullMesh: true, NoTransit: true})
	for _, want := range []string{"example/laptop", "initiator", "full mesh", "no transit", "off, 0 installed, 0 skipped, 0 refused while down, 0 writes owed"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("status printed as %q, want it to carry %q", out.String(), want)
		}
	}
	if strings.Contains(out.String(), "responder") {
		t.Error("a node with responder off is reported as one")
	}
	for _, test := range []struct {
		status Status
		want   string
	}{{Status{Responder: true}, "responder, transit"}, {Status{FullMesh: true}, "full mesh, transit"}} {
		if got := role(test.status); got != test.want {
			t.Errorf("a node with no peer to dial has the role %q, want %s", got, test.want)
		}
	}
}

// a family whose forwarding setting the node could not read is unknown, in the line and as null in --json, rather than off
func TestStatusSaysForwardingItCouldNotReadIsUnknown(t *testing.T) {
	status := Status{ForwardsIPv6: new(false)}
	var out strings.Builder
	RenderStatus(&out, status)
	if !strings.Contains(out.String(), "IPv4 unknown IPv6 off") {
		t.Errorf("status printed as %q, want the forwarding line to read IPv4 unknown IPv6 off", out.String())
	}
	body, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"forwards_ipv4":null,"forwards_ipv6":false`) {
		t.Errorf("status marshaled as %s, want forwards_ipv4 null and forwards_ipv6 false", body)
	}
}

// the segment line always names forwarded, delivered and dropped
// and names answered, egressed, refused, not ready and the packets of an unused ECN combination only while each is above 0
func TestStatusSegmentLineRendersAsTheGoldenFile(t *testing.T) {
	status := downStatus()
	status.Down = nil
	status.Kernel.Disabled = false
	status.Segments = []string{"3fff:b:0:106::1 End.DT46", "3fff:b:0:106::2 End"}
	var out strings.Builder
	for _, counters := range []SegmentCounters{
		{Forwarded: 7, Delivered: 5, Dropped: 4},
		{Forwarded: 7, Delivered: 5, Dropped: 4, Answered: 1, Egressed: 33, Refused: 2, NotReady: 3, ECNUnused: 6},
	} {
		status.SegmentCounters = counters
		RenderStatus(&out, status)
		out.WriteString("\n")
	}
	golden(t, "status-segments.txt", []byte(out.String()))
}

// the transit line always names forwarded, delivered and dropped, the last summing the reasons
// and names each reason, answered, unanswered and unsent only while each is above 0, and --json carries every count under transit
// the other status goldens hold the line in its place
func TestStatusTransitLineRendersAsTheGoldenFile(t *testing.T) {
	every := TransitCounters{Forwarded: 1200, Delivered: 340, Expired: 1, NoRoute: 2, Held: 3, Refused: 4, Invalid: 5, Martian: 6, SourceRoute: 7, UnroutedSource: 12, NotReady: 13, TooBig: 8, SessionMulticast: 21, Multicast: 9, Forged: 14, RoutingHeader: 15, SID: 16, UnownedSource: 17, Nested: 18, Looped: 19, Answered: 10, Unanswered: 11, Unsent: 20}
	for _, c := range []struct {
		counters TransitCounters
		want     string
	}{
		{TransitCounters{}, "0 forwarded, 0 delivered, 0 dropped"},
		{TransitCounters{Forwarded: 1200, Delivered: 340, NoRoute: 2, Answered: 2}, "1200 forwarded, 340 delivered, 2 dropped (2 no route), 2 answered"},
		{every, "1200 forwarded, 340 delivered, 190 dropped (1 expired, 2 no route, 3 held, 4 refused, 5 invalid, 6 martian, 7 source route, 12 unrouted source, 13 not ready, 8 too big, 21 session multicast, 9 multicast, 14 forged, 15 routing header, 16 SID, 17 unowned source, 18 nested, 19 looped), 10 answered, 11 unanswered, 20 unsent"},
	} {
		if got := transitLine(c.counters); got != c.want {
			t.Errorf("the transit line of %+v reads %q, want %q", c.counters, got, c.want)
		}
	}
	goldenJSON(t, "status-transit.json", every)
}

// the ESP line always names in, the packets their sessions dropped and the datagrams refused
// and names those dropped because their session's receive queue was full or held all its receive buffers, the packets marked CE and those of an unused ECN combination only while each is above 0
// and --json carries every count under esp
func TestStatusESPLineRendersAsTheGoldenFile(t *testing.T) {
	status := downStatus()
	status.Down = nil
	status.Kernel.Disabled = false
	every := ESPCounters{InboundPackets: 41822931, InboundDropped: 3, InboundCE: 1207, InboundECNUnused: 2, ReceiveDropped: 5, ReceiveRefused: 14, Keepalives: 9}
	var out strings.Builder
	for _, counters := range []ESPCounters{
		{InboundPackets: 41822931, ReceiveRefused: 14},
		{InboundPackets: 41822931, ReceiveRefused: 14, InboundCE: 1207},
		{InboundPackets: 41822931, ReceiveRefused: 14, ReceiveDropped: 5},
		every,
	} {
		out.WriteString(espLine(counters) + "\n")
	}
	status.ESP = every
	out.WriteString("\n")
	RenderStatus(&out, status)
	golden(t, "status-esp.txt", []byte(out.String()))
	goldenJSON(t, "status-esp.json", every)
}

// the egress line names the families that are ready and the ones that are
// not, with the reason for one this node translates, names neither before the
// first pass, and says what the route lookups left out and why: a family held
// by a forward lookup that failed, its prefix withheld, one held by a reply
// lookup leaving by the uplink, and one family or both with no member to read
// from. It names the packets each family's limit refused where any were, against
// the limit, and the host's connection table against its maximum, as far as
// the pass read them.
// the flows a class of none left untranslated only where there are any
func TestStatusEgressLineRendersAsTheGoldenFile(t *testing.T) {
	var out strings.Builder
	for _, ready := range [][]string{nil, {"ipv6"}, {"ipv4", "ipv6"}} {
		out.WriteString(egressLine(EgressStatus{Enabled: true, Where: "nftables ip ranet3, ip6 ranet3", Ready: ready}) + "\n")
	}
	out.WriteString(egressLine(EgressStatus{Enabled: true, Where: "nftables ip ranet3, ip6 ranet3",
		Unready: "the host does not forward ipv4 or ipv6"}) + "\n")
	out.WriteString(egressLine(EgressStatus{Enabled: true, Where: "nftables ip ranet3", Installed: 1}) + "\n")
	advertise := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("::/0")}
	for _, judged := range []EgressStatus{
		{
			Advertise: advertise, Ready: []string{"ipv6"}, Announced: advertise[1:],
			Unready: "the lookup of 198.51.100.128 for 198.51.100.0/24 from 192.0.2.1 arriving on ranet3 failed: no route to host, with net.ipv4.conf.ranet3.forwarding at 0",
		},
		{
			Advertise: advertise, Ready: []string{"ipv4"}, Announced: advertise[:1],
			Unready: "the reply lookup of 3fff:20::1 for ::/0 from 8000:: arriving on eth0 leaves by eth0 rather than ranet3",
		},
		{
			Advertise: advertise, Ready: []string{"ipv4", "ipv6"}, Announced: advertise,
			Skipped: "lookup skipped, the mesh routes no other node's ipv6 prefix inside overlay",
		},
		{
			Advertise: advertise, Ready: []string{"ipv4", "ipv6"}, Announced: advertise,
			Skipped: "lookup skipped, the mesh routes no other node's ipv4 or ipv6 prefix inside overlay",
		},
	} {
		judged.Enabled, judged.Where, judged.Installed = true, "nftables ip ranet3, ip6 ranet3", 2
		out.WriteString(egressLine(judged) + "\n")
	}
	count, most := uint64(9000), uint64(262144)
	for _, limited := range []EgressStatus{
		{FlowsPerSource: 4096, ConntrackCount: &count, ConntrackMax: &most},
		{FlowsPerSource: 4096, Refused: EgressPackets{IPv4: 12}, ConntrackCount: &count, ConntrackMax: &most},
		{FlowsPerSource: 4096, Refused: EgressPackets{IPv4: 12, IPv6: 3}, Dropped: EgressPackets{IPv6: 2}, ConntrackCount: &count},
		{FlowsPerSource: 4096, Refused: EgressPackets{IPv6: 3}},
		{FlowsPerSource: 4096, Dropped: EgressPackets{IPv4: 5, IPv6: 2}},
	} {
		limited.Enabled, limited.Where, limited.Installed, limited.Flows = true, "nftables ip ranet3, ip6 ranet3", 20, 4100
		out.WriteString(egressLine(limited) + "\n")
	}
	out.WriteString(egressLine(EgressStatus{Enabled: true, Where: "nftables ip ranet3, ip6 ranet3", Installed: 64, Untranslated: 3108371}) + "\n")
	golden(t, "status-egress.txt", []byte(out.String()))
}

// userspaceFixture is an exit carrying its flows itself, its budget from
// from, with flows in both families, refusals and drops, and two sources
func userspaceFixture(from string) EgressStatus {
	budget := int64(16 << 20)
	if from == EgressBudgetHost {
		budget = 4 << 30
	}
	return EgressStatus{
		Enabled: true, Ready: []string{"ipv4", "ipv6"}, FlowsPerSource: 4096,
		Refused: EgressPackets{IPv4: 2},
		Userspace: &EgressUserspace{
			Counted: 24,
			TCP:     EgressFlows{IPv4: 11, IPv6: 3}, UDP: EgressFlows{IPv4: 4, IPv6: 2}, Echo: EgressFlows{IPv6: 1},
			Dialing: 3, TimeWait: 210, Buffered: 3250586,
			Limits: EgressLimits{
				Budget: budget, From: from, Flows: 10240, Connections: 985, Dials: 985, TimeWait: 985,
				Window: 1 << 20, Lanes: 4 << 20, Link: 4 << 20,
			},
			Refused: map[string]uint64{"share": 2, "descriptors": 1},
			Dropped: map[string]uint64{"lane full": 7, "udp checksum": 1},
			Reused:  5, Closed: 1,
			Sources: []EgressSourceFlows{{Source: netip.MustParseAddr("192.0.2.65"), Flows: 18}, {Source: netip.MustParseAddr("3fff::41"), Flows: 6}},
		},
	}
}

// the userspace exit's egress line names it with its flows in place of the
// rules, and the two lines under it give its flows against its limits and its
// buffers against its budget with where the budget came from, for each source
func TestStatusEgressUserspaceRendersAsTheGoldenFile(t *testing.T) {
	var out strings.Builder
	for _, from := range []string{EgressBudgetGoLimit, EgressBudgetHost} {
		e := userspaceFixture(from)
		pairs(&out, [][]string{{"Egress", egressLine(e)}, {"Flows", userspaceFlowsLine(*e.Userspace)}, {"Buffers", userspaceBuffersLine(*e.Userspace)}})
	}
	golden(t, "status-egress-userspace.txt", []byte(out.String()))
}

// hostPortsFixture is the userspace fixture of an exit that bounds the host
// ports its TCP connections pin: 16 TCP connections open, 2 of them closing,
// 37 held slots, the 2 closing ones' among them, 61 flows counted, 54 of 5120
// host ports taken, and its refusals past them and past a share of held
// slots. Its two sources hold the 61 flows, the IPv4 one the held slots, the
// dials and the IPv4 flows, the IPv6 one the IPv6 flows.
func hostPortsFixture(from string) EgressStatus {
	e := userspaceFixture(from)
	u := *e.Userspace
	u.Counted = 61
	u.TCP = EgressFlows{IPv4: 13, IPv6: 3}
	u.Host = &EgressHost{Held: 37, Ports: 54, Bound: 5120, Shared: 2}
	u.Refused = map[string]uint64{"share": 2, "share held": 3, "host ports": 9}
	u.Sources = []EgressSourceFlows{{Source: netip.MustParseAddr("192.0.2.65"), Flows: 55, Held: 37}, {Source: netip.MustParseAddr("3fff::41"), Flows: 6}}
	e.Userspace = &u
	return e
}

// where the exit bounds the host ports, the flows line goes on with the held
// slots and the host ports taken against the bound
func TestStatusEgressHostPortsRendersAsTheGoldenFile(t *testing.T) {
	var out strings.Builder
	e := hostPortsFixture(EgressBudgetHost)
	pairs(&out, [][]string{{"Egress", egressLine(e)}, {"Flows", userspaceFlowsLine(*e.Userspace)}, {"Buffers", userspaceBuffersLine(*e.Userspace)}})
	golden(t, "status-egress-userspace-host-ports.txt", []byte(out.String()))
}

// the flows line opens with the flows the exit counts as the status gives
// them, whatever its parts add up to, names the held slots a closing
// connection shares its flow with where there are any, and lists the parts as
// the status gives them
func TestUserspaceFlowsLineOpensWithTheFlowsCounted(t *testing.T) {
	base := EgressUserspace{
		TCP: EgressFlows{IPv4: 2, IPv6: 1}, UDP: EgressFlows{IPv4: 1}, Dialing: 1, TimeWait: 4,
		Limits: EgressLimits{Flows: 10, Connections: 5},
	}
	for _, test := range []struct {
		name    string
		counted int
		host    *EgressHost
		want    string
	}{
		{"no host part", 5, nil, "5 of 10 allowed: 4 open and 1 dialing, 4 TCP of 5 allowed: 3 open and 1 dialing, 1 UDP, 0 echo, 4 in TIME_WAIT outside both"},
		{"holds sharing nothing", 7, &EgressHost{Held: 2, Ports: 6, Bound: 8}, "7 of 10 allowed: 4 open, 1 dialing and 2 held slots, 4 TCP of 5 allowed: 3 open and 1 dialing, 1 UDP, 0 echo, 4 in TIME_WAIT outside both, 6 host ports of 8"},
		{"one closing connection sharing", 6, &EgressHost{Held: 2, Ports: 5, Bound: 8, Shared: 1}, "6 of 10 allowed: 4 open, 1 dialing and 2 held slots, 1 of them also open while closing and counted once, 4 TCP of 5 allowed: 3 open and 1 dialing, 1 UDP, 0 echo, 4 in TIME_WAIT outside both, 5 host ports of 8"},
		{"two closing connections sharing", 5, &EgressHost{Held: 2, Ports: 4, Bound: 8, Shared: 2}, "5 of 10 allowed: 4 open, 1 dialing and 2 held slots, 2 of them also open while closing and counted once, 4 TCP of 5 allowed: 3 open and 1 dialing, 1 UDP, 0 echo, 4 in TIME_WAIT outside both, 4 host ports of 8"},
		{"parts read as a flow moved", 6, &EgressHost{Held: 2, Ports: 6, Bound: 8}, "6 of 10 allowed: 4 open, 1 dialing and 2 held slots, 4 TCP of 5 allowed: 3 open and 1 dialing, 1 UDP, 0 echo, 4 in TIME_WAIT outside both, 6 host ports of 8"},
	} {
		t.Run(test.name, func(t *testing.T) {
			u := base
			u.Counted, u.Host = test.counted, test.host
			if got := userspaceFlowsLine(u); got != test.want {
				t.Errorf("the flows line reads\n%s\nwant\n%s", got, test.want)
			}
		})
	}
}

// the flows and buffers rows sit right under the egress row, above the
// antispoof row, and appear for no exit that installs rules
func TestStatusPlacesTheUserspaceRowsUnderEgress(t *testing.T) {
	status := downStatus()
	status.Down = nil
	status.Kernel.Disabled = false
	status.Border = &BorderStatus{Where: "nftables table inet ranet3 chain entry", Ready: true}
	for _, test := range []struct {
		egress EgressStatus
		want   []string
	}{
		{userspaceFixture(EgressBudgetGoLimit), []string{"Egress", "Flows", "Buffers", "Antispoof"}},
		{EgressStatus{Enabled: true, Where: "nftables ip ranet3", Installed: 1}, []string{"Egress", "Antispoof"}},
	} {
		status.Egress = test.egress
		var out strings.Builder
		RenderStatus(&out, status)
		var names []string
		for line := range strings.Lines(out.String()) {
			if name, _, _ := strings.Cut(line, " "); slices.Contains([]string{"Egress", "Flows", "Buffers", "Antispoof"}, name) {
				names = append(names, name)
			}
		}
		if !slices.Equal(names, test.want) {
			t.Errorf("the status rows read %v, want %v", names, test.want)
		}
	}
}

func TestStatusBoundsNeighborNotesWithoutTruncatingJSON(t *testing.T) {
	paths := []string{
		"example/alpha:0@0", "example/bravo:0@0", "example/charlie:0@0",
		"example/delta:0@0", "example/echo:0@0", "example/foxtrot:0@0", "example/golf:0@0",
	}
	status := Status{BabelNeighborsDown: paths}
	var out strings.Builder
	RenderStatus(&out, status)
	for _, path := range paths[:5] {
		if !strings.Contains(out.String(), "Sessions: Babel neighbor down for "+path+"\n") {
			t.Errorf("status lacks a note for %s", path)
		}
	}
	for _, path := range paths[5:] {
		if strings.Contains(out.String(), "Sessions: Babel neighbor down for "+path+"\n") {
			t.Errorf("status printed the omitted path %s", path)
		}
	}
	if !strings.Contains(out.String(), "Sessions: 2 more Babel neighbors down (see status --json)\n") {
		t.Errorf("status did not count the omitted paths: %q", out.String())
	}
	body, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	var fields struct {
		Down []string `json:"babel_neighbors_down"`
	}
	if err := json.Unmarshal(body, &fields); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(fields.Down, paths) {
		t.Errorf("JSON lost down paths: %v", fields.Down)
	}
}

// the antispoof row follows the egress row, naming where the filter is, what it
// accepts, what it carves and what its drops counted, the entry chain's drops
// alone on a node with no overlay, that it is not installed and why, on a
// platform running no filter, that the overlay it loaded is not enforced
// there, and for darwin's filter over pf, chain antispoof's drops with no
// entry chain's
func TestStatusBorderLineRendersAsTheGoldenFile(t *testing.T) {
	status := downStatus()
	status.Down = nil
	status.Kernel.Disabled = false
	status.Border = &BorderStatus{
		Where:  "nftables table inet ranet3 chains antispoof and entry",
		Inside: []string{"ranet3", "lo", "dummy0"},
		Overlay: []netip.Prefix{
			netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
			netip.MustParsePrefix("3fff:a::/36"), netip.MustParsePrefix("3fff:b::/48"),
		},
		Carved:    []BorderCarveOut{{Link: "eth0", Prefix: netip.MustParsePrefix("192.0.2.0/25")}},
		Ready:     true,
		PassAt:    time.Date(2026, 10, 19, 9, 14, 2, 0, time.UTC),
		Installed: 24,
		Dropped: BorderDrops{
			"overlay_source_ipv4": 3, "overlay_source_ipv6": 1, "carved_source_ipv4": 2, "carved_source_ipv6": 0,
			"mesh_entry_ipv4": 5, "mesh_entry_ipv6": 1, "mapped_source_ipv6": 4,
		},
	}
	var out strings.Builder
	RenderStatus(&out, status)
	goldenJSON(t, "status-border.json", status.Border)
	pf := BorderStatus{
		Where:     "pf anchor com.apple/ranet3",
		PF:        &BorderPF{Anchor: "com.apple/ranet3", Token: 9223372036854775809, PID: 4242, Listed: true, Called: true},
		Inside:    []string{"utun7", "lo0"},
		Overlay:   []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("3fff:10::/32")},
		Carved:    []BorderCarveOut{{Link: "en0", Prefix: netip.MustParsePrefix("192.0.2.128/25")}},
		Ready:     true,
		PassAt:    time.Date(2026, 11, 3, 23, 40, 5, 0, time.UTC),
		Installed: 10,
		Dropped:   BorderDrops{"overlay_source_ipv4": 2, "overlay_source_ipv6": 9, "carved_source_ipv4": 1, "carved_source_ipv6": 0},
	}
	goldenJSON(t, "status-border-pf.json", pf)
	out.WriteString("\n")
	where := "nftables table inet ranet3 chains antispoof and entry"
	for _, border := range []BorderStatus{
		{Where: "nftables table inet ranet3 chain entry", Inside: []string{"ranet3", "lo"}, Ready: true, Dropped: BorderDrops{"mesh_entry_ipv6": 7}},
		{Where: where, Unready: "another writer changed its table"},
		{Where: where, Unready: "the readback differs", Err: "egress: list the rules of nftables table inet ranet3 chain antispoof: operation not permitted"},
		{UnenforcedOn: "android", Overlay: []netip.Prefix{netip.MustParsePrefix("3fff:a::/36")}},
		{UnenforcedOn: "android", Overlay: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("3fff:a::/36")}},
		pf,
		{Where: "pf anchor com.apple/ranet3", Overlay: pf.Overlay, PF: &BorderPF{Anchor: "com.apple/ranet3", Token: 9223372036854775809, PID: 4242, Listed: true},
			Unready: `pf's main ruleset holds no anchor "com.apple/*", so pf evaluates no rule of com.apple/ranet3: pfctl -f /etc/pf.conf loads the stock ruleset again, and a ruleset loaded in its place needs that line`},
	} {
		out.WriteString(borderLine(border) + "\n")
	}
	golden(t, "status-border.txt", []byte(out.String()))
}

// Go's own form below an hour, the hour compared after rounding to the
// second, and from an hour the nonzero days, hours and minutes, rounded to
// the minute with a half rounded up. A negative duration prints a dash
func TestShortDurationRoundsToWhatIsReadable(t *testing.T) {
	const days = 24 * time.Hour
	for _, test := range []struct {
		in   time.Duration
		want string
	}{
		{-time.Second, "-"},
		{0, "0s"},
		{27234 * time.Microsecond, "27.2ms"},
		{9*time.Second + 470*time.Millisecond, "9.5s"},
		{time.Minute + 30*time.Second + 400*time.Millisecond, "1m30s"},
		{59*time.Minute + 59*time.Second + 400*time.Millisecond, "59m59s"},
		{59*time.Minute + 59*time.Second + 500*time.Millisecond, "1h"},
		{time.Hour, "1h"},
		{time.Hour + 29*time.Second + 900*time.Millisecond, "1h"},
		{time.Hour + 30*time.Second, "1h1m"},
		{time.Hour + 3*time.Minute + 576*time.Millisecond, "1h3m"},
		{23*time.Hour + 59*time.Minute + 30*time.Second, "1d"},
		{days, "1d"},
		{days + 30*time.Second, "1d1m"},
		{25*time.Hour + 11*time.Minute, "1d1h11m"},
		{26 * time.Hour, "1d2h"},
		{41*days + 23*time.Hour + 59*time.Minute + 45*time.Second, "42d"},
		{42*days + 6*time.Hour, "42d6h"},
		{400 * days, "400d"},
		{1<<63 - 1, "106751d23h47m"},
	} {
		if got := shortDuration(test.in); got != test.want {
			t.Errorf("shortDuration(%s) = %s, want %s", test.in, got, test.want)
		}
	}
}

// The kernel line names each overlay prefix another program's rule takes and
// each send the underlay's mark is answered through the tun for, by its
// endpoint and the source and interface it carries, each by the answer that
// took it, ahead of the pass's error.
func TestKernelLineNamesWhatAnotherProgramsRuleTakes(t *testing.T) {
	status := KernelStatus{
		Enabled: true, Where: "table 200 protocol 155", Table: 200, Protocol: 155, Installed: 6,
		Taken: []KernelTaken{
			{Family: "ipv4", Prefix: "192.0.2.0/24", Address: "192.0.2.2", Answer: "table 51820 dev wg0"},
			{Family: "ipv6", Prefix: "3fff::/20", Address: "3fff::2", Answer: "a refusal (permission denied)"},
			{Family: "ipv4", Endpoint: "198.51.100.77", Answer: "table 200 dev ranet0"},
			{Family: "ipv4", Endpoint: "203.0.113.70", Answer: "table 200 dev ranet0"},
			{Family: "ipv4", Endpoint: "203.0.113.71", Source: "198.51.100.10", Answer: "table 300 dev ranet0"},
			{Family: "ipv6", Endpoint: "2001:db8:400::7", Source: "2001:db8:a::10", Interface: "eth0", Answer: "table 300 dev ranet0"},
		},
		Err: "add rule priority 5110: file exists",
	}
	golden(t, "kernel-taken.txt", []byte(kernelLine(status)+"\n"))
	goldenJSON(t, "kernel-taken.json", status)
	if line := kernelDetailLine(KernelStatus{Enabled: true, Where: "table 200 protocol 155"}); strings.Contains(line, "taken") {
		t.Errorf("the kernel line reads %q with nothing taken, want no taken clause", line)
	}
}

// The kernel line names the families whose default went in as the zero-free
// cover, since `ranet3 routes` shows the /0 and the kernel holds other routes
// in its place.
func TestKernelLineNamesTheCoveredFamilies(t *testing.T) {
	status := KernelStatus{Enabled: true, Where: "interface utun6", Installed: 16, Cover: []string{"ipv4", "ipv6"}}
	golden(t, "kernel-cover.txt", []byte(kernelLine(status)+"\n"))
	goldenJSON(t, "kernel-cover.json", status)
	if line := kernelDetailLine(KernelStatus{Enabled: true, Where: "interface utun6"}); strings.Contains(line, "cover") {
		t.Errorf("the kernel line reads %q with nothing covered, want no cover clause", line)
	}
}

// The kernel line counts the overlay prefixes refused while the node is down
// where there are any, says nothing of them where there are none, and says the
// count is not known where the last pass could not list the rules
func TestKernelLineCountsTheOverlayPrefixesRefusedWhileDown(t *testing.T) {
	if line := kernelDetailLine(KernelStatus{Enabled: true, Where: "table 200 protocol 155", HeldUnknown: true}); !strings.Contains(line, ", refused while down not known") {
		t.Errorf("with the count not known the kernel line reads %q, want it to say so", line)
	}
	for held, want := range map[int]string{1: ", 1 refused while down", 2: ", 2 refused while down"} {
		if line := kernelDetailLine(KernelStatus{Enabled: true, Where: "table 200 protocol 155", Held: held}); !strings.Contains(line, want) {
			t.Errorf("with %d prefixes refused the kernel line reads %q, want it to hold %q", held, line, want)
		}
	}
	if line := kernelDetailLine(KernelStatus{Enabled: true, Where: "table 200 protocol 155"}); strings.Contains(line, "refused") {
		t.Errorf("with no prefix refused the kernel line reads %q, want no clause of refusals", line)
	}
}

// A node that runs with a delete owed reads neither as refusing while down nor as clean: the kernel line counts the writes owed,
// and leaves each to --json and the warning
func TestKernelLineCountsTheWritesOwed(t *testing.T) {
	owed := []string{"delete the pair of 192.0.2.0/25 (32765, 32764)", "delete the refusal of 3fff::/21 (32765)"}
	line := kernelDetailLine(KernelStatus{Enabled: true, Where: "table 200 protocol 155", Owed: owed})
	if want := ", 2 writes owed"; !strings.Contains(line, want) || strings.Contains(line, "refused while down") || strings.Contains(line, "32765") {
		t.Errorf("with writes owed the kernel line reads %q, want it to hold %q and neither a refusal while down nor a write's text", line, want)
	}
}

// The kernel line counts the pieces the last pass put in place of the holds it
// cut and the holds it left whole past the budget, which it gives, beside the
// routes it installed and skipped, and says nothing of either where it has
// none, as on Linux
func TestKernelLineCountsTheCutHolds(t *testing.T) {
	status := KernelStatus{Enabled: true, Where: "interface utun6", Installed: 40, Skipped: 1, HoldPieces: 31, HoldsWhole: 2, HoldPieceBudget: 4096}
	golden(t, "kernel-holds.txt", []byte(kernelLine(status)+"\n"))
	goldenJSON(t, "kernel-holds.json", status)
	if line := kernelDetailLine(KernelStatus{Enabled: true, Where: "table 200 protocol 155"}); strings.Contains(line, "hold") {
		t.Errorf("the kernel line reads %q with no hold cut, want no clause of holds", line)
	}
}

// The kernel line names exit mode with the links it forwards, each link a
// forward entry matched and the mode leaves out with its reason, and each
// family the tun carries no overlay address of, and says nothing of the mode
// in mode off.
func TestKernelLineNamesTheExitModeAndWhatItSkips(t *testing.T) {
	status := KernelStatus{
		Enabled: true, Where: "table 200 protocol 155", Table: 200, Protocol: 155, Installed: 4,
		Exit: &KernelExit{
			Forwarded: []string{"br-1", "docker0"},
			Skipped: []KernelSkip{
				{Entry: "e*", Link: "eth0", Reason: "the link the IPv4 default leaves by"},
				{Entry: "ranet*", Link: "ranet0", Reason: "the mesh's own tun"},
			},
			Unaddressed: []string{"ipv6"},
		},
	}
	golden(t, "kernel-exit.txt", []byte(kernelLine(status)+"\n"))
	goldenJSON(t, "kernel-exit.json", status)
	if line := kernelDetailLine(KernelStatus{Enabled: true, Where: "table 200 protocol 155"}); strings.Contains(line, "exit") {
		t.Errorf("the kernel line reads %q in mode off, want no exit clause", line)
	}
}

// On darwin under cap.exit the kernel line names the family whose default went
// in as the zero-free cover and the family the mode leaves out, in one text
// with Linux's
func TestKernelLineOnDarwinNamesTheCoverAndTheFamilyLeftOut(t *testing.T) {
	status := KernelStatus{
		Enabled: true, Where: "interface utun6", Installed: 9, Cover: []string{"ipv4"},
		Exit: &KernelExit{Unaddressed: []string{"ipv6"}},
	}
	golden(t, "kernel-exit-darwin.txt", []byte(kernelLine(status)+"\n"))
}

// The kernel line names fallback = "none"'s state and what its drop counted in
// each state, or that no read has found the drops yet, with each network the
// LAN leaves out, each endpoint name that does not resolve and each DNS server
// beyond the LAN, and says nothing of the switch under "uplink". macOS's
// switch counts nothing, and its line names no drops.
func TestKernelLineNamesTheSwitchsState(t *testing.T) {
	exit := func(fallback *KernelFallback) KernelStatus {
		return KernelStatus{Enabled: true, Where: "table 200 protocol 155", Table: 200, Protocol: 155, Installed: 4, Exit: &KernelExit{Fallback: fallback}}
	}
	var lines strings.Builder
	for _, fallback := range []*KernelFallback{
		{State: "passing", Dropped: &FallbackDrops{}},
		{State: "holding", Dropped: &FallbackDrops{Packets: 12, Bytes: 720},
			Captured:   []string{"198.0.0.0/7"},
			Public:     []string{"203.0.113.0/24", "2001:db8:a::/64"},
			Unresolved: []string{"gateway.example.org"},
			Resolvers:  []KernelResolver{{Link: "eth0", Address: "203.0.113.53"}}},
		{State: "not holding", Reason: "its set lan4 holds { }, where { 198.51.100.0/25 } was written", Dropped: &FallbackDrops{Packets: 3, Bytes: 180}},
		{State: "not holding", Reason: "netlink: dump interrupted"},
		{State: "holding", Uncounted: true},
		{State: "not holding", Reason: "another program's route 2000::/3 on utun5 holds a key of the switch's", Uncounted: true},
	} {
		lines.WriteString(kernelLine(exit(fallback)) + "\n")
	}
	golden(t, "kernel-fallback.txt", []byte(lines.String()))
	goldenJSON(t, "kernel-fallback.json", exit(&KernelFallback{State: "holding", Dropped: &FallbackDrops{Packets: 12, Bytes: 720},
		Captured: []string{"198.0.0.0/7"}, Public: []string{"203.0.113.0/24", "2001:db8:a::/64"}, Unresolved: []string{"gateway.example.org"}, Resolvers: []KernelResolver{{Link: "eth0", Address: "203.0.113.53"}}}))
	if line := kernelDetailLine(exit(nil)); strings.Contains(line, "fallback") {
		t.Errorf("the kernel line reads %q under fallback uplink, want no switch clause", line)
	}
}

// The kernel line names cap.exit via's path with its outer source, whether it
// is up or down at a SID with the table's answer, the families whose steered
// default is installed and the path's own steered and unrouted counts, and says
// nothing of a path outside mode 3
func TestKernelLineNamesTheExitPath(t *testing.T) {
	via := []string{"3fff:b:0:206::1", "3fff:b:0:306::3"}
	for name, path := range map[string]*KernelExitPath{
		"kernel-path-up":   {Via: via, Source: "3fff::2", State: "up", Installed: []string{"ipv4", "ipv6"}, Steered: 4210, Unrouted: 3},
		"kernel-path-down": {Via: via, Source: "3fff::2", State: "down", Down: "3fff:b:0:306::3", Verdict: "no route", Steered: 4210, Unrouted: 17},
	} {
		status := KernelStatus{Enabled: true, Where: "table 200 protocol 155", Table: 200, Protocol: 155, Installed: 6, ExitPath: path}
		golden(t, name+".txt", []byte(kernelLine(status)+"\n"))
		goldenJSON(t, name+".json", status)
	}
	if line := kernelDetailLine(KernelStatus{Enabled: true, Where: "table 200 protocol 155"}); strings.Contains(line, "path") {
		t.Errorf("the kernel line reads %q outside mode 3, want no path clause", line)
	}
}

func TestKernelSummaryAndLongDetails(t *testing.T) {
	k := KernelStatus{Enabled: true, Where: "table 200 protocol 155", Table: 200, Protocol: 155,
		PassAt: time.Now().Add(-time.Second), Installed: 14, Skipped: 1, Held: 2,
		Owed: []string{"install 3fff::/20"}, ExitPath: &KernelExitPath{
			Via: []string{"3fff:b:0:206::1"}, Source: "3fff::2", State: "up",
			Steered: 8, Unrouted: 3,
		}}
	var summary, detail strings.Builder
	RenderStatus(&summary, Status{Kernel: k})
	RenderStatusLong(&detail, Status{Kernel: k})
	if !strings.Contains(summary.String(), "not ready, 14 installed, 1 skipped, 2 refused while down, 1 writes owed") ||
		strings.Contains(summary.String(), "steered") || strings.Contains(summary.String(), "table 200") {
		t.Fatalf("summary has missing counts or leaked detail: %s", summary.String())
	}
	for _, want := range []string{"table 200 protocol 155", "last pass 1 second ago", "exit path via", "8 steered, 3 unrouted"} {
		if !strings.Contains(detail.String(), want) {
			t.Errorf("long status omitted %q: %s", want, detail.String())
		}
	}
}

func TestStatusLongKeepsKernelDiagnosticsOffTheShortRow(t *testing.T) {
	for name, test := range map[string]struct {
		kernel KernelStatus
		want   []string
	}{
		"taken": {
			kernel: KernelStatus{Taken: []KernelTaken{
				{Family: "ipv4", Prefix: "192.0.2.0/24", Answer: "table 51820 dev wg0"},
				{Family: "ipv6", Endpoint: "2001:db8::7", Source: "2001:db8::10", Interface: "eth0", Answer: "table 300 dev ranet0"},
			}},
			want: []string{"overlay 192.0.2.0/24 taken by table 51820 dev wg0",
				"the underlay's mark taken by table 300 dev ranet0 toward 2001:db8::7 from 2001:db8::10 dev eth0"},
		},
		"darwin cover and holds": {
			kernel: KernelStatus{Where: "interface utun6", Cover: []string{"ipv4", "ipv6"},
				HoldPieces: 31, HoldsWhole: 2, HoldPieceBudget: 4096,
				Exit: &KernelExit{Unaddressed: []string{"ipv6"}}},
			want: []string{"31 pieces of cut holds", "2 holds left whole past the budget of 4096 pieces",
				"zero-free cover for ipv4 and ipv6", "no IPv6 overlay address on the tun"},
		},
		"fallback and skipped": {
			kernel: KernelStatus{Where: "table 200 protocol 155", Skipped: 2, Owed: []string{"install 3fff::/20"},
				Exit: &KernelExit{Skipped: []KernelSkip{{Entry: "e*", Link: "eth0", Reason: "default link"}},
					Fallback: &KernelFallback{State: "not holding", Reason: "netlink: dump interrupted"}}},
			want: []string{"1 write owed", "forward e* skips eth0, default link", "fallback none not holding", "netlink: dump interrupted"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			test.kernel.Enabled = true
			test.kernel.PassAt = time.Now().Add(-time.Second)
			var short, long strings.Builder
			RenderStatus(&short, Status{Kernel: test.kernel})
			RenderStatusLong(&long, Status{Kernel: test.kernel})
			for _, want := range test.want {
				if strings.Contains(short.String(), want) || !strings.Contains(long.String(), want) {
					t.Errorf("diagnostic %q in short or absent from long:\nshort %s\nlong %s", want, short.String(), long.String())
				}
			}
			if name == "fallback and skipped" && !strings.Contains(long.String(), "2 skipped") {
				t.Errorf("long status omitted skipped count: %s", long.String())
			}
		})
	}
}

func TestSourcedLongFailureDoesNotPresentCachedRulesAsCurrent(t *testing.T) {
	for _, rules := range []int{0, 27} {
		status := Status{Kernel: KernelStatus{Enabled: true, Sourced: &KernelSourced{
			State: "failing", Rules: rules, Error: "readback interrupted",
			Answers: []KernelSourcedAnswer{{To: "2001:db8:1::/96", Kind: "unknown"}},
		}}}
		var out strings.Builder
		RenderStatusLong(&out, status)
		if !strings.Contains(out.String(), "R unknown") || !strings.Contains(out.String(), "readback interrupted") ||
			strings.Contains(out.String(), fmt.Sprintf("R %d,", rules)) {
			t.Errorf("failed readback reported cached R as current: %s", out.String())
		}
		body, err := json.Marshal(status)
		if err != nil || !strings.Contains(string(body), fmt.Sprintf(`"rules":%d`, rules)) {
			t.Errorf("status lost cached numeric rules: %s %v", body, err)
		}
	}
}

func TestSourcedLongShowsForwardRefusalApartFromAnswers(t *testing.T) {
	for _, c := range []struct {
		filter KernelSourcedFilter
		want   []string
	}{
		{KernelSourcedFilter{State: "held", Lines: 7, Refused: 3}, []string{"Sourced: forward refusal held, 7 lines, 3 packets refused"}},
		{KernelSourcedFilter{State: "unknown", Error: "read sourced chains: input/output error"},
			[]string{"Sourced: forward refusal unknown, 0 lines, 0 packets refused", "Sourced: forward refusal read sourced chains: input/output error"}},
	} {
		filter := c.filter
		status := Status{Kernel: KernelStatus{Enabled: true, Sourced: &KernelSourced{State: "active", Filter: &filter,
			Answers: []KernelSourcedAnswer{{To: "2001:db8:1::/96", Kind: "refused", Protection: true}}}}}
		var short, long strings.Builder
		RenderStatus(&short, status)
		RenderStatusLong(&long, status)
		for _, want := range c.want {
			if strings.Contains(short.String(), want) || !strings.Contains(long.String(), want) {
				t.Errorf("forward refusal line %q in the summary or absent from long:\nshort %s\nlong %s", want, short.String(), long.String())
			}
		}
		body, err := json.Marshal(status)
		if err != nil || !strings.Contains(string(body), fmt.Sprintf(`"filter":{"state":"%s"`, filter.State)) ||
			!strings.Contains(string(body), fmt.Sprintf(`"refused":%d`, filter.Refused)) {
			t.Errorf("status JSON lost the forward refusal: %s %v", body, err)
		}
	}
}

// The egress line leads with the prefixes being announced rather than with the
// ones configured. The two differ exactly when the capability is not working,
// since a prefix is announced only while its family is ready, and that
// difference is the reason to read the line at all.
func TestEgressLineNamesTheWithheldPrefixes(t *testing.T) {
	carried := netip.MustParsePrefix("198.51.100.0/24")
	withheld := netip.MustParsePrefix("2001:db8:1::/48")
	for name, test := range map[string]struct {
		status   EgressStatus
		want     string
		unwanted string
	}{
		"off": {
			status:   EgressStatus{},
			want:     "carries no traffic for others",
			unwanted: "announcing",
		},
		"everything announced": {
			status: EgressStatus{Enabled: true, Where: "a table", Installed: 2,
				Advertise: []netip.Prefix{carried}, Announced: []netip.Prefix{carried}},
			want:     "announcing 198.51.100.0/24",
			unwanted: "withholding",
		},
		"half withheld": {
			status: EgressStatus{Enabled: true, Where: "a table", Installed: 1,
				Advertise: []netip.Prefix{carried, withheld}, Announced: []netip.Prefix{carried}},
			want: "withholding 2001:db8:1::/48",
		},
		"sharing the hook": {
			status: EgressStatus{Enabled: true, Where: "a table",
				Conflicts: []string{"ip table nat chain POSTROUTING at priority 100"}},
			want: "sharing the hook with ip table nat chain POSTROUTING",
		},
	} {
		t.Run(name, func(t *testing.T) {
			line := egressLine(test.status)
			if !strings.Contains(line, test.want) {
				t.Errorf("the egress line reads %q, want it to carry %q", line, test.want)
			}
			if test.unwanted != "" && strings.Contains(line, test.unwanted) {
				t.Errorf("the egress line reads %q, want it not to mention %q", line, test.unwanted)
			}
		})
	}
}
