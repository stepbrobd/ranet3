// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// egressFixtures is one answer of the egress view for each golden file: an
// exit ready in IPv4 with each kind of counter, a rule not held and another
// writer's rule, and IPv6 not forwarded, a node with no exit, an exit whose
// reply lookup leaves by its uplink while its listing failed now, and an exit
// carrying its flows itself with its refusals, drops and sources, under the
// Go limit its node set to twice its budget beside the node's own heap, and
// under a given one its node's heap has outgrown, and the ready exit on a
// kernel that refused its connection label
func egressFixtures(passAt time.Time) map[string]EgressInfo {
	advertise := []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("2001:db8::/32")}
	status := EgressStatus{
		Enabled: true, Where: "nftables table inet ranet3 chains forward, forward6 and postrouting",
		Ready: []string{"ipv4"}, Unready: "forwarding is off for ipv6",
		Advertise: advertise, Announced: advertise[:1], FlowsPerSource: 1000,
		PassAt: passAt, Installed: 5, Flows: 12, Bytes: 960,
	}
	lookup := EgressLookup{
		Source: netip.MustParseAddr("192.0.2.65"), Destination: netip.MustParseAddr("203.0.113.128"), IIF: "ranet0", Reply: true, Answered: true,
		Route:    &EgressRoute{Type: "unicast", NextHops: []RouteNextHop{{Dev: "up0"}, {Dev: "up1", Dead: true, LinkDown: true}}},
		ReplyIIF: "up0", ReplyRoute: &EgressRoute{Type: "unicast", NextHops: []RouteNextHop{{Dev: "ranet0"}}},
	}
	ready := EgressInfo{
		Enabled: true, Status: status,
		Rules: []EgressRule{
			{Spec: "out via ranet0 ipv4 untracked dropped", Wanted: true, Held: true, Counter: "packets", Packets: 2, Bytes: 120},
			{Spec: "out via ranet0 ipv4 limit 1000", Wanted: true, Held: true, Counter: "packets", Packets: 0},
			{Spec: "out via ranet0 ipv4 timeouts udp", Wanted: true, Held: true},
			{Spec: "out via ranet0 ipv4 masquerade", Wanted: true, Held: true, Counter: "flows", Packets: 12, Bytes: 960},
			{Spec: "local via ranet0 ipv4 from 192.0.2.1/32 masquerade", Wanted: true, Counter: "flows"},
			{Spec: "", Held: true, Counter: "packets", Packets: 4, Bytes: 240},
		},
		Families: []EgressFamily{
			{Family: "ipv4", Ready: true, Forwarding: true, Lookups: []EgressLookup{lookup}},
			{Family: "ipv6", Why: "forwarding is off for ipv6"},
		},
		RPFilter: []RouteSetting{{Name: "net/ipv4/conf/all/rp_filter", Value: "0"}, {Name: "net/ipv4/conf/up0/rp_filter", Value: "2"}, {Name: "net/ipv4/conf/up1/rp_filter", Err: "unreadable"}},
	}
	unready := ready
	unreadyStatus := status
	unreadyStatus.Ready, unreadyStatus.Unready, unreadyStatus.Announced = nil, "the reply lookup of 192.0.2.65 for 203.0.113.0/24 from 203.0.113.128 arriving on up0 leaves by up0 rather than ranet0", nil
	unready.Status = unreadyStatus
	unready.Rules, unready.ReadErr = nil, "egress: read table ip ranet3: operation not permitted"
	failed := lookup
	failed.ReplyRoute = &EgressRoute{Type: "unicast", NextHops: []RouteNextHop{{Dev: "up0"}}}
	unready.Families = []EgressFamily{
		{Family: "ipv4", Why: unreadyStatus.Unready, Forwarding: true, Lookups: []EgressLookup{
			{Destination: netip.MustParseAddr("198.51.100.7"), Answered: true, Err: "kernel: look up the route to 198.51.100.7: network is unreachable"},
			failed,
		}},
		{Family: "ipv6", Why: "the route lookups answered 1 of 2", Unwritten: "its chains do not read back as written", Forwarding: true, Lookups: []EgressLookup{
			{Source: netip.MustParseAddr("3fff::41"), Destination: netip.MustParseAddr("2001:db8:8000::"), IIF: "ranet0", Reply: true},
		}},
	}
	userspace := userspaceFixture(EgressBudgetHost)
	userspace.PassAt = passAt
	const node = 59 << 20
	set := &EgressMemory{Limit: 2*userspace.Userspace.Limits.Budget + node, Node: node, Room: node}
	given := userspaceFixture(EgressBudgetGoLimit)
	given.PassAt = passAt
	outgrown := &EgressMemory{Limit: 64 << 20, Given: true, Node: 40 << 20, Room: 32 << 20}
	hostPorts := hostPortsFixture(EgressBudgetHost)
	hostPorts.PassAt = passAt
	// a range of one port bounds the host ports to none, under which the 17
	// connections open before it still count and no new one is admitted
	none := userspaceFixture(EgressBudgetHost)
	none.PassAt = passAt
	u := *none.Userspace
	u.Host = &EgressHost{Ports: 17}
	none.Userspace = &u
	unlabelled := ready
	unlabelled.Unlabelled = "the kernel refused a rule that sets or reads a connection label, so ranet3 down, and a shutdown that leaves the stopped rules, leave the replies of the flows the exit translates a way out by another link"
	return map[string]EgressInfo{
		"egress": ready, "egress-off": {}, "egress-unready": unready, "egress-unlabelled": unlabelled,
		"egress-userspace":              {Enabled: true, Status: userspace, Memory: set},
		"egress-userspace-given":        {Enabled: true, Status: given, Memory: outgrown},
		"egress-userspace-host-ports":   {Enabled: true, Status: hostPorts, Memory: set},
		"egress-userspace-host-ports-0": {Enabled: true, Status: none, Memory: set},
	}
}

func TestEgressRendersAsTheGoldenFiles(t *testing.T) {
	for name, info := range egressFixtures(time.Now().Add(-2 * time.Minute)) {
		var out strings.Builder
		RenderEgress(&out, info)
		golden(t, name+".txt", []byte(out.String()))
	}
	for _, name := range []string{"egress", "egress-unlabelled", "egress-userspace", "egress-userspace-given", "egress-userspace-host-ports", "egress-userspace-host-ports-0"} {
		goldenJSON(t, name+".json", egressFixtures(time.Date(2026, 10, 28, 19, 0, 0, 0, time.UTC))[name])
	}
}

// The userspace status of an exit that counts no flow carries its counted
// key at 0, as every other status carries it
func TestUserspaceStatusCarriesCountedAtNone(t *testing.T) {
	body, err := json.Marshal(EgressUserspace{})
	if err != nil {
		t.Fatal(err)
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(body, &keys); err != nil {
		t.Fatal(err)
	}
	if counted, ok := keys["counted"]; !ok || string(counted) != "0" {
		t.Errorf("an exit counting no flow writes %s, want counted at 0", body)
	}
}
