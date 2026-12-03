// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/schema"
)

// exit is a capability and the runtime it runs under.
type exit struct {
	cfg egress.Egress
	rt  Runtime
}

// nestedFroms is the prefixes a drawn chain of classes takes its Froms from,
// each inside the one before it, classFroms the prefixes the other classes
// take theirs from, nested in one another and beside one another in each
// family, and meshPool the addresses an exit's mesh addresses are drawn from,
// inside some of them and outside the rest, a link-local address of each family
// among them
var (
	nestedFroms = []schema.Prefix{
		schema.MustPrefix("198.51.100.0/24"), schema.MustPrefix("198.51.100.0/25"), schema.MustPrefix("198.51.100.0/26"),
		schema.MustPrefix("198.51.100.0/27"), schema.MustPrefix("198.51.100.7/32"),
	}
	classFroms = []schema.Prefix{
		schema.MustPrefix("0.0.0.0/0"), schema.MustPrefix("192.0.2.0/24"),
		schema.MustPrefix("::/0"), schema.MustPrefix("2001:db8::/32"), schema.MustPrefix("2001:db8:1::/48"), schema.MustPrefix("3fff::/20"),
	}
	meshPool = []netip.Addr{
		netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("198.51.100.200"), netip.MustParseAddr("169.254.0.1"),
		netip.MustParseAddr("3fff::1"), netip.MustParseAddr("2001:db8:1::1"), netip.MustParseAddr("2001:db8:2::1"), netip.MustParseAddr("fe80::1"),
	}
)

// exits draws an exit: a few prefixes of each family, a default among them,
// return on or off, a chain of classes nested 0 to 5 deep and other classes,
// each of any kind, a share of flows
// left out or named, mesh addresses of each family, one now and then written
// twice, and an egress segment or none. The empty advertise list and the
// egress segment are each drawn outright half the time.
func exits() hegel.Generator[exit] {
	pool := []schema.Prefix{
		schema.MustPrefix("0.0.0.0/0"), schema.MustPrefix("198.51.100.0/24"), schema.MustPrefix("192.0.2.5/32"),
		schema.MustPrefix("::/0"), schema.MustPrefix("2001:db8:1::/48"),
	}
	return hegel.Composite(func(tc hegel.TestCase) exit {
		var cfg egress.Egress
		if hegel.Draw(tc, hegel.Booleans()) {
			for _, prefix := range hegel.Draw(tc, hegel.Lists(hegel.SampledFrom(pool)).MaxSize(4)) {
				if !slices.Contains(cfg.Advertise, prefix) {
					cfg.Advertise = append(cfg.Advertise, prefix)
				}
			}
		}
		cfg.Return = hegel.Draw(tc, hegel.Booleans())
		// the depth of the chain is drawn outright, so a class that translates
		// inside another that translates inside one of none comes in every run,
		// and so is a chain alternating none and auto from its shortest class,
		// so one of none inside one that translates inside another of none, with
		// one that translates inside it, does too
		depth := hegel.Draw(tc, pbt.Spanning(0, len(nestedFroms)))
		alternate := hegel.Draw(tc, hegel.Booleans())
		for i, from := range slices.Concat(nestedFroms[:depth], pbt.Subset(tc, classFroms, 0, 4)) {
			translations := []egress.Translation{{Auto: true}, {Addr: netip.MustParseAddr("198.51.100.7")}, {None: true}}
			if from.Addr().Is6() {
				translations[1] = egress.Translation{Addr: netip.MustParseAddr("2001:db8::7")}
			}
			to := hegel.Draw(tc, hegel.SampledFrom(translations))
			if alternate && i < depth {
				to = egress.Translation{None: i%2 == 0, Auto: i%2 == 1}
			}
			cfg.Translate = append(cfg.Translate, egress.Class{From: from, To: to})
		}
		cfg.FlowsPerSource = hegel.Draw(tc, hegel.OneOf(hegel.Just[uint32](0), pbt.Spanning[uint32](1, egress.MaxFlowsPerSource)))
		mesh := pbt.Subset(tc, meshPool, 0, 4)
		if len(mesh) > 0 && hegel.Draw(tc, hegel.WeightedBooleans(1.0/4)) {
			mesh = append(mesh, mesh[0])
		}
		rt := Runtime{
			Interface:     "ranet0",
			MeshAddresses: mesh,
			Forwarding:    func() (*bool, *bool) { return new(true), new(true) },
			Lookup:        holdsEvery,
			Sysctl:        readsNothing,
			Steered:       hegel.Draw(tc, hegel.Booleans()),
			Hooks:         unheard,
		}
		return exit{cfg, rt}
	})
}

// takes reports whether exit is one New takes
func (e exit) takes() bool {
	return e.cfg.Validate() == nil && e.cfg.Serves(e.rt.Steered) == nil && e.cfg.CheckReturn(e.rt.MeshAddresses) == nil
}

// crossing is a packet as a rule reads it: the device it arrived on, empty
// for one this host sent, the one it leaves by, its source, the protocol it
// carries with that protocol's destination port, 0 for one with none, the
// first octet of what it carries, an ICMP message's type and the high octet of
// a source port, whether no flow is tracked for it, and whether it goes its
// flow's reply way
type crossing struct {
	arrival, departure string
	source             netip.Addr
	protocol           uint8
	port               uint16
	first              uint8
	untracked, reply   bool
}

// decision names the forward chain's first rule taking a packet by what it
// does with the packet: an ICMP drop, a drop or a pass of what no flow is
// tracked for, or a protocol's refusal or pass, the zero value where no rule
// takes it
type decision struct {
	drops, untracked bool
	protocol         uint8
	passes           bool
}

// carried is each protocol, port and first octet a property sends a packet of:
// UDP to the DNS port and to another, TCP to the DNS port, each also from a
// source port whose high octet is an ICMP type a rule drops, ICMP of the types
// on either side of each a rule drops and of those a flow carries, ICMPv6,
// DCCP and UDP-Lite, and GRE and protocol 253, which no rule names
var carried = []struct {
	protocol uint8
	port     uint16
	first    uint8
}{
	{unix.IPPROTO_UDP, 53, 0}, {unix.IPPROTO_UDP, 9, 0}, {unix.IPPROTO_TCP, 53, 0},
	{unix.IPPROTO_UDP, 9, 4}, {unix.IPPROTO_TCP, 53, 15}, {unix.IPPROTO_UDP, 9, 16},
	{unix.IPPROTO_ICMP, 0, 0}, {unix.IPPROTO_ICMP, 0, 3}, {unix.IPPROTO_ICMP, 0, 4}, {unix.IPPROTO_ICMP, 0, 5}, {unix.IPPROTO_ICMP, 0, 8},
	{unix.IPPROTO_ICMP, 0, 11}, {unix.IPPROTO_ICMP, 0, 14}, {unix.IPPROTO_ICMP, 0, 15}, {unix.IPPROTO_ICMP, 0, 16}, {unix.IPPROTO_ICMP, 0, 17},
	{unix.IPPROTO_ICMPV6, 0, 4}, {33, 0, 0}, {136, 0, 0}, {unix.IPPROTO_GRE, 0, 0}, {253, 0, 0},
}

// takesMessage is whether an ICMP packet of type kind is one RFC 5508 section
// 7 says a NAT SHOULD NOT support as message names it: Source Quench, or
// Information Request and Reply
func takesMessage(message Message, kind uint8) bool {
	switch message {
	case SourceQuench:
		return kind == 4
	case Information:
		return kind == 15 || kind == 16
	}
	return false
}

// meant is which packets a rule takes by its definition, each of its family
// and from a source its From covers where it has one, or for a pass a prefix
// of its Sources does: out of the mesh what
// arrives on the mesh device and leaves by another, into the mesh what arrives
// from elsewhere, not from this host, and leaves by the mesh device, and for
// this node's own address what leaves by another link. A timeout rule takes
// those of its protocol alone, UDP's but to the DNS port, a rule taking
// what no flow is tracked for those no flow is tracked for alone, a drop the
// ICMP messages of its kind alone, and a refusal or its pass those of its
// protocol alone that go their flow's original way, which a packet no flow is
// tracked for has none of.
func meant(rule Rule, packet crossing) bool {
	if egress.AddressFamily(packet.source) != rule.Family || rule.From.IsValid() && !rule.From.Contains(packet.source) || rule.Untracked && !packet.untracked ||
		rule.Passes && !rule.Sources.Contains(packet.source) {
		return false
	}
	if rule.Drops != NoMessage && (packet.protocol != unix.IPPROTO_ICMP || !takesMessage(rule.Drops, packet.first)) ||
		rule.Protocol.Number != 0 && (packet.protocol != rule.Protocol.Number || packet.untracked || packet.reply) {
		return false
	}
	switch rule.Timeouts {
	case UDPTimeouts:
		if packet.protocol != unix.IPPROTO_UDP || packet.port == 53 {
			return false
		}
	case TCPTimeouts:
		if packet.protocol != unix.IPPROTO_TCP {
			return false
		}
	case ICMPTimeouts:
		if packet.protocol != unix.IPPROTO_ICMP {
			return false
		}
	case ICMPv6Timeouts:
		if packet.protocol != unix.IPPROTO_ICMPV6 {
			return false
		}
	}
	switch rule.Direction {
	case Out:
		return packet.arrival == rule.Interface && packet.departure != rule.Interface
	case In:
		return packet.arrival != "" && packet.arrival != rule.Interface && packet.departure == rule.Interface
	}
	return packet.departure != rule.Interface
}

// leavesUnder is the source a packet a rule takes leaves under: the packet's
// own under a rule of none, the rule's address, and the invalid address for
// masquerade, which the host picks per packet
func leavesUnder(rule Rule, packet crossing) netip.Addr {
	if rule.None {
		return packet.source
	}
	return rule.Source
}

// classSource is the source the class model has a packet from source leave
// under, as leavesUnder spells it
func classSource(cfg egress.Egress, source netip.Addr) netip.Addr {
	to := cfg.ClassOf(source).To
	if to.None {
		return source
	}
	return to.Addr
}

// classTimeouts is the timeouts the class model attaches to a packet leaving
// under the class of its source: none under a class of none, and otherwise
// translatedTimeouts
func classTimeouts(cfg egress.Egress, packet crossing) Timeouts {
	if cfg.ClassOf(packet.source).To.None {
		return NoTimeouts
	}
	return translatedTimeouts(packet)
}

// translatedTimeouts is the timeouts a packet a rule translates takes: its
// protocol's, for UDP to any port but the DNS port, TCP and the ICMP of its
// family
func translatedTimeouts(packet crossing) Timeouts {
	switch {
	case packet.protocol == unix.IPPROTO_UDP && packet.port != 53:
		return UDPTimeouts
	case packet.protocol == unix.IPPROTO_TCP:
		return TCPTimeouts
	case packet.protocol == unix.IPPROTO_ICMP && packet.source.Is4():
		return ICMPTimeouts
	case packet.protocol == unix.IPPROTO_ICMPV6 && packet.source.Is6():
		return ICMPv6Timeouts
	}
	return NoTimeouts
}

// forwardWalk is the rules of the chain the lines of a packet's family at the
// forward hook sit in, forward for IPv4 past the first line, which sends IPv6
// on to IPv6's chain, that the packet meets in order, as nf_tables reads them,
// up to the first pass, drop or screen meant for it, which ends the walk
func forwardWalk(desired []Rule, packet crossing) []Rule {
	var met []Rule
	for _, rule := range desired {
		if rule.Family != egress.AddressFamily(packet.source) || rule.chain() != familyChain(rule.Family) {
			continue
		}
		met = append(met, rule)
		if !meant(rule, packet) {
			continue
		}
		switch rule.kind() {
		case passing, dropping, screening:
			return met
		}
	}
	return met
}

// An established IPv4 packet out of the mesh meets one rule for the classes of
// none, the pass, whatever their count and however they nest: the ICMP drops
// and the pass where its class is none, and past them the screens where it
// translates. No packet meets more rules than it would with every class's
// rules in the forward chain itself: the ICMP drops, a rule taking what no
// flow is tracked for from each class down to the last of none and from every
// source, the limit, then the same walk for DCCP and again for UDP-Lite.
func TestPacketsMeetOneRuleForTheClassesOfNone(t *testing.T) {
	auto, none := egress.Translation{Auto: true}, egress.Translation{None: true}
	class := func(from string, to egress.Translation) egress.Class {
		return egress.Class{From: schema.MustPrefix(from), To: to}
	}
	nested := []egress.Class{class("0.0.0.0/0", auto), class("192.0.2.0/24", none), class("192.0.2.0/26", auto), class("192.0.2.64/26", auto), class("192.0.2.128/26", auto)}
	beside := []egress.Class{class("0.0.0.0/0", auto), class("192.0.2.0/24", none)}
	alone := []egress.Class{class("0.0.0.0/0", auto)}
	noneInNone := []egress.Class{class("0.0.0.0/0", auto), class("192.0.2.0/24", none), class("192.0.2.0/25", none)}
	twice := []egress.Class{class("0.0.0.0/0", auto), class("192.0.2.0/24", none), class("192.0.2.0/26", auto), class("192.0.2.0/28", auto)}
	noneInAuto := []egress.Class{class("0.0.0.0/0", auto), class("192.0.2.0/24", none), class("192.0.2.0/25", auto), class("192.0.2.0/26", none)}
	type walk struct {
		name    string
		classes []egress.Class
		source  string
		// met is the rules the packet meets
		met int
	}
	walks := []walk{
		{"under the default, outside one of none holding three that translate", nested, "203.0.113.9", 9},
		{"under the first of three that translate inside one of none", nested, "192.0.2.9", 9},
		{"under the last of three that translate inside one of none", nested, "192.0.2.137", 9},
		{"under one of none holding three that translate", nested, "192.0.2.200", 5},
		{"under the default, outside one of none", beside, "203.0.113.9", 9},
		{"under one of none beside the default", beside, "192.0.2.9", 5},
		{"under the default alone", alone, "203.0.113.9", 8},
		{"under the default, outside one of none holding another", noneInNone, "203.0.113.9", 9},
		{"under one of none inside another", noneInNone, "192.0.2.9", 5},
		{"under one of none holding another, outside that one", noneInNone, "192.0.2.200", 5},
		{"under one that translates inside another inside one of none", twice, "192.0.2.9", 9},
		{"under one of none inside one that translates inside one of none", noneInAuto, "192.0.2.9", 5},
		{"under one that translates holding one of none, outside that one", noneInAuto, "192.0.2.100", 9},
	}
	for k := 1; k <= 31; k++ {
		classes := slices.Clone(beside)
		for i := range k {
			classes = append(classes, class(fmt.Sprintf("192.0.2.%d/29", 8*i), auto))
		}
		walks = append(walks,
			walk{fmt.Sprintf("under the default, outside one of none holding %d that translate", k), classes, "203.0.113.9", 9},
			walk{fmt.Sprintf("under the first of %d that translate inside one of none", k), classes, "192.0.2.1", 9},
			walk{fmt.Sprintf("under the last of %d that translate inside one of none", k), classes, fmt.Sprintf("192.0.2.%d", 8*(k-1)+1), 9},
			walk{fmt.Sprintf("under one of none holding %d that translate", k), classes, "192.0.2.250", 5},
		)
	}
	for _, c := range walks {
		t.Run(c.name, func(t *testing.T) {
			cfg := egress.Egress{Translate: c.classes}
			last := -1
			for i, class := range cfg.Classes(egress.FamilyIPv4) {
				if class.To.None {
					last = i
				}
			}
			inline := 4 + 3*(last+2) + 1
			tr := newTranslator(cfg, Runtime{Interface: "ranet0", Steered: true}, &fakeBackend{})
			packet := crossing{"ranet0", "eth0", netip.MustParseAddr(c.source), unix.IPPROTO_TCP, 443, 0, false, false}
			met := forwardWalk(tr.desired(), packet)
			if len(met) != c.met || len(met) > inline {
				t.Errorf("meets %d rules, want %d, and no more than the %d it met with every class's rules in the forward chain: %v", len(met), c.met, inline, met)
			}
		})
	}
}

// The pass's set holds each class of none less the classes that translate
// inside it, with each class of none inside those put back: under
// 192.0.2.0/24 none, 192.0.2.0/25 auto, 192.0.2.0/26 none and 192.0.2.32/27
// auto, the /24's upper half and the /26's lower half. A source under either
// class of none meets no limit, and one under either class that translates
// meets one limit meant for it.
func TestPassHoldsTheSourcesWhoseClassIsNone(t *testing.T) {
	auto, none := egress.Translation{Auto: true}, egress.Translation{None: true}
	class := func(from string, to egress.Translation) egress.Class {
		return egress.Class{From: schema.MustPrefix(from), To: to}
	}
	cfg := egress.Egress{Translate: []egress.Class{class("192.0.2.0/24", none), class("192.0.2.0/25", auto), class("192.0.2.0/26", none), class("192.0.2.32/27", auto)}}
	desired := newTranslator(cfg, Runtime{Interface: "ranet0", Steered: true}, &fakeBackend{}).desired()
	var passes []PrefixSet
	for _, rule := range desired {
		if rule.Passes {
			passes = append(passes, rule.Sources)
		}
	}
	if want := []PrefixSet{"192.0.2.0/27 192.0.2.128/25"}; !slices.Equal(passes, want) {
		t.Errorf("the passes take the sources %q, want %q", passes, want)
	}
	for source, want := range map[string]int{"192.0.2.0": 0, "192.0.2.200": 0, "192.0.2.64": 1, "192.0.2.32": 1} {
		packet := crossing{"ranet0", "eth0", netip.MustParseAddr(source), unix.IPPROTO_TCP, 443, 0, false, false}
		limits := 0
		for _, rule := range forwardWalk(desired, packet) {
			if rule.kind() == limiting && meant(rule, packet) {
				limits++
			}
		}
		if limits != want {
			t.Errorf("a packet from %s under %v meets %d limits, want %d", source, cfg.ClassOf(netip.MustParseAddr(source)), limits, want)
		}
	}
}

// For every capability New takes, the rules a pass installs, read top to
// bottom in each chain as nf_tables reads one, take each packet as
// the class model says. A packet from the mesh device out of another link, in
// a family advertised or steered, leaves under the class of its source. One
// this node sends from a mesh source of its own out of another link leaves
// under that address's class, and one from any other address is left to the
// host. Each packet a rule translates takes its protocol's timeouts on the way,
// and one under a class of none takes none. With return, one entering the mesh from an
// advertised prefix leaves under the return source, and every other packet
// entering the mesh, or crossing it, is taken by no rule. Read as nf_tables
// reads the family's lines at the forward hook, in IPv4 translated, a Source
// Quench or
// an Information Request or Reply out of the mesh or into it is dropped under
// every class, whether or not a flow is tracked for it. Past that, a packet out
// of the mesh under a class of none is passed, whatever it is, and meets no
// limit. One no flow is tracked for is dropped exactly when it comes out of the
// mesh in a family translated and the class of its source translates, or
// enters the mesh where a packet is taken to leave under the return source. A
// DCCP or UDP-Lite packet of its flow's original direction is refused where it
// would be translated, out of the mesh under a class that translates and into
// it under return, and a reply meets neither. Any other packet out of the mesh
// in a family translated under a class that translates meets that family's
// limit once, the share the capability names, and no other packet meets a
// limit. Each family's lines at the forward hook start with the ICMP drops. A second pass
// writes nothing, so the host holds the order it reads back, and only
// advertised prefixes are announced.
func TestRulesFollowWhatIsAdvertisedAndSteered(t *testing.T) {
	sources := []netip.Addr{
		netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("198.51.100.8"), netip.MustParseAddr("198.51.100.40"),
		netip.MustParseAddr("198.51.100.100"), netip.MustParseAddr("198.51.100.200"),
		netip.MustParseAddr("192.0.2.5"), netip.MustParseAddr("203.0.113.17"),
		netip.MustParseAddr("2001:db8:1::7"), netip.MustParseAddr("2001:db8:2::7"), netip.MustParseAddr("3fff::7"),
	}
	pbt.Check(t, func(ht *hegel.T) {
		drawn := hegel.Draw(ht, exits())
		cfg, rt := drawn.cfg, drawn.rt
		ht.Assume(drawn.takes())
		be := &fakeBackend{}
		tr := newTranslator(cfg, rt, be)
		for range 2 {
			if err := tr.reconcile(); err != nil {
				ht.Fatal(err)
			}
		}
		if be.applied != 1 {
			ht.Fatalf("%+v under %+v wrote the ruleset %d times over two passes, want once", cfg, rt, be.applied)
		}
		desired := tr.desired()
		// walk is the rule a packet meets first that translates it, and the
		// timeouts the last of the timeout rules it meets on the way attaches.
		// A limit and a rule taking what no flow is tracked for are in the
		// forward hook, which translates nothing.
		walk := func(packet crossing) (rule Rule, taken bool, attached Timeouts) {
			for _, rule := range desired {
				switch {
				case !meant(rule, packet), rule.chain() != ChainName:
				case rule.Timeouts != NoTimeouts:
					attached = rule.Timeouts
				default:
					return rule, true, attached
				}
			}
			return Rule{}, false, attached
		}
		// decides is the decision of the first rule ending the walk forwardWalk
		// takes a packet on, and the limits it meets ahead of that, which take a
		// flow by the flows its source holds, each of which has to be the share
		// the capability names
		decides := func(packet crossing) (Rule, decision, int) {
			limits := 0
			for _, rule := range forwardWalk(desired, packet) {
				switch kind := rule.kind(); {
				case !meant(rule, packet):
				case kind == limiting:
					if rule.Limit != cfg.SourceLimit() {
						ht.Fatalf("%+v under %+v holds a packet to a limit of %d flows a source, want the share %d", cfg, rt, rule.Limit, cfg.SourceLimit())
					}
					limits++
				case kind == passing:
					return rule, decision{passes: true}, limits
				case kind == dropping, kind == screening:
					return rule, decision{drops: rule.Drops != NoMessage, untracked: rule.Untracked, protocol: rule.Protocol.Number}, limits
				}
			}
			return Rule{}, decision{}, limits
		}
		// among each family's lines at the forward hook the ICMP drops come
		// first, ahead of every other of those lines, which come ahead of every
		// rule of the translation's chain
		rank := func(rule Rule) int {
			switch {
			case rule.Drops != NoMessage:
				return 0
			case rule.chain() != ChainName:
				return 1
			}
			return 2
		}
		for i := 1; i < len(desired); i++ {
			if desired[i].Family == desired[i-1].Family && rank(desired[i]) < rank(desired[i-1]) {
				ht.Fatalf("%+v under %+v writes %s after %s, in %v", cfg, rt, desired[i], desired[i-1], desired)
			}
		}
		drawnSources := append(slices.Clone(sources), rt.MeshAddresses...)
		for range hegel.Draw(ht, pbt.Spanning(1, 4)) {
			drawnSources = append(drawnSources, hegel.Draw(ht, hegel.OneOf(hegel.IPAddresses().IPv4(), hegel.IPAddresses().IPv6())))
		}
		for _, source := range drawnSources {
			family := egress.AddressFamily(source)
			translated := slices.Contains(cfg.Translated(rt.Steered), family)
			mine := slices.Contains(egress.MeshSources(family, rt.MeshAddresses), source)
			inbound, _ := cfg.ReturnSource(family, rt.MeshAddresses)
			advertised := slices.ContainsFunc(cfg.Advertise, func(prefix schema.Prefix) bool { return prefix.Contains(source) })
			returned := translated && inbound.IsValid() && advertised
			for _, carry := range carried {
				for _, c := range []struct {
					what   string
					packet crossing
					taken  bool
					want   netip.Addr
					// timed is whether the class's timeouts attach to a packet taken,
					// limited whether it meets its family's limit, and dropped whether
					// it is dropped where no flow is tracked for it
					timed, limited, dropped bool
				}{
					{"out of the mesh", crossing{"ranet0", "eth0", source, carry.protocol, carry.port, carry.first, false, false}, translated, classSource(cfg, source), true,
						translated && !cfg.ClassOf(source).To.None, translated && !cfg.ClassOf(source).To.None},
					{"from this node", crossing{"", "eth0", source, carry.protocol, carry.port, carry.first, false, false}, translated && mine, classSource(cfg, source), true, false, false},
					{"into the mesh", crossing{"eth1", "ranet0", source, carry.protocol, carry.port, carry.first, false, false}, returned, inbound, false, false, returned},
					{"from this node into the mesh", crossing{"", "ranet0", source, carry.protocol, carry.port, carry.first, false, false}, false, netip.Addr{}, false, false, false},
					{"across the mesh", crossing{"ranet0", "ranet0", source, carry.protocol, carry.port, carry.first, false, false}, false, netip.Addr{}, false, false, false},
				} {
					forwarded := c.what == "out of the mesh" || c.what == "into the mesh"
					outUnderNone := c.what == "out of the mesh" && translated && cfg.ClassOf(source).To.None
					untracked, reply := c.packet, c.packet
					untracked.untracked, reply.reply = true, true
					for _, packet := range []crossing{c.packet, untracked, reply} {
						var want decision
						switch coversAddresses := carry.protocol == 33 || carry.protocol == 136; {
						case family == egress.FamilyIPv4 && translated && forwarded && carry.protocol == unix.IPPROTO_ICMP &&
							(carry.first == 4 || carry.first == 15 || carry.first == 16):
							want.drops = true
						case outUnderNone:
							want.passes = true
						case packet.untracked && c.dropped:
							want.untracked = true
						case packet.untracked:
						case coversAddresses && !packet.reply && (c.what == "out of the mesh" && translated || c.what == "into the mesh" && returned):
							want.protocol = carry.protocol
						}
						if rule, got, _ := decides(packet); got != want {
							ht.Fatalf("%+v under %+v decides a packet %s from %s of protocol %d with first octet %d, no flow tracked %v, a reply %v, by %v as %+v, want %+v, in %v",
								cfg, rt, c.what, source, carry.protocol, carry.first, packet.untracked, packet.reply, rule, got, want, desired)
						}
					}
					rule, taken, attached := walk(c.packet)
					timeouts := NoTimeouts
					if c.taken && c.timed {
						timeouts = classTimeouts(cfg, c.packet)
					}
					// one entering the mesh leaves under no class, and takes its protocol's
					if c.taken && c.packet.departure == rt.Interface {
						timeouts = translatedTimeouts(c.packet)
					}
					if taken != c.taken || taken && leavesUnder(rule, c.packet) != c.want || attached != timeouts {
						ht.Fatalf("%+v under %+v takes a packet %s from %s of protocol %d to port %d by %v (%v) to leave under %v with timeouts %q, want taken %v under %v with %q, in %v",
							cfg, rt, c.what, source, carry.protocol, carry.port, rule, taken, leavesUnder(rule, c.packet), attached, c.taken, c.want, timeouts, desired)
					}
					want := 0
					if _, ended, _ := decides(c.packet); c.limited && !ended.drops && !ended.untracked && ended.protocol == 0 {
						want = 1
					}
					if _, _, met := decides(c.packet); met != want {
						ht.Fatalf("%+v under %+v holds a packet %s from %s to %d limits, want %d, in %v", cfg, rt, c.what, source, met, want, desired)
					}
				}
			}
		}
		if got, want := tr.Announce(), plain(cfg.Advertise); !slices.Equal(got, want) {
			ht.Fatalf("%+v under %+v announced %v, want %v", cfg, rt, got, want)
		}
	})
}

// step is one pass of a translator beside an egress segment, on a host drawn
// for that pass
type step struct {
	enabled   bool
	failRules bool
	failApply bool
	held      []Installed
	faults    map[uint8]string
	remake    map[uint8]bool
	stuck     bool
	forward4  bool
	forward6  bool
}

// steps draws what the host holds before each pass. In each family's chain it
// holds some of the rules the translator asks for, now and then reversed, and
// now and then another writer's rule anywhere among them, with no spelling or
// one the translator never writes. A family the translator writes now and
// then reads back with its table or chain set otherwise, in a way a rewrite
// puts back in place, one only a remade table puts back, or one nothing puts
// back. Beside the chains it draws forwarding per family, a listing or an
// apply that fails, and now and then a translator stopped.
func steps(desired []Rule) hegel.Generator[step] {
	foreign := []string{"", "out via ranet1 ipv4 source 192.0.2.1"}
	faults := []string{
		"its table carries flags 0x1, where none are written and 0x1 is dormant",
		`its chain postrouting reads back as type "nat" at hook 4, priority 0, policy 1, where a nat chain at hook 4, priority 100, policy accept was written`,
	}
	return hegel.Composite(func(tc hegel.TestCase) step {
		s := step{
			enabled:   hegel.Draw(tc, hegel.WeightedBooleans(7.0/8)),
			failRules: hegel.Draw(tc, hegel.WeightedBooleans(1.0/8)),
			failApply: hegel.Draw(tc, hegel.Booleans()),
			forward4:  hegel.Draw(tc, hegel.WeightedBooleans(3.0/4)),
			forward6:  hegel.Draw(tc, hegel.WeightedBooleans(3.0/4)),
		}
		for _, family := range []uint8{egress.FamilyIPv4, egress.FamilyIPv6} {
			var chain []Installed
			for _, rule := range desired {
				if rule.Family == family && hegel.Draw(tc, hegel.WeightedBooleans(3.0/4)) {
					chain = append(chain, Installed{Spec: rule.String(), Family: family})
				}
			}
			if hegel.Draw(tc, hegel.WeightedBooleans(1.0/4)) {
				slices.Reverse(chain)
			}
			if hegel.Draw(tc, hegel.WeightedBooleans(1.0/4)) {
				other := Installed{Spec: hegel.Draw(tc, hegel.SampledFrom(foreign)), Family: family}
				chain = slices.Insert(chain, hegel.Draw(tc, hegel.Integers(0, len(chain))), other)
			}
			s.held = append(s.held, chain...)
			if slices.ContainsFunc(desired, func(rule Rule) bool { return rule.Family == family }) && hegel.Draw(tc, hegel.WeightedBooleans(1.0/4)) {
				if s.faults == nil {
					s.faults, s.remake = map[uint8]string{}, map[uint8]bool{}
				}
				s.faults[family] = hegel.Draw(tc, hegel.SampledFrom(faults))
				s.remake[family] = hegel.Draw(tc, hegel.Booleans())
				s.stuck = hegel.Draw(tc, hegel.WeightedBooleans(1.0/4))
			}
		}
		return s
	})
}

// load sets be to the host now describes
func (now step) load(be *fakeBackend) {
	be.held, be.failRules, be.failApply = slices.Clone(now.held), now.failRules, now.failApply
	be.faults, be.remake, be.stuck = maps.Clone(now.faults), now.remake, now.stuck
}

// onHost points rt's forwarding reader at the host now describes, read at each
// call
func onHost(rt *Runtime, now *step) {
	rt.Forwarding = func() (*bool, *bool) { return &now.forward4, &now.forward6 }
}

// writtenAfter is whether each family's chain reads back as the translator
// wrote it once a pass over now has run, its table and chain set as written and
// every rule asked of the family by its spelling, in order and with nothing
// else among them. A listing that failed reads back nothing, an apply that
// failed leaves what the host held, and an apply finds the host as it was asked
// to be, but for a setting nothing puts back.
func writtenAfter(now step, desired []Rule) map[uint8]bool {
	held, faults := now.held, now.faults
	switch {
	case now.failRules:
		held, faults = nil, nil
	case !now.failApply:
		held = nil
		for _, rule := range desired {
			held = append(held, Installed{Spec: rule.String(), Family: rule.Family})
		}
		if !now.stuck {
			faults = nil
		}
	}
	written := map[uint8]bool{}
	for _, family := range []uint8{egress.FamilyIPv4, egress.FamilyIPv6} {
		var got, want []string
		for _, rule := range held {
			if rule.Family == family {
				got = append(got, rule.Spec)
			}
		}
		for _, rule := range desired {
			if rule.Family == family {
				want = append(want, rule.String())
			}
		}
		written[family] = faults[family] == "" && slices.Equal(got, want)
	}
	return written
}

// readyAfter is the model's readiness per family once a pass over now has
// run: a family is ready while the pass read back its chain as written, a rule
// keyed on the tun from every source among it, and the host forwards it, and
// neither is ready once the translator is stopped
func readyAfter(rt Runtime, desired []Rule, now step) [2]bool {
	var want [2]bool
	if !now.enabled {
		return want
	}
	written := writtenAfter(now, desired)
	for i, family := range []uint8{egress.FamilyIPv4, egress.FamilyIPv6} {
		steered := slices.ContainsFunc(desired, func(rule Rule) bool {
			return rule.Family == family && rule.Direction == Out && rule.Interface == rt.Interface && !rule.From.IsValid()
		})
		forwards := []bool{now.forward4, now.forward6}[i]
		want[i] = written[family] && steered && forwards
	}
	return want
}

// Over a run of passes on a host drawn anew for each, the readiness handed to
// Ready and kept for Status is readyAfter's, and neither is ready after a
// listing that failed. The prefixes announced are those of each family whose
// lines read back as written and which the host forwards. Ready is told only
// of a change, never what it already holds, and the pair is false in both
// whenever the chains are withdrawn.
func TestEgressSegmentsReadinessFollowsWhatThePassReadBack(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		drawn := hegel.Draw(ht, exits())
		drawn.rt.Steered = true
		ht.Assume(drawn.takes())
		cfg, rt := drawn.cfg, drawn.rt
		be := &fakeBackend{}
		var now step
		onHost(&rt, &now)
		var calls [][3]bool
		rt.Ready = func(v4, v6, serves bool) {
			calls = append(calls, [3]bool{v4, v6, serves})
			be.record("ready " + strconv.FormatBool(v4) + " " + strconv.FormatBool(v6))
		}
		tr := newTranslator(cfg, rt, be)
		desired := tr.desired()
		count := hegel.Draw(ht, pbt.Spanning(1, 5))
		for range count {
			now = hegel.Draw(ht, steps(desired))
			now.load(be)
			want := readyAfter(rt, desired, now)
			carried := map[uint8]bool{}
			if now.enabled {
				// as Run ends the record of a stop before each pass, so the next
				// stop records itself before its write
				tr.down = false
				_ = tr.reconcile()
				written := writtenAfter(now, desired)
				carried[egress.FamilyIPv4] = written[egress.FamilyIPv4] && now.forward4
				carried[egress.FamilyIPv6] = written[egress.FamilyIPv6] && now.forward6
			} else {
				_, _ = tr.stop()
			}
			var announced []netip.Prefix
			for _, prefix := range cfg.Advertise {
				if carried[egress.AddressFamily(prefix.Addr())] {
					announced = append(announced, prefix.Prefix)
				}
			}
			if got := tr.Announce(); !slices.Equal(got, announced) {
				ht.Fatalf("after %+v the translator announces %v, want %v", now, got, announced)
			}
			got := [2]bool{}
			if len(calls) > 0 {
				got = [2]bool(calls[len(calls)-1][:2])
			}
			if got != want {
				ht.Fatalf("after %+v Ready last held %v, want %v", now, got, want)
			}
			if stats := tr.lastPass(); stats.Ready4 != want[0] || stats.Ready6 != want[1] {
				ht.Fatalf("after %+v the pass reports ready %v and %v, want %v", now, stats.Ready4, stats.Ready6, want)
			}
			if stats := tr.lastPass(); now.enabled && (stats.Unready == "") != (want == [2]bool{true, true}) {
				ht.Fatalf("after %+v the pass reports ready %v with the reason %q", now, want, stats.Unready)
			}
		}
		last := [3]bool{}
		for i, call := range calls {
			if call == last {
				ht.Fatalf("Ready was told %v twice in a row, the %d of %v", call, i, calls)
			}
			last = call
		}
		state := "ready false false"
		for _, entry := range be.entries() {
			switch {
			case strings.HasPrefix(entry, "ready"):
				state = entry
			case entry == "withdraw" && state != "ready false false":
				ht.Fatalf("the chains were withdrawn while %s, in %v", state, be.entries())
			}
		}
	})
}

// Over a run of passes on a host whose forwarding is drawn anew for each, half
// the time with nothing else changed, Ready last holds the model's word on the
// egress SIDs: served while at least one family is ready and no family the
// host forwards is not, a word a change of forwarding alone can move with the
// readiness pair left as it was.
func TestSIDIsOriginatedExactlyWhileEveryForwardedFamilyServes(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		drawn := hegel.Draw(ht, exits())
		drawn.rt.Steered = true
		ht.Assume(drawn.takes())
		cfg, rt := drawn.cfg, drawn.rt
		var now step
		onHost(&rt, &now)
		var served bool
		rt.Ready = func(_, _, serves bool) { served = serves }
		be := &fakeBackend{}
		tr := newTranslator(cfg, rt, be)
		desired := tr.desired()
		count := hegel.Draw(ht, pbt.Spanning(2, 6))
		for i := range count {
			if i > 0 && hegel.Draw(ht, hegel.Booleans()) {
				now.forward4, now.forward6 = hegel.Draw(ht, hegel.Booleans()), hegel.Draw(ht, hegel.Booleans())
			} else {
				now = hegel.Draw(ht, steps(desired))
			}
			now.load(be)
			if now.enabled {
				_ = tr.reconcile()
			} else {
				_, _ = tr.stop()
			}
			ready := readyAfter(rt, desired, now)
			broken := now.forward4 && !ready[0] || now.forward6 && !ready[1]
			if want := (ready[0] || ready[1]) && !broken; served != want {
				ht.Fatalf("pass %d over %+v, ready %v: Ready last held the SIDs served %v, want %v", i, now, ready, served, want)
			}
		}
	})
}
