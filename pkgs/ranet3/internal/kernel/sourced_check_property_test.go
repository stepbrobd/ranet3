// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/nftables"
	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/schema"
)

// checkPacket is one packet at a hook as the sourced chains read it. oif is
// empty for a packet with no output device and nexthop invalid for one with
// no route, as at prerouting.
type checkPacket struct {
	source, destination, nexthop netip.Addr
	oif                          string
	mark                         uint32
}

func (p checkPacket) String() string {
	return fmt.Sprintf("from %s to %s next hop %s oif %q mark %#x", p.source, p.destination, p.nexthop, p.oif, p.mark)
}

// checkModel is the independent policy at hook: a forwarded packet of a
// protected pair, either way, and a host's packet to a protected destination
// not marked as the underlay's, pass only leaving by the tun or lo or to their
// destination itself, and every other packet passes
func checkModel(s sourcedFilter, p checkPacket, hook uint32) bool {
	pair := p.destination.Is6() && slices.ContainsFunc(s.to, func(to netip.Prefix) bool {
		return slices.ContainsFunc(s.from, func(from netip.Prefix) bool {
			return from.Contains(p.source) && to.Contains(p.destination) || to.Contains(p.source) && from.Contains(p.destination)
		})
	})
	if hook == unix.NF_INET_LOCAL_OUT {
		pair = p.destination.Is6() && p.mark != schema.UnderlayMark && slices.ContainsFunc(s.to, func(to netip.Prefix) bool { return to.Contains(p.destination) })
	}
	if !pair {
		return true
	}
	return p.oif != "" && (p.oif == s.tun || p.oif == Loopback) || p.nexthop.IsValid() && p.nexthop == p.destination
}

// checkEvaluator runs the encoded lines as nf_tables does over a register
// file of 16 words: an expression that cannot read the packet, or a comparison
// or lookup that fails, ends its line undecided, a goto ends the chain in the
// chain it names, and a base chain no line decides accepts. legacy has a
// payload load clear the word after its bytes and an output name with no
// device end the line, as Linux 4.20 does, and otherwise load an empty name,
// as 7.3 does.
type checkEvaluator struct {
	t      testing.TB
	chains map[string][]sourcedLine
	sets   map[uint32]sourcedSet
	legacy bool
}

func newCheckEvaluator(t testing.TB, s sourcedFilter, legacy bool) checkEvaluator {
	t.Helper()
	e := checkEvaluator{t: t, chains: map[string][]sourcedLine{}, sets: map[uint32]sourcedSet{}, legacy: legacy}
	for i, lines := range s.lines(nftables.Table) {
		e.chains[sourcedContents.Chains[i].Name] = lines
		for _, line := range lines {
			for _, set := range line.sets {
				if _, taken := e.sets[set.ID]; taken {
					t.Fatalf("two sets carry the ID %d", set.ID)
				}
				e.sets[set.ID] = set
			}
		}
	}
	return e
}

// base is the verdict of the base chain named chain
func (e checkEvaluator) base(chain string, p checkPacket) bool {
	code, decided := e.chain(chain, p)
	return !decided || code == nftables.Accept
}

func (e checkEvaluator) chain(name string, p checkPacket) (uint32, bool) {
	lines, ok := e.chains[name]
	if !ok {
		e.t.Fatalf("a line goes to the chain %s, which the filter does not write", name)
	}
	for _, line := range lines {
		code, next, decided := e.rule(line.Expressions, p)
		if !decided {
			continue
		}
		if next != "" {
			return e.chain(next, p)
		}
		return code, true
	}
	return 0, false
}

// checkWord is the first byte of the register an attribute names
func checkWord(t testing.TB, value []byte) int {
	t.Helper()
	switch reg := switchBE32(t, value); {
	case reg >= unix.NFT_REG_1 && reg <= unix.NFT_REG_4:
		return int(reg-unix.NFT_REG_1) * 16
	case reg >= unix.NFT_REG32_00 && reg <= unix.NFT_REG32_15:
		return int(reg-unix.NFT_REG32_00) * 4
	default:
		t.Fatalf("an expression names register %d, no data register", reg)
	}
	return 0
}

func (e checkEvaluator) rule(expressions [][]byte, p checkPacket) (code uint32, next string, decided bool) {
	t := e.t
	var regs [64]byte
	store := func(at int, value []byte) {
		if at+len(value) > len(regs) {
			t.Fatalf("a load of %d bytes past the register file at byte %d", len(value), at)
		}
		copy(regs[at:], value)
	}
	for _, expression := range expressions {
		elements := nftables.Nested(expression)
		if len(elements) != 1 || elements[0].Kind != unix.NFTA_LIST_ELEM {
			t.Fatalf("an expression is no list element: %x", expression)
		}
		var name string
		fields := map[uint16][]byte{}
		for _, field := range nftables.Nested(elements[0].Value) {
			switch field.Kind {
			case unix.NFTA_EXPR_NAME:
				name = unix.ByteSliceToString(field.Value)
			case unix.NFTA_EXPR_DATA:
				for _, inner := range nftables.Nested(field.Value) {
					fields[inner.Kind] = inner.Value
				}
			}
		}
		for field := range fields {
			if !slices.Contains(checkModeled[name], field) {
				t.Fatalf("a %q expression carries attribute %d, which the evaluator does not model", name, field)
			}
		}
		switch name {
		case "meta":
			at := checkWord(t, fields[unix.NFTA_META_DREG])
			switch key := switchBE32(t, fields[unix.NFTA_META_KEY]); key {
			case unix.NFT_META_NFPROTO:
				store(at, []byte{map[bool]uint8{true: unix.NFPROTO_IPV4, false: unix.NFPROTO_IPV6}[p.destination.Is4()]})
			case unix.NFT_META_OIFNAME:
				if p.oif == "" && e.legacy {
					return 0, "", false
				}
				store(at, nftables.InterfaceName(p.oif))
			case unix.NFT_META_MARK:
				store(at, binary.NativeEndian.AppendUint32(nil, p.mark))
			default:
				t.Fatalf("meta loads key %d, which the evaluator does not model", key)
			}
		case "payload":
			at := checkWord(t, fields[unix.NFTA_PAYLOAD_DREG])
			if base := switchBE32(t, fields[unix.NFTA_PAYLOAD_BASE]); base != unix.NFT_PAYLOAD_NETWORK_HEADER {
				t.Fatalf("payload loads from base %d, not the network header", base)
			}
			header := switchPacket{source: p.source, destination: p.destination}.header()
			offset, length := int(switchBE32(t, fields[unix.NFTA_PAYLOAD_OFFSET])), int(switchBE32(t, fields[unix.NFTA_PAYLOAD_LEN]))
			if offset+length > len(header) {
				return 0, "", false
			}
			if e.legacy && at+length+4 <= len(regs) {
				store(at+length/4*4, make([]byte, 4))
			}
			store(at, header[offset:offset+length])
		case "rt":
			at := checkWord(t, fields[unix.NFTA_RT_DREG])
			if key := switchBE32(t, fields[unix.NFTA_RT_KEY]); key != unix.NFT_RT_NEXTHOP6 {
				t.Fatalf("rt loads key %d, which the evaluator does not model", key)
			}
			if !p.nexthop.IsValid() || !p.destination.Is6() {
				return 0, "", false
			}
			store(at, p.nexthop.AsSlice())
		case "bitwise":
			from, to := checkWord(t, fields[unix.NFTA_BITWISE_SREG]), checkWord(t, fields[unix.NFTA_BITWISE_DREG])
			mask, xor := switchValue(fields[unix.NFTA_BITWISE_MASK]), switchValue(fields[unix.NFTA_BITWISE_XOR])
			length := int(switchBE32(t, fields[unix.NFTA_BITWISE_LEN]))
			if length != len(mask) || len(mask) != len(xor) || from+length > len(regs) {
				t.Fatalf("bitwise mask %x xor %x do not fit %d bytes", mask, xor, length)
			}
			out := make([]byte, length)
			for i := range out {
				out[i] = regs[from+i]&mask[i] ^ xor[i]
			}
			store(to, out)
		case "cmp":
			at := checkWord(t, fields[unix.NFTA_CMP_SREG])
			want := switchValue(fields[unix.NFTA_CMP_DATA])
			equal := bytes.Equal(regs[at:at+len(want)], want)
			switch op := switchBE32(t, fields[unix.NFTA_CMP_OP]); op {
			case unix.NFT_CMP_EQ:
				if !equal {
					return 0, "", false
				}
			case unix.NFT_CMP_NEQ:
				if equal {
					return 0, "", false
				}
			default:
				t.Fatalf("cmp with operator %d, which the evaluator does not model", op)
			}
		case "lookup":
			at := checkWord(t, fields[unix.NFTA_LOOKUP_SREG])
			held, ok := e.sets[switchBE32(t, fields[unix.NFTA_LOOKUP_SET_ID])]
			if !ok || unix.ByteSliceToString(fields[unix.NFTA_LOOKUP_SET]) != held.Name {
				t.Fatalf("lookup names the set %q, which no line makes", fields[unix.NFTA_LOOKUP_SET])
			}
			if _, inverted := fields[unix.NFTA_LOOKUP_FLAGS]; inverted {
				t.Fatal("the filter writes no inverted lookup")
			}
			key := regs[at : at+int(held.KeyLen)]
			if !slices.ContainsFunc(held.keys, func(member nftables.Interval) bool {
				return bytes.Equal(member.First, key) && bytes.Equal(member.Last, key)
			}) {
				return 0, "", false
			}
		case "counter":
		case "immediate":
			if dreg := switchBE32(t, fields[unix.NFTA_IMMEDIATE_DREG]); dreg != unix.NFT_REG_VERDICT {
				t.Fatalf("immediate loads register %d, not the verdict", dreg)
			}
			for _, data := range nftables.Nested(fields[unix.NFTA_IMMEDIATE_DATA]) {
				if data.Kind != unix.NFTA_DATA_VERDICT {
					continue
				}
				var chain string
				for _, field := range nftables.Nested(data.Value) {
					switch field.Kind {
					case unix.NFTA_VERDICT_CODE:
						code = switchBE32(t, field.Value)
					case unix.NFTA_VERDICT_CHAIN:
						chain = unix.ByteSliceToString(field.Value)
					}
				}
				switch {
				case code == nftables.Accept || code == nftables.Drop:
					return code, "", true
				// NFT_GOTO as the kernel's 32 bit verdict code carries it
				case code == 0xfffffffc && chain != "":
					return 0, chain, true
				}
				t.Fatalf("immediate carries the verdict %#x to %q, which the evaluator does not model", code, chain)
			}
			t.Fatal("immediate carries no verdict")
		default:
			t.Fatalf("a line holds a %q expression, which the evaluator does not model", name)
		}
	}
	return 0, "", false
}

// checkModeled is the attributes the evaluator reads of each expression
var checkModeled = map[string][]uint16{
	"meta":      {unix.NFTA_META_KEY, unix.NFTA_META_DREG},
	"payload":   {unix.NFTA_PAYLOAD_DREG, unix.NFTA_PAYLOAD_BASE, unix.NFTA_PAYLOAD_OFFSET, unix.NFTA_PAYLOAD_LEN},
	"rt":        {unix.NFTA_RT_DREG, unix.NFTA_RT_KEY},
	"bitwise":   {unix.NFTA_BITWISE_SREG, unix.NFTA_BITWISE_DREG, unix.NFTA_BITWISE_LEN, unix.NFTA_BITWISE_MASK, unix.NFTA_BITWISE_XOR},
	"cmp":       {unix.NFTA_CMP_SREG, unix.NFTA_CMP_OP, unix.NFTA_CMP_DATA},
	"lookup":    {unix.NFTA_LOOKUP_SET, unix.NFTA_LOOKUP_SET_ID, unix.NFTA_LOOKUP_SREG, unix.NFTA_LOOKUP_FLAGS},
	"counter":   {},
	"immediate": {unix.NFTA_IMMEDIATE_DREG, unix.NFTA_IMMEDIATE_DATA},
}

// checkPrefixes is the prefixes a drawn filter names: nested ones, a /128, a
// short one and one of each family's other
var checkPrefixes = []netip.Prefix{
	netip.MustParsePrefix("2001:db8:2::/64"), netip.MustParsePrefix("2001:db8::/48"), netip.MustParsePrefix("2001:db8:ffff::/96"),
	netip.MustParsePrefix("2001:db8:5::7/128"), netip.MustParsePrefix("3fff::/20"), netip.MustParsePrefix("fd42:20::/64"),
}

// checkAddress draws an address inside or at an edge of one of prefixes, or
// one of the drawn others
func checkAddress(tc hegel.TestCase, prefixes []netip.Prefix) netip.Addr {
	var near []netip.Addr
	for _, prefix := range prefixes {
		near = append(near, prefixEdges(prefix)...)
	}
	near = append(near, netip.MustParseAddr("2001:db8:aaaa::1"), netip.MustParseAddr("fe80::1"), netip.MustParseAddr("192.0.2.1"))
	address := hegel.Draw(tc, hegel.SampledFrom(near))
	if address.Is4() || !hegel.Draw(tc, hegel.Booleans()) {
		return address
	}
	raw := address.As16()
	raw[hegel.Draw(tc, pbt.Spanning(8, 15))] ^= byte(hegel.Draw(tc, pbt.Spanning(1, 255)))
	return netip.AddrFrom16(raw)
}

// drawCheckPacket draws a packet whose next hop equals its destination, differs
// from it in one byte, is a router's or is missing, and whose output link is
// the tun, lo, another link or missing
func drawCheckPacket(tc hegel.TestCase, s sourcedFilter) checkPacket {
	prefixes := slices.Concat(s.to, s.from)
	p := checkPacket{source: checkAddress(tc, prefixes), destination: checkAddress(tc, prefixes)}
	if p.source.Is4() != p.destination.Is4() {
		p.source = netip.MustParseAddr("192.0.2.9")
		if p.destination.Is6() {
			p.source = netip.MustParseAddr("2001:db8:aaaa::9")
		}
	}
	p.oif = hegel.Draw(tc, hegel.SampledFrom([]string{s.tun, Loopback, "lan0", "", "mesh"}))
	switch hegel.Draw(tc, pbt.Spanning(0, 3)) {
	case 0:
		p.nexthop = p.destination
	case 1:
		if p.destination.Is6() {
			raw := p.destination.As16()
			raw[hegel.Draw(tc, pbt.Spanning(0, 15))] ^= byte(hegel.Draw(tc, pbt.Spanning(1, 255)))
			p.nexthop = netip.AddrFrom16(raw)
		}
	case 2:
		p.nexthop = hegel.Draw(tc, hegel.SampledFrom([]netip.Addr{netip.MustParseAddr("fe80::1"), netip.MustParseAddr("2001:db8:2::fe")}))
	}
	p.mark = hegel.Draw(tc, hegel.SampledFrom([]uint32{0, 0x72, 0x73, 0x172}))
	return p
}

// drawCheckFilter draws the prefixes a filter names and its tun
func drawCheckFilter(tc hegel.TestCase) sourcedFilter {
	return sourcedFilter{
		to:   pbt.Subset(tc, checkPrefixes, 1, 3),
		from: pbt.Subset(tc, checkPrefixes, 1, 3),
		tun:  hegel.Draw(tc, hegel.SampledFrom([]string{"mesh0", "ranet3", "ranet3-tun-name"})),
	}
}

// The forward and output chains give every packet the verdict the model
// gives it, on the 4.20 floor's evaluation and on 7.3's, a packet with no
// route or no output device among them, which only the last line decides
func TestSourcedCheckMatchesIndependentModel(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		s := drawCheckFilter(ht)
		e := newCheckEvaluator(t, s, hegel.Draw(ht, hegel.Booleans()))
		for range 8 {
			p := drawCheckPacket(ht, s)
			for _, chain := range []nftables.Chain{sourcedChain, sourcedOutput} {
				if got, want := e.base(chain.Name, p), checkModel(s, p, chain.Hook); got != want {
					ht.Fatalf("%s: the chain %s passes it %v, the model %v, for %v to %v through %s", p, chain.Name, got, want, s.from, s.to, s.tun)
				}
			}
		}
	})
}

// Every line the filter writes for any prefixes and tun the key and a link
// can hold fits nft's comment, and the direct line reads each address byte in
// 67 expressions against 16 sets of 256 keys, one for each byte value
func TestSourcedLinesFitTheirComments(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		var prefixes []netip.Prefix
		for range 2 {
			var raw [16]byte
			for i := range raw {
				raw[i] = byte(hegel.Draw(ht, hegel.SampledFrom([]int{0, 0xff, hegel.Draw(ht, pbt.Spanning(0, 255))})))
			}
			prefixes = append(prefixes, netip.PrefixFrom(netip.AddrFrom16(raw), hegel.Draw(ht, pbt.Spanning(0, 128))).Masked())
		}
		name := make([]byte, hegel.Draw(ht, pbt.Spanning(1, unix.IFNAMSIZ-1)))
		for i := range name {
			name[i] = 'a'
		}
		s := sourcedFilter{to: prefixes[:1], from: prefixes[1:], tun: string(name)}
		for i, lines := range s.lines(nftables.Table) {
			for _, line := range lines {
				if _, err := sourcedContents.Chains[i].Rule(unix.NFPROTO_INET, line.Spec, line.Expressions); err != nil {
					ht.Fatal(err)
				}
			}
		}
	})
	direct := sourcedDirect(nftables.Table)
	if len(direct.Expressions) != 67 {
		t.Errorf("the direct line holds %d expressions, want 67", len(direct.Expressions))
	}
	if len(direct.sets) != 16 {
		t.Errorf("the direct line reads %d sets, want 16", len(direct.sets))
	}
	for _, set := range direct.sets {
		keys := map[string]bool{}
		for _, member := range set.keys {
			keys[string(member.First)] = true
		}
		if len(keys) != 256 {
			t.Errorf("the direct set %d holds %d keys, want 256", set.ID, len(keys))
		}
	}
}
