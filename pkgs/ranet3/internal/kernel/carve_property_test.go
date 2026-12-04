// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package kernel

import (
	"cmp"
	"maps"
	"math/big"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/pbt"
	"ranet3.com/pkgs/ranet3/sadr"
	"ranet3.com/pkgs/ranet3/schema"
)

// carveBases are the addresses a drawn overlay, network or address lies near,
// so each is drawn inside, around, beside and equal to the others
var carveBases = map[Family][]string{
	FamilyIPv4: {"192.0.2.0", "192.0.2.128", "198.51.100.0", "0.0.0.0"},
	FamilyIPv6: {"3fff::", "3fff:0:0:1::", "2001:db8::", "::"},
}

// carveLinks are the names a drawn host holds its links under, the loopback among them
var carveLinks = []string{"eth0", Loopback, "wlan0"}

// nearAddress draws an address of family a few bits off one of carveBases
func nearAddress(tc hegel.TestCase, family Family) netip.Addr {
	bases := carveBases[family]
	base := netip.MustParseAddr(bases[hegel.Draw(tc, pbt.Spanning(0, len(bases)-1))])
	bytes := base.AsSlice()
	offset := hegel.Draw(tc, pbt.Spanning(0, 0xffff))
	bytes[len(bytes)-2] |= byte(offset >> 8)
	bytes[len(bytes)-1] |= byte(offset)
	if hegel.Draw(tc, pbt.Spanning(0, 1)) == 1 {
		// a bit every base leaves clear, which puts the address beside a base's network
		bytes[len(bytes)/2] |= 0x01
	}
	address, _ := netip.AddrFromSlice(bytes)
	return address
}

// nearPrefix draws an address near carveBases under a drawn length, its host
// bits kept, as a link carries one
func nearPrefix(tc hegel.TestCase, family Family) netip.Prefix {
	address := nearAddress(tc, family)
	return netip.PrefixFrom(address, hegel.Draw(tc, pbt.Spanning(0, address.BitLen())))
}

// drawnCarveNetwork draws each family's links from carveLinks, each with up to
// two prefixes and up to one point-to-point far end
func drawnCarveNetwork(tc hegel.TestCase) NetworkState {
	links := func(family Family) []Link {
		var out []Link
		for _, name := range carveLinks {
			if hegel.Draw(tc, pbt.Spanning(0, 1)) == 0 {
				continue
			}
			link := Link{Name: name}
			for range hegel.Draw(tc, pbt.Spanning(0, 2)) {
				link.Prefixes = append(link.Prefixes, nearPrefix(tc, family))
			}
			if hegel.Draw(tc, pbt.Spanning(0, 1)) == 1 {
				link.Peers = []netip.Prefix{nearPrefix(tc, family).Masked()}
			}
			out = append(out, link)
		}
		return out
	}
	return NetworkState{IPv4: NetworkFamily{Links: links(FamilyIPv4)}, IPv6: NetworkFamily{Links: links(FamilyIPv6)}}
}

// drawnCarveOverlay draws up to two masked prefixes of each family
func drawnCarveOverlay(tc hegel.TestCase) []schema.Prefix {
	var out []schema.Prefix
	for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
		for range hegel.Draw(tc, pbt.Spanning(0, 2)) {
			out = append(out, schema.PrefixFrom(nearPrefix(tc, family).Masked()))
		}
	}
	return out
}

// modelLast is the last address of a masked prefix, counted as an integer
func modelLast(prefix netip.Prefix) netip.Addr {
	first := new(big.Int).SetBytes(prefix.Addr().AsSlice())
	span := new(big.Int).Lsh(big.NewInt(1), uint(prefix.Addr().BitLen()-prefix.Bits()))
	last := new(big.Int).Add(first, span.Sub(span, big.NewInt(1))).FillBytes(make([]byte, prefix.Addr().BitLen()/8))
	address, _ := netip.AddrFromSlice(last)
	return address
}

type addressRun struct {
	first, last *big.Int
}

// routeUnion merges each family's address ranges without using prefix operations
func routeUnion(routes []Route) [2][]addressRun {
	var runs [2][]addressRun
	for _, route := range routes {
		prefix := route.Destination.Masked()
		family := 0
		if prefix.Addr().Is6() {
			family = 1
		}
		first := new(big.Int).SetBytes(prefix.Addr().AsSlice())
		last := new(big.Int).Lsh(big.NewInt(1), uint(prefix.Addr().BitLen()-prefix.Bits()))
		last.Add(last, first).Sub(last, big.NewInt(1))
		runs[family] = append(runs[family], addressRun{first, last})
	}
	for family := range runs {
		slices.SortFunc(runs[family], func(a, b addressRun) int { return a.first.Cmp(b.first) })
		merged := runs[family][:0]
		for _, run := range runs[family] {
			if len(merged) == 0 || run.first.Cmp(new(big.Int).Add(merged[len(merged)-1].last, big.NewInt(1))) > 0 {
				merged = append(merged, run)
			} else if run.last.Cmp(merged[len(merged)-1].last) > 0 {
				merged[len(merged)-1].last = run.last
			}
		}
		runs[family] = merged
	}
	return runs
}

func sameRouteUnion(a, b []Route) bool {
	return reflect.DeepEqual(routeUnion(a), routeUnion(b))
}

// holds reports each address of inner lying in outer, both masked: its first and its last
func holds(outer, inner netip.Prefix) bool {
	return outer.Contains(inner.Addr()) && outer.Contains(modelLast(inner))
}

// carveModel is 2.6's carve-outs: for each link but the loopback, each prefix
// of the overlay that one of the link's networks or far ends holds whole and
// each such network or far end the overlay holds whole, which is every address
// the two share
func carveModel(network NetworkState, overlay []schema.Prefix) []egress.CarveOut {
	set := map[egress.CarveOut]bool{}
	for _, link := range slices.Concat(network.IPv4.Links, network.IPv6.Links) {
		if link.Name == Loopback {
			continue
		}
		for _, address := range slices.Concat(link.Prefixes, link.Peers) {
			n := address.Masked()
			for _, entry := range overlay {
				o := entry.Masked()
				if holds(n, o) {
					set[egress.CarveOut{Link: link.Name, Prefix: o}] = true
				}
				if holds(o, n) {
					set[egress.CarveOut{Link: link.Name, Prefix: n}] = true
				}
			}
		}
	}
	return slices.SortedFunc(maps.Keys(set), func(a, b egress.CarveOut) int {
		return cmp.Or(cmp.Compare(a.Link, b.Link), a.Prefix.Addr().Compare(b.Prefix.Addr()), cmp.Compare(a.Prefix.Bits(), b.Prefix.Bits()))
	})
}

// The carve-outs are exactly 2.6's intersections of each link's networks and
// far ends with the overlay, never on the loopback, sorted by link and prefix
// and each once, and an address lies in a link's carve-out exactly when one of
// the link's networks or far ends and the overlay both hold it
func TestCarveOutsAreEachLinksIntersectionWithTheOverlay(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		network, overlay := drawnCarveNetwork(ht), drawnCarveOverlay(ht)
		got := CarveOuts(network, overlay)
		if want := carveModel(network, overlay); !slices.Equal(got, want) {
			ht.Fatalf("the carve-outs of %v under %v are\n%v\nwant\n%v", network, overlay, got, want)
		}
		for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
			address := nearAddress(ht, family)
			links := network.IPv4.Links
			if family == FamilyIPv6 {
				links = network.IPv6.Links
			}
			inOverlay := slices.ContainsFunc(overlay, func(o schema.Prefix) bool { return o.Contains(address) })
			for _, link := range links {
				onLink := link.Name != Loopback && slices.ContainsFunc(slices.Concat(link.Prefixes, link.Peers), func(p netip.Prefix) bool { return p.Masked().Contains(address) })
				carved := slices.ContainsFunc(got, func(c egress.CarveOut) bool { return c.Link == link.Name && c.Prefix.Contains(address) })
				if carved != (onLink && inOverlay) {
					ht.Fatalf("%s carved on %s %v, on the link %v and in the overlay %v", address, link.Name, carved, onLink, inOverlay)
				}
			}
		}
	})
}

// The prefixes inside the carve-outs are exactly the destinations of the
// table's entries a carve-out holds whole, learned, held and this node's own
// alike, a source-specific entry by its destination, sorted and each once
func TestCarvedPrefixesAreTheTablesEntriesInsideACarveOut(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		var carveOuts []egress.CarveOut
		for range hegel.Draw(ht, pbt.Spanning(0, 3)) {
			family := FamilyIPv4
			if hegel.Draw(ht, pbt.Spanning(0, 1)) == 1 {
				family = FamilyIPv6
			}
			carveOuts = append(carveOuts, egress.CarveOut{Link: carveLinks[hegel.Draw(ht, pbt.Spanning(0, len(carveLinks)-1))], Prefix: nearPrefix(ht, family).Masked()})
		}
		routes := netstack.NewRouteTable()
		values := []*netstack.Peer{learned, netstack.Unreachable, netstack.Local, netstack.Assigned}
		for range hegel.Draw(ht, pbt.Spanning(0, 8)) {
			family := FamilyIPv4
			if hegel.Draw(ht, pbt.Spanning(0, 1)) == 1 {
				family = FamilyIPv6
			}
			var source netip.Prefix
			if family == FamilyIPv6 && hegel.Draw(ht, pbt.Spanning(0, 1)) == 1 {
				source = nearPrefix(ht, family).Masked()
			}
			routes.Set(source, nearPrefix(ht, family), values[hegel.Draw(ht, pbt.Spanning(0, len(values)-1))])
		}
		set := map[netip.Prefix]bool{}
		for _, entry := range routes.Snapshot() {
			d := entry.Destination.Masked()
			if slices.ContainsFunc(carveOuts, func(c egress.CarveOut) bool { return holds(c.Prefix, d) }) {
				set[d] = true
			}
		}
		want := slices.SortedFunc(maps.Keys(set), comparePrefixes)
		if got := CarvedPrefixes(egress.Border{}.Carved(carveOuts), routes.Snapshot()); !slices.Equal(got, want) {
			ht.Fatalf("inside %v the table holds\n%v\nwant\n%v", carveOuts, got, want)
		}
	})
}

// drawnInside draws a prefix outer holds, outer lying in the prefix one bit
// shorter around one of exemptSpaces, so the bits it draws sit in the last byte
func drawnInside(tc hegel.TestCase, outer netip.Prefix) netip.Prefix {
	address := outer.Masked().Addr().AsSlice()
	address[len(address)-1] |= byte(hegel.Draw(tc, pbt.Spanning(0, 1<<(outer.Addr().BitLen()-outer.Bits())-1)))
	drawn, _ := netip.AddrFromSlice(address)
	return netip.PrefixFrom(drawn, hegel.Draw(tc, pbt.Spanning(outer.Bits(), outer.Addr().BitLen()))).Masked()
}

// carveExemptLinks are the links a drawn carve-out is on, carveExemptNames the
// names a drawn exemption is under, the shared list's among them, and
// carveExemptMatches the pairs of name and link that match. carveExemptNear is
// each link's names that match it or hold it without starting it.
var (
	carveExemptLinks   = []string{"eth0", "veth0", "wlan0"}
	carveExemptNames   = []string{"", "eth", "eth0", "eth*", "veth*", "lan*", "wl*", "wlan0"}
	carveExemptMatches = map[[2]string]bool{{"eth0", "eth0"}: true, {"eth*", "eth0"}: true, {"veth*", "veth0"}: true, {"wl*", "wlan0"}: true, {"wlan0", "wlan0"}: true}
	carveExemptNear    = map[string][]string{"eth0": {"eth", "eth0", "eth*"}, "veth0": {"eth*", "veth*"}, "wlan0": {"lan*", "wl*", "wlan0"}}
)

// An address is carved for the carve-outs exactly where a carve-out holds an
// entry of the mesh's table holding the address, but where own holds it and,
// for each carve-out holding it, an exemption naming that carve-out's link
// holds it too, in either family
func TestCarveOutCarvedDropsWhatTheModelDrops(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		space := exemptSpaces[hegel.Draw(ht, pbt.Spanning(0, len(exemptSpaces)-1))]
		wider := netip.PrefixFrom(space.Addr(), space.Bits()-1).Masked()
		// a gateway's range, in the table as its own, is most often held by the
		// first carve-out, holds the others and meets exemptions around or
		// inside it, the first under a name near the first carve-out's link
		gateway := drawnExemptPrefix(ht, space)
		aimed := func(aim func() netip.Prefix) netip.Prefix {
			if hegel.Draw(ht, pbt.Spanning(0, 3)) == 0 {
				return drawnExemptPrefix(ht, space)
			}
			return aim()
		}
		around := func() netip.Prefix {
			return netip.PrefixFrom(gateway.Addr(), hegel.Draw(ht, pbt.Spanning(wider.Bits(), gateway.Bits()))).Masked()
		}
		inside := func() netip.Prefix { return drawnInside(ht, gateway) }
		link := func() string { return carveExemptLinks[hegel.Draw(ht, pbt.Spanning(0, len(carveExemptLinks)-1))] }
		carveOuts := []egress.CarveOut{{Link: link(), Prefix: aimed(around)}}
		for range hegel.Draw(ht, pbt.Spanning(0, 2)) {
			carveOuts = append(carveOuts, egress.CarveOut{Link: link(), Prefix: aimed(inside)})
		}
		routes := netstack.NewRouteTable()
		routes.Set(netip.Prefix{}, gateway, netstack.Local)
		values := []*netstack.Peer{learned, netstack.Local, netstack.Assigned, netstack.Unreachable}
		for range hegel.Draw(ht, pbt.Spanning(0, 3)) {
			holder := carveOuts[hegel.Draw(ht, pbt.Spanning(0, len(carveOuts)-1))].Prefix
			routes.Set(netip.Prefix{}, aimed(func() netip.Prefix { return drawnInside(ht, holder) }), values[hegel.Draw(ht, pbt.Spanning(0, len(values)-1))])
		}
		own := []netip.Prefix{gateway}
		for range hegel.Draw(ht, pbt.Spanning(0, 1)) {
			own = append(own, drawnExemptPrefix(ht, space))
		}
		var exemptions []egress.Exemption
		for i := range hegel.Draw(ht, pbt.Spanning(0, 3)) {
			near, prefix := carveExemptNear[carveOuts[0].Link], aimed(around)
			if i != 0 {
				near = carveExemptNear[carveOuts[hegel.Draw(ht, pbt.Spanning(0, len(carveOuts)-1))].Link]
				if hegel.Draw(ht, pbt.Spanning(0, 1)) == 0 {
					near = carveExemptNames
				}
				if hegel.Draw(ht, pbt.Spanning(0, 1)) == 0 {
					prefix = aimed(inside)
				}
			}
			exemptions = append(exemptions, egress.Exemption{Interface: near[hegel.Draw(ht, pbt.Spanning(0, len(near)-1))], Prefix: prefix})
		}
		snapshot := routes.Snapshot()
		got := carveOutCarved(carveOuts, exemptions, own, snapshot)
		var want []netip.Prefix
		for address := wider.Addr(); wider.Contains(address); address = address.Next() {
			inTable := slices.ContainsFunc(carveOuts, func(c egress.CarveOut) bool {
				return slices.ContainsFunc(snapshot, func(entry sadr.Route[*netstack.Peer]) bool {
					return holds(c.Prefix, entry.Destination) && entry.Destination.Contains(address)
				})
			})
			mine := slices.ContainsFunc(own, func(r netip.Prefix) bool { return r.Contains(address) })
			named := !slices.ContainsFunc(carveOuts, func(c egress.CarveOut) bool {
				return c.Prefix.Contains(address) && !slices.ContainsFunc(exemptions, func(e egress.Exemption) bool {
					return carveExemptMatches[[2]string{e.Interface, c.Link}] && e.Prefix.Contains(address)
				})
			})
			if inTable && !(mine && named) {
				want = append(want, netip.PrefixFrom(address, address.BitLen()))
			}
		}
		if !slices.Equal(got, Ranges(want)) {
			ht.Fatalf("carve-outs %v, exemptions %v, own %v, table %v: carved\n%v\nwant\n%v", carveOuts, exemptions, own, snapshot, RangePrefixes(got...), want)
		}
	})
}

// A lease as wide as the overlay, one inside it and one around it carve the
// lease, the overlay prefix and nothing on the loopback, a point-to-point
// uplink's gateway inside the overlay carves the gateway, and every entry of
// the table inside the lease is carved, this node's own address among them
func TestCarveOutsOfALeaseInsideAroundAndAsWideAsTheOverlay(t *testing.T) {
	p := netip.MustParsePrefix
	overlay := prefixes(p("192.0.2.0/24"), p("3fff::/48"))
	network := NetworkState{
		IPv4: NetworkFamily{Links: []Link{
			{Name: "eth0", Prefixes: []netip.Prefix{p("192.0.2.10/24")}},
			{Name: Loopback, Prefixes: []netip.Prefix{p("192.0.2.1/32")}},
			{Name: "wlan0", Prefixes: []netip.Prefix{p("192.0.2.130/25"), p("198.51.100.7/24")}},
		}},
		IPv6: NetworkFamily{Links: []Link{
			{Name: "eth0", Prefixes: []netip.Prefix{p("3fff::10/32")}},
			{Name: "ppp0", Prefixes: []netip.Prefix{p("2001:db8::9/128")}, Peers: []netip.Prefix{p("3fff:0:0:9::1/128")}},
		}},
	}
	got := CarveOuts(network, overlay)
	want := []egress.CarveOut{{Link: "eth0", Prefix: p("192.0.2.0/24")}, {Link: "eth0", Prefix: p("3fff::/48")}, {Link: "ppp0", Prefix: p("3fff:0:0:9::1/128")}, {Link: "wlan0", Prefix: p("192.0.2.128/25")}}
	if !slices.Equal(got, want) {
		t.Fatalf("the carve-outs are %v, want %v", got, want)
	}
	routes := netstack.NewRouteTable()
	routes.Set(netip.Prefix{}, p("192.0.2.77/32"), learned)
	routes.Set(netip.Prefix{}, p("192.0.2.200/32"), netstack.Assigned)
	routes.Set(netip.Prefix{}, p("3fff:0:0:5::/64"), netstack.Unreachable)
	routes.Set(netip.Prefix{}, p("3fff:1::/48"), learned)
	routes.Set(netip.Prefix{}, p("198.51.100.0/24"), netstack.Local)
	if got, want := CarvedPrefixes(egress.Border{}.Carved(got), routes.Snapshot()), []netip.Prefix{p("192.0.2.77/32"), p("192.0.2.200/32"), p("3fff:0:0:5::/64")}; !slices.Equal(got, want) {
		t.Errorf("inside the carve-outs the table holds %v, want %v", got, want)
	}
}
