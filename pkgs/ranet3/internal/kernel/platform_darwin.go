// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin && !ios

package kernel

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/schema"
)

// routePlatform is the PF_ROUTE half of the reconciler on darwin. Nothing here
// decides what the kernel should hold. It only encodes the decision and
// enforces the ownership rule on the way back in.
//
// # Ownership
//
// darwin has neither routing tables nor rt_proto, so the three-part marker the
// linux backend stamps on a route does not exist. The output interface takes
// its place: a route belongs to this reconciler when it leaves the mesh device
// with the shape this reconciler installs, a unicast prefix route whose gateway
// is the interface itself and not a next hop. The utun and every route out of
// it go with the process that created it, so a route out of it with this shape
// is this process's, and one another program wrote there is withdrawn with the
// rest. That rests on one condition: nothing else writes routes out of a utun
// ranet3 created. Give it a device no other daemon writes. RTF_PROTO1 and
// RTF_PROTO2 are not reserved for this process and confer no ownership.
//
// The kernel's own entries for the interface are excluded by shape. An address
// creates a host route whose gateway is the address, and the per-interface
// broadcast and multicast entries carry RTF_BROADCAST or RTF_MULTICAST.
// Nothing outside the mesh device is written, deleted or taken for ours but
// the kill switch's rejects and the overlay holds on lo0, each owned by its
// shape at its keys as the sections below say. The rest of the table is read
// only to be filtered out and to name the holder of a key the kernel refused.
//
// # What the darwin FIB cannot hold
//
// There is no source-address-dependent lookup. A source prefix covering one of
// this interface's own addresses is installed as an interface-scoped route
// (see scopeRoute). Any other source prefix is reported once and skipped,
// because flattening it would turn an exit's "::/0 from <prefix>" into a plain
// default route out of the tun. In mode off a route that counts as a default
// is scoped as well, so an unbound send meets it only where its longest
// unscoped match leaves by the tun, and the two share the one scoped slot a
// destination has. In a family cap.exit covers it goes in unscoped, a zero
// route as its zero-free cover (see coverDefaults).
//
// There is no per-route metric either, so Route.Metric is mirrored into every
// dump as routeMetric gives it. It is a diff key field, and reporting anything
// else would make every pass add and delete the same route forever.
//
// # The kill switch
//
// cap.exit fallback = "none" is a reject route on lo0 at each key of the
// zero-free cover (rejectKeys): unscoped, RTF_UP, RTF_STATIC, RTF_REJECT and
// RTF_GATEWAY via 127.0.0.1 or ::1. RTF_GATEWAY keeps a route out of a
// loopback interface from answering a scoped lookup, so a socket scoped to an
// interface, the underlay's among them, passes the rejects over. A reject is
// owned by its shape alone at a key, since no marker says who wrote it, so one
// of that shape another program wrote is taken over, and a route of any other
// shape at a key is reported and never removed. The kernel holds one unscoped
// route per key and mask, so while the switch is asked for a route of ours at
// a key goes in as its halves (splitAtKeys). routing.md's "The kill switch on
// macOS" gives what the rejects refuse and how long they stay.
//
// # The overlay holds
//
// A hold at a prefix of the overlay (overlayHolds) goes on lo0 in the rejects'
// shape, so it outlives the utun as linux's unreachable route outlives the
// process. Every other hold stays scoped out of the utun (holdsAgainstTheFIB),
// but one at an address of the tun's, where the reconciler writes no route out
// of the utun (rewritesOwnRoutes). A route of ours out of the utun at a hold's
// key goes in as its halves (splitAtKeys), and one at a full-length key, which
// has no halves, goes in as a host route beside it (routeMessage). A route of
// that shape on lo0 is this reconciler's at a key of the overlay in force or at
// one this process held a hold at, and another program's at any other key,
// since route add -reject writes the same shape. routing.md's "The kill switch
// on macOS" gives what a hold refuses.
type routePlatform struct {
	rt    Runtime
	index int
	// loopback is lo0's index, which the rejects leave by
	loopback int

	// host is the machine this writes to and reads back, the running kernel
	// unless the caller named another. See Host.
	host    Host
	sock    rtSocket
	watcher Watcher

	// scoped remembers the source behind each route installed with
	// RTF_IFSCOPE, which the FIB cannot store, and an invalid prefix for a
	// scoped route that has no source. The kernel keys a scoped route by
	// destination and interface, so there is at most one per destination.
	// Only successful installs go in here, so a scoped route another program
	// wrote out of the utun reads as ordinary, gets deleted and is reinstalled
	// correctly once, and its source is never taken from its shape alone.
	scoped map[netip.Prefix]netip.Prefix
	// covering holds the cover members this process installed, which the
	// FIB cannot tell from a route at the same key, by key, since row L6
	// scopes a member beneath a route of the host's. Kept the way scoped is:
	// only successful installs, pruned by every dump.
	covering map[routeKey]bool

	// skipped is the routes reported as left uninstalled, a window ending
	// with each dump that parsed
	skipped warnOnce[Route]

	// occupied remembers the keys another program already holds, so a
	// route that can never install is reported once rather than every pass.
	// It is keyed as the FIB keys a route, by destination and scope: keyed by
	// the destination alone, a plain route installing successfully would
	// forget that a foreign scoped route holds the same destination, and the
	// next dump would then report that route as ours and withdraw it.
	occupied map[routeKey]bool
	// refused holds the keys this pass watched the kernel refuse, which
	// become occupied at the start of the next one.
	refused map[routeKey]bool
	// ours is the keys the kernel holds for this interface: what the last dump
	// reported as ours, plus what has installed since. EEXIST says only that
	// the key is taken, not by whom, and a pass that repairs a partial apply
	// re-adds a route this process installed moments earlier, which must not
	// read as another program's.
	ours map[ownKey]bool

	// addrs replaces the interface dump when set. The write side already goes
	// through the rtSocket seam, but without the read side a test cannot reach the
	// scoped install at all, because sourceIsOurs would ask the host about an
	// interface index that names nothing.
	addrs func() ([]netip.Prefix, error)

	// overlay and covered hold the overlay in force and the families whose
	// zero routes go in as the cover, as cover handed them to the current
	// pass, so every scope decision of a pass reads the same two, and
	// overlaid is the overlay's keys, where its holds sit
	overlay  []schema.Prefix
	overlaid map[netip.Prefix]bool
	covered  []Family
	// hosts is the host's routes as cover handed them to the current pass,
	// which row L6 reads
	hosts hostTable
	// bare is each family the tun holds no address of, as cover handed it to
	// the current pass. The kernel refuses a route of such a family out of the
	// tun with ENETUNREACH, scoped or not (TestDarwinRouteOfABareFamilyIsSkipped)
	bare []Family
	// assigned is this interface's own addresses as of the current pass, and
	// assignedAt says whether that answer has been taken yet.
	//
	// It is taken once a pass, so every scope decision of the pass reads one
	// answer and the pass pays for one interface dump however many
	// source-specific routes it offers.
	assigned   []netip.Prefix
	assignedAt bool

	// loops is the unscoped route at each key of the switch's as the pass's
	// dump read it and its writes left it, nil until a dump of the pass has
	// parsed
	loops rejectRows
	// holds is each key a dump or an install of this process found a hold of
	// ours on lo0 at, so one at a prefix a reload took out of the overlay
	// stays ours to delete. Pruned by every dump, as covering is.
	holds map[netip.Prefix]bool
}

func newPlatform(t Table, rt Runtime) (platform, error) {
	if err := refuseMeaningless(t); err != nil {
		return nil, err
	}
	if len(rt.Interface) >= unix.IFNAMSIZ {
		return nil, fmt.Errorf("kernel: interface name %q does not fit an ifreq", rt.Interface)
	}
	host := hostOr(rt.Host)
	// the index is resolved once: netstack owns the utun for the whole process
	// lifetime, so a changed index means a different device and the routes of
	// the old one went with it.
	index, err := host.InterfaceIndex(rt.Interface)
	if err != nil {
		return nil, err
	}
	loopback, err := host.InterfaceIndex(Loopback)
	if err != nil {
		return nil, err
	}
	plat := &routePlatform{
		rt: rt, index: index, loopback: loopback, host: host,
		scoped:   make(map[netip.Prefix]netip.Prefix),
		covering: make(map[routeKey]bool),
		occupied: make(map[routeKey]bool),
		refused:  make(map[routeKey]bool),
		ours:     make(map[ownKey]bool),
		holds:    make(map[netip.Prefix]bool),
		// the overlay of the start until a pass hands its own, so a stop
		// before the first pass deletes the holds a crash left
		overlay:  rt.Overlay,
		overlaid: keySet(overlayKeys(rt.Overlay)),
	}
	if err := plat.open(); err != nil {
		_ = plat.Close()
		return nil, err
	}
	return plat, nil
}

// refuseMeaningless refuses a setting naming something darwin does not have, before anything is opened for it
func refuseMeaningless(t Table) error {
	// a linux-shaped configuration names a table and a protocol that mean
	// nothing here. Rejecting them is the difference between a deployment that
	// is wrong at startup and one that looks like it works.
	if uint32(t.ID) != DefaultTable {
		return fmt.Errorf("kernel: darwin has no routing tables, table %d has no meaning here", uint32(t.ID))
	}
	if t.Proto != DefaultProtocol {
		return fmt.Errorf("kernel: darwin has no route protocol, protocol %d has no meaning here", t.Proto)
	}
	return nil
}

// open takes the descriptors the platform holds for its whole lifetime: the
// route socket every install goes out of, and the watcher that says when
// somebody else changed this interface's routing or lo0's, where the rejects
// and holds are.
func (p *routePlatform) open() error {
	sock, err := routeSocket(p.host)
	if err != nil {
		return err
	}
	p.sock = sock
	p.watcher, err = p.host.Watch(p.index, 0)
	return err
}

func (p *routePlatform) Notify() <-chan struct{} { return p.watcher.Changed() }

// Close tolerates a partly opened platform, because newPlatform unwinds
// through it when one of the descriptors cannot be taken.
func (p *routePlatform) Close() error {
	var errs []error
	if p.watcher != nil {
		errs = append(errs, p.watcher.Close())
		p.watcher = nil
	}
	if p.sock != nil {
		errs = append(errs, p.sock.Close())
		p.sock = nil
	}
	return errors.Join(errs...)
}

// rotateWarnings ends one window of skipped and of occupied, which only a dump
// that parsed may do: the AddRoute calls that refill both follow such a dump
// alone, and an emptied occupied would also drop the exception decodeRoute
// reads, so a foreign key could reach a delete list. occupied is rebuilt by the
// passes that refuse, so a key the mesh stopped asking for is not carried.
func (p *routePlatform) rotateWarnings() {
	p.skipped.end()
	p.occupied, p.refused = p.refused, make(map[routeKey]bool, len(p.refused))
}

func (p *routePlatform) Routes() ([]Route, error) {
	// a pass whose dump fails reads no switch from the last one's
	p.loops = nil
	rib, err := p.host.Dump()
	if err != nil {
		return nil, fmt.Errorf("kernel: dump the routing table: %w", err)
	}
	return p.ownedRoutes(rib)
}

func (p *routePlatform) ownedRoutes(rib []byte) ([]Route, error) {
	messages, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return nil, fmt.Errorf("kernel: parse the route dump: %w", err)
	}
	// only after the parse, see rotateWarnings
	p.assigned, p.assignedAt = nil, false
	p.rotateWarnings()
	var out []Route
	stillScoped := make(map[netip.Prefix]bool, len(p.scoped))
	stillHeld := make(map[routeKey]bool, len(messages))
	// Rebuilt rather than added to, so a route another program took over
	// between two passes stops being claimed as ours and is reported as held
	// the next time an install of it is refused.
	p.ours = make(map[ownKey]bool, len(p.ours))
	p.loops = make(rejectRows, len(rejectKeys))
	holds := make(map[netip.Prefix]bool, len(p.holds))
	for _, message := range messages {
		p.readLoop(message)
		decoded, ok := p.decodeRoute(message)
		if !ok {
			continue
		}
		if p.heldApart(decoded) {
			holds[decoded.Destination] = true
		}
		out = append(out, decoded)
		key := routeKey{destination: decoded.Destination, scoped: decoded.Scoped}
		p.ours[p.owned(decoded, key)] = true
		stillHeld[key] = true
		if decoded.Scoped {
			stillScoped[decoded.Destination] = true
		}
	}
	p.holds = holds
	for key := range p.covering {
		if !stillHeld[key] {
			delete(p.covering, key)
		}
	}
	// p.scoped stands in for a source the FIB cannot hold, so it is a cache of
	// something only the kernel knows, and the kernel can drop a route without
	// telling this process: sleep and wake, a link change, another daemon's
	// flush. A record that outlives its route makes AddRoute refuse every
	// differently shaped scoped install at that destination as a second source
	// for one slot, which is reported as skipped and retried forever, so the
	// destination becomes uninstallable for the life of the process.
	for destination := range p.scoped {
		if !stillScoped[destination] {
			delete(p.scoped, destination)
		}
	}
	return out, nil
}

// skipRouteFlags names every route out of our interface that this reconciler
// did not and could not have installed. RTF_LOCAL, RTF_BROADCAST and
// RTF_MULTICAST are the kernel's own entries for an address, which is how
// darwin records the per-interface broadcast and multicast plumbing.
// RTF_WASCLONED is a copy the kernel made of some other route, RTF_LLINFO a
// neighbor cache entry but on a host route of ours (ownHost), and
// RTF_BLACKHOLE discards silently, which the mesh
// never asks for. RTF_GATEWAY says the route has a next hop, which the mesh
// never expresses. Removing any of them would break something this reconciler
// did not create.
//
// Neither RTF_REJECT nor RTF_IFSCOPE is among them: both are shapes this
// reconciler installs, the first for a held prefix and the second for a route
// that counts as a default or a source-specific route, so a route out of our
// own interface carrying either is one of ours by the same argument as every
// other route out of it. RTF_IFSCOPE is then checked again once the
// destination is known, because other daemons scope routes of their own.
const skipRouteFlags = unix.RTF_MULTICAST | unix.RTF_BROADCAST |
	unix.RTF_LOCAL | unix.RTF_WASCLONED | unix.RTF_LLINFO |
	unix.RTF_BLACKHOLE | unix.RTF_GATEWAY

// ownHost reports a host route whose gateway is the tun's link: the form
// routeMessage writes a full-length route of ours in, which XNU marks
// RTF_LLINFO in IPv6 (nd6_rtrequest in bsd/netinet6/nd6.c). A clone of one
// carries RTF_WASCLONED as well, which stays skipped.
func (p *routePlatform) ownHost(rm *route.RouteMessage) bool {
	if rm.Flags&unix.RTF_HOST == 0 || len(rm.Addrs) <= unix.RTAX_GATEWAY {
		return false
	}
	gateway, ok := rm.Addrs[unix.RTAX_GATEWAY].(*route.LinkAddr)
	return ok && gateway.Index == p.index
}

// decodeRoute keeps only the routes this reconciler owns. Everything else in
// the dump belongs to somebody else, so it is dropped here and can never reach
// a delete list.
func (p *routePlatform) decodeRoute(message route.Message) (Route, bool) {
	rm, ok := message.(*route.RouteMessage)
	if !ok {
		return Route{}, false
	}
	// a route in the rejects' shape on lo0 is an overlay hold of ours at its
	// keys alone, and another program's elsewhere
	if destination, ok := loopShaped(rm, p.loopback); ok {
		hold := Route{Destination: destination, Metric: holdMetric, Unreachable: true}
		return hold, p.heldApart(hold)
	}
	// NET_RT_DUMP reports every entry as an RTM_GET. Anything else came from
	// somewhere this function was not meant to read.
	if rm.Type != unix.RTM_GET || rm.Index != p.index {
		return Route{}, false
	}
	skip := skipRouteFlags
	if p.ownHost(rm) {
		skip &^= unix.RTF_LLINFO
	}
	if rm.Flags&unix.RTF_UP == 0 || rm.Flags&skip != 0 {
		return Route{}, false
	}
	if len(rm.Addrs) <= unix.RTAX_NETMASK {
		return Route{}, false
	}
	// the gateway is all that is left of an ownership marker on a platform
	// with no rt_proto: a route this reconciler installed leaves through the interface
	// itself, so the kernel holds a sockaddr_dl there and never an address.
	gateway, ok := rm.Addrs[unix.RTAX_GATEWAY].(*route.LinkAddr)
	if !ok || (gateway.Index != 0 && gateway.Index != p.index) {
		return Route{}, false
	}
	prefix, ok := dumpedPrefix(rm)
	if !ok || prefix == limitedBroadcast {
		return Route{}, false
	}
	scoped := rm.Flags&unix.RTF_IFSCOPE != 0
	if _, tracked := p.scoped[prefix]; !tracked && p.occupied[routeKey{destination: prefix, scoped: scoped}] {
		// An install this process watched the kernel refuse, so another writer
		// holds this key and reporting the route as ours would withdraw it on
		// the next pass. The row's own scope is the one checked, because the
		// kernel keys a scoped and an unscoped route to one destination apart.
		//
		// The p.scoped escape is keyed by destination alone, because that is
		// how the source record is keyed, so a scoped route of ours at a
		// destination also lets the unscoped row at that destination through.
		// That is deliberate: the alternative is losing the source. What
		// reaches here at all is narrow, because p.ours is rebuilt from each
		// dump and every pass dumps before it installs, so a key refused in
		// this pass is one the last dump did not report. What this then
		// catches is the foreign route moving onto this
		// interface, under this gateway, after the refusal.
		return Route{}, false
	}
	source := p.scoped[prefix]
	if !scoped {
		// The kernel keys a scoped route separately from the unscoped route to
		// the same destination, so both can exist at once. Only the scoped one
		// carries a source. Reporting the source on both would collapse them
		// into one entry in the diff and leave the unscoped route, which for
		// "::/0" is the whole machine's default, installed forever.
		source = netip.Prefix{}
	}
	// A scoped route this process did not install is reported anyway, with no
	// source, so that it can be withdrawn. Requiring a record of the install
	// would make it invisible, and the reconciler could neither withdraw it nor
	// install over it, because darwin has no replace.
	//
	// It does mean taking over a scoped route out of this interface that
	// belongs to somebody else, which already happens to an unscoped one. The
	// interface is this process's, and another overlay scopes to its own. The
	// source does not survive, so another program's source-specific route is
	// withdrawn and reinstalled rather than recognized.
	return Route{
		Destination: prefix,
		// The kernel keeps no source, so a scoped route's source comes back
		// from what this process installed for that destination.
		Source: source,
		Metric: routeMetric(prefix, rm.Flags&unix.RTF_REJECT != 0),
		// Read back rather than re-derived, because the kernel keys on it: an
		// unscoped default and a scoped one are two routes, and a withdrawal
		// that guessed from the destination would take out the wrong one and
		// leave the one it was asked for.
		Scoped:      scoped,
		Unreachable: rm.Flags&unix.RTF_REJECT != 0,
		Cover:       p.covering[routeKey{destination: prefix, scoped: scoped}],
	}, true
}

// sourceIsOurs reports whether a source prefix covers an address on this
// interface, which interface scope can stand in for. Anything else is
// a prefix belonging to some other node and cannot be expressed here.
func (p *routePlatform) sourceIsOurs(source netip.Prefix) (bool, error) {
	assigned, err := p.passAddrs()
	if err != nil {
		// Distinguished from "not ours" on purpose. Reporting a dump failure
		// as a source we cannot express would skip the route, report success,
		// and never retry something a retry would fix.
		return false, err
	}
	for _, address := range assigned {
		if source.Contains(address.Addr()) {
			return true, nil
		}
	}
	return false, nil
}

// routeMessage encodes one RTM_ADD or RTM_DELETE. The gateway is the interface
// itself, a sockaddr_dl carrying only its index, which
// "route -interface" sends and the only thing ifa_ifwithnet reads: ranet3
// picks the peer after the kernel hands over the packet, so there is no next
// hop to name.
//
// RTF_IFSCOPE is set by the caller, for the routes scopeRoute names, whose
// comment gives the lookups a scoped route answers.
//
// A full-length prefix goes in as a host route, RTF_HOST and no netmask, which
// the kernel keys apart from an overlay hold on lo0 at the same address, a
// network route with a mask of all ones (bsd/net/radix.c rn_addroute), and
// matches first, so the hold stays beneath it and outlives it. RTF_HOST makes
// rtrequest look the interface up by its destination (ifa_ifwithdstaddr),
// which on a box carrying several point-to-point utuns can answer with
// somebody else's device, so the message names the tun as RTAX_IFP too, which
// route_output sets on the route after it (rt_setif, bsd/net/rtsock.c).
//
// An overlay hold goes on lo0 in the rejects' shape instead (heldApart).
func (p *routePlatform) routeMessage(kind int, r Route) (*route.RouteMessage, error) {
	if p.heldApart(r) {
		return loopMessage(kind, r.Destination)
	}
	flags := unix.RTF_UP | unix.RTF_STATIC
	addrs := make([]route.Addr, unix.RTAX_MAX)
	addrs[unix.RTAX_DST] = routeAddr(r.Destination.Addr())
	addrs[unix.RTAX_GATEWAY] = &route.LinkAddr{Index: p.index}
	if r.Destination.IsSingleIP() {
		flags |= unix.RTF_HOST
		addrs[unix.RTAX_IFP] = &route.LinkAddr{Index: p.index}
	} else {
		mask, ok := prefixMask(r.Destination)
		if !ok {
			return nil, fmt.Errorf("%s has no netmask", r.Destination)
		}
		addrs[unix.RTAX_NETMASK] = routeAddr(mask)
	}
	return &route.RouteMessage{
		Type:  kind,
		Flags: flags,
		Index: p.index,
		Addrs: addrs,
	}, nil
}

func routeAddr(address netip.Addr) route.Addr {
	if address.Is4() {
		return &route.Inet4Addr{IP: address.As4()}
	}
	return &route.Inet6Addr{IP: address.As16()}
}

func (p *routePlatform) AddRoute(r Route) error {
	if r.Destination == limitedBroadcast {
		// desired refuses this destination before the diff sees it, on both
		// platforms. The backstop is here because the reason is this one's:
		// decodeRoute drops it from every dump, so an install would succeed
		// once and then be invisible, and every later pass would re-add it,
		// get EEXIST, warn that another program holds a route this reconciler
		// wrote itself, and never withdraw it.
		return p.skipRoute(r, "the limited broadcast address is not a destination")
	}
	// an overlay hold leaves by lo0, which holds an address of each family
	loop := p.heldApart(r)
	if !loop && slices.Contains(p.bare, familyOf(r.Destination.Addr())) {
		return p.skipRoute(r, "the tun holds no address of its family, and macOS routes a family only out of an interface holding one of its addresses")
	}
	if r.Source.IsValid() {
		ours, err := p.sourceIsOurs(r.Source)
		if err != nil {
			return err
		}
		if !ours {
			// A source prefix that is not one of this interface's own
			// addresses cannot be expressed: interface scope selects on the
			// socket's bound address, so it can only stand in for "from an
			// address of ours". Reported in its own words, because an operator
			// reading the other message would look for a competing route and
			// find none: an exit announcing a default from a prefix this node
			// holds no address in is the ordinary case, one line per exit.
			return p.skipRoute(r, "no address of ours falls inside the source prefix")
		}
	}
	if p.scopeRoute(r) {
		if held, ok := p.scoped[r.Destination]; ok && held != r.Source {
			// Interface scope is one route per destination per interface, so a
			// second scoped route for the same destination has nowhere to go.
			// That covers a second source prefix and an announced default
			// competing with a source-specific route to the same destination.
			// Skipping says so once. Installing would collide, and recording
			// it would make the two take turns being reported as installed.
			//
			// Which one is held is not an accident of arrival:
			// compareSourceSpecificity offers the most specific source first,
			// so the one kept is the one RFC 9079 section 4 would select.
			return p.skipSourceSpecific(r)
		}
	}
	message, err := p.routeMessage(unix.RTM_ADD, r)
	if err != nil {
		return err
	}
	if p.scopeRoute(r) {
		message.Flags |= unix.RTF_IFSCOPE
	}
	if r.Unreachable {
		// A hold out of the tun refuses only an IPv6 datagram whose source the
		// kernel picks (in6_selectif in bsd/netinet6/in6_src.c). An IPv4
		// datagram and an IPv6 one bound to an address go out of the tun all
		// the same, since neither output path tests the flag on a utun. An
		// overlay hold on lo0 refuses every unbound send.
		message.Flags |= unix.RTF_REJECT
	}
	// darwin has no replace, so a route another program holds under the same
	// key stays and this add is retried on every pass. That is the same
	// tolerance the linux backend has, and the alternative is taking over a
	// route whose owner is unknown. It is reported, because otherwise a
	// prefix that can never install looks identical to one that did.
	if err := p.sock.WriteRoute(message); err != nil {
		if !errors.Is(err, unix.EEXIST) {
			return err
		}
		key := routeKey{destination: r.Destination, scoped: p.scopeRoute(r)}
		if p.ours[p.owned(r, key)] {
			// Already installed out of this interface, so the key is taken by
			// this reconciler and nothing is wrong. It is still reported as
			// skipped, because this call installed nothing and a pass that
			// counted it would claim to have repaired what it did not touch.
			return errRouteSkipped
		}
		p.refused[key] = true
		if !p.occupied[key] {
			p.occupied[key] = true
			if r.Cover {
				slog.Warn("kernel is leaving a default's cover out, since another program holds a route at one of its members",
					"destination", r.Destination, "held_by", p.holder(r.Destination), "interface", p.rt.Interface,
					"detail", "darwin cannot replace a route, and part of a cover would split the family's traffic between the mesh and that route")
			} else {
				slog.Warn("kernel is leaving a route that another program holds",
					"destination", r.Destination, "interface", p.rt.Interface,
					"detail", "darwin cannot replace a route, so this one was not installed")
			}
		}
		return errRouteSkipped
	}
	installed := routeKey{destination: r.Destination, scoped: p.scopeRoute(r)}
	// a key another program held when an earlier add of this pass was
	// refused is this process's own now, so the next dump has to report it
	delete(p.occupied, installed)
	delete(p.refused, installed)
	p.ours[p.owned(r, installed)] = true
	// Recorded only after the write lands, and only for a route that actually
	// carries the scope. An entry for a route that was never installed would
	// make decodeRoute report an unscoped route as carrying a source it does
	// not have, and the diff would then leave a plain route in place forever.
	if p.scopeRoute(r) {
		p.scoped[r.Destination] = r.Source
	}
	if r.Cover {
		p.covering[installed] = true
	}
	if loop {
		p.holds[r.Destination] = true
	}
	return nil
}

// holder names the route another program holds at an unscoped key, which an
// exact lookup of that key answers.
func (p *routePlatform) holder(destination netip.Prefix) string {
	mask, _ := prefixMask(destination)
	held, err := p.host.Lookup(destination.Addr(), mask)
	if errors.Is(err, ErrNoDefaultRoute) {
		// ESRCH, the route gone between the refusal and the lookup
		return "nothing any more"
	}
	if err != nil {
		return "unknown: " + err.Error()
	}
	return p.describe(destination, held.Gateway, held.Index)
}

// describe names a route as route(8) prints one: its destination, its next
// hop where it has one and its interface
func (p *routePlatform) describe(destination netip.Prefix, gateway netip.Addr, index int) string {
	if gateway.IsValid() {
		return fmt.Sprintf("%s via %s on %s", destination, gateway, p.deviceName(index))
	}
	return fmt.Sprintf("%s on %s", destination, p.deviceName(index))
}

// deviceName is the name of the interface at index, its index where the host
// names none
func (p *routePlatform) deviceName(index int) string {
	if device, err := p.host.InterfaceName(index); err == nil {
		return device
	}
	return fmt.Sprintf("interface %d", index)
}

// lookups answers each read by the unbound longest match, as a send naming
// no interface meets it (rt_lookup_common in bsd/net/route.c). Only the
// overlay's reads reach it, since nothing here asks under a mark. No route at
// all is ENETUNREACH, as routeGet answers it.
func (p *routePlatform) lookups(reads []RouteRead) ([]BatchAnswer, error) {
	answers := make([]BatchAnswer, len(reads))
	for i, read := range reads {
		held, err := p.host.Lookup(read.Destination, netip.Addr{})
		if errors.Is(err, ErrNoDefaultRoute) {
			answers[i].Err = fmt.Errorf("kernel: look up the route to %s: %w", read.Destination, unix.ENETUNREACH)
			continue
		}
		if err != nil {
			return nil, err
		}
		answers[i].Route = MatchedRoute{Prefix: held.Prefix, Type: "unicast", NextHops: []NextHop{{Device: p.deviceName(held.Index), Gateway: held.Gateway}}}
		if held.Reject {
			answers[i].Route.Type = "unreachable"
		}
	}
	return answers, nil
}

func (p *routePlatform) judge(prefix netip.Prefix, answer BatchAnswer) (string, bool) {
	return judgeRoute(prefix, answer, p.rt.Interface)
}

// scopeRoute decides whether a route is installed with RTF_IFSCOPE. A scoped
// route answers a socket bound to this interface or to an address on it, and a
// send naming neither only where its longest unscoped match leaves by this
// interface (rt_lookup_common in bsd/net/route.c).
// Anything it leaves unscoped is reachable from the Mac without every program
// binding first, which is the split tailscale makes on the same machine: its
// exit-node default is scoped to its utun, its 100.64/10 is not.
func (p *routePlatform) scopeRoute(r Route) bool {
	if p.heldApart(r) {
		return false
	}
	if p.hosts.unknown {
		return true
	}
	// Row L6: a route of the mesh's outside the overlay beneath an unscoped route
	// of the host's longer than /0 on another interface goes in scoped, so an
	// unbound lookup ends by the host's route there as Linux's rule 5410 ends
	// it, in mode off and in a covered family alike, a member of the cover among
	// them
	if _, ok := p.hosts.beneath(r, p.overlay); ok {
		return true
	}
	if r.Cover {
		// no member holds a zero address, so a socket scoped to an interface
		// falls back past it to the host's zero-address route
		// (TestZMeasureTheZeroFreeCoverKeepsABoundSocket), and cutHoles cuts it
		// around an endpoint whose host route is another, shorter route
		return false
	}
	if standsInForASource(r) || holdsAgainstTheFIB(r) {
		return true
	}
	if slices.Contains(p.covered, familyOf(r.Destination.Addr())) {
		return false
	}
	return schema.CapturesTheMachine(r.Destination, p.overlay)
}

// interface scope is the only thing on this platform that draws the
// distinction a source prefix draws.
func standsInForASource(r Route) bool { return r.Source.IsValid() }

// a hold is a reject route, and this FIB is the only one the machine has, so
// unscoped it shadows whatever else could still reach the prefix, for the life
// of the process if this node originates it. An overlay hold is there to
// shadow that and is no such hold.
func holdsAgainstTheFIB(r Route) bool { return r.Unreachable }

// heldApart reports an overlay hold, which goes on lo0 in the rejects' shape:
// a hold with no source at a key of the overlay in force or at one this
// process held a hold at
func (p *routePlatform) heldApart(r Route) bool {
	return r.Unreachable && !r.Scoped && !r.Source.IsValid() &&
		(p.holds[r.Destination] || p.overlaid[r.Destination])
}

// rewritesOwnRoutes stands for XNU's rewrite of a host route out of the tun at
// an address of the tun's, a hold or a reachable one, scoped or not. In IPv6
// it moves the route onto lo0 (nd6_rtrequest in bsd/netinet6/nd6.c), where
// decodeRoute does not read it as ours, and the next add of it deletes it and
// goes in again (in6_addroute in bsd/netinet6/in6_rmx.c), which wakes the next
// pass. In IPv4 it marks the route RTF_LOCAL (in_addroute in
// bsd/netinet/in_rmx.c), which skipRouteFlags skips, so every later add of it
// meets EEXIST.
func (p *routePlatform) rewritesOwnRoutes() {}

// ownKey is a key of ours: a route's key, and whether it is a host route,
// which the kernel keys apart from a hold on lo0 at its address
type ownKey struct {
	routeKey
	host bool
}

// owned is r's ownKey at key: a full-length route out of the tun goes in as a
// host route (routeMessage)
func (p *routePlatform) owned(r Route, key routeKey) ownKey {
	return ownKey{routeKey: key, host: r.Destination.IsSingleIP() && !p.heldApart(r)}
}

func (p *routePlatform) DelRoute(r Route) error {
	_, installed := p.scoped[r.Destination]
	if r.Source.IsValid() && !installed {
		// Nothing was installed for a source this backend cannot express, and
		// the FIB holds no source, so deleting what is left after dropping it
		// would take out whatever else holds that destination. For the
		// announced default that is the machine's own default route.
		//
		// The reconciler's own delete list cannot reach this: it holds only
		// routes the dump reported, and the dump attaches a source only from
		// p.scoped, so installed is true for every one of them. It is here
		// because the cost of being wrong about that is the whole machine's
		// routing, and because withdraw and the tests reach DelRoute directly.
		//
		// The answer comes from what this process recorded at install rather
		// than from asking the kernel which addresses are on the interface
		// now. An address removed between install and withdraw would otherwise
		// make this report success without deleting, and the route would then
		// be undeletable for the life of the process.
		return nil
	}
	message, err := p.routeMessage(unix.RTM_DELETE, r)
	if err != nil {
		return err
	}
	// The kernel keys a scoped route separately from the unscoped route to the
	// same destination, so the delete has to carry the flag the dump reported
	// for this route. Re-deriving it from the destination would make every
	// withdrawal of an unscoped default take out the scoped route instead and
	// leave the unscoped one, which the next pass then tries to delete again.
	if r.Scoped {
		message.Flags |= unix.RTF_IFSCOPE
	}
	if err := p.sock.WriteRoute(message); err != nil && !gone(err) {
		return err
	}
	// Dropped only once the route is gone, so a failed delete leaves the entry
	// and the next pass decodes the route and tries again. The record follows
	// the scope of the route that was withdrawn rather than the scope this
	// backend would have chosen for it: an unscoped route to a destination
	// that also holds a scoped one would otherwise wipe the scoped route's
	// source, and the next pass would tear that route down and reinstall it.
	withdrawn := routeKey{destination: r.Destination, scoped: r.Scoped}
	delete(p.ours, p.owned(r, withdrawn))
	if r.Scoped {
		delete(p.scoped, r.Destination)
	} else if p.heldApart(r) {
		delete(p.holds, r.Destination)
	}
	delete(p.covering, withdrawn)
	delete(p.occupied, withdrawn)
	return nil
}

// skipRoute reports a route this backend will not install, once per route
// rather than once per pass, naming why. errRouteSkipped rather than a failure
// is deliberate: the reconciler would otherwise retry with backoff forever
// over something no retry can fix, and the mesh's own table still forwards it.
func (p *routePlatform) skipRoute(r Route, why string) error {
	if p.skipped.mark(Route{Destination: r.Destination, Source: r.Source}) {
		slog.Warn("kernel is leaving a route uninstalled: "+why,
			"destination", r.Destination, "source", r.Source)
	}
	return errRouteSkipped
}

// skipSourceSpecific is the case that reaches skipRoute most: the darwin FIB
// holds one source per destination, so a second source or a plain route
// competing with a source-specific one at the same destination cannot be
// expressed at all.
func (p *routePlatform) skipSourceSpecific(r Route) error {
	return p.skipRoute(r, "the darwin FIB holds one source per destination")
}

// passAddrs is Addrs for one reconcile pass, read once however many routes
// ask. A failure is not cached, so the next asker retries it, which is how a
// transient dump failure recovers.
func (p *routePlatform) passAddrs() ([]netip.Prefix, error) {
	if p.assignedAt {
		return p.assigned, nil
	}
	assigned, err := p.Addrs()
	if err != nil {
		return nil, err
	}
	p.assigned, p.assignedAt = assigned, true
	return assigned, nil
}

func (p *routePlatform) Addrs() ([]netip.Prefix, error) {
	if p.addrs != nil {
		return p.addrs()
	}
	assigned, err := p.host.Addresses(p.index)
	if err != nil {
		return nil, fmt.Errorf("kernel: read the addresses of %s: %w", p.rt.Interface, err)
	}
	return assigned, nil
}

// interfaceAddrs reports every address on the interface, whoever put it there,
// which the reconciler needs to decide that a configured address is
// already present. It removes nothing and decides nothing.
func interfaceAddrs(index int, rib []byte) ([]netip.Prefix, error) {
	messages, err := route.ParseRIB(route.RIBTypeInterface, rib)
	if err != nil {
		return nil, fmt.Errorf("kernel: parse the address dump: %w", err)
	}
	var out []netip.Prefix
	for _, message := range messages {
		am, ok := message.(*route.InterfaceAddrMessage)
		if !ok || am.Index != index || len(am.Addrs) <= unix.RTAX_IFA {
			continue
		}
		address, ok := addressFromRouteAddr(am.Addrs[unix.RTAX_IFA])
		if !ok {
			continue
		}
		mask, ok := addressFromRouteAddr(am.Addrs[unix.RTAX_NETMASK])
		if !ok || mask.BitLen() != address.BitLen() {
			continue
		}
		bits, ok := maskBits(mask)
		if !ok {
			continue
		}
		// an assigned address keeps its host bits, so the prefix is not masked.
		prefix := netip.PrefixFrom(address, bits)
		if !prefix.IsValid() {
			continue
		}
		out = append(out, prefix)
	}
	return out, nil
}

// AddAddr puts one configured address on the device. Which ioctl that is, and
// which control socket carries it, is the host's business. See
// runningKernel.Assign.
func (p *routePlatform) AddAddr(prefix netip.Prefix) error {
	return p.host.Assign(true, p.rt.Interface, prefix)
}

// DelAddr removes one address, and is reached only for an address the
// reconciler added itself in this process lifetime. An address that is already
// gone is not a failure: the next pass would do nothing about it either.
func (p *routePlatform) DelAddr(prefix netip.Prefix) error {
	if err := p.host.Assign(false, p.rt.Interface, prefix); err != nil && !gone(err) {
		return err
	}
	return nil
}

// where is the interface itself: darwin has one FIB and no routing tables.
func (p *routePlatform) where(Table) string { return "interface " + p.rt.Interface }

func (p *routePlatform) retable(Table) {}

// cover takes the pass's input to scopeRoute. A covered family's zero route
// goes in as members since a plain default out of the tun unscoped meets
// EEXIST beside the host's own, and scoped it carries only a socket bound to
// the tun or to an address of it.
func (p *routePlatform) cover(overlay []schema.Prefix, families, bare []Family, hosts hostTable) {
	p.overlay, p.overlaid, p.covered, p.bare, p.hosts = overlay, keySet(overlayKeys(overlay)), families, bare, hosts
}

// keySet is keys as a set
func keySet(keys []netip.Prefix) map[netip.Prefix]bool {
	out := make(map[netip.Prefix]bool, len(keys))
	for _, key := range keys {
		out[key] = true
	}
	return out
}

// scopes is scopeRoute as the diff reads it.
func (p *routePlatform) scopes(r Route) bool { return p.scopeRoute(r) }
