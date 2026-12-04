// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

// Package kernel mirrors the mesh forwarding table into the host's routing
// table. It is a one-way reconciler: internal/netstack keeps owning the
// forwarding decision and this package only teaches the kernel which packets
// to hand to the TUN, so every route it installs points at the device, but
// for the holds and throw routes on linux, which name no device of the
// mesh's, an IPv6 one dumping lo, and the peer in a snapshot entry never
// selects a kernel next hop.
//
// # Ownership
//
// On linux, every route this package installs lives in the table cap.table
// names and carries its rt_proto, and each points out of the mesh device but
// for the holds and throw routes, which name no device of the mesh's, an IPv6
// one dumping lo. Those together are the ownership marker. darwin has neither
// tables nor rt_proto, so ownership there is the interface and the shape of
// the route. See platform_darwin.go. The reconciler reads back only routes
// matching that marker, deletes only routes it read back that way, and stamps
// rtm_protocol on every RTM_DELROUTE so the kernel itself refuses to remove a
// route belonging to another protocol. The policy rules it writes are the ones
// it derives, each carrying the same rt_proto as FRA_PROTOCOL, and it reads
// back and deletes only those. It never touches another table, a route written
// by another protocol, a route out of another device, a policy rule of another
// protocol, a neighbor entry, or anything at all in the main table. Routes a
// previous instance of this process left behind carry the same marker and are
// therefore adopted, then withdrawn on the first pass if the mesh no longer
// wants them.
//
// Installation asks for the route exclusively, so a key another writer already
// holds in that table is left alone and reported once rather than taken
// over. A replace compares neither rtm_protocol nor the route type, so it
// would take the route another writer holds at that key. Give the reconciler a
// table no other daemon writes all the same, or the routes it declines to
// fight over are routes the mesh wanted.
//
// Addresses are narrower still. Only an address this reconciler added itself,
// in this process lifetime, is ever removed again, while an address that was
// already on the link belongs to whoever put it there.
//
// # Failure
//
// Every step reports its netlink errors rather than swallowing them, and a
// failed pass is retried with capped exponential backoff. Ordinary steps are
// independent after sourced protection is installed. A sourced failure disarms
// positive admission and still repairs the independent fallback switch. Every
// apply is idempotent and recomputes the difference against a fresh kernel dump.
package kernel

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/sadr"
	"ranet3.com/pkgs/ranet3/schema"
)

const (
	// reservedTable and lastByteTable bracket the rtnetlink table numbers the
	// kernel keeps for itself: 253 default, 254 main, 255 local. Named here
	// rather than taken from unix.RT_TABLE_DEFAULT because this file builds on
	// darwin too.
	reservedTable = 253
	lastByteTable = 255
	// protocolStatic is RTPROT_STATIC, which systemd-networkd stamps on every
	// route and rule it installs. It is the highest protocol number this
	// reconciler must not claim, and it is named here for the same reason the
	// tables above are.
	protocolStatic = 4
	// defaultIPv6Metric is IP6_RT_PRIO_USER, what the kernel stamps on an
	// IPv6 route that arrives without RTA_PRIORITY. The reconciler sends it
	// explicitly instead, so a dump reports back exactly what it installed.
	defaultIPv6Metric = 1024
)

// ErrUnsupported is a platform's refusal of what it does not implement, New and
// WatchNetwork everywhere but linux and darwin, DumpRules and RouteGetBatch
// everywhere but linux, and the route lookups RouteGet does not make
var ErrUnsupported = errors.New("kernel: unsupported on this platform")

// ErrMeshFailed is the cause a daemon cancels Run's context with once the
// mesh's tun is gone, for which withdraw can leave the kill switch
var ErrMeshFailed = errors.New("kernel: the mesh failed")

// errRouteSkipped distinguishes a route that was deliberately not installed
// from one that was, and from a transient failure. It covers a route the
// platform cannot represent and a key another writer already holds. The
// reconciler neither counts it as added nor retries with backoff: counting it
// would report the opposite of what the kernel holds, and backing off would
// stand down over something no retry can fix. The install is still attempted
// on the next pass, because the route stays in the diff until it is there.
var errRouteSkipped = errors.New("kernel: route was not installed")

// Table is the cap.table capability, parsed straight out of the file: the
// routing table this reconciler owns and everything it writes into it.
// Writing the block turns the reconciler on, so a deployment configuring its
// routes externally writes no cap.table and gets no reconciler. Every field is
// checked by Validate, which the loader calls, and again by New and by
// SetTable on a reload.
type Table struct {
	// ID is the routing table the reconciler owns. Zero uses DefaultTable.
	ID schema.TableID `yaml:"id,omitempty" json:"id,omitempty" toml:"id,omitempty"`
	// Proto is the rt_proto stamped on every installed route, and the marker
	// separating this reconciler's routes from everyone else's. Zero uses
	// DefaultProtocol.
	Proto uint8 `yaml:"proto,omitempty" json:"proto,omitempty" toml:"proto,omitempty"`
	// Addresses are assigned to the device when absent and removed again at
	// shutdown or when a reload stops assigning them. Only addresses the
	// reconciler added itself are ever removed.
	Addresses []schema.Prefix `yaml:"addresses,omitempty" json:"addresses,omitempty" toml:"addresses,omitempty"`
	// AssignAnnounced assigns every prefix cap.route announces as well, which
	// is the locally originated address an operator otherwise configures by
	// hand. A default is announced and never assigned, so it is skipped.
	AssignAnnounced bool `yaml:"localize,omitempty" json:"localize,omitempty" toml:"localize,omitempty"`
	// Reconcile is the periodic sweep correcting drift nothing announced.
	// Zero uses DefaultReconcileInterval, and any other value under
	// schema.MinPassInterval is refused.
	Reconcile schema.Duration `yaml:"reconcile,omitempty" json:"reconcile,omitempty" toml:"reconcile,omitempty"`
	// CaptureGrace is how long a route that would carry this machine's own
	// traffic, an announced default above all, stays installed after the last
	// live session went away. Such a route is never installed before one has
	// been live and comes back on the next one, so this only sets how long a
	// node waits before falling back to its own uplink. Zero uses
	// DefaultCaptureGrace.
	CaptureGrace schema.Duration `yaml:"grace,omitempty" json:"grace,omitempty" toml:"grace,omitempty"`
	// Sourced names the IPv6 destinations with a separate table id
	Sourced *Sourced `yaml:"sourced,omitempty" json:"sourced,omitempty" toml:"sourced,omitempty"`

	// mode is cap.exit, which the file writes beside cap.table and the
	// reconciler runs with it, nil in mode off. It is unexported so the file
	// never spells it under cap.table.
	mode *ExitMode
	// pathSource is the outer source cap.exit via's path is sent from, which
	// the pass resolves each SID from as the dataplane does, invalid outside
	// mode 3
	pathSource netip.Addr
	// ownAnnounced is the accepted file's unsourced own announcements, less
	// unroutable and egress-advertised prefixes, for sourced admission.
	ownAnnounced []netip.Prefix
}

// WithMode is t running cap.exit's mode, mode off where m is nil
func (t Table) WithMode(m *ExitMode) Table {
	t.mode = nil
	if m != nil {
		mode := *m
		t.mode = &mode
	}
	return t
}

// Mode is cap.exit as t runs it, nil in mode off
func (t Table) Mode() *ExitMode { return t.mode }

// writesFallback is whether t's mode writes the kill switch
func (t Table) writesFallback() bool { return t.mode != nil && t.mode.Refuses() }

// Runtime holds what the reconciler reads from outside cap.table: the device
// the mesh actually got and the addresses this node's transport has to keep
// reaching, which only a running node knows, and what other capabilities
// write, the prefixes cap.route announces among them, and the overlay.
type Runtime struct {
	// Interface is the TUN device every installed route points at, named as
	// the kernel named it (netstack.Mesh.Name, not the requested name).
	Interface string
	// Underlay names the addresses this node's own transport has to keep
	// reaching, the trust document's literal endpoints and each running
	// dialer's last resolved address. A pass beside a Selection asks once,
	// with Sends, and cuts each address out of the routes a datagram to it
	// would not reach past, and EndpointsChanged wakes one where either may
	// answer otherwise. linux opens no selection and keeps the underlay out
	// with a socket mark instead.
	Underlay func() []netip.Addr
	// Announced carries the prefixes cap.route announces, which
	// Table.AssignAnnounced puts on the device beside the addresses written
	// here, and one schema.CapturesTheMachine counts makes this node an exit.
	// SetTable replaces it on a reload.
	Announced []netip.Prefix
	// Overlay is the overlay, nil where it is not written, which
	// schema.CapturesTheMachine reads to tell a route that counts as a default
	// from a subnet. SetTable replaces it on a reload.
	Overlay []schema.Prefix
	// Classes is cap.egress translate, nil without cap.egress, which a pass
	// reads to warn of an address on the tun it does not own whose network
	// meets ConnectedNoneClass. A reload never changes it, since it refuses every
	// change of cap.egress.
	Classes []egress.Class
	// Advertised is the prefixes cap.egress advertises for the LANs behind
	// this node, masked, which the speaker originates beside cap.route's while
	// cap.egress stands behind them, and which are no prefixes of this node's
	// own. A reload never changes it, since it refuses every change of
	// cap.egress.
	Advertised []netip.Prefix
	// EgressSegment says cap.segment holds an egress segment, which makes this
	// node an exit. A reload never changes it, since it refuses adding the
	// first egress segment and removing the last.
	EgressSegment bool
	// Sessions reports how many of this node's mesh sessions have recently
	// proved their peer is there. Until one has, and once none has for
	// Table.CaptureGrace, no route that would carry this machine's own
	// traffic is installed: see captureLiveness, which is the whole of why.
	// Nil installs every route the mesh announces as soon as it announces it,
	// which is right for a reconciler in mode off driven by something that
	// has no sessions, and New and SetTable refuse cap.exit with it. It is
	// here rather than in the capability because no operator writes it down.
	Sessions func() int
	// Sends reports where the live sessions send their underlay now, each
	// with the source and interface its datagrams carry. Nil reports none
	Sends func() []Send
	// Host is the machine this reconciler reads and writes, nil for the one
	// this process is running on, as a daemon passes. A test hands
	// in a recorded routing table so the path from a configuration file to a
	// route on the wire can be run without a kernel (see Host). Only the darwin
	// backend reads it.
	Host Host
	// Events records every pass that changed the kernel, skipped a route it had not skipped before, followed a reload or failed
	// nil records nothing
	Events *events.Bus
	// Network reads the host's network outside the mesh as the network watch last read it, which a pass in exit mode derives its rules from
	// NetworkChanged wakes the loop for it, and nil reads the zero state
	Network func() NetworkState
	// Resolvers reads the DNS servers systemd-resolved queries through one
	// link each, which a pass under fallback = "none" names where they lie
	// beyond the LAN, and nil reads none
	Resolvers func() ([]LinkResolver, error)
	// Selection is the underlay's selection, which darwin opens and linux and
	// ios do not. A pass reads its last generation once and cuts each endpoint
	// out of the routes a datagram to it would not reach past (see cutHoles),
	// and each generation whose candidate routes changed wakes a pass. Nil cuts
	// and wakes nothing
	Selection UnderlaySelection
}

// UnderlaySelection is the underlay's selection as the reconciler reads it
type UnderlaySelection interface {
	// Changed is signaled once a generation whose candidate routes changed is published, several coalesced into one
	Changed() <-chan struct{}
	// table is the generation published last
	table() hostTable
	// holdOverlay hands it the overlay in force, whose holds the platform writes apart from the tun are ranet3's own and no candidate
	holdOverlay(overlay []schema.Prefix)
}

// Assigned is every address the reconciler puts on the device: the ones
// written in the capability and, when it asks for them, the prefixes
// cap.route announces. It is exported because a segment this node answers for
// must not also be an address it carries, and that check spans two
// capabilities and so is made where the file is read.
//
// A default is announced, never assigned: an exit originates "::/0" from its
// transit prefix, and assigning it would try to put "::/0" on the device on
// every pass and fail on every one. The test is the address rather than the
// prefix length, because a prefix length says nothing about whether an address
// can be assigned. Validate refuses every other zero-length spelling.
func (t Table) Assigned(announced []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	seen := make(map[netip.Prefix]bool)
	add := func(prefix netip.Prefix) {
		if !prefix.IsValid() || prefix.Addr().IsUnspecified() || seen[prefix] {
			return
		}
		seen[prefix] = true
		out = append(out, prefix)
	}
	for _, prefix := range t.Addresses {
		add(prefix.Prefix)
	}
	if t.AssignAnnounced {
		for _, prefix := range announced {
			add(prefix)
		}
	}
	return out
}

// Validate refuses a capability this reconciler could not honor, naming the
// field as the operator wrote it. It runs where the file is read, so a node
// that has no reconciler on this platform still refuses a table it could not
// have owned.
func (t Table) Validate() error {
	if t.Proto != 0 && t.Proto <= protocolStatic {
		// rtnetlink reserves 0 through 3 for unspec, redirect, kernel and
		// boot, and 4 is the static protocol systemd-networkd stamps on the
		// rules it installs. Claiming any of them makes this reconciler's
		// routes indistinguishable from somebody else's, and since a rule pass
		// deletes every rule carrying this protocol that it does not derive and
		// could have written, claiming 4 deletes every such static rule on the
		// host.
		return fmt.Errorf("kernel: cap.table proto %d is reserved for the kernel and for networkd, use 5 through 255", t.Proto)
	}
	if id := uint32(t.ID); id >= reservedTable && id <= lastByteTable {
		// rtnetlink reserves 253, 254 and 255 for default, main and local, and
		// nothing above 255 at all: the linux backend sends RT_TABLE_UNSPEC
		// plus a 32-bit RTA_TABLE for those, which is how a table id like
		// 51820 reaches the kernel. Nothing else here would refuse a route in
		// main, and an announced default is installed unscoped on linux, so
		// the reconciler would put the whole machine's default out of the tun
		// and take the ESP underlay with it.
		return fmt.Errorf("kernel: cap.table id %d is reserved, use anything else from 1 to %d", id, ^uint32(0))
	}
	for i, prefix := range t.Addresses {
		// An entry left at zero, or an address under a length it cannot
		// carry, has no spelling, so a capability built with one renders to a
		// file nothing loads.
		if !prefix.IsValid() {
			return fmt.Errorf("kernel: cap.table addresses entry %d is not a prefix", i+1)
		}
		// Assigning the unspecified address is not something an interface can
		// do, and Assigned skips it, so taking the entry and dropping it
		// silently is the one outcome that tells the operator nothing.
		if prefix.Addr().IsUnspecified() {
			return fmt.Errorf("kernel: cap.table addresses %s is not an address an interface can carry", prefix)
		}
		// Its own message rather than the announcement's: an entry here is
		// assigned to an interface, never announced, so "write ::/0 if that is
		// what you mean" is advice the check above rejects.
		if prefix.Bits() == 0 {
			return fmt.Errorf("kernel: cap.table addresses %s has no prefix length, and an interface carries an address under one", prefix)
		}
	}
	if t.Reconcile < 0 {
		return fmt.Errorf("kernel: cap.table reconcile %s is not an interval", t.Reconcile)
	}
	if t.Reconcile > 0 && t.Reconcile.Duration() < schema.MinPassInterval {
		return fmt.Errorf("kernel: cap.table reconcile %s is shorter than %s", t.Reconcile, schema.MinPassInterval)
	}
	if t.CaptureGrace < 0 {
		return fmt.Errorf("kernel: cap.table grace %s is not an interval", t.CaptureGrace)
	}
	if t.CaptureGrace > 0 && t.CaptureGrace.Duration() < MinCaptureGrace {
		return fmt.Errorf("kernel: cap.table grace %s is shorter than %s, which the reconciler cannot honor: the sessions' liveness is sampled once a pass and a pass reads the routing table",
			t.CaptureGrace, MinCaptureGrace)
	}
	if t.Sourced != nil {
		mesh := t.ID
		if mesh == 0 {
			mesh = DefaultTable
		}
		if err := t.Sourced.validate(mesh); err != nil {
			return err
		}
	}
	if t.mode != nil {
		return t.mode.Validate()
	}
	return nil
}

// RouteSource is the seam onto internal/netstack: one coalesced wake-up per
// batch of changes on a channel of the reconciler's own, and one consistent
// view per reconcile pass. Reconciling from snapshots rather than from an event
// stream lets a missed wake-up, a restart and outside interference all converge
// on the same state. Resolve answers a lookup as the dataplane makes it, which
// mode 3 reads each SID of cap.exit via by.
type RouteSource interface {
	Changes() <-chan struct{}
	Snapshot() []sadr.Route[*netstack.Peer]
	Resolve(src, dst netip.Addr) (*netstack.Peer, netstack.Verdict, netstack.Match)
}

// InstalledSink is told the reconciler's routes the kernel may hold. The
// reconciler tells a route source that implements it, on the reconciler's
// goroutine, after each pass and after each withdrawal that listed the routes.
// A pass tells each route of the reconciler's record of what it installed and
// each add the kernel answered with an error since the last listing, and a
// withdrawal each route whose delete failed.
type InstalledSink interface {
	Installed(routes []Route)
}

// Route is one kernel route the reconciler manages, and simultaneously the
// diff key: the table, the protocol and the next hop are the same for every
// route it installs, so two routes with equal fields are the same route.
type Route struct {
	// Destination is canonical: masked and zoneless.
	Destination netip.Prefix
	// Source is RTA_SRC, invalid for an ordinary route. IPv6 only, because
	// the IPv4 FIB has no source-specific lookup.
	Source netip.Prefix
	// Metric is RTA_PRIORITY as the kernel holds it, never the zero that
	// means "your default" on the way in.
	Metric uint32
	// Scoped is set by the darwin backend on a route the kernel keys by
	// interface scope as well as by destination, so a withdrawal can name the
	// one it read back rather than re-deriving it. An unscoped route and a
	// scoped one to the same destination are different keys, and deleting by
	// destination alone removes whichever the flag happens to select.
	Scoped bool
	// Unreachable holds a prefix rather than carrying it, as
	// RFC 8966 section 3.5.4 requires of a retracted route until it is
	// flushed. Without it the entry leaves the table and a packet for that
	// prefix follows a shorter one instead, which on a node holding a default
	// is straight back out to the neighbor that just retracted it.
	Unreachable bool
	// Throw is RTN_THROW, which ends the lookup in this table with no answer,
	// so the rule walk goes on to the next rule. It is never set with
	// Unreachable.
	Throw bool
	// Cover marks a member of the zero-free cover a zero route goes in as (see
	// coverDefaults). It is scoped only beneath a route of the host's, as row
	// L6, and a dump reads it back only for a member this process installed.
	Cover bool
}

func (r Route) String() string {
	kind := ""
	if r.Unreachable {
		kind = " unreachable"
	}
	if r.Throw {
		kind = " throw"
	}
	if r.Cover {
		kind = " cover"
	}
	if r.Source.IsValid() {
		return fmt.Sprintf("%s from %s metric %d%s", r.Destination, r.Source, r.Metric, kind)
	}
	return fmt.Sprintf("%s metric %d%s", r.Destination, r.Metric, kind)
}

// auditor is implemented by a platform that can report other writers in the
// space this reconciler is about to take over. A platform that cannot answer
// does not implement it.
type auditor interface {
	// foreignWriters returns each protocol already writing into the space,
	// labeled for an operator rather than numbered, since the numbering is
	// the platform's own registry.
	foreignWriters() ([]string, error)
}

// ruler is implemented by a platform that has a policy routing engine. linux
// has FIB rules and 2^32 tables. darwin has one FIB and neither. A mobile
// tunnel provider is handed a list of routes to include and exclude and never
// sees a table at all. A platform without one does not implement this, and its
// reconciler writes no rule and leaves out the throw rows only a rule reads,
// and the overlay holds too unless it writes them apart from the tun
// (holdKeyer).
//
// What the rules express is portable even where the mechanism is not: the
// underlay set apart, on linux by a mark the derived rules read, and the
// overlay and this node's own sources sent into the mesh, as routing.md's
// "Where a lookup ends on Linux" gives. darwin installs a source-specific route
// only where its source prefix holds an address of the tun, and that one, and
// every route schema.CapturesTheMachine counts in a family cap.exit does not
// cover, scoped to the tun instead, so an unbound send meets them only where
// its longest unscoped match leaves by the tun.
// See the platform notes in pkgs/raweb3/pages/docs/platforms.md.
type ruler interface {
	// Rules returns only the rules carrying this reconciler's protocol.
	Rules() ([]Rule, error)
	AddRule(Rule) error
	// DelRule treats a rule that is already gone as success.
	DelRule(Rule) error
}

// looker is implemented by a platform that answers route lookups in the
// namespace it writes: linux by RouteGetBatch, darwin by the unbound longest
// match
type looker interface {
	lookups([]RouteRead) ([]BatchAnswer, error)
}

// platform is the kernel surface the reconciler drives. Everything above it is
// portable and syscall-free, so the diff is testable against a
// fake kernel.
type platform interface {
	// Routes returns only the routes carrying the reconciler's protocol, in
	// its table, out of its interface.
	Routes() ([]Route, error)
	// where names the space this platform gives a reconciler to own.
	where(Table) string

	AddRoute(Route) error
	// DelRoute treats a route that is already gone as success.
	DelRoute(Route) error
	// Addrs returns every address on the interface, whoever put it there.
	Addrs() ([]netip.Prefix, error)
	AddAddr(netip.Prefix) error
	DelAddr(netip.Prefix) error
	// Notify carries one coalesced wake-up per batch of kernel notifications
	// touching what the reconciler holds: on linux a route in its table, an
	// address of its tun, a deleted rule of its protocol, or another writer's
	// deletion of the table inet ranet3, a flag set on it or a change to the
	// kill switch's chains and sets, on darwin a route of its interface or of
	// lo0, where its kill switch and overlay holds are.
	Notify() <-chan struct{}
	// retable takes the capability a reload installed, on the id and proto the platform was opened with
	retable(Table)
	Close() error
}

// Rule is one policy rule the reconciler derives, in one family. It is
// compared with ==, so every field is part of the key: the kernel matches a
// delete against the selectors it is given, and two rules differing in any of
// them are two entries, but for a goto's target, the invert flag and an exact
// mark's mask spelled as all ones, which the kernel does not tell apart.
//
// A rule this reconciler owns looks up a table, jumps to a later priority,
// does nothing or, under cap.exit fallback = "none", fails the lookup as
// unreachable. No other rule of its own refuses an address, only an
// unreachable, blackhole or prohibit route of a table it looks up.
type Rule struct {
	// action is the rule's FR_ACT, a lookup in Table at its zero value
	action ruleAction
	// target is FRA_GOTO, the priority a goto jumps to, and zero for any other action.
	target uint32
	// suppress is FRA_SUPPRESS_PREFIXLEN, which refuses a lookup's answer of
	// that length or shorter, but never an unreachable, blackhole or prohibit
	// one.
	suppress Suppress
	// invert is FIB_RULE_INVERT, oif FRA_OIFNAME and l3mdev FRA_L3MDEV, which
	// no derived rule holds. A rule of this reconciler's protocol another writer
	// gave one reads back unequal to every derived rule, so the pass deletes it,
	// naming the device and the l3mdev the kernel compares on a delete. The
	// kernel compares no invert flag there, so where an inverted copy sits behind
	// the derived rule the delete takes the derived rule, and the next pass
	// deletes the copy and adds the derived rule back.
	invert bool
	oif    string
	l3mdev bool
	// To is FRA_DST and From is FRA_SRC, each optional
	To, From schema.Prefix
	// FWMark and FWMask are FRA_FWMARK and FRA_FWMASK. Both zero means the
	// rule does not select on a mark. A nonzero mask selects even a zero mark,
	// while an absent mask with a nonzero mark is an exact match.
	FWMark, FWMask uint32
	// IIF is FRA_IIFNAME, the device a packet arrived on, empty for any
	IIF string
	// Table is the table a lookup reads
	Table schema.TableID
	// Priority is FRA_PRIORITY, the rule's position in the list
	Priority uint32
	Family   Family
}

// ruleAction is a rule's FR_ACT, as far as this reconciler writes one.
type ruleAction uint8

const (
	// actionLookup is FR_ACT_TO_TBL, a lookup in the rule's table.
	actionLookup ruleAction = iota
	// actionGoto is FR_ACT_GOTO, a jump to the rule's target.
	actionGoto
	// actionNop is FR_ACT_NOP, a rule a goto lands on.
	actionNop
	// actionUnreachable is FR_ACT_UNREACHABLE, which fails the lookup with
	// ENETUNREACH.
	actionUnreachable
)

// String is the action as `ip rule` spells it
func (a ruleAction) String() string {
	switch a {
	case actionGoto:
		return "goto"
	case actionNop:
		return "nop"
	case actionUnreachable:
		return "unreachable"
	}
	return "lookup"
}

// Suppress is a rule's FRA_SUPPRESS_PREFIXLEN. The zero value suppresses
// nothing, which the kernel holds as -1 and tells apart from a length of 0.
type Suppress struct {
	set  bool
	bits uint32
}

// SuppressUpTo refuses a lookup's answer whose prefix is bits long or shorter,
// but never an unreachable, blackhole or prohibit one.
func SuppressUpTo(bits int) Suppress { return Suppress{set: true, bits: uint32(bits)} }

// Bits is the length, and whether the rule suppresses at all.
func (s Suppress) Bits() (int, bool) { return int(s.bits), s.set }

// Family is an address family, spelled as `ip -4` and `ip -6` name it rather
// than as AF_INET and AF_INET6, which are numbers on one platform and absent
// on the others.
type Family string

const (
	FamilyIPv4 Family = "ipv4"
	FamilyIPv6 Family = "ipv6"
)

// String is the rule as `ip rule` spells it, with its family, which is how
// every log line names one. The table is spelled by name where the kernel
// reserves one, and the family is there because a message about two rules
// that differ only in it identifies neither without it.
func (r Rule) String() string {
	parts := []string{fmt.Sprintf("priority %d", r.Priority)}
	if r.invert {
		parts = append(parts, "not")
	}
	if r.From.IsValid() {
		parts = append(parts, "from "+r.From.String())
	}
	if r.To.IsValid() {
		parts = append(parts, "to "+r.To.String())
	}
	if r.FWMark != 0 || r.FWMask != 0 {
		mark := fmt.Sprintf("fwmark %#x", r.FWMark)
		if r.FWMask != 0 {
			mark += fmt.Sprintf("/%#x", r.FWMask)
		}
		parts = append(parts, mark)
	}
	if r.IIF != "" {
		parts = append(parts, "iif "+r.IIF)
	}
	if r.oif != "" {
		parts = append(parts, "oif "+r.oif)
	}
	if r.l3mdev {
		parts = append(parts, "l3mdev")
	}
	parts = append(parts, "family "+string(r.Family))
	switch r.action {
	case actionGoto:
		parts = append(parts, fmt.Sprintf("%s %d", r.action, r.target))
	case actionNop, actionUnreachable:
		parts = append(parts, r.action.String())
	default:
		parts = append(parts, r.action.String()+" "+r.Table.String())
	}
	if bits, ok := r.suppress.Bits(); ok {
		parts = append(parts, fmt.Sprintf("suppress_prefixlength %d", bits))
	}
	return strings.Join(parts, " ")
}

// dumped is the rule as a dump of the kernel holding it reads, carrying proto:
// a mark with no mask matches every bit, which the kernel stores and dumps as
// a mask of all ones, and a goto or a nop reads no table
func (r Rule) dumped(proto uint8) DumpedRule {
	held := DumpedRule{
		Family: r.Family, Priority: r.Priority, To: r.To.Prefix, From: r.From.Prefix, IIF: r.IIF, OIF: r.oif,
		FWMark: r.FWMark, FWMask: r.FWMask, L3mdev: r.l3mdev, Invert: r.invert,
		Action: r.action.String(), Goto: r.target, Suppress: r.suppress, Protocol: proto,
	}
	if r.FWMark != 0 && r.FWMask == 0 {
		held.FWMask = ^uint32(0)
	}
	if r.action == actionLookup {
		held.Table = uint32(r.Table)
	}
	return held
}

func familyOf(address netip.Addr) Family {
	if address.Is4() {
		return FamilyIPv4
	}
	return FamilyIPv6
}

type Reconciler struct {
	// table is the capability with its defaults filled in, rt what the caller
	// resolved, and addresses what New or SetTable made of the two: the address
	// set the device is to carry.
	table     Table
	rt        Runtime
	addresses []netip.Prefix
	// derived is the rules the last rule pass derived, as another goroutine
	// reads them, and nil while the reconciler holds none
	derived atomic.Pointer[[]Rule]
	// sourcedSources holds the networks whose standing rules read back in the
	// last pass. A later over-cap link adds only refusal, never peer admission.
	sourcedSources map[netip.Prefix]struct{}
	sourcedLimited bool
	// The published sourced view is immutable. A process that never attempts
	// a sourced key allocates neither a view nor a change channel.
	sourcedStatus  atomic.Pointer[SourcedStatus]
	sourcedChanged atomic.Pointer[chan struct{}]

	src  RouteSource
	plat platform

	// owned holds the addresses this reconciler put on the link, the only
	// ones it will ever take off again. An address a previous instance added
	// and left behind is not in here, so it stays: losing an address that
	// turns out to be somebody else's is worse than leaking one.
	owned map[netip.Prefix]bool
	// warnedAddrs is the addresses reported as held by another writer, a
	// window ending with each listing of the tun's addresses
	warnedAddrs warnOnce[netip.Prefix]
	// warnedConnected is the addresses not owned reported as meeting
	// ConnectedNoneClass, a window ending with each listing of the tun's addresses
	warnedConnected warnOnce[netip.Prefix]
	// bare is each family the tun held no address of at the last listing,
	// which a covering platform skips the routes of, tun the addresses it held
	// there, whoever wrote them, and unlisted says the listings since have
	// failed where no other step asked for one
	bare     []Family
	tun      []netip.Prefix
	unlisted bool
	// warned is the routes reported as unrepresentable, a window ending with
	// each snapshot
	warned warnOnce[Route]
	// capturing says whether this pass left a capture installed, the only
	// state whose grace needs a wake-up of its own.
	capturing bool
	// cover is the families the last pass left covered, so a change is
	// reported once.
	cover []Family
	// cutAround is the endpoints the last pass cut out of the mesh's routes,
	// so a change is reported once
	cutAround []netip.Addr
	// beneath is the routes the last pass scoped beneath a route of the
	// host's, as row L6, so a change is reported once
	beneath []netip.Prefix
	// memberless is the zero routes reported as a cover installing nothing of
	// them, a window ending with each covering pass whose dump parsed
	memberless warnOnce[Route]
	// pathDown is the SID of cap.exit via the pass under way found unresolved,
	// invalid while the path stands, and pathVerdict how the table answered it.
	// pathReported is the path as the last pass reported it, so a change is
	// reported once, nil outside mode 3
	pathDown     netip.Addr
	pathVerdict  string
	pathReported *PathStatus

	// rules, keyer, rewriter, sw and fib are the platform's optional halves,
	// set by use with plat: nil where it has no policy engine, writes no hold
	// apart from the tun, keeps a route at an address of the tun's as written,
	// writes no kill switch, and judges no lookup by the route it ends at
	rules    ruler
	keyer    holdKeyer
	rewriter ownRewriter
	sw       switcher
	fib      fibLooker
	// look is the platform's lookups, nil where it answers none, also set by
	// use. lookups holds what the last pass whose batch answered found,
	// lookFailed whether the last batch failed, and installed what the kernel
	// held for this reconciler once the last route pass had applied. All four
	// belong to the reconcile goroutine
	look       looker
	lookups    []Lookup
	lookFailed bool
	installed  map[Route]bool

	// unanswered is each route add the kernel answered with an error since the
	// last route listing that read the kernel, which may have landed. It
	// belongs to the reconcile goroutine.
	unanswered []Route
	// routesListed says the route step of the pass under way listed the kernel's routes, so installed is this pass's own reading,
	// and wanted is the routes that step was handed
	// both belong to the reconcile goroutine
	routesListed bool
	wanted       []Route
	// released says this reconciler's rules held the whole derived set since its last stop, so a down rule beside them is a delete
	// still owed and never a reason to take them down again
	released bool
	// owedLogged is the writes the last warning of owed writes named. It belongs to the reconcile goroutine.
	owedLogged []string
	// standing is the rules of its protocol the last pass or withdrawal left standing, as its listing and its writes read them, nil
	// where that listing failed, so a rule of them the next listing lacks is one another writer deleted, and warnedDeleted is those
	// reported, a window ending with each such listing. Both belong to the reconcile goroutine.
	standing      []Rule
	warnedDeleted warnOnce[Rule]
	// ending guards ended, which Run sets as it takes the last capability SetTable accepted, so a SetTable after it refuses
	// rather than hand a capability no withdrawal reads
	ending sync.Mutex
	ended  bool

	// liveness holds back the routes that would carry this machine's own
	// traffic until the mesh has proved it can carry them. Only the reconcile
	// goroutine touches it, and capture is its answer for the pass now
	// running, sampled once so every route of a pass is judged the same way.
	liveness captureLiveness
	capture  bool
	// now is the clock liveness reads, replaced by a test that drives the
	// grace without sleeping through it.
	now func() time.Time

	// enabled is whether this reconciler is writing to the kernel at all, and
	// wake carries a change of it to the loop. Both are touched from outside
	// the reconcile goroutine, while stopped says the last pass ran stopped and
	// succeeded, and belongs to that goroutine like every field above. It skips
	// no pass: it is kept for the logs, one line when a stop completes and one
	// when the reconciler starts again, which no write of a pass tells, since
	// a stopped pass that puts back another writer's delete writes too.
	enabled atomic.Bool
	wake    chan chan error
	stopped bool
	// dropHold is set by the operator's stop (DropHold) and cleared by a start,
	// and touched from outside the reconcile goroutine
	dropHold atomic.Bool
	// next is the capability SetTable accepted last, which reload wakes the loop to take
	next atomic.Pointer[accepted]
	// A keyed reload keeps the last confirmed table visible until its pass
	// completes, and retains its kernel snapshot until rollback is verified.
	activeReload     chan error
	reloadPrevious   *accepted
	reloadState      *sourcedReloadState
	sourcedTentative *SourcedStatus
	// A failed restoration retains the confirmed snapshot until fresh readback
	// proves it has returned, even when that table has no sourced key.
	sourcedUnverified *sourcedReloadState
	// A refused first key keeps its cleanup owner after the accepted table is restored.
	sourcedCleanup *Sourced
	reload         chan struct{}
	// network carries NetworkChanged to the loop, and gained carries EndpointsChanged
	network, gained chan struct{}
	// firstPass closes once the loop's first pass or withdrawal has ended
	firstPass chan struct{}
	finished  chan struct{}
	// firstPassErr is published before firstPass closes for synchronous starts.
	firstPassErr atomic.Pointer[error]
	// inForce is the last confirmed table as another goroutine reads it.
	inForce atomic.Pointer[Table]
	// reloaded says the pass under way follows a capability the loop took, and belongs to that goroutine
	reloaded bool

	// stats is the last route pass as an operator reads it. The single
	// reconcile goroutine publishes a whole value and a reader takes one, so
	// this needs no lock and a reader can never see half a pass.
	stats atomic.Pointer[Stats]
	// routePass holds the counts applyRoutes took, between that step and the
	// record reconcile makes of the whole pass. Only the reconcile goroutine
	// touches it.
	routePass Stats
	// trigger names what woke the reconcile goroutine for the pass it runs, and belongs to that goroutine
	trigger string
	// refused is the routes the platform refused, a window ending with each
	// route pass that reached its adds, and belongs to the same goroutine
	// a refused route is tried and refused on every pass, so refusedAnew marks the pass that refused one first
	refused     warnOnce[Route]
	refusedAnew bool
	// changed says the pass under way wrote a rule or an address, which the route counts do not show
	// it belongs to the same goroutine, and the withdrawal never sets it
	changed bool
	// exitStatus is cap.exit's mode as the last pass that judged it ran it, nil in mode off, and belongs to the same goroutine
	// a pass replaces it whole, so a Stats holding it reads one pass
	exitStatus *ExitStatus
	// fallbackFault is why the switch did not read back as written at the
	// last pass that asked for it, empty where it did, fallbackClear says a
	// pass deleted the switch, or found none, since the last that asked for
	// it, and switchAsked says the last pass that judged the mode asked for
	// it. Each belongs to the pass's goroutine.
	fallbackFault string
	fallbackClear bool
	switchAsked   bool
	// fallbackDropped and fallbackBytes are the switch's drops as the last read that succeeded found them, zero once a pass deletes or rewrites its chains,
	// and fallbackDropsRead says a read of this process has succeeded, the pass's goroutine's
	fallbackDropped, fallbackBytes uint64
	fallbackDropsRead              bool
	// fallbackState is the switch's state the last pass reported, empty where
	// none asked for it, the pass's goroutine's
	fallbackState FallbackState
	// resolversFailed is a read of systemd-resolved's servers that failed and
	// was logged, with none succeeding since, shared by the status's readers
	resolversFailed atomic.Bool
}

// Stats is one finished route pass. Installed counts the routes the kernel
// holds for this reconciler once the pass has applied, and Skipped the ones it wanted
// and did not get: one the platform cannot represent, one whose key
// another writer or a route of this reconciler's that has not left yet
// holds, a cover member left out with the rest of
// its family, or a zero route inside the cover's hole, of which a cover
// installs nothing. A prefix the mesh has and the kernel does not
// is explained by Skipped or by Err and by nothing else.
type Stats struct {
	At        time.Time
	Desired   int
	Installed int
	Skipped   int
	Added     int
	Removed   int
	// HoldPieces is the pieces this pass's list put in place of the holds it
	// cut around the live routes inside them (cutHolds), a piece the platform
	// then refused among them, and HoldsWhole the holds it left whole because
	// their pieces would have passed what was left of HoldPieceBudget, the
	// pieces a pass may put in place of its cut holds where the platform scopes
	// them
	HoldPieces      int
	HoldsWhole      int
	HoldPieceBudget int
	// Cover is the families in which this pass left a zero route installed as
	// its zero-free cover.
	Cover []Family
	// Members is each member of the cover the last pass that listed the routes left installed
	Members []netip.Prefix
	// Holes is each route the last pass that listed the routes cut around an endpoint, with the pieces it wanted in its place
	Holes []Hole
	// Beneath is each route the last pass that listed the routes wanted scoped beneath a route of the host's, as row L6
	Beneath []Beneath
	// Lookups holds the lookups the last pass whose batch answered asked of
	// the kernel to find another program's rule ahead of the mesh's
	Lookups []Lookup
	// Exit is cap.exit's mode as the last pass that judged it ran it, nil in mode off
	Exit *ExitStatus
	// Path is cap.exit via's path as this pass judged it, nil outside mode 3
	Path *PathStatus
	// Held is the distinct overlay prefixes whose pair of down rules the last
	// pass or withdrawal found in the kernel by its listing and its writes, 0
	// where HeldUnknown says that listing failed
	Held        int
	HeldUnknown bool
	// Owed is each write the last pass owes: beside the running set the
	// delete of a pair of the down set or of its refusal alone, by prefix
	// (debts), and the install of a rule of the set missing beside it, which
	// each pass writes again while the node runs, and the delete of a rule a
	// failed release put and could not take back, which the next pass deletes
	// first
	Owed []string
	Err  string
}

// Stats reports the last route pass, and the zero value before the first one
// has run. A caller that wants to tell those apart reads At.
func (r *Reconciler) Stats() Stats {
	if s := r.stats.Load(); s != nil {
		return *s
	}
	return Stats{}
}

// CoverInstalled reports a member of the cover at destination among the
// routes the last pass that listed them left installed
func (r *Reconciler) CoverInstalled(destination netip.Prefix) bool {
	return slices.Contains(r.Stats().Members, destination)
}

// HoleAt reports the hole the last pass cut a piece at destination from
func (r *Reconciler) HoleAt(destination netip.Prefix) (Hole, bool) {
	for _, hole := range r.Stats().Holes {
		if slices.Contains(hole.Pieces, destination) {
			return hole, true
		}
	}
	return Hole{}, false
}

// BeneathAt reports the longest route the last pass scoped beneath a route of
// the host's, as row L6, holding destination
func (r *Reconciler) BeneathAt(destination netip.Addr) (Beneath, bool) {
	var best Beneath
	for _, b := range r.Stats().Beneath {
		if b.Route.Contains(destination) && (!best.Route.IsValid() || b.Route.Bits() > best.Route.Bits()) {
			best = b
		}
	}
	return best, best.Route.IsValid()
}

// New checks the capability, fills in its defaults, resolves it against the
// runtime the caller supplies and opens the netlink sockets, so a
// misconfigured or unsupported deployment fails at startup rather than on the
// first route. It installs nothing. Run does that.
func New(t Table, rt Runtime, src RouteSource) (*Reconciler, error) {
	return newOn(t, rt, src, newPlatform)
}

// newOn is New with open opening the platform once the capability passes
func newOn(t Table, rt Runtime, src RouteSource, open func(Table, Runtime) (platform, error)) (*Reconciler, error) {
	if rt.Interface == "" {
		return nil, errors.New("kernel: interface is required")
	}
	if src == nil {
		return nil, errors.New("kernel: route source is required")
	}
	// Checked as written and normalized afterward, so a refusal names the
	// field an operator can find in their own file. The loader has already run
	// this, but a caller that built the capability by hand has not.
	if err := t.Validate(); err != nil {
		return nil, err
	}
	t = t.Normalized()
	if err := refuseWithoutSessions(t, rt.Sessions); err != nil {
		return nil, err
	}
	addresses, err := resolveAddresses(t, rt.Announced)
	if err != nil {
		return nil, err
	}
	if err := t.refuseSourcedCapacity(rt.Network, rt.Announced); err != nil {
		return nil, err
	}
	plat, err := open(t, rt)
	if err != nil {
		return nil, err
	}
	return newReconciler(t, rt, addresses, src, plat), nil
}

// refuseWithoutSessions refuses modes 2 and 3 with no session source
// captureLiveness is the only thing that keeps the mode's default out of the kernel until the mesh has proved it can carry traffic, and with no source the reconciler allows capture from the first pass
// so the mode would put this host's traffic in a tun nothing has ever answered on
func refuseWithoutSessions(t Table, sessions func() int) error {
	if t.Mode() != nil && sessions == nil {
		return errors.New("kernel: cap.exit needs a session source, or the mode would take this host's traffic before the mesh has carried anything")
	}
	return nil
}

// resolveAddresses is the address set a reconciler of t carries on the device, given the prefixes cap.route announces
func resolveAddresses(t Table, announced []netip.Prefix) ([]netip.Prefix, error) {
	addresses := make([]netip.Prefix, 0, len(t.Addresses))
	for _, prefix := range t.Assigned(announced) {
		if _, ok := canonicalPrefix(prefix); !ok {
			return nil, fmt.Errorf("kernel: address %s is not a valid prefix", prefix)
		}
		// an assigned address keeps its host bits and only a route key is masked
		addresses = append(addresses, netip.PrefixFrom(prefix.Addr().WithZone(""), prefix.Bits()))
	}
	return addresses, nil
}

// Normalized is the capability as the reconciler runs it: every field the file
// left out filled in with the default it stands for, and the addresses, which
// are assigned to one device and read as a set, in one order. A reload
// compares two capabilities through it rather than as they were written, so
// neither a field written out as its own default nor a second order of the
// addresses is a change. Leaving either out refuses a reload over nothing
// where the field is the id or the proto, or where no reconciler runs to take
// the block, and a restart drops every SA on the node.
func (t Table) Normalized() Table {
	if t.ID == 0 {
		t.ID = DefaultTable
	}
	t.Sourced = t.Sourced.normalized(t.ID)
	if t.Proto == 0 {
		t.Proto = DefaultProtocol
	}
	if t.Reconcile <= 0 {
		t.Reconcile = schema.Duration(DefaultReconcileInterval)
	}
	if t.CaptureGrace <= 0 {
		t.CaptureGrace = schema.Duration(DefaultCaptureGrace)
	}
	if len(t.Addresses) == 0 {
		t.Addresses = nil
	} else {
		t.Addresses = slices.SortedFunc(slices.Values(t.Addresses), schema.ComparePrefix)
	}
	if t.mode != nil {
		mode := t.mode.Normalized()
		t.mode = &mode
	}
	return t
}

// Unreloadable names the setting next changes that a reconciler running t keeps for its life, or is empty
// the platform reads the id and proto it was opened on
func (t Table) Unreloadable(next Table) string {
	t, next = t.Normalized(), next.Normalized()
	switch {
	case t.ID != next.ID:
		return "id"
	case t.Proto != next.Proto:
		return "proto"
	case t.Sourced != nil && next.Sourced != nil && t.Sourced.ID != next.Sourced.ID:
		return "sourced id"
	}
	return ""
}

func newReconciler(t Table, rt Runtime, addresses []netip.Prefix, src RouteSource, plat platform) *Reconciler {
	r := &Reconciler{
		table: t, rt: rt, addresses: addresses,
		src:       src,
		owned:     make(map[netip.Prefix]bool),
		liveness:  captureLiveness{grace: t.CaptureGrace.Duration()},
		now:       time.Now,
		wake:      make(chan chan error, 1),
		reload:    make(chan struct{}, 1),
		network:   make(chan struct{}, 1),
		gained:    make(chan struct{}, 1),
		firstPass: make(chan struct{}),
		finished:  make(chan struct{}),
	}
	if t.Sourced != nil {
		changed := make(chan struct{}, 1)
		r.sourcedChanged.Store(&changed)
	}
	r.enabled.Store(true)
	r.inForce.Store(&t)
	r.use(plat)
	if rt.Selection != nil {
		rt.Selection.holdOverlay(rt.Overlay)
	}
	return r
}

// use puts the reconciler on plat with the optional halves it has
func (r *Reconciler) use(plat platform) {
	r.plat = plat
	r.rules, _ = plat.(ruler)
	r.look, _ = plat.(looker)
	r.fib, _ = plat.(fibLooker)
	r.keyer, _ = plat.(holdKeyer)
	r.rewriter, _ = plat.(ownRewriter)
	r.sw, _ = plat.(switcher)
}

// Where names the space this reconciler owns, for an operator reading a log
// line: a routing table where the platform has them, and the interface itself
// where it does not.
func (r *Reconciler) Where() string { return r.plat.where(r.Table()) }

// Table is the capability this reconciler is running, defaults applied. New
// takes its argument by value and fills the gaps in its own copy, so the
// caller's is not the one in force and a diagnostic reporting that one names a
// table of zero on every deployment that left it out.
func (r *Reconciler) Table() Table { return *r.inForce.Load() }

// DerivedRules is the rules the last rule pass derived, each as a dump of the
// kernel holding it reads, and none before the first pass, after a withdrawal
// or on a platform with no policy rules
func (r *Reconciler) DerivedRules() []DumpedRule {
	derived := r.derived.Load()
	if derived == nil {
		return nil
	}
	out := make([]DumpedRule, 0, len(*derived))
	for _, rule := range *derived {
		out = append(out, rule.dumped(r.Table().Proto))
	}
	return out
}

// SetEnabled stops or starts this reconciler while it runs. Stopping withdraws
// every route, address and rule it installed and the kill switch, and leaves
// the down set in their place unless DropHold came first. Starting puts back on
// the next pass what that pass asks for, which is idempotent like every other
// pass, and takes the down set once that pass holds the overlay. A table left
// holding routes nobody maintains is the state a stop exists to avoid, so the
// withdrawal is part of it rather than a separate ask.
//
// The withdrawal runs on the reconcile goroutine, because every field it
// touches belongs to that goroutine alone. A sourced enable waits for the pass
// that accepted its wake and returns its actual kernel error. Other toggles
// retain the asynchronous ordinary behavior.
func (r *Reconciler) SetEnabled(on bool) error {
	if !on || r.Table().Sourced == nil {
		if on {
			r.dropHold.Store(false)
		}
		r.enabled.Store(on)
		select {
		case r.wake <- nil:
		default:
		}
		return nil
	}
	select {
	case <-r.firstPass:
	default:
		return fmt.Errorf("kernel: sourced reconciler has not finished starting")
	}
	done := make(chan error, 1)
	select {
	case r.wake <- done:
	case <-r.finished:
		return ErrStopping
	}
	select {
	case err := <-done:
		return err
	case <-r.finished:
		return ErrStopping
	}
}

// DropHold has the stop that follows it, the operator's, withdraw the down set
// with the rest, and every stop after it until SetEnabled(true) succeeds. A
// reconciler already stopped withdraws the down set at its next pass, which
// the SetEnabled(false) that follows wakes.
func (r *Reconciler) DropHold() { r.dropHold.Store(true) }

// FirstPass is closed once Run's first pass has ended, or its first
// withdrawal for a reconciler started disabled, whether or not it failed
func (r *Reconciler) FirstPass() <-chan struct{} { return r.firstPass }

// FirstPassError returns the first sourced pass failure after FirstPass closes.
func (r *Reconciler) FirstPassError() error {
	if err := r.firstPassErr.Load(); err != nil {
		return *err
	}
	return nil
}

// Enabled reports whether this reconciler is writing to the kernel.
func (r *Reconciler) Enabled() bool { return r.enabled.Load() }

// accepted is a capability SetTable took, resolved as New resolves one
type accepted struct {
	table     Table
	overlay   []schema.Prefix
	announced []netip.Prefix
	addresses []netip.Prefix
	done      chan error
}

// SetTable hands the loop the capability a reload read, with the overlay and the prefixes cap.route announces, for a pass at once
// it refuses what New refuses and a change of id or proto
// a refusal changes nothing
func (r *Reconciler) SetTable(t Table, overlay []schema.Prefix, announced []netip.Prefix) error {
	if err := t.Validate(); err != nil {
		return err
	}
	t = t.Normalized()
	if setting := r.Table().Unreloadable(t); setting != "" {
		if setting == "sourced id" {
			return fmt.Errorf("kernel: cap.table.sourced id changed, restart to apply")
		}
		return fmt.Errorf("kernel: cap.table %s changed, restart to apply", setting)
	}
	if err := refuseWithoutSessions(t, r.rt.Sessions); err != nil {
		return err
	}
	addresses, err := resolveAddresses(t, announced)
	if err != nil {
		return err
	}
	if err := t.refuseSourcedCapacity(r.rt.Network, announced); err != nil {
		return err
	}
	r.ending.Lock()
	if r.ended {
		r.ending.Unlock()
		return ErrStopping
	}
	var done chan error
	if t.Sourced != nil || r.Table().Sourced != nil {
		select {
		case <-r.firstPass:
			done = make(chan error, 1)
		default:
			r.ending.Unlock()
			return fmt.Errorf("kernel: sourced reconciler has not finished starting")
		}
	}
	previous := r.next.Swap(&accepted{table: t, overlay: overlay, announced: announced, addresses: addresses, done: done})
	if previous != nil && previous.done != nil {
		previous.done <- fmt.Errorf("kernel: a newer cap.table superseded this reload")
	}
	select {
	case r.reload <- struct{}{}:
	default:
	}
	r.ending.Unlock()
	if done != nil {
		select {
		case err := <-done:
			return err
		case <-r.finished:
			select {
			case err := <-done:
				return err
			default:
				return ErrStopping
			}
		}
	}
	return nil
}

// ErrStopping is SetTable's refusal once Run has begun its last withdrawal, which reads the capability it took before then
var ErrStopping = errors.New("kernel: the reconciler is stopping, so it takes no reloaded cap.table")

// NetworkChanged wakes the loop for a pass over the host's network as Runtime.Network reads it now
// the watch has already let the change settle, so the pass runs at once
// links alone affect sourced admission and cap.exit, and the mode-off carve
func (r *Reconciler) NetworkChanged(change NetworkChange) {
	table := r.Table()
	if table.Mode() == nil && table.Sourced == nil && !slices.ContainsFunc(change.Families(), func(c FamilyChange) bool {
		return c.PathMoved() || c.LinksMoved()
	}) {
		return
	}
	select {
	case r.network <- struct{}{}:
	default:
	}
}

// EndpointsChanged wakes the loop for a pass where Runtime.Underlay or Sends may answer otherwise than for the last pass
// a pass reads the endpoints only beside a selection, so with none it wakes nothing
func (r *Reconciler) EndpointsChanged() {
	if r.rt.Selection == nil {
		return
	}
	select {
	case r.gained <- struct{}{}:
	default:
	}
}

// adopt installs the capability SetTable accepted last, and reports whether there was one
func (r *Reconciler) adopt() bool {
	next := r.next.Swap(nil)
	if next == nil {
		return false
	}
	if next.done != nil {
		var id schema.TableID
		if r.table.Sourced != nil {
			id = r.table.Sourced.ID
		} else {
			id = next.table.Sourced.ID
		}
		state, err := r.readSourcedReloadState(id)
		if err != nil {
			next.done <- err
			return false
		}
		r.reloadState = &state
		r.reloadPrevious = &accepted{table: r.table, overlay: r.rt.Overlay, announced: r.rt.Announced, addresses: r.addresses}
	}
	var preflightErr error
	switch {
	case next.table.Sourced != nil:
		preflight, ok := r.plat.(interface {
			preflightSourcedOccupancy(Table, string) error
		})
		if !ok {
			preflightErr = fmt.Errorf("sourced occupancy preflight is unavailable on this platform")
		} else {
			preflightErr = preflight.preflightSourcedOccupancy(next.table, r.rt.Interface)
		}
	case r.table.Sourced != nil && next.table.Sourced == nil:
		remove, ok := r.plat.(interface {
			preflightSourcedRemoval() error
			removeSourcedKey(*Reconciler) error
		})
		if !ok {
			preflightErr = fmt.Errorf("sourced key removal is unavailable on this platform")
		} else if preflightErr = remove.preflightSourcedRemoval(); preflightErr == nil {
			preflightErr = remove.removeSourcedKey(r)
			if preflightErr != nil {
				preflightErr = r.restoreSourcedReload(preflightErr)
			}
		}
	}
	if preflightErr != nil {
		r.reloadState = nil
		r.reloadPrevious = nil
		if next.done != nil {
			next.done <- preflightErr
		} else {
			slog.Warn("kernel refused a reloaded cap.table before adoption", "err", preflightErr)
		}
		return false
	}
	if next.table.Sourced != nil && r.sourcedChanged.Load() == nil {
		changed := make(chan struct{}, 1)
		r.sourcedChanged.Store(&changed)
	}
	r.table, r.addresses, r.rt.Overlay, r.rt.Announced = next.table, next.addresses, next.overlay, next.announced
	if r.rt.Selection != nil {
		r.rt.Selection.holdOverlay(r.rt.Overlay)
	}
	r.liveness.grace = next.table.CaptureGrace.Duration()
	r.plat.retable(next.table)
	if next.done == nil {
		r.inForce.Store(&next.table)
	}
	r.activeReload = next.done
	r.reloaded = true
	slog.Info("kernel reconciler took a reloaded cap.table", "where", r.Where())
	return true
}

func (r *Reconciler) restoreReload() {
	previous := r.reloadPrevious
	if previous == nil {
		return
	}
	r.table, r.addresses, r.rt.Overlay, r.rt.Announced = previous.table, previous.addresses, previous.overlay, previous.announced
	if r.rt.Selection != nil {
		r.rt.Selection.holdOverlay(r.rt.Overlay)
	}
	r.liveness.grace = previous.table.CaptureGrace.Duration()
	r.plat.retable(previous.table)
	r.inForce.Store(&previous.table)
	r.reloadPrevious = nil
}

// Run reconciles until ctx is canceled, then withdraws everything this
// reconciler installed, as withdraw gives for ctx's cause, leaving the down set
// unless DropHold stopped it, and closes its netlink sockets. It is called once.
//
// Withdrawal is best effort by construction: the caller usually cancels the
// mesh at the same moment, and the kernel drops routes and addresses on its
// own when the TUN disappears, so a device that is already gone is not an
// error. Run returns the withdrawal error, never a reconcile error: a failed
// pass is logged and retried instead.
func (r *Reconciler) Run(ctx context.Context) error {
	changed := r.src.Changes()
	notify := r.plat.Notify()
	var underlay <-chan struct{}
	if r.rt.Selection != nil {
		underlay = r.rt.Selection.Changed()
	}
	ticker := time.NewTicker(r.table.Reconcile.Duration())
	defer ticker.Stop()
	retry := NewRetryTimer()
	defer retry.Stop()
	// Nothing else wakes at the moment the capture grace expires: the mesh has
	// stopped changing, which is why the grace is running at all. Without this
	// the machine's own traffic stays in a dead tun until the periodic sweep.
	grace := time.NewTimer(r.table.Reconcile.Duration())
	grace.Stop()
	defer grace.Stop()

	// The space this reconciler owns comes from the platform: darwin has one
	// FIB and no rt_proto, so naming a table and a protocol there prints two
	// settings it refuses to honor.
	slog.Info("kernel reconciler started", "interface", r.rt.Interface, "where", r.Where())

	r.audit()

	r.trigger = "start"
	var replied chan error
	var keptHold bool
	for ctx.Err() == nil {
		var firstErr error
		switch {
		case !r.enabled.Load():
			// Stopped over the control socket. Every pass converges as a
			// running one does: the withdrawal lists the rules and the routes
			// and writes what the stop asks now, the down set of the overlay
			// in force unless DropHold came first, so a verb, a reload or
			// another writer's change since the last pass meets this one, and
			// a failure meets the retry. Where nothing differs it writes
			// nothing. The pass recorded reads zero installed, so a diagnostic
			// does not go on reporting the routes of the last pass that ran.
			started := time.Now()
			r.routePass = Stats{}
			err := r.withdraw(errStopped)
			if err == nil {
				err = r.observeSourced(nil)
			}
			firstErr = err
			r.recordPass(err, time.Since(started))
			grace.Stop()
			if err != nil {
				slog.Warn("kernel could not withdraw everything it was asked to stop holding, retrying", "err", err, "retry_in", retry.Failed(r.table.Reconcile.Duration()))
			} else {
				retry.Passed()
				if !r.stopped {
					slog.Info("kernel reconciler stopped, its routes withdrawn", "where", r.Where())
				}
				r.stopped = true
			}
		default:
			if err := r.reconcile(); err != nil {
				firstErr = err
				slog.Warn("kernel reconcile failed, retrying", "err", err, "retry_in", retry.Failed(r.table.Reconcile.Duration()))
			} else {
				retry.Passed()
				if r.stopped {
					r.stopped = false
					slog.Info("kernel reconciler started again", "where", r.Where())
				}
			}

			grace.Stop()
			if at, ok := r.captureDeadline(); ok {
				grace.Reset(max(at.Sub(r.now()), 0))
			}
		}
		select {
		case <-r.firstPass:
		default:
			if firstErr != nil && r.table.Sourced != nil {
				r.firstPassErr.Store(&firstErr)
			}
			close(r.firstPass)
		}
		if replied != nil {
			if firstErr != nil {
				r.dropHold.Store(keptHold)
				r.enabled.Store(false)
			}
			replied <- firstErr
			replied = nil
		}
		if r.activeReload != nil {
			if firstErr != nil {
				firstErr = r.restoreSourcedReload(firstErr)
				ticker.Reset(r.table.Reconcile.Duration())
				if retry.backoff != 0 {
					retry.Reset(min(retry.backoff, r.table.Reconcile.Duration()))
				}
			} else {
				r.reloadPrevious = nil
				r.reloadState = nil
				confirmed := r.table
				r.inForce.Store(&confirmed)
				if r.table.Sourced == nil {
					r.withdrawSourcedStatus()
				} else if r.sourcedTentative != nil {
					r.publishSourced(*r.sourcedTentative)
				}
			}
			r.sourcedTentative = nil
			r.activeReload <- firstErr
			r.activeReload = nil
		}

		select {
		case <-ctx.Done():
		case <-ticker.C:
			r.trigger = "sweep"
		case <-retry.C:
			r.trigger = "retry"
		case <-grace.C:
			r.trigger = "grace"
		case replied = <-r.wake:
			// SetEnabled wakes the loop whichever way it went
			r.trigger = "disable"
			if replied != nil {
				// A disabled pass cannot observe an enable's hold change
				// before this loop has finished its withdrawal.
				keptHold = r.dropHold.Swap(false)
				r.enabled.Store(true)
				r.trigger = "enable"
			} else if r.enabled.Load() {
				r.trigger = "enable"
			}
		case <-r.reload:
			r.trigger = "reload"
			if r.adopt() {
				ticker.Reset(r.table.Reconcile.Duration())
			}
		case <-r.network:
			r.trigger = "network"
		case <-underlay:
			r.trigger = "underlay"
		case <-r.gained:
			r.trigger = "underlay"
		case <-changed:
			r.trigger = "mesh"
			r.settle(ctx, changed, notify)
		case <-notify:
			r.trigger = "kernel"
			r.settle(ctx, changed, notify)
		}
	}

	// A reconciler stopped over the socket has already withdrawn, and this
	// second pass then lists an empty table and removes nothing. Running it
	// anyway rather than skipping it on the flag keeps one exit path: what the
	// kernel holds is read back rather than remembered, so anything installed
	// between the stop and here still leaves.
	// A capability SetTable accepted that the loop has not taken yet is the
	// one this stop is for, so its overlay's down set is the one left, and
	// one it accepts later is refused.
	r.ending.Lock()
	r.ended = true
	r.ending.Unlock()
	close(r.finished)
	if r.activeReload != nil {
		r.restoreReload()
		r.activeReload <- ErrStopping
		r.activeReload = nil
	}
	if pending := r.next.Load(); pending != nil && pending.done != nil {
		r.next.Store(nil)
		pending.done <- ErrStopping
	} else {
		r.adopt()
	}
	cause := context.Cause(ctx)
	return errors.Join(r.withdraw(cause), r.mendDownSet(cause), r.plat.Close())
}

// Close closes the netlink sockets and the monitors of a reconciler whose Run
// was never called, and withdraws nothing, so the kill switch and the routes
// and rules an earlier instance left stay for the next start
func (r *Reconciler) Close() error { return r.plat.Close() }

// settle waits out a fixed window, discarding further wake-ups, so a burst of
// babel changes and the notifications of the reconciler's own writes collapse
// into one pass.
func (r *Reconciler) settle(ctx context.Context, changed, notify <-chan struct{}) {
	timer := time.NewTimer(settleDelay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-changed:
		case <-notify:
		case <-timer.C:
			return
		}
	}
}

// reconcile brings the kernel to one snapshot. Ordinary steps collect their
// errors independently after sourced protection is installed, and a sourced
// failure still repairs the fallback switch.
//
// The pass is recorded here rather than inside applyRoutes, so that what a
// diagnostic reports is the error Run logged rather than part of it: a
// node whose rules fail on every pass would otherwise answer `ranet3 status`
// with a clean route count and no error at all.
func (r *Reconciler) reconcile() (err error) {
	started := time.Now()
	r.routePass = Stats{Members: r.routePass.Members, Holes: r.routePass.Holes, Beneath: r.routePass.Beneath, Held: r.routePass.Held, HeldUnknown: r.routePass.HeldUnknown, Owed: r.routePass.Owed}
	fallbackAttempted := false
	defer func() {
		if err != nil && r.table.Sourced != nil {
			if disarm, ok := r.plat.(interface{ disarmSourcedPeers(*Reconciler) error }); ok {
				err = errors.Join(err, disarm.disarmSourcedPeers(r))
			}
			if !fallbackAttempted && r.table.Mode() != nil {
				snapshot := r.src.Snapshot()
				network := r.readNetwork()
				exit, _ := r.exitPass(r.tun, snapshot, network)
				if exit.fallback {
					exit.own = thrown(r.desired(snapshot, network))
				}
				var own []netip.Prefix
				if r.rules != nil {
					own = r.ownPrefixes(snapshot)
				}
				sets, asked := r.fallbackFor(exit, own)
				r.switchAsked = asked
				fallback, fallbackErr := r.applyFallback(sets, asked)
				if r.exitStatus != nil {
					r.exitStatus.Fallback = fallback
				}
				err = errors.Join(err, fallbackErr)
			}
		}
		r.recordPass(err, time.Since(started))
	}()
	if err := r.cleanupSourcedKey(); err != nil {
		return err
	}
	if r.table.Sourced != nil && r.trigger == "enable" {
		preflight, ok := r.plat.(interface {
			preflightSourcedOccupancy(Table, string) error
		})
		if !ok {
			err := fmt.Errorf("kernel: sourced occupancy preflight is unavailable on %s", r.Where())
			return err
		}
		if err := preflight.preflightSourcedOccupancy(r.table, r.rt.Interface); err != nil {
			return err
		}
		if err := r.table.refuseSourcedCapacity(r.rt.Network, r.rt.Announced); err != nil {
			return err
		}
	}
	// Sampled once for the whole pass, before any of the steps: a route
	// installed under one answer and withdrawn under another would leave the
	// kernel holding a key the diff never names again.
	r.sampleCapture()
	snapshot := r.src.Snapshot()
	// the routes and the rules carve what one reading of the network gives
	network := r.readNetwork()
	if r.table.Sourced != nil {
		stand, ok := r.plat.(interface {
			standSourced(*Reconciler, passNetwork) error
		})
		if !ok {
			err := fmt.Errorf("kernel: sourced protection is unavailable on %s", r.Where())
			return err
		}
		if err := stand.standSourced(r, network); err != nil {
			return err
		}
	}
	// ahead of the address and route writes, and whether the address listing fails or not
	rules := r.enterRules(network)
	// under fallback = "none" a pass that cannot list the rules puts the refusing ones in all the same, ahead of those writes
	r.refuseBlind(rules)
	held, listed, addressErr := r.applyAddresses()
	// modes 2 and 3 cannot tell which families the tun holds an overlay address of without the listing, so the last pass's mode stands
	// the address step's error has the pass retried
	judged := r.table.Mode() == nil || listed
	exit, status := exitView{}, r.exitStatus
	if judged {
		exit, status = r.exitPass(held, snapshot, network)
	}
	var own []netip.Prefix
	if judged && r.rules != nil {
		own = r.ownPrefixes(snapshot)
	}
	desired := r.desired(snapshot, network)
	sourcedDesired := desired
	if r.table.Sourced != nil {
		sourcedDesired = r.projected(snapshot, network, true)
		retire, ok := r.plat.(interface {
			retireSourced(*Reconciler, []Route, bool) error
		})
		if !ok {
			err := fmt.Errorf("kernel: sourced admission withdrawal is unavailable on %s", r.Where())
			return err
		}
		if err := retire.retireSourced(r, sourcedDesired, rules != nil && (rules.staging || slices.ContainsFunc(rules.rules, isDownRule))); err != nil {
			return err
		}
	}
	// a pass that cannot list the tun keeps the last listing's, as the cover's families stand
	if listed {
		r.bare, r.tun = bareFamilies(held), held
	}
	if exit.fallback {
		exit.own = thrown(desired)
	}
	// the switch goes before the routes where the pass no longer asks for it
	// and after them where it does, so on darwin the rejects and the routes
	// out of the tun never contend for a key (see splitAtKeys)
	sets, asked := r.fallbackFor(exit, own)
	var fallback *FallbackStatus
	var fallbackErr error
	if judged {
		r.switchAsked = asked
	}
	if judged && !asked {
		fallbackAttempted = true
		fallback, fallbackErr = r.applyFallback(sets, asked)
	}
	routesErr := r.applyRoutes(desired, r.coverFamilies(status), r.bare, rules)
	// a pass whose listing failed wrote nothing and tells the record the last pass
	// or withdrawal that listed the routes left.
	if sink, ok := r.src.(InstalledSink); ok {
		sink.Installed(append(slices.Collect(maps.Keys(r.installed)), r.unanswered...))
	}
	// after the route writes, so kernel.exit and kernel.forward follow the pass's kernel.path and kernel.cover
	if judged {
		r.reportExit(status)
	}
	if judged && asked {
		fallbackAttempted = true
		fallback, fallbackErr = r.applyFallback(sets, asked)
	}
	if judged && r.exitStatus != nil {
		r.exitStatus.Fallback = fallback
	}
	exit.unheld = fallback == nil || fallback.State == FallbackNotHolding
	err = errors.Join(addressErr, routesErr, r.applyRules(rules, own, exit, judged), fallbackErr)
	if err == nil && r.table.Sourced != nil {
		mirror, ok := r.plat.(interface {
			mirrorSourced(*Reconciler, []Route) error
			armSourced(*Reconciler, []Route) error
			releaseSourcedGuards(*Reconciler) error
			retireSourcedStanding(*Reconciler) error
		})
		if !ok {
			err = fmt.Errorf("kernel: sourced mirror is unavailable on %s", r.Where())
		} else {
			err = mirror.mirrorSourced(r, sourcedDesired)
			if err == nil {
				err = mirror.armSourced(r, sourcedDesired)
			}
			if err == nil {
				err = mirror.releaseSourcedGuards(r)
			}
			if err == nil {
				err = mirror.retireSourcedStanding(r)
			}
		}
	}
	// a pass missing a rule or a hold would find its own fault, which err reports
	if err == nil {
		err = r.lookUp()
	}
	if err == nil {
		err = r.observeSourced(sourcedDesired)
	}
	return err
}

// observeSourced publishes a read-back answer, or lets the failed pass publish
// an explicit unknown. Platforms without sourced policy never take this path.
func (r *Reconciler) observeSourced(desired []Route) error {
	if state := r.sourcedUnverified; state != nil {
		if err := r.verifySourcedReloadState(*state); err != nil {
			return fmt.Errorf("kernel: sourced restoration remains unverified: %w", err)
		}
		r.sourcedUnverified = nil
		if r.table.Sourced == nil {
			r.withdrawSourcedStatus()
		}
	}
	if r.table.Sourced == nil {
		return nil
	}
	observer, ok := r.plat.(interface {
		sourcedObserved(*Reconciler, []Route) (SourcedStatus, error)
	})
	if !ok {
		return fmt.Errorf("kernel: sourced observation is unavailable on %s", r.Where())
	}
	status, err := observer.sourcedObserved(r, desired)
	if err == nil {
		if r.activeReload != nil {
			r.sourcedTentative = &status
		} else {
			r.publishSourced(status)
		}
	}
	return err
}

// sampleCapture asks how much of the mesh is carrying traffic and records what
// this pass may therefore install. A reconciler with no session source lets
// every capture in, because nothing it could ask would answer.
func (r *Reconciler) sampleCapture() {
	if r.rt.Sessions == nil {
		r.capture = true
		return
	}
	allowed, changed := r.liveness.sample(r.now(), r.rt.Sessions())
	r.capture = allowed
	// capture becoming allowed is reported by applyRoutes, since an exit installs no route that counts
	if changed && !allowed && r.capturing {
		slog.Warn("kernel is withdrawing the routes that would carry this machine's own traffic",
			"grace", r.table.CaptureGrace,
			"detail", "no session has been live for that long, so this node falls back to its own uplink")
	}
}

// captureDeadline is when a pass has to run for the grace to expire on time,
// and nothing while no capturing route is installed or wanted. While one is
// and a session is live, the deadline moves at every pass, so the reconciler
// runs a pass at least once a grace.
func (r *Reconciler) captureDeadline() (time.Time, bool) {
	if !r.capturing {
		return time.Time{}, false
	}
	return r.liveness.deadline()
}

// recordPass publishes the pass applyRoutes counted, with the whole pass's
// error rather than the route half's. A pass that failed before applyRoutes
// could count anything still records the attempt, so a stale PassAt cannot
// read as a reconciler that is keeping up.
func (r *Reconciler) recordPass(err error, took time.Duration) {
	if r.activeReload == nil {
		r.sourcedFailure(err)
	}
	stats := r.routePass
	stats.At, stats.Lookups, stats.Exit = time.Now(), r.lookups, r.exitStatus
	if err != nil {
		stats.Err = err.Error()
	}
	r.stats.Store(&stats)
	anew, changed, reloaded := r.refusedAnew, r.changed, r.reloaded
	r.refusedAnew, r.changed, r.reloaded = false, false, false
	// only a pass that changed the kernel, refused a route anew, failed or followed a reload is recorded
	if stats.Added == 0 && stats.Removed == 0 && !changed && !anew && !reloaded && err == nil {
		return
	}
	attrs := []slog.Attr{slog.String("trigger", r.trigger), slog.Duration("took", took),
		slog.Int("added", stats.Added), slog.Int("removed", stats.Removed),
		slog.Int("skipped", stats.Skipped), slog.Int("installed", stats.Installed)}
	if r.platformScopes() != nil {
		attrs = append(attrs, slog.Int("hold_pieces", stats.HoldPieces), slog.Int("holds_whole", stats.HoldsWhole))
	}
	if err != nil {
		attrs = append(attrs, slog.String("err", stats.Err))
	}
	r.rt.Events.Emit("kernel.pass", "", attrs...)
}

// audit reports, once at startup, what in the space this reconciler is about
// to take over would defeat it without anything failing.
func (r *Reconciler) audit() {
	audit, ok := r.plat.(auditor)
	if !ok {
		return
	}
	// An install refuses a key another writer already holds, so sharing a table
	// with another daemon means the routes it refuses are routes the mesh
	// wanted.
	if writers, err := audit.foreignWriters(); err != nil {
		slog.Warn("kernel could not check the table for other writers", "err", err)
	} else if len(writers) > 0 {
		slog.Warn("kernel is sharing its table with another routing protocol",
			"table", uint32(r.table.ID), "protocols", strings.Join(writers, ", "),
			"detail", "an install refuses a key another writer already holds, so where both write a prefix the one that wrote it first keeps it",
			"fix", "give this reconciler a table of its own")
	}
}

// applyRules brings the policy rules to the derived set. It removes before it
// installs for the same reason applyRoutes does, and it reads the kernel back
// rather than trusting a record, so rules an earlier instance left behind are
// adopted, and withdrawn where no longer derived, rather than duplicated. It
// adds in the set's order, which puts each nop ahead of its goto. exit is the
// mode as the pass judged it, where judged, with the switch as the pass left
// it. It works from v, the view of the rules enterRules listed, which each
// write updates and a failed write has reread, listed once more where the
// entry's listing failed. Where the view holds a down rule a stop left,
// applyRulesDown stages and releases. A pass that cannot judge the mode
// writes no rule here and reports what the view shows.
func (r *Reconciler) applyRules(v *ruleView, own []netip.Prefix, exit exitView, judged bool) error {
	if v == nil {
		return nil
	}
	// broken with no write failed: the entry's listing failed and nothing was written since
	if v.broken && !v.failed {
		if v.list(); !v.broken {
			r.noteDeleted(v.rules)
		}
	}
	// what the pass leaves standing, for the next listing to read another writer's deletes against
	defer func() {
		r.standing = nil
		if !v.broken {
			r.standing = slices.Clone(v.rules)
		}
	}()
	if !judged || v.broken {
		var last []Rule
		if set := r.derived.Load(); set != nil {
			last = *set
		}
		r.reportRules(v, last)
		return errors.Join(v.errs...)
	}
	ruleSet := derivedRules(r.table.ID, r.rt.Overlay, own, exit)
	r.derived.Store(&ruleSet)
	if slices.ContainsFunc(v.rules, isDownRule) {
		r.applyRulesDown(v, ruleSet)
	} else {
		r.converge(v, ruleSet)
	}
	r.reportRules(v, ruleSet)
	if v.added > 0 || v.removed > 0 {
		r.changed = true
		slog.Info("kernel rules reconciled", "added", v.added, "removed", v.removed)
	}
	return errors.Join(v.errs...)
}

// applyRoutes removes before it installs, so a changed non-key attribute does
// not collide with the old route under the exclusive-install policy.
func (r *Reconciler) applyRoutes(desired []Route, families, addressless []Family, rules *ruleView) error {
	r.wanted = desired
	// read once, so the scope of every route of the pass and its holes answer
	// from one generation
	var hosts hostTable
	if r.rt.Selection != nil {
		hosts = r.rt.Selection.table()
	}
	cover, _ := r.plat.(coverer)
	if cover != nil {
		cover.cover(r.rt.Overlay, families, addressless, hosts)
	}
	r.routesListed = false
	actual, err := r.plat.Routes()
	if err != nil {
		return fmt.Errorf("list routes: %w", err)
	}
	r.routesListed = true
	// the listing read whether each add answered with an error landed
	r.unanswered = nil
	captured := slices.ContainsFunc(actual, r.captures)
	covering, scopes := len(families) > 0, r.platformScopes()
	scoped := func(route Route) bool { return route.Scoped || scopes != nil && scopes(route) }
	// A route row L6 scopes lies outside the overlay beneath a route of the
	// host's, and so does a member at its key, which L6 scopes to the same key
	// on darwin, so the route withholds that member as an unscoped one does.
	// Only a route scoped apart from L6 withholds none.
	apart := func(route Route) bool {
		_, l6 := hosts.beneath(route, r.rt.Overlay)
		return scoped(route) && !l6
	}
	// A member is withheld only for a route the kernel holds once the pass has
	// added, so a route refused last pass withholds nothing while it is tried
	// again, and one that fails in this pass hands its members back. The key
	// of a refused route that a member of ours holds is this process's own,
	// whoever refused the route first, so that member is withheld and leaves
	// before the route is tried.
	memberAt := func(destination netip.Prefix) bool {
		return slices.ContainsFunc(actual, func(member Route) bool { return member.Cover && member.Destination == destination })
	}
	unheld := map[Route]bool{}
	for route := range r.refused.last {
		if !memberAt(route.Destination) {
			unheld[route] = true
		}
	}
	unmet := func(route Route) bool { return apart(route) || unheld[route] }
	endpoints := r.endpoints()
	// The halves go in after withheld has judged the whole members (see
	// cutAround)
	keys, rejected := r.splitKeys(desired)
	// The splits and the cut are the last steps that make a route at one
	// address, a half of a /31 or /127 overlay key or a piece at one address
	// the tun holds among them, so each list they make leaves a route at such
	// an address here (atOwnAddress), the members handed back after a refused
	// route among them, and each hole the piece with it. A piece of a hold cut
	// after them is no longer than a live route inside the hold, and no live
	// route is a host route.
	cut := func(routes []Route) ([]Route, []Hole) {
		pieces, holes := cutAround(routes, keys, rejected, r.keyer, scoped, hosts, func(routes []Route) ([]Route, []Hole) {
			return cutHoles(routes, scoped, endpoints, hosts, r.rt.Overlay)
		})
		for i := range holes {
			holes[i].Pieces = slices.DeleteFunc(holes[i].Pieces, func(piece netip.Prefix) bool { return r.atOwnAddress(Route{Destination: piece}) })
		}
		return slices.DeleteFunc(pieces, r.atOwnAddress), holes
	}
	bare := desired
	// After the capture grace check, which judges the zero route whole: a
	// member holds no zero address, and CapturesTheMachine counts one by its
	// length outside the overlay alone, which would pass the rest while that
	// check holds captures back.
	var dropped []Route
	if covering {
		desired = coverDefaults(bare, families, unmet)
		dropped = r.reportMemberless(bare, families)
	}
	desired, holes := cut(desired)
	// after the cuts, so that a piece gives way to a scoped part they leave at
	// its destination, around the routes of bare (cutHolds)
	desired, cuts := cutHolds(desired, bare, scoped, r.tun, addressless, holdPieceBudget)
	var beneath []Beneath
	for _, route := range desired {
		if host, ok := hosts.beneath(route, r.rt.Overlay); ok {
			beneath = append(beneath, Beneath{Route: route.Destination, Host: host})
		}
	}
	slices.SortFunc(beneath, func(a, b Beneath) int { return comparePrefixes(a.Route, b.Route) })
	beneath = slices.Compact(beneath)
	wanted := map[Route]bool{}
	for _, route := range desired {
		if route.Cover {
			wanted[route] = true
		}
	}
	// a zero route the cover installs as nothing is desired and skipped, so
	// Desired stays Installed plus Skipped
	desiredCount := len(desired) + len(dropped)
	add, del := diffRoutes(desired, actual, scopes)
	// A route refused last pass is tried first, and a route before the members
	// it contains, its own key's included, so while a member or a route
	// withholding one stays refused the rest of its family is left out rather
	// than installed and withdrawn again every pass.
	slices.SortStableFunc(add, func(a, b Route) int {
		return cmp.Or(
			cmp.Compare(boolOrder(!r.refused.last[a]), boolOrder(!r.refused.last[b])),
			comparePrefixes(a.Destination, b.Destination),
			cmp.Compare(boolOrder(a.Cover), boolOrder(b.Cover)),
		)
	})
	broken := map[Family]bool{}
	var errs []error
	added, removed, skipped := 0, 0, len(dropped)
	held := make(map[Route]bool, len(actual))
	for _, route := range actual {
		held[route] = true
	}
	// An install refuses a key another writer already holds rather than
	// taking it over, so a route of ours that changed only in an attribute
	// the kernel does not key on, its type at an unchanged metric,
	// has to leave before its replacement arrives. Both lists are this
	// reconciler's own routes, so the gap is within one pass and touches
	// nothing else.
	// while the pass stages, a write that moves an overlay prefix's hold goes only once that prefix's 5110 is out
	blocked := r.unstageOverlay(rules, del, add)
	// holdBack reports whether route's write waits for the next pass, and records why
	holdBack := func(route Route, deleting bool) bool {
		prefix, ok := r.holdTouched(route, deleting)
		if ok && blocked[prefix] {
			errs = append(errs, fmt.Errorf("route %s waits for the next pass, since the lookup of %s at 5110 could not be taken out ahead of it", route, prefix))
		}
		return ok && blocked[prefix]
	}
	for _, route := range del {
		if holdBack(route, true) {
			continue
		}
		if err := r.plat.DelRoute(route); err != nil {
			errs = append(errs, fmt.Errorf("delete route %s: %w", route, err))
		} else {
			removed++
			delete(held, route)
		}
	}
	heldRoutes := func() []Route { return slices.Collect(maps.Keys(held)) }
	for i := 0; i < len(add); i++ {
		route := add[i]
		if route.Cover && withheld(route.Destination, heldRoutes(), apart) {
			desiredCount--
			continue
		}
		if route.Cover && broken[familyOf(route.Destination.Addr())] {
			skipped++
			continue
		}
		if holdBack(route, false) {
			continue
		}
		err := r.plat.AddRoute(route)
		if err == nil {
			added++
			held[route] = true
		} else if errors.Is(err, errRouteSkipped) {
			skipped++
			if r.refused.mark(route) {
				r.refusedAnew = true
			}
		} else {
			errs = append(errs, fmt.Errorf("add route %s: %w", route, err))
			r.unanswered = append(r.unanswered, route)
		}
		if err != nil && route.Cover {
			broken[familyOf(route.Destination.Addr())] = true
		}
		if err != nil && !route.Cover && covering {
			// tried next, before the rest of the family, so a refusal at a
			// member's own key refuses the member too
			unheld[route] = true
			var handed []Route
			members, _ := cut(coverDefaults(bare, families, unmet))
			for _, member := range members {
				if member.Cover && !wanted[member] && !held[member] {
					wanted[member] = true
					handed = append(handed, member)
				}
			}
			desiredCount += len(handed)
			add = slices.Insert(add, i+1, handed...)
		}
	}
	r.refused.end()
	// A cover goes in whole or not at all: part of one would split its
	// family's traffic between the mesh and whatever holds the rest.
	ordinary := heldRoutes()
	for _, route := range slices.SortedFunc(maps.Keys(held), compareRoutes) {
		if !route.Cover {
			continue
		}
		broke := broken[familyOf(route.Destination.Addr())]
		replaced := wanted[route] && withheld(route.Destination, ordinary, apart)
		if !broke && !replaced {
			continue
		}
		if err := r.plat.DelRoute(route); err != nil {
			errs = append(errs, fmt.Errorf("delete route %s: %w", route, err))
			continue
		}
		removed++
		if replaced {
			desiredCount--
		} else {
			skipped++
		}
		delete(held, route)
	}
	if !captured && slices.ContainsFunc(heldRoutes(), r.captures) {
		slog.Info("kernel is installing the routes that carry this machine's own traffic over the mesh")
	}
	// A route the platform refuses stays in the diff on purpose, because the
	// install is retried on every pass until it lands, so a node holding one
	// permanently unrepresentable route would otherwise log "added=0 removed=0"
	// once per pass for its whole life.
	if added > 0 || removed > 0 {
		slog.Info("kernel routes reconciled", "added", added, "removed", removed)
	}
	// Installed is counted rather than re-listed: the kernel held len(actual)
	// when the pass started and every add and delete above was confirmed, so
	// the sum is exact and costs no second dump.
	r.capturing = slices.ContainsFunc(heldRoutes(), r.captures)
	r.installed = held
	var members []netip.Prefix
	for route := range held {
		if route.Cover {
			members = append(members, route.Destination)
		}
	}
	slices.SortFunc(members, comparePrefixes)
	r.routePass = Stats{
		Held:        r.routePass.Held,
		HeldUnknown: r.routePass.HeldUnknown,
		Owed:        r.routePass.Owed,
		Members:     members,
		Holes:       holes,
		Beneath:     beneath,
		Desired:     desiredCount,
		Installed:   len(actual) - removed + added,
		Skipped:     skipped,
		Added:       added,
		Removed:     removed,
		HoldPieces:  cuts.pieces,
		HoldsWhole:  cuts.whole,
		Cover:       coveredFamilies(slices.Collect(maps.Keys(held))),
		Path:        r.pathPass(held),
	}
	if scopes != nil {
		r.routePass.HoldPieceBudget = holdPieceBudget
	}
	r.reportCover(r.routePass.Cover)
	r.reportUnderlay(holes, beneath)
	return errors.Join(errs...)
}

// reportUnderlay logs and records the endpoints a pass began or stopped
// cutting out of the mesh's routes and the routes it began or stopped scoping
// beneath the host's, once for each change of either set
func (r *Reconciler) reportUnderlay(holes []Hole, beneath []Beneath) {
	var around []netip.Addr
	for _, hole := range holes {
		around = append(around, hole.Endpoints...)
	}
	slices.SortFunc(around, netip.Addr.Compare)
	around = slices.Compact(around)
	var under []netip.Prefix
	for _, b := range beneath {
		under = append(under, b.Route)
	}
	began, restored := outside(around, r.cutAround), outside(r.cutAround, around)
	scoped, unscoped := outside(under, r.beneath), outside(r.beneath, under)
	r.cutAround, r.beneath = around, under
	if len(began) == 0 && len(restored) == 0 && len(scoped) == 0 && len(unscoped) == 0 {
		return
	}
	attrs := []slog.Attr{
		slog.String("cut", listed(began)), slog.String("restored", listed(restored)),
		slog.String("scoped", listed(scoped)), slog.String("unscoped", listed(unscoped)),
	}
	slog.LogAttrs(context.Background(), slog.LevelInfo, "kernel changed the endpoints it cuts out of the mesh's routes or the routes it scopes beneath the host's", attrs...)
	r.rt.Events.Emit("kernel.underlay", "", attrs...)
}

// outside is each item of these that others lacks
func outside[T comparable](these, others []T) []T {
	var out []T
	for _, item := range these {
		if !slices.Contains(others, item) {
			out = append(out, item)
		}
	}
	return out
}

// listed is items as an event's attribute carries them, none for none
func listed[T fmt.Stringer](items []T) string {
	if len(items) == 0 {
		return "none"
	}
	names := make([]string, len(items))
	for i, item := range items {
		names[i] = item.String()
	}
	return strings.Join(names, " ")
}

func (r *Reconciler) reportCover(now []Family) {
	for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
		was, is := slices.Contains(r.cover, family), slices.Contains(now, family)
		if was == is {
			continue
		}
		slog.Info("kernel changed the cover a zero route is installed as", "family", family, "installed", is)
		r.rt.Events.Emit("kernel.cover", "", slog.String("family", string(family)), slog.Bool("installed", is))
	}
	r.cover = now
}

// reportMemberless returns the zero routes of desired in families a cover
// installs as nothing, those inside ::/8 holding no NAT64 prefix, and warns
// once for each while the mesh keeps announcing it. desired holds none inside
// 0.0.0.0/8, a class schema.Unroutable names.
func (r *Reconciler) reportMemberless(desired []Route, families []Family) []Route {
	var out []Route
	for _, route := range desired {
		if !memberless(route) || !slices.Contains(families, familyOf(route.Destination.Addr())) {
			continue
		}
		out = append(out, route)
		if r.memberless.mark(route) {
			slog.Warn("kernel is not installing a route its cover holds nothing of",
				"destination", route.Destination,
				"detail", "the cover leaves ::/8 but NAT64's prefixes to the host, and every address of the route lies there")
			r.refusedAnew = true
		}
	}
	r.memberless.end()
	return out
}

// desired projects one forwarding table snapshot onto the routes the kernel
// can hold. The peer is dropped here: it says the route exists, not where it
// goes, because the mesh picks the peer after the kernel hands over the
// packet.
func (r *Reconciler) desired(snapshot []sadr.Route[*netstack.Peer], network passNetwork) []Route {
	return r.projected(snapshot, network, false)
}

func (r *Reconciler) projected(snapshot []sadr.Route[*netstack.Peer], network passNetwork, sourced bool) []Route {
	capacity := len(snapshot)
	if !sourced {
		capacity += len(r.rt.Overlay)
	}
	out := make([]Route, 0, capacity)
	// the throw rows stand with the policy rules that read them, which linux
	// alone has, and the overlay holds with them or with a platform writing
	// the holds apart from the tun, which darwin's on lo0 is
	exit, policy, steered := r.exit(), r.rules != nil, r.table.steers()
	apart := r.keyer != nil
	// Only explicit wildcard sources can alias an unsourced kernel key.
	// Allocate their index lazily, keeping ordinary source-free passes unchanged.
	var wildcards map[netip.Prefix]int
	for _, entry := range snapshot {
		// the host's kernel holds every address cap.table assigns as one of its
		// own already, so the mirror copies no entry for one this node does not
		// originate, and an overlay prefix equal to such an address still gets its
		// hold from overlayHolds where no carve-out equals it
		if entry.Value == netstack.Assigned {
			continue
		}
		destination, ok := canonicalPrefix(entry.Destination)
		if !ok {
			continue
		}
		if reason, whole := schema.Unroutable(destination); whole {
			if !sourced && r.warned.mark(Route{Destination: destination}) {
				slog.Warn("kernel is not installing a prefix the mesh cannot carry",
					"destination", destination, "detail", reason)
			}
			continue
		}
		// Local inside the overlay is a hold unless a connected main route
		// takes this node's own site, where the mirror throws to main.
		unreachable := entry.Value == netstack.Unreachable || entry.Value == netstack.Local
		route := Route{
			Destination: destination,
			Metric:      routeMetric(destination, unreachable),
			Unreachable: unreachable,
		}
		counts := r.captures(route)
		// A hold or this node's own entry that counts as a default is declined,
		// since an unreachable route of that width would answer every lookup of
		// the host's own traffic that ends at it with an error. RFC 8966 section
		// 3.5.4 is kept for it by the mesh's own lookup, for each tun read no
		// steering policy takes past it.
		// An exit declines every route that counts, capture allowed or not:
		// with another exit's default in this table, on linux the exit's own
		// traffic from its own prefixes would take it into the tun at 5430 and
		// out of that exit (routing.md, where a lookup ends on Linux).
		// Mode 3 declines every route that counts as well, and installs its
		// own two defaults below in their place: what such a route covers
		// would otherwise leave by an exit the path does not name.
		if counts && (sourced || unreachable || !r.capture || exit || steered) {
			continue
		}
		// This node's own prefix outside the overlay is a throw. Inside it,
		// only a connected main route for the same prefix can replace the
		// hold with a throw. Without policy rules nothing reads a throw.
		if entry.Value == netstack.Local && (!schema.InsideOverlay(destination, r.rt.Overlay) ||
			policy && !entry.Source.IsValid() && r.ownSiteMainRoute(destination, network.network)) {
			if !policy {
				continue
			}
			route.Unreachable, route.Throw = false, true
		}
		if entry.Source.IsValid() {
			source, ok := canonicalPrefix(entry.Source)
			if !ok || source.Addr().Is4() || destination.Addr().Is4() {
				// the IPv4 FIB has no source-specific lookup, and installing
				// such a route as an ordinary one would steal traffic from
				// every other source. Report it and leave it to the mesh's
				// own table, where forwarding still honors it.
				if r.warned.mark(Route{Destination: destination, Source: entry.Source}) {
					slog.Warn("kernel cannot install source-specific IPv4 route",
						"destination", destination, "source", entry.Source)
				}
				continue
			}
			if policy && !sourced && source.Bits() > 0 && !counts {
				continue
			}
			if source.Bits() > 0 {
				route.Source = source
			}
			if source.Bits() == 0 && wildcards == nil {
				wildcards = make(map[netip.Prefix]int)
				for i, held := range out {
					if held.Destination.Addr().Is6() && !held.Source.IsValid() {
						wildcards[held.Destination] = i
					}
				}
			}
		}
		if wildcards != nil && destination.Addr().Is6() && !route.Source.IsValid() {
			if i, exists := wildcards[destination]; exists {
				// Among eligible entries, explicit ::/0 outranks no source,
				// including when it holds a destination the plain peer offers.
				if entry.Source.IsValid() {
					out[i] = route
				}
				continue
			}
			wildcards[destination] = len(out)
		}
		out = append(out, route)
	}
	if sourced {
		return out
	}
	r.warned.end()
	if policy || apart {
		out = r.overlayHolds(out, network.carved)
	}
	if policy {
		out = r.carveThrows(out, network.carved, snapshot)
	}
	if steered {
		out = r.steeredDefaults(out)
	}
	return out
}

// ownSiteMainRoute requires the actual main lookup to reach this link's
// connected route before letting the overlay rule throw past the mesh
func (r *Reconciler) ownSiteMainRoute(destination netip.Prefix, network NetworkState) bool {
	looker, ok := r.plat.(looker)
	if !ok {
		return false
	}
	family := network.IPv4
	if destination.Addr().Is6() {
		family = network.IPv6
	}
	for _, link := range family.Links {
		if link.Name == Loopback {
			continue
		}
		for _, address := range link.Prefixes {
			if address.Masked() != destination {
				continue
			}
			probe := lastAddress(destination).Prev()
			for slices.ContainsFunc(link.Prefixes, func(p netip.Prefix) bool { return p.Addr() == probe }) {
				probe = probe.Prev()
			}
			if !destination.Contains(probe) || probe == destination.Addr() {
				continue
			}
			answers, err := looker.lookups([]RouteRead{{Destination: probe, Mark: schema.UnderlayMark}})
			if err != nil {
				if r.warned.mark(Route{Destination: destination}) {
					slog.Warn("kernel cannot verify the main route for this node's site", "destination", destination, "error", err)
				}
				return false
			}
			route := answers[0].Route
			if answers[0].Err != nil || route.Table != uint32(schema.TableMain) || route.Prefix != destination || route.Type != "unicast" {
				continue
			}
			if slices.ContainsFunc(route.NextHops, func(hop NextHop) bool {
				return hop.Device == link.Name && !hop.Gateway.IsValid() && !hop.Dead && !hop.LinkDown
			}) {
				return true
			}
		}
	}
	return false
}

// overlayHolds adds an unreachable hold to the pass's routes, once, for each
// prefix of the overlay that no carve-out equals. The loader refuses an
// overlay prefix holding an address of a class schema.Unroutable names
// (egress.Border.Validate), the unspecified addresses among them, so no hold
// sits at a key of those classes or counts as a default. A lookup the walk
// ends at the hold is refused (routing.md, where a lookup ends on Linux and on
// macOS), where without it an overlay destination no route of the mesh covers
// would follow an exit's default into the mesh, or leave by the host's routes,
// which on a host whose uplink shares the space carries it to a stranger
// holding the same address.
func (r *Reconciler) overlayHolds(out []Route, carved []netip.Prefix) []Route {
	for _, entry := range r.rt.Overlay {
		destination, ok := canonicalPrefix(entry.Prefix)
		if !ok || slices.Contains(carved, destination) {
			continue
		}
		hold := Route{Destination: destination, Metric: holdMetric, Unreachable: true}
		if !slices.Contains(out, hold) {
			out = append(out, hold)
		}
	}
	return out
}

// carveThrows adds a throw to the pass's routes, once, for each carve-out, so
// a lookup inside it that no route of the mesh answers goes on to the rules
// after the mesh's table and meets main's route for the link. A carve-out
// lies inside an overlay prefix, so it holds no address of a class either. An
// entry of the mesh's table for the carve-out's own prefix and every source
// keeps the prefix in the mesh where desired installs it, which it does not for
// an address cap.table assigns.
func (r *Reconciler) carveThrows(out []Route, carved []netip.Prefix, snapshot []sadr.Route[*netstack.Peer]) []Route {
	for _, destination := range carved {
		throw := Route{Destination: destination, Metric: holdMetric, Throw: true}
		held := slices.ContainsFunc(snapshot, func(entry sadr.Route[*netstack.Peer]) bool {
			prefix, ok := canonicalPrefix(entry.Destination)
			return ok && prefix == destination && !entry.Source.IsValid() && entry.Value != netstack.Assigned
		})
		if !held && !slices.Contains(out, throw) {
			out = append(out, throw)
		}
	}
	return out
}

// exit reports whether this node is an exit, as schema.Exit says
func (r *Reconciler) exit() bool {
	return schema.ExitOf(r.rt.Advertised, r.rt.Announced, r.rt.EgressSegment, r.rt.Overlay).Is()
}

// limitedBroadcast is the one entry the darwin kernel installs that carries no
// flag separating it from a route of ours: scoped, RTF_STATIC, and leaving
// through the interface itself, the same shape that backend writes.
var limitedBroadcast = netip.MustParsePrefix("255.255.255.255/32")

// holdMetric is where a retraction sits among the routes to the same prefix:
// last. A lookup is longest prefix first and only then by metric, so a hold
// still outranks the covering route it exists to keep a packet away from,
// while anything else holding that exact prefix wins.
const holdMetric = ^uint32(0)

// routeMetric is the value the kernel will actually hold, so a dump compares
// equal to what was installed: a hold's, or the kernel's own default, which
// differs by family. Both the reconciler and the darwin backend answer through
// here, because darwin's FIB keeps no metric and mirrors this onto every route
// it decodes: two answers to the same question make a diff that adds and
// deletes the same route on every pass.
func routeMetric(destination netip.Prefix, unreachable bool) uint32 {
	switch {
	case unreachable:
		return holdMetric
	case !destination.Addr().Is4():
		return defaultIPv6Metric
	}
	return 0
}

// diffRoutes reports the routes the kernel is missing and the reconciler's
// own routes it still holds that the mesh no longer wants. Both results are
// sorted so a pass is reproducible and its log lines are stable.
//
// scopes says which routes this platform files under interface scope, which on
// darwin is how the kernel keys them and everywhere else is nothing. A desired
// route is compared under the scope it would be installed with, and a route
// read back under the scope the kernel actually holds, so the two agree for
// every route this reconciler installed. They disagree only for a scoped route
// it did not install, and that has to be replaced rather than accepted: an
// unbound lookup reaches a scoped route only where its longest unscoped match
// leaves by the tun, so leaving one in place of an unscoped route the mesh
// asked for strands what that route should carry, which the diff would never
// notice again.
func diffRoutes(desired, actual []Route, scopes func(Route) bool) (add, del []Route) {
	if scopes == nil {
		scopes = func(Route) bool { return false }
	}
	wanted := func(r Route) Route { r.Scoped = scopes(r); return r }
	held := func(r Route) Route { return r }
	want := make(map[Route]bool, len(desired))
	for _, route := range desired {
		want[wanted(route)] = true
	}
	have := make(map[Route]bool, len(actual))
	for _, route := range actual {
		have[held(route)] = true
	}
	emitted := make(map[Route]bool, len(desired)+len(actual))
	for _, route := range desired {
		if k := wanted(route); !have[k] && !emitted[k] {
			emitted[k] = true
			add = append(add, route)
		}
	}
	clear(emitted)
	for _, route := range actual {
		if k := held(route); !want[k] && !emitted[k] {
			emitted[k] = true
			del = append(del, route)
		}
	}
	slices.SortFunc(add, compareRoutes)
	slices.SortFunc(del, compareRoutes)
	return add, del
}

func boolOrder(b bool) int {
	if b {
		return 1
	}
	return 0
}

func compareRoutes(a, b Route) int {
	return cmp.Or(
		comparePrefixes(a.Destination, b.Destination),
		compareSourceSpecificity(a.Source, b.Source),
		cmp.Compare(a.Metric, b.Metric),
		cmp.Compare(boolOrder(a.Unreachable), boolOrder(b.Unreachable)),
		cmp.Compare(boolOrder(a.Throw), boolOrder(b.Throw)),
		cmp.Compare(boolOrder(a.Scoped), boolOrder(b.Scoped)),
	)
}

func comparePrefixes(a, b netip.Prefix) int {
	return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
}

// compareSourceSpecificity orders the more specific source prefix first, which
// is the tiebreaker RFC 9079 section 4 applies among equally specific
// destinations, with an absent source last because it stands for every source.
//
// Ordering carries policy here rather than only presentation. darwin holds one
// source per destination, so where two source-specific routes reach the same
// destination the one this list offers first is the one installed and the
// other is skipped. Ordering by address instead would hand that decision to
// whichever exit happened to be numbered lower. Nothing on linux depends on
// it, where both routes are installed and the FIB does the matching.
func compareSourceSpecificity(a, b netip.Prefix) int {
	return cmp.Or(cmp.Compare(b.Bits(), a.Bits()), a.Addr().Compare(b.Addr()))
}

// applyAddresses brings the link to the configured addresses. The only ones it
// removes are recorded in owned: an address on the link that is not configured
// and not recorded belongs to somebody else. It returns the link's addresses
// as the pass leaves them, another writer's among them, and whether it listed
// them: modes 2 and 3, and every pass on a covering platform, which skips a
// route of a family the link holds no address of, read them even where
// cap.table assigns nothing. A listing that serves the covering platform's
// read alone fails no pass, and is logged once per run of failures.
func (r *Reconciler) applyAddresses() (tun []netip.Prefix, listed bool, err error) {
	_, covering := r.plat.(coverer)
	bareOnly := len(r.addresses) == 0 && len(r.owned) == 0 && r.table.Mode() == nil
	if bareOnly && !covering {
		return nil, false, nil
	}
	actual, err := r.plat.Addrs()
	if err != nil && bareOnly {
		if !r.unlisted {
			slog.Warn("kernel could not list the tun's addresses, so it keeps the families the last listing found without one",
				"interface", r.rt.Interface, "err", err)
		}
		r.unlisted = true
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("list addresses: %w", err)
	}
	r.unlisted = false
	keysByLength := func(netip.Addr) bool { return false }
	if p, ok := r.plat.(lengthKeyer); ok {
		keysByLength = p.keysByLength
	}
	var relengthed, stale []netip.Prefix
	for prefix := range r.owned {
		if slices.Contains(r.addresses, prefix) {
			continue
		}
		if !keysByLength(prefix.Addr()) && slices.ContainsFunc(r.addresses, func(wanted netip.Prefix) bool { return wanted.Addr() == prefix.Addr() }) {
			relengthed = append(relengthed, prefix)
		} else {
			stale = append(stale, prefix)
		}
	}
	slices.SortFunc(relengthed, comparePrefixes)
	slices.SortFunc(stale, comparePrefixes)
	// before the adds, so an address of ours given another length is replaced rather than left as another writer's
	removed, errs := r.release(relengthed, actual)
	for _, prefix := range removed {
		slog.Info("kernel address removed", "interface", r.rt.Interface, "address", prefix)
		r.changed = true
	}
	have := make(map[netip.Prefix]bool, len(actual))
	held := make(map[netip.Addr]netip.Prefix, len(actual))
	for _, prefix := range actual {
		// a stale prefix at a wanted address is ours at another length on a platform that keeps the two apart
		if slices.Contains(removed, prefix) || slices.Contains(stale, prefix) {
			continue
		}
		have[prefix] = true
		held[prefix.Addr()] = prefix
		// the kernel puts a link-local address on the tun itself, and RFC 4291 section 2.5.6 has nothing forwarded to its network
		if r.owned[prefix] || len(r.rt.Classes) == 0 || prefix.Addr().Is6() && prefix.Addr().IsLinkLocalUnicast() {
			continue
		}
		if class, ok := ConnectedNoneClass(prefix, r.rt.Overlay, r.rt.Classes); ok && r.warnedConnected.mark(prefix) {
			slog.Warn("kernel is leaving an address it does not own whose network reaches a none class outside overlay",
				"interface", r.rt.Interface, "address", prefix, "class", class.From, "fix", "delete the address")
		}
	}
	var added []netip.Prefix
	for _, prefix := range r.addresses {
		if have[prefix] {
			continue
		}
		// Both platforms assign an address by upsert: linux matches an
		// existing ifa by address alone and darwin's SIOCAIFADDR has no
		// "already present" at all, so assigning the same address under a
		// different prefix length rewrites somebody else's entry and reports
		// success. The reconciler would then record it as its own and take it
		// away at shutdown, against the rule that only an address it added
		// itself is ever removed. ranet3 attaches to a tun it did not
		// necessarily create, so this is reachable without anything unusual.
		if existing, taken := held[prefix.Addr()]; taken {
			if r.warnedAddrs.mark(prefix) {
				slog.Warn("kernel is leaving an address another writer holds",
					"interface", r.rt.Interface, "address", prefix, "held_as", existing)
			}
			continue
		}
		if err := r.plat.AddAddr(prefix); err != nil {
			errs = append(errs, fmt.Errorf("add address %s: %w", prefix, err))
			continue
		}
		slog.Info("kernel address assigned", "interface", r.rt.Interface, "address", prefix)
		r.owned[prefix], r.changed = true, true
		added = append(added, prefix)
	}
	// the rest after the adds, so a renumbered tun is never left without an IPv4 address
	// linux flushes every IPv4 route out of a device that has none, another writer's among them
	gone, failed := r.release(stale, actual)
	errs = append(errs, failed...)
	for _, prefix := range gone {
		slog.Info("kernel address removed", "interface", r.rt.Interface, "address", prefix)
		r.changed = true
	}
	r.warnedAddrs.end()
	r.warnedConnected.end()
	tun = slices.DeleteFunc(slices.Clone(actual), func(prefix netip.Prefix) bool {
		return slices.Contains(removed, prefix) || slices.Contains(gone, prefix)
	})
	return append(tun, added...), true, errors.Join(errs...)
}

// mendDownSet lists the rules once more after the last withdrawal for cause,
// which no pass follows, and restores missing down rules, including those
// another writer deleted between the withdrawal's listing and its writes
func (r *Reconciler) mendDownSet(cause error) error {
	if r.rules == nil || !r.leavesDownSet(cause) {
		return nil
	}
	held, err := r.rules.Rules()
	if err != nil {
		return fmt.Errorf("list rules: %w", err)
	}
	var errs []error
	for _, rule := range r.downSet() {
		if rule.Priority == priorityDownMain {
			refusal, _ := pairOf(rule.To)
			if !slices.Contains(held, refusal) {
				if slices.Contains(held, rule) {
					if err := r.rules.DelRule(rule); err != nil {
						errs = append(errs, fmt.Errorf("delete rule %s: %w", rule, err))
					}
				}
				continue
			}
		}
		if slices.Contains(held, rule) {
			continue
		}
		if err := r.rules.AddRule(rule); err != nil {
			errs = append(errs, fmt.Errorf("add rule %s: %w", rule, err))
			continue
		}
		held = append(held, rule)
	}
	return errors.Join(errs...)
}

// errStopped is the cause of a withdrawal the control socket's stop asks for
var errStopped = errors.New("stopped over the control socket")

// withdraw removes what this reconciler holds for a stop of cause: every route
// still carrying its marker, every address it added itself, and the kill
// switch, whoever wrote it, but where cause is ErrMeshFailed and the
// capability in force asks for the switch, which it leaves, listing it only
// to say in a warning whether one is there.
// Routes are read back rather than remembered, so routes an earlier crashed
// instance left behind go with them.
//
// What the rules become is withdrawRules'. A family whose rules did not all
// go as asked keeps its routes, and the error says so.
// The rules go first, and the routes after them.
func (r *Reconciler) withdraw(cause error) error {
	if err := r.cleanupSourcedKey(); err != nil {
		return err
	}
	var sourcedErr error
	if r.table.Sourced != nil {
		withdraw, ok := r.plat.(interface {
			withdrawSourcedAdmission(*Reconciler) (bool, error)
		})
		if !ok {
			return fmt.Errorf("sourced withdrawal is unavailable on this platform")
		}
		var safe bool
		safe, sourcedErr = withdraw.withdrawSourcedAdmission(r)
		if !safe {
			r.sourcedFailure(sourcedErr)
			return sourcedErr
		}
	}
	r.report(nil)
	r.reportExit(nil)
	kept, rules, added, errs := r.withdrawRules(cause)
	if sourcedErr != nil {
		errs = append(errs, sourcedErr)
	}
	for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
		if kept[family] {
			errs = append(errs, fmt.Errorf("left the %s routes and every %s rule not deleted in place", family, family))
		}
	}
	routes, err := r.plat.Routes()
	// the capture stands where the listing failed or a capturing route's delete does
	r.capturing = r.capturing && err != nil
	if err != nil {
		errs = append(errs, fmt.Errorf("list routes: %w", err))
	}
	withdrawn := 0
	var stayed []Route
	for _, route := range routes {
		if !kept[familyOf(route.Destination.Addr())] {
			err := r.plat.DelRoute(route)
			if err == nil {
				withdrawn++
				continue
			}
			errs = append(errs, fmt.Errorf("delete route %s: %w", route, err))
		}
		r.capturing = r.capturing || r.captures(route)
		stayed = append(stayed, route)
	}
	// where the listing failed, what the last pass left stands as told. The
	// routes whose delete failed stay, and the listing read every add.
	if err == nil {
		r.unanswered = nil
		r.installed = make(map[Route]bool, len(stayed))
		for _, route := range stayed {
			r.installed[route] = true
		}
		if sink, ok := r.src.(InstalledSink); ok {
			sink.Installed(stayed)
		}
	}
	// An address is removed only while the link still carries exactly what was
	// installed. darwin's SIOCDIFADDR matches on the address alone, so another
	// writer that rewrote ours under a different prefix length, which its
	// SIOCAIFADDR upsert lets it do, would otherwise have its entry taken away
	// by this shutdown. applyAddresses reads the link back rather than
	// trusting the record for the same reason, and refuses on the same
	// failure: a readback that did not happen is not one that said yes.
	held, err := r.plat.Addrs()
	addresses := slices.SortedFunc(maps.Keys(r.owned), comparePrefixes)
	if err != nil {
		errs = append(errs, fmt.Errorf("list addresses: %w", err))
		slog.Warn("kernel is leaving every address it installed, the link would not read back",
			"interface", r.rt.Interface, "addresses", len(addresses))
		addresses = nil
	}
	removed, failed := r.release(addresses, held)
	errs = append(errs, failed...)
	// the switch goes after the rules and the routes, so it holds the host's traffic while they go
	if sw := r.sw; sw != nil && !r.fallbackClear {
		where := sw.form().where
		if errors.Is(cause, ErrMeshFailed) && r.table.writesFallback() {
			// the listing words the warning alone, so one that fails deletes nothing
			switch held, err := sw.holdsFallback(); {
			case err != nil:
				slog.Warn("kernel is leaving any kill switch there after the mesh failed, which it could not list", "where", where, "state", r.fallbackState, "err", err)
			case held:
				slog.Warn("kernel is leaving its kill switch after the mesh failed", "where", where, "state", r.fallbackState)
			default:
				slog.Warn("kernel found no kill switch to leave after the mesh failed, so the host's traffic leaves by its routes", "where", where, "state", r.fallbackState)
			}
		} else {
			if err := sw.deleteFallback(); err != nil {
				errs = append(errs, fmt.Errorf("delete the kill switch, %s: %w", where, err))
			} else {
				r.fallbackClear = true
				r.fallbackDropped, r.fallbackBytes = 0, 0
			}
			r.reportFallbackState(nil)
		}
	}
	if r.table.Sourced != nil && r.dropHold.Load() && len(errs) == 0 {
		clear, ok := r.plat.(interface{ clearSourcedStanding() error })
		if !ok {
			errs = append(errs, fmt.Errorf("sourced standing withdrawal is unavailable on this platform"))
		} else if err := clear.clearSourcedStanding(); err != nil {
			errs = append(errs, err)
		}
	}
	// Every count is of something that left, so a line reporting nothing
	// removed is a shutdown that removed nothing. A pass of a stopped reconciler
	// logs only where it wrote.
	if !logsOnlyAWrite(cause) || withdrawn+len(removed)+rules+added > 0 {
		slog.Info("kernel reconciler withdrawn", "routes", withdrawn, "addresses", len(removed), "rules", rules, "held", r.routePass.Held)
	}
	return errors.Join(errs...)
}

// leavesDownSet reports whether a withdrawal for cause leaves the down set: a
// stop has a cause, and a withdrawal with none, which only a test asks for,
// takes the down set with the rest, as DropHold has the operator's stop do
func (r *Reconciler) leavesDownSet(cause error) bool {
	return cause != nil && !r.dropHold.Load()
}

// logsOnlyAWrite reports whether a withdrawal for cause logs only where it
// wrote: a pass of a stopped reconciler, which runs at every wake, does
func logsOnlyAWrite(cause error) bool { return cause == errStopped }

// withdrawRules brings this reconciler's rules to what a stop of cause leaves:
// it lists them, brings the down rules to the down set where the stop leaves
// it, in the order a start that stages writes them (rePair), so a withdrawal
// that finds the kernel as the stop asks writes nothing, and deletes every
// other rule of its protocol in withdrawOrder. Where the listing fails it
// adds each refusal before its lookup, deleting the lookup if the refusal fails.
// Rules go the same way routes do, read back under this reconciler's own
// protocol rather than remembered, so one an earlier instance left behind
// leaves with them. A family whose down set did not all go in, or
// whose rules could not all be listed or deleted, is kept: it keeps every rule
// not deleted. It records the count of the pairs that stand, or that the count
// is not known where the rules could not be listed, and returns the families
// kept, the rules deleted and the rules added.
func (r *Reconciler) withdrawRules(cause error) (kept map[Family]bool, deleted, added int, errs []error) {
	kept = map[Family]bool{}
	r.released = false
	if r.rules == nil {
		r.routePass.Held, r.routePass.HeldUnknown = 0, false
		return kept, 0, 0, nil
	}
	r.derived.Store(nil)
	held, listErr := r.rules.Rules()
	if listErr != nil {
		errs = append(errs, fmt.Errorf("list rules: %w", listErr))
		kept[FamilyIPv4], kept[FamilyIPv6] = true, true
	} else {
		r.noteDeleted(held)
	}
	leaves := r.leavesDownSet(cause)
	v := &ruleView{r: r, rules: held, broken: listErr != nil}
	if leaves {
		v.held = heldOverlay(r.rt.Overlay, r.readNetwork().carved)
	}
	down := downRules(v.held)
	switch {
	case listErr != nil:
		refusalStands := false
		for _, rule := range down {
			if rule.Priority == priorityDownMain && !refusalStands {
				continue
			}
			err := r.rules.AddRule(rule)
			if rule.Priority == priorityDownRefused {
				refusalStands = err == nil
				if !refusalStands {
					_, lookup := pairOf(rule.To)
					if delErr := r.rules.DelRule(lookup); delErr != nil {
						errs = append(errs, fmt.Errorf("delete rule %s: %w", lookup, delErr))
					}
				}
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("add rule %s: %w", rule, err))
				continue
			}
			added++
		}
	case leaves:
		r.rePair(v)
		for _, rule := range down {
			if rule.Priority != priorityDownRefused || !v.broken && v.has(rule) {
				continue
			}
			_, lookup := pairOf(rule.To)
			if v.broken {
				if err := r.rules.DelRule(lookup); err != nil {
					v.errs = append(v.errs, fmt.Errorf("delete rule %s: %w", lookup, err))
				}
			} else {
				v.del(lookup)
			}
		}
		errs = append(errs, v.errs...)
		held, added, deleted = v.rules, v.added, v.removed
		for _, family := range []Family{FamilyIPv4, FamilyIPv6} {
			kept[family] = slices.ContainsFunc(down, func(rule Rule) bool { return rule.Family == family && !v.has(rule) }) ||
				slices.ContainsFunc(held, func(rule Rule) bool { return rule.Family == family && isDownRule(rule) && !slices.Contains(down, rule) })
		}
	}
	var standing []Rule
	for _, rule := range withdrawOrder(held) {
		if leaves && isDownRule(rule) {
			standing = append(standing, rule)
			continue
		}
		if !kept[rule.Family] {
			err := r.rules.DelRule(rule)
			if err == nil {
				deleted++
				continue
			}
			errs = append(errs, fmt.Errorf("delete rule %s: %w", rule, err))
			kept[rule.Family] = true
		}
		standing = append(standing, rule)
	}
	// a listing or a reread that failed reads no count, as the writes alone do not say what stands
	r.routePass.HeldUnknown = v.broken
	if v.broken {
		r.routePass.Held, r.standing = 0, nil
	} else {
		r.routePass.Held, r.standing = heldPairs(standing), standing
	}
	return kept, deleted, added, errs
}

// release takes each address of ours in prefixes off the link while held shows it as it was added
// it forgets one held shows otherwise, which is no longer this reconciler's to take
func (r *Reconciler) release(prefixes, held []netip.Prefix) (removed []netip.Prefix, errs []error) {
	for _, prefix := range prefixes {
		if !slices.Contains(held, prefix) {
			slog.Warn("kernel is leaving an address it no longer holds as it installed it",
				"interface", r.rt.Interface, "address", prefix)
			delete(r.owned, prefix)
			continue
		}
		if err := r.plat.DelAddr(prefix); err != nil {
			errs = append(errs, fmt.Errorf("delete address %s: %w", prefix, err))
			continue
		}
		delete(r.owned, prefix)
		removed = append(removed, prefix)
	}
	return removed, errs
}

// lengthKeyer is implemented by a platform whose kernel keys an address of a family by its prefix length as well, which is linux IPv4 alone
// there a new length goes on beside the old one, which comes off after it
// a family keyed by address alone takes the old length off first
type lengthKeyer interface{ keysByLength(netip.Addr) bool }

// canonicalPrefix puts a prefix in the one form the kernel reports, so a diff
// key built from a snapshot compares equal to one built from a route dump. The
// 4-in-6 form is deliberately left alone rather than unmapped: sadr keeps such
// a prefix in its IPv6 table and the kernel would hold it as an IPv6 route, so
// unmapping here would make the two sides disagree about the family.
func canonicalPrefix(prefix netip.Prefix) (netip.Prefix, bool) {
	if !prefix.IsValid() {
		return netip.Prefix{}, false
	}
	canonical := netip.PrefixFrom(prefix.Addr().WithZone(""), prefix.Bits())
	if !canonical.IsValid() {
		return netip.Prefix{}, false
	}
	return canonical.Masked(), true
}

// scoper is implemented by a platform whose kernel keys a route by interface
// scope as well as by its destination, which is darwin alone.
type scoper interface{ scopes(Route) bool }

// ownRewriter is implemented by a platform whose kernel rewrites a host route
// out of the tun at one address of the tun's into a form the platform cannot
// read back as its own, which is darwin alone
// (routePlatform.rewritesOwnRoutes). The reconciler writes such a platform no
// route there out of the tun, a hold or a reachable one. The cut in
// applyRoutes declines each route at such an address in every list its splits
// and its cut make, the members handed back after a refused route among them,
// all but a hold with no source at a key of the overlay in force, which the
// platform writes on lo0 (atOwnAddress). For an IPv6 address, whoever put it
// on the tun, the host's own route at it is the kernel's (in6_ifaddloop),
// which sends the packet out of the tun into the mesh, and for an IPv4 address
// in the form the reconciler assigns, the far end the address itself, the
// kernel's host route to the far end is at the address and out of the tun too
// (in_ifinit). The mesh sends what it reads there by its own table, so a route
// written there would carry nothing that route does not. An IPv4 address
// another program put on the tun with another far end or none has no route of
// the kernel's at it, and a route there is declined all the same, since the
// kernel would mark it local (in_addroute).
type ownRewriter interface{ rewritesOwnRoutes() }

// atOwnAddress reports a route of the pass, a hold or a reachable one,
// whatever its source, a route of the mesh's or a half or a piece of one, at
// one address the tun held at the last listing, on a platform that rewrites
// one. It keeps each hold with no source at a key of the overlay in force,
// which the platform writes apart from the tun: the hold overlayHolds gives
// the key, and the mesh's own entry there, the latter also where a carve-out
// equals the key and overlayHolds gives none.
func (r *Reconciler) atOwnAddress(route Route) bool {
	return r.rewriter != nil && route.Destination.IsSingleIP() &&
		slices.ContainsFunc(r.tun, func(address netip.Prefix) bool { return address.Addr() == route.Destination.Addr() }) &&
		!(route.Unreachable && !route.Source.IsValid() && slices.Contains(overlayKeys(r.rt.Overlay), route.Destination))
}

// coverFamilies is the families whose zero routes the pass installs as the
// cover: on a covering platform in modes 2 and 3, each the tun holds an
// overlay address of as status, the last that judged the mode, found it, and
// none in mode off or before such a pass.
func (r *Reconciler) coverFamilies(status *ExitStatus) []Family {
	if _, ok := r.plat.(coverer); !ok || status == nil {
		return nil
	}
	return slices.DeleteFunc([]Family{FamilyIPv4, FamilyIPv6}, func(family Family) bool {
		return slices.Contains(status.Unaddressed, family)
	})
}

// bareFamilies is each family held, the tun's addresses, holds no address of,
// whoever wrote it
func bareFamilies(held []netip.Prefix) []Family {
	return slices.DeleteFunc([]Family{FamilyIPv4, FamilyIPv6}, func(family Family) bool {
		return slices.ContainsFunc(held, func(address netip.Prefix) bool { return familyOf(address.Addr()) == family })
	})
}

func (r *Reconciler) platformScopes() func(Route) bool {
	if p, ok := r.plat.(scoper); ok {
		return p.scopes
	}
	return nil
}
