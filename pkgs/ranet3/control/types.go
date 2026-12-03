// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

// Package control is the wire format of a running node's live view and of the
// few verbs that act on it, the client that speaks it and the server that
// answers. The daemon serves JSON over a unix socket and the same binary's
// subcommands render it, which is the answer to `birdc show babel neighbors`
// and `birdc show route` once Babel has moved out of BIRD.
//
// # What a caller uses
//
// A monitor or a control plane dials [DefaultSocket] with [Dial] and reads
// [Client.Status], [Client.Neighbors], [Client.Routes], [Client.Sessions] and
// [Client.Peers], each of which returns the types declared here. A program
// that holds a node of its own instead implements [Source] and hands it to
// [Serve] over a listener from [Listen]. The daemon in this repository is one
// such program and takes no privileged path of its own. The Render functions
// write the same values as the text the subcommands print.
//
// A Source that also implements [Sink] serves the operational verbs as
// well, and one that does not serves the reads alone and refuses every write
// by name rather than by a missing route.
//
// Nothing outside this package is needed to speak the protocol: the types are
// plain structs over [net/netip] addresses and a [Duration] that marshals as a
// Go duration string, and the paths are named constants.
//
// # What the socket grants
//
// The reads carry the mesh's topology and this node's counters and change
// nothing at all. The writes in [Sink] stop and start a subsystem, drop the
// sessions this node holds for one peer so its dialer opens them again,
// replace a Child SA, re-read the configuration file, and take the node off
// the mesh and put it back. None of them touches the configuration: the file
// stays its only entry point. Down is the one verb whose state outlives the
// process, as a flag in the daemon's state directory, because a node taken off
// the mesh to be worked on has to stay off through the restarts and reboots
// the work brings. The flag asks for nothing more than a file without peers,
// link.listen, cap.table or cap.egress would, and none of the other verbs
// holds state of its own past the process.
//
// The socket's mode is the only check. Whoever can open the socket reads
// every path and asks every verb, the paths under [PathDebug] included, so a
// group the socket is shared with controls the daemon as root does, as "Who
// may use it" on the control socket page describes.
//
// Each verb acts on something the file already decides (cap.table,
// cap.segment's steering, link.listen, the peers list, and the file itself),
// and none adds what the file cannot express, such as a peer, a key or an
// address. [Subsystem] is a closed set for the same reason.
//
// The two halves are told apart by method rather than by path. A read answers
// GET and HEAD and nothing else, so a caller that reaches a write path with a
// GET is refused rather than acted on. A write answers POST alone, because a
// second rekey is a second exchange rather than the same one repeated.
//
// # Debug paths
//
// a debug path may change or go in any revision
//
// # Versioning
//
// Paths carry a /v0 prefix. v0 promises that a client and a daemon built from
// the same revision agree, and nothing wider.
package control

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"time"
)

// Paths the handler serves, named so the client and the server cannot drift.
// The reads in the first group answer a GET and the verbs in the second a
// POST. See the package doc for why the method rather than the prefix
// separates them.
const (
	PathStatus    = "/v0/status"
	PathNeighbors = "/v0/neighbors"
	PathRoutes    = "/v0/routes"
	PathSessions  = "/v0/sessions"
	PathPeers     = "/v0/peers"
	PathMetrics   = "/v0/metrics"

	PathDisable = "/v0/disable"
	PathEnable  = "/v0/enable"
	PathRedial  = "/v0/redial"
	PathRekey   = "/v0/rekey"
	PathReload  = "/v0/reload"
	PathDown    = "/v0/down"
	PathUp      = "/v0/up"
)

// Source is everything the control surface reads. The runtime implements it.
// Each method takes the lock its own subsystem runs under and returns a value,
// so a handler never holds a lock while writing to a socket.
type Source interface {
	Status() Status
	Neighbors() []Neighbor
	Routes() []Route
	Sessions() []Session
	Peers() []Peer
	// Metrics writes the Prometheus text exposition format. It is served here
	// as well as on the metrics listener, so a node can be scraped by hand
	// without an operator having to bind a port to do it, and it is written
	// rather than returned because the daemon already renders it that way.
	// The handler writes into a buffer first, so a slow reader on the socket
	// does not hold whatever locks a render takes.
	Metrics(io.Writer)
}

// Subsystem names one part of a node that can be stopped and started again.
// The set is closed and stays closed: each of the three is a block of the
// configuration file, so stopping one asks for nothing the file could not say,
// and a name outside the set is refused rather than reaching for whatever a
// later runtime happens to call itself.
type Subsystem string

const (
	// SubsystemReconciler is the cap.table route reconciler. Stopping it
	// withdraws every route, address and rule it installed and the kill switch,
	// the same as `birdc disable` on a kernel protocol while Babel lived in
	// BIRD.
	SubsystemReconciler Subsystem = "reconciler"
	// SubsystemSteering is cap.segment's steer policies, the decision to send
	// this node's own packets through a segment list. Stopping it sends them
	// by the route table instead, which is the node without the policies.
	SubsystemSteering Subsystem = "steering"
	// SubsystemResponder is link.listen, answering peers that dial in.
	// Stopping it leaves the sessions this node already holds alone, dialed
	// and answered alike, and refuses the next handshake.
	SubsystemResponder Subsystem = "responder"
)

// Subsystems is the closed set, in the order a usage line names them.
var Subsystems = []Subsystem{SubsystemReconciler, SubsystemSteering, SubsystemResponder}

// SubsystemNames is the same set as plain strings, for a usage line and for
// shell completion.
func SubsystemNames() []string {
	out := make([]string, 0, len(Subsystems))
	for _, name := range Subsystems {
		out = append(out, string(name))
	}
	return out
}

// Request is the body of a write. One shape serves every verb, and each verb
// reads the fields it needs and ignores the others. A member no field names is
// refused. An empty body decodes as the zero value.
type Request struct {
	Subsystem Subsystem `json:"subsystem,omitempty"`
	Peer      string    `json:"peer,omitempty"`
	All       bool      `json:"all,omitempty"`
}

// Result is the answer to a write. Acted names what the verb reached, one
// entry per subsystem or per path, so a script sees the same list the sentence
// summarizes. Detail is that sentence, written once here rather than once in
// the daemon's log and again in the subcommand.
type Result struct {
	Acted []string `json:"acted,omitempty"`
	// Missed names what the verb asked of and did not reach, each with why
	// the subcommand exits 1 on a result with any
	Missed []Missed `json:"missed,omitempty"`
	Detail string   `json:"detail"`
}

// Missed is one entry a verb asked of that did not do what it asked, and why
type Missed struct {
	Entry  string `json:"entry"`
	Reason string `json:"reason"`
}

// Sink is the write path, and is optional: [Handler] serves these verbs for a
// [Source] that implements it and refuses them by name for one that does not.
//
// Every method reports what it reached, or an error naming what this node does
// not run. A verb that found nothing is an error rather than a quiet success,
// because an operator told "steering is off" by a node that never steered has
// been told nothing.
//
// ctx is the request's, which carries its caller for [CallerOf]
type Sink interface {
	// SetSubsystem stops or starts one subsystem. The state lives in the
	// process, so a restart returns to whatever the file says and a reload
	// leaves it as an operator set it. A signed trust document can change as
	// nodes join the mesh, and re-enabling on one would undo a decision
	// made minutes earlier.
	SetSubsystem(ctx context.Context, name Subsystem, on bool) (Result, error)
	// Redial drops the sessions this node holds for one peer, or every
	// session, and sets the matching dialers going again at once rather than
	// after the reconnect delay. It is the answer to a peer that holds a
	// session this node no longer has, on the side that can act, and with
	// every peer the answer to a network change nothing on this host saw.
	Redial(ctx context.Context, peer string, all bool) (Result, error)
	// Rekey asks one peer's sessions, or every session, to replace their Child
	// SA, and waits a bounded time for the exchanges. The answer names the
	// sessions that rekeyed in Acted and each that did not in Missed with why,
	// a rekey still running when the wait ran out among them.
	Rekey(ctx context.Context, peer string, all bool) (Result, error)
	// Reload re-reads the configuration file and the trust document it names,
	// as SIGHUP does, so a supervisor is not the only way to ask.
	Reload(ctx context.Context) (Result, error)
	// Down takes the node off the mesh and keeps its daemon, tun and socket
	// every dialer, the responder and Babel stop, every session is closed with a Delete
	// and the routes, rules and addresses the node installed and the kill switch are withdrawn, but on Linux a reconciler adds the down set and leaves it, unless SetSubsystem stopped the reconciler first
	// an exit retracts its advertisement and on Linux keeps its translation chain and writes stopped rules in place of its own,
	// whose drops exit-nodes.md gives under "Reloads, down and up"
	// the flag it writes first keeps the node down through a restart until Up
	Down(ctx context.Context) (Result, error)
	// Up removes the flag and puts the node back on the mesh as a start would
	// a subsystem somebody disabled stays disabled
	Up(ctx context.Context) (Result, error)
}

// Duration is a time.Duration that reads as "4s" in JSON rather than as a
// count of nanoseconds, because the output of this package is read by people
// at least as often as by programs.
type Duration time.Duration

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var text string
	if err := json.Unmarshal(b, &text); err != nil {
		return err
	}
	parsed, err := time.ParseDuration(text)
	if err != nil {
		return err
	}
	*d = Duration(parsed)
	return nil
}

func (d Duration) String() string { return time.Duration(d).String() }

// Status is the node as a whole: who it is, what it is attached to, and the
// counts that say whether the mesh around it is healthy.
type Status struct {
	Version string `json:"version"`
	// Node is the canonical form of this node
	Node string `json:"node"`
	Port uint16 `json:"port"`
	// Endpoints is this node's own local endpoints, "<serial>/<family>".
	Endpoints []string  `json:"endpoints"`
	TUN       string    `json:"tun"`
	MTU       int       `json:"mtu"`
	Queues    int       `json:"queues"`
	StartedAt time.Time `json:"started_at"`
	Uptime    Duration  `json:"uptime"`
	// Initiator is whether this node has a peer to dial, from dial.to or dial.all
	Initiator bool `json:"initiator"`
	// Responder, FullMesh and NoTransit are the settings that decide, with
	// Initiator, which node this is on a fleet, so they are reported rather than
	// left to be read back off the config file on a machine an operator is not on.
	Responder bool `json:"responder"`
	FullMesh  bool `json:"full_mesh"`
	NoTransit bool `json:"no_transit"`
	// ForwardsIPv4 and ForwardsIPv6 are the kernel's forwarding, per family, null where the node could not read the setting
	ForwardsIPv4 *bool        `json:"forwards_ipv4"`
	ForwardsIPv6 *bool        `json:"forwards_ipv6"`
	Trust        *TrustStatus `json:"trust"`
	Kernel       KernelStatus `json:"kernel"`
	Egress       EgressStatus `json:"egress"`
	// Border is absent on a node that runs no antispoof filter and writes no overlay
	Border *BorderStatus `json:"antispoof,omitempty"`
	Counts Counts        `json:"counts"`
	// BabelNeighborsDown names session paths whose previously heard neighbor timed out
	BabelNeighborsDown []string     `json:"babel_neighbors_down,omitempty"`
	ESP                ESPCounters  `json:"esp"`
	Originate          []Originated `json:"originate"`
	// MeshAddresses is the address of each host prefix cap.route announces or cap.table assigns, once, which cap.egress translates into the mesh under
	MeshAddresses []netip.Addr `json:"mesh_addresses"`
	// Segments lists the addresses this node answers for as a waypoint or an
	// exit, each written as the address and the behavior, then for an egress
	// segment its delivery and its allow list. It is absent on a
	// node that configures no segment routing, which is most of them.
	Segments []string `json:"segments,omitempty"`
	// Steering is the cap.segment steer policies deciding which of this node's
	// own packets go through a segment list, in the order they were written,
	// cap.exit via's path not among them.
	Steering []string `json:"steering,omitempty"`
	// SegmentCounters is always present, zeroes included. Omitting it while
	// nothing had happened yet would read the same as a node with no segment
	// routing at all, and those are the two states a reader is trying to tell
	// apart.
	SegmentCounters SegmentCounters `json:"segment_counters"`
	// Transit is always present, zeroes included, since a node that has decided nothing yet would otherwise read as one that counts nothing
	Transit TransitCounters `json:"transit"`
	// Disabled names the subsystems somebody stopped over the control socket,
	// and is absent where none is. A node whose file says it reconciles routes
	// and which is not reconciling them says so here and nowhere else, so this
	// is the field that keeps a disable from being invisible to whoever comes
	// after.
	Disabled []Subsystem `json:"disabled,omitempty"`
	// Down is present while somebody has taken this node off the mesh
	Down *Down `json:"down,omitempty"`
}

// Down is a node off the mesh, since when its flag says and for how long
type Down struct {
	Since time.Time `json:"since"`
	For   Duration  `json:"for"`
}

// SegmentCounters is this node's segment routing, counted since startup.
// Forwarded is packets an End sent on to their next segment, a cut one
// counted for each fragment, Delivered is packets an End.DT46 took the outer
// header off and handed to the mesh's forwarding decision, and Dropped is
// packets addressed to one of this node's segments that it refused or would
// not act on, and packets End rewrote that went no further.
type SegmentCounters struct {
	Forwarded uint64 `json:"forwarded"`
	Delivered uint64 `json:"delivered"`
	Dropped   uint64 `json:"dropped"`
	// Steered counts this node's own packets a policy encapsulated, Unsteered
	// the ones a policy claimed and could not, and Unrouted the ones it
	// encapsulated toward a first segment the mesh had no route to, or,
	// along cap.exit via's path, a first segment that has no route of its
	// own. Both failures drop the packet, because a policy here selects an
	// exit and the route it overrides puts the packet out of another node
	// under a source that node does not announce.
	Steered   uint64 `json:"steered"`
	Unsteered uint64 `json:"unsteered"`
	Unrouted  uint64 `json:"unrouted"`
	// Answered counts the ICMP errors sent for dropped packets, which is the
	// half of Dropped whose sender was told why.
	Answered uint64 `json:"answered"`
	// Egressed counts the inner packets an egress segment handed to the exit
	Egressed uint64 `json:"egressed"`
	// Refused counts the packets a local SID refused, for a non-mapped outer source outside overlay at any SID or, at an egress segment, for an outer source outside its allow list's entries inside overlay or an inner source outside the list, or a non-mapped inner packet to a destination other than a multicast destination or the limited broadcast, but a Not-ECT one that arrived under an outer CE, that no router forwards, that the mesh routes no reply to or whose destination the mesh routes itself or overlay holds, a part of Dropped never answered
	Refused uint64 `json:"refused"`
	// NotReady counts the egress results dropped as not ready for their family, which is not in Dropped
	NotReady uint64 `json:"not_ready"`
	// ECNUnused counts the packets an End.DT46 decapsulated whose inner and outer ECN fields were a combination RFC 6040 section 4.2 lists as currently unused, the dropped ones among them
	ECNUnused uint64 `json:"ecn_unused"`
}

// TransitCounters counts the forwarding decision's outcomes since startup, those of the checks of a read off the tun, and an egress segment's drops of an inner packet to a multicast destination or the limited broadcast that its allow list let through, but a Not-ECT one that arrived under an outer CE
// Forwarded counts the packets the decision handed to the next peer's send, and Delivered the ones written to the tun or handed to the exit,
// and the reads off the tun written back into it to an address the tun holds
// the fields from Expired to SessionMulticast count the packets a session delivered that were dropped, by reason, and Multicast to Looped the reads off the tun, which NoRoute, Held, Invalid and TooBig count as well
// Answered, Unanswered and Unsent count the ICMP errors about dropped packets and reads, about an egress segment's inner packets of a family not ready and about the packets the userspace exit answers itself
// Answered counts the errors sent, and Unanswered the packets whose error finds no address of its family to come from
// counted before the rules that keep an error from answering a packet and before the rate limits
// Unsent counts the answers due that no way back carries
type TransitCounters struct {
	Forwarded        uint64 `json:"forwarded"`
	Delivered        uint64 `json:"delivered"`
	Expired          uint64 `json:"expired"`
	NoRoute          uint64 `json:"no_route"`
	Held             uint64 `json:"held"`
	Refused          uint64 `json:"refused"`
	Invalid          uint64 `json:"invalid"`
	Martian          uint64 `json:"martian"`
	SourceRoute      uint64 `json:"source_route"`
	UnroutedSource   uint64 `json:"unrouted_source"`
	NotReady         uint64 `json:"not_ready"`
	TooBig           uint64 `json:"too_big"`
	SessionMulticast uint64 `json:"session_multicast"`
	Multicast        uint64 `json:"multicast"`
	Forged           uint64 `json:"forged"`
	RoutingHeader    uint64 `json:"routing_header"`
	SID              uint64 `json:"sid"`
	UnownedSource    uint64 `json:"unowned_source"`
	Nested           uint64 `json:"nested"`
	Looped           uint64 `json:"looped"`
	Answered         uint64 `json:"answered"`
	Unanswered       uint64 `json:"unanswered"`
	Unsent           uint64 `json:"unsent"`
}

// TransitDropReason is one reason a packet is dropped, as the metrics and a trace record label it and as status words it
type TransitDropReason struct {
	Label, Words string
	count        func(TransitCounters) uint64
}

// TransitDropReasons are the reasons a packet is dropped, in the order of TransitCounters' fields from Expired to Looped
var TransitDropReasons = [...]TransitDropReason{
	{"expired", "expired", func(c TransitCounters) uint64 { return c.Expired }},
	{"no_route", "no route", func(c TransitCounters) uint64 { return c.NoRoute }},
	{"held", "held", func(c TransitCounters) uint64 { return c.Held }},
	{"refused", "refused", func(c TransitCounters) uint64 { return c.Refused }},
	{"invalid", "invalid", func(c TransitCounters) uint64 { return c.Invalid }},
	{"martian", "martian", func(c TransitCounters) uint64 { return c.Martian }},
	{"source_route", "source route", func(c TransitCounters) uint64 { return c.SourceRoute }},
	{"unrouted_source", "unrouted source", func(c TransitCounters) uint64 { return c.UnroutedSource }},
	{"not_ready", "not ready", func(c TransitCounters) uint64 { return c.NotReady }},
	{"too_big", "too big", func(c TransitCounters) uint64 { return c.TooBig }},
	{"session_multicast", "session multicast", func(c TransitCounters) uint64 { return c.SessionMulticast }},
	{"multicast", "multicast", func(c TransitCounters) uint64 { return c.Multicast }},
	{"forged", "forged", func(c TransitCounters) uint64 { return c.Forged }},
	{"routing_header", "routing header", func(c TransitCounters) uint64 { return c.RoutingHeader }},
	{"sid", "SID", func(c TransitCounters) uint64 { return c.SID }},
	{"unowned_source", "unowned source", func(c TransitCounters) uint64 { return c.UnownedSource }},
	{"nested", "nested", func(c TransitCounters) uint64 { return c.Nested }},
	{"looped", "looped", func(c TransitCounters) uint64 { return c.Looped }},
}

// Drops are TransitDropReasons with their counts in c
func (c TransitCounters) Drops() []TransitDrop {
	drops := make([]TransitDrop, len(TransitDropReasons))
	for i, reason := range TransitDropReasons {
		drops[i] = TransitDrop{reason.Label, reason.Words, reason.count(c)}
	}
	return drops
}

// TransitDrop is one reason a packet is dropped, as the metrics label it and as status words it, and its count
type TransitDrop struct {
	Label, Words string
	Packets      uint64
}

// KernelStatus is the route reconciler: what it was configured to own, and
// what its last pass did. Installed counts the routes the kernel holds for it,
// and Skipped the ones the platform cannot represent or another writer already
// holds and the cover members left out with their family, which is the number
// that explains a prefix the mesh has and the kernel does not.
type KernelStatus struct {
	Enabled  bool   `json:"enabled"`
	Disabled bool   `json:"disabled,omitempty"`
	Where    string `json:"where,omitempty"`
	Table    uint32 `json:"table,omitempty"`
	Protocol uint8  `json:"protocol,omitempty"`
	// PassAt is zero until the first pass has run.
	PassAt    time.Time `json:"pass_at,omitzero"`
	Installed int       `json:"installed"`
	Skipped   int       `json:"skipped"`
	Added     int       `json:"added"`
	Removed   int       `json:"removed"`
	// Held is the distinct overlay prefixes whose pair of down rules the last
	// pass or withdrawal found standing by its listing of the rules and its
	// writes: rules that stand, not packets refused. A running node counts them
	// until it releases them, and a node that holds the overlay or a platform
	// with no policy rules counts 0. It is 0 where that pass could not list
	// the rules, so the count is not known for it, which HeldUnknown says.
	Held        int  `json:"held"`
	HeldUnknown bool `json:"held_unknown,omitempty"`
	// Owed is each write the last pass owes, which each pass writes again
	// until it lands: beside the running set the delete of a pair of the down
	// set or of its refusal alone, by prefix, and the install of a rule of the
	// set missing beside it, and beside the down set the delete of a rule
	// outside the staged set, which a failed release's take-back or another
	// writer left. The status line counts them. It is absent where none is
	// owed.
	Owed []string `json:"owed,omitempty"`
	// HoldPieces is the pieces the last pass's routes put in place of the
	// holds it cut around the live routes inside them on macOS, a piece the
	// platform refused among them
	HoldPieces int `json:"hold_pieces,omitempty"`
	// HoldsWhole is the holds the last pass left whole because their pieces
	// would have passed what was left of HoldPieceBudget, the pieces a pass
	// may put in place of its cut holds on macOS
	HoldsWhole      int `json:"holds_whole,omitempty"`
	HoldPieceBudget int `json:"hold_piece_budget,omitempty"`
	// Cover names the families in which the last pass left a zero route
	// installed as its zero-free cover, on macOS under cap.exit.
	Cover []string `json:"cover,omitempty"`
	// Taken is each lookup of the last pass whose batch answered that another
	// program's rule or route takes, the overlay's alone on macOS
	Taken []KernelTaken `json:"taken,omitempty"`
	// Exit is cap.exit's mode as the last pass ran it, absent in mode off
	Exit *KernelExit `json:"exit,omitempty"`
	// ExitPath is cap.exit via's path as the last pass judged it, absent
	// outside mode 3
	ExitPath *KernelExitPath `json:"exit_path,omitempty"`
	Sourced  *KernelSourced  `json:"sourced,omitempty"`
	Err      string          `json:"err,omitempty"`
}

// KernelSourced is the last committed readback of the named destination policy.
// Rules is a cached count, not verified current while State is failing.
type KernelSourced struct {
	Named     int                   `json:"named"`
	Supported int                   `json:"supported"`
	Pairs     int                   `json:"pairs"`
	Rules     int                   `json:"rules"`
	Limited   bool                  `json:"limited"`
	State     string                `json:"state"`
	Error     string                `json:"error"`
	Answers   []KernelSourcedAnswer `json:"answers"`
	// Filter is the packet-time refusal as its chains read back, which a
	// route read does not establish
	Filter *KernelSourcedFilter `json:"filter,omitempty"`
}

// KernelSourcedFilter is the packet-time refusal's chains as the last read
// found them: State held, absent or unknown, Error why it is not held, Lines
// their line count and Refused the packets their last line dropped
type KernelSourcedFilter struct {
	State   string `json:"state"`
	Error   string `json:"error,omitempty"`
	Lines   int    `json:"lines"`
	Refused uint64 `json:"refused"`
}

type KernelSourcedAnswer struct {
	To           string `json:"to"`
	From         string `json:"from,omitempty"`
	Kind         string `json:"kind"`
	Protection   bool   `json:"protection"`
	MainPrefix   string `json:"main_prefix,omitempty"`
	MainProtocol *uint8 `json:"main_protocol,omitempty"`
}

// KernelExit is cap.exit's mode as the reconciler's last pass ran it
type KernelExit struct {
	// Forwarded is each link whose forwarded traffic follows the mode
	Forwarded []string `json:"forwarded,omitempty"`
	// Skipped is each link a forward entry matched that the mode leaves out
	Skipped []KernelSkip `json:"skipped,omitempty"`
	// Unaddressed is each family the tun carries no overlay address of, which
	// the mode leaves out
	Unaddressed []string `json:"unaddressed,omitempty"`
	// Fallback is the switch cap.exit fallback = "none" asks for, absent under "uplink"
	Fallback *KernelFallback `json:"fallback,omitempty"`
}

// KernelFallback is the kill switch as the reconciler's last pass read it
// back, Linux's chains in the table inet ranet3 or macOS's rejects on lo0
type KernelFallback struct {
	// State is holding while no exit is live and the switch reads back as
	// written, passing while an exit is live, and not holding while it does
	// not read back as written, for the Reason given. routing.md's "The kill
	// switch on Linux" lists the chains' lines, and "The kill switch on macOS"
	// the rejects.
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
	// Dropped sums the last lines of the three chains as the last successful read found them, absent until a read by this process succeeds
	Dropped *FallbackDrops `json:"dropped,omitempty"`
	// Uncounted is a switch that counts nothing it refuses, macOS's, whose
	// Dropped stays absent
	Uncounted bool `json:"uncounted,omitempty"`
	// Captured is each connected network left out of the LAN, since its
	// length counts as capturing the machine
	Captured []string `json:"captured,omitempty"`
	// Public is each connected network of a link forward does not name, or of
	// one sharing an address with the overlay each prefix of its part outside
	// the overlay, that the LAN leaves out in whole or in part, since the part
	// lies outside the private and link-local ranges and every prefix cap.exit
	// lan lists
	Public []string `json:"public,omitempty"`
	// Unresolved is each endpoint name whose last lookup failed, in any state of the switch
	Unresolved []string `json:"unresolved,omitempty"`
	// Resolvers is each DNS server systemd-resolved queries through one link
	// outside the mesh at an address outside the LAN, this node's own prefixes,
	// loopback and link-local
	Resolvers []KernelResolver `json:"resolvers,omitempty"`
}

// FallbackDrops is the packets and bytes the kill switch's chains have dropped
type FallbackDrops struct {
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// KernelResolver is a DNS server systemd-resolved queries through Link
type KernelResolver struct {
	Link    string `json:"link"`
	Address string `json:"address"`
}

// KernelSkip is a link a cap.exit forward entry matched and the mode leaves out, with the reason
type KernelSkip struct {
	Entry  string `json:"entry"`
	Link   string `json:"link"`
	Reason string `json:"reason"`
}

// KernelExitPath is cap.exit via's path: the SIDs in the order a packet visits
// them, the outer source, whether every SID resolves to a peer through its own
// /128, or for a SID after the first to this node, and the families whose
// steered default the last pass left installed
type KernelExitPath struct {
	Via    []string `json:"via"`
	Source string   `json:"source"`
	// State is up while every SID resolves to a peer through its own /128, or
	// for a SID after the first to this node, and down with the first SID that
	// does not and how the mesh's table answered it
	State     string   `json:"state"`
	Down      string   `json:"down,omitempty"`
	Verdict   string   `json:"verdict,omitempty"`
	Installed []string `json:"installed,omitempty"`
	// Steered and Unrouted are the path's part of segment_counters' totals
	Steered  uint64 `json:"steered"`
	Unrouted uint64 `json:"unrouted"`
}

// KernelTaken is one lookup another program's rule or route takes: an overlay prefix
// whose address the kernel answers outside the tun and its hold, or a live
// session's send to a peer's endpoint whose lookup under the underlay's mark
// the kernel answers through the tun
type KernelTaken struct {
	Family   string `json:"family"`
	Prefix   string `json:"prefix,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
	// Source and Interface are the source address and interface the send
	// carries, absent where the route picks them
	Source    string `json:"source,omitempty"`
	Interface string `json:"interface,omitempty"`
	// Address is the address asked inside Prefix
	Address string `json:"address,omitempty"`
	Answer  string `json:"answer"`
}

// EgressStatus is the exit node and subnet router capability: what this node
// was configured to carry, what it is carrying right now, and the difference
// between the two.
//
// Advertise and Announced are separate fields because they disagree exactly
// when something is wrong. A prefix is announced only while its family is
// ready (exit-nodes.md, "Readiness"), so a configured prefix missing from
// Announced is this node declining to attract traffic it would have to drop,
// and it is the line to read when a customer's exit node has stopped being
// selected.
//
// Ready, Unready, Announced and PassAt are the record the exit's last pass or
// last stop stored (exit-nodes.md, "Watching it"). On an exit that installs
// rules so are Skipped, Err, Refused, Dropped, Installed, Flows, Bytes,
// Untranslated, ConntrackCount, ConntrackMax and Conflicts.
type EgressStatus struct {
	Enabled bool `json:"enabled"`
	// Where names the table and the translator's chains, as the backend spells them.
	Where string `json:"where,omitempty"`
	// Ready is the families the record judged ready, ipv4 and ipv6, by the
	// route lookups where they ran, and Unready why a family it translates is
	// not. Skipped names the route lookups left out and why: those of
	// a family no other node's prefix inside overlay gives a source to read from
	Ready   []string `json:"ready,omitempty"`
	Unready string   `json:"unready,omitempty"`
	Skipped string   `json:"skipped,omitempty"`
	// Translate is cap.egress translate's classes as written: the sources of
	// each From leave under its To, and a source no class covers under auto,
	// which the host's own routes decide per packet.
	Translate []EgressClass `json:"translate,omitempty"`
	// Return is whether this node also translates into the mesh, which a
	// subnet router needs and an exit node does not.
	Return    bool           `json:"return,omitempty"`
	Advertise []netip.Prefix `json:"advertise,omitempty"`
	Announced []netip.Prefix `json:"announced,omitempty"`
	// FlowsPerSource is cap.egress share in force, the share of the
	// flows one source address of one family under a class that translates
	// holds open through this node: once the exit counts that many of the
	// source's flows, it refuses the next new one (exit-nodes.md, "Each
	// source's share of the flows"). Refused is the packets so refused, each
	// retry of a refused flow counted.
	// Dropped is the packets dropped as belonging to no flow the exit
	// carries: on an exit that
	// installs rules those out of the mesh, and into it under return, for
	// which no flow is tracked, which a rule that translates would otherwise
	// send on under their own source, and on the userspace exit the leaves'
	// ICMP messages its echo relay takes that are no echo request and their
	// errors about no datagram of a live mapping.
	FlowsPerSource int           `json:"flows_per_source"`
	Refused        EgressPackets `json:"refused"`
	Dropped        EgressPackets `json:"dropped"`
	// PassAt is when the record was stored, zero until the first pass or stop.
	PassAt    time.Time `json:"pass_at,omitzero"`
	Installed int       `json:"installed"`
	// Flows counts the connections the rules have translated. A nat chain is
	// consulted once per connection and never again, so this is flows rather
	// than packets, and Bytes is the first packet of each. Untranslated counts
	// the connections a class of none left under their own source.
	Flows        uint64 `json:"flows"`
	Bytes        uint64 `json:"bytes"`
	Untranslated uint64 `json:"untranslated"`
	// ConntrackCount and ConntrackMax are the host's connection tracking
	// table, the entries it holds and the most it takes, each left out where
	// the record holds no reading of it.
	ConntrackCount *uint64 `json:"conntrack_count,omitempty"`
	ConntrackMax   *uint64 `json:"conntrack_max,omitempty"`
	// Conflicts names other source translation at the same hook at the
	// translator's priority or below, which can run ahead of it and is
	// reported rather than fought over: the first chain to translate a
	// connection keeps it.
	Conflicts []string `json:"conflicts,omitempty"`
	Err       string   `json:"err,omitempty"`
	// Userspace is the detail of an exit that carries each flow on sockets
	// of its own rather than through rules, absent for one that installs
	// rules. Where it is set, Installed, Flows, Bytes and Untranslated read
	// zero, Conflicts is empty and conntrack's are absent.
	Userspace *EgressUserspace `json:"userspace,omitempty"`
}

// EgressUserspace is the userspace exit's detail: the flows it holds in each
// family, a UDP mapping and each of its destinations one flow each, the TCP
// connections being dialed and the leaf-side endpoints in TIME_WAIT, what it
// runs under and the bytes its TCP endpoints toward the leaves hold now,
// received and not yet read, the packets refused by why, those of new flows
// past a limit, those a lane's judgment answered and those refused as
// withdrawn among them, and the packets dropped by why, the TIME_WAIT
// endpoints a new SYN reused
// and those closed early past the limit, and the sources holding the most
// flows, most first. Counted is the flows it counts against Limits.Flows,
// read at one instant with TCP, Dialing and Host's Held, Ports and Shared.
// Host is the bound on the host ports its TCP connections pin (exit-nodes.md,
// "Host ports"), absent where it bounds none.
type EgressUserspace struct {
	Counted  int                 `json:"counted"`
	TCP      EgressFlows         `json:"tcp"`
	UDP      EgressFlows         `json:"udp"`
	Echo     EgressFlows         `json:"echo"`
	Dialing  int                 `json:"dialing"`
	TimeWait int                 `json:"time_wait"`
	Host     *EgressHost         `json:"host,omitempty"`
	Limits   EgressLimits        `json:"limits"`
	Buffered uint64              `json:"buffered"`
	Refused  map[string]uint64   `json:"refused,omitempty"`
	Dropped  map[string]uint64   `json:"dropped,omitempty"`
	Reused   uint64              `json:"reused"`
	Closed   uint64              `json:"closed"`
	Sources  []EgressSourceFlows `json:"sources,omitempty"`
}

// EgressHost is the userspace exit's bound on the host ports (exit-nodes.md,
// "Host ports"): its held slots, the host ports taken, the most they may take, which a bound of 0 refuses every new connection at, and
// those held whose leaf's connection is still closing, which tcp counts too,
// one flow for the two
type EgressHost struct {
	Held   int `json:"held"`
	Ports  int `json:"ports"`
	Bound  int `json:"bound"`
	Shared int `json:"shared"`
}

// EgressFlows is a count of flows open in each family
type EgressFlows struct {
	IPv4 int `json:"ipv4"`
	IPv6 int `json:"ipv6"`
}

// EgressLimits is the userspace exit's bounds: its budget in bytes
// and the share of memory it is, go_limit for half of what Go's memory limit
// leaves past the node's heap and host for a sixteenth of the host's memory,
// then the most flows, TCP
// connections, dials and TIME_WAIT endpoints it holds, the window of each
// TCP flow, and the bytes the lanes and the link hold.
type EgressLimits struct {
	Budget      int64  `json:"budget"`
	From        string `json:"from"`
	Flows       int    `json:"flows"`
	Connections int    `json:"connections"`
	Dials       int    `json:"dials"`
	TimeWait    int    `json:"time_wait"`
	Window      int    `json:"window"`
	Lanes       int64  `json:"lanes"`
	Link        int64  `json:"link"`
}

// The shares of memory an EgressLimits budget is
const (
	EgressBudgetGoLimit = "go_limit"
	EgressBudgetHost    = "host"
)

// EgressSourceFlows is the flows one source holds through the exit, and Held
// those of them that are held slots (exit-nodes.md, "Host ports"), absent
// where none
type EgressSourceFlows struct {
	Source netip.Addr `json:"source"`
	Flows  int        `json:"flows"`
	Held   int        `json:"held,omitempty"`
}

// EgressPackets is a count of packets in each family
type EgressPackets struct {
	IPv4 uint64 `json:"ipv4"`
	IPv6 uint64 `json:"ipv6"`
}

// EgressClass is one class of cap.egress translate, To none, auto or an
// address
type EgressClass struct {
	From netip.Prefix `json:"from"`
	To   string       `json:"to"`
}

// BorderStatus is the antispoof filter: the chain antispoof dropping what
// arrives from outside the mesh carrying a mesh source no exemption passes,
// wherever overlay is written, and the chain entry dropping a packet into
// the tun that none of its lines passes, a reply, an IPv6 link-local or
// multicast destination, a source this node owns or a destination a none class
// takes. Status carries one wherever the filter runs, and where overlay is
// written on a platform that runs none.
type BorderStatus struct {
	// Where names the table and the chains, as the filter spells them
	Where string `json:"where,omitempty"`
	// UnenforcedOn names the platform where overlay is written and no filter
	// runs, empty wherever one does
	UnenforcedOn string `json:"unenforced_on,omitempty"`
	// PF is pf's state for the filter beside its anchor, where the filter runs
	// on pf
	PF *BorderPF `json:"pf,omitempty"`
	// Inside is the devices whose traffic the antispoof chain accepts, after
	// its drop of an IPv4-mapped source where it holds one
	Inside  []string       `json:"inside"`
	Overlay []netip.Prefix `json:"overlay"`
	// Carved is each carve-out the antispoof chain accepts from its own link
	Carved []BorderCarveOut `json:"carved,omitempty"`
	// Ready is whether the last pass read the filter back as written, and
	// Unready why it did not
	Ready   bool   `json:"ready"`
	Unready string `json:"unready,omitempty"`
	// PassAt is zero until the first pass has run
	PassAt    time.Time   `json:"pass_at,omitzero"`
	Installed int         `json:"installed"`
	Dropped   BorderDrops `json:"dropped"`
	Err       string      `json:"err,omitempty"`
}

// BorderPF is pf's state for the antispoof filter beside its anchor, without
// which pf evaluates none of the anchor's rules: this daemon's reference,
// which keeps pf enabled, and the main ruleset's call into com.apple's children
type BorderPF struct {
	Anchor string `json:"anchor"`
	// Token is the reference, a string on the wire since it uses all 64
	// bits, past what a reader taking numbers as doubles holds exactly, PID the
	// process that took it, and Listed whether pf lists the one under the
	// other
	Token  uint64 `json:"token,string"`
	PID    int    `json:"pid"`
	Listed bool   `json:"listed"`
	// Called is whether the main ruleset calls com.apple/*
	Called bool `json:"called"`
}

// BorderCarveOut is a part of the overlay a link outside the mesh is on
type BorderCarveOut struct {
	Link   string       `json:"link"`
	Prefix netip.Prefix `json:"prefix"`
}

// BorderDrops is the packets each drop of the filter has counted, as the last
// pass read them, by the drop's reason and family joined with an underscore:
// overlay_source and carved_source from outside the mesh, and mesh_entry for
// a packet into the tun that none of the entry chain's lines BorderStatus
// lists passes, each in ipv4 and ipv6, and mapped_source_ipv6 for an
// IPv4-mapped source from any device. A drop is present where a rule of the
// last pass writes it, and absent otherwise. A rewrite of the filter's rules
// starts them from zero.
type BorderDrops map[string]uint64

// Reason is the packets a drop counted in both families, and whether the
// filter writes it in either
func (d BorderDrops) Reason(reason string) (uint64, bool) {
	v4, written4 := d[reason+"_ipv4"]
	v6, written6 := d[reason+"_ipv6"]
	return v4 + v6, written4 || written6
}

// Counts is the mesh in six numbers, which is the first thing to read when
// something is wrong.
type Counts struct {
	// Dialers is the dialer loops registered, a loop waiting for its first or
	// its next pass among them. A loop gives up at a pass that finds its pair
	// unsupported.
	Dialers        int `json:"dialers"`
	Sessions       int `json:"sessions"`
	Neighbors      int `json:"neighbors"`
	NeighborsAlive int `json:"neighbors_alive"`
	Prefixes       int `json:"prefixes"`
	Selected       int `json:"selected"`
	Originated     int `json:"originated"`
}

// ESPCounters is the dataplane, counted since startup.
type ESPCounters struct {
	InboundPackets uint64 `json:"inbound_packets"`
	InboundDropped uint64 `json:"inbound_dropped"`
	// InboundCE is the packets the decapsulation set to CE from an ECT inner field, a congested hop on the underlay having marked their datagrams
	InboundCE uint64 `json:"inbound_ce"`
	// InboundECNUnused is the packets whose inner and outer ECN fields were a combination RFC 6040 section 4.2 lists as currently unused, the dropped ones among them
	InboundECNUnused uint64 `json:"inbound_ecn_unused"`
	ReceiveDropped   uint64 `json:"receive_dropped"`
	ReceiveRefused   uint64 `json:"receive_refused"`
	Keepalives       uint64 `json:"keepalives"`
}

// Originated is one prefix this node announces itself, with the source prefix
// an exit's default carries.
type Originated struct {
	Prefix netip.Prefix `json:"prefix"`
	From   netip.Prefix `json:"from,omitzero"`
}

func (o Originated) String() string {
	if o.From.IsValid() {
		return fmt.Sprintf("%s from %s", o.Prefix, o.From)
	}
	return o.Prefix.String()
}

// Neighbor is one Babel neighbor, which `birdc show babel neighbors` reports,
// plus the two dataplane counters BIRD has no equivalent of.
type Neighbor struct {
	Peer    string     `json:"peer"`
	Address netip.Addr `json:"address,omitzero"`
	Alive   bool       `json:"alive"`
	// Cost is this node's cost for the link, where 65535 is infinity.
	Cost uint16 `json:"cost"`
	// Extra is the part of Cost that cap.babel cost.extra charges this neighbor, which this node's IHUs add to their rxcost too
	Extra uint16 `json:"extra"`
	// ReportedCost is the cost the neighbor advertises back in its IHU, so a
	// link that works in one direction only can be told from one that works in
	// neither. It is absent until an IHU has arrived.
	ReportedCost *uint16 `json:"reported_cost,omitempty"`
	// RTT is absent until a timestamped IHU has been received.
	RTT     *Duration `json:"rtt,omitempty"`
	Routes  int       `json:"routes"`
	Expires Duration  `json:"expires"`
	// Dropped is packets this node's dataplane chose not to send to the peer, among them those dropped for the delay through its queue
	// SendFailed is packets the transport lost after they were sealed, but for a path MTU probe the host refused as past the path
	// the first is this node choosing not to send and the second is the link failing
	Dropped    uint64 `json:"dropped"`
	SendFailed uint64 `json:"send_failed"`
}

// Route is one entry of the Babel route table, selected or not, which is
// `birdc show route` for the mesh. Via is empty when the prefix is held
// unreachable, which a retraction leaves behind so a packet does not follow a
// shorter prefix instead, and when it is this node's own, which Originated or
// Assigned says.
type Route struct {
	Destination netip.Prefix `json:"destination"`
	From        netip.Prefix `json:"from,omitzero"`
	Via         string       `json:"via,omitempty"`
	// Metric is the selected route's cost, 65535 for a retraction.
	Metric   uint16 `json:"metric"`
	RouterID string `json:"router_id,omitempty"`
	Seqno    uint16 `json:"seqno"`
	// Candidates is how many neighbors advertise this prefix, so a prefix with
	// one path can be told from one with a dozen.
	Candidates int  `json:"candidates"`
	Originated bool `json:"originated"`
	// Assigned is the host route of an address cap.table assigns this node,
	// which the node holds as its own and announces only where Originated is
	// set too.
	Assigned bool `json:"assigned"`
}

// Session is one live IKE SA. Path names the local and remote endpoint pair
// rather than only the peer, because a node reaching one peer over both
// address families holds a session on each.
type Session struct {
	Path   string `json:"path"`
	Peer   string `json:"peer"`
	Remote string `json:"remote,omitempty"`
	// Preferred is whether the SA was opened in the direction both ends prefer, the same on both ends
	Preferred bool `json:"preferred"`
	// Role is initiator where this node sent the session's IKE_SA_INIT and responder where it answered it
	Role      string `json:"role"`
	Active    bool   `json:"active"`
	LocalSPI  uint32 `json:"local_spi"`
	RemoteSPI uint32 `json:"remote_spi"`
	// IKECipher, IKEPRF and IKEKex are the IKE SA's transforms by their cap.crypto names
	IKECipher string `json:"ike_cipher,omitempty"`
	IKEPRF    string `json:"ike_prf,omitempty"`
	IKEKex    string `json:"ike_kex,omitempty"`
	// IKEFragments is whether both ends said they support RFC 7383 fragmentation, and IKEFragmentThreshold, where they did, the path's threshold, the largest IP datagram this end cuts a new IKE message to fit, as ike's Session.Fragments reports it
	IKEFragments         bool `json:"ike_fragments"`
	IKEFragmentThreshold int  `json:"ike_fragment_threshold,omitempty"`
	// ESPCipher is the Child SA's cipher by its cap.crypto name
	ESPCipher string `json:"esp_cipher,omitempty"`
	// ESPKex is the kex entry of the Child SA's own key exchanges, absent for a Child SA keyed from SK_d alone
	ESPKex    string    `json:"esp_kex,omitempty"`
	StartedAt time.Time `json:"started_at"`
	Age       Duration  `json:"age"`
	// Idle is how long since the peer last proved it is still there, which is
	// what dead peer detection acts on.
	Idle Duration `json:"idle"`
	// InvalidSPIReports counts the INVALID_SPI notifies the session sent its peer about ESP on an SPI this node does not hold
	InvalidSPIReports uint64 `json:"invalid_spi_reports"`
}

// Peer is one node this one dials, with its dialer's state. A responder-only
// session does not appear here, because nothing local is dialing it. It
// appears under Sessions like any other.
type Peer struct {
	Path string `json:"path"`
	// Peer is the canonical form of the node, or of the one endpoint of it the config pins
	Peer string `json:"peer"`
	// Connected is whether a session holds this path, from either direction.
	Connected bool `json:"connected"`
	// Generated marks a peer that dial.all derived from the signed trust
	// document rather than one written in the config file.
	Generated bool `json:"generated"`
}
