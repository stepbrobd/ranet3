// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package egress

import (
	"context"
	"net/netip"
	"time"

	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// Exit carries other nodes' traffic out of the mesh: the packets of the
// prefixes cap.egress advertises that count as a default and those of the
// egress segments, each family announced only while it is ready. The daemon
// starts, stops, enables, announces through and reports from it, and both
// egress verdicts of the dataplane hand it their batches.
type Exit interface {
	// Run carries until ctx ends, then returns once readiness has gone false
	// in both families, the announcement has been published empty and the
	// backend has ended what it holds: the userspace exit its flows, and the
	// kernel exit its chains. The kernel exit withdraws them where the mesh
	// device has gone, and Run returns the withdrawal's error. Where the
	// device outlives the mesh, or whether it does cannot be read, it stops
	// as a down does and leaves the stopped rules, and Run returns nil where
	// they read back as written, warning that it leaves them, and otherwise
	// an error. It is called once. The kernel exit ends only once the mesh it
	// writes to has closed, so a caller closes the mesh without waiting for
	// Run, and waits for Run after.
	Run(ctx context.Context) error
	// Close closes the backend of an exit whose Run was never called and
	// withdraws nothing, so what it holds stays for the next start
	Close() error
	// SetEnabled(false) has a running exit go not ready in both families and
	// publish the empty announcement, as Run's end does, and then carry nothing
	// out of the mesh under a class that translates: the kernel exit drops it,
	// keeping its translation's chain with its bindings and the rules into the
	// mesh, and the userspace exit ends its flows. The exit nodes page's
	// "Reloads, down and up" tells what else each drops and what it lets through.
	// SetEnabled(true) carries again. Both are for a node taken off the mesh and
	// put back, and return before the backend has caught up, which Status then
	// reports.
	SetEnabled(on bool)
	// Egress takes the packets a verdict decided to egress, all of them in
	// families Ready last named ready and those through an advertised prefix
	// also in families Announce last answered. The caller has read the
	// family's readiness first, so Egress judges none.
	//
	// Every backend takes concurrent calls, one from each session's receive
	// path. Each frame is TUNHeadroom bytes of internal/netstack that a tun
	// write may overwrite and then the packet to the frame's end, and the
	// frames are the exit's from the call on. hold covers their storage, and a
	// backend that reads a frame after the call returns retains it until then.
	Egress(frames [][]byte, hold netstack.Hold)
	// Announce is the advertised prefixes of the families ready now, and
	// nothing before the first pass
	Announce() []netip.Prefix
	// Status answers the status and the debug views
	Status() Status
}

// Hooks are the calls every backend reports through, which each backend's
// constructor takes
type Hooks struct {
	// Ready receives each family's readiness, and whether the egress SIDs are
	// served, whenever one of the three moves, starting from none. A family is
	// reported not ready before the backend stops carrying it.
	Ready func(v4, v6, serves bool)
	// Withdraw stops queued exit writes before an announcement is republished
	// after another writer changes the translation rules. Nil if no writer
	// can change the rules without a pass.
	Withdraw func()
	// Republish says that Announce has moved, once per move, Run's end
	// moving it to empty.
	Republish func()
	// Events records every pass that rewrote what the backend holds, moved
	// the announcement or failed, nil records nothing
	Events *events.Bus
}

// Status is the report every backend gives, with a detail of its own. Its
// readiness, announcement, counts, time and error are the record the backend's
// last pass or last stop stored (exit-nodes.md, "Watching it"), but a userspace
// exit's Refused4, Refused6, Dropped4, Dropped6 and Flows, which it reads now.
type Status struct {
	// Backend names the backend, and Where the space it owns on the host
	Backend, Where string
	// Ready4 and Ready6 are each family's readiness. Unready says why a
	// family the backend carries is not ready, and Skipped what its readiness
	// lookups left out and why, each empty where there is nothing to say
	Ready4, Ready6   bool
	Unready, Skipped string
	// Advertise is the prefixes the capability advertises, and Announced
	// those of the families the record judged ready, none in a stop's
	Advertise, Announced []netip.Prefix
	// Translate and Return are the capability's translation
	Translate []Class
	Return    bool
	// FlowsPerSource is the limit in force on the flows one source address of
	// one family under a class that translates holds open, and Refused4 and
	// Refused6 the packets refused past it in each family, each retry of a
	// refused flow counted, from zero again wherever the backend wrote what
	// counts them anew
	FlowsPerSource     int
	Refused4, Refused6 uint64
	// Dropped4 and Dropped6 are the packets dropped in each family as
	// belonging to no flow the exit carries. On a backend that installs rules they are the packets out of the
	// mesh, and into it under return, for which no flow is tracked, which a
	// rule that translates would otherwise send on under their own source,
	// counted as Refused4 and Refused6 are. On the userspace exit they are the
	// leaves' ICMP messages the echo relay takes that are no echo request, and
	// their errors about no datagram of a live mapping, each counted by its
	// reason in Flows.Dropped too.
	Dropped4, Dropped6 uint64
	// PassAt is when the record was stored, zero before the first pass or
	// stop, and Err its error
	PassAt time.Time
	Err    string
	// Rules is the detail of a backend that installs rules in the host's
	// packet filter, nil for one that holds none
	Rules *Rules
	// Flows is the detail of a backend that carries each flow on sockets of
	// its own, nil for one that installs rules
	Flows *Flows
}

// Flows is a userspace exit's detail: the flows it holds, what it runs under,
// and what it refused and dropped
type Flows struct {
	// Counted is the flows the exit counts against Limits.Flows, read at one
	// instant with TCP, Dialing and Host's Held, Ports and Shared
	Counted int
	// TCP, UDP and Echo are the flows open in IPv4 and IPv6, a UDP mapping and
	// each of its destinations one flow each
	TCP, UDP, Echo [2]int
	// Dialing is the TCP connections being dialed, and TimeWait the
	// leaf-side endpoints in TIME_WAIT
	Dialing, TimeWait int
	// Host is the exit's hold on the host ports its TCP connections pin, nil
	// where it holds none
	Host *HostHold
	// Limits holds the exit's bounds, and Buffered the bytes its TCP endpoints
	// toward the leaves hold now, received and not yet read
	Limits   FlowLimits
	Buffered uint64
	// Refused counts the packets refused by why, the packets of new flows past
	// a limit, those a lane's judgment answered and those refused as withdrawn
	// among them, and Dropped the packets dropped by why
	Refused, Dropped map[string]uint64
	// Reused counts the TIME_WAIT endpoints a new SYN took, and Closed those
	// closed early past Limits.TimeWait
	Reused, Closed uint64
	// Sources is the sources holding the most flows, most first
	Sources []SourceFlows
}

// FlowLimits is a userspace exit's bounds: its budget in bytes and the
// share of memory it is, BudgetGoLimit or BudgetHost, and the limits the
// budget gives
type FlowLimits struct {
	Budget                                      int64
	From                                        string
	Flows, Connections, Dials, TimeWait, Window int
	Lanes, Link                                 int64
}

// HostHold is a userspace exit's hold on the host ports: Held its held slots,
// each a TCP connection's slot kept past its relay's end while the exit holds
// the host socket, then through the margin where the exit ends the socket
// with a linger of 0, or given back at once where a read finds the socket
// closed (exit-nodes.md, "Host ports"), Ports the host ports taken, Bound the
// most they may take, a bound of 0 refusing every new connection, and Shared
// those of Held whose leaf's connection is still closing, which TCP counts
// too, one flow for the two
type HostHold struct {
	Held, Ports, Bound, Shared int
}

// The shares of memory a userspace exit's budget is: half of Go's memory
// limit, or a sixteenth of the host's memory where no Go limit is set
const (
	BudgetGoLimit = "go_limit"
	BudgetHost    = "host"
)

// SourceFlows is the flows one source holds through the exit, and Held those
// of them that are held slots, as HostHold.Held counts them
type SourceFlows struct {
	Source      netip.Addr
	Flows, Held int
}

// ExitDebug is an exit's detail as a debug read finds it, which a backend
// holding rules in the host's packet filter answers beside its Status: each
// rule with its counter read now, and each family's readiness as the last pass
// judged it, none where a stop has stored the record since
type ExitDebug struct {
	Status Status
	// Rules is each rule the backend asks for in order, then each its chains
	// hold that it does not ask for, and ReadErr why they could not be read now
	Rules   []RuleReading
	ReadErr string
	// Families is each family the backend translates, as the last pass judged
	// it, and empty where a stop has stored the record since
	Families []FamilyReading
	// RPFilter is IPv4's rp_filter on all and on each device a route of the
	// lookups in Families leaves by, read now
	RPFilter []Setting
	// Unlabelled is why the backend writes no connection label on the flows
	// it translates, empty while it writes one
	Unlabelled string
}

// RuleReading is one rule as a debug read finds it. Counter is the unit of
// its counter: flows for a rule of the translation's chain, which meets a
// flow's first packet alone, packets for one of the forward hook's chain, and
// empty for a rule that keeps none.
type RuleReading struct {
	Spec           string
	Wanted, Held   bool
	Counter        string
	Packets, Bytes uint64
}

// FamilyReading is one family's readiness condition by condition as the last
// pass judged it: its chains read back, the host's forwarding, then each route
// lookup the pass read for it with its answer
type FamilyReading struct {
	Family uint8
	Ready  bool
	// Why is why the family is not ready, and Unwritten why its chains do not
	// read back as written, each empty where there is nothing to say
	Why, Unwritten string
	Forwarding     bool
	// Lookups is empty where the pass read none for the family, and Answers
	// holds each one's answer at its place, empty where the batch failed or
	// answered short, which Why says
	Lookups []Lookup
	Answers []Answer
}

// Lookup is one of the kernel's route lookups a pass reads, for a packet from
// Source to Destination arriving on IIF. Reply asks for the lookup of its
// reply as well, from Destination to Source, arriving on the device of the
// answer's first live hop. A lookup from no source arriving on no device reads
// the route this host itself sends to Destination by, its local route where it
// holds the address.
type Lookup struct {
	Source, Destination netip.Addr
	IIF                 string
	Reply               bool
}

// Answer is a lookup's route or its error and, for a lookup asking for its
// reply, the device the reply's lookup arrived on, empty where none was made,
// with that lookup's route or error
type Answer struct {
	Route    Route
	Err      error
	ReplyIIF string
	Reply    Route
	ReplyErr error
}

// Route is a route a lookup found, its type as ip-route(8) names it and its
// next hops
type Route struct {
	Type string
	Hops []Hop
}

// Hop is one next hop of a route, live unless the kernel marks it Dead or
// LinkDown
type Hop struct {
	Device         string
	Dead, LinkDown bool
}

// Setting is one sysctl by its path under /proc/sys, Value empty where it
// could not be read
type Setting struct {
	Name, Value string
}

// Rules is the rules a backend installed as the exit's record holds them,
// which a pass or a stop stored. Installed counts them as that pass or stop
// last read them back, 0 where a pass could not read them back or a stop could
// not after writing them, and as the record before it counts them for a stop
// that has neither written nor read them back.
type Rules struct {
	Installed int
	// Flows counts the connections the rules have translated, and Bytes the
	// first packet of each, since a translation rule is consulted once per
	// connection. Untranslated counts those the rules of a class of none bound
	// to the source they carry.
	Flows, Bytes, Untranslated uint64
	// ConntrackCount and ConntrackMax are the host's connection tracking
	// table, the entries it holds and the most it takes, which the limit's
	// shares come out of. Each is nil where the record holds no reading of it.
	ConntrackCount, ConntrackMax *uint64
	// Conflicts names the other source translation on the host this node's
	// traffic can meet
	Conflicts []string
}
