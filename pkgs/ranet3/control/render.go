// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

// The renderers below are the default output of the subcommands, with --json
// giving the wire form instead. They are here rather than in the command so
// that a test can hold the columns still: the column set is the promise the
// subcommands make, and a rename of one is a change an operator's scripts see.

const ecnUnusedWords = "with an unused ECN combination"

// table writes rows under a header, aligned. Every renderer goes through it so
// the whole command speaks in one shape.
func table(w io.Writer, header []string, rows [][]string) {
	out := tabwriter.NewWriter(w, 0, 0, tablePadding, ' ', 0)
	fmt.Fprintln(out, strings.Join(header, "\t"))
	for _, row := range rows {
		fmt.Fprintln(out, strings.Join(row, "\t"))
	}
	out.Flush()
}

// pairs writes rows aligned under no header, most of them a name and its value
func pairs(w io.Writer, rows [][]string) {
	out := tabwriter.NewWriter(w, 0, 0, tablePadding, ' ', 0)
	for _, row := range rows {
		fmt.Fprintln(out, strings.Join(row, "\t"))
	}
	out.Flush()
}

// RenderStatus writes the node's own summary as aligned name and value pairs
func RenderStatus(w io.Writer, s Status) {
	rows := [][]string{
		{"Node", s.Node},
		{"Version", s.Version},
		{"Uptime", shortDuration(time.Duration(s.Uptime))},
		{"Port", fmt.Sprint(s.Port)},
		{"Endpoints", strings.Join(s.Endpoints, " ")},
		{"TUN", fmt.Sprintf("%s MTU %d queues %d", s.TUN, s.MTU, s.Queues)},
		{"Role", role(s)},
		{"Forwarding", fmt.Sprintf("IPv4 %s IPv6 %s", onOffUnknown(s.ForwardsIPv4), onOffUnknown(s.ForwardsIPv6))},
		{"Trust", trustLine(s.Trust)},
		{"Kernel", kernelLine(s.Kernel)},
		{"Egress", egressLine(s.Egress)},
		{"Dialers", fmt.Sprintf("%d running", s.Counts.Dialers)},
		{"Sessions", fmt.Sprint(s.Counts.Sessions)},
		{"Neighbors", fmt.Sprintf("%d, %d alive", s.Counts.Neighbors, s.Counts.NeighborsAlive)},
		{"Routes", fmt.Sprintf("%d prefixes, %d selected, %d originated", s.Counts.Prefixes, s.Counts.Selected, s.Counts.Originated)},
		{"Originate", originateLine(s.Originate)},
		{"Segments", segmentLine(s)},
		{"Steering", steeringLine(s)},
		{"Transit", transitLine(s.Transit)},
		{"ESP", espLine(s.ESP)},
	}
	if s.Border != nil {
		rows = slices.Insert(rows, slices.IndexFunc(rows, func(row []string) bool { return row[0] == "Egress" })+1, []string{"Antispoof", borderLine(*s.Border)})
	}
	if u := s.Egress.Userspace; u != nil {
		rows = slices.Insert(rows, slices.IndexFunc(rows, func(row []string) bool { return row[0] == "Egress" })+1,
			[]string{"Flows", userspaceFlowsLine(*u)}, []string{"Buffers", userspaceBuffersLine(*u)})
	}
	if len(s.Disabled) > 0 {
		rows = append(rows, []string{"Disabled", disabledLine(s.Disabled)})
	}
	if s.Down != nil {
		rows = slices.Insert(rows, 1, []string{"Down", downLine(*s.Down)})
	}
	pairs(w, rows)
	renderTrustNotes(w, s.Trust)
	for _, peer := range s.BabelNeighborsDown[:min(len(s.BabelNeighborsDown), statusNeighborNotes)] {
		fmt.Fprintf(w, "Sessions: Babel neighbor down for %s\n", peer)
	}
	if note := kernelNote(s.Kernel); note != "" {
		fmt.Fprintln(w, "Kernel: "+note)
	}
	if omitted := len(s.BabelNeighborsDown) - statusNeighborNotes; omitted > 0 {
		fmt.Fprintf(w, "Sessions: %d more Babel neighbors down (see status --json)\n", omitted)
	}
}

// espLine always names the packets in, those their sessions dropped and the datagrams the hub refused
// and the datagrams dropped because their session's receive queue was full or held all its receive buffers, the packets marked CE and those of an unused ECN combination only while each is above 0
func espLine(e ESPCounters) string {
	line := fmt.Sprintf("%d in, %d dropped by their sessions, %d datagrams refused", e.InboundPackets, e.InboundDropped, e.ReceiveRefused)
	if e.ReceiveDropped > 0 {
		line += fmt.Sprintf(", %d dropped because their session's receive queue was full or held all its receive buffers", e.ReceiveDropped)
	}
	if e.InboundCE > 0 {
		line += fmt.Sprintf(", %d marked CE", e.InboundCE)
	}
	if e.InboundECNUnused > 0 {
		line += fmt.Sprintf(", %d "+ecnUnusedWords, e.InboundECNUnused)
	}
	return line
}

func downLine(d Down) string {
	return "since " + d.Since.UTC().Format(time.DateTime) + " UTC, " + sinceText(time.Duration(d.For)) + " ago, until ranet3 up"
}

func role(s Status) string {
	var parts []string
	if s.Initiator {
		parts = append(parts, "initiator")
	}
	if s.Responder {
		parts = append(parts, "responder")
	}
	if s.FullMesh {
		parts = append(parts, "full mesh")
	}
	if s.NoTransit {
		parts = append(parts, "no transit")
	} else {
		parts = append(parts, "transit")
	}
	return strings.Join(parts, ", ")
}

func kernelLine(k KernelStatus) string {
	state := "off"
	if k.Enabled {
		state = "not ready"
		if !k.Disabled && !k.PassAt.IsZero() && k.Err == "" && !k.HeldUnknown &&
			len(k.Owed) == 0 && (k.Sourced == nil || k.Sourced.State == "active") {
			state = "ready"
		}
	}
	held := fmt.Sprint(k.Held)
	if k.HeldUnknown {
		held = "unknown"
	}
	return fmt.Sprintf("%s, %d installed, %d skipped, %s refused while down, %d writes owed",
		state, k.Installed, k.Skipped, held, len(k.Owed))
}

func kernelNote(k KernelStatus) string {
	switch {
	case !k.Enabled:
		return ""
	case k.Err != "":
		return k.Err
	case k.Sourced != nil && k.Sourced.Error != "":
		return k.Sourced.Error
	case k.Disabled:
		return "reconciler disabled"
	case k.PassAt.IsZero():
		return "no pass yet"
	case k.HeldUnknown:
		return "down-set readback unknown"
	case len(k.Owed) != 0:
		return "writes owed"
	case k.Sourced != nil && k.Sourced.State != "active":
		return "sourced policy " + k.Sourced.State
	default:
		return ""
	}
}

// RenderStatusLong prints the same observation as the summary, followed by
// the reconciler's last-pass detail and each distinct sourced answer.
func RenderStatusLong(w io.Writer, s Status) {
	RenderStatus(w, s)
	k := s.Kernel
	fmt.Fprintln(w, "Kernel: "+kernelDetailLine(k))
	if k.Sourced == nil {
		return
	}
	observed := k.Sourced
	rules := fmt.Sprint(observed.Rules)
	if observed.State == "failing" {
		rules = "unknown"
	}
	fmt.Fprintf(w, "Sourced: %s, N %d named, S %d supported, P %d pairs, R %s, initial bounds 16 destinations, 16 pairs, at most 97 IPv6 rules including guards, limited %t\n",
		observed.State, observed.Named, observed.Supported, observed.Pairs, rules, observed.Limited)
	if observed.Error != "" {
		fmt.Fprintln(w, "Sourced: "+observed.Error)
	}
	if filter := observed.Filter; filter != nil {
		fmt.Fprintf(w, "Sourced: forward refusal %s, %d lines, %d packets refused\n", filter.State, filter.Lines, filter.Refused)
		if filter.Error != "" {
			fmt.Fprintln(w, "Sourced: forward refusal "+filter.Error)
		}
	}
	for _, answer := range observed.Answers {
		source := ""
		if answer.From != "" {
			source = " from " + answer.From
		}
		winner := ""
		if answer.MainPrefix != "" && answer.MainProtocol != nil {
			winner = fmt.Sprintf(", main %s protocol %d", answer.MainPrefix, *answer.MainProtocol)
		}
		fmt.Fprintf(w, "Sourced: %s%s %s, protection %t%s\n", answer.To, source, answer.Kind, answer.Protection, winner)
	}
}

func kernelDetailLine(k KernelStatus) string {
	if !k.Enabled {
		return "off, routes configured externally"
	}
	var line strings.Builder
	fmt.Fprintf(&line, "%s, %d installed", k.Where, k.Installed)
	if k.Skipped > 0 {
		fmt.Fprintf(&line, ", %d skipped", k.Skipped)
	}
	switch {
	case k.HeldUnknown:
		line.WriteString(", refused while down not known")
	case k.Held > 0:
		fmt.Fprintf(&line, ", %d refused while down", k.Held)
	}
	if len(k.Owed) > 0 {
		line.WriteString(", " + countOf(len(k.Owed), "write") + " owed")
	}
	if k.HoldPieces > 0 {
		line.WriteString(", " + countOf(k.HoldPieces, "piece") + " of cut holds")
	}
	if k.HoldsWhole > 0 {
		fmt.Fprintf(&line, ", %s left whole past the budget of %d pieces", countOf(k.HoldsWhole, "hold"), k.HoldPieceBudget)
	}
	if len(k.Cover) > 0 {
		line.WriteString(", zero-free cover for " + strings.Join(k.Cover, " and "))
	}
	switch since := time.Since(k.PassAt); {
	case k.PassAt.IsZero():
		line.WriteString(", no pass yet")
	case since < 0:
		// The timestamp crossed the socket as JSON, which drops the monotonic
		// reading, so a daemon and a client whose clocks disagree land here.
		line.WriteString(", last pass timestamped ahead of this clock")
	default:
		fmt.Fprintf(&line, ", last pass %s ago", sinceText(since))
	}
	for _, taken := range k.Taken {
		if taken.Endpoint != "" {
			fmt.Fprintf(&line, ", the underlay's mark taken by %s toward %s", taken.Answer, taken.Endpoint)
			if taken.Source != "" {
				line.WriteString(" from " + taken.Source)
			}
			if taken.Interface != "" {
				line.WriteString(" dev " + taken.Interface)
			}
		} else {
			fmt.Fprintf(&line, ", overlay %s taken by %s", taken.Prefix, taken.Answer)
		}
	}
	if e := k.Exit; e != nil {
		line.WriteString(", exit mode")
		if len(e.Forwarded) > 0 {
			line.WriteString(" forwarding " + strings.Join(e.Forwarded, " "))
		}
		for _, skip := range e.Skipped {
			fmt.Fprintf(&line, ", forward %s skips %s, %s", skip.Entry, skip.Link, skip.Reason)
		}
		for _, family := range e.Unaddressed {
			fmt.Fprintf(&line, ", no %s overlay address on the tun, so %s is left out of the mode", familyLabel(family), familyLabel(family))
		}
		if f := e.Fallback; f != nil {
			line.WriteString(", fallback none " + f.State)
			if f.Reason != "" {
				line.WriteString(", " + f.Reason)
			}
			if d := f.Dropped; d != nil {
				fmt.Fprintf(&line, ", %d packets, %d B dropped", d.Packets, d.Bytes)
			} else if !f.Uncounted {
				line.WriteString(", drops not read yet")
			}
			for _, network := range f.Captured {
				fmt.Fprintf(&line, ", %s left out of the LAN as it captures the machine", network)
			}
			for _, network := range f.Public {
				fmt.Fprintf(&line, ", %s left out of the LAN as public, outside the private and link-local ranges and cap.exit lan", network)
			}
			for _, name := range f.Unresolved {
				fmt.Fprintf(&line, ", %s does not resolve", name)
			}
			for _, resolver := range f.Resolvers {
				fmt.Fprintf(&line, ", DNS server %s on %s lies beyond the LAN", resolver.Address, resolver.Link)
			}
		}
	}
	if p := k.ExitPath; p != nil {
		fmt.Fprintf(&line, ", exit path via %s from %s", strings.Join(p.Via, " "), p.Source)
		if p.State == "down" {
			fmt.Fprintf(&line, " down at %s, %s", p.Down, p.Verdict)
		} else {
			line.WriteString(" up")
		}
		installed := "no steered default installed"
		if len(p.Installed) > 0 {
			labels := make([]string, len(p.Installed))
			for i, family := range p.Installed {
				labels[i] = familyLabel(family)
			}
			installed = "steered defaults installed for " + strings.Join(labels, " and ")
		}
		fmt.Fprintf(&line, ", %s, %d steered, %d unrouted", installed, p.Steered, p.Unrouted)
	}
	if k.Err != "" {
		line.WriteString(", " + k.Err)
	}
	return line.String()
}

// egressLine says "off" on a node that is neither an exit node nor a subnet
// router, which is most of them. On one that is, it leads with what is being
// announced rather than with what was configured, because the two differ
// exactly when the capability is not working and that difference is the whole
// reason to read the line. An exit carrying its flows itself is named with its
// flows in place of the rules it does not install.
func egressLine(e EgressStatus) string {
	if !e.Enabled {
		return "off, this node carries no traffic for others"
	}
	line := fmt.Sprintf("%s, %d rules, %d flows", e.Where, e.Installed, e.Flows)
	if u := e.Userspace; u != nil {
		line = fmt.Sprintf("userspace, %d flows", u.TCP.IPv4+u.TCP.IPv6+u.UDP.IPv4+u.UDP.IPv6+u.Echo.IPv4+u.Echo.IPv6)
	}
	if e.Untranslated > 0 {
		line += fmt.Sprintf(", %d flows untranslated", e.Untranslated)
	}
	if refused := packetsText(e.Refused); refused != "" {
		line += fmt.Sprintf(", %s refused past %d a source", refused, e.FlowsPerSource)
	}
	if dropped := packetsText(e.Dropped); dropped != "" {
		line += fmt.Sprintf(", %s dropped with no tracked flow", dropped)
	}
	if e.ConntrackCount != nil {
		line += ", " + conntrackText(*e.ConntrackCount, e.ConntrackMax)
	}
	withheld := make([]string, 0, len(e.Advertise))
	for _, prefix := range e.Advertise {
		if !slices.Contains(e.Announced, prefix) {
			withheld = append(withheld, prefix.String())
		}
	}
	if len(e.Announced) > 0 {
		line += ", announcing " + prefixText(e.Announced)
	}
	if len(withheld) > 0 {
		// Named rather than counted, and said as a refusal rather than as a
		// failure: a prefix is withheld because announcing it would attract
		// traffic this node would drop, and babel gives a peer no other way
		// to learn that.
		line += ", withholding " + strings.Join(withheld, " ") + " until its family is ready"
	}
	// a node before its first pass or stop reports no family ready and no reason
	if len(e.Ready) != 0 || e.Unready != "" {
		line += egressReadyText(e.Ready, e.Unready)
	}
	if e.Skipped != "" {
		line += ", " + e.Skipped
	}
	if len(e.Conflicts) > 0 {
		line += fmt.Sprintf(", sharing the hook with %s", strings.Join(e.Conflicts, "; "))
	}
	// the time and the error are the record's, which a stop stores as a pass
	// does (exit-nodes.md, "Watching it")
	switch since := time.Since(e.PassAt); {
	case e.PassAt.IsZero():
		line += ", no pass or stop yet"
	case since < 0:
		line += ", last pass or stop timestamped ahead of this clock"
	default:
		line += fmt.Sprintf(", last pass or stop %s ago", sinceText(since))
	}
	if e.Err != "" {
		line += ", " + e.Err
	}
	return line
}

// userspaceFlowsLine is the flows the userspace exit counts against Flows, as
// it counts them, then the parts: those open, which the egress line counts,
// the dials and, where the platform bounds the host ports, the held slots
// (exit-nodes.md, "Host ports"), naming those whose leaf's connection is still
// closing, which open names too. Then the TCP connections it counts against
// Connections, the open ones and the dials, the open UDP and echo flows, the
// endpoints in TIME_WAIT, which neither limit counts, and the host ports taken
// against theirs.
func userspaceFlowsLine(u EgressUserspace) string {
	tcp, udp, echo := u.TCP.IPv4+u.TCP.IPv6, u.UDP.IPv4+u.UDP.IPv6, u.Echo.IPv4+u.Echo.IPv6
	open := tcp + udp + echo
	kinds, host := fmt.Sprintf("%d open and %d dialing", open, u.Dialing), ""
	if h := u.Host; h != nil {
		kinds = fmt.Sprintf("%d open, %d dialing and %s", open, u.Dialing, countOf(h.Held, "held slot"))
		if h.Shared > 0 {
			kinds += fmt.Sprintf(", %d of them also open while closing and counted once", h.Shared)
		}
		host = fmt.Sprintf(", %d host ports of %d", h.Ports, h.Bound)
	}
	return fmt.Sprintf("%d of %d allowed: %s, %d TCP of %d allowed: %d open and %d dialing, %d UDP, %d echo, %d in TIME_WAIT outside both%s",
		u.Counted, u.Limits.Flows, kinds, tcp+u.Dialing, u.Limits.Connections, tcp, u.Dialing, udp, echo, u.TimeWait, host)
}

// userspaceBuffersLine is the bytes the userspace exit's TCP endpoints hold
// received and not yet read, against its budget, and where the budget came
// from
func userspaceBuffersLine(u EgressUserspace) string {
	return fmt.Sprintf("%s of %s, %s", bytesText(u.Buffered), bytesText(uint64(max(u.Limits.Budget, 0))), budgetText(u.Limits.From))
}

// budgetText says where the userspace exit's budget came from
func budgetText(from string) string {
	switch from {
	case EgressBudgetGoLimit:
		return "half of what Go's memory limit leaves past the node's heap"
	case EgressBudgetHost:
		return "a sixteenth of the host's memory"
	}
	return "from " + from
}

func packetsText(r EgressPackets) string {
	var families []string
	if r.IPv4 != 0 {
		families = append(families, fmt.Sprintf("%d ipv4", r.IPv4))
	}
	if r.IPv6 != 0 {
		families = append(families, fmt.Sprintf("%d ipv6", r.IPv6))
	}
	if len(families) == 0 {
		return ""
	}
	return strings.Join(families, " and ") + " packets"
}

func conntrackText(count uint64, most *uint64) string {
	if most == nil {
		return fmt.Sprintf("conntrack holding %d entries", count)
	}
	return fmt.Sprintf("conntrack holding %d of %d entries", count, *most)
}

// borderLine leads with where the chain is and what it accepts, then the drops
// counted, so an operator who injected a packet finds its count on the line, or
// says it is not installed and why, or not enforced on a platform that runs no
// filter. It leaves out the entry drops where the filter writes none.
func borderLine(b BorderStatus) string {
	if b.UnenforcedOn != "" {
		return fmt.Sprintf("not enforced on %s, %s", b.UnenforcedOn, overlayCount(len(b.Overlay)))
	}
	if !b.Ready {
		why := b.Err
		if why == "" {
			why = b.Unready
		}
		return "not installed, " + why
	}
	line := b.Where
	if len(b.Overlay) != 0 {
		var overlay strings.Builder
		overlay.WriteString(overlayCount(len(b.Overlay)))
		for _, carveOut := range b.Carved {
			fmt.Fprintf(&overlay, ", carving %s on %s", carveOut.Prefix, carveOut.Link)
		}
		sources, _ := b.Dropped.Reason("overlay_source")
		carved, _ := b.Dropped.Reason("carved_source")
		line += fmt.Sprintf(", inside %s, %s, dropped %d overlay sources and %d carved sources", strings.Join(b.Inside, " "), overlay.String(), sources, carved)
	}
	if entering, written := b.Dropped.Reason("mesh_entry"); written {
		line += fmt.Sprintf(", dropped %d entering the mesh", entering)
	}
	if mapped, written := b.Dropped.Reason("mapped_source"); written {
		line += fmt.Sprintf(", dropped %d mapped sources", mapped)
	}
	return line
}

func overlayCount(n int) string {
	if n == 1 {
		return "1 overlay prefix"
	}
	return fmt.Sprintf("%d overlay prefixes", n)
}

func egressReadyText(ready []string, unready string) string {
	var notReady []string
	for _, family := range []string{"ipv4", "ipv6"} {
		if !slices.Contains(ready, family) {
			notReady = append(notReady, family)
		}
	}
	var parts []string
	if len(ready) > 0 {
		parts = append(parts, "ready for "+strings.Join(ready, " "))
	}
	// a family this node does not translate is not ready with no reason of its own
	switch {
	case len(notReady) > 0 && unready != "":
		parts = append(parts, "not ready for "+strings.Join(notReady, " ")+", "+unready)
	case len(notReady) > 0:
		parts = append(parts, "not ready for "+strings.Join(notReady, " "))
	}
	return ", egress " + strings.Join(parts, ", ")
}

// disabledLine names the stopped subsystems and says the state goes away by
// itself, because whoever reads this row is often not whoever wrote it and the
// first question is whether a restart is needed to undo it.
func disabledLine(subsystems []Subsystem) string {
	names := make([]string, 0, len(subsystems))
	for _, name := range subsystems {
		names = append(names, string(name))
	}
	return strings.Join(names, ", ") + ", stopped on the control socket and started again by an enable or a restart"
}

// RenderResult writes the answer to a write. The entries are listed under the
// sentence only where the verb reached more than one or missed any, so a redial
// that covered four paths names them and a disable does not repeat the
// subsystem it just said.
func RenderResult(w io.Writer, result Result) {
	fmt.Fprintln(w, result.Detail)
	if len(result.Acted) < 2 && len(result.Missed) == 0 {
		return
	}
	for _, entry := range result.Acted {
		fmt.Fprintf(w, "  %s\n", entry)
	}
	for _, missed := range result.Missed {
		fmt.Fprintf(w, "  %s: %s\n", missed.Entry, missed.Reason)
	}
}

func prefixText(prefixes []netip.Prefix) string {
	text := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		text = append(text, prefix.String())
	}
	return strings.Join(text, " ")
}

// segmentLine says nothing but "off" on a node that configures no segment
// routing, which is most of them, rather than three zeroes an operator has to
// read as an absence.
func segmentLine(s Status) string {
	if len(s.Segments) == 0 {
		return "off"
	}
	var line strings.Builder
	fmt.Fprintf(&line, "%s (%d forwarded, %d delivered, %d dropped",
		strings.Join(s.Segments, ", "),
		s.SegmentCounters.Forwarded, s.SegmentCounters.Delivered, s.SegmentCounters.Dropped)
	for _, count := range []struct {
		n    uint64
		name string
	}{
		{s.SegmentCounters.Answered, "answered"},
		{s.SegmentCounters.Egressed, "egressed"},
		{s.SegmentCounters.Refused, "refused"},
		{s.SegmentCounters.NotReady, "not ready"},
		{s.SegmentCounters.ECNUnused, ecnUnusedWords},
	} {
		if count.n > 0 {
			fmt.Fprintf(&line, ", %d %s", count.n, count.name)
		}
	}
	line.WriteString(")")
	return line.String()
}

// transitLine always names forwarded, delivered and dropped
// and each reason a packet was dropped for, answered, unanswered and unsent only while each is above 0
func transitLine(c TransitCounters) string {
	var dropped uint64
	var reasons []string
	for _, drop := range c.Drops() {
		dropped += drop.Packets
		if drop.Packets > 0 {
			reasons = append(reasons, fmt.Sprintf("%d %s", drop.Packets, drop.Words))
		}
	}
	line := fmt.Sprintf("%d forwarded, %d delivered, %d dropped", c.Forwarded, c.Delivered, dropped)
	if len(reasons) > 0 {
		line += " (" + strings.Join(reasons, ", ") + ")"
	}
	if c.Answered > 0 {
		line += fmt.Sprintf(", %d answered", c.Answered)
	}
	if c.Unanswered > 0 {
		line += fmt.Sprintf(", %d unanswered", c.Unanswered)
	}
	if c.Unsent > 0 {
		line += fmt.Sprintf(", %d unsent", c.Unsent)
	}
	return line
}

// steeringLine says "off" on a node with no cap.segment steer entry, which is
// most of them, rather than two zeroes a reader has to interpret as an
// absence. A node whose one policy is cap.exit via's path reads "off" too,
// its Kernel line carrying the path's counts.
func steeringLine(s Status) string {
	if len(s.Steering) == 0 {
		return "off"
	}
	line := strings.Join(s.Steering, "; ")
	line += fmt.Sprintf(" (%d steered", s.SegmentCounters.Steered)
	if s.SegmentCounters.Unsteered > 0 {
		line += fmt.Sprintf(", %d too large to encapsulate", s.SegmentCounters.Unsteered)
	}
	if s.SegmentCounters.Unrouted > 0 {
		line += fmt.Sprintf(", %d with no route to their first segment", s.SegmentCounters.Unrouted)
	}
	return line + ")"
}

func originateLine(routes []Originated) string {
	if len(routes) == 0 {
		return "none"
	}
	text := make([]string, 0, len(routes))
	for _, route := range routes {
		text = append(text, route.String())
	}
	return strings.Join(text, " ")
}

// RenderNeighbors writes the columns `birdc show babel neighbors` writes, plus
// the reverse cost and the two dataplane counters BIRD does not have.
func RenderNeighbors(w io.Writer, neighbors []Neighbor) {
	rows := make([][]string, 0, len(neighbors))
	for _, n := range neighbors {
		rows = append(rows, []string{
			n.Peer,
			upDown(n.Alive),
			cost(n.Cost),
			fmt.Sprint(n.Extra),
			optionalCost(n.ReportedCost),
			optionalDuration(n.RTT),
			fmt.Sprint(n.Routes),
			shortDuration(time.Duration(n.Expires)),
			fmt.Sprint(n.Dropped),
			fmt.Sprint(n.SendFailed),
		})
	}
	table(w, []string{"Peer", "State", "Cost", "Extra", "Rx cost", "RTT", "Routes", "Expires", "Dropped", "Failed"}, rows)
}

// RenderRoutes writes the mesh route table, one line per prefix.
func RenderRoutes(w io.Writer, routes []Route) {
	rows := make([][]string, 0, len(routes))
	for _, r := range routes {
		from := ""
		if r.From.IsValid() {
			from = r.From.String()
		}
		via := r.Via
		if via == "" {
			via = "unreachable"
		}
		if r.Originated || r.Assigned {
			via = "this node"
		}
		rows = append(rows, []string{
			r.Destination.String(),
			from,
			via,
			cost(r.Metric),
			r.RouterID,
			fmt.Sprint(r.Seqno),
			fmt.Sprint(r.Candidates),
		})
	}
	table(w, []string{"Destination", "From", "Via", "Metric", "Router ID", "Seqno", "Paths"}, rows)
}

// RenderWhois writes where an address goes: the sentence naming the prefix
// that covers it and the peer this node reaches it through, then every
// covering prefix so a reader sees what it would fall back to.
//
// It names the peer rather than the originating node, because Babel carries a
// router id and no name, and the id is a random one each node draws, which a
// ranet3 node keeps in its state directory. The next hop is the origin only
// where the origin is a neighbor, so the column is called via and the router
// id is printed as it arrives.
func RenderWhois(w io.Writer, address netip.Addr, covering []Route) {
	if len(covering) == 0 {
		fmt.Fprintf(w, "%s is in no prefix this mesh carries\n", address)
		return
	}
	best := covering[0]
	switch {
	case best.Originated:
		fmt.Fprintf(w, "%s is in %s originated by this node\n", address, best.Destination)
	case best.Assigned:
		fmt.Fprintf(w, "%s is in %s assigned to this node\n", address, best.Destination)
	case best.Via == "":
		fmt.Fprintf(w, "%s is in %s held unreachable\n", address, best.Destination)
	default:
		fmt.Fprintf(w, "%s is in %s via %s\n", address, best.Destination, best.Via)
	}
	fmt.Fprintln(w)
	RenderRoutes(w, covering)
}

// RenderExitNodes writes the defaults the mesh offers and which of them this
// node would use, which is `tailscale exit-node list` over the route table.
//
// One row per prefix and source, because that pair is the route table's key
// and an exit announces its default from its own transit prefix. The state
// column is the answer a reader came for: a default with a next hop is one
// this node's traffic can take, and one without is an exit that has withdrawn.
func RenderExitNodes(w io.Writer, defaults []Route) {
	if len(defaults) == 0 {
		fmt.Fprintln(w, "No node advertises a default route")
		return
	}
	rows := make([][]string, 0, len(defaults))
	for _, route := range defaults {
		from := ""
		if route.From.IsValid() {
			from = route.From.String()
		}
		rows = append(rows, []string{
			route.Destination.String(),
			from,
			exitVia(route),
			cost(route.Metric),
			route.RouterID,
			fmt.Sprint(route.Candidates),
			exitState(route),
		})
	}
	table(w, []string{"Destination", "From", "Via", "Metric", "Router ID", "Paths", "State"}, rows)
}

func exitVia(route Route) string {
	switch {
	case route.Originated:
		return "this node"
	case route.Via == "":
		return "unreachable"
	}
	return route.Via
}

// exitState says which default this node would actually take. An originated
// one is this node's own advertisement rather than a choice it made, so it is
// named as that instead of as a selection.
func exitState(route Route) string {
	switch {
	case route.Originated:
		return "advertised by this node"
	case route.Via == "":
		return "withdrawn"
	}
	return "selected"
}

// RenderAddresses writes this node's mesh addresses, one per line and nothing
// else, so the output goes into a shell variable without being cut up first.
func RenderAddresses(w io.Writer, addresses []netip.Addr) {
	for _, address := range addresses {
		fmt.Fprintln(w, address)
	}
}

// RenderSessions writes the live IKE SAs with the transforms each runs
func RenderSessions(w io.Writer, sessions []Session) {
	rows := make([][]string, 0, len(sessions))
	for _, s := range sessions {
		// as ike.suite.unlisted names a Child SA's suite
		esp := suite(s.ESPCipher)
		if s.ESPKex != "" {
			esp = suite(s.ESPCipher, s.ESPKex)
		}
		rows = append(rows, []string{
			s.Path,
			s.Peer,
			s.Remote,
			s.Role,
			upDown(s.Active),
			fmt.Sprintf("%08x/%08x", s.LocalSPI, s.RemoteSPI),
			suite(s.IKECipher, s.IKEPRF, s.IKEKex),
			fragments(s.IKEFragments, s.IKEFragmentThreshold),
			esp,
			shortDuration(time.Duration(s.Age)),
			shortDuration(time.Duration(s.Idle)),
			strconv.FormatUint(s.InvalidSPIReports, 10),
		})
	}
	table(w, []string{"Path", "Peer", "Remote", "End", "State", "SPI in/out", "IKE", "Fragments", "ESP", "Age", "Idle", "Invalid SPI"}, rows)
}

// fragments is the path's threshold, the largest IP datagram this end cuts a new IKE message to fit, as ike's Session.Fragments reports it, or no where its ends did not both say they support RFC 7383 fragmentation
func fragments(supported bool, threshold int) string {
	if !supported {
		return "no"
	}
	return strconv.Itoa(threshold)
}

// suite joins an SA's transform names as cap.crypto spells them
// a daemon that reported none gets a dash
func suite(names ...string) string {
	if slices.Contains(names, "") {
		return "-"
	}
	return strings.Join(names, "/")
}

// RenderPeers writes what this node dials and whether a session holds each
func RenderPeers(w io.Writer, peers []Peer) {
	rows := make([][]string, 0, len(peers))
	for _, p := range peers {
		rows = append(rows, []string{p.Path, p.Peer, source(p.Generated), upDown(p.Connected)})
	}
	table(w, []string{"Path", "Peer", "From", "State"}, rows)
}

func upDown(up bool) string {
	if up {
		return "up"
	}
	return "down"
}

func onOff(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

// onOffUnknown prints unknown for a setting the node failed to read
func onOffUnknown(on *bool) string {
	if on == nil {
		return "unknown"
	}
	return onOff(*on)
}

func source(generated bool) string {
	if generated {
		return "trust"
	}
	return "config"
}

// cost spells the infinite metric rather than printing 65535, which is a
// number an operator has to remember the meaning of.
func cost(metric uint16) string {
	if metric == 65535 {
		return "inf"
	}
	return fmt.Sprint(metric)
}

func optionalCost(metric *uint16) string {
	if metric == nil {
		return "-"
	}
	return cost(*metric)
}

func optionalDuration(d *Duration) string {
	if d == nil {
		return "-"
	}
	return shortDuration(time.Duration(*d))
}

// sinceText is a duration inside a sentence, where the unit is written out. A
// column keeps the compact form instead, to be scanned down rather than read,
// and to match what birdc prints.
//
// The unit is chosen after rounding rather than before, so 59.5 seconds reads
// as one minute rather than as sixty seconds.
func sinceText(d time.Duration) string {
	seconds := max(int(d.Round(time.Second).Seconds()), 0)
	if seconds < 60 {
		return countOf(seconds, "second")
	}
	minutes := (seconds + 30) / 60
	if minutes < 60 {
		return countOf(minutes, "minute")
	}
	return countOf((minutes+30)/60, "hour")
}

// Spelled writes a duration the way a sentence carries one, to the millisecond with its unit written out
// it keeps the milliseconds sinceText leaves out, which a wait is measured in
func Spelled(d time.Duration) string {
	d = d.Round(time.Millisecond)
	// the whole milliseconds over 1000 print as the decimal they are, where Seconds adds the fraction in floating point
	value, unit := strconv.FormatFloat(float64(d.Milliseconds())/1000, 'f', -1, 64), "second"
	switch {
	case d < time.Second:
		value, unit = strconv.FormatInt(d.Milliseconds(), 10), "millisecond"
	case d%time.Hour == 0:
		value, unit = strconv.FormatInt(int64(d/time.Hour), 10), "hour"
	case d%time.Minute == 0:
		value, unit = strconv.FormatInt(int64(d/time.Minute), 10), "minute"
	}
	if value != "1" {
		unit += "s"
	}
	return value + " " + unit
}

func countOf(n int, unit string) string {
	if n == 1 {
		return "1 " + unit
	}
	return fmt.Sprintf("%d %ss", n, unit)
}

// shortDuration rounds to something a person reads at a glance, Go's own form
// under an hour and days, hours and minutes from it, each only where it is not
// zero. Go's String gives "25h11m0.5762s" for an uptime, where the seconds
// carry no information and the hours past a day have to be counted.
//
// The form is chosen after rounding to the second, so 59m59.5s reads as 1h
// rather than as 1h0m0s.
func shortDuration(d time.Duration) string {
	switch {
	case d < 0:
		return "-"
	case d < time.Second:
		return d.Round(shortRoundUnderSecond).String()
	case d < time.Minute:
		return d.Round(shortRoundUnderMinute).String()
	case d.Round(shortRoundUnderHour) < time.Hour:
		return d.Round(shortRoundUnderHour).String()
	}
	d = d.Round(shortRoundFromHour)
	var text strings.Builder
	for _, part := range []struct {
		count time.Duration
		unit  string
	}{{d / time.Hour / 24, "d"}, {d / time.Hour % 24, "h"}, {d / time.Minute % 60, "m"}} {
		if part.count != 0 {
			text.WriteString(strconv.FormatInt(int64(part.count), 10) + part.unit)
		}
	}
	return text.String()
}
