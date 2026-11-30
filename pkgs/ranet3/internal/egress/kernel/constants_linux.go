// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

// EntryRuns is whether this platform writes the entry chain, which runs on
// every node holding a tun with overlay written or not
const EntryRuns = true

const (
	// rawPriority is NF_IP_PRI_RAW, the hook priority the antispoof chain runs
	// at: after defragmentation at -400 and before conntrack at -200, so a
	// forged packet creates no connection entry
	rawPriority = -300
	// entryPriority is NF_IP_PRI_NAT_SRC plus 10, srcnat + 10 in nft's
	// words: every source translation at postrouting runs inside NAT's own
	// hook at 100 whatever priority its chain names, so the entry chain reads
	// the source a packet leaves with
	entryPriority = 110
	// natPriority is one below NF_IP_PRI_NAT_SRC, where a host's own source
	// translation runs, so this chain runs ahead of every chain there whatever
	// order they were made in. See Conflicts.
	natPriority = 99
	// filterPriority is NF_IP_PRI_FILTER, where the forward hook's chain runs
	filterPriority = 0
	// retiredChain is the regular chain an earlier translator held IPv4's lines
	// at the forward hook in. A pass empties it and deletes it once nothing
	// holds it.
	retiredChain = LimitChain + "4"
	// flowsSet starts the name of the set each family's limit line counts each
	// source's flows in, and untranslatedSet that of the set of the family's
	// sources whose class is none, the family's digit ending each
	flowsSet        = "flows"
	untranslatedSet = "untranslated"
	// setSize is the most sources a family's set of flows holds. The set then
	// takes no new one, and the limit line leaves that source's flows
	// uncounted.
	setSize = 65535
	// udpDestinationOffset is where the destination port sits in a UDP header
	udpDestinationOffset = 2
	// labelBit is the exit's connection label among the 128 bits the kernel
	// keeps on a conntrack entry (Rule.setsLabel). No registry assigns them,
	// and a program numbering its labels from 0 reaches the highest last.
	labelBit = 127
)

// The names an earlier version of an owner gave an object the owner now
// writes under another, which its pass deletes once nothing holds it
var (
	// retiredEntry is the entry chain's name in an earlier filter
	retiredEntry = []string{"mesh_entry"}
	// retiredTimeouts is the timeout objects' names in an earlier translator
	retiredTimeouts = []string{"translated-udp4", "translated-tcp4", "translated-icmp4", "translated-udp6", "translated-tcp6", "translated-icmpv66"}
)

// The seconds a flow this exit translates is kept idle in each state, by the
// timeouts its rules attach on the flow's first packet, where the host's would
// forget a quiet flow before RFC 4787 REQ-5, RFC 5382 REQ-5 and RFC 5508 REQ-2
// allow. Every state is written, since one left out takes the host's setting as
// it stood when the timeouts were made.
const (
	// transitoryTimeout is RFC 5382 REQ-5's floor for a TCP connection opening,
	// or closing with a FIN seen each way
	transitoryTimeout = 240
	// establishedTimeout is the kernel's own for an established connection
	establishedTimeout = 432000
	// establishedFloor is RFC 5382 REQ-5's two hours and four minutes, the
	// least an established connection is kept: one half closed, a FIN seen one
	// way alone, which section 5 still counts established, and one that would
	// keep establishedTimeout but holds data unacknowledged, has seen a zero
	// window, or has spent its retransmissions
	establishedFloor = 7440
	// timeWaitTimeout is four minutes for a translated flow in TIME_WAIT,
	// including a reordered close while the server still awaits its FIN's ACK.
	// A flow in TIME_WAIT or closed is outside the per-source count, so holding
	// every translated TIME_WAIT entry twice the host's default 120 seconds
	// doubles its uncounted hold at a fixed close rate.
	timeWaitTimeout = 240
	// closeTimeout is the kernel's own short timeout for a closed connection
	closeTimeout = 10
	// udpUnrepliedTimeout is RFC 4787 REQ-5's two minutes for a flow the other
	// side has not answered, and udpRepliedTimeout REQ-5c's five once it has
	udpUnrepliedTimeout = 120
	udpRepliedTimeout   = 300
	// icmpTimeout is RFC 5508 REQ-2's 60 seconds, for ICMP and ICMPv6
	icmpTimeout = 60
)
