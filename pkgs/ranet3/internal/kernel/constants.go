// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import "time"

const (
	// DefaultTable is the table cap.table.id takes where it names none.
	DefaultTable = 200
	// DefaultProtocol is the rt_proto stamped on every installed route. It
	// deliberately collides with nothing in rtnetlink.h, so a route of this
	// reconciler's stays distinguishable from BIRD's (12) and babeld's (42).
	DefaultProtocol = 155
	// DefaultReconcileInterval bounds how long drift caused by anything else
	// on the box survives when no notification announces it.
	DefaultReconcileInterval = 30 * time.Second
	// sourcedPairLimit bounds named destinations and destination-source pairs
	// accepted before the first write of sourced policy
	sourcedPairLimit = 16
	// reserve a complete mesh per admitted pair plus rebuild anchors
	sourcedTableBudget = meshRouteKeys * (sourcedPairLimit + 1)
	sourcedProbeBatch  = sourcedPairLimit

	// minRetryInterval is the first delay of a RetryTimer's backoff, and a
	// sweep below it is every delay.
	minRetryInterval = time.Second
	// settleDelay absorbs the rest of a burst of changes, including the route
	// notifications the reconciler's own writes generate, so one batch of
	// babel updates costs one kernel dump rather than one per route.
	settleDelay = 250 * time.Millisecond
	// watchSettle is how long the network watch lets a change finish before it reads the host
	// a laptop moving networks drops an address, a route and a link in one burst, and every session is probed once for it
	watchSettle = 250 * time.Millisecond
	// watchSweep is how often the network watch reads the host with no notification, and its longest wait between two reads that fail
	watchSweep = DefaultReconcileInterval
	// meshRouteKeys is the destination and source pairs the mesh's table holds
	// at most, babel's maxRouteKeys
	meshRouteKeys = 16384
	// holdPieceBudget is the most pieces a pass puts in place of the holds it
	// cuts, both families together (cutHolds): a quarter of the mesh's table at
	// its limit
	holdPieceBudget = meshRouteKeys / 4
)

// The priorities of the policy rules ranet3 derives, in two blocks, one below
// Tailscale's rules at its default base of 5200, 5210 to 5270, and one above.
// The first rule of each block is a goto the underlay's mark matches, to the
// nop that ends the block.
const (
	// priorityUnderlayPastOverlay is the goto the underlay's mark matches, to
	// priorityOverlayEnd.
	priorityUnderlayPastOverlay = 5100
	// priorityOverlay looks each overlay prefix up in the mesh's table.
	priorityOverlay = 5110
	// priorityOverlayEnd is the nop the first block's goto jumps to.
	priorityOverlayEnd = 5190
	// priorityUnderlayPastMesh is the goto the underlay's mark matches, to
	// priorityMeshEnd.
	priorityUnderlayPastMesh = 5400
	// priorityUplinkSource looks main up, in modes 2 and 3, for the host's own
	// packet from an address of a link outside the mesh.
	priorityUplinkSource = 5405
	// priorityMain looks main up for every route of it longer than /0, and
	// for an unreachable, blackhole or prohibit /0, which suppression never
	// refuses.
	priorityMain = 5410
	// priorityMesh looks the mesh's table up for every route of it at its
	// family's floor or longer, and for a hold of any length, which
	// suppression never refuses.
	priorityMesh = 5420
	// priorityOwn looks the mesh's table up for a source among this node's own prefixes.
	priorityOwn = 5430
	// priorityLinkSource looks main up, in modes 2 and 3, for the host's own
	// lookup from a connected network of a link forward leaves out, which a
	// fib expression's reverse path check makes.
	priorityLinkSource = 5435
	// priorityCatchAll looks the mesh's table up, in modes 2 and 3, for the
	// host's own traffic and for what it forwards from the links forward names.
	priorityCatchAll = 5440
	// priorityOwnPastMesh looks main up, in modes 2 and 3 under fallback =
	// "none", to each of this node's own prefixes the mesh's table throws,
	// which 5440's lookup passes on.
	priorityOwnPastMesh = 5445
	// priorityRefused fails, in modes 2 and 3 under fallback = "none", every
	// unmarked lookup of the host's own traffic and of what it forwards from
	// the links forward names that no rule above answered.
	priorityRefused = 5450
	// priorityMeshEnd is the nop the second block's goto jumps to.
	priorityMeshEnd = 5490
)

// The priorities of the down set, which holds each overlay prefix while the
// reconciler is stopped for a down node or a shutdown, just ahead of the
// kernel's rule for main at 32766. Another program's rule at a lower priority
// answers first, and one added at 32764 or 32765 after the down set comes after
// the down set's rule at that priority.
const (
	// priorityDownMain looks main up to each overlay prefix for a route as long
	// as the prefix or longer.
	priorityDownMain = 32764
	// priorityDownRefused fails as unreachable each lookup to an overlay prefix
	// that priorityDownMain passed on.
	priorityDownRefused = 32765
)

// linuxLoopback is the name Linux gives its loopback link, the input every
// lookup of the host's own traffic carries, which the policy rules select by
// iif. Only linux installs a rule (see ruler), so every build derives and walks
// them under this name, where Loopback names this host's loopback link as the
// network watch reads it.
const linuxLoopback = "lo"
