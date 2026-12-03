// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

package babel

import (
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net/netip"
	"time"
)

// An invalid source denotes an ordinary route. Source-specific routes are
// independent entries, resolved by destination first at the forwarding table.
type routeKey struct {
	source netip.Prefix
	dest   netip.Prefix
}

// advertisement is the (router-id, seqno, metric) triple an Update TLV carries
// for one prefix, RFC 8966 section 3.7.
type advertisement struct {
	routerID [8]byte
	seqno    uint16
	metric   uint16
}

// routeInfo is one route table entry, RFC 8966 section 3.2.6, indexed by
// (routeKey, neighbor). rxMetric is the metric the neighbor advertised, the
// one the feasibility condition compares. The link cost is added only when
// computing this route's own metric.
type routeInfo struct {
	routerID  [8]byte
	seqno     uint16
	rxMetric  uint16
	hold      time.Duration
	expiresAt time.Time
	// refreshAt is when the route's refresh request falls due. An overdue value
	// is kept while unselected and cleared once a request is queued.
	refreshAt time.Time
	// smoothed is ms(R) of RFC 8966 Appendix A.3. It only damps selection and
	// is never advertised.
	smoothed   float64
	smoothedAt time.Time
}

// A selection is a value, independent of mutable candidate and neighbor state.
type routeSelection struct {
	neighbor *neighborState
	cost     uint16
	routerID [8]byte
	seqno    uint16
}

type keyEntry struct {
	routes   map[*neighborState]*routeInfo
	selected routeSelection
	// The origin of the last selected route, so a withdrawal can be advertised
	// as an explicit retraction instead of going silent. All zeroes until a
	// route is selected, which no stored route's router-id is.
	retractID    [8]byte
	retractSeqno uint16
}

// starveRequest is one seqno request the route table wants sent, RFC 8966
// sections 3.8.2.1 and 3.8.2.2. The Speaker owns transmission and duplicate
// suppression.
type starveRequest struct {
	key      routeKey
	neighbor *neighborState
	routerID [8]byte
	seqno    uint16
	// once is a request the Speaker does not repeat
	once bool
}

// refreshRequest is one Route Request the route table wants sent to the neighbor of a selected route
type refreshRequest struct {
	key      routeKey
	neighbor *neighborState
}

// refreshAfter is how long after an update that holds its route for hold the route is asked for again, refreshHalves of the half intervals hold is made of, as BIRD does
// RFC 8966 section 3.8.2.3: "shortly before a selected route expires, a Babel node SHOULD send a unicast route request to the neighbour that advertised this route", so a route whose periodic updates were lost is answered for before it goes
func refreshAfter(hold time.Duration) time.Duration { return hold / holdHalves * refreshHalves }

// Speaker.mu owns the route table, the source table AND forwarding-table
// publication. No selection may escape that critical section and later
// overwrite a newer one.
//
// Selected routes are re-advertised, so this is no longer the loop-free-by-
// construction stub of RFC 8966 Appendix E: the feasibility condition in
// source.go keeps the mesh loop free, and every advertisement this node
// sends must pass through observe.
type routeTable struct {
	entries map[routeKey]*keyEntry
	// offers is, for each key this node owns, the route each neighbor offers
	// for it, kept outside selection: while the key is owned none is selected,
	// installed or advertised. Its keys and those of entries count together
	// against maxRouteKeys, so moving a key's offers into entries never
	// overfills the table.
	offers  map[routeKey]map[*neighborState]*routeInfo
	sources map[sourceKey]*sourceEntry
	// retracted is the neighbors whose routes are all at infinity already and
	// who hold no offer, so a repeated wildcard retraction costs a map lookup
	// rather than a walk of the whole table. Bounded by the neighbor count, and
	// cleared wherever one advertises a finite metric again.
	retracted map[*neighborState]bool
	// originsPerKey is how many distinct origins each prefix has spent of
	// maxOriginsPerPrefix, so one prefix cannot fill the whole source table.
	originsPerKey map[routeKey]int
	// originsBy is one neighbor's share of that, and sourcesByPeer its share
	// of the whole table. See maxOriginsPerPrefixPerNeighbor.
	originsBy     map[originShare]int
	sourcesByPeer map[string]int
	// dirty collects keys whose advertisement changed, for the triggered
	// updates of RFC 8966 section 3.7.2, and starved collects seqno requests.
	// Both are drained by the Speaker, which owns all transmission.
	dirty   map[routeKey]struct{}
	starved []starveRequest
	// refresh collects the route requests of RFC 8966 section 3.8.2.3, at most one per selected key for each update its neighbor sent
	refresh []refreshRequest
	// tau is the hysteresis time constant of Appendix A.3. Zero keeps each
	// smoothed metric at the route's current one, which margin still weighs.
	// trigger is how much worse a selected route must get before it is worth
	// a triggered update.
	tau     time.Duration
	trigger uint16
	// margin is cap.babel.margin, see wins
	margin uint16
	// cost carries the round-trip parameters into selection, since RFC 9616
	// section 4.2 feeds its penalty to the metric computation a node runs on
	// its own routes rather than to what it advertises.
	cost    CostParams
	install func(routeKey, routeSelection)
	// forget writes the forwarding entry of a key the table has no route
	// for, unreachable while held is true and none otherwise
	forget func(key routeKey, held bool)
	// answers reports whether seqno, which a selected route now carries for
	// key under routerID, answers a seqno request the Speaker forwarded or is
	// still retrying
	answers func(key routeKey, routerID [8]byte, seqno uint16, now time.Time) bool
	// updateExpiry is how long an update this node sends now stays selectable
	// at a neighbor: RFC 8966 Appendix B's route expiry of the interval the
	// update carries, plus one Hello interval for its transit
	updateExpiry time.Duration
	// advertisedUntil is, for each key, the latest time any finite update this
	// node built for it would expire at a neighbor. A retraction moves nothing,
	// since it is sent once and never acknowledged, and a neighbor that missed
	// it may route the key through this node until then.
	advertisedUntil map[routeKey]time.Time
	// held is every key that lost its last route before its advertisedUntil,
	// the end of the hold of RFC 8966 section 3.5.4, which no route table entry
	// at infinity is left to carry. A key can be held while this node owns it
	// again, since its own entry ends nothing a neighbor was told.
	held map[routeKey]struct{}

	overfullWarning, originsWarning spacedLog

	// nextExpiryAt is the earliest route.expiresAt, route.refreshAt or end of a hold in the
	// table, the deadline the run loop sleeps on, kept rather than recomputed
	// by a walk of the whole table on every pass. Only ever moved earlier
	// between sweeps, so dropping a route or a hold leaves it early rather
	// than late: one pass that finds nothing due, where late would miss an
	// expiry. sweepExpired recomputes it exactly.
	nextExpiryAt time.Time
}

func newRouteTable(install func(routeKey, routeSelection)) *routeTable {
	return &routeTable{
		entries:         make(map[routeKey]*keyEntry),
		offers:          make(map[routeKey]map[*neighborState]*routeInfo),
		sources:         make(map[sourceKey]*sourceEntry),
		retracted:       make(map[*neighborState]bool),
		originsPerKey:   make(map[routeKey]int),
		originsBy:       make(map[originShare]int),
		sourcesByPeer:   make(map[string]int),
		dirty:           make(map[routeKey]struct{}),
		advertisedUntil: make(map[routeKey]time.Time),
		held:            make(map[routeKey]struct{}),
		install:         install,
		forget:          func(routeKey, bool) {},
		answers:         func(routeKey, [8]byte, uint16, time.Time) bool { return false },
	}
}

// update applies the route acquisition procedure of RFC 8966 section 3.5.3 to
// one advertised route and reruns selection.
func (rt *routeTable) update(n *neighborState, key routeKey, adv advertisement, hold time.Duration, now time.Time) {
	if adv.metric != MetricInfinity {
		rt.forgetRetraction(n)
	}
	feasible := rt.feasible(key, adv, n.peer.ID)
	// An unfeasible update has a distance recorded for its source, or was
	// refused because the source table had no room for one. A refused update
	// leaves no route from its neighbor: it creates none, and it retracts the
	// route it replaces.
	refused := !feasible && rt.sources[sourceKey{route: key, routerID: adv.routerID}] == nil
	if refused {
		why, limit := rt.originRefusal(key, n.peer.ID)
		rt.tooManyOrigins(key, adv.routerID, why, limit, now)
	}
	entry := rt.entries[key]
	var route *routeInfo
	if entry != nil {
		route = entry.routes[n]
	}
	switch {
	case refused && route != nil:
		adv, feasible = advertisement{routerID: route.routerID, seqno: route.seqno, metric: MetricInfinity}, true
	case refused:
		return
	}
	if route == nil {
		// A retraction for a route we do not know about and an update that
		// expires on arrival create nothing. Any other unfeasible update is
		// kept as a candidate, which a later loss of the selected route
		// starves on.
		if adv.metric == MetricInfinity || hold <= 0 {
			return
		}
		if entry == nil {
			if rt.full() {
				// A peer chooses how many prefixes it sends, and each key
				// costs a map of its own plus a trie node and a source entry.
				// Without a ceiling one misbehaving or compromised neighbor
				// decides how much memory this node uses, and the per-wake
				// selection sweep is linear in the same number.
				rt.overfull(key, now)
				return
			}
			entry = &keyEntry{routes: make(map[*neighborState]*routeInfo)}
			rt.entries[key] = entry
		}
		route = &routeInfo{}
		entry.routes[n] = route
	}
	selected := entry.selected.neighbor == n
	// The hold of section 3.5.4 starts when the route is retracted, and runs
	// for the interval of the update it replaces. Reading the retraction's own
	// would let the neighbor choose how long this node answers with an error,
	// section 4.6.9 forbidding a zero one of a finite update only, and running
	// it again on each retraction would let a neighbor repeating one pin the
	// prefix for as long as it likes. Without any of it a retraction arriving
	// a moment before the old deadline holds for that moment, and the packet
	// falls through to the ::/0 an exit announces and bounces until its hop
	// limit is spent.
	retracting := adv.metric == MetricInfinity && route.rxMetric != MetricInfinity
	route.routerID, route.seqno, route.rxMetric = adv.routerID, adv.seqno, adv.metric
	switch {
	case adv.metric != MetricInfinity:
		route.hold, route.expiresAt = hold, now.Add(hold)
		route.refreshAt = now.Add(refreshAfter(hold))
	case retracting && route.hold > 0:
		route.expiresAt = now.Add(route.hold)
	}
	// Section 3.8.2.2: an unfeasible update for the selected route unselects
	// it, so ask its origin for a sequence number that makes it usable again
	// rather than waiting for the route to expire.
	if !feasible && selected {
		rt.starve(key, n, adv)
	}
	rt.selectRoute(key, entry, now)
	// Section 3.8.2.2 again: an unfeasible update from another neighbor whose
	// route selection would take were it feasible draws one request, not
	// repeated.
	if !feasible && !selected && rt.wouldWin(key, entry, n, now) {
		rt.starved = append(rt.starved, starveRequest{
			key: key, neighbor: n, routerID: adv.routerID, seqno: rt.requestSeqno(key, adv), once: true,
		})
	}
}

func (rt *routeTable) full() bool { return len(rt.entries)+len(rt.offers) >= maxRouteKeys }

// RFC 8966 section 3.5.3
func (rt *routeTable) offer(n *neighborState, key routeKey, adv advertisement, hold time.Duration, now time.Time) {
	offers := rt.offers[key]
	if adv.metric == MetricInfinity {
		if delete(offers, n); len(offers) == 0 {
			delete(rt.offers, key)
		}
		return
	}
	rt.forgetRetraction(n)
	route := offers[n]
	if route == nil {
		if hold <= 0 {
			return
		}
		if offers == nil {
			if rt.full() {
				rt.overfull(key, now)
				return
			}
			offers = make(map[*neighborState]*routeInfo)
			rt.offers[key] = offers
		}
		route = &routeInfo{}
		offers[n] = route
	}
	route.routerID, route.seqno, route.rxMetric = adv.routerID, adv.seqno, adv.metric
	route.hold, route.expiresAt = hold, now.Add(hold)
	route.refreshAt = now.Add(refreshAfter(hold))
}

func (rt *routeTable) dropOffers(gone func(*neighborState, *routeInfo) bool) {
	for key, offers := range rt.offers {
		if maps.DeleteFunc(offers, gone); len(offers) == 0 {
			delete(rt.offers, key)
		}
	}
}

func (rt *routeTable) dropOffersOf(n *neighborState) {
	rt.dropOffers(func(neighbor *neighborState, _ *routeInfo) bool { return neighbor == n })
}

func (rt *routeTable) setAside(key routeKey, now time.Time) {
	entry := rt.entries[key]
	if entry == nil {
		return
	}
	if sel := entry.selected; sel.neighbor != nil {
		rt.releaseReservation(sourceKey{route: key, routerID: sel.routerID})
	}
	delete(rt.entries, key)
	if maps.DeleteFunc(entry.routes, func(_ *neighborState, route *routeInfo) bool {
		return route.rxMetric == MetricInfinity || !now.Before(route.expiresAt)
	}); len(entry.routes) != 0 {
		rt.offers[key] = entry.routes
	}
}

// restore makes the offers for key, which this node no longer owns, that have
// not expired its routes and runs selection on them at once, and reports
// whether it selected one. With none selected, each unfeasible one is asked
// for a seqno: this node has lost its own route, RFC 8966 section 3.8.2.1.
func (rt *routeTable) restore(key routeKey, now time.Time) bool {
	routes := rt.offers[key]
	delete(rt.offers, key)
	if maps.DeleteFunc(routes, func(_ *neighborState, route *routeInfo) bool { return !now.Before(route.expiresAt) }); len(routes) == 0 {
		return false
	}
	entry := &keyEntry{routes: routes}
	rt.entries[key] = entry
	rt.selectRoute(key, entry, now)
	if entry.selected.neighbor != nil {
		return true
	}
	for n, route := range routes {
		if !rt.feasible(key, route.advertised(), n.peer.ID) {
			rt.starve(key, n, route.advertised())
		}
	}
	return false
}

// wouldWin reports whether selection would take n's route for key were it
// feasible, weighed with every feasible route selectRoute weighs, by the same
// order and the same rule.
func (rt *routeTable) wouldWin(key routeKey, entry *keyEntry, n *neighborState, now time.Time) bool {
	route := entry.routes[n]
	cost := route.cost(n, now, rt.cost)
	if cost == MetricInfinity {
		return false
	}
	best, bestCost, bestSmoothed := n, cost, route.smoothed
	var incumbent *routeInfo
	var incumbentCost uint16
	for other, candidate := range entry.routes {
		if other == n {
			continue
		}
		cost := candidate.cost(other, now, rt.cost)
		if cost == MetricInfinity || !rt.feasible(key, candidate.advertised(), other.peer.ID) {
			continue
		}
		if other == entry.selected.neighbor {
			incumbent, incumbentCost = candidate, cost
		}
		if goesBefore(other, cost, best, bestCost) {
			best, bestCost, bestSmoothed = other, cost, candidate.smoothed
		}
	}
	return best == n && rt.wins(bestCost, bestSmoothed, incumbent, incumbentCost)
}

// onlyCandidates reports whether every route entry holds for key is
// unfeasible, a candidate kept to starve on rather than a route selection may
// take as soon as its link carries it.
func (rt *routeTable) onlyCandidates(key routeKey, entry *keyEntry) bool {
	for n, route := range entry.routes {
		if rt.feasible(key, route.advertised(), n.peer.ID) {
			return false
		}
	}
	return true
}

// goesBefore reports whether n's route at cost comes before best's at bestCost
// in the order selection weighs routes in: the lower cost first, and a tie to
// the peer ID that sorts first, so map iteration cannot affect the choice.
func goesBefore(n *neighborState, cost uint16, best *neighborState, bestCost uint16) bool {
	return best == nil || cost < bestCost || cost == bestCost && n.peer.ID < best.peer.ID
}

func (rt *routeTable) selectRoute(key routeKey, entry *keyEntry, now time.Time) {
	var best, incumbent *neighborState
	var incumbentRoute *routeInfo
	var bestCost, incumbentCost uint16
	var bestSmoothed float64
	var unfeasible []*neighborState
	flushed := false
	for n, route := range entry.routes {
		if !now.Before(route.expiresAt) {
			// RFC 8966 section 3.5.3 expires a route to infinity before flushing it
			if route.rxMetric == MetricInfinity {
				delete(entry.routes, n)
				flushed = true
				continue
			}
			route.rxMetric = MetricInfinity
			route.expiresAt = now.Add(route.hold)
		}
		// a retracted route still needs a wake to flush it when its hold runs out
		rt.noteExpiry(route.expiresAt)
		if now.Before(route.refreshAt) {
			rt.noteExpiry(route.refreshAt)
		}
		cost := route.cost(n, now, rt.cost)
		if cost == MetricInfinity {
			// smoothing infinity would delay reuse of a recovered route
			continue
		}
		route.smooth(cost, now, rt.tau)
		if !rt.feasible(key, route.advertised(), n.peer.ID) {
			// a stored route can turn unfeasible after receipt
			unfeasible = append(unfeasible, n)
			continue
		}
		if n == entry.selected.neighbor {
			incumbent, incumbentRoute, incumbentCost = n, route, cost
		}
		if goesBefore(n, cost, best, bestCost) {
			best, bestCost, bestSmoothed = n, cost, route.smoothed
		}
	}

	var selected routeSelection
	switch {
	case best == nil:
	case best == incumbent || rt.wins(bestCost, bestSmoothed, incumbentRoute, incumbentCost):
		selected = entry.selectionFor(best, bestCost)
	default:
		selected = entry.selectionFor(incumbent, incumbentCost)
	}

	previous := entry.selected
	if previous.neighbor != nil && (selected.neighbor != previous.neighbor || selected.routerID != previous.routerID) {
		rt.releaseReservation(sourceKey{route: key, routerID: previous.routerID})
	}
	if selected.neighbor != nil {
		rt.reserveSource(key, selected.routerID, selected.neighbor.peer.ID)
	}
	// metric changes affect advertisements, not the forwarding entry
	if selected.neighbor != previous.neighbor {
		if selected.neighbor != nil {
			// RFC 8966 section 3.5.4 ends the hold when a finite route is selected
			delete(rt.held, key)
		}
		rt.install(key, selected)
	}
	if rt.significant(key, previous, selected, now) {
		rt.dirty[key] = struct{}{}
	}
	entry.selected = selected
	if selected.neighbor != nil {
		entry.retractID, entry.retractSeqno = selected.routerID, selected.seqno
		route := entry.routes[selected.neighbor]
		if !route.refreshAt.IsZero() && !now.Before(route.refreshAt) {
			rt.refresh = append(rt.refresh, refreshRequest{key: key, neighbor: selected.neighbor})
			route.refreshAt = time.Time{}
		}
	}
	// RFC 8966 section 3.8.2.1 asks on starvation, not on every pass while starved
	if selected.neighbor == nil && previous.neighbor != nil {
		for _, n := range unfeasible {
			rt.starve(key, n, entry.routes[n].advertised())
		}
	}
	if len(entry.routes) == 0 {
		delete(rt.entries, key)
		rt.dirty[key] = struct{}{} // a flushed prefix may still need retracting
		rt.lose(key, now)
	} else if flushed {
		rt.loseToCandidates(key, entry, now)
	}
}

// loseToCandidates settles the forwarding entry of a key with no route selected
// whose routes are now all unfeasible candidates, as lose does when the last
// route goes. A retracted route still in its hold counts as a route, so a key
// beside one is left alone until that route is flushed. The candidates are kept
// to starve on, and the hold ends as the sweep ends it, through onlyCandidates.
func (rt *routeTable) loseToCandidates(key routeKey, entry *keyEntry, now time.Time) {
	if entry.selected.neighbor == nil && rt.onlyCandidates(key, entry) {
		rt.lose(key, now)
	}
}

// wins reports whether a route at cost and smoothed takes the selection from
// incumbent, the selected route at incumbentCost, or nil where none is
// selectable. Appendix A.3 leaves the selected route only for one better on
// both the instantaneous and the smoothed metric, and section 3.6 lets this
// node ask the smoothed one to be better by more than the margin, so two routes
// whose costs jitter around one value stop trading places.
func (rt *routeTable) wins(cost uint16, smoothed float64, incumbent *routeInfo, incumbentCost uint16) bool {
	return incumbent == nil || cost < incumbentCost && smoothed+float64(rt.margin) < incumbent.smoothed
}

// lose settles the forwarding entry of a key that has just lost its last
// route, and reports whether it is held. RFC 8966 section 3.5.4 maintains a
// retracted prefix "at least until it is guaranteed that no neighbour has
// selected the current node as next hop for prefix P", and a neighbor may
// have, until every finite update this node built for it would have expired
// there. That holds for every way a key loses its last route, a flush at the
// route's own expiry among them. A key whose updates have all expired, or that
// no update ever named, loses its entry, so a covering route may serve it again.
func (rt *routeTable) lose(key routeKey, now time.Time) bool {
	if end := rt.advertisedUntil[key]; now.Before(end) {
		rt.held[key] = struct{}{}
		rt.noteExpiry(end)
	}
	return rt.flush(key)
}

// noteAdvertised records a finite update for key built at now. The time only
// ever moves later. A neighbor that receives a later update resets its expiry
// timer from that update's interval (RFC 8966 section 3.5.3), but an update is
// sent once and never acknowledged, so a neighbor that missed a later one
// under a shorter interval still counts toward the expiry of the one before,
// which can fall after the later one's.
func (rt *routeTable) noteAdvertised(key routeKey, now time.Time) {
	if until := now.Add(rt.updateExpiry); until.After(rt.advertisedUntil[key]) {
		rt.advertisedUntil[key] = until
	}
}

// flush writes the forwarding entry of a key the table has no route for,
// unreachable while it is held, and reports whether it is. The sweep is the
// one place a hold ends by time.
func (rt *routeTable) flush(key routeKey) bool {
	_, held := rt.held[key]
	rt.forget(key, held)
	return held
}

// significant decides whether a selection change earns a triggered update,
// RFC 8966 section 3.7.2: a move to or from unreachable, a new router-id, a
// cost risen by the trigger threshold or more, and a new seqno that answers a
// request. The section has a node not trigger when the next hop changes alone
// or to propagate a new seqno otherwise, and an improvement waits for the
// periodic dump: advertising a smaller metric lowers this node's feasibility
// distance, which can make routes it already holds unselectable.
func (rt *routeTable) significant(key routeKey, old, new routeSelection, now time.Time) bool {
	switch {
	case (old.neighbor == nil) != (new.neighbor == nil):
		return true
	case new.neighbor == nil:
		return false
	case old.routerID != new.routerID:
		return true
	case new.cost > old.cost && uint32(new.cost)-uint32(old.cost) >= uint32(rt.trigger):
		return true
	default:
		return old.seqno != new.seqno && rt.answers(key, new.routerID, new.seqno, now)
	}
}

func (entry *keyEntry) selectionFor(n *neighborState, cost uint16) routeSelection {
	route := entry.routes[n]
	return routeSelection{neighbor: n, cost: cost, routerID: route.routerID, seqno: route.seqno}
}

func (r *routeInfo) advertised() advertisement {
	return advertisement{routerID: r.routerID, seqno: r.seqno, metric: r.rxMetric}
}

// cost is M(c, m) of RFC 8966 section 3.5.2 with the recommended additive
// metric, strictly monotonic because linkCost is at least 1.
func (r *routeInfo) cost(n *neighborState, now time.Time, cost CostParams) uint16 {
	return saturatingAdd(n.linkCost(now, cost), r.rxMetric)
}

// smooth maintains ms(R) of RFC 8966 Appendix A.3 as an exponentially smoothed
// average of the route's metric. It runs on every selection pass, so the sample
// interval is irregular and the decay is taken from elapsed time rather than
// from a sample count.
//
// An increase is not smoothed: ms(R) is the worst this route has been over the
// last few time constants, a departure from Appendix A.3 the protocol
// deviations page gives with its reason under Updates and requests.
func (r *routeInfo) smooth(cost uint16, now time.Time, tau time.Duration) {
	elapsed := now.Sub(r.smoothedAt)
	switch {
	// A cost at or above the running average is the unsmoothed increase the
	// paragraph above describes, and the max on the last line already settles
	// it at cost: with (smoothed - cost) <= 0 the damped value cannot exceed
	// cost whatever the decay works out to. Taking it here is the same number
	// without math.Exp, which selectRoute would otherwise run once per route
	// per pass, and a converged mesh reports the same cost every time, so
	// that is the steady state rather than a corner.
	case r.smoothedAt.IsZero() || tau <= 0 || float64(cost) >= r.smoothed:
		r.smoothed = float64(cost)
	case elapsed > 0:
		r.smoothed = float64(cost) + (r.smoothed-float64(cost))*math.Exp(-float64(elapsed)/float64(tau))
	}
	r.smoothed, r.smoothedAt = max(r.smoothed, float64(cost)), now
}

// starve asks n's origin for a seqno past the distance the source table holds
// for it. A route kept from before the table filled, whose origin the table
// has no distance for, has no seqno to ask past.
func (rt *routeTable) starve(key routeKey, n *neighborState, adv advertisement) {
	if rt.sources[sourceKey{route: key, routerID: adv.routerID}] == nil {
		return
	}
	rt.starved = append(rt.starved, starveRequest{
		key: key, neighbor: n, routerID: adv.routerID, seqno: rt.requestSeqno(key, adv),
	})
}

func (rt *routeTable) route(n *neighborState, key routeKey) *routeInfo {
	entry := rt.entries[key]
	if entry == nil {
		return nil
	}
	return entry.routes[n]
}

func (rt *routeTable) recomputeNeighbor(n *neighborState, now time.Time) {
	for key, entry := range rt.entries {
		if _, ok := entry.routes[n]; ok {
			rt.selectRoute(key, entry, now)
		}
	}
}

// expireNeighbor discards a neighbor's routes and offers outright. It is for a
// peer that is gone, not for one that merely stopped answering: an unreachable
// neighbor keeps its routes, which an infinite link cost already makes
// unselectable, until their own expiry timers run out.
func (rt *routeTable) expireNeighbor(n *neighborState, now time.Time) {
	delete(rt.retracted, n)
	rt.dropOffersOf(n)
	for key, entry := range rt.entries {
		if _, ok := entry.routes[n]; ok {
			delete(entry.routes, n)
			rt.selectRoute(key, entry, now)
			if rt.entries[key] != nil {
				rt.loseToCandidates(key, entry, now)
			}
		}
	}
}

// retractNeighbor applies a wildcard retraction, RFC 8966 section 4.6.9 read
// with RFC 9079 section 5.2: every route from this neighbor,
// whatever its source prefix, goes to infinity through the ordinary
// acquisition path, so the prefixes are held rather than vanishing, and
// every offer it holds goes.
//
// It is a walk of the whole route table, and a neighbor can put a hundred and
// twelve wildcard retractions in one packet: the TLV is twelve bytes. After
// the first, every route from that neighbor is already at infinity and the
// walk finds nothing to do, so the repeat is remembered rather than redone.
func (rt *routeTable) retractNeighbor(n *neighborState, now time.Time) {
	if rt.retracted[n] {
		return
	}
	rt.retracted[n] = true
	rt.dropOffersOf(n)
	for key, entry := range rt.entries {
		if route, ok := entry.routes[n]; ok {
			// The same rule as update's: the hold starts at the retraction
			// and runs for the interval of the update it replaces.
			if route.rxMetric != MetricInfinity && route.hold > 0 {
				route.expiresAt = now.Add(route.hold)
			}
			route.rxMetric = MetricInfinity
			rt.selectRoute(key, entry, now)
		}
	}
}

// forgetRetraction is called wherever a neighbor advertises a finite metric
// again, which makes the next wildcard retraction from it real work.
func (rt *routeTable) forgetRetraction(n *neighborState) {
	delete(rt.retracted, n)
}

func (rt *routeTable) sweepExpired(now time.Time) {
	// Cleared first and rebuilt by the walk: this is the one pass that reads
	// every route, so it is the one place the minimum can be made exact again
	// after the removals that left it early.
	rt.nextExpiryAt = time.Time{}
	for key, entry := range rt.entries {
		rt.selectRoute(key, entry, now)
	}
	for key := range rt.held {
		if end := rt.advertisedUntil[key]; now.Before(end) {
			rt.noteExpiry(end)
			continue
		}
		delete(rt.held, key)
		// a key with routes keeps the entry their selection wrote, until the
		// last of them goes, but unfeasible candidates kept to starve on do
		// not lengthen the hold
		if entry := rt.entries[key]; entry == nil || rt.onlyCandidates(key, entry) {
			rt.flush(key)
		}
	}
	for key, end := range rt.advertisedUntil {
		if !now.Before(end) {
			delete(rt.advertisedUntil, key)
		}
	}
	rt.dropOffers(func(_ *neighborState, offer *routeInfo) bool { return !now.Before(offer.expiresAt) })
	rt.sweepSources(now)
}

// noteExpiry folds one route's expiry into the table's minimum.
func (rt *routeTable) noteExpiry(at time.Time) {
	rt.nextExpiryAt = earlier(rt.nextExpiryAt, at)
}

func (rt *routeTable) nextExpiry() time.Time { return rt.nextExpiryAt }

// takeDirty returns the keys whose advertisement changed since the last call.
func (rt *routeTable) takeDirty() []routeKey {
	if len(rt.dirty) == 0 {
		return nil
	}
	keys := make([]routeKey, 0, len(rt.dirty))
	for key := range rt.dirty {
		keys = append(keys, key)
	}
	clear(rt.dirty)
	return keys
}

func (rt *routeTable) takeStarved() []starveRequest {
	requests := rt.starved
	rt.starved = nil
	return requests
}

func (rt *routeTable) takeRefresh() []refreshRequest {
	requests := rt.refresh
	rt.refresh = nil
	return requests
}

func earlier(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}

// Babel sequence numbers wrap at 16 bits (RFC 8966 section 3.2.1).
func seqnoGT(a, b uint16) bool { return int16(a-b) > 0 }

func (rt *routeTable) overfull(key routeKey, now time.Time) {
	if refused, ok := rt.overfullWarning.due(now, refusalLogInterval); ok {
		slog.Warn("babel route table is full, refusing new prefixes",
			"limit", maxRouteKeys, "refused", key.dest, "refused_since_last", refused)
	}
}

func (rt *routeTable) tooManyOrigins(key routeKey, routerID [8]byte, why string, limit int, now time.Time) {
	if refused, ok := rt.originsWarning.due(now, refusalLogInterval); ok {
		slog.Warn("babel is refusing a new origin: "+why,
			"limit", limit, "prefix", key.dest, "refused", fmt.Sprintf("%x", routerID), "refused_since_last", refused)
	}
}
