// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import "time"

// sourceKey indexes the source table: the (prefix, plen, router-id) triple of
// RFC 8966 section 3.2.5, extended by RFC 9079 section 3.1 with the source
// prefix that routeKey already carries. "Source" is the RFC's name for the
// origin of a prefix and has nothing to do with routeKey.source, which is the
// SADR source prefix.
type sourceKey struct {
	route    routeKey
	routerID [8]byte
}

// sourceEntry holds one feasibility distance of RFC 8966 section 3.5.1, or
// a reservation for a selected route not yet advertised.
type sourceEntry struct {
	seqno    uint16
	metric   uint16
	gcAt     time.Time
	reserved bool
	// owner is the neighbor whose route reserves this origin or last kept
	// its advertised distance alive. Charges follow that neighbor when another
	// one takes over.
	owner string
}

// originShare indexes what one neighbor has spent of one prefix's budget.
type originShare struct {
	route routeKey
	peer  string
}

// better reports whether (seqno, metric) is strictly better than the stored
// distance, the lexicographic order of RFC 8966 section 3.5.1 with the
// sequence number inverted.
func (e *sourceEntry) better(seqno, metric uint16) bool {
	return seqnoGT(seqno, e.seqno) || (seqno == e.seqno && metric < e.metric)
}

// feasible applies the feasibility condition of RFC 8966 section 3.5.1.
// Retractions are always feasible: they cannot close a loop.
func (rt *routeTable) feasible(key routeKey, adv advertisement, from string) bool {
	if adv.metric == MetricInfinity {
		return true
	}
	entry := rt.sources[sourceKey{route: key, routerID: adv.routerID}]
	if entry == nil {
		// Selection reserves a source before the next key is considered.
		why, _ := rt.originRefusal(key, from)
		return why == ""
	}
	if entry.owner != from && (rt.sourcesByPeer[from] >= maxSourcesPerNeighbor ||
		rt.originsBy[originShare{route: key, peer: from}] >= maxOriginsPerPrefixPerNeighbor) {
		return false
	}
	return entry.reserved || entry.better(adv.seqno, adv.metric)
}

// originRefusal names the bound a new origin for key from the neighbor from would pass, with its limit, and is empty where none would
func (rt *routeTable) originRefusal(key routeKey, from string) (why string, limit int) {
	switch {
	case len(rt.sources) >= maxSources:
		return "the source table is full", maxSources
	case rt.originsPerKey[key] >= maxOriginsPerPrefix:
		return "this prefix has too many origins", maxOriginsPerPrefix
	case rt.sourcesByPeer[from] >= maxSourcesPerNeighbor:
		return "this neighbor has spent its share of the source table", maxSourcesPerNeighbor
	case rt.originsBy[originShare{route: key, peer: from}] >= maxOriginsPerPrefixPerNeighbor:
		return "this neighbor has spent its share of this prefix", maxOriginsPerPrefixPerNeighbor
	}
	return "", 0
}

// reserveSource charges a selected origin without inventing a feasibility
// distance that was never advertised.
func (rt *routeTable) reserveSource(key routeKey, routerID [8]byte, from string) {
	index := sourceKey{route: key, routerID: routerID}
	entry := rt.sources[index]
	if entry != nil {
		if entry.owner == from {
			return
		}
		rt.releaseOrigin(key, entry.owner)
	} else {
		entry = &sourceEntry{reserved: true}
		rt.sources[index] = entry
		rt.originsPerKey[key]++
	}
	entry.owner = from
	rt.originsBy[originShare{route: key, peer: from}]++
	rt.sourcesByPeer[from]++
}

func (rt *routeTable) releaseReservation(index sourceKey) {
	entry := rt.sources[index]
	if entry == nil || !entry.reserved {
		return
	}
	delete(rt.sources, index)
	if rt.originsPerKey[index.route] <= 1 {
		delete(rt.originsPerKey, index.route)
	} else {
		rt.originsPerKey[index.route]--
	}
	rt.releaseOrigin(index.route, entry.owner)
}

// observe records a feasibility distance before an update leaves this node,
// RFC 8966 section 3.7.3. Every finite advertisement must pass through here:
// loop freedom rests on the source table bounding what we have already told
// our neighbors. Retractions neither update the distance nor reset the
// garbage-collection timer.
func (rt *routeTable) observe(key routeKey, adv advertisement, from string, now time.Time) {
	if adv.metric == MetricInfinity {
		return
	}
	index := sourceKey{route: key, routerID: adv.routerID}
	entry := rt.sources[index]
	if entry == nil {
		entry = &sourceEntry{seqno: adv.seqno, metric: adv.metric, owner: from}
		rt.sources[index] = entry
		rt.originsPerKey[key]++
		rt.originsBy[originShare{route: key, peer: from}]++
		rt.sourcesByPeer[from]++
	} else {
		if entry.reserved {
			entry.seqno, entry.metric = adv.seqno, adv.metric
			entry.reserved = false
		} else if entry.better(adv.seqno, adv.metric) {
			entry.seqno, entry.metric = adv.seqno, adv.metric
		}
		// The charge follows whoever is keeping the entry alive, since every
		// advertisement refreshes gcAt: charged to its creator, a neighbor
		// that advertised an origin once and went quiet would hold a share it
		// no longer uses for as long as any other neighbor announces the
		// prefix.
		if entry.owner != from {
			rt.releaseOrigin(key, entry.owner)
			rt.originsBy[originShare{route: key, peer: from}]++
			rt.sourcesByPeer[from]++
			entry.owner = from
		}
	}
	entry.gcAt = now.Add(sourceGCTime)
}

// requestSeqno is the sequence number that would make an unfeasible route
// feasible again, RFC 8966 section 3.8.2.1: the source table's value plus one,
// modulo 2^16. The advertised sequence number is the fallback for a source we
// have never advertised ourselves.
func (rt *routeTable) requestSeqno(key routeKey, adv advertisement) uint16 {
	if entry := rt.sources[sourceKey{route: key, routerID: adv.routerID}]; entry != nil && !entry.reserved {
		return entry.seqno + 1
	}
	return adv.seqno + 1
}

// sweepSources drops feasibility distances whose garbage-collection timer has
// expired, unconditionally. RFC 8966 section 3.7.3: "When the garbage-collection
// timer expires, the entry is removed from the source table", with no exception
// for an entry a route still references, and Appendix B deliberately sets the
// source GC time longer than the route expiry time so that removal is safe.
//
// Keeping a referenced entry would make an unreachable prefix permanent. A
// neighbor whose path genuinely worsens advertises a metric this node has
// already bettered, so the route is unfeasible and unselectable. The node asks
// the origin for a new sequence number, and if every request and reply is lost
// it stops asking. The neighbor keeps refreshing the unfeasible route, so the
// distance would stay referenced, never be collected, and leave the route
// unfeasible for the life of the process. Expiring it lets the path come back.
func (rt *routeTable) sweepSources(now time.Time) {
	for index, entry := range rt.sources {
		if entry.reserved || now.Before(entry.gcAt) {
			continue
		}
		if selected := rt.entries[index.route]; selected != nil && selected.selected.neighbor != nil &&
			selected.selected.routerID == index.routerID {
			// the advertised distance expires, but the selected origin still
			// spends a share until that selection ends
			entry.seqno, entry.metric = 0, 0
			entry.gcAt = time.Time{}
			entry.reserved = true
			continue
		}
		delete(rt.sources, index)
		if rt.originsPerKey[index.route] <= 1 {
			delete(rt.originsPerKey, index.route)
		} else {
			rt.originsPerKey[index.route]--
		}
		rt.releaseOrigin(index.route, entry.owner)
	}
}

// releaseOrigin gives one neighbor back the share it holds of one prefix and
// of the whole source table.
func (rt *routeTable) releaseOrigin(key routeKey, owner string) {
	share := originShare{route: key, peer: owner}
	if rt.originsBy[share] <= 1 {
		delete(rt.originsBy, share)
	} else {
		rt.originsBy[share]--
	}
	if rt.sourcesByPeer[owner] <= 1 {
		delete(rt.sourcesByPeer, owner)
	} else {
		rt.sourcesByPeer[owner]--
	}
}
