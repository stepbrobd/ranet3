// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package babel

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/pbt"
)

type distanceReference struct {
	seqno  uint16
	metric uint16
	until  time.Time
	owner  string
}

type feasibilityReference map[sourceKey]distanceReference

func (records feasibilityReference) allowed(key sourceKey, peer string) bool {
	perKey, perPeer, perShare := 0, 0, 0
	for index, record := range records {
		if index.route == key.route {
			perKey++
			if record.owner == peer {
				perShare++
			}
		}
		if record.owner == peer {
			perPeer++
		}
	}
	return len(records) < maxSources && perKey < maxOriginsPerPrefix &&
		perPeer < maxSourcesPerNeighbor && perShare < maxOriginsPerPrefixPerNeighbor
}

func (records feasibilityReference) accepts(key routeKey, adv advertisement, peer string) bool {
	if adv.metric == MetricInfinity {
		return true
	}
	index := sourceKey{route: key, routerID: adv.routerID}
	record, found := records[index]
	if !found {
		return records.allowed(index, peer)
	}
	difference := uint16(adv.seqno - record.seqno)
	return difference > 0 && difference < 1<<15 ||
		adv.seqno == record.seqno && adv.metric < record.metric
}

func (records feasibilityReference) observe(key routeKey, adv advertisement, peer string, at time.Time) {
	if adv.metric == MetricInfinity {
		return
	}
	index := sourceKey{route: key, routerID: adv.routerID}
	record, found := records[index]
	if !found {
		record = distanceReference{seqno: adv.seqno, metric: adv.metric}
	} else {
		difference := uint16(adv.seqno - record.seqno)
		if difference > 0 && difference < 1<<15 || adv.seqno == record.seqno && adv.metric < record.metric {
			record.seqno, record.metric = adv.seqno, adv.metric
		}
	}
	record.owner, record.until = peer, at.Add(sourceGCTime)
	records[index] = record
}

func (records feasibilityReference) sweep(at time.Time) {
	for index, record := range records {
		if !at.Before(record.until) {
			delete(records, index)
		}
	}
}

func (records feasibilityReference) request(key routeKey, adv advertisement) uint16 {
	if record, found := records[sourceKey{route: key, routerID: adv.routerID}]; found {
		return record.seqno + 1
	}
	return adv.seqno + 1
}

func compareDistances(t interface {
	Fatalf(string, ...any)
}, rt *routeTable, records feasibilityReference, selected sourceKey, selectedPeer string) {
	wantCount := len(records)
	if selectedPeer != "" {
		if _, recorded := records[selected]; !recorded {
			wantCount++
		}
	}
	if len(rt.sources) != wantCount {
		t.Fatalf("source count = %d, want %d", len(rt.sources), wantCount)
	}
	for index, want := range records {
		got := rt.sources[index]
		if got == nil || got.reserved || got.seqno != want.seqno || got.metric != want.metric || !got.gcAt.Equal(want.until) || got.owner != want.owner {
			t.Fatalf("source %v = %+v, want %+v", index, got, want)
		}
	}
	if selectedPeer != "" {
		if _, recorded := records[selected]; !recorded {
			got := rt.sources[selected]
			if got == nil || !got.reserved || got.owner != selectedPeer {
				t.Fatalf("selected source %v = %+v, want a reservation for %s", selected, got, selectedPeer)
			}
		}
	}
	perKey := make(map[routeKey]int)
	perPeer := make(map[string]int)
	perShare := make(map[originShare]int)
	for index, record := range records {
		perKey[index.route]++
		perPeer[record.owner]++
		perShare[originShare{route: index.route, peer: record.owner}]++
	}
	if selectedPeer != "" {
		if _, recorded := records[selected]; !recorded {
			perKey[selected.route]++
			perPeer[selectedPeer]++
			perShare[originShare{route: selected.route, peer: selectedPeer}]++
		}
	}
	for key, count := range perKey {
		if rt.originsPerKey[key] != count {
			t.Fatalf("origin count for %v = %d, want %d", key, rt.originsPerKey[key], count)
		}
	}
	for peer, count := range perPeer {
		if rt.sourcesByPeer[peer] != count {
			t.Fatalf("peer count for %s = %d, want %d", peer, rt.sourcesByPeer[peer], count)
		}
	}
	for share, count := range perShare {
		if rt.originsBy[share] != count {
			t.Fatalf("origin share %v = %d, want %d", share, rt.originsBy[share], count)
		}
	}
	if len(rt.originsPerKey) != len(perKey) || len(rt.sourcesByPeer) != len(perPeer) || len(rt.originsBy) != len(perShare) {
		t.Fatalf("source charges not released: key=%v peer=%v share=%v", rt.originsPerKey, rt.sourcesByPeer, rt.originsBy)
	}
}

func feasibilityKeys() []routeKey {
	return []routeKey{
		{dest: netip.MustParsePrefix("2001:db8:1::/48")},
		{dest: netip.MustParsePrefix("2001:db8:1::/48"), source: netip.MustParsePrefix("192.0.2.0/24")},
		{dest: netip.MustParsePrefix("2001:db8:2::/48")},
		{dest: netip.MustParsePrefix("2001:db8:2::/48"), source: netip.MustParsePrefix("198.51.100.0/24")},
	}
}

// A source distance is indexed by route key and origin, not by next hop or local cost.
func TestFeasibilityDistanceFollowsGeneratedObservations(t *testing.T) {
	keys := feasibilityKeys()
	origins := [][8]byte{{1}, {2}}
	peers := []string{"a", "b"}
	pbt.Check(t, func(ht *hegel.T) {
		rt := newRouteTable(func(routeKey, routeSelection) {})
		records := make(feasibilityReference)
		at := time.Unix(0, 0)
		for step := range hegel.Draw(ht, pbt.Spanning(1, 48)) {
			key := keys[hegel.Draw(ht, pbt.Spanning(0, len(keys)-1))]
			origin := origins[hegel.Draw(ht, pbt.Spanning(0, 1))]
			peer := peers[hegel.Draw(ht, pbt.Spanning(0, 1))]
			stored := records[sourceKey{route: key, routerID: origin}].seqno
			var seqno uint16
			switch hegel.Draw(ht, pbt.Spanning(0, 7)) {
			case 0:
				seqno = stored
			case 1:
				seqno = stored + 1
			case 2:
				seqno = stored - 1
			case 3:
				seqno = stored + 1<<15
			case 4:
				seqno = 0xffff
			case 5:
				seqno = 0
			default:
				seqno = uint16(hegel.Draw(ht, pbt.Spanning(0, 0xffff)))
			}
			metrics := []uint16{0, 1, MetricInfinity - 1, uint16(hegel.Draw(ht, pbt.Spanning(0, int(MetricInfinity)-1)))}
			adv := advertisement{routerID: origin, seqno: seqno, metric: metrics[hegel.Draw(ht, pbt.Spanning(0, len(metrics)-1))]}
			switch hegel.Draw(ht, pbt.Spanning(0, 4)) {
			case 0: // finite emission
				records.observe(key, adv, peer, at)
				rt.observe(key, adv, peer, at)
			case 1: // retraction emission
				adv.metric = MetricInfinity
				records.observe(key, adv, peer, at)
				rt.observe(key, adv, peer, at)
			case 2: // received advertisement
				if got, want := rt.feasible(key, adv, peer), records.accepts(key, adv, peer); got != want {
					ht.Fatalf("step %d feasible(%v, %v, %s) = %v, want %v", step, key, adv, peer, got, want)
				}
			case 3: // request
				if got, want := rt.requestSeqno(key, adv), records.request(key, adv); got != want {
					ht.Fatalf("step %d request(%v, %v) = %d, want %d", step, key, adv, got, want)
				}
			case 4: // deadline including equality
				at = at.Add(time.Duration(hegel.Draw(ht, pbt.Spanning(0, 18))) * 10 * time.Second)
				records.sweep(at)
				rt.sweepSources(at)
			}
			compareDistances(ht, rt, records, sourceKey{}, "")
			for _, id := range origins {
				query := advertisement{routerID: id, seqno: seqno, metric: adv.metric}
				if got, want := rt.feasible(key, query, peer), records.accepts(key, query, peer); got != want {
					ht.Fatalf("step %d origin %v feasible = %v, want %v", step, id, got, want)
				}
				if got, want := rt.requestSeqno(key, query), records.request(key, query); got != want {
					ht.Fatalf("step %d origin %v request = %d, want %d", step, id, got, want)
				}
			}
		}
	})

	// Sweep every discontinuity of the unsigned sequence order, including the antipode.
	for _, stored := range []uint16{0, 1, 0x7fff, 0x8000, 0xffff} {
		for _, offset := range []uint16{0, 1, 0x7fff, 0x8000, 0x8001, 0xffff} {
			for _, metric := range []uint16{0, 1, MetricInfinity - 1, MetricInfinity} {
				key := keys[0]
				adv := advertisement{routerID: origins[0], seqno: stored, metric: 1}
				rt := newRouteTable(func(routeKey, routeSelection) {})
				records := feasibilityReference{}
				records.observe(key, adv, peers[0], time.Unix(0, 0))
				rt.observe(key, adv, peers[0], time.Unix(0, 0))
				adv.seqno, adv.metric = stored+offset, metric
				if got, want := rt.feasible(key, adv, peers[1]), records.accepts(key, adv, peers[1]); got != want {
					t.Fatalf("stored %d, offset %d, metric %d: feasible = %v, want %v", stored, offset, metric, got, want)
				}
			}
		}
	}

	at := time.Unix(0, 0)
	rt := newRouteTable(func(routeKey, routeSelection) {})
	records := feasibilityReference{}
	adv := advertisement{routerID: origins[0], seqno: 0xffff, metric: 1}
	for _, emission := range []struct {
		adv  advertisement
		peer string
		tick int
	}{
		{adv, peers[0], 0},
		{advertisement{routerID: origins[0], seqno: 0xffff, metric: 100}, peers[1], 1},
		{advertisement{routerID: origins[0], seqno: 0xffff, metric: MetricInfinity}, peers[0], 2},
	} {
		when := at.Add(time.Duration(emission.tick) * 10 * time.Second)
		records.observe(keys[0], emission.adv, emission.peer, when)
		rt.observe(keys[0], emission.adv, emission.peer, when)
		compareDistances(t, rt, records, sourceKey{}, "")
	}
	at = at.Add(sourceGCTime + 10*time.Second)
	records.sweep(at)
	rt.sweepSources(at)
	compareDistances(t, rt, records, sourceKey{}, "")
}

// Filling a peer's real admission budget must not consume a different peer's share.
func TestFeasibilityDistanceChargesDistinctKeysAtCapacity(t *testing.T) {
	rt := newRouteTable(func(routeKey, routeSelection) {})
	records := make(feasibilityReference)
	at := time.Unix(0, 0)
	for i := range maxSourcesPerNeighbor {
		var raw [16]byte
		raw[0], raw[1] = 0x20, 0x01
		raw[2], raw[3] = 0x0d, 0xb8
		binary.BigEndian.PutUint32(raw[4:8], uint32(i))
		key := routeKey{dest: netip.PrefixFrom(netip.AddrFrom16(raw), 128)}
		var origin [8]byte
		binary.BigEndian.PutUint64(origin[:], uint64(i))
		adv := advertisement{routerID: origin, metric: 10}
		records.observe(key, adv, "a", at)
		rt.observe(key, adv, "a", at)
	}
	compareDistances(t, rt, records, sourceKey{}, "")
	key := routeKey{dest: netip.MustParsePrefix("203.0.113.0/24")}
	adv := advertisement{routerID: [8]byte{2}, metric: 10}
	for _, peer := range []string{"a", "b"} {
		if got, want := rt.feasible(key, adv, peer), records.accepts(key, adv, peer); got != want {
			t.Fatalf("full peer, candidate via %s: feasible = %v, want %v", peer, got, want)
		}
	}
	if rt.feasible(key, adv, "a") || !rt.feasible(key, adv, "b") {
		t.Fatal("a full peer was not isolated from another peer")
	}
	records.sweep(at.Add(sourceGCTime))
	rt.sweepSources(at.Add(sourceGCTime))
	compareDistances(t, rt, records, sourceKey{}, "")
	if !rt.feasible(key, adv, "a") {
		t.Fatal("an expired charge still prevents admission")
	}
}
