// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package babel

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/pbt"
)

const (
	modelSpeakers       = 4
	modelHold           = 6 // ten-second ticks
	modelLastTick       = 24
	modelTick           = 10 * time.Second
	modelUpdateInterval = 10 * time.Second
	modelHelloInterval  = 25 * time.Second
)

var modelKey = routeKey{dest: netip.MustParsePrefix("2001:db8:10::/48")}
var modelOrigins = [2][8]byte{{1}, {2}}

type modelRoute struct {
	adv       advertisement
	until     int
	hold      int
	present   bool
	retracted bool
}

type modelRequest struct {
	origin int
	seqno  uint16
}

type modelMessage struct {
	adv  advertisement
	key  routeKey
	from int
	to   int
	sent int
	hold int
}

type modelSpeaker struct {
	local           bool
	seqno           uint16
	localMetric     uint16
	routes          [modelSpeakers]modelRoute
	sources         feasibilityReference
	selected        int // -2 is local, -1 is unreachable
	chosen          advertisement
	retractID       [8]byte
	retractSeqno    uint16
	cost            uint16
	advertisedUntil int
	held            bool
	pending         []modelRequest
	table           *routeTable
	neighbors       [modelSpeakers]*neighborState
}

type feasibilityNetwork struct {
	tick      int
	links     [modelSpeakers][modelSpeakers]bool
	reachable [modelSpeakers][modelSpeakers]bool
	queue     [modelSpeakers][modelSpeakers][]modelMessage
	speakers  [modelSpeakers]modelSpeaker
	trace     []string
	fault     string
}

func modelTime(tick int) time.Time { return time.Unix(100000, 0).Add(time.Duration(tick) * modelTick) }

func newFeasibilityNetwork() *feasibilityNetwork {
	if sourceGCTime != 18*modelTick || deadTimeout(modelUpdateInterval)+modelHelloInterval != modelHold*modelTick {
		panic("feasibility fixture timers disagree with the route and source deadlines")
	}
	m := &feasibilityNetwork{}
	for i := range m.speakers {
		s := &m.speakers[i]
		s.selected = -1
		s.sources = make(feasibilityReference)
		s.table = newRouteTable(func(routeKey, routeSelection) {})
		s.table.updateExpiry = modelHold * modelTick
		for j := range m.speakers {
			if i == j {
				continue
			}
			n := &neighborState{peer: &netstack.Peer{ID: fmt.Sprint(j)}, alive: true,
				lastHelloTime: modelTime(0), helloInterval: time.Hour,
				haveReportedCost: true, reportedCost: reachableLinkCost,
				ihuExpiry: modelTime(modelLastTick + 1)}
			s.neighbors[j] = n
		}
	}
	for _, edge := range [][2]int{{0, 2}, {0, 3}, {1, 2}, {1, 3}, {2, 3}} {
		m.links[edge[0]][edge[1]], m.links[edge[1]][edge[0]] = true, true
		m.reachable[edge[0]][edge[1]], m.reachable[edge[1]][edge[0]] = true, true
	}
	for i := range modelOrigins {
		m.speakers[i].local = true
		m.speakers[i].selected = -2
		m.speakers[i].chosen = advertisement{routerID: modelOrigins[i]}
	}
	return m
}

func (m *feasibilityNetwork) choose(i int) {
	s := &m.speakers[i]
	if s.local {
		s.selected, s.cost = -2, s.localMetric
		s.chosen = advertisement{routerID: modelOrigins[i], seqno: s.seqno, metric: s.localMetric}
		return
	}
	best, cost := -1, int(MetricInfinity)
	incumbentCost := int(MetricInfinity)
	for peer, r := range s.routes {
		if !m.links[i][peer] || !m.reachable[i][peer] || !r.present || r.retracted || m.tick >= r.until ||
			!s.sources.accepts(modelKey, r.adv, fmt.Sprint(peer)) {
			continue
		}
		candidate := int(r.adv.metric) + reachableLinkCost
		if candidate >= int(MetricInfinity) {
			continue
		}
		if peer == s.selected {
			incumbentCost = candidate
		}
		if candidate < cost || candidate == cost && (best < 0 || peer < best) {
			best, cost = peer, candidate
		}
	}
	if s.selected >= 0 && incumbentCost < int(MetricInfinity) && cost >= incumbentCost {
		best, cost = s.selected, incumbentCost
	}
	s.selected = best
	if best >= 0 {
		s.chosen = s.routes[best].adv
		s.cost = uint16(cost)
		index := sourceKey{route: modelKey, routerID: s.chosen.routerID}
		if record, recorded := s.sources[index]; recorded {
			record.owner = fmt.Sprint(best)
			s.sources[index] = record
		}
		s.held = false
		s.retractID, s.retractSeqno = s.chosen.routerID, s.chosen.seqno
	} else {
		s.chosen = advertisement{}
		s.cost = MetricInfinity
		if !m.hasRoutes(i) && m.tick < s.advertisedUntil {
			s.held = true
		}
	}
}

func (m *feasibilityNetwork) hasRoutes(i int) bool {
	for _, route := range m.speakers[i].routes {
		if route.present {
			return true
		}
	}
	return false
}

func (m *feasibilityNetwork) enqueue(msg modelMessage) bool {
	q := &m.queue[msg.from][msg.to]
	if len(*q) == 2 {
		return false
	}
	*q = append(*q, msg)
	return true
}

func (m *feasibilityNetwork) emit(from, to int) bool {
	if !m.links[from][to] || !m.reachable[from][to] {
		return true
	}
	s := &m.speakers[from]
	adv := advertisement{routerID: s.retractID, seqno: s.retractSeqno, metric: MetricInfinity}
	if s.local || s.selected >= 0 {
		adv = s.chosen
		adv.metric = s.cost
	}
	if len(m.queue[from][to]) == 2 {
		return false
	}
	if adv.metric != MetricInfinity {
		owner := ""
		if s.selected >= 0 {
			owner = fmt.Sprint(s.selected)
		}
		s.sources.observe(modelKey, adv, owner, modelTime(m.tick))
		s.table.observe(modelKey, adv, owner, modelTime(m.tick))
		s.table.noteAdvertised(modelKey, modelTime(m.tick))
		s.advertisedUntil = max(s.advertisedUntil, m.tick+modelHold)
		index := sourceKey{route: modelKey, routerID: adv.routerID}
		record := s.sources[index]
		difference := uint16(adv.seqno - record.seqno)
		if difference > 0 && difference < 1<<15 ||
			adv.seqno == record.seqno && record.metric > adv.metric || !record.until.Equal(modelTime(m.tick).Add(sourceGCTime)) {
			m.fault = fmt.Sprintf("emitted distance %v, recorded %+v", adv, record)
		}
	}
	return m.enqueue(modelMessage{adv: adv, key: modelKey, from: from, to: to, sent: m.tick, hold: modelHold})
}

func (m *feasibilityNetwork) deliver(from, to, index int, drop bool) {
	q := m.queue[from][to]
	if len(q) == 0 {
		return
	}
	index %= len(q)
	msg := q[index]
	m.queue[from][to] = append(q[:index:index], q[index+1:]...)
	if drop || !m.links[from][to] || !m.reachable[from][to] || m.tick-msg.sent >= msg.hold {
		return
	}
	if msg.key != modelKey {
		m.fault = fmt.Sprintf("unexpected route key %v", msg.key)
		return
	}
	s := &m.speakers[to]
	r := &s.routes[from]
	if s.local {
		if msg.adv.metric == MetricInfinity {
			*r = modelRoute{}
			s.table.offer(s.neighbors[from], msg.key, msg.adv, modelHold*modelTick, modelTime(m.tick))
			return
		}
		*r = modelRoute{adv: msg.adv, until: m.tick + msg.hold, hold: msg.hold, present: true}
		s.table.offer(s.neighbors[from], msg.key, msg.adv, modelHold*modelTick, modelTime(m.tick))
		return
	}
	if msg.adv.metric != MetricInfinity {
		*r = modelRoute{adv: msg.adv, until: m.tick + msg.hold, hold: msg.hold, present: true}
	} else if r.present {
		if !r.retracted {
			r.until = m.tick + r.hold
		}
		r.adv, r.retracted = msg.adv, true
	}
	s.table.update(s.neighbors[from], msg.key, msg.adv, modelHold*modelTick, modelTime(m.tick))
	m.choose(to)
}

func (m *feasibilityNetwork) withdraw(i int) bool {
	if i >= len(modelOrigins) || !m.speakers[i].local {
		return true
	}
	for peer, linked := range m.links[i] {
		if linked && len(m.queue[i][peer]) == 2 {
			return false
		}
	}
	s := &m.speakers[i]
	s.local = false
	s.table.restore(modelKey, modelTime(m.tick))
	m.choose(i)
	if s.selected < 0 {
		s.table.lose(modelKey, modelTime(m.tick))
		s.held = m.tick < s.advertisedUntil
	}
	for peer, linked := range m.links[i] {
		if linked {
			m.enqueue(modelMessage{adv: advertisement{routerID: modelOrigins[i], seqno: s.seqno, metric: MetricInfinity},
				key: modelKey, from: i, to: peer, sent: m.tick, hold: modelHold})
		}
	}
	return true
}

func (m *feasibilityNetwork) originate(i int) {
	if i >= len(modelOrigins) || m.speakers[i].local {
		return
	}
	s := &m.speakers[i]
	s.local = true
	s.localMetric = reachableLinkCost
	s.table.setAside(modelKey, modelTime(m.tick))
	m.choose(i)
}

func (m *feasibilityNetwork) link(a, b int, up bool) {
	if a == b || m.links[a][b] == up {
		return
	}
	m.links[a][b], m.links[b][a] = up, up
	m.reachable[a][b], m.reachable[b][a] = up, up
	for _, edge := range [][2]int{{a, b}, {b, a}} {
		s := &m.speakers[edge[0]]
		s.neighbors[edge[1]].alive = up
		if !up {
			s.routes[edge[1]] = modelRoute{}
			s.table.expireNeighbor(s.neighbors[edge[1]], modelTime(m.tick))
		} else {
			s.table.recomputeNeighbor(s.neighbors[edge[1]], modelTime(m.tick))
		}
		m.choose(edge[0])
		if !up && s.selected == -1 && m.tick < s.advertisedUntil {
			allUnfeasible := true
			for peer, route := range s.routes {
				if route.present && s.sources.accepts(modelKey, route.adv, fmt.Sprint(peer)) {
					allUnfeasible = false
				}
			}
			if allUnfeasible {
				s.held = true
			}
		}
	}
}

func (m *feasibilityNetwork) setReachable(a, b int, up bool) {
	if !m.links[a][b] || m.reachable[a][b] == up {
		return
	}
	m.reachable[a][b], m.reachable[b][a] = up, up
	for _, edge := range [][2]int{{a, b}, {b, a}} {
		s := &m.speakers[edge[0]]
		s.neighbors[edge[1]].alive = up
		s.table.recomputeNeighbor(s.neighbors[edge[1]], modelTime(m.tick))
		m.choose(edge[0])
	}
}

func (m *feasibilityNetwork) advance(delta int) {
	m.tick = min(modelLastTick, m.tick+delta)
	for a := range m.queue {
		for b, q := range m.queue[a] {
			kept := q[:0]
			for _, msg := range q {
				if m.tick-msg.sent < msg.hold {
					kept = append(kept, msg)
				}
			}
			m.queue[a][b] = kept
		}
	}
	for i := range m.speakers {
		s := &m.speakers[i]
		for peer, r := range s.routes {
			if !r.present || m.tick < r.until {
				continue
			}
			if r.retracted || s.local {
				s.routes[peer] = modelRoute{}
			} else {
				r.adv.metric = MetricInfinity
				r.retracted = true
				r.until = m.tick + r.hold
				s.routes[peer] = r
			}
		}
		if !s.local {
			m.choose(i)
		}
		if m.tick >= s.advertisedUntil {
			s.held = false
		}
		s.sources.sweep(modelTime(m.tick))
		s.table.sweepExpired(modelTime(m.tick))
	}
}
func (m *feasibilityNetwork) request(i, peer int) {
	if i < 2 || !m.speakers[i].routes[peer].present || !m.reachable[i][peer] {
		return
	}
	s := &m.speakers[i]
	adv := s.routes[peer].adv
	if adv.metric == MetricInfinity || s.sources.accepts(modelKey, adv, fmt.Sprint(peer)) {
		return
	}
	origin := -1
	for id, routerID := range modelOrigins {
		if routerID == adv.routerID {
			origin = id
		}
	}
	if origin < 0 || !m.reachable[origin][i] {
		return
	}
	asked := s.sources.request(modelKey, adv)
	if got := s.table.requestSeqno(modelKey, adv); got != asked {
		m.fault = fmt.Sprintf("speaker %d requested seqno %d, want %d", i, got, asked)
	}
	s.pending = append(s.pending, modelRequest{origin: origin, seqno: asked})
}

func (m *feasibilityNetwork) answer(i int) bool {
	s := &m.speakers[i]
	if len(s.pending) == 0 {
		return true
	}
	request := s.pending[0]
	origin := &m.speakers[request.origin]
	if !origin.local || !m.reachable[request.origin][i] {
		return true
	}
	if len(m.queue[request.origin][i]) == 2 {
		return false
	}
	if request.seqno != origin.seqno+1 {
		return true
	}
	s.pending = s.pending[1:]
	origin.seqno++
	m.choose(request.origin)
	return m.emit(request.origin, i)
}

// State is kept in indexed arrays, so the trace and each comparison have a stable speaker and peer order.
func (m *feasibilityNetwork) check(t interface{ Fatalf(string, ...any) }) {
	if m.fault != "" {
		t.Fatalf("%s: %v", m.fault, m.trace)
	}
	for i := range m.speakers {
		s := &m.speakers[i]
		var selected sourceKey
		var selectedPeer string
		if s.selected >= 0 {
			selected = sourceKey{route: modelKey, routerID: s.chosen.routerID}
			selectedPeer = fmt.Sprint(s.selected)
		}
		compareDistances(t, s.table, s.sources, selected, selectedPeer)
		if _, held := s.table.held[modelKey]; held != s.held && !s.local {
			t.Fatalf("speaker %d hold = %v, want %v: %v", i, held, s.held, m.trace)
		}
		if s.local {
			if s.selected != -2 {
				t.Fatalf("speaker %d lost its local terminal: %v", i, m.trace)
			}
			continue
		}
		got := -1
		if entry := s.table.entries[modelKey]; entry != nil {
			for peer, n := range s.neighbors {
				if n != nil && entry.selected.neighbor == n {
					got = peer
				}
				if route := entry.routes[n]; route != nil {
					model := s.routes[peer]
					if !model.present || route.routerID != model.adv.routerID || route.seqno != model.adv.seqno ||
						route.rxMetric != model.adv.metric || !route.expiresAt.Equal(modelTime(model.until)) {
						t.Fatalf("speaker %d route via %d = %+v, want %+v: %v", i, peer, route, model, m.trace)
					}
				}
			}
		}
		if got != s.selected {
			t.Fatalf("speaker %d selects %d, want %d: %v", i, got, s.selected, m.trace)
		}
		if got >= 0 {
			selected := s.table.entries[modelKey].selected
			adv := s.routes[got].adv
			if selected.routerID != adv.routerID || selected.seqno != adv.seqno || selected.cost != s.cost {
				t.Fatalf("speaker %d selection %+v, want origin %v seqno %d cost %d: %v", i, selected, adv.routerID, adv.seqno, s.cost, m.trace)
			}
			if !m.links[i][got] || !m.reachable[i][got] || adv.metric == MetricInfinity ||
				!s.sources.accepts(modelKey, adv, fmt.Sprint(got)) || s.cost <= adv.metric {
				t.Fatalf("speaker %d selected an unreachable, retracted or unfeasible hop %d: %v", i, got, m.trace)
			}
		}
		for origin := range modelOrigins {
			for start := range m.speakers {
				at := start
				seen := [modelSpeakers]bool{}
				for at >= 0 && !seen[at] {
					seen[at] = true
					next := m.speakers[at].selected
					if next < 0 || m.speakers[at].chosen.routerID != modelOrigins[origin] ||
						m.speakers[next].chosen.routerID != modelOrigins[origin] {
						break
					}
					at = next
				}
				if at >= 0 && m.speakers[at].selected >= 0 && seen[at] &&
					m.speakers[at].chosen.routerID == modelOrigins[origin] &&
					m.speakers[m.speakers[at].selected].chosen.routerID == modelOrigins[origin] {
					t.Fatalf("origin %d forwarding cycle at %d: %v", origin, at, m.trace)
				}
			}
		}
	}
}

type feasibilityEvent struct {
	kind  string
	a, b  int
	index int
}

func (m *feasibilityNetwork) step(e feasibilityEvent) bool {
	m.trace = append(m.trace, fmt.Sprintf("tick %d %s(%d,%d,%d)", m.tick, e.kind, e.a, e.b, e.index))
	switch e.kind {
	case "emit":
		return m.emit(e.a, e.b)
	case "withdraw":
		return m.withdraw(e.a)
	case "originate":
		m.originate(e.a)
	case "deliver":
		m.deliver(e.a, e.b, e.index, false)
	case "drop":
		m.deliver(e.a, e.b, e.index, true)
	case "down":
		m.link(e.a, e.b, false)
	case "up":
		m.link(e.a, e.b, true)
	case "unreachable":
		m.setReachable(e.a, e.b, false)
	case "reachable":
		m.setReachable(e.a, e.b, true)
	case "request":
		m.request(e.a, e.b)
	case "answer":
		return m.answer(e.a)
	case "sweep":
		m.advance(e.index)
	case "select":
		s := &m.speakers[e.a]
		if !s.local {
			if entry := s.table.entries[modelKey]; entry != nil {
				s.table.selectRoute(modelKey, entry, modelTime(m.tick))
			}
			m.choose(e.a)
		}
	}
	return true
}

func TestFeasibilitySchedulesPreserveOriginSafety(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		m := newFeasibilityNetwork()
		for _, event := range []feasibilityEvent{
			{"emit", 0, 2, 0}, {"deliver", 0, 2, 0},
			{"emit", 2, 3, 0}, {"deliver", 2, 3, 0},
			{"emit", 3, 2, 0}, {"deliver", 3, 2, 0},
			{"down", 0, 2, 0},
		} {
			ht.Assume(m.step(event))
			m.check(ht)
		}
		withdrawn := false
		for range hegel.Draw(ht, pbt.Spanning(1, 40)) {
			a := hegel.Draw(ht, pbt.Spanning(0, 3))
			b := hegel.Draw(ht, pbt.Spanning(0, 3))
			if a == b {
				b = (b + 1) % modelSpeakers
			}
			kind := []string{"emit", "emit", "deliver", "drop", "down", "up", "unreachable", "reachable",
				"request", "answer", "sweep", "withdraw", "originate", "select"}[hegel.Draw(ht, pbt.Spanning(0, 13))]
			e := feasibilityEvent{kind: kind, a: a, b: b, index: hegel.Draw(ht, pbt.Spanning(0, 2))}
			if kind == "withdraw" {
				e.a %= 2
				withdrawn = true
			}
			if kind == "originate" {
				e.a %= 2
			}
			if kind == "sweep" {
				e.index++
			}
			ht.Assume(m.step(e)) // an overflowing queue is not an admissible schedule
			m.check(ht)
		}
		if !withdrawn {
			ht.Assume(m.step(feasibilityEvent{kind: "withdraw", a: 0}))
			m.check(ht)
		}
	})
}

func TestFeasibilityWithdrawalSchedules(t *testing.T) {
	for _, schedule := range []struct {
		name   string
		events []feasibilityEvent
	}{
		{"first origin then second", []feasibilityEvent{
			{"emit", 0, 2, 0}, {"emit", 1, 3, 0}, {"deliver", 0, 2, 0}, {"deliver", 1, 3, 0},
			{"emit", 2, 3, 0}, {"emit", 3, 2, 0}, {"deliver", 2, 3, 0}, {"deliver", 3, 2, 0},
			{"down", 0, 2, 0}, {"down", 1, 3, 0}, {"withdraw", 0, 0, 0}, {"withdraw", 1, 0, 0},
		}},
		{"second origin then first with delayed reflection", []feasibilityEvent{
			{"emit", 0, 2, 0}, {"emit", 1, 3, 0}, {"deliver", 1, 3, 0}, {"deliver", 0, 2, 0},
			{"emit", 2, 3, 0}, {"emit", 3, 2, 0}, {"down", 0, 2, 0}, {"deliver", 3, 2, 0},
			{"down", 1, 3, 0}, {"deliver", 2, 3, 0}, {"withdraw", 1, 0, 0}, {"withdraw", 0, 0, 0},
		}},
		{"lost answer and replay after source collection", []feasibilityEvent{
			{"emit", 0, 3, 0}, {"deliver", 0, 3, 0},
			{"emit", 3, 2, 0}, {"deliver", 3, 2, 0},
			{"withdraw", 0, 0, 0}, {"originate", 0, 0, 0},
			{"emit", 0, 3, 0}, {"deliver", 0, 3, 1},
			{"request", 3, 0, 0}, {"answer", 3, 0, 0}, {"drop", 0, 3, 1},
			{"sweep", 0, 0, 18}, {"emit", 0, 3, 0}, {"deliver", 0, 3, 0},
			{"emit", 3, 2, 0}, {"deliver", 3, 2, 0},
		}},
	} {
		t.Run(schedule.name, func(t *testing.T) {
			m := newFeasibilityNetwork()
			for index, event := range schedule.events {
				if !m.step(event) {
					t.Fatalf("queue overflow: %v", m.trace)
				}
				if schedule.name == "lost answer and replay after source collection" {
					switch index {
					case 7:
						requests := m.speakers[3].table.takeStarved()
						if len(requests) == 0 || requests[0].routerID != modelOrigins[0] || requests[0].seqno != 1 {
							t.Fatalf("unfeasible incumbent drew no sequence request: %v", m.trace)
						}
					case 8:
						if len(m.speakers[3].pending) != 1 || m.speakers[3].pending[0].seqno != 1 {
							t.Fatalf("unfeasible route drew no modeled request: %v", m.trace)
						}
					case 9:
						if m.speakers[0].seqno != 1 || len(m.queue[0][3]) != 2 {
							t.Fatalf("origin did not queue a raised reply: %v", m.trace)
						}
					case 10:
						if len(m.queue[0][3]) != 1 {
							t.Fatalf("the lost reply remained queued: %v", m.trace)
						}
					case 11:
						if len(m.speakers[3].sources) != 0 {
							t.Fatalf("a lost reply refreshed the source timer: %v", m.trace)
						}
					}
				}
				m.check(t)
			}
		})
	}
}

// Each relay may select a different origin before its peer's old advertisement expires.
func TestFeasibilityCompetingOriginsPermitTransientCombinedCycle(t *testing.T) {
	m := newFeasibilityNetwork()
	for _, event := range []feasibilityEvent{
		{"emit", 0, 2, 0}, {"deliver", 0, 2, 0},
		{"emit", 1, 3, 0}, {"deliver", 1, 3, 0},
		{"emit", 2, 3, 0}, {"emit", 3, 2, 0},
		{"deliver", 2, 3, 0}, {"deliver", 3, 2, 0},
		{"down", 0, 2, 0}, {"down", 1, 3, 0},
	} {
		if !m.step(event) {
			t.Fatalf("queue overflow: %v", m.trace)
		}
		m.check(t)
	}
	if m.speakers[2].selected != 3 || m.speakers[3].selected != 2 ||
		m.speakers[2].chosen.routerID == m.speakers[3].chosen.routerID {
		t.Fatalf("missing permitted cross-origin cycle: %v", m.trace)
	}
	m.step(feasibilityEvent{kind: "sweep", index: modelHold * 2})
	m.check(t)
	if m.speakers[2].selected == 3 && m.speakers[3].selected == 2 {
		t.Fatalf("the finite-lifetime cross-origin cycle survived route expiry: %v", m.trace)
	}
}

func TestFeasibilityExpiredReferencedDistanceAdmitsNextSelection(t *testing.T) {
	m := newFeasibilityNetwork()
	for _, event := range []feasibilityEvent{
		{"emit", 0, 2, 0}, {"emit", 0, 3, 0}, {"deliver", 0, 2, 0}, {"deliver", 0, 3, 0},
		{"emit", 2, 3, 0}, {"emit", 3, 2, 0}, {"deliver", 3, 2, 0},
		{"down", 0, 2, 0},
	} {
		if !m.step(event) {
			t.Fatalf("queue overflow: %v", m.trace)
		}
		m.check(t)
	}
	if m.speakers[2].selected != -1 {
		t.Fatal("a reflected equal-distance route was selected")
	}
	for range 3 {
		for _, event := range []feasibilityEvent{
			{"sweep", 0, 0, 5}, {"emit", 0, 3, 0}, {"deliver", 0, 3, 0},
			{"emit", 3, 2, 0}, {"deliver", 3, 2, 0},
		} {
			if !m.step(event) {
				t.Fatalf("queue overflow: %v", m.trace)
			}
			m.check(t)
		}
	}
	m.step(feasibilityEvent{kind: "sweep", index: 3})
	m.check(t)
	if len(m.speakers[2].sources) != 0 || m.speakers[2].selected != -1 ||
		!m.speakers[2].routes[3].present {
		t.Fatalf("source collection failed with a referenced candidate: %v", m.trace)
	}
	m.step(feasibilityEvent{kind: "select", a: 2})
	m.check(t)
	if m.speakers[2].selected != 3 {
		t.Fatalf("a candidate was not reconsidered after source collection: %v", m.trace)
	}
}

func TestFeasibilityDelayedFiniteUpdateExpiresFromReceipt(t *testing.T) {
	m := newFeasibilityNetwork()
	for _, event := range []feasibilityEvent{
		{"emit", 0, 2, 0}, {"deliver", 0, 2, 0},
		{"emit", 0, 2, 0}, {"withdraw", 0, 0, 0}, {"deliver", 0, 2, 1},
		{"deliver", 0, 2, 0}, {"sweep", 0, 0, modelHold},
	} {
		if !m.step(event) {
			t.Fatalf("queue overflow: %v", m.trace)
		}
		m.check(t)
	}
	if m.speakers[2].selected != -1 {
		t.Fatalf("a stale finite selection survived its own expiry: %v", m.trace)
	}
}

// Repeated delivered updates and enabled timers settle the reachable origin.
func TestFeasibilityFairDeliverySettlesAfterWithdrawal(t *testing.T) {
	m := newFeasibilityNetwork()
	if !m.step(feasibilityEvent{kind: "withdraw", a: 0}) {
		t.Fatal("initial withdrawal overflowed a queue")
	}
	for _, peer := range []int{2, 3} {
		m.step(feasibilityEvent{kind: "drop", a: 0, b: peer})
	}
	for m.tick < modelLastTick {
		m.step(feasibilityEvent{kind: "sweep", index: 3})
		for _, event := range []feasibilityEvent{
			{"emit", 1, 2, 0}, {"emit", 1, 3, 0},
			{"deliver", 1, 2, 0}, {"deliver", 1, 3, 0},
			{"emit", 2, 0, 0}, {"emit", 3, 0, 0},
			{"deliver", 2, 0, 0}, {"deliver", 3, 0, 0},
			{"emit", 2, 3, 0}, {"emit", 3, 2, 0},
			{"deliver", 2, 3, 0}, {"deliver", 3, 2, 0},
		} {
			if !m.step(event) {
				t.Fatalf("fair delivery overflowed a queue: %v", m.trace)
			}
			m.check(t)
		}
	}
	for i := range m.speakers {
		if i == 1 {
			continue
		}
		s := m.speakers[i]
		if s.selected < 0 || s.chosen.routerID != modelOrigins[1] {
			t.Fatalf("speaker %d did not adopt reachable origin 1 after fair delivery: %v", i, m.trace)
		}
	}
}

func TestFeasibilityUnreachableNeighborRetainsRouteUntilExpiryAndRecovery(t *testing.T) {
	m := newFeasibilityNetwork()
	step := func(e feasibilityEvent) {
		t.Helper()
		if !m.step(e) {
			t.Fatalf("queue overflow: %v", m.trace)
		}
		m.check(t)
	}
	relay := &m.speakers[2]
	direct := relay.neighbors[0]
	step(feasibilityEvent{kind: "emit", a: 0, b: 2})
	step(feasibilityEvent{kind: "deliver", a: 0, b: 2})
	step(feasibilityEvent{kind: "emit", a: 1, b: 3})
	step(feasibilityEvent{kind: "deliver", a: 1, b: 3})
	step(feasibilityEvent{kind: "emit", a: 3, b: 2})
	step(feasibilityEvent{kind: "unreachable", a: 0, b: 2})
	if !m.links[2][0] || m.reachable[2][0] || relay.selected != -1 ||
		!relay.routes[0].present || relay.routes[0].retracted ||
		relay.table.route(direct, modelKey) == nil ||
		direct.linkCost(modelTime(m.tick), relay.table.cost) != MetricInfinity {
		t.Fatalf("unreachable neighbor lost its finite candidate or stayed selected: %v", m.trace)
	}
	step(feasibilityEvent{kind: "sweep", index: 2})
	step(feasibilityEvent{kind: "deliver", a: 3, b: 2})
	if relay.selected != 3 || relay.chosen.routerID != modelOrigins[1] {
		t.Fatalf("queued competing origin was not selected during outage: %v", m.trace)
	}
	step(feasibilityEvent{kind: "sweep", index: 1})
	step(feasibilityEvent{kind: "reachable", a: 0, b: 2})
	if relay.selected != 0 || relay.routes[0].until != modelHold {
		t.Fatalf("restored link did not reuse its unexpired candidate: %v", m.trace)
	}
	step(feasibilityEvent{kind: "unreachable", a: 0, b: 2})
	step(feasibilityEvent{kind: "sweep", index: modelHold - m.tick})
	if m.tick != modelHold || relay.selected != 3 || !relay.routes[0].retracted ||
		relay.table.route(direct, modelKey) == nil ||
		relay.table.route(direct, modelKey).rxMetric != MetricInfinity {
		t.Fatalf("stored route did not expire at its original deadline: %v", m.trace)
	}
	step(feasibilityEvent{kind: "reachable", a: 0, b: 2})
	if relay.selected == 0 {
		t.Fatalf("restored link selected an expired route: %v", m.trace)
	}
	step(feasibilityEvent{kind: "emit", a: 0, b: 2})
	step(feasibilityEvent{kind: "deliver", a: 0, b: 2})
	if relay.selected != 0 || relay.routes[0].until != m.tick+modelHold {
		t.Fatalf("fresh finite update did not restore the expired path: %v", m.trace)
	}
	step(feasibilityEvent{kind: "sweep", index: modelHold})
	if relay.selected != -1 || !relay.routes[0].retracted {
		t.Fatalf("recovered path survived its new receipt-based deadline: %v", m.trace)
	}
	step(feasibilityEvent{kind: "sweep", index: modelHold})
	if relay.table.route(direct, modelKey) != nil || relay.routes[0].present {
		t.Fatalf("expired retraction remained stored: %v", m.trace)
	}
}
