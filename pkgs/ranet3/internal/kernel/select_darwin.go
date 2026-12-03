// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin && !ios

package kernel

import (
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/schema"
)

// Selection answers which interface an underlay datagram names: the one
// the host's own routes send it by with ranet3's interface left out, which is
// where a lookup carrying linux's underlay mark ends. It reads one dump of the
// routing table into a snapshot, and reads it again once the wakes of its
// reader of the shared watcher settle.
type Selection struct {
	host Host
	mesh int
	// watcher reports every routing change but those on ranet3's own interface and this process's refused writes, and each link's flags or addresses moving
	// a route this process writes on another interface is a route of the host the selection reads
	watcher Watcher
	// mu serializes the reads and guards overlay, the keys of the overlay in force, at which a route in the rejects' shape is ranet3's own hold
	mu      sync.Mutex
	overlay []netip.Prefix
	// current is replaced whole by follow and loaded by every answer without a lock
	current atomic.Pointer[selectionSnapshot]
	// changed carries each generation whose candidate routes changed to the one reconciler that reads it, coalesced
	changed   chan struct{}
	retry     chan struct{}
	done      chan struct{}
	stopped   chan struct{}
	closeOnce sync.Once
}

// selectionSnapshot is published whole so every reader sees one route set and its failure count
type selectionSnapshot struct {
	generation uint64
	routes     []hostRoute
	failed     uint8
}

// OpenSelection reads the host's routing table with mesh, ranet3's own interface, left out, and follows it until Close
// watcher is a Reader of the SharedWatcher of every interface but mesh, taken before the first dump so a change between the two is read
// again, and the selection takes it over and closes it when it closes or fails to open
// mesh is empty on a node without one, which leaves no interface out
// host is the machine it reads, nil for the one this process runs on
// a table it cannot read refuses the start, since a host that cannot read its table cannot run its reconciler either
func OpenSelection(host Host, mesh string, watcher Watcher) (*Selection, error) {
	host = hostOr(host)
	index, err := meshIndex(host, mesh)
	if err != nil {
		_ = watcher.Close()
		return nil, err
	}
	s := &Selection{host: host, mesh: index, watcher: watcher, changed: make(chan struct{}, 1), retry: make(chan struct{}, 1), done: make(chan struct{}), stopped: make(chan struct{})}
	if err := s.read(); err != nil {
		_ = watcher.Close()
		return nil, err
	}
	go s.follow()
	return s, nil
}

// Interface is the index of the interface a datagram to addr names, zero where no route holds it,
// and the generation of the snapshot that answer comes from
func (s *Selection) Interface(addr netip.Addr) (int, uint64) {
	snapshot := s.current.Load()
	if snapshot.failed >= selectionFailureLimit {
		return 0, snapshot.generation
	}
	r, ok := selectRoute(snapshot.routes, s.mesh, addr, s.zoneIndex(addr.Zone()))
	if !ok {
		return 0, snapshot.generation
	}
	return r.index, snapshot.generation
}

// Generation names the snapshot the answers come from, and moves on at every read of the table after a wake of the watcher or a new overlay
func (s *Selection) Generation() uint64 { return s.current.Load().generation }

// Changed signals a different route set or a transition into or out of unknown, coalesced
func (s *Selection) Changed() <-chan struct{} { return s.changed }

func (s *Selection) table() hostTable {
	snapshot := s.current.Load()
	if snapshot.failed != 0 {
		return hostTable{mesh: s.mesh, unknown: true}
	}
	return hostTable{routes: snapshot.routes, mesh: s.mesh}
}

// holdOverlay hands the selection the overlay in force and reads the table again under it
func (s *Selection) holdOverlay(overlay []schema.Prefix) {
	s.mu.Lock()
	s.overlay = overlayKeys(overlay)
	s.mu.Unlock()
	if err := s.read(); err != nil {
		slog.Warn("kernel keeps the underlay's last selection, since it could not read the routing table", "err", err)
		select {
		case s.retry <- struct{}{}:
		default:
		}
	}
}

// Route is the route Interface answers addr from and the name of its interface, or the index where the host names none
// a link-local destination's zone answers with its interface and no route, and false is no route at all
func (s *Selection) Route(addr netip.Addr) (netip.Prefix, string, bool) {
	if s.current.Load().failed >= selectionFailureLimit {
		return netip.Prefix{}, "", false
	}
	r, ok := selectRoute(s.current.Load().routes, s.mesh, addr, s.zoneIndex(addr.Zone()))
	if !ok {
		return netip.Prefix{}, "", false
	}
	name, err := s.host.InterfaceName(r.index)
	if err != nil {
		name = strconv.Itoa(r.index)
	}
	return r.destination, name, true
}

// zoneIndex is the interface a zone names, by index or by name, zero for none or one the host does not have
func (s *Selection) zoneIndex(zone string) int {
	if zone == "" {
		return 0
	}
	if index, err := strconv.Atoi(zone); err == nil {
		return index
	}
	index, err := s.host.InterfaceIndex(zone)
	if err != nil {
		return 0
	}
	return index
}

// read keeps candidate routes for dynamic selection through two failures, but
// marks them unconfirmed for capture as soon as the first read fails.
func (s *Selection) read() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	routes, err := s.dump()
	last := s.current.Load()
	if last == nil {
		if err != nil {
			return err
		}
		s.current.Store(&selectionSnapshot{generation: 1, routes: routes})
		return nil
	}
	var failed uint8
	if err != nil {
		failed = last.failed
		if failed < selectionFailureLimit {
			failed++
		}
		if failed < selectionFailureLimit {
			routes = last.routes
		}
	}
	s.current.Store(&selectionSnapshot{generation: last.generation + 1, routes: routes, failed: failed})
	if failed == selectionFailureLimit && last.failed != selectionFailureLimit {
		slog.Warn("kernel still cannot confirm the underlay's routes, refusing dynamic selection", "err", err)
	}
	if !slices.Equal(last.routes, routes) || (last.failed == 0) != (failed == 0) {
		select {
		case s.changed <- struct{}{}:
		default:
		}
	}
	return err
}

// dump is the candidate routes of one dump of the table under the overlay in force, read with mu held
func (s *Selection) dump() ([]hostRoute, error) {
	rib, err := s.host.Dump()
	if err != nil {
		return nil, fmt.Errorf("kernel: dump the routing table for the underlay: %w", err)
	}
	routes, err := hostRoutes(rib, s.overlay)
	if err != nil {
		return nil, fmt.Errorf("kernel: parse the routing table for the underlay: %w", err)
	}
	return slices.DeleteFunc(routes, func(r hostRoute) bool { return !r.candidate(s.mesh) }), nil
}

// follow reads after a settled wake and retries failed observations without
// needing another route event. A successful read ends the retry cadence.
func (s *Selection) follow() {
	defer close(s.stopped)
	failing := false
	for s.settled(failing) {
		err := s.read()
		switch {
		case err != nil && !failing:
			slog.Warn("kernel keeps the underlay's last selection, since it could not read the routing table", "err", err)
		case err == nil && failing:
			slog.Info("kernel reads the routing table for the underlay's selection again")
		}
		failing = err != nil
	}
}

// settled waits for a route event or, after a failed read, a retry deadline.
func (s *Selection) settled(failing bool) bool {
	changed := s.watcher.Changed()
	var retry <-chan time.Time
	if failing {
		timer := time.NewTimer(selectionRetry)
		defer timer.Stop()
		retry = timer.C
	}
	select {
	case <-s.done:
		return false
	case <-s.retry:
		return true
	case <-retry:
		return true
	case <-changed:
		return settle(changed, s.done, selectionSettle)
	}
}

// Close stops following the table and closes its reader of the watcher
func (s *Selection) Close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.done)
		<-s.stopped
		err = s.watcher.Close()
	})
	return err
}

// hostRoutes decodes every route of a dump that is up and names an address,
// overlay the keys of the overlay in force
func hostRoutes(rib []byte, overlay []netip.Prefix) ([]hostRoute, error) {
	messages, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return nil, err
	}
	var out []hostRoute
	for _, message := range messages {
		rm, ok := message.(*route.RouteMessage)
		if !ok || rm.Type != unix.RTM_GET || rm.Flags&unix.RTF_UP == 0 {
			continue
		}
		destination, ok := dumpedPrefix(rm)
		if !ok {
			continue
		}
		out = append(out, hostRoute{
			destination: destination,
			index:       rm.Index,
			scoped:      rm.Flags&unix.RTF_IFSCOPE != 0,
			cloned:      rm.Flags&unix.RTF_WASCLONED != 0,
			multicast:   rm.Flags&unix.RTF_MULTICAST != 0,
			broadcast:   rm.Flags&unix.RTF_BROADCAST != 0,
			own:         loopFlagged(rm, destination) && (slices.Contains(rejectKeys, destination) || slices.Contains(overlay, destination)),
		})
	}
	return out, nil
}

// dumpedPrefix is the destination one dumped route names, masked the way a
// Route key is.
func dumpedPrefix(rm *route.RouteMessage) (netip.Prefix, bool) {
	if len(rm.Addrs) <= unix.RTAX_NETMASK {
		return netip.Prefix{}, false
	}
	destination, ok := addressFromRouteAddr(rm.Addrs[unix.RTAX_DST])
	if !ok {
		return netip.Prefix{}, false
	}
	bits := destination.BitLen()
	if rm.Flags&unix.RTF_HOST == 0 {
		mask, ok := addressFromRouteAddr(rm.Addrs[unix.RTAX_NETMASK])
		if !ok || mask.BitLen() != destination.BitLen() {
			return netip.Prefix{}, false
		}
		if bits, ok = maskBits(mask); !ok {
			return netip.Prefix{}, false
		}
	}
	return canonicalPrefix(netip.PrefixFrom(destination, bits))
}
