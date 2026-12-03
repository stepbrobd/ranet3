// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin && !ios

package kernel

import (
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/transport"
)

var _ transport.Selection = (*Selection)(nil)

const (
	// selectionWait bounds the wait for a selection to follow a change, many settles long
	selectionWait = 5 * time.Second
	// selectionPoll is how often the wait looks
	selectionPoll = 10 * time.Millisecond
	// selectionMeshName is the name the recorded host gives ranet3's interface
	selectionMeshName = "mesh0"
	// selectionUplink and selectionOther are interfaces of the recorded host other than ranet3's
	selectionUplink = 2
	selectionOther  = 3
	// selectionOtherName is the name the recorded host gives selectionOther
	selectionOtherName = "en1"
)

// selectionHost is a host whose routing table a test sets, and whose watcher wakes when the test says
type selectionHost struct {
	runningKernel
	t       *testing.T
	mu      sync.Mutex
	entries []dumpEntry
	failing error
	changed chan struct{}
}

func newSelectionHost(t *testing.T, entries ...dumpEntry) *selectionHost {
	return &selectionHost{t: t, entries: entries, changed: make(chan struct{}, 1)}
}

func (h *selectionHost) InterfaceIndex(name string) (int, error) {
	if index, ok := map[string]int{selectionMeshName: selectMesh, selectionOtherName: selectionOther}[name]; ok {
		return index, nil
	}
	return 0, errors.New("no such interface")
}

// InterfaceName names the uplink alone
func (h *selectionHost) InterfaceName(index int) (string, error) {
	if index == selectionUplink {
		return "en0", nil
	}
	return "", errors.New("no such interface")
}

func (h *selectionHost) Dump() ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.failing != nil {
		return nil, h.failing
	}
	return dumpRIB(h.t, h.entries...), nil
}

func (h *selectionHost) Watch(int, int) (Watcher, error) { return h, nil }
func (h *selectionHost) Changed() <-chan struct{}        { return h.changed }
func (h *selectionHost) Close() error                    { return nil }

// set replaces the table, or makes its dump fail with failing, and wakes the watcher
func (h *selectionHost) set(failing error, entries ...dumpEntry) {
	h.mu.Lock()
	h.entries, h.failing = entries, failing
	h.mu.Unlock()
	select {
	case h.changed <- struct{}{}:
	default:
	}
}

// selectionEntry is one dumped route out of index with flags beside RTF_UP
func selectionEntry(index, flags int, destination string) dumpEntry {
	return dumpEntry{index: index, flags: unix.RTF_UP | flags, dst: prefix(destination), gateway: &route.LinkAddr{Index: index}}
}

// openTestSelection opens a selection as the client does, over a reader of the host's shared watcher
func openTestSelection(t *testing.T, host Host, mesh string) *Selection {
	t.Helper()
	shared, err := ShareWatcher(host, mesh)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = shared.Close() })
	selection, err := OpenSelection(host, mesh, shared.Reader())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = selection.Close() })
	return selection
}

// waitSelection polls until ok holds or selectionWait passed, and reports whether it held
func waitSelection(ok func() bool) bool {
	for deadline := time.Now().Add(selectionWait); !ok(); time.Sleep(selectionPoll) {
		if time.Now().After(deadline) {
			return false
		}
	}
	return true
}

// a dump decodes to the routes the selection reads, and an answer takes the
// longest route a socket scoped to no interface reaches outside ranet3's
// interface, or a link-local zone's interface, named by index or by name
// the multicast, broadcast and down entries sit on an interface the default does not leave by
func TestDarwinSelectionReadsTheDump(t *testing.T) {
	host := newSelectionHost(t,
		dumpEntry{index: selectionUplink, flags: unix.RTF_UP | unix.RTF_GATEWAY, dst: prefix("0.0.0.0/0"), gateway: routeAddr(netip.MustParseAddr("198.51.100.1"))},
		selectionEntry(selectionOther, 0, "203.0.113.0/24"),
		selectionEntry(selectMesh, 0, "203.0.113.0/25"),
		selectionEntry(selectionUplink, unix.RTF_IFSCOPE, "203.0.113.64/26"),
		selectionEntry(selectionUplink, unix.RTF_WASCLONED, "203.0.113.70/32"),
		selectionEntry(selectionOther, unix.RTF_MULTICAST, "224.0.0.0/4"),
		selectionEntry(selectionOther, unix.RTF_BROADCAST, "192.0.2.255/32"),
		dumpEntry{index: selectionOther, dst: prefix("198.51.100.0/24"), gateway: &route.LinkAddr{Index: selectionOther}},
		selectionEntry(selectionOther, unix.RTF_REJECT, "2001:db8:100::/48"),
	)
	selection := openTestSelection(t, host, selectionMeshName)
	for _, test := range []struct {
		address string
		want    int
	}{
		{"203.0.113.70", selectionOther},
		{"192.0.2.1", selectionUplink},
		{"224.0.0.9", selectionUplink},
		{"192.0.2.255", selectionUplink},
		{"198.51.100.9", selectionUplink},
		{"2001:db8:100::9", selectionOther},
		{"2001:db8:200::9", 0},
		{"fe80::9%3", selectionOther},
		{"fe80::9%" + selectionOtherName, selectionOther},
		{"fe80::9%1", 0},
		{"fe80::9%" + selectionMeshName, 0},
	} {
		if got, generation := selection.Interface(netip.MustParseAddr(test.address)); got != test.want || generation != 1 {
			t.Errorf("%s selects interface %d at generation %d, want %d at 1", test.address, got, generation, test.want)
		}
	}
}

// signaled reports whether selection signaled a generation since the last read of its signal, and takes the signal
func signaled(selection *Selection) bool {
	select {
	case <-selection.Changed():
		return true
	default:
		return false
	}
}

// A watcher change publishes a generation after settling. A failed read keeps
// the last dynamic answer but wakes capture repair, and recovery signals again.
func TestDarwinSelectionFollowsTheWatcher(t *testing.T) {
	target := netip.MustParseAddr("203.0.113.9")
	moved := selectionEntry(selectionOther, 0, "203.0.113.0/24")
	host := newSelectionHost(t, selectionEntry(selectionUplink, 0, "203.0.113.0/24"))
	selection := openTestSelection(t, host, selectionMeshName)
	answers := func(index int, generation uint64) bool {
		got, at := selection.Interface(target)
		return got == index && at == generation
	}
	if signaled(selection) {
		t.Error("the first generation signaled a change")
	}
	host.set(nil, moved)
	if !waitSelection(func() bool { return answers(selectionOther, 2) }) {
		t.Fatalf("the route moved to interface %d, and %s does not select it at generation 2", selectionOther, target)
	}
	if !waitSelection(func() bool { return signaled(selection) }) {
		t.Error("generation 2 was published and signaled no change")
	}
	for i, step := range []struct {
		name    string
		failing error
		entries []dumpEntry
	}{
		{"a route on ranet3's interface", nil, []dumpEntry{moved, selectionEntry(selectMesh, 0, "203.0.113.0/25")}},
		{"a dump that fails", errors.New("the dump failed"), nil},
	} {
		host.set(step.failing, step.entries...)
		want := uint64(3 + i)
		if !waitSelection(func() bool { return answers(selectionOther, want) }) {
			got, generation := selection.Interface(target)
			t.Errorf("after %s, %s selects %d at generation %d, want %d at %d", step.name, target, got, generation, selectionOther, want)
		}
		if step.failing != nil {
			if !waitSelection(func() bool { return signaled(selection) }) {
				t.Error("the failed read did not wake the reconciler")
			}
		} else if signaled(selection) {
			t.Errorf("after %s the selection signaled a change", step.name)
		}
	}
	host.set(nil, selectionEntry(selectionUplink, 0, "203.0.113.0/24"))
	if !waitSelection(func() bool {
		index, generation := selection.Interface(target)
		return index == selectionUplink && generation > 4
	}) {
		t.Errorf("the dump works again with the route back on interface %d, and %s does not select it after the failed generation", selectionUplink, target)
	}
	if !waitSelection(func() bool { return signaled(selection) }) {
		t.Error("the recovered route was published and signaled no change")
	}
}

// A transient failed final read cannot leave a previous interface selected
// indefinitely when the routing table recovers without another event.
func TestDarwinSelectionRetriesAfterFinalFailedRead(t *testing.T) {
	target := netip.MustParseAddr("203.0.113.9")
	moved := selectionEntry(selectionOther, 0, "203.0.113.0/24")
	host := newSelectionHost(t, selectionEntry(selectionUplink, 0, "203.0.113.0/24"))
	selection := openTestSelection(t, host, selectionMeshName)
	host.set(errors.New("the dump failed"), moved)
	if !waitSelection(func() bool { return selection.Generation() >= 2 }) {
		t.Fatal("the failed read did not publish its generation")
	}
	if index, _ := selection.Interface(target); index != selectionUplink {
		t.Fatalf("the failed read selected interface %d, want the last known %d", index, selectionUplink)
	}
	if !waitSelection(func() bool { return signaled(selection) }) {
		t.Error("the failed read did not wake the reconciler")
	}
	host.mu.Lock()
	host.failing = nil
	host.entries = []dumpEntry{moved}
	host.mu.Unlock()
	if !waitSelection(func() bool {
		index, _ := selection.Interface(target)
		return index == selectionOther
	}) {
		t.Fatal("the selection stayed stale after the table recovered without an event")
	}
	if !signaled(selection) {
		t.Error("the recovered route did not signal a changed selection")
	}
}

// A failed overlay read also needs a retry when no watcher event follows.
func TestDarwinSelectionRetriesFailedOverlayRead(t *testing.T) {
	target := netip.MustParseAddr("203.0.113.9")
	host := newSelectionHost(t, selectionEntry(selectionUplink, 0, "203.0.113.0/24"))
	selection := openTestSelection(t, host, selectionMeshName)
	host.mu.Lock()
	host.failing = errors.New("the dump failed")
	host.mu.Unlock()
	selection.holdOverlay(nil)
	host.mu.Lock()
	host.failing = nil
	host.entries = []dumpEntry{selectionEntry(selectionOther, 0, "203.0.113.0/24")}
	host.mu.Unlock()
	if !waitSelection(func() bool {
		index, _ := selection.Interface(target)
		return index == selectionOther
	}) {
		t.Fatal("the failed overlay read was never retried after recovery")
	}
}

func TestDarwinSelectionWithdrawsUnconfirmedCapture(t *testing.T) {
	target := netip.MustParseAddr("198.51.100.145")
	covering := selectionEntry(selectionOther, 0, "198.51.100.0/24")
	host := newSelectionHost(t, selectionEntry(selectionUplink, 0, "0.0.0.0/0"))
	selection := &Selection{host: host, mesh: selectMesh, changed: make(chan struct{}, 1)}
	if err := selection.read(); err != nil {
		t.Fatal(err)
	}
	plat, sock := testPlatform(t, Table{}, Runtime{})
	mesh := Route{Destination: prefix("198.51.100.128/25")}
	plat.cover(nil, nil, nil, selection.table())
	if plat.scopeRoute(mesh) {
		t.Fatal("the mesh route started scoped without a covering host route")
	}
	if err := plat.AddRoute(mesh); err != nil {
		t.Fatal(err)
	}

	host.set(errors.New("the routing table is unreadable"), selectionEntry(selectionUplink, 0, "0.0.0.0/0"), covering)
	if err := selection.read(); err == nil {
		t.Fatal("the first unreadable table returned success")
	}
	plat.cover(nil, nil, nil, selection.table())
	if !plat.scopeRoute(mesh) {
		t.Fatal("the mesh route remained unscoped after the first failed read")
	}
	hold := Route{Destination: mesh.Destination, Unreachable: true}
	plat.holds[hold.Destination] = true
	if plat.scopeRoute(hold) {
		t.Error("the separate loopback hold became scoped after a failed read")
	}
	if index, _ := selection.Interface(target); index != selectionUplink {
		t.Errorf("dynamic selection refused after one failure: interface %d", index)
	}
	if !signaled(selection) {
		t.Fatal("the first failed read did not wake the reconciler")
	}
	add, del := diffRoutes([]Route{mesh}, []Route{mesh}, plat.scopes)
	if len(add) != 1 || len(del) != 1 || del[0].Scoped {
		t.Fatalf("the old unscoped mesh route was not replaced: add %v, delete %v", add, del)
	}
	if err := plat.DelRoute(del[0]); err != nil {
		t.Fatal(err)
	}
	if err := plat.AddRoute(add[0]); err != nil {
		t.Fatal(err)
	}
	messages := sock.messages(t)
	if len(messages) != 3 || messages[1].Type != unix.RTM_DELETE ||
		messages[1].Flags&unix.RTF_IFSCOPE != 0 || messages[2].Type != unix.RTM_ADD ||
		messages[2].Flags&unix.RTF_IFSCOPE == 0 {
		t.Fatalf("the old unscoped route was not replaced by a scoped one: %v", messages)
	}

	for range selectionFailureLimit - 1 {
		if err := selection.read(); err == nil {
			t.Fatal("the unreadable table returned success")
		}
	}
	if index, _ := selection.Interface(target); index != 0 {
		t.Errorf("the unconfirmed underlay selected interface %d after the failure bound", index)
	}
	if _, _, ok := selection.Route(target); ok {
		t.Error("the unconfirmed underlay reported a route after the failure bound")
	}
	if !signaled(selection) {
		t.Error("exhausted reads did not wake the reconciler")
	}

	host.set(nil, selectionEntry(selectionUplink, 0, "0.0.0.0/0"), covering)
	if err := selection.read(); err != nil {
		t.Fatal(err)
	}
	route, _, ok := selection.Route(target)
	if !ok || route != covering.dst {
		t.Errorf("recovery selected %v, %v, want the covering route", route, ok)
	}
	plat.cover(nil, nil, nil, selection.table())
	if !plat.scopeRoute(mesh) {
		t.Error("the recovered covering host route no longer scopes the mesh route")
	}
	if !signaled(selection) {
		t.Error("the recovered route did not wake the reconciler")
	}
}

// Route answers the route Interface takes and its interface's name, the index
// where the host names none, the zone's interface with no route for a
// link-local destination, and false where no route holds the destination
func TestDarwinSelectionRouteIsTheRouteItSelects(t *testing.T) {
	host := newSelectionHost(t,
		dumpEntry{index: selectionUplink, flags: unix.RTF_UP | unix.RTF_GATEWAY, dst: prefix("0.0.0.0/0"), gateway: routeAddr(netip.MustParseAddr("198.51.100.1"))},
		selectionEntry(selectionOther, 0, "203.0.113.0/24"),
		selectionEntry(selectMesh, 0, "203.0.113.0/25"),
	)
	selection := openTestSelection(t, host, selectionMeshName)
	for _, test := range []struct {
		address string
		prefix  netip.Prefix
		device  string
		ok      bool
	}{
		{"192.0.2.1", prefix("0.0.0.0/0"), "en0", true},
		{"203.0.113.9", prefix("203.0.113.0/24"), "3", true},
		{"fe80::9%2", netip.Prefix{}, "en0", true},
		{"2001:db8::9", netip.Prefix{}, "", false},
	} {
		got, device, ok := selection.Route(netip.MustParseAddr(test.address))
		if got != test.prefix || device != test.device || ok != test.ok {
			t.Errorf("%s takes %s by %q, %v, want %s by %q, %v", test.address, got, device, ok, test.prefix, test.device, test.ok)
		}
	}
}

// a selection for a node without an interface of its own opens without looking
// one up, and leaves no interface out
func TestDarwinSelectionWithoutAMeshLeavesNoInterfaceOut(t *testing.T) {
	host := newSelectionHost(t, selectionEntry(selectMesh, 0, "203.0.113.0/24"))
	selection := openTestSelection(t, host, "")
	if got, _ := selection.Interface(netip.MustParseAddr("203.0.113.9")); got != selectMesh {
		t.Errorf("203.0.113.9 selects interface %d, want %d, the one its route leaves by", got, selectMesh)
	}
}

// a table that cannot be read refuses the start, and the reader the selection took is detached
func TestDarwinSelectionRefusesAnUnreadableTable(t *testing.T) {
	host := newSelectionHost(t)
	host.failing = errors.New("the dump failed")
	shared, err := ShareWatcher(host, selectionMeshName)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = shared.Close() }()
	if selection, err := OpenSelection(host, selectionMeshName, shared.Reader()); err == nil {
		_ = selection.Close()
		t.Fatal("a selection opened over a table it could not read")
	}
	shared.mu.Lock()
	defer shared.mu.Unlock()
	if len(shared.readers) != 0 {
		t.Errorf("the refused selection left %d readers of the watcher attached", len(shared.readers))
	}
}

// selectTUN is one test utun with an address of each family, standing in for an uplink or for ranet3's interface
type selectTUN struct {
	name  string
	index int
	plat  *routePlatform
}

func newSelectTUN(t *testing.T, v4, v6 string) *selectTUN {
	t.Helper()
	name, _ := createUTUNWithFD(t)
	setInterfaceUp(t, name)
	tun := &selectTUN{name: name, index: interfaceIndex(t, name), plat: testTUNPlatform(t, name)}
	for _, assigned := range []string{v4, v6} {
		if err := tun.plat.AddAddr(prefix(assigned)); err != nil {
			t.Fatalf("assign %s to %s: %v", assigned, name, err)
		}
	}
	return tun
}

// add installs destination out of tun, scoped to it or not, and returns its withdrawal, which a cleanup runs too
func (tun *selectTUN) add(t *testing.T, destination string, scoped bool) func() {
	t.Helper()
	target := prefix(destination)
	r := Route{Destination: target}
	if target.Addr().Is6() {
		r.Metric = defaultIPv6Metric
	}
	add, del := func() error { return tun.plat.AddRoute(r) }, func() error { return tun.plat.DelRoute(r) }
	if scoped {
		add, del = func() error { return tun.plat.addScopedRoute(target) }, func() error { return tun.plat.delScopedRoute(target) }
	}
	if err := add(); err != nil {
		t.Fatalf("install %s out of %s, scoped %v: %v", target, tun.name, scoped, err)
	}
	withdrawn := false
	withdraw := func() {
		if withdrawn {
			return
		}
		withdrawn = true
		if err := del(); err != nil && !gone(err) {
			t.Errorf("withdraw %s out of %s, scoped %v: %v", target, tun.name, scoped, err)
		}
	}
	t.Cleanup(withdraw)
	return withdraw
}

// On three test utuns, A and B standing in for uplinks and M for ranet3's
// interface, with routes unscoped and scoped on A and B and routes on M longer
// than A's: the selection with M's routes in names the interface RTM_GET
// names unscoped once M's routes are out, and RTM_GET scoped to that interface
// answers a route on it rather than ESRCH. A target outside every test route
// takes the host's own answer. The interface for each test target is the one
// the table says, so the comparison is about a table this test controls.
func TestDarwinSelectionIsTheKernelsLookupWithTheMeshLeftOut(t *testing.T) {
	requireNetTest(t)
	a := newSelectTUN(t, "198.51.100.1/26", "2001:db8:aa::1/64")
	b := newSelectTUN(t, "198.51.100.65/26", "2001:db8:bb::1/64")
	mesh := newSelectTUN(t, "198.51.100.129/26", "2001:db8:cc::1/64")
	for _, r := range []struct {
		tun         *selectTUN
		destination string
		scoped      bool
	}{
		{a, "203.0.113.0/24", false}, {b, "203.0.113.64/26", false}, {b, "203.0.113.128/25", true}, {a, "203.0.113.200/32", false},
		{a, "2001:db8:100::/48", false}, {b, "2001:db8:100:1::/64", false}, {b, "2001:db8:100:2::/64", true}, {a, "2001:db8:100:8000::9/128", false},
	} {
		r.tun.add(t, r.destination, r.scoped)
	}
	var meshRoutes []func()
	for _, destination := range []string{"203.0.113.0/25", "203.0.113.192/27", "2001:db8:100::/56", "2001:db8:100:8000::/49"} {
		meshRoutes = append(meshRoutes, mesh.add(t, destination, false))
	}
	selection := openTestSelection(t, nil, mesh.name)
	chosen := map[netip.Addr]int{}
	for _, target := range []struct {
		address string
		want    *selectTUN
	}{
		{"203.0.113.9", a}, {"203.0.113.70", b}, {"203.0.113.130", a}, {"203.0.113.195", a}, {"203.0.113.200", a},
		{"2001:db8:100::9", a}, {"2001:db8:100:1::9", b}, {"2001:db8:100:2::9", a}, {"2001:db8:100:8000::9", a}, {"2001:db8:100:8000::a", a},
		{"192.0.2.77", nil}, {"2001:db8:ffff::77", nil},
	} {
		address := netip.MustParseAddr(target.address)
		index, _ := selection.Interface(address)
		if index == mesh.index {
			t.Errorf("%s selects the stand-in for ranet3's interface %s", address, mesh.name)
		}
		if target.want != nil && index != target.want.index {
			t.Errorf("%s selects interface %d, want %s's %d", address, index, target.want.name, target.want.index)
		}
		chosen[address] = index
	}
	for _, withdraw := range meshRoutes {
		withdraw()
	}
	for address, index := range chosen {
		if unscoped := askRoute(t, address, 0); unscoped != index {
			t.Errorf("%s selects interface %d with the stand-in's routes in, and RTM_GET answers %d once they are out", address, index, unscoped)
		}
		if index == 0 {
			continue
		}
		if scoped := askRoute(t, address, index); scoped != index {
			t.Errorf("%s selects interface %d, and RTM_GET scoped to it answers %d, which is ESRCH where 0", address, index, scoped)
		}
	}
}

// a route moved from one test utun to another moves the selection and its generation after the settle
func TestDarwinSelectionFollowsARouteThatMoves(t *testing.T) {
	requireNetTest(t)
	a := newSelectTUN(t, "198.51.100.1/26", "2001:db8:aa::1/64")
	b := newSelectTUN(t, "198.51.100.65/26", "2001:db8:bb::1/64")
	mesh := newSelectTUN(t, "198.51.100.129/26", "2001:db8:cc::1/64")
	destinations := []string{"203.0.113.0/24", "2001:db8:100::/48"}
	targets := []netip.Addr{netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("2001:db8:100::9")}
	var withdrawals []func()
	for _, destination := range destinations {
		withdrawals = append(withdrawals, a.add(t, destination, false))
	}
	selection := openTestSelection(t, nil, mesh.name)
	first := selection.Generation()
	selects := func(tun *selectTUN) bool {
		for _, target := range targets {
			if index, _ := selection.Interface(target); index != tun.index {
				return false
			}
		}
		return true
	}
	if !selects(a) {
		t.Fatalf("the targets do not select %s, which holds their routes", a.name)
	}
	for _, withdraw := range withdrawals {
		withdraw()
	}
	for _, destination := range destinations {
		b.add(t, destination, false)
	}
	if !waitSelection(func() bool { return selects(b) }) {
		t.Fatalf("the routes moved from %s to %s and the targets still do not select it after %s", a.name, b.name, selectionWait)
	}
	if got := selection.Generation(); got <= first {
		t.Errorf("the selection followed the move at generation %d, which was %d before it", got, first)
	}
}

// defaultPrefixes are the keys of the two families' defaults
var defaultPrefixes = []netip.Prefix{
	netip.PrefixFrom(netip.IPv4Unspecified(), 0),
	netip.PrefixFrom(netip.IPv6Unspecified(), 0),
}

// isDefaultKey reports whether one dumped route is the default of destination's
// family, a zero-length netmask over the unspecified address and never a host
// route
func isDefaultKey(rm *route.RouteMessage, destination netip.Prefix) bool {
	held, ok := dumpedPrefix(rm)
	return ok && held.Bits() == 0 && held.Addr().Is4() == destination.Addr().Is4()
}

// unscopedDefaultIndex is the interface the host's own default of
// destination's family leaves by, read from the dump, which tells the route
// carrying no scope from the scoped ones at the same key
func unscopedDefaultIndex(messages []route.Message, destination netip.Prefix) (int, bool) {
	for _, message := range messages {
		rm, ok := message.(*route.RouteMessage)
		if !ok || rm.Type != unix.RTM_GET || rm.Flags&unix.RTF_IFSCOPE != 0 {
			continue
		}
		if isDefaultKey(rm, destination) {
			return rm.Index, true
		}
	}
	return 0, false
}
