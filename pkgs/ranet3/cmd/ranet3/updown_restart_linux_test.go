// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package main

import (
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netlink"
)

func TestDaemonKeyedUpRefusalKeepsDownThroughRestart(t *testing.T) {
	claimNamespace(t)
	f := writeDaemon(t, "    sourced:\n      to: [fd5e:db8:10:2::/96]\n"+leafCaps)
	was := before(t)
	var bus atomic.Pointer[events.Bus]
	code := runAsync(f, watched(&bus))
	running := true
	t.Cleanup(func() {
		if running {
			signalSelf(t, syscall.SIGTERM)
			_ = exited(t, code)
		}
	})
	waitTill(t, "first start", func() bool { return recorded(&bus, "daemon.started") != 0 })
	waitTill(t, "first dial", func() bool { return f.dials.Load() != 0 })
	if status, answer := ask(t, f.opts.controlPath, http.MethodPost, control.PathDown, &control.Request{}); status != http.StatusOK {
		t.Fatalf("down answered %d %q", status, answer)
	}
	previous := f.dials.Load()
	// Refuse a fresh flag write without preventing removal of the old flag.
	// The old Up removed it before admission, then could not restore it after
	// the keyed refusal. A retained flag survives this blocked staging path.
	blockedFlagWrite := filepath.Join(f.opts.stateDir, "down.tmp")
	if err := os.Mkdir(blockedFlagWrite, 0o700); err != nil {
		t.Fatal(err)
	}
	conn, err := netlink.Dial(unix.NETLINK_ROUTE, netlink.Options{Timeout: daemonPrompt})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	destination := netip.MustParsePrefix("fd5e:db8:10:2::/96")
	foreign := []byte{unix.AF_INET6, 96, 0, 0, 201, unix.RTPROT_STATIC, unix.RT_SCOPE_UNIVERSE, unix.RTN_THROW, 0, 0, 0, 0}
	foreign = netlink.PutAttr(foreign, unix.RTA_DST, netlink.AddressBytes(destination.Addr()))
	if _, err := conn.Execute(unix.RTM_NEWROUTE, unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_EXCL, foreign); err != nil {
		t.Fatal(err)
	}
	seeded := true
	defer func() {
		if seeded {
			_, _ = conn.Execute(unix.RTM_DELROUTE, unix.NLM_F_REQUEST|unix.NLM_F_ACK, foreign)
		}
	}()
	if status, answer := ask(t, f.opts.controlPath, http.MethodPost, control.PathUp, &control.Request{}); status != http.StatusBadRequest ||
		!strings.Contains(answer, "foreign routes") {
		t.Fatalf("keyed up answered %d %q", status, answer)
	}
	if status, err := control.Dial(f.opts.controlPath).Status(); err != nil || status.Down == nil {
		t.Fatalf("after refusal: down %+v, %v", status.Down, err)
	}
	if _, err := os.Stat(filepath.Join(f.opts.stateDir, "down")); err != nil {
		t.Fatalf("refused up left no durable flag: %v", err)
	}
	if err := os.Remove(blockedFlagWrite); err != nil {
		t.Fatalf("remove the test's blocked flag staging path: %v", err)
	}
	if _, err := conn.Execute(unix.RTM_DELROUTE, unix.NLM_F_REQUEST|unix.NLM_F_ACK, foreign); err != nil {
		t.Fatal(err)
	}
	seeded = false
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	signalSelf(t, syscall.SIGTERM)
	if got := exited(t, code); got != 0 {
		t.Fatalf("first daemon exited %d", got)
	}
	running = false
	bus.Store(nil)
	code = runAsync(f, watched(&bus))
	running = true
	waitTill(t, "down restart", func() bool { return recorded(&bus, "daemon.started") != 0 })
	if status, err := control.Dial(f.opts.controlPath).Status(); err != nil || status.Down == nil {
		t.Errorf("restart after refused up: down %+v, %v", status.Down, err)
	}
	rules, err := kernel.DumpRules()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(rules, func(rule kernel.DumpedRule) bool {
		return rule.Protocol == kernel.DefaultProtocol && rule.Priority == 5404 && rule.To == destination
	}) || ownRoutes(t) != 0 {
		t.Errorf("down restart lost sourced host protection or installed routes: %v", rules)
	}
	time.Sleep(daemonQuiet)
	if got := f.dials.Load(); got != previous {
		t.Errorf("down restart dialed %d times", got-previous)
	}
	signalSelf(t, syscall.SIGTERM)
	if got := exited(t, code); got != 0 {
		t.Errorf("down restart exited %d", got)
	}
	running = false
	clearSourcedDownFixture(t, destination, rules)
	leftNothing(t, f, was)
}

// clearSourcedDownFixture removes only the four standing rules this fixture
// observed while down. The real stop retains them to protect the destination.
func clearSourcedDownFixture(t *testing.T, destination netip.Prefix, observed []kernel.DumpedRule) {
	t.Helper()
	source := netip.MustParsePrefix("3fff:a::10/128")
	var owned []kernel.DumpedRule
	for _, rule := range observed {
		if rule.Family != kernel.FamilyIPv6 || rule.Protocol != kernel.DefaultProtocol || rule.To != destination ||
			rule.Priority != 5401 && rule.Priority != 5404 {
			continue
		}
		bits, suppressed := rule.Suppress.Bits()
		if rule.OIF != "" || rule.FWMark != 0 || rule.FWMask != 0 || rule.L3mdev || rule.Invert || rule.Goto != 0 || rule.Unread != 0 ||
			!(rule.IIF == "lo" && !rule.From.IsValid() || rule.IIF == "" && rule.From == source) {
			t.Fatalf("refusing to delete an unexpected sourced rule: %+v", rule)
		}
		switch rule.Priority {
		case 5401:
			if rule.Action != "lookup" || rule.Table != unix.RT_TABLE_MAIN || !suppressed || bits != destination.Bits()-1 {
				t.Fatalf("refusing to delete an unexpected sourced lookup: %+v", rule)
			}
		case 5404:
			if rule.Action != "unreachable" || rule.Table != 0 || suppressed {
				t.Fatalf("refusing to delete an unexpected sourced refusal: %+v", rule)
			}
		}
		owned = append(owned, rule)
	}
	if len(owned) != 4 {
		t.Fatalf("observed %d sourced standing rules, want four before fixture cleanup", len(owned))
	}
	current, err := kernel.DumpRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range owned {
		if !slices.Contains(current, rule) {
			t.Fatalf("sourced rule changed before fixture cleanup: %+v", rule)
		}
	}
	conn, err := netlink.Dial(unix.NETLINK_ROUTE, netlink.Options{Timeout: daemonPrompt})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Delete the main exceptions before the refusals, never opening a gap.
	for _, priority := range []uint32{5401, 5404} {
		for _, rule := range owned {
			if rule.Priority != priority {
				continue
			}
			body := make([]byte, unix.SizeofRtMsg)
			body[0], body[1] = unix.AF_INET6, uint8(destination.Bits())
			if rule.From.IsValid() {
				body[2] = uint8(rule.From.Bits())
			}
			if priority == 5401 {
				body[7] = unix.FR_ACT_TO_TBL
			} else {
				body[7] = unix.FR_ACT_UNREACHABLE
			}
			body = netlink.PutAttrU32(body, unix.FRA_PRIORITY, priority)
			if priority == 5401 {
				body = netlink.PutAttrU32(body, unix.FRA_TABLE, unix.RT_TABLE_MAIN)
				body = netlink.PutAttrU32(body, unix.FRA_SUPPRESS_PREFIXLEN, uint32(destination.Bits()-1))
			}
			body = netlink.PutAttr(body, unix.FRA_PROTOCOL, []byte{kernel.DefaultProtocol})
			body = netlink.PutAttr(body, unix.FRA_DST, netlink.AddressBytes(destination.Addr()))
			if rule.From.IsValid() {
				body = netlink.PutAttr(body, unix.FRA_SRC, netlink.AddressBytes(rule.From.Addr()))
			} else {
				body = netlink.PutAttrString(body, unix.FRA_IIFNAME, "lo")
			}
			if _, err := conn.Execute(unix.RTM_DELRULE, unix.NLM_F_REQUEST|unix.NLM_F_ACK, body); err != nil {
				t.Fatalf("delete sourced fixture rule %+v: %v", rule, err)
			}
		}
	}
	current, err = kernel.DumpRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range owned {
		if slices.Contains(current, rule) {
			t.Errorf("sourced fixture rule still present after cleanup: %+v", rule)
		}
	}
}
