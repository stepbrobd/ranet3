// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/nftables"
)

type abortBorderRead struct {
	borderBackend
	reads   int
	failure error
}

func (b *abortBorderRead) Rules(rules []BorderRule, sets borderSets) (chainReadback, error) {
	b.reads++
	if b.reads == 2 {
		return chainReadback{}, b.failure
	}
	return b.borderBackend.Rules(rules, sets)
}

func TestBorderStartLeavesPriorLayoutAfterAbort(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	run := nftRun(t)
	cfg, rt := overlay(t, "198.18.0.0/15", "3fff::/20"), entryRuntime(nil)
	be, err := newBorderBackend(nil, egress.BorderRuntime{})
	if err != nil {
		t.Fatalf("open the antispoof filter's backend: %v", err)
	}
	prior, err := startBorderFilter(cfg, rt, be)
	if err != nil {
		t.Fatalf("start the prior antispoof filter: %v", err)
	}
	fresh := run("list", "ruleset")
	run("rename", "chain", "inet", nftables.Table, EntryChain, earlierEntry)
	if listing := run("list", "table", "inet", nftables.Table); !strings.Contains(listing, "chain "+earlierEntry+" {\n\t\ttype filter hook postrouting") {
		t.Fatalf("the prior layout does not list its entry chain")
	}
	if err := prior.be.Leave(); err != nil {
		t.Fatalf("leave the prior antispoof filter: %v", err)
	}

	be, err = newBorderBackend(nil, egress.BorderRuntime{})
	if err != nil {
		t.Fatalf("open the restarting antispoof filter's backend: %v", err)
	}
	failure := errors.New("injected readback failure")
	be = &abortBorderRead{borderBackend: be, failure: failure}
	aborted, err := startBorderFilter(cfg, rt, be)
	if aborted != nil || !errors.Is(err, failure) || be.(*abortBorderRead).reads != 2 {
		t.Fatalf("the restarting filter returned %v and %v after %d reads, want an aborted second read", aborted, err, be.(*abortBorderRead).reads)
	}
	if listing := run("list", "ruleset"); listing != fresh {
		t.Errorf("the aborted start did not leave the prior filter layout")
	}
}
