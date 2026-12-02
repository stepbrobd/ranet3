// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/schema"
)

func TestSourcedExpansionRefusedReloadKeepsRunningState(t *testing.T) {
	r, table, fake := harness(t, Table{})
	table.Set(netip.Prefix{}, prefix("2001:db8:70::/64"), nil)
	if err := r.reconcile(); err != nil {
		t.Fatal(err)
	}
	before := fake.snapshot()
	adds, deletes := fake.counts()
	next := (Table{Sourced: &Sourced{To: namedDestinations(17)}}).WithSourcedOwn(
		[]schema.Announce{{Prefix: schema.MustPrefix("2001:db8:40::/48")}}, nil)
	if err := r.SetTable(next, nil, nil); err == nil || !strings.Contains(err.Error(), "sourced mirror expansion") {
		t.Fatalf("over-budget reload was not refused by name: %v", err)
	}
	if r.next.Load() != nil || r.Table().Sourced != nil || !r.Enabled() {
		t.Fatal("refused expansion changed the running configuration")
	}
	afterAdds, afterDeletes := fake.counts()
	if afterAdds != adds || afterDeletes != deletes || !slices.Equal(fake.snapshot(), before) {
		t.Fatal("refused expansion changed the installed routes")
	}
}

func TestSourcedExpansionAcceptsBudgetReloadBeforeRefusingNext(t *testing.T) {
	r, ordinary, conn, stop := sourcedTransactionHarness(t)
	defer stop()
	next := r.Table()
	next.Sourced = &Sourced{To: namedDestinations(16), ID: next.Sourced.ID}
	if err := r.SetTable(next, r.rt.Overlay, r.rt.Announced); err != nil {
		t.Fatal(err)
	}
	for until := time.Now().Add(waitBudget); time.Now().Before(until); {
		status, ok := r.SourcedStatus()
		if ok && status.Named == 16 && status.State != "failing" && len(r.Table().Sourced.To) == 16 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	status, ok := r.SourcedStatus()
	if !ok || status.Named != 16 || status.State == "failing" || len(r.Table().Sourced.To) != 16 {
		t.Fatal("the at-budget reload did not become the running policy")
	}
	conn.mu.Lock()
	mirrors, rules := slices.Clone(conn.mirror), slices.Clone(conn.rules)
	conn.mu.Unlock()
	routes, ordinaryRules := ordinary.snapshot(), ordinary.heldRules()
	next.Sourced = &Sourced{To: namedDestinations(17), ID: next.Sourced.ID}
	if err := r.SetTable(next, r.rt.Overlay, r.rt.Announced); err == nil || !strings.Contains(err.Error(), "sourced mirror expansion") {
		t.Fatalf("budget-plus-one reload was not refused by name: %v", err)
	}
	if len(r.Table().Sourced.To) != 16 || !r.Enabled() {
		t.Fatal("budget-plus-one refusal changed the accepted running policy")
	}
	conn.mu.Lock()
	defer conn.mu.Unlock()
	if !reflect.DeepEqual(conn.mirror, mirrors) || !reflect.DeepEqual(conn.rules, rules) ||
		!slices.Equal(ordinary.snapshot(), routes) || !reflect.DeepEqual(ordinary.heldRules(), ordinaryRules) {
		t.Fatal("budget-plus-one refusal changed installed mirrors, routes or rules")
	}
}
