// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// wildcardRules preserves same-priority insertion order and matches an absent
// IIF selector in a delete against the first rule regardless of its IIF.
type wildcardRules struct {
	*fakeKernel
	ordered    []Rule
	reads      int
	failReadAt int
	adds, dels int
	noopDelete bool
}

func (k *wildcardRules) Rules() ([]Rule, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.reads++
	if k.reads == k.failReadAt {
		return nil, errors.New("rule dump failed")
	}
	return slices.Clone(k.ordered), nil
}

func (k *wildcardRules) AddRule(rule Rule) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.adds++
	if !k.rules[rule] {
		k.ordered = append(k.ordered, rule)
		k.rules[rule] = true
	}
	return nil
}

func (k *wildcardRules) DelRule(rule Rule) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.dels++
	if k.noopDelete {
		return nil
	}
	for i, held := range k.ordered {
		matched := held
		if rule.IIF == "" {
			matched.IIF = ""
		}
		if matched == rule {
			k.ordered = slices.Delete(k.ordered, i, i+1)
			delete(k.rules, held)
			return nil
		}
	}
	return nil
}

func TestConvergeRereadsAfterWildcardRuleDelete(t *testing.T) {
	wanted := Rule{Family: FamilyIPv4, Table: DefaultTable, Priority: 5500, IIF: "ranetrule0"}
	unwanted := wanted
	unwanted.IIF = ""
	k := &wildcardRules{fakeKernel: newFakeKernel(t), ordered: []Rule{wanted, unwanted}}
	k.rules[wanted], k.rules[unwanted] = true, true
	r := &Reconciler{rules: k}
	v := &ruleView{r: r}
	v.list()
	r.converge(v, []Rule{wanted})
	got, err := k.Rules()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []Rule{wanted}) {
		t.Errorf("the rules after convergence are %v, want only %v", got, wanted)
	}
}

func TestConvergeStopsWhenRuleRereadFails(t *testing.T) {
	wanted := Rule{Family: FamilyIPv4, Table: DefaultTable, Priority: 5500, IIF: "ranetrule0"}
	unwanted := wanted
	unwanted.IIF = ""
	k := &wildcardRules{fakeKernel: newFakeKernel(t), ordered: []Rule{wanted, unwanted}, failReadAt: 2}
	k.rules[wanted], k.rules[unwanted] = true, true
	r := &Reconciler{rules: k}
	v := &ruleView{r: r}
	v.list()
	r.converge(v, []Rule{wanted})
	if !v.broken || len(v.errs) != 1 || k.adds != 0 || !slices.Equal(k.ordered, []Rule{unwanted}) {
		t.Errorf("after the failed reread: broken %v, errors %v, adds %d, rules %v", v.broken, v.errs, k.adds, k.ordered)
	}
}

func TestPruneStopsWhenDeleteChangesNoRule(t *testing.T) {
	rule := Rule{Family: FamilyIPv4, Table: DefaultTable, Priority: 5500}
	wanted := derivedRules(DefaultTable, nil, nil, exitView{})
	k := &wildcardRules{fakeKernel: newFakeKernel(t), ordered: append([]Rule{rule}, wanted...), noopDelete: true}
	for _, held := range k.ordered {
		k.rules[held] = true
	}
	r := &Reconciler{rules: k, table: Table{ID: DefaultTable}}
	v := &ruleView{r: r}
	v.list()
	err := r.applyRules(v, nil, exitView{}, true)
	if err == nil || !strings.Contains(err.Error(), "prune rule") || len(v.errs) != 1 ||
		k.dels != 1 || k.reads != 2 || k.adds != 0 || !slices.Equal(k.ordered, append([]Rule{rule}, wanted...)) ||
		v.removed != 0 || r.changed {
		t.Errorf("no-op delete: error %v, deletes %d, listings %d, adds %d, rules %v, removed %d, changed %v",
			err, k.dels, k.reads, k.adds, k.ordered, v.removed, r.changed)
	}
}
