// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"errors"
	"slices"

	"ranet3.com/pkgs/ranet3/schema"
)

func (p *netlinkPlatform) disarmSourcedPeers(r *Reconciler) (err error) {
	p.sourcedVerified = false
	defer func() {
		if err != nil {
			err = errors.Join(err, p.guardSourcedPeers())
		}
	}()
	v := sourcedRuleView{p: p}
	if err := v.read(); err != nil {
		return err
	}
	var processed []Rule
	var debts []error
	for _, held := range v.rules {
		peer, retiring := r.sourcedRetiringPeer(held, r.table.Sourced, p.table.Proto)
		if !retiring || slices.Contains(processed, peer) {
			continue
		}
		processed = append(processed, peer)
		guard := sourcedGuardRule(peer.To, peer.From.Prefix)
		if sourcedAmbiguous(v.rules, peer, p.table.Proto) {
			if err := v.add(guard); err != nil {
				debts = append(debts, err)
			}
		}
		if sourcedShadowed(v.rules, peer, p.table.Proto) {
			continue
		}
		if err := v.remove(peer); err != nil {
			debts = append(debts, errors.Join(err, v.add(guard)))
		}
	}
	return errors.Join(debts...)
}

func (p *netlinkPlatform) rememberSourcedPeer(peer Rule) {
	if slices.Contains(p.sourcedPeers, peer) {
		return
	}
	if p.sourcedPeers == nil {
		p.sourcedPeers = make([]Rule, 0, sourcedPairLimit)
	}
	p.sourcedPeers = append(p.sourcedPeers, peer)
}

// Successful dumps resolve uncertain writes and adopt exact owned peers left
// by an earlier instance. Guards make a peer inert without deleting any rule.
func (p *netlinkPlatform) rememberSourcedPeers(rules []DumpedRule) {
	v := sourcedRuleView{p: p, rules: rules}
	p.sourcedPeers = slices.DeleteFunc(p.sourcedPeers, func(peer Rule) bool {
		return !v.has(peer) || v.has(sourcedGuardRule(peer.To, peer.From.Prefix))
	})
	key := p.table.Sourced
	if key == nil {
		return
	}
	for _, held := range rules {
		if held.Priority != prioritySourcedPeer || held.Family != FamilyIPv6 ||
			!held.To.IsValid() || !held.From.IsValid() || held.Table != uint32(key.ID) {
			continue
		}
		peer := sourcedPeerRule(schema.PrefixFrom(held.To), held.From, key.ID)
		if sourcedExactShape(held, peer, p.table.Proto) &&
			!v.has(sourcedGuardRule(peer.To, held.From)) {
			p.rememberSourcedPeer(peer)
		}
	}
}

// A failed dump cannot authorize first-match deletion. Use only recorded
// owned pairs and add their exact terminal guards without another read.
// An acknowledged guard retires its journal entry, so repeated read failures
// do not accumulate duplicate guards. Failed writes stay pending for retry.
func (p *netlinkPlatform) guardSourcedPeers() error {
	pending := p.sourcedPeers[:0]
	var debts []error
	for _, peer := range p.sourcedPeers {
		if err := p.AddRule(sourcedGuardRule(peer.To, peer.From.Prefix)); err != nil {
			pending = append(pending, peer)
			debts = append(debts, err)
		}
	}
	p.sourcedPeers = pending
	return errors.Join(debts...)
}
