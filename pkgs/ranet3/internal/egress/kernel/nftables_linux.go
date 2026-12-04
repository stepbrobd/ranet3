// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"slices"
	"strings"
	"sync/atomic"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/nftables"
)

// natTables is the linux backend: the translator's chains, sets and timeout
// objects in nftables.Table for each address family in use, and the limit its
// sets count each source's flows against.
type natTables struct {
	conn     *nftables.Conn
	monitor  *nftables.Monitor
	holder   nftables.Hold
	guard    *sourceGuard
	families []uint8
	limit    int
	// label is the conntrack key the rules of Rule.setsLabel set the exit's
	// label by and the Labelled rules read it by, NFT_CT_LABELS, and 0 once the
	// kernel has refused it (see learnLabel)
	label atomic.Uint32
	// learned is whether learnLabel has learned the kernel's answer, read and
	// written by Apply alone
	learned bool
}

// New validates the capability and opens the backend's socket and monitor, so a
// deployment that cannot have it fails at startup rather than on the first
// packet. It installs nothing. Run does that.
func New(cfg egress.Egress, rt Runtime) (*Translator, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if err := cfg.Serves(rt.Steered); err != nil {
		return nil, err
	}
	if rt.Interface == "" {
		return nil, errors.New("egress: the mesh interface is required")
	}
	if rt.Forwarding == nil {
		return nil, errors.New("egress: a forwarding reader is required")
	}
	// Resolved before the backend is opened, so a return direction with no
	// mesh address to translate to is refused with nothing to clean up.
	if err := cfg.CheckReturn(rt.MeshAddresses); err != nil {
		return nil, err
	}
	if rt.Lookup == nil || rt.Sysctl == nil {
		return nil, errors.New("egress: a route lookup and a sysctl reader are required")
	}
	if rt.Write == nil || rt.Done == nil {
		return nil, errors.New("egress: the mesh's tun writer and its done channel are required")
	}
	if rt.Present == nil {
		return nil, errors.New("egress: a reader of the mesh device's presence is required")
	}
	be, err := newBackend(cfg, rt)
	if err != nil {
		return nil, err
	}
	return newTranslator(cfg, rt, be), nil
}

func newBackend(cfg egress.Egress, rt Runtime) (backend, error) {
	conn, err := nftables.Dial()
	if err != nil {
		return nil, err
	}
	be := &natTables{conn: conn, families: cfg.Translated(rt.Steered), limit: cfg.SourceLimit()}
	be.label.Store(unix.NFT_CT_LABELS)
	if be.monitor, err = nftables.OpenMonitor(conn, translatorScope); err != nil {
		conn.Close()
		return nil, err
	}
	if be.guard, err = newSourceGuard(be.families); err != nil {
		be.monitor.Close()
		conn.Close()
		return nil, err
	}
	return be, nil
}

func (n *natTables) Close() error {
	n.holder.Release()
	return errors.Join(n.monitor.Close(), n.conn.Close(), n.guard.Close())
}

func (n *natTables) Changed() <-chan struct{} { return n.monitor.Changed() }

func (n *natTables) Missed() <-chan struct{} { return n.monitor.Missed() }

// translatorScope is the translator's chains, the stray chains,
// translatorRetired, and the sets and timeout objects of both families,
// whatever the configuration translates, so a withdrawal takes what an
// instance under another configuration left
var translatorScope = func() nftables.Scope {
	scope := translatorContents([]uint8{egress.FamilyIPv4, egress.FamilyIPv6}, 0, nil).Scope()
	scope.Chains = append(scope.Chains, retiredChain)
	scope.Prefix = NoneChain
	scope.Timeouts = append(scope.Timeouts, translatorRetired.Timeouts...)
	return scope
}()

// translatorRetired is the translator's timeout objects under the names an
// earlier translator gave them
var translatorRetired = nftables.Scope{Timeouts: retiredTimeouts}

func (n *natTables) where() string {
	return fmt.Sprintf("nftables table inet %s chains %s, %s and %s", nftables.Table, LimitChain, familyChain(egress.FamilyIPv6), ChainName)
}

// written is rules as n writes them, which leaves out the Labelled rules once
// the kernel has refused the label
func (n *natTables) written(rules []Rule) []Rule {
	labelled := func(rule Rule) bool { return rule.Stopped == Labelled }
	if n.label.Load() != 0 || !slices.ContainsFunc(rules, labelled) {
		return rules
	}
	return slices.DeleteFunc(slices.Clone(rules), labelled)
}

// unlabelled is why n writes no label, empty while it writes one, as the
// warning of the refusal and the debug view's Labels line read it
func (n *natTables) unlabelled() string {
	if n.label.Load() != 0 {
		return ""
	}
	return labelRefused + ", so ranet3 down, and a shutdown that leaves the stopped rules, leave the replies of the flows the exit translates a way out by another link"
}

// nftFamily is the NFPROTO_ value for one of this package's families.
func nftFamily(family uint8) uint8 {
	if family == egress.FamilyIPv4 {
		return unix.NFPROTO_IPV4
	}
	return unix.NFPROTO_IPV6
}

// Rules reads back the translator's chains and each family's set and timeout
// objects, with the table's flags, the rules in the order desired writes them
// with the family each is placed in and the counter it has carried, and each
// chain's lines against desired. IPv6's lines at the forward hook sit in
// IPv6's chain, which the forward hook's first line sends IPv6's packets on
// to, and IPv4's past that line in the forward hook's own chain, which every
// family meets. A rule another writer put in one of the translator's chains
// changes what the chain does to a packet, so it is read back too, one with no
// comment as an empty spec. In IPv6's chain it holds IPv6 not ready, and in
// another every family, while it stays, and the next pass rewrites the chain
// without it. IPv6's chain missing holds IPv6 not ready the same way. A stray
// chain holds every family not ready the same way, and the next pass deletes
// it, but for one a rule of another writer's chain or an element of a named
// map goes to, which the fault names and which stays until that rule or
// element goes. A set or an object holds its own family not ready, a set of
// untranslated sources holding other elements than were written among them. A
// rule in any other table or chain is skipped, and never removed. It counts the
// translator among the table's holders where it finds any of the translator's
// chains, sets or objects, as a start that takes them over keeps them.
func (n *natTables) Rules(desired []Rule) (map[uint8]chainReadback, error) {
	out, err := n.read(n.conn, desired, true)
	if err == nil && (out[egress.FamilyIPv4].held || out[egress.FamilyIPv6].held) {
		err = n.holder.Found(n.conn)
	}
	return out, err
}

func (n *natTables) Read(desired []Rule) (map[uint8]chainReadback, error) {
	conn, err := nftables.Dial()
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return n.read(conn, desired, false)
}

// read reads the chains desired writes and each family's set and objects,
// the chains' lines against desired where lines holds. IPv6's chain is read
// whether or not IPv6 is translated, since it is written either way.
func (n *natTables) read(conn *nftables.Conn, desired []Rule, lines bool) (map[uint8]chainReadback, error) {
	tables, err := nftables.Tables(conn, nftables.Table)
	if err != nil {
		return nil, err
	}
	flags, there := tables[unix.NFPROTO_INET]
	flag, dormant := tableFlags(flags)
	// each fault but the flags' is read as in a table without flags, so no flag hides one
	if there {
		tables = maps.Clone(tables)
		tables[unix.NFPROTO_INET] = 0
	}
	label := n.label.Load()
	desired = n.written(desired)
	common := slices.DeleteFunc(slices.Clone(translatorChains), func(chain nftables.Chain) bool { return chain.Name == forward6.Name })
	shared, err := nftables.Contents{Chains: common}.Read(conn, tables, unix.NFPROTO_INET, translatorScope)
	if err != nil {
		return nil, fmt.Errorf("egress: read table inet %s: %w", nftables.Table, err)
	}
	leftovers, err := nftables.Leftovers(conn, tables, translatorRetired, translatorScope)
	if err != nil {
		return nil, err
	}
	fault := cmp.Or(flag, shared.Fault)
	if there && fault == "" {
		if fault, err = noneChainsRead(conn, shared.Chains); err != nil {
			return nil, err
		}
	}
	if fault == "" && len(leftovers) > 0 {
		fault = leftovers[0].Fault("the translator")
	}
	fault = cmp.Or(fault, dormant)
	var linesFault string
	if lines {
		if linesFault, err = translatorRulesFault(common, desired, shared.Rules, label); err != nil {
			return nil, err
		}
	}
	own, err := nftables.Contents{Chains: []nftables.Chain{forward6}}.Read(conn, tables, unix.NFPROTO_INET, translatorScope)
	if err != nil {
		return nil, fmt.Errorf("egress: read table inet %s: %w", nftables.Table, err)
	}
	ownFault := own.Fault
	if there && ownFault == "" && !slices.Contains(own.Chains, forward6.Name) {
		ownFault = fmt.Sprintf("its chain %s is missing", forward6.Name)
	}
	if lines && ownFault == "" {
		if ownFault, err = translatorRulesFault([]nftables.Chain{forward6}, desired, own.Rules, label); err != nil {
			return nil, err
		}
	}
	// the rules in the order desired writes them: IPv6's chain past the forward hook's
	past := slices.IndexFunc(shared.Rules, func(rule nftables.Installed) bool { return rule.Chain != LimitChain })
	if past < 0 {
		past = len(shared.Rules)
	}
	placed, err := placeRules(slices.Concat(shared.Rules[:past], own.Rules, shared.Rules[past:]), desired, n.families, label, lines && (linesFault != "" || ownFault != ""))
	if err != nil {
		return nil, err
	}
	guardFault, err := n.guard.Read(conn, desired)
	if err != nil {
		return nil, fmt.Errorf("egress: read source guard: %w", err)
	}
	families := []uint8{egress.FamilyIPv4, egress.FamilyIPv6}
	out := make(map[uint8]chainReadback, len(families))
	for _, family := range families {
		chainFault, remake, held := "", shared.Remake(), shared.Held
		if family == egress.FamilyIPv6 {
			chainFault, remake, held = ownFault, remake || own.Remake(), held || own.Held
		}
		var objects nftables.Readback
		if slices.Contains(n.families, family) {
			if objects, err = familyContents(family, n.limit, desired).Read(conn, tables, unix.NFPROTO_INET, translatorScope); err != nil {
				return nil, fmt.Errorf("egress: read table inet %s: %w", nftables.Table, err)
			}
		}
		// the fault of an object the pass is refused on, which names what holds it, then that of any stale, goes ahead of the lines' faults that holder's remake brings
		var stale string
		if objects.Remake() {
			stale = objects.Fault
		}
		var misplaced string
		if lines {
			misplaced = cmp.Or(shared.Fault, linesFault, chainFault, usedFault(objects, desired, family))
		}
		out[family] = chainReadback{rules: placed[family], fault: cmp.Or(fault, objects.Refused, stale, linesFault, chainFault, objects.Fault, guardFault), flag: flag, dormant: dormant,
			misplaced: misplaced, refusedOn: objects.Refused, remake: remake || objects.Remake(), held: held || objects.Held}
	}
	return out, nil
}

// tableFlags is the faults of the table's flags: flag where they hold a flag
// other than dormant, which the translator's write is refused for, and dormant
// where they hold the dormant one, each FlagFault of all of them
func tableFlags(flags uint32) (flag, dormant string) {
	fault := nftables.FlagFault(nftables.Table, flags)
	if flags&^unix.NFT_TABLE_F_DORMANT != 0 {
		flag = fault
	}
	if flags&unix.NFT_TABLE_F_DORMANT != 0 {
		dormant = fault
	}
	return flag, dormant
}

// usedFault is the first fault of objects that is of a set or object a rule
// of desired in family uses, in desired's order, empty where none is
func usedFault(objects nftables.Readback, desired []Rule, family uint8) string {
	for _, rule := range desired {
		if rule.Family != family {
			continue
		}
		for _, name := range rule.uses() {
			if fault := objects.Faults[name]; fault != "" {
				return fault
			}
		}
	}
	return ""
}

// uses is the name of each set and object r's line looks up or uses: the set
// of untranslated sources for a rule with Sources, the pass and a stopped
// translator's Labelled rule ahead of it, the set of flows for a limit, and
// the timeout object for a rule that attaches one
func (r Rule) uses() []string {
	var out []string
	if r.Sources != "" {
		out = append(out, untranslatedSources(r.Family).Name)
	}
	switch r.kind() {
	case limiting:
		out = append(out, flowSet(r.Family, r.Limit).Name)
	case timing:
		out = append(out, timeoutName(r.Family, r.Timeouts))
	}
	return out
}

// placeRules assigns held lines by their desired comment, or by chain for
// foreign lines. Where a chain differs from desired, each line's expressions
// are checked before its counter can be attributed to that comment.
func placeRules(held []nftables.Installed, desired []Rule, families []uint8, label uint32, verify bool) (map[uint8][]Installed, error) {
	bySpec := make(map[string]Rule, len(desired))
	for _, rule := range desired {
		bySpec[rule.String()] = rule
	}
	out := make(map[uint8][]Installed, len(families))
	for _, rule := range held {
		if rule.Chain == LimitChain && rule.Spec == dispatchSpec {
			continue
		}
		want, ok := bySpec[rule.Spec]
		family := want.Family
		switch {
		case ok:
		case rule.Chain == forward6.Name:
			family = egress.FamilyIPv6
		case len(families) > 0:
			family = families[0]
		}
		faulted := false
		if ok && verify && rule.Chain == want.chain() {
			line, err := translatorLine(want, label)
			if err != nil {
				return nil, err
			}
			faulted = nftables.ExpressionFault(line.Expressions, rule.Expressions) != ""
			if !faulted && line.Then != nil {
				fault, err := line.Then(rule)
				if err != nil {
					return nil, err
				}
				faulted = fault != ""
			}
		}
		out[family] = append(out[family], Installed{Spec: rule.Spec, Family: family, Chain: rule.Chain, Counted: rule.Counted, Packets: rule.Packets, Bytes: rule.Bytes, Faulted: faulted})
	}
	return out, nil
}

// noneChainsRead is noneChainsFault of the table, whose chains are held,
// reading the table's rules and verdict maps where a chain is stray
func noneChainsRead(conn *nftables.Conn, held []string) (string, error) {
	in, err := strayHolders(conn, held)
	if err != nil {
		return "", err
	}
	return noneChainsFault(held, in), nil
}

// holders is the rules and the verdict maps of the table, each map with the
// chains its elements go to, and its chains nftables.TableChains lists
type holders struct {
	rules  []nftables.Installed
	maps   []nftables.VerdictMap
	listed []string
}

// strayHolders is the rules, the verdict maps and the listed chains of the
// table where it holds a stray chain, so strays can name what holds one, and
// none where it holds none
func strayHolders(conn *nftables.Conn, held []string) (holders, error) {
	if len(strays(held, holders{})) == 0 {
		return holders{}, nil
	}
	rules, err := nftables.TableRules(conn, unix.NFPROTO_INET, nftables.Table)
	if err != nil {
		return holders{}, fmt.Errorf("egress: read table inet %s: %w", nftables.Table, err)
	}
	maps, err := nftables.VerdictMaps(conn, unix.NFPROTO_INET, nftables.Table)
	if err != nil {
		return holders{}, fmt.Errorf("egress: read table inet %s: %w", nftables.Table, err)
	}
	listed, err := nftables.TableChains(conn, unix.NFPROTO_INET, nftables.Table)
	if err != nil {
		return holders{}, fmt.Errorf("egress: read table inet %s: %w", nftables.Table, err)
	}
	return holders{rules, maps, listed}, nil
}

// noneChainsFault names a stray chain the table, held, holds, with what of
// in, the table's, goes to it, empty where it holds none
func noneChainsFault(held []string, in holders) string {
	found := strays(held, in)
	if len(found) == 0 {
		return ""
	}
	return nftables.Retired{Kind: "chain", Name: found[0].name, HeldBy: found[0].heldBy}.Fault("the translator")
}

// noneStray is a stray chain, and heldBy what goes to it, which keeps
// nf_tables from deleting it: "chain c" for chain c's rule, by a goto, a jump
// or its vmap, "map m" for an element of the named map m, empty where nothing
// does
type noneStray struct{ name, heldBy string }

// strays is each chain of held that is retiredChain or that NoneChain starts,
// with what of in, the table's, goes to it, past the chains a pass flushes,
// the stray chains in.listed lists and the translator's
func strays(held []string, in holders) []noneStray {
	var names []string
	for _, name := range held {
		if name == retiredChain || len(name) > len(NoneChain) && strings.HasPrefix(name, NoneChain) {
			names = append(names, name)
		}
	}
	flushes := func(chain string) bool {
		return slices.Contains(names, chain) || slices.ContainsFunc(translatorChains, func(own nftables.Chain) bool { return own.Name == chain })
	}
	out := make([]noneStray, 0, len(names))
	for _, name := range names {
		out = append(out, noneStray{name: name, heldBy: nftables.Holder(name, in.rules, in.maps, in.listed, flushes)})
	}
	return out
}

// translatorRulesFault names how a chain holds lines other than desired
// writes there under the label key label, the forward hook's first its line to
// IPv6's chain, empty where none does
func translatorRulesFault(chains []nftables.Chain, desired []Rule, held []nftables.Installed, label uint32) (string, error) {
	for _, chain := range chains {
		var want []nftables.Line
		if chain.Name == LimitChain {
			want = append(want, dispatchLine())
		}
		for _, rule := range desired {
			if rule.chain() != chain.Name {
				continue
			}
			line, err := translatorLine(rule, label)
			if err != nil {
				return "", err
			}
			want = append(want, line)
		}
		if fault, err := nftables.ChainFault(chain.Name, want, held); fault != "" || err != nil {
			return fault, err
		}
	}
	return "", nil
}

// Apply brings the translator's chains to rules, in one transaction. Each chain
// is emptied and rewritten rather than edited rule by rule, because a batch
// commits atomically: no packet is ever evaluated against half a ruleset, and
// the alternative is a window in which a flow leaves untranslated and
// conntrack then holds that decision for its whole lifetime. Where remake, it
// reads its chains, sets and objects again and deletes first in the same
// transaction each that nf_tables will not change in place, then makes it
// again. A stray chain is emptied after every chain rules writes, and deleted
// unless a rule of a chain another writer holds or an element of a named map
// goes to it, which nf_tables would refuse the whole transaction for, so the
// readback names that chain or map until it goes. The strays are of the chains
// nftables.TableChains lists, none a binding chain, which goes with its rule.
//
// The timeout objects and the sets of flows are written on every apply and
// changed by none. nf_tables has no update for a ct timeout, so a write of an
// object that exists leaves it as it is, and a set keeps its elements, each
// source's count of flows. A deleted object detaches from every flow it timed,
// which then takes the host's timeouts, and a deleted set forgets every count,
// so of those the pass writes only a remake deletes one, the one that reads
// back other than written and stale as nftables.Readback.Stale has it, which
// leaves a timeout object another writer holds that differs in its timeouts
// alone, and leaves the other family's, or a transaction
// nf_tables refuses as nftables.Hold.Rewrite says, which deletes every set the
// table holds of those the pass writes. The flows an object
// of translatorRetired timed take the host's timeouts when the pass deletes
// it. The sets of untranslated sources are emptied and filled in the
// transaction, so a lookup meets the sources the old rules pass or those the
// new ones do.
//
// The first Apply learns whether the kernel takes the exit's label
// (learnLabel), and writes, as every Apply after it does, with the label or
// without it and the rules that read it by what that learned. The answer to a
// write is never read for the label, so neither a refusal of the write nor an
// overflow of its answers turns the label off.
func (n *natTables) Apply(rules []Rule, remake bool) error {
	startingGuard := !n.guard.started
	if err := n.guard.Apply(rules); err != nil {
		return err
	}
	if err := n.learnLabel(); err != nil {
		return err
	}
	if startingGuard {
		read, err := n.read(n.conn, rules, true)
		if err != nil {
			return err
		}
		if _, faulted, _ := flatten(read); !faulted {
			return nil
		}
	}
	rules = n.written(rules)
	contents := translatorContents(n.families, n.limit, rules)
	var tables map[uint8]uint32
	var stale nftables.Contents
	if remake {
		var err error
		if tables, err = nftables.Tables(n.conn, nftables.Table); err != nil {
			return err
		}
		read, err := contents.Read(n.conn, tables, unix.NFPROTO_INET, translatorScope)
		if err != nil {
			return fmt.Errorf("egress: read table inet %s: %w", nftables.Table, err)
		}
		stale = read.Stale
	}
	held, err := nftables.TableChains(n.conn, unix.NFPROTO_INET, nftables.Table)
	if err != nil {
		return err
	}
	in, err := strayHolders(n.conn, held)
	if err != nil {
		return err
	}
	leftovers, err := nftables.Leftovers(n.conn, tables, translatorRetired, translatorScope)
	if err != nil {
		return err
	}
	label := n.label.Load()
	return n.holder.Rewrite(n.conn, contents.Sets, stale, func(stale nftables.Contents) ([]nftables.Request, error) {
		return translatorBatch(contents, rules, stale, strays(held, in), leftovers, label)
	})
}

// learnLabel learns, once, whether the kernel takes a rule that sets or reads
// the exit's label, which a kernel built without connection labels
// (CONFIG_NF_CONNTRACK_LABELS) refuses with EOPNOTSUPP, and where it does not,
// turns the label off for good and says so once at warn. It asks by
// labelProbe's transaction rather than by a write's, since the kernel answers
// each request of a transaction it refuses as of one it commits, and the
// answers of a large one overflow the socket's receive buffer, which reads as
// ENOBUFS ahead of the refusal. An answer that reads neither way, an error of
// the socket among them, leaves the label as it was and fails the Apply, so
// the next asks again.
func (n *natTables) learnLabel() error {
	if n.learned {
		return nil
	}
	requests, at, err := labelProbe(n.label.Load())
	if err != nil {
		return err
	}
	answer := n.conn.Batch(requests)
	takes, err := labelTaken(answer, at, len(requests))
	if err != nil {
		return fmt.Errorf("%w: %w", errUnlearned, err)
	}
	if !takes {
		n.label.Store(0)
		slog.Warn("egress cannot label the flows it translates", "why", n.unlabelled(), "where", n.where(), "err", answer)
	}
	n.learned = true
	return nil
}

// errUnlearned marks learnLabel's failure where the probe's answer reads
// neither way. No write follows it, whatever that answer carries.
var errUnlearned = errors.New("egress: learn whether the kernel takes a connection label")

// refused is whether err, an Apply's, is the host's refusal of the write's
// transaction. nftables.Conn.Batch reports that refusal as an
// nftables.Refused. A failure before the write was sent is none, the label
// probe's among them. An answer read off the socket in place of the
// acknowledgments, as an overflow gives, is none either.
func (n *natTables) refused(err error) bool {
	_, ok := errors.AsType[*nftables.Refused](err)
	return ok && !errors.Is(err, errUnlearned)
}

// labelRefused is the cause of the label's refusal, as one built without
// connection labels refuses it
const labelRefused = "the kernel refused a rule that sets or reads a connection label"

// probeChain names the regular chain labelProbe makes, which no commit holds
const probeChain = "label_probe"

// labelProbe is a transaction the kernel refuses whatever it makes of the
// label, so it changes nothing on the host and notifies no monitor, nf_tables
// notifying at a commit alone, and small enough for each answer to arrive: the
// table, a regular chain, a rule that sets the label under the key label, its
// index at, and the same chain made again under NLM_F_EXCL, which the kernel
// refuses with EEXIST once it has taken the rest. A kernel without connection
// labels refuses a rule that reads one as it refuses one that sets it
// (nft_ct.c:419-428 and :575-583 at 940de590b), so the one rule answers for
// both.
func labelProbe(label uint32) (requests []nftables.Request, at int, err error) {
	chain := regularChain(probeChain)
	sets, err := chain.Rule(unix.NFPROTO_INET, "sets the label", labelFlow(label))
	if err != nil {
		return nil, 0, err
	}
	again := chain.Create(unix.NFPROTO_INET)
	again.Flags |= unix.NLM_F_EXCL
	requests = []nftables.Request{nftables.NewTable(unix.NFPROTO_INET, nftables.Table), chain.Create(unix.NFPROTO_INET)}
	at = len(requests)
	return append(requests, sets, again), at, nil
}

// labelTaken reads the answer to labelProbe's transaction of n requests,
// whose rule is at at: the kernel takes the label where the first request it
// refused is the last, with EEXIST, and refuses it where that is the rule,
// with EOPNOTSUPP. Any other answer is an error, as it says neither.
func labelTaken(answer error, at, n int) (bool, error) {
	refused, ok := errors.AsType[*nftables.Refused](answer)
	switch {
	case ok && refused.Request == n-1 && refused.Err == unix.EEXIST:
		return true, nil
	case ok && refused.Request == at && refused.Err == unix.EOPNOTSUPP:
		return false, nil
	case answer == nil:
		return false, errors.New("the kernel took a transaction that makes one chain twice")
	}
	return false, answer
}

// translatorContents is the translator's chains and the sets and timeout
// objects of families, as familyContents gives each family's
func translatorContents(families []uint8, limit int, rules []Rule) nftables.Contents {
	contents := nftables.Contents{Chains: translatorChains, Elements: map[string][]nftables.Interval{}}
	for _, family := range families {
		own := familyContents(family, limit, rules)
		contents.Sets = append(contents.Sets, own.Sets...)
		contents.Timeouts = append(contents.Timeouts, own.Timeouts...)
		maps.Copy(contents.Elements, own.Elements)
	}
	return contents
}

// familyContents is family's sets and timeout objects: its set of flows, made
// under limit, and its set of untranslated sources, holding those of its pass
// among rules, none where rules hold none
func familyContents(family uint8, limit int, rules []Rule) nftables.Contents {
	untranslated := untranslatedSources(family)
	var sources []nftables.Interval
	if i := slices.IndexFunc(rules, func(rule Rule) bool { return rule.Family == family && rule.Passes }); i >= 0 {
		sources = nftables.Prefixes(rules[i].Sources.Prefixes())
	}
	return nftables.Contents{
		Sets: []nftables.Set{flowSet(family, limit), untranslated}, Timeouts: timeoutObjects(family),
		Elements: map[string][]nftables.Interval{untranslated.Name: sources},
	}
}

// translatorBatch is the transaction Apply sends: contents over the stale
// chains, sets and objects of stale, the stray chains as stray names them, the
// forward hook's first line, rules in their order under the label key label,
// and leftovers retired. A set contents fills is emptied and filled, and the
// others made, keeping their elements.
func translatorBatch(contents nftables.Contents, rules []Rule, stale nftables.Contents, stray []noneStray, leftovers []nftables.Retired, label uint32) ([]nftables.Request, error) {
	names := make([]string, 0, len(stray))
	for _, chain := range stray {
		names = append(names, chain.name)
	}
	// the head flushes every stray chain, a crashed instance's limit line among
	// their rules, before it deletes a stale set such a line uses, and before
	// any stray is deleted, since a goto in one keeps another it names from
	// being deleted
	requests := contents.Rewrite(unix.NFPROTO_INET, stale, names)
	for _, object := range contents.Timeouts {
		requests = append(requests, object.Create(unix.NFPROTO_INET))
	}
	for _, set := range contents.Sets {
		sources, filled := contents.Elements[set.Name]
		if !filled {
			made, err := set.Create(unix.NFPROTO_INET)
			if err != nil {
				return nil, err
			}
			requests = append(requests, made)
			continue
		}
		replaced, err := set.Replace(unix.NFPROTO_INET, sources)
		if err != nil {
			return nil, err
		}
		requests = append(requests, replaced...)
	}
	for _, chain := range stray {
		if chain.heldBy == "" {
			requests = append(requests, regularChain(chain.name).Delete(unix.NFPROTO_INET))
		}
	}
	line := dispatchLine()
	dispatch, err := forward.Rule(unix.NFPROTO_INET, line.Spec, line.Expressions)
	if err != nil {
		return nil, err
	}
	requests = append(requests, dispatch)
	for _, rule := range rules {
		request, err := newRule(rule, label)
		if err != nil {
			return nil, err
		}
		requests = append(requests, request)
	}
	return append(requests, nftables.Retire(leftovers)...), nil
}

// Withdraw removes the translator's chains, sets and timeout objects of both
// families as nftables.Hold.Withdraw does. Both families' sets and objects
// go rather than the configured ones alone, so those an instance under
// another configuration left go with the rest.
func (n *natTables) Withdraw() error {
	_, err := n.holder.Withdraw(n.conn, translatorScope)
	return err
}

// Conflicts names the other source translation this node's traffic can meet
// first: every nat chain at the postrouting hook, at natPriority or below, of
// a family this node translates or of inet, which hooks both, but the
// translator's own chain. One past natPriority runs after its chain, which has bound
// every flow it takes by then. They are reported rather than removed. Several
// such chains coexist, the first to translate a connection keeps it, and a tool
// that deleted its neighbors' rules to win that race would break docker, an
// SD-WAN agent or the operator's own ruleset, which is exactly the failure
// internal/kernel's ownership rules exist to avoid.
//
// A host still running legacy iptables rather than iptables-nft is invisible
// here, because the two are separate registries in the kernel. An iptables-nft
// rule is an ordinary nftables table and does show up.
func (n *natTables) Conflicts() ([]string, error) {
	replies, err := n.conn.Dump(nftables.Command(unix.NFT_MSG_GETCHAIN), nftables.PutNfgenmsg(nil, unix.NFPROTO_UNSPEC))
	if err != nil {
		return nil, fmt.Errorf("egress: dump chains: %w", err)
	}
	var out []string
	for _, reply := range replies {
		if len(reply.Data) < nftables.SizeofNfgenmsg {
			continue
		}
		var name string
		switch proto := reply.Data[0]; {
		case proto == unix.NFPROTO_INET:
			name = "inet"
		case proto == unix.NFPROTO_IPV4 && slices.Contains(n.families, egress.FamilyIPv4):
			name = "ip"
		case proto == unix.NFPROTO_IPV6 && slices.Contains(n.families, egress.FamilyIPv6):
			name = "ip6"
		default:
			continue
		}
		table, chain, kind, hook, priority := nftables.DecodeChain(reply)
		own := name == "inet" && table == nftables.Table && chain == ChainName
		if own || kind != "nat" || hook != unix.NF_INET_POST_ROUTING || priority > natPriority {
			continue
		}
		out = append(out, fmt.Sprintf("%s table %s chain %s at priority %d", name, table, chain, priority))
	}
	slices.Sort(out)
	return out, nil
}

// postrouting is the translator's chain, at the source translation hook at
// natPriority
var postrouting = nftables.Chain{Table: nftables.Table, Name: ChainName, Type: "nat", Hook: unix.NF_INET_POST_ROUTING, Priority: natPriority}

// forward is the filter chain at the forward hook, which a forwarded packet
// meets before the translation's, at the priority of the host's own filters
var forward = nftables.Chain{Table: nftables.Table, Name: LimitChain, Type: "filter", Hook: unix.NF_INET_FORWARD, Priority: filterPriority}

// forward6 is the regular chain IPv6's lines at the forward hook sit in,
// which forward's first line sends IPv6's packets on to
var forward6 = regularChain(familyChain(egress.FamilyIPv6))

// dispatchSpec is the comment of forward's first line, which sends IPv6's
// packets on to IPv6's chain
var dispatchSpec = "ipv6 to " + forward6.Name

// dispatchLine is forward's first line. An inet chain meets IPv4 and IPv6
// alone, so an IPv4 packet goes on past it to IPv4's lines and an IPv6 one to
// IPv6's chain, and neither family's lines take a family test at their head,
// which a packet of the other family would otherwise read and fail line by
// line. IPv4's lines sit in forward itself, since a goto costs a packet more
// than the one compare IPv4 makes here.
func dispatchLine() nftables.Line {
	return nftables.Line{Spec: dispatchSpec, Expressions: append(nftables.NFProto(unix.NFPROTO_IPV6), nftables.Goto(forward6.Name))}
}

// translatorChains is the chains in the order desired writes their rules: the
// forward hook's, IPv6's, then the translation's. IPv6's chain is written
// whether or not IPv6 is translated, so forward's first line is the same under
// every configuration.
var translatorChains = []nftables.Chain{forward, forward6, postrouting}

// regularChain is a regular chain by its name, which a packet enters by a
// goto alone: IPv6's, by forward's first line, or a stray one
func regularChain(name string) nftables.Chain {
	return nftables.Chain{Table: nftables.Table, Name: name, Hook: nftables.NoHook}
}

// flowSet is the set the limit rule of family keeps each source's count of
// flows in, a source to an element. Each element keeps the limit of the rule
// that added it, nft_dynset.c copying the rule's connlimit into it, so the
// set's comment names the limit and a set read back under another is remade.
func flowSet(family uint8, limit int) nftables.Set {
	set := nftables.Set{Table: nftables.Table, Name: flowsSet + digit(family), ID: 2, KeyType: nftables.TypeIPv6Addr, KeyLen: net.IPv6len, Flags: unix.NFT_SET_EVAL, Size: setSize,
		Comment: fmt.Sprintf("limit %d", limit)}
	if family == egress.FamilyIPv4 {
		set.ID, set.KeyType, set.KeyLen = 1, nftables.TypeIPv4Addr, net.IPv4len
	}
	return set
}

// untranslatedSources is the interval set of family's sources whose class is
// none, which its pass looks a source up in
func untranslatedSources(family uint8) nftables.Set {
	set := nftables.Set{Table: nftables.Table, Name: untranslatedSet + digit(family), ID: 4, KeyType: nftables.TypeIPv6Addr, KeyLen: net.IPv6len, Flags: unix.NFT_SET_INTERVAL}
	if family == egress.FamilyIPv4 {
		set.ID, set.KeyType, set.KeyLen = 3, nftables.TypeIPv4Addr, net.IPv4len
	}
	return set
}

// newRule is the request writing rule under the label key label
func newRule(rule Rule, label uint32) (nftables.Request, error) {
	line, err := translatorLine(rule, label)
	if err != nil {
		return nftables.Request{}, err
	}
	return nftables.Chain{Table: nftables.Table, Name: rule.chain()}.Rule(unix.NFPROTO_INET, line.Spec, line.Expressions)
}

// setsLabel is whether r, a rule that translates, sets the exit's connection
// label on each flow whose first packet it translates: every Out or Local
// rule does, a class of none's binding aside, where the kernel takes labels,
// but on the flows exit-nodes.md names under "Reloads, down and up"
func (r Rule) setsLabel() bool { return r.Direction != In && !r.None }

// translatorLine's expressions come in the order `nft list ruleset` prints
// them, a rule labelling or reading the exit's label doing so by the conntrack
// key label
func translatorLine(rule Rule, label uint32) (nftables.Line, error) {
	if err := nftables.DeviceName(rule.Interface); err != nil {
		return nftables.Line{}, err
	}
	kind := rule.kind()
	if kind == leaving {
		expressions := nftables.MetaCompare(unix.NFT_META_OIFNAME, unix.NFT_CMP_NEQ, rule.Interface)
		if rule.Sources != "" {
			// what the family's pass takes, a packet out of the mesh from a
			// source whose class is none
			proto := nftFamily(rule.Family)
			expressions = slices.Concat(nftables.MetaCompare(unix.NFT_META_IIFNAME, unix.NFT_CMP_EQ, rule.Interface), expressions, nftables.NFProto(proto),
				[][]byte{nftables.SourceLoad(proto), nftables.Lookup(untranslatedSources(rule.Family), false)})
		}
		// the label's bit set among the flow's labels, which a packet with no
		// flow lacks, as does one of a flow made before any rule set a label,
		// or from Linux 6.18 read one
		expressions = slices.Concat(expressions, [][]byte{
			nftables.CTLoad(label), nftables.Bitwise(exitLabel), nftables.Expression("cmp", nftables.Compare(unix.NFT_CMP_NEQ, make([]byte, len(exitLabel)))),
			nftables.Expression("counter", nil), nftables.Verdict(nftables.Drop)})
		return nftables.Line{Spec: rule.String(), Expressions: expressions}, nil
	}
	proto := nftFamily(rule.Family)
	// A rule that tests the flow's state or its protocol reads it first, so a
	// packet of another state or protocol fails it at its first compare. The
	// translation's chain meets both families, so a rule there reads the
	// family ahead of that. A rule of the forward hook's meets its own
	// family's packets alone: IPv4's past forward's first line, which sends
	// IPv6's on to IPv6's chain.
	head, match, action := protocolRule(rule)
	expressions, family := head, nftables.NFProto(proto)
	if rule.chain() == ChainName {
		expressions, family = slices.Concat(family, head), nil
	}
	if kind == limiting {
		// Only the packet that creates a connection's entry is judged. A UDP
		// flow nothing has answered stays in state new, and nf_conncount ends
		// its walk at the flow's own tuple, before the stale tuples the refused
		// flows leave behind, so a later datagram of a flow admitted at the
		// limit would read their count and be refused.
		expressions = append(expressions, nftables.CTMatch(unix.NFT_CT_STATE, nftables.CTStateNew, unix.NFT_CMP_NEQ)...)
		expressions = append(expressions, nftables.CTMatch(unix.NFT_CT_STATUS, nftables.CTStatusConfirmed, unix.NFT_CMP_EQ)...)
	}
	if rule.Untracked {
		// ct state reads invalid for a packet conntrack gave no entry and
		// untracked for one conntrack does not track, a notrack rule's among
		// them, and nf_nat passes either unchanged.
		expressions = append(expressions, nftables.CTMatch(unix.NFT_CT_STATE, nftables.CTStateInvalid|nftables.CTStateUntracked, unix.NFT_CMP_NEQ)...)
	}
	// Out and In match both interfaces, never one. An outbound rule that
	// checked only the arrival interface would also translate mesh transit,
	// which arrives on the mesh device and leaves by it again, and would
	// rewrite a relayed packet's source to this node. A Local rule matches the
	// departure and its own address, and a packet arriving on the mesh device
	// from that address has met the Out rules first.
	switch rule.Direction {
	case Out:
		expressions = append(expressions, nftables.MetaCompare(unix.NFT_META_IIFNAME, unix.NFT_CMP_EQ, rule.Interface)...)
	case In:
		// A packet this host generated itself has no arrival interface, which
		// nf_tables reports as the empty name rather than as a failure to
		// read, so "iifname != the mesh device" is true of it. Left at that,
		// an inbound rule would translate this node's own mesh traffic to the
		// return source, which for an exit is an address belonging to somebody
		// else. Ruling it out by index says so in one test that means the same
		// thing on a kernel that breaks the rule instead: a locally generated
		// packet reads as interface zero either way.
		expressions = append(expressions, nftables.MetaCompareValue(unix.NFT_META_IIF, unix.NFT_CMP_NEQ, make([]byte, 4))...)
		expressions = append(expressions, nftables.MetaCompare(unix.NFT_META_IIFNAME, unix.NFT_CMP_NEQ, rule.Interface)...)
	}
	departure := unix.NFT_CMP_NEQ
	if rule.Direction == In {
		departure = unix.NFT_CMP_EQ
	}
	expressions = append(expressions, nftables.MetaCompare(unix.NFT_META_OIFNAME, departure, rule.Interface)...)
	// A rule outside the translation's chain reads its family just before it
	// first loads the source into a set of addresses, where only a packet past
	// every compare ahead meets the test. nft prints that load as the source
	// address only after a family test, and refuses the raw load it prints
	// otherwise as the key of a set of addresses, so the listing of such a
	// line would not load back.
	switch {
	case rule.Passes:
		expressions = slices.Concat(expressions, family, [][]byte{nftables.SourceLoad(proto), nftables.Lookup(untranslatedSources(rule.Family), false)})
		family = nil
	case rule.From.IsValid():
		expressions = append(expressions, nftables.SourcePrefix(rule.From)...)
	}
	switch kind {
	case limiting:
		expressions = slices.Concat(expressions, family, [][]byte{nftables.SourceLoad(proto), nftables.ConnectionsOver(flowSet(rule.Family, rule.Limit).Name, uint32(rule.Limit))})
	case timing:
		expressions = append(expressions, attachTimeouts(rule.Family, rule.Timeouts)...)
	case screening:
		expressions = append(expressions, match...)
	}
	if kind.counted() {
		expressions = append(expressions, nftables.Expression("counter", nil))
	}
	switch kind {
	case limiting:
		// The counter counts every refusal, of which the host's rate limit on ICMP
		// errors answers some. Code 1 is IPv6's administratively prohibited, RFC
		// 4443's, and IPv4's host unreachable, which RFC 6888 REQ-11 asks of a NAT
		// refusing a source past its quota, since RFC 1122 section 4.2.3.9 has TCP
		// keep a connection open on it. The kernel gives each from its ICMPX
		// code in the line's own family.
		code := uint8(unix.NFT_REJECT_ICMPX_ADMIN_PROHIBITED)
		if rule.Family == egress.FamilyIPv4 {
			code = unix.NFT_REJECT_ICMPX_HOST_UNREACH
		}
		expressions = append(expressions, nftables.RejectICMPX(code))
	case passing:
		expressions = append(expressions, nftables.Verdict(nftables.Accept))
	case dropping, holding:
		expressions = append(expressions, nftables.Verdict(nftables.Drop))
	case translating:
		if label != 0 && rule.setsLabel() {
			expressions = append(expressions, labelFlow(label)...)
		}
		expressions = append(expressions, translate(rule)...)
	case screening:
		expressions = append(expressions, action)
	}
	return nftables.Line{Spec: rule.String(), Expressions: expressions}, nil
}

// protocolRule is, for a rule taking a packet by its protocol, the expressions
// translatorLine puts ahead of the interfaces and the prefix it matches, those it puts
// after them, and the verdict that ends the rule, past the counter its kind
// keeps
func protocolRule(rule Rule) (head, match [][]byte, action []byte) {
	number := rule.Protocol.Number
	if rule.Drops != NoMessage {
		number = unix.IPPROTO_ICMP
	}
	if number == 0 {
		return nil, nil, nil
	}
	head = nftables.MetaCompareValue(unix.NFT_META_L4PROTO, unix.NFT_CMP_EQ, []byte{number})
	if rule.Protocol.Number != 0 {
		// the direction nf_nat binds a flow's translation in, IP_CT_DIR_ORIGINAL,
		// in one byte. A packet no flow is tracked for has none and fails here,
		// which the rule taking it ahead of this one decides.
		direction := nftables.PutAttrBE32(nil, unix.NFTA_CT_DREG, unix.NFT_REG_1)
		direction = nftables.PutAttrBE32(direction, unix.NFTA_CT_KEY, unix.NFT_CT_DIRECTION)
		head = append(head, nftables.Expression("ct", direction), nftables.Expression("cmp", nftables.Compare(unix.NFT_CMP_EQ, []byte{0})))
	}
	switch {
	case rule.Drops == SourceQuench:
		match = [][]byte{nftables.TransportLoad(0, 1), nftables.Expression("cmp", nftables.Compare(unix.NFT_CMP_EQ, []byte{4}))}
		action = nftables.Verdict(nftables.Drop)
	case rule.Drops == Information:
		match = [][]byte{nftables.TransportLoad(0, 1),
			nftables.Expression("cmp", nftables.Compare(unix.NFT_CMP_GTE, []byte{15})), nftables.Expression("cmp", nftables.Compare(unix.NFT_CMP_LTE, []byte{16}))}
		action = nftables.Verdict(nftables.Drop)
	default:
		// administratively prohibited, RFC 5508 section 6's code 13 in IPv4 and
		// RFC 4443 section 3.1's code 1 in IPv6, both of which the kernel gives
		// for the one ICMPX code
		action = nftables.RejectICMPX(unix.NFT_REJECT_ICMPX_ADMIN_PROHIBITED)
	}
	return head, match, action
}

// attachTimeouts matches a timeout rule's protocol and attaches its object,
// which the kernel does on a flow's first packet alone, leaving a confirmed
// flow's timeouts as they are. UDP to port 53 is not matched, so a query keeps
// the host's timeout, as RFC 4787 REQ-5a lets it.
func attachTimeouts(family uint8, timeouts Timeouts) [][]byte {
	protocol, _ := timeoutPolicy(timeouts)
	out := nftables.MetaCompareValue(unix.NFT_META_L4PROTO, unix.NFT_CMP_EQ, []byte{protocol})
	if timeouts == UDPTimeouts {
		out = append(out, nftables.TransportLoad(udpDestinationOffset, 2),
			nftables.Expression("cmp", nftables.Compare(unix.NFT_CMP_NEQ, binary.BigEndian.AppendUint16(nil, 53))))
	}
	return append(out, nftables.ObjectReference(unix.NFT_OBJECT_CT_TIMEOUT, timeoutName(family, timeouts)))
}

// timeoutName names family's object of timeouts by its protocol and the
// family's digit, one per family, since an object keeps the family it was made
// for (nft_ct_timeout_obj_init). nft lists the name unquoted and reads a bare
// tcp, udp or icmp back as a keyword nft -f refuses, so the digit always ends it.
func timeoutName(family uint8, timeouts Timeouts) string {
	return strings.TrimSuffix(timeouts.String(), "v6") + digit(family)
}

func timeoutObjects(family uint8) []nftables.Timeout {
	var out []nftables.Timeout
	for _, timeouts := range familyTimeouts(family) {
		protocol, policy := timeoutPolicy(timeouts)
		out = append(out, nftables.Timeout{
			Table: nftables.Table, Name: timeoutName(family, timeouts), L3Proto: uint16(nftFamily(family)), L4Proto: protocol, Policy: policy,
		})
	}
	return out
}

// timeoutPolicy is the protocol timeouts names and the seconds of each of its
// states in the order of their CTA_TIMEOUT_ attributes: for TCP SYN_SENT,
// SYN_RECV, ESTABLISHED, FIN_WAIT, CLOSE_WAIT, LAST_ACK, TIME_WAIT, CLOSE,
// SYN_SENT2, RETRANS and UNACK, and for UDP UNREPLIED and REPLIED
func timeoutPolicy(timeouts Timeouts) (protocol uint8, policy []uint32) {
	switch timeouts {
	case UDPTimeouts:
		return unix.IPPROTO_UDP, []uint32{udpUnrepliedTimeout, udpRepliedTimeout}
	case TCPTimeouts:
		return unix.IPPROTO_TCP, []uint32{transitoryTimeout, transitoryTimeout, establishedTimeout, establishedFloor, establishedFloor,
			transitoryTimeout, timeWaitTimeout, closeTimeout, transitoryTimeout, establishedFloor, establishedFloor}
	case ICMPTimeouts:
		return unix.IPPROTO_ICMP, []uint32{icmpTimeout}
	}
	return unix.IPPROTO_ICMPV6, []uint32{icmpTimeout}
}

// exitLabel is the connection labels with labelBit alone set, as the kernel's
// bitmap of native words holds them (nf_conntrack_labels.h)
var exitLabel = func() []byte {
	out := make([]byte, 16)
	binary.NativeEndian.PutUint64(out[labelBit/64*8:], 1<<(labelBit%64))
	return out
}()

// labelFlow sets exitLabel among the labels of the packet's flow by the
// conntrack key label, keeping every other bit, which the kernel does alone on
// an entry made after a rule set a label, or from Linux 6.18 one read a label,
// since only such an entry has room for them
func labelFlow(label uint32) [][]byte {
	immediate := nftables.PutAttrBE32(nil, unix.NFTA_IMMEDIATE_DREG, unix.NFT_REG_1)
	immediate = netlink.PutAttr(immediate, unix.NFTA_IMMEDIATE_DATA|unix.NLA_F_NESTED, netlink.PutAttr(nil, unix.NFTA_DATA_VALUE, exitLabel))
	set := nftables.PutAttrBE32(nil, unix.NFTA_CT_KEY, label)
	set = nftables.PutAttrBE32(set, unix.NFTA_CT_SREG, unix.NFT_REG_1)
	return [][]byte{nftables.Expression("immediate", immediate), nftables.Expression("ct", set)}
}

// translate is the statement that rewrites the source: the address written in
// the configuration, or the one the host's own routes would have used, which
// nf_tables spells as masquerade and decides per packet. A class of none
// translates the source to itself, the binding nf_nat makes for a connection
// no chain at the hook translated, made here so that a chain that runs after
// this one cannot translate it. See natPriority for which chains run after.
func translate(rule Rule) [][]byte {
	proto := nftFamily(rule.Family)
	switch {
	case rule.None:
		return [][]byte{nftables.SourceLoad(proto), nftables.SourceNAT(proto)}
	case !rule.Source.IsValid():
		return [][]byte{nftables.Expression("masq", nil)}
	}
	immediate := nftables.PutAttrBE32(nil, unix.NFTA_IMMEDIATE_DREG, unix.NFT_REG_1)
	immediate = netlink.PutAttr(immediate, unix.NFTA_IMMEDIATE_DATA|unix.NLA_F_NESTED,
		netlink.PutAttr(nil, unix.NFTA_DATA_VALUE, netlink.AddressBytes(rule.Source)))
	return [][]byte{nftables.Expression("immediate", immediate), nftables.SourceNAT(proto)}
}
