// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"cmp"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/nftables"
)

const (
	guardTable     = "ranet3guard"
	guardOwnerFlag = 0x2    // NFT_TABLE_F_OWNER
	guardSrcNAT    = 1 << 4 // IPS_SRC_NAT
)

var guardChains = []nftables.Chain{
	{Table: guardTable, Name: "keep", Type: "nat", Hook: unix.NF_INET_POST_ROUTING, Priority: natPriority + 1},
	{Table: guardTable, Name: "guard", Type: "filter", Hook: unix.NF_INET_POST_ROUTING, Priority: natPriority + 2},
}

type sourceGuard struct {
	conn     *nftables.Conn
	batch    func([]nftables.Request) error
	read     func(*nftables.Conn, []Rule) (string, error)
	families []uint8
	owner    bool
	started  bool
}

func newSourceGuard(families []uint8) (*sourceGuard, error) {
	conn, err := nftables.Dial()
	if err != nil {
		return nil, err
	}
	guard := &sourceGuard{conn: conn, batch: conn.Batch, families: families, owner: true}
	guard.read = guard.Read
	return guard, nil
}

func (g *sourceGuard) Close() error {
	var err error
	if !g.owner {
		var tables map[uint8]uint32
		tables, err = nftables.Tables(g.conn, guardTable)
		if err == nil {
			if _, present := tables[unix.NFPROTO_INET]; present {
				err = g.guardTableHeld(tables)
				if err == nil {
					err = g.conn.Batch([]nftables.Request{nftables.DeleteTable(unix.NFPROTO_INET, guardTable)})
				}
			}
		}
	}
	return errors.Join(err, g.conn.Close())
}

func (g *sourceGuard) guardTableHeld(tables map[uint8]uint32) error {
	if tables[unix.NFPROTO_INET] != 0 {
		return fmt.Errorf("egress: source guard table carries unexpected flags")
	}
	chains, err := nftables.TableChains(g.conn, unix.NFPROTO_INET, guardTable)
	if err != nil {
		return err
	}
	if len(chains) != len(guardChains) || !slices.Contains(chains, guardChains[0].Name) || !slices.Contains(chains, guardChains[1].Name) {
		return fmt.Errorf("egress: source guard table holds unexpected chains")
	}
	return nil
}

func (g *sourceGuard) Apply(rules []Rule) error {
	stale := false
	if !g.started {
		tables, err := nftables.Tables(g.conn, guardTable)
		if err != nil {
			return err
		}
		if flags, present := tables[unix.NFPROTO_INET]; present {
			if g.owner {
				if flags != guardOwnerFlag {
					return fmt.Errorf("egress: source guard table carries unexpected flags")
				}
				if err := g.conn.Batch([]nftables.Request{guardTableRequest(true)}); err != nil {
					return fmt.Errorf("egress: source guard table belongs to another socket: %w", err)
				}
				fault, err := g.read(g.conn, rules)
				if err != nil {
					return err
				}
				if fault == "" {
					g.started = true
					return nil
				}
			} else if err := g.guardTableHeld(tables); err != nil {
				return err
			}
			stale = true
		}
	}
	requests, err := guardBatch(g.families, rules, g.owner)
	if err != nil {
		return err
	}
	if stale {
		requests = append([]nftables.Request{nftables.DeleteTable(unix.NFPROTO_INET, guardTable)}, requests...)
	}
	err = g.batch(requests)
	var refused *nftables.Refused
	flagRequest := 0
	if stale {
		flagRequest++
	}
	if g.owner && !g.started && errors.As(err, &refused) && refused.Request == flagRequest && (errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EINVAL)) {
		g.owner = false
		slog.Warn("egress source guard has no owner flag, so a ruleset flush can remove its protection")
		requests, err = guardBatch(g.families, rules, false)
		if err != nil {
			return err
		}
		if stale {
			requests = append([]nftables.Request{nftables.DeleteTable(unix.NFPROTO_INET, guardTable)}, requests...)
		}
		err = g.batch(requests)
	}
	if err != nil {
		if !errors.As(err, &refused) {
			if fault, readErr := g.read(g.conn, rules); readErr == nil && fault == "" {
				g.started = true
				return nil
			}
		}
		return fmt.Errorf("egress: write source guard: %w", err)
	}
	g.started = true
	return nil
}

func (g *sourceGuard) Read(conn *nftables.Conn, rules []Rule) (string, error) {
	tables, err := nftables.Tables(conn, guardTable)
	if err != nil {
		return "", err
	}
	flags, present := tables[unix.NFPROTO_INET]
	if !present {
		return "the source guard table is missing", nil
	}
	want := uint32(0)
	if g.owner {
		want = guardOwnerFlag
	}
	if flags != want {
		return fmt.Sprintf("the source guard table carries flags %#x, want %#x", flags, want), nil
	}
	contents := guardContents(g.families, rules)
	read, err := contents.Read(conn, map[uint8]uint32{unix.NFPROTO_INET: 0}, unix.NFPROTO_INET, contents.Scope())
	if err != nil {
		return "", err
	}
	fault := read.Fault
	for _, chain := range guardChains {
		if !slices.Contains(read.Chains, chain.Name) {
			return fmt.Sprintf("the source guard chain %s is missing", chain.Name), nil
		}
	}
	if len(read.Chains) != len(guardChains) {
		return "the source guard holds an unexpected chain", nil
	}
	if fault != "" {
		return fault, nil
	}
	lines, err := guardLines(rules)
	if err != nil {
		return "", err
	}
	for i, chain := range guardChains {
		want := []nftables.Line(nil)
		if i == 1 {
			want = lines
		}
		lineFault, err := nftables.ChainFault(chain.Name, want, read.Rules)
		if err != nil {
			return "", err
		}
		fault = cmp.Or(fault, lineFault)
	}
	return fault, nil
}

func guardContents(families []uint8, rules []Rule) nftables.Contents {
	contents := nftables.Contents{Chains: guardChains, Elements: make(map[string][]nftables.Interval)}
	for _, family := range families {
		set := untranslatedSources(family)
		set.Table = guardTable
		contents.Sets = append(contents.Sets, set)
		if i := slices.IndexFunc(rules, func(r Rule) bool { return r.Family == family && r.Passes }); i >= 0 {
			contents.Elements[set.Name] = nftables.Prefixes(rules[i].Sources.Prefixes())
		} else {
			contents.Elements[set.Name] = nil
		}
	}
	return contents
}

func guardLines(rules []Rule) ([]nftables.Line, error) {
	var lines []nftables.Line
	for _, family := range []uint8{egress.FamilyIPv4, egress.FamilyIPv6} {
		pass := slices.IndexFunc(rules, func(r Rule) bool { return r.Family == family && r.Passes })
		if pass >= 0 {
			r := rules[pass]
			if err := nftables.DeviceName(r.Interface); err != nil {
				return nil, err
			}
			set := untranslatedSources(family)
			set.Table = guardTable
			proto := nftFamily(family)
			expressions := slices.Concat(nftables.MetaCompare(unix.NFT_META_IIFNAME, unix.NFT_CMP_EQ, r.Interface), nftables.MetaCompare(unix.NFT_META_OIFNAME, unix.NFT_CMP_NEQ, r.Interface), nftables.NFProto(proto), [][]byte{nftables.SourceLoad(proto), nftables.Lookup(set, false), nftables.Verdict(nftables.Accept)})
			lines = append(lines, nftables.Line{Spec: r.String() + " source guard exception", Expressions: expressions})
		}
		first := slices.IndexFunc(rules, func(r Rule) bool {
			return r.Family == family && r.Direction == Out && (r.kind() == translating || r.Passes)
		})
		if first >= 0 {
			r := rules[first]
			expressions := slices.Concat(nftables.MetaCompare(unix.NFT_META_IIFNAME, unix.NFT_CMP_EQ, r.Interface), nftables.MetaCompare(unix.NFT_META_OIFNAME, unix.NFT_CMP_NEQ, r.Interface), nftables.NFProto(nftFamily(family)), nftables.CTMatch(unix.NFT_CT_STATE, nftables.CTStateInvalid|nftables.CTStateUntracked, unix.NFT_CMP_NEQ), nftables.CountedDrop())
			lines = append(lines, nftables.Line{Spec: "out via " + r.Interface + " " + egress.FamilyName(family) + " untracked source guard drop", Expressions: expressions})
		}
		for _, r := range rules {
			if r.Family != family || r.None || r.kind() != translating || r.Direction == In {
				continue
			}
			if err := nftables.DeviceName(r.Interface); err != nil {
				return nil, err
			}
			expressions := [][]byte(nil)
			if r.Direction == Out {
				expressions = append(expressions, nftables.MetaCompare(unix.NFT_META_IIFNAME, unix.NFT_CMP_EQ, r.Interface)...)
			}
			expressions = slices.Concat(expressions, nftables.MetaCompare(unix.NFT_META_OIFNAME, unix.NFT_CMP_NEQ, r.Interface), nftables.NFProto(nftFamily(family)))
			if r.From.IsValid() {
				expressions = append(expressions, nftables.SourcePrefix(r.From)...)
			}
			expressions = slices.Concat(expressions, nftables.CTMatch(unix.NFT_CT_STATUS, guardSrcNAT, unix.NFT_CMP_EQ), nftables.CountedDrop())
			lines = append(lines, nftables.Line{Spec: r.String() + " without source nat dropped", Expressions: expressions})
		}
	}
	return lines, nil
}

func guardTableRequest(owner bool) nftables.Request {
	flags := uint32(0)
	if owner {
		flags = guardOwnerFlag
	}
	body := netlink.PutAttrString(nftables.PutNfgenmsg(nil, unix.NFPROTO_INET), unix.NFTA_TABLE_NAME, guardTable)
	body = nftables.PutAttrBE32(body, unix.NFTA_TABLE_FLAGS, flags)
	return nftables.Request{Kind: nftables.Command(unix.NFT_MSG_NEWTABLE), Flags: unix.NLM_F_CREATE, Body: body}
}

func guardBatch(families []uint8, rules []Rule, owner bool) ([]nftables.Request, error) {
	requests := []nftables.Request{guardTableRequest(owner)}
	for _, chain := range guardChains {
		requests = append(requests, chain.Create(unix.NFPROTO_INET), chain.Flush(unix.NFPROTO_INET))
	}
	contents := guardContents(families, rules)
	for _, set := range contents.Sets {
		filled, err := set.Replace(unix.NFPROTO_INET, contents.Elements[set.Name])
		if err != nil {
			return nil, err
		}
		requests = append(requests, filled...)
	}
	lines, err := guardLines(rules)
	if err != nil {
		return nil, err
	}
	for _, line := range lines {
		request, err := guardChains[1].Rule(unix.NFPROTO_INET, line.Spec, line.Expressions)
		if err != nil {
			return nil, err
		}
		requests = append(requests, request)
	}
	return requests, nil
}
