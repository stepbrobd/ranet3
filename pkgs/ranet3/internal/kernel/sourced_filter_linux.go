// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/nftables"
)

var sourcedChain = nftables.Chain{Table: nftables.Table, Name: "sourced", Type: "filter", Hook: unix.NF_INET_FORWARD, Priority: fallbackPriority}
var sourcedContents = nftables.Contents{Chains: []nftables.Chain{sourcedChain}}
var sourcedScope = nftables.Scope{Chains: []string{sourcedChain.Name}}

type sourcedFilter struct {
	to, from []netip.Prefix
	tun      string
}

func (s sourcedFilter) lines() []nftables.Line {
	var lines []nftables.Line
	out := slices.Concat(nftables.NFProto(unix.NFPROTO_IPV6), nftables.MetaCompare(unix.NFT_META_OIFNAME, unix.NFT_CMP_NEQ, s.tun),
		nftables.MetaCompare(unix.NFT_META_OIFNAME, unix.NFT_CMP_NEQ, Loopback))
	lines = append(lines, nftables.Line{
		Spec: fmt.Sprintf("iifname %s meta mark 0 oifname != %s drop", s.tun, s.tun),
		Expressions: slices.Concat(out, nftables.MetaCompare(unix.NFT_META_IIFNAME, unix.NFT_CMP_EQ, s.tun),
			nftables.MetaCompareValue(unix.NFT_META_MARK, unix.NFT_CMP_EQ, binary.NativeEndian.AppendUint32(nil, 0)), nftables.CountedDrop()),
	})
	for _, to := range s.to {
		for _, from := range s.from {
			lines = append(lines, nftables.Line{
				Spec:        fmt.Sprintf("ip6 saddr %s ip6 daddr %s oifname != %s drop", from, to, s.tun),
				Expressions: slices.Concat(out, nftables.SourcePrefix(from), nftables.DestinationPrefix(to), nftables.CountedDrop()),
			})
		}
	}
	return lines
}

func (p *netlinkPlatform) standSourcedFilter(tun string, to, from []netip.Prefix) error {
	for _, prefix := range to {
		if !slices.Contains(p.sourcedFilterTo, prefix) {
			p.sourcedFilterTo = append(p.sourcedFilterTo, prefix)
		}
	}
	for _, prefix := range from {
		if !slices.Contains(p.sourcedFilterFrom, prefix) {
			p.sourcedFilterFrom = append(p.sourcedFilterFrom, prefix)
		}
	}
	s := sourcedFilter{to: p.sourcedFilterTo, from: p.sourcedFilterFrom, tun: tun}
	if err := nftables.DeviceName(tun); err != nil {
		return err
	}
	conn, err := nftables.Dial()
	if err != nil {
		return err
	}
	defer conn.Close()
	read := func() (nftables.Readback, error) {
		tables, err := nftables.Tables(conn, nftables.Table)
		if err != nil {
			return nftables.Readback{}, err
		}
		return sourcedContents.Read(conn, tables, unix.NFPROTO_INET, sourcedScope)
	}
	lines := s.lines()
	current, err := read()
	if err != nil {
		return err
	}
	fault, err := nftables.ChainFault(sourcedChain.Name, lines, current.Rules)
	if err != nil {
		return err
	}
	if current.Fault != "" || !slices.Contains(current.Chains, sourcedChain.Name) || fault != "" {
		requests := sourcedContents.Rewrite(unix.NFPROTO_INET, current.Stale, nil)
		for _, line := range lines {
			rule, err := sourcedChain.Rule(unix.NFPROTO_INET, line.Spec, line.Expressions)
			if err != nil {
				return err
			}
			requests = append(requests, rule)
		}
		if err := p.sourcedFilterHeld.Write(conn, requests); err != nil {
			return fmt.Errorf("write sourced forward refusal: %w", err)
		}
		current, err = read()
		if err != nil {
			return err
		}
		fault, err = nftables.ChainFault(sourcedChain.Name, lines, current.Rules)
		if err != nil {
			return err
		}
	}
	if current.Fault != "" || !slices.Contains(current.Chains, sourcedChain.Name) || fault != "" {
		return fmt.Errorf("sourced forward refusal did not read back: %s %s", current.Fault, fault)
	}
	if err := p.sourcedFilterHeld.Found(conn); err != nil {
		return err
	}
	return nil
}

func (p *netlinkPlatform) clearSourcedFilter() error {
	conn, err := nftables.Dial()
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := p.sourcedFilterHeld.Withdraw(conn, sourcedScope); err != nil {
		return err
	}
	p.sourcedFilterTo, p.sourcedFilterFrom = nil, nil
	return nil
}
