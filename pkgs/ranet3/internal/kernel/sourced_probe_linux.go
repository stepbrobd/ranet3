// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"errors"
	"fmt"
	"slices"
	"syscall"
)

func (p *netlinkPlatform) sourcedProbeArrivals() ([]string, error) {
	links, err := p.conn.execute(syscall.RTM_GETLINK, syscall.NLM_F_DUMP, make([]byte, syscall.SizeofIfInfomsg))
	if err != nil {
		return nil, fmt.Errorf("read sourced probe interfaces: %w", err)
	}
	arrivals := []string{linuxLoopback}
	for _, message := range links {
		if message.Kind != syscall.RTM_NEWLINK || len(message.Data) < syscall.SizeofIfInfomsg {
			continue
		}
		link := decodeLink(message)
		if link.flags&syscall.IFF_UP != 0 && link.index != p.index && link.name != linuxLoopback {
			arrivals = append(arrivals, link.name)
		}
	}
	return arrivals, nil
}

func (p *netlinkPlatform) verifySourcedProbes(r *Reconciler, reads []RouteRead, expected []SourcedAnswer) error {
	if len(reads) == 0 {
		return nil
	}
	answers, err := p.lookups(reads)
	if err != nil {
		return fmt.Errorf("probe sourced admission: %w", err)
	}
	if len(answers) != len(reads) {
		return fmt.Errorf("sourced admission probes returned incomplete answers")
	}
	for i, answer := range answers {
		good := false
		switch expected[i].Kind {
		case "tunnel":
			good = answer.Err == nil && answer.Route.Table == uint32(r.table.Sourced.ID) &&
				answer.Route.Type == "unicast" && len(answer.Route.NextHops) != 0
			for _, hop := range answer.Route.NextHops {
				good = good && hop.Device == r.rt.Interface && !hop.Dead && !hop.LinkDown
			}
		case "main":
			good = answer.Err == nil && answer.Route.Table == 254 && answer.Route.Prefix == expected[i].MainPrefix &&
				!slices.ContainsFunc(answer.Route.NextHops, func(hop NextHop) bool { return hop.Gateway.IsValid() })
		case "refused":
			good = errors.Is(answer.Err, syscall.ENETUNREACH) || errors.Is(answer.Err, syscall.EHOSTUNREACH) ||
				errors.Is(answer.Err, syscall.EACCES) || errors.Is(answer.Err, syscall.EINVAL)
			if answer.Err == nil {
				good = answer.Route.Type == "unreachable" || answer.Route.Type == "prohibit" || answer.Route.Type == "blackhole"
			}
			// main's route through a router, which the check refuses
			good = good || answer.Err == nil && answer.Route.Table == 254 && answer.Route.Prefix == expected[i].MainPrefix &&
				len(answer.Route.NextHops) != 0 && !slices.ContainsFunc(answer.Route.NextHops, func(hop NextHop) bool { return !hop.Gateway.IsValid() })
		}
		if !good {
			return fmt.Errorf("sourced admission kernel probe %d disagrees with destination-first selection", i)
		}
	}
	return nil
}
