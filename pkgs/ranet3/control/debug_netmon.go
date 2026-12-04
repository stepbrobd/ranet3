// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"io"
	"net/netip"
	"strings"
	"time"
)

// PathDebugNetmon is the host's network as the node's network watch reads it
const PathDebugNetmon = PathDebug + "netmon"

func init() {
	debugRead(PathDebugNetmon, "netmon", NetmonSource.DebugNetmon)
}

// NetmonSource is a Source that watches the host's network
type NetmonSource interface {
	DebugNetmon() NetmonInfo
}

// NetmonInfo is the network watch's latest reading and the last change it acted on
type NetmonInfo struct {
	// Watching is false on a platform without a network watch, which leaves the rest empty
	Watching bool           `json:"watching"`
	Families []NetmonFamily `json:"families,omitempty"`
	// ReadAt is when the watch last read the host whole, and ReadAgo how long before the answer
	ReadAt  time.Time `json:"read_at,omitzero"`
	ReadAgo Duration  `json:"read_ago,omitzero"`
	// ReadFailing is present while the watch's reads of the host fail, which leaves the families as ReadAt found them
	ReadFailing *NetmonReadFailing `json:"read_failing,omitempty"`
	// LastChange is absent before the first
	LastChange *NetmonChange `json:"last_change,omitempty"`
}

// NetmonReadFailing is the watch's reads failing now, which it reads again on a backoff
type NetmonReadFailing struct {
	Since    time.Time `json:"since"`
	Failures int       `json:"failures"`
	Err      string    `json:"err"`
}

// NetmonDefault is the host's own default route of one family, empty where it has none
type NetmonDefault struct {
	Interface string `json:"interface,omitempty"`
	// Gateway is absent where the route leaves through a link
	Gateway netip.Addr `json:"gateway,omitzero"`
}

func (d NetmonDefault) String() string {
	switch {
	case d.Interface == "":
		return "none"
	case !d.Gateway.IsValid():
		return d.Interface
	}
	return d.Interface + " via " + d.Gateway.String()
}

// NetmonFamily is one family outside the mesh, the global unicast addresses of its up interfaces among it
type NetmonFamily struct {
	Family    string        `json:"family"`
	Default   NetmonDefault `json:"default"`
	Addresses []netip.Addr  `json:"addresses"`
	// Links is each up interface outside the mesh with its addresses of the family under their lengths, which internal/kernel's
	// NetworkFamily says per platform
	Links []NetmonLink `json:"links,omitempty"`
}

// NetmonLink is one up interface outside the mesh with its addresses of one family under their lengths
type NetmonLink struct {
	Name     string         `json:"name"`
	Prefixes []netip.Prefix `json:"prefixes,omitempty"`
	// Peers is the far end of each point-to-point address
	Peers []netip.Prefix `json:"peers,omitempty"`
}

// NetmonChange is one change the watch signaled, which a move of a default or an address answers by probing every session and waking every dialer
type NetmonChange struct {
	At time.Time `json:"at"`
	// Ago is how long before the answer it happened
	Ago      Duration             `json:"ago"`
	Families []NetmonFamilyChange `json:"families"`
}

// NetmonFamilyChange lists the moves in one family
type NetmonFamilyChange struct {
	Family string `json:"family"`
	// DefaultWas and Default are present where the default moved
	DefaultWas *NetmonDefault `json:"default_was,omitempty"`
	Default    *NetmonDefault `json:"default,omitempty"`
	Added      []netip.Addr   `json:"added,omitempty"`
	Removed    []netip.Addr   `json:"removed,omitempty"`
	// Links is the family's links after the change, present where a link came, went or moved a prefix or a far end
	Links []NetmonLink `json:"links,omitzero"`
}

// Netmon reads the host's network as the daemon's watch last read it
func (c *Client) Netmon() (NetmonInfo, error) { return read[NetmonInfo](c, PathDebugNetmon) }

// RenderNetmon writes each family's default, addresses and links, when the watch read them and whether its reads fail, then the
// last change by what moved
func RenderNetmon(w io.Writer, info NetmonInfo) {
	if !info.Watching {
		pairs(w, [][]string{{"Watching", "no, this platform has no network watch"}})
		return
	}
	var rows [][]string
	for _, family := range info.Families {
		name := familyLabel(family.Family)
		rows = append(rows,
			[]string{name + " default", family.Default.String()},
			[]string{name + " addresses", addressText(family.Addresses)})
		if len(family.Links) > 0 {
			rows = append(rows, []string{name + " links", linkText(family.Links)})
		}
	}
	if !info.ReadAt.IsZero() {
		rows = append(rows, []string{"Read", sinceText(time.Duration(info.ReadAgo)) + " ago, at " + info.ReadAt.UTC().Format(time.DateTime) + " UTC"})
	}
	if failing := info.ReadFailing; failing != nil {
		rows = append(rows, []string{"Read failing", "since " + failing.Since.UTC().Format(time.DateTime) + " UTC, " +
			countOf(failing.Failures, "failed read") + ", " + failing.Err})
	}
	if info.LastChange == nil {
		rows = append(rows, []string{"Changed", "not since the watch started"})
		pairs(w, rows)
		return
	}
	change := info.LastChange
	rows = append(rows, []string{"Changed", sinceText(time.Duration(change.Ago)) + " ago, at " + change.At.UTC().Format(time.DateTime) + " UTC"})
	for _, family := range change.Families {
		name := familyLabel(family.Family)
		if family.Default != nil && family.DefaultWas != nil {
			rows = append(rows, []string{name + " default", "now " + family.Default.String() + ", was " + family.DefaultWas.String()})
		}
		if len(family.Added) > 0 {
			rows = append(rows, []string{name + " added", addressText(family.Added)})
		}
		if len(family.Removed) > 0 {
			rows = append(rows, []string{name + " removed", addressText(family.Removed)})
		}
		if family.Links != nil {
			links := "now none"
			if len(family.Links) > 0 {
				links = "now " + linkText(family.Links)
			}
			rows = append(rows, []string{name + " links", links})
		}
	}
	pairs(w, rows)
}

// linkText spells each link as its name, its prefixes and its far ends, the links apart by a comma
func linkText(links []NetmonLink) string {
	text := make([]string, 0, len(links))
	for _, link := range links {
		words := []string{link.Name}
		for _, prefix := range link.Prefixes {
			words = append(words, prefix.String())
		}
		for _, peer := range link.Peers {
			words = append(words, "far end", peer.String())
		}
		text = append(text, strings.Join(words, " "))
	}
	return strings.Join(text, ", ")
}

// familyLabel cases a family name as the acronym it is
func familyLabel(family string) string { return strings.Replace(family, "ip", "IP", 1) }

func addressText(addresses []netip.Addr) string {
	if len(addresses) == 0 {
		return "none"
	}
	text := make([]string, 0, len(addresses))
	for _, address := range addresses {
		text = append(text, address.String())
	}
	return strings.Join(text, " ")
}
