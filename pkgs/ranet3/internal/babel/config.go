// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

package babel

import (
	"crypto/rand"
	"fmt"
	"net/netip"
	"time"

	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/schema"
)

// Config is the cap.babel capability, parsed straight out of the file: the
// timers this speaker runs on and the cost it puts on a link. Every field left
// out keeps the speaker's own default, so a node that writes the block at all
// is changing one thing rather than restating all of them.
type Config struct {
	Hello  schema.Duration `yaml:"hello,omitempty" json:"hello,omitempty" toml:"hello,omitempty"`
	Update schema.Duration `yaml:"update,omitempty" json:"update,omitempty" toml:"update,omitempty"`
	// Quality names the estimator turning Hello loss into a cost, spelled as
	// BIRD spells it: "etx", or "none" to leave this node's own Hello loss out
	// of the rxcost it advertises and of the cost it takes from each
	// neighbor's report.
	Quality LinkQuality `yaml:"quality,omitempty" json:"quality,omitempty" toml:"quality,omitempty"`
	// Cost is the link cost, named after the BIRD babel interface options it
	// mirrors: a fixed rx cost plus up to rtt.weight scaled linearly between
	// rtt.min and rtt.max, and the extra block's amount for each neighbor. Each
	// of the four numbers keeps the speaker's default on its own, so writing one
	// of them leaves the other three alone.
	Cost CostOptions `yaml:"cost,omitempty" json:"cost,omitzero" toml:"cost,omitempty"`
	// Margin is the switching margin: a route replaces the selected one only
	// where its cost is lower and its smoothed cost is lower by more than
	// Margin. It is a pointer because 0 is a margin a file writes and the
	// default is not.
	Margin *uint16 `yaml:"margin,omitempty" json:"margin,omitempty" toml:"margin,omitempty"`
}

// Runtime is the half the speaker is handed rather than told: the router id
// and the link-local address it speaks from, which are generated when nothing
// names them, and the largest packet it sends. None of them is a fact an
// operator writes down, so none of them is in the capability.
type Runtime struct {
	RouterID      [8]byte
	LinkLocalAddr netip.Addr
	// PacketSize is the maximum Babel UDP payload, its four-byte protocol
	// header included.
	PacketSize int
	// Events records what the speaker decides, each kind under Events on the debug page, pkgs/raweb3/pages/docs/development/debug.md
	// nil records nothing
	Events *events.Bus
	// ProbeAcked hears every Ack the speaker receives, with the session it came through and the nonce it carries
	// whoever calls Speaker.Probe matches each to its own probes
	// it runs on the session's receive path once the speaker's lock is released
	// two sessions may report at once
	// it may call the speaker and must not block
	// nil hears nothing
	ProbeAcked func(peer *netstack.Peer, nonce uint16)
	// NoTransit advertises only what this node originates, where cap.transit is off
	// it is read while a packet is built, so it is fixed for the speaker's life
	NoTransit bool
	// Organization is this node's own, which cap.babel cost.extra foreign charges every other one against
	Organization string
}

// HelloInterval and UpdateInterval are the intervals in force, the default
// filled in where the file left the field out. Two configurations have to be
// compared through these rather than as they were written: an omitted interval
// and one spelled out as its own default describe the same speaker.
func (c Config) HelloInterval() time.Duration {
	if c.Hello == 0 {
		// The RFC 8966 Appendix B default, and BIRD's.
		return 4 * time.Second
	}
	return c.Hello.Duration()
}

func (c Config) UpdateInterval() time.Duration {
	if c.Update == 0 {
		// Cap before multiplying, including for invalid very large inputs.
		return 4 * min(c.HelloInterval(), maxUpdateInterval/4)
	}
	return c.Update.Duration()
}

// CostEffective is the link cost in force, each omitted field filled in with
// the package default and the estimator carried into it from the block above.
func (c Config) CostEffective() CostParams {
	cost := c.Cost.Params()
	cost.Quality = c.Quality
	return cost
}

// MarginEffective is the switching margin in force, defaultMargin where the
// file left it out.
func (c Config) MarginEffective() uint16 {
	if c.Margin == nil {
		return defaultMargin
	}
	return *c.Margin
}

// Effective is the speaker a block describes, every omitted field filled in.
// A reload compares two configurations through this rather than as they were
// written, since an omitted field and one spelled out as its own default
// describe the same speaker.
type Effective struct {
	Hello  time.Duration
	Update time.Duration
	Cost   CostParams
	Margin uint16
}

func (c Config) Effective() Effective {
	return Effective{Hello: c.HelloInterval(), Update: c.UpdateInterval(), Cost: c.CostEffective(), Margin: c.MarginEffective()}
}

// Validate checks the capability, defaults included, so a bad rx cost fails
// where the file is read rather than at speaker construction.
func (c Config) Validate() error {
	// Named one at a time, and by the interval in force rather than as the
	// file spells it: update defaults to four hellos, so a hello an operator
	// wrote is refused through update as often as through itself, and a
	// message naming neither field nor value says nothing about which line to
	// change.
	for _, named := range []struct {
		field    string
		interval time.Duration
		longest  time.Duration
	}{{"hello", c.HelloInterval(), maxInterval}, {"update", c.UpdateInterval(), maxUpdateInterval}} {
		// the wire names it in centiseconds as an upper bound, RFC 8966 section 4.6.5, so a part of one would be named shorter than it is
		if named.interval < 10*time.Millisecond || named.interval > named.longest || named.interval%(10*time.Millisecond) != 0 {
			return fmt.Errorf("babel: cap.babel %s must be a whole number of centiseconds between 10ms and %s, not %s",
				named.field, named.longest, named.interval)
		}
	}
	// Only these two have a spelling. The speaker runs any other value as
	// none while the marshaller writes it as etx, so the file a node renders
	// would describe another speaker than the one it runs.
	if c.Quality != LinkQualityETX && c.Quality != LinkQualityNone {
		return fmt.Errorf("babel: cap.babel quality %d is not etx or none", c.Quality)
	}
	cost := c.CostEffective()
	if cost.RTT.Min < 0 || cost.RTT.Max < cost.RTT.Min {
		return fmt.Errorf("babel: cap.babel cost rtt min %s is negative or larger than rtt max %s", cost.RTT.Min, cost.RTT.Max)
	}
	// A link whose cost saturates is a link a neighbor cannot use at all, so a
	// configuration that reaches infinity at rtt max is rejected rather than
	// silently making the peer unreachable.
	if cost.RxCost == 0 || saturatingAdd(cost.RxCost, cost.RTT.Weight) == MetricInfinity {
		return fmt.Errorf("babel: cap.babel cost rx %d plus rtt weight %d must be between 1 and %d",
			cost.RxCost, cost.RTT.Weight, MetricInfinity-1)
	}
	if margin := c.MarginEffective(); margin == MetricInfinity {
		return fmt.Errorf("babel: cap.babel margin %d is more than %d", margin, MetricInfinity-1)
	}
	return c.Cost.Extra.Validate()
}

// resolve fills in what the speaker was not given: a random router id and a
// random link-local address, a packet size every session carries, and a
// ProbeAcked that hears nothing.
func (r Runtime) resolve() (Runtime, error) {
	if r.RouterID == ([8]byte{}) {
		r.RouterID = randomRouterID(rand.Read)
	}
	if !r.LinkLocalAddr.IsValid() {
		r.LinkLocalAddr = randomLinkLocal()
	}
	if r.PacketSize == 0 {
		r.PacketSize = defaultPacketSize
	}
	if r.ProbeAcked == nil {
		r.ProbeAcked = func(*netstack.Peer, uint16) {}
	}
	if !r.LinkLocalAddr.Is6() || !r.LinkLocalAddr.IsLinkLocalUnicast() || r.LinkLocalAddr.Zone() != "" {
		return r, fmt.Errorf("babel: local address must be an unzoned IPv6 link-local address")
	}
	// A full IPv6 Update with its Router-Id and a source prefix must fit in one
	// packet: 4 header, 12 Router-Id, 28 Update, 19 Source Prefix sub-TLV.
	if r.PacketSize < 63 || r.PacketSize > 65535-udpHeaderLen {
		return r, fmt.Errorf("babel: packet size must be between 63 and %d", 65535-udpHeaderLen)
	}
	return r, nil
}

func randomRouterID(read func([]byte) (int, error)) [8]byte {
	var id [8]byte
	for {
		read(id[:])
		if ValidRouterID(id) {
			return id
		}
	}
}

func randomLinkLocal() netip.Addr {
	var b [16]byte
	b[0], b[1] = 0xfe, 0x80
	rand.Read(b[8:])
	return netip.AddrFrom16(b)
}
