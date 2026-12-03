// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"fmt"
	"time"

	"ranet3.com/pkgs/ranet3/esp"
	"ranet3.com/pkgs/ranet3/schema"
)

// Crypto is the cap.crypto capability as the file writes it
// it holds how long a key lives, how far out of order a packet may arrive and which transforms a session negotiates
// every value but the replay window reaches a session this package builds, and the replay window reaches the ESP tunnel that internal/client builds for the Child SA
// both ends capture the window when the Child SA is set up
// an explicit zero turns a rekey off and an absent timing takes the default
// so each timing is a pointer
// an empty list is refused and an absent one runs the defaults
// so a list needs no pointer
type Crypto struct {
	// Replay is the ESP receive window in packets, esp.DefaultReplayWindow when omitted
	// an explicit 0 turns replay checking off
	// the default is wider than the interoperable minimum
	// a multicore sender reorders bursts by more than 32 before they reach userspace
	Replay *uint32   `yaml:"replay,omitempty" json:"replay,omitempty" toml:"replay,omitempty"`
	Rekey  Rekey     `yaml:"rekey,omitempty" json:"rekey,omitzero" toml:"rekey,omitempty"`
	IKE    IKESuites `yaml:"ike,omitempty" json:"ike,omitzero" toml:"ike,omitempty"`
	ESP    ESPSuites `yaml:"esp,omitempty" json:"esp,omitzero" toml:"esp,omitempty"`
}

// Rekey is when a key is replaced. A rekey runs before its interval expires:
// Margin is always subtracted and Jitter is independently randomized from zero
// through its value, so a fleet does not rekey in lockstep.
type Rekey struct {
	Child  *schema.Duration `yaml:"child,omitempty" json:"child,omitempty" toml:"child,omitempty"`
	Bytes  uint64           `yaml:"bytes,omitempty" json:"bytes,omitempty" toml:"bytes,omitempty"`
	IKE    *schema.Duration `yaml:"ike,omitempty" json:"ike,omitempty" toml:"ike,omitempty"`
	Margin *schema.Duration `yaml:"margin,omitempty" json:"margin,omitempty" toml:"margin,omitempty"`
	Jitter *schema.Duration `yaml:"jitter,omitempty" json:"jitter,omitempty" toml:"jitter,omitempty"`
	Retry  Retry            `yaml:"retry,omitempty" json:"retry,omitzero" toml:"retry,omitempty"`
}

// Retry is the capped exponential backoff after a rekey fails, which for the
// Child SA holds back the next exchange whichever path asks for it.
type Retry struct {
	First *schema.Duration `yaml:"first,omitempty" json:"first,omitempty" toml:"first,omitempty"`
	Max   *schema.Duration `yaml:"max,omitempty" json:"max,omitempty" toml:"max,omitempty"`
}

func (c Crypto) ReplayWindow() uint32 {
	if c.Replay == nil {
		return esp.DefaultReplayWindow
	}
	return *c.Replay
}

func (c Crypto) ChildInterval() time.Duration { return interval(c.Rekey.Child, DefaultChildRekey) }
func (c Crypto) ChildByteLimit() uint64       { return c.Rekey.Bytes }
func (c Crypto) IKEInterval() time.Duration   { return interval(c.Rekey.IKE, DefaultIKERekey) }
func (c Crypto) Margin() time.Duration        { return interval(c.Rekey.Margin, DefaultRekeyMargin) }
func (c Crypto) Jitter() time.Duration        { return interval(c.Rekey.Jitter, DefaultRekeyJitter) }
func (c Crypto) RetryFirst() time.Duration    { return interval(c.Rekey.Retry.First, DefaultRetryFirst) }
func (c Crypto) RetryMax() time.Duration      { return interval(c.Rekey.Retry.Max, DefaultRetryMax) }

// Timing is the rekey schedule a session runs under c
func (c Crypto) Timing() RekeyTiming {
	return RekeyTiming{ChildRekeyInterval: c.ChildInterval(), ChildByteLimit: c.ChildByteLimit(), IKERekeyInterval: c.IKEInterval(), RekeyMargin: c.Margin(), RekeyJitter: c.Jitter(),
		RekeyRetryInitial: c.RetryFirst(), RekeyRetryMax: c.RetryMax()}
}

// RekeyTiming is a session's rekey schedule: each SA's lifetime, which its scheduled rekey runs ahead of by the margin and a jitter drawn up to RekeyJitter, zero for an SA with no scheduled rekey,
// and the capped exponential backoff after a failed rekey, which for the Child SA holds back the next exchange whichever path asks for it, zero for both delays leaving Run the defaults
type RekeyTiming struct {
	ChildRekeyInterval time.Duration
	ChildByteLimit     uint64
	IKERekeyInterval   time.Duration
	RekeyMargin        time.Duration
	RekeyJitter        time.Duration
	RekeyRetryInitial  time.Duration
	RekeyRetryMax      time.Duration
}

// validate refuses a timing a session could not run, which InitiateContext and NewResponder check before any packet
func (t RekeyTiming) validate() error {
	if t.ChildRekeyInterval < 0 || t.IKERekeyInterval < 0 {
		return fmt.Errorf("ike: rekey intervals must be nonnegative when set")
	}
	if t.RekeyMargin < 0 || t.RekeyJitter < 0 {
		return fmt.Errorf("ike: rekey margin and jitter must be nonnegative")
	}
	if t.RekeyMargin == 0 && (t.ChildRekeyInterval > 0 || t.IKERekeyInterval > 0) {
		return fmt.Errorf("ike: rekey margin must be positive when an interval is enabled")
	}
	if !validRekeyTiming(t.ChildRekeyInterval, t.RekeyMargin, t.RekeyJitter) || !validRekeyTiming(t.IKERekeyInterval, t.RekeyMargin, t.RekeyJitter) {
		return fmt.Errorf("ike: rekey margin plus jitter must be less than each enabled interval")
	}
	if (t.RekeyRetryInitial != 0 || t.RekeyRetryMax != 0) && (t.RekeyRetryInitial <= 0 || t.RekeyRetryMax <= 0) {
		return fmt.Errorf("ike: rekey retry delays must be positive")
	}
	if t.RekeyRetryInitial > t.RekeyRetryMax {
		return fmt.Errorf("ike: rekey retry first must not exceed rekey retry max")
	}
	return nil
}

// validRekeyTiming reports whether a rekey of an SA whose lifetime is interval, run margin and up to jitter ahead of it, falls before expiry, which an interval of zero, with no scheduled rekey, always does
func validRekeyTiming(interval, margin, jitter time.Duration) bool {
	return interval == 0 || (margin > 0 && margin < interval && jitter < interval-margin)
}

func interval(configured *schema.Duration, fallback time.Duration) time.Duration {
	if configured == nil {
		return fallback
	}
	return configured.Duration()
}

// Validate refuses timings and lists a session could not run, naming the field as the operator wrote it
// the floors and the two relations below are checked here at load alone, not by RekeyTiming.validate
func (c Crypto) Validate() error {
	if c.Replay != nil && *c.Replay > esp.MaxReplayWindow {
		return fmt.Errorf("ike: cap.crypto replay must not exceed %d", esp.MaxReplayWindow)
	}
	for _, named := range []struct {
		name     string
		value    *schema.Duration
		positive bool
		floor    time.Duration
	}{
		{name: "rekey child", value: c.Rekey.Child, floor: minRekeyLifetime},
		{name: "rekey ike", value: c.Rekey.IKE, floor: minRekeyLifetime},
		{name: "rekey margin", value: c.Rekey.Margin, floor: minRekeyMargin},
		{name: "rekey jitter", value: c.Rekey.Jitter},
		{name: "rekey retry first", value: c.Rekey.Retry.First, positive: true, floor: minRekeyRetry},
		{name: "rekey retry max", value: c.Rekey.Retry.Max, positive: true, floor: minRekeyRetry},
	} {
		if named.value == nil {
			continue
		}
		if named.positive && named.value.Duration() <= 0 {
			return fmt.Errorf("ike: cap.crypto %s must be positive when set", named.name)
		}
		if named.value.Duration() < 0 {
			return fmt.Errorf("ike: cap.crypto %s must be nonnegative when set", named.name)
		}
		if *named.value > 0 && named.value.Duration() < named.floor {
			return fmt.Errorf("ike: cap.crypto %s %s is shorter than %s", named.name, named.value, named.floor)
		}
	}
	if c.RetryFirst() > c.RetryMax() {
		return fmt.Errorf("ike: cap.crypto rekey retry first must not exceed retry max")
	}
	// two scheduled rekeys of one lineage are at least the lifetime less margin less jitter apart
	// a ranet3 peer refuses a rekey sooner than spacing after the last
	// a disabled interval runs none
	for _, named := range []struct {
		name     string
		interval time.Duration
		spacing  time.Duration
	}{{"child", c.ChildInterval(), minPeerChildRekeyInterval}, {"ike", c.IKEInterval(), minPeerIKERekeyInterval}} {
		if named.interval == 0 {
			continue
		}
		if c.Margin() == 0 {
			return fmt.Errorf("ike: cap.crypto rekey margin must be positive beside rekey %s, since a rekey due at the end of the SA's lifetime can never replace it", named.name)
		}
		// validRekeyTiming first, so margin and jitter are subtracted only from a lifetime that holds them and never summed past it
		if !validRekeyTiming(named.interval, c.Margin(), c.Jitter()) || named.interval-c.Margin()-c.Jitter() < named.spacing {
			return fmt.Errorf("ike: cap.crypto rekey %s %s is shorter than rekey margin %s plus jitter %s plus %s", named.name, named.interval, c.Margin(), c.Jitter(), named.spacing)
		}
	}
	// a rekey that fails at once is retried before the lifetime closes the IKE SA
	if (c.ChildInterval() != 0 || c.IKEInterval() != 0) && c.RetryFirst() >= c.Margin() {
		return fmt.Errorf("ike: cap.crypto rekey retry first %s must be shorter than rekey margin %s while a lifetime is on", c.RetryFirst(), c.Margin())
	}
	if err := c.Timing().validate(); err != nil {
		return err
	}
	_, err := c.Suites()
	return err
}
