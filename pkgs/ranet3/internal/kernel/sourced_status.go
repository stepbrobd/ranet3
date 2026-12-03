// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"log/slog"
	"net/netip"
	"slices"
)

// SourcedAnswer names a destination subrange and an optional source subrange.
// An invalid From means the local, source-unselected baseline for To.
// Protection records an installed refusal independently of packet carriage.
type SourcedAnswer struct {
	To           netip.Prefix
	From         netip.Prefix
	Kind         string
	MainPrefix   netip.Prefix
	MainProtocol uint8
	Protection   bool
}

// SourcedStatus is an immutable observation of kernel admission, not a
// prediction from a requested configuration. State is active, limited,
// pending, failing or withdrawn. An Error makes every unknown answer explicit.
type SourcedStatus struct {
	Named, Supported, Pairs, Rules int
	Limited                        bool
	State, Error                   string
	Answers                        []SourcedAnswer
	Filter                         SourcedFilter
}

// SourcedFilter is the packet-time refusal as a read of its chains found it,
// observed apart from the answers, which are routes and rules read. State is
// held, absent or unknown, with Error naming the failed read or the line that
// differs, Lines is its line count and Refused the packets its last line
// dropped since its chains were written.
type SourcedFilter struct {
	State, Error string
	Lines        int
	Refused      uint64
}

// sourcedFilterObserver reads the filter where the platform writes one
type sourcedFilterObserver interface {
	sourcedFilterObserved() SourcedFilter
}

// SourcedStatus returns a detached copy so a status reader cannot mutate a
// subsequent change comparison or another reader's view.
func (r *Reconciler) SourcedStatus() (SourcedStatus, bool) {
	current := r.sourcedStatus.Load()
	if current == nil {
		return SourcedStatus{}, false
	}
	copy := *current
	copy.Answers = slices.Clone(current.Answers)
	return copy, true
}

// SourcedChanges reports changed answers, protection, counts, capacity or
// failure state. It remains nil until first keyed use, then survives removal.
func (r *Reconciler) SourcedChanges() <-chan struct{} {
	if channel := r.sourcedChanged.Load(); channel != nil {
		return *channel
	}
	return nil
}

// publishSourced stores next, and signals and emits it only where more than
// the filter's count of refused packets changed
func (r *Reconciler) publishSourced(next SourcedStatus) {
	previous := r.sourcedStatus.Load()
	if previous != nil && previous.Named == next.Named && previous.Supported == next.Supported &&
		previous.Pairs == next.Pairs && previous.Rules == next.Rules && previous.Limited == next.Limited &&
		previous.State == next.State && previous.Error == next.Error && slices.Equal(previous.Answers, next.Answers) &&
		previous.Filter.State == next.Filter.State && previous.Filter.Error == next.Filter.Error && previous.Filter.Lines == next.Filter.Lines {
		if previous.Filter.Refused != next.Filter.Refused {
			r.sourcedStatus.Store(&next)
		}
		return
	}
	r.sourcedStatus.Store(&next)
	r.rt.Events.Emit("kernel.sourced", "",
		slog.String("state", next.State), slog.Int("named", next.Named),
		slog.Int("supported", next.Supported), slog.Int("pairs", next.Pairs),
		slog.Int("rules", next.Rules), slog.Bool("limited", next.Limited), slog.String("filter", next.Filter.State))
	if channel := r.sourcedChanged.Load(); channel != nil {
		select {
		case *channel <- struct{}{}:
		default:
		}
	}
}

// Withdrawal has no status object. The channel persists so its absence is observable.
func (r *Reconciler) withdrawSourcedStatus() {
	if r.sourcedStatus.Swap(nil) == nil {
		return
	}
	r.rt.Events.Emit("kernel.sourced", "", slog.String("state", "off"),
		slog.Int("named", 0), slog.Int("supported", 0), slog.Int("pairs", 0),
		slog.Int("rules", 0), slog.Bool("limited", false))
	if channel := r.sourcedChanged.Load(); channel != nil {
		select {
		case *channel <- struct{}{}:
		default:
		}
	}
}

func (r *Reconciler) sourcedFailure(err error) {
	if err == nil || r.sourcedUnverified != nil || r.table.Sourced == nil {
		return
	}
	previous := r.sourcedStatus.Load()
	status := SourcedStatus{Named: len(r.table.Sourced.To), Supported: len(r.sourcedSources),
		Pairs: len(r.table.Sourced.To) * len(r.sourcedSources), Limited: r.sourcedLimited,
		State: "failing", Error: err.Error()}
	if previous != nil {
		status.Rules = previous.Rules
	}
	if observer, ok := r.plat.(sourcedFilterObserver); ok {
		status.Filter = observer.sourcedFilterObserved()
	}
	for _, destination := range r.table.Sourced.To {
		status.Answers = append(status.Answers, SourcedAnswer{To: destination.Prefix, Kind: "unknown"})
	}
	r.publishSourced(status)
}
