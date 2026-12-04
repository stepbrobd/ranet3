// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"time"

	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// syncPeers starts a dialer for every pair dials names and stops the rest, and off the mesh stops every one
// it reports the dialers it stopped, which a reload and a sweep wait for
func (c *Client) syncPeers() (stopped []*dialer) {
	c.dialersMu.Lock()
	defer c.dialersMu.Unlock()
	// read under the lock, since Run and every SIGHUP may call this at once and a set read before it may be stale when installed
	view := c.serving.Load()
	cfg := view.cfg
	if !c.onMeshLocked() {
		for path, running := range c.dialers {
			running.cancel()
			delete(c.dialers, path)
			stopped = append(stopped, running)
		}
		return stopped
	}
	wanted := make(map[string]struct{})
	for _, d := range dials(cfg, view.index) {
		wanted[d.path] = struct{}{}
		if _, running := c.dialers[d.path]; running {
			continue
		}
		ctx, cancel := context.WithCancel(c.ctx)
		running := &dialer{cancel: cancel, wake: make(chan struct{}, 1), done: make(chan struct{})}
		c.dialers[d.path] = running
		c.peers.Go(func() {
			defer close(running.done)
			defer cancel()
			// a dialer that gives up on its own leaves the map, or every later reload would skip it
			defer c.forgetDialer(d.path, running)
			c.runPeer(ctx, d, running)
		})
	}
	for path, running := range c.dialers {
		if _, keep := wanted[path]; keep {
			continue
		}
		slog.Info(fmt.Sprintf("peer %s: no longer configured", path))
		running.cancel()
		delete(c.dialers, path)
		stopped = append(stopped, running)
	}
	return stopped
}

// ReloadFrom applies the configuration at path and the trust document it names, keeping every tunnel this node carries that the two still admit
// a tunnel goes where the trust document no longer admits its peer
// one also goes where cap.crypto ike prf no longer holds its IKE SA's PRF
// and a new handshake replaces that one
// it refuses a change to what peers already authenticated or what the dataplane is attached to
// so no reload applies by half
func (c *Client) ReloadFrom(path string) (err error) {
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	if err := c.refuseWhileStopping("reload"); err != nil {
		return err
	}
	var applied []string
	var stage string
	// tunMTU is the MTU the device reads back after it refused a write, zero where it cannot answer
	var tunMTU int
	defer func() {
		attrs := []slog.Attr{slog.String("path", path)}
		if len(applied) > 0 {
			attrs = append(attrs, slog.String("applied", strings.Join(applied, ",")))
		}
		if err != nil {
			attrs = append(attrs, slog.String("err", err.Error()))
			if stage != "" {
				attrs = append(attrs, slog.String("stage", stage))
			}
			if tunMTU > 0 {
				attrs = append(attrs, slog.Int("tun_mtu", tunMTU))
			}
		}
		c.events.Emit("daemon.reload", "", attrs...)
	}()
	oldView := c.serving.Load()
	old := oldView.cfg
	cfg, err := config.Load(path)
	if err != nil {
		c.refusedTrust(TrustResult{Record: c.loader, Refused: &TrustRefusal{Reason: "config error", At: time.Now().UTC()}})
		return err
	}
	var tun tunPlan
	var validation membershipProblems
	result, err := LoadTrust(cfg, c.trustDir, c.loader, oldView.held, &TrustChecks{
		Base: func(next *config.Config) error {
			if err := c.sameIdentityKey(next.Auth.Key); err != nil {
				return err
			}
			if err := c.borderRefusal(next.Border()); err != nil {
				return err
			}
			if err := refuseForwardedHere(next, c.Mesh.Name, c.network); err != nil {
				return err
			}
			if err := reloadable(old, next); err != nil {
				return err
			}
			var err error
			tun, err = c.planTUN(old, next)
			return err
		},
		Members: func(index *trustdoc.Index) error {
			var err error
			validation, err = checkMembership(cfg, c.privateKey, trustMembers{index})
			return err
		},
	})
	if err != nil {
		c.refusedTrust(TrustResult{Record: c.loader, Refused: &TrustRefusal{Reason: "config error", At: time.Now().UTC()}})
		return err
	}
	if result.Record != nil {
		c.loader = result.Record
	}
	if !result.Applies || result.Index == nil {
		c.refusedTrust(result)
		emitTrustEvents(c.events, result)
		if result.Row == trustdoc.D19 && result.failureErr != nil {
			return fmt.Errorf("trust: reload refused: %s: %w", result.Row, result.failureErr)
		}
		return fmt.Errorf("trust: reload refused: %s: %s", result.Row, result.Failure)
	}
	x := result.Index
	held := result.Prepared
	if held == nil {
		held = result.Held
	}
	// The reconciler commits only after the keyed policy reads back. If the
	// border still refuses its handoff, restore the prior kernel capability
	// before returning a rejected reload.
	retabled := false
	if !sameTable(old, cfg) || cfg.Cap.Table != nil && (!sameOverlay(old, cfg) || !sameExit(old, cfg) || !sameExitMode(old, cfg) || !sameExitPath(old, cfg) || cfg.Cap.Table.Sourced != nil && !sameSourcedInputs(old, cfg)) {
		if err := c.retable(old, cfg); err != nil {
			stage = "retable"
			result.ApplyFailure(stage)
			c.refusedTrust(result)
			emitTrustEvents(c.events, result)
			return err
		}
		retabled = true
	}
	border := c.border.Load()
	var beforeBorder egress.Border
	if border != nil {
		beforeBorder = (*border).Capability()
	}
	if err := c.reborder(old, cfg); err != nil {
		var restoreErr error
		if border != nil && !reflect.DeepEqual((*border).Capability(), beforeBorder) {
			restoreErr = (*border).SetConfig(beforeBorder)
			if restoreErr == nil && !reflect.DeepEqual((*border).Capability(), beforeBorder) {
				restoreErr = errors.New("the old antispoof configuration did not read back")
			}
		}
		if retabled {
			restoreErr = errors.Join(restoreErr, c.retable(cfg, old))
		}
		if restoreErr != nil {
			err = fmt.Errorf("config: reload failed and the old policy could not be restored: %w", errors.Join(err, restoreErr))
		}
		stage = "reborder"
		result.ApplyFailure(stage)
		c.refusedTrust(result)
		emitTrustEvents(c.events, result)
		return err
	}
	// a peer the trust document cannot support is skipped rather than refused
	// or one stale entry would block every later reload
	peers := effectivePeers(cfg, x)
	warnReloadMembership(validation)

	// A refused device write must not publish the new configuration: an
	// identical retry must reach the write again, not treat it as applied.
	if tun.to != tun.from {
		previousSteering := c.Mesh.Steering()
		previousMTU := c.Mesh.MTU()
		if mtuErr := c.Mesh.SetMTU(tun.to, tun.steering); mtuErr != nil {
			var restoreErr error
			if current := c.Mesh.MTU(); previousMTU != 0 && current != 0 && current != previousMTU {
				restoreErr = c.Mesh.SetMTU(previousMTU, previousSteering)
				if restoreErr == nil && c.Mesh.MTU() != previousMTU {
					restoreErr = errors.New("the old tun mtu did not read back")
				}
			}
			c.Mesh.SetSteering(previousSteering)
			if border != nil && !reflect.DeepEqual((*border).Capability(), beforeBorder) {
				borderErr := (*border).SetConfig(beforeBorder)
				if borderErr == nil && !reflect.DeepEqual((*border).Capability(), beforeBorder) {
					borderErr = errors.New("the old antispoof configuration did not read back")
				}
				restoreErr = errors.Join(restoreErr, borderErr)
			}
			if retabled {
				restoreErr = errors.Join(restoreErr, c.retable(cfg, old))
			}
			tunMTU = c.Mesh.MTU()
			stage = "tun mtu"
			result.ApplyFailure(stage)
			c.refusedTrust(result)
			emitTrustEvents(c.events, result)
			if restoreErr != nil {
				return fmt.Errorf("config: reload failed and the old policy could not be restored: %w", errors.Join(mtuErr, restoreErr))
			}
			return mtuErr
		}
	}
	literals := !slices.Equal(oldView.index.Underlay(), x.Underlay())
	c.sessions.publishAndRevoke(func() {
		if tun.tables {
			c.republishMu.Lock()
			defer c.republishMu.Unlock()
		}
		c.serving.Store(&servingState{cfg: cfg, held: held, index: x, result: frozenTrust(result, held)})
		if tun.tables {
			c.Mesh.SetSegments(tun.segments)
		}
	})
	if literals {
		c.endpointsChanged()
	}
	warnKeyless(cfg, x)
	emitTrustEvents(c.events, result)
	// every exchange from here reads the cap.crypto lists just stored
	// and every live session checks the SAs it holds against them
	c.sessions.resuite()
	c.Republish()
	c.retakeTTL()
	c.reweigh()
	assigned := assignedAddresses(cfg)
	c.speaker.SetAssigned(assigned)
	c.Mesh.SetTunAddresses(assigned)
	for _, stopped := range c.syncPeers() {
		<-stopped.done
	}
	c.speaker.SetConfig(cfg.Babel())
	if old.Link.Listen != cfg.Link.Listen {
		closed := c.syncResponder()
		c.events.Emit("responder.changed", "", slog.Bool("listen", cfg.Link.Listen), slog.Int("closed", closed))
	}
	if !sameOverlay(old, cfg) {
		c.Mesh.SetOverlay(cfg.Overlay)
	}
	if tun.tables {
		if tun.to == tun.from {
			// The device keeps its MTU, so swapping the table is the whole change.
			c.Mesh.SetSteering(tun.steering)
		}
	}
	// Every live session's search takes the new link.mtu and steering table.
	c.sessions.relink(cfg.Link.SessionMTU(), tun.tables, tun.steering)
	nodes := len(x.Nodes())
	applied = changedCapabilities(old, cfg)
	slog.Info(fmt.Sprintf("reloaded %s: %d peers, %d nodes in the trust document", path, len(peers), nodes))
	warnUnbordered(cfg.Border(), hostForwarding)
	warnForwardedUnderExit(cfg, hostForwarding, c.events)
	warnCountedAdvertisements(cfg)
	return nil
}

// retable refuses a move where no reconciler was handed over to take it
func (c *Client) retable(old, next *config.Config) error {
	set := c.reconcilerNow().Table
	if set == nil {
		moved := "cap.table"
		switch {
		case !sameTable(old, next):
		case !sameOverlay(old, next):
			moved = "overlay"
		case !sameExitMode(old, next):
			moved = "cap.exit"
		case !sameExitPath(old, next):
			moved = "cap.segment source"
		default:
			moved = "cap.route announce"
		}
		return fmt.Errorf("config: %s changed and no reconciler is running to take it, restart to apply", moved)
	}
	return set(*next.ReconcilerTable(), next.Overlay, next.Routes().Announced())
}

// changedCapabilities names each capability a reload from old to next applied in place
func changedCapabilities(old, next *config.Config) []string {
	var out []string
	// each table reaches the handshakes after the reload, and a session already up keeps the peer its handshake resolved
	if !maps.Equal(old.Auth.Aliases.Local, next.Auth.Aliases.Local) {
		out = append(out, "auth.aliases.local")
	}
	if !old.Auth.Aliases.Remote.Equal(next.Auth.Aliases.Remote) {
		out = append(out, "auth.aliases.remote")
	}
	if old.Babel().Effective() != next.Babel().Effective() || !old.Babel().Cost.Extra.Equal(next.Babel().Cost.Extra) {
		out = append(out, "cap.babel")
	}
	// both configurations passed Validate
	// and Validate resolves the lists
	was, _ := old.Crypto().Suites()
	is, _ := next.Crypto().Suites()
	out = append(out, was.Changed(is)...)
	if !sameOverlay(old, next) {
		out = append(out, "overlay")
	}
	if !sameAntispoof(old, next) {
		out = append(out, "cap.antispoof")
	}
	if !reflect.DeepEqual(old.Routes(), next.Routes()) {
		out = append(out, "cap.route")
	}
	if !sameSegments(old, next) {
		out = append(out, "cap.segment")
	}
	if !sameTable(old, next) {
		out = append(out, "cap.table")
	}
	if !sameExitMode(old, next) {
		out = append(out, "cap.exit")
	}
	if old.Link.Listen != next.Link.Listen {
		out = append(out, "link.listen")
	}
	if old.Link.SessionMTU() != next.Link.SessionMTU() {
		out = append(out, "link.mtu")
	}
	return out
}

// tunPlan holds the changes a reload makes to the tun
type tunPlan struct {
	// tables is set where cap.segment, the overlay or cap.exit via's path changed, and segments and steering are then the tables New would build
	// steering is otherwise the table in force
	tables   bool
	segments *srv6.LocalTable
	steering *srv6.SteerTable
	// from and to are the device MTU before and after, link.mtu less the longest steering list
	from, to int
}

// planTUN builds what a reload from old to next changes on the tun, nothing where cap.segment, the overlay, cap.exit via's path and link.mtu stay
// a move of the device's MTU is refused on a platform that sets the MTU only at the open
func (c *Client) planTUN(old, next *config.Config) (tunPlan, error) {
	// the local table admits only an outer source in the overlay, so a moved overlay rebuilds it
	plan := tunPlan{tables: !sameSegments(old, next) || !sameOverlay(old, next) || !sameExitPath(old, next)}
	if !plan.tables && old.Link.SessionMTU() == next.Link.SessionMTU() {
		return plan, nil
	}
	plan.steering = c.Mesh.Steering()
	if plan.tables {
		segments, steering, err := next.SegmentTables()
		if err != nil {
			return tunPlan{}, err
		}
		plan.segments, plan.steering = segments, steering
	}
	var err error
	if plan.from, err = steeredMTU(old.Link.SessionMTU(), c.Mesh.Steering()); err != nil {
		return tunPlan{}, err
	}
	if plan.to, err = steeredMTU(next.Link.SessionMTU(), plan.steering); err != nil {
		return tunPlan{}, err
	}
	if plan.to != plan.from {
		if err := c.Mesh.CheckMTU(); err != nil {
			return tunPlan{}, fmt.Errorf("config: tun mtu %d to %d: %w", plan.from, plan.to, err)
		}
	}
	return plan, nil
}

// sameSegments compares cap.segment as the tables are built from it
func sameSegments(old, next *config.Config) bool {
	return reflect.DeepEqual(old.Segments().Normalized(), next.Segments().Normalized())
}

// sameExitPath compares cap.exit via's path and the outer source it is sent from, which the steering table's default is built from
func sameExitPath(old, next *config.Config) bool {
	oldSource, oldPath := old.ExitPath()
	nextSource, nextPath := next.ExitPath()
	return oldSource == nextSource && slices.Equal(oldPath, nextPath)
}

// responderRun is one acceptPeers a responder start began, with what it reports once done is closed
type responderRun struct {
	cancel context.CancelFunc
	done   chan struct{}
	closed int
}

// syncResponder starts the responder where link.listen is on and none runs, and stops the running one where it is off
// it reads the configuration under dialersMu, as syncPeers does, so a start in Run and a stop in a reload cannot cross
// and off the mesh it stops the responder and starts none, so c.peers.Go never races the wait in Run
// it reports how many answered sessions the stop closed
func (c *Client) syncResponder() int {
	c.dialersMu.Lock()
	run := c.responder
	listen := c.config().Link.Listen && c.onMeshLocked()
	if listen && run == nil {
		ctx, cancel := context.WithCancel(c.ctx)
		started := &responderRun{cancel: cancel, done: make(chan struct{})}
		c.responder = started
		c.peers.Go(func() {
			defer close(started.done)
			defer cancel()
			closed, err := c.acceptPeers(ctx)
			started.closed = closed
			if err != nil && ctx.Err() == nil {
				slog.Warn("responder: " + err.Error())
			}
		})
	}
	if listen || run == nil {
		c.dialersMu.Unlock()
		return 0
	}
	c.responder = nil
	c.dialersMu.Unlock()
	run.cancel()
	<-run.done
	// only once the responder is gone, since a Serve it had not yet reached would Listen again
	// a responder started later answers nothing that arrived while this one was off
	c.hub.StopListening()
	// a peer this node also dials comes back now rather than after the reconnect delay
	c.dialersMu.Lock()
	paths := slices.Collect(maps.Keys(c.dialers))
	c.dialersMu.Unlock()
	c.wakeDialers(paths)
	return run.closed
}

// sameIdentityKey refuses a reload that would change the key this node signs
// with. A start reads auth.key once, in its first membership check, New signs
// with that value, and the listener captured it when Run built it, so a new
// key here would reach the dialers and leave every accepted session signing
// with the old one. The file is read rather than the path compared, because a
// rotation is staged by writing the new key where the old one was.
func (c *Client) sameIdentityKey(path string) error {
	key, err := trustdoc.LoadPrivateKey(path)
	if err != nil {
		return err
	}
	if !key.Public().(ed25519.PublicKey).Equal(c.privateKey.Public()) {
		return fmt.Errorf("config: auth.key changed, restart to apply")
	}
	return nil
}

// reloadable reports why a change cannot be applied in place, or nil
// a block this node reads once at startup is compared whole
// so a capability that grows a field grows no check here
// cap.crypto is the one block split
// its lists reload
// the timers and the window a session captures at its start do not
func reloadable(old, next *config.Config) error {
	switch moved := tableMoved(old.Cap.Table, next.Cap.Table); {
	case old.Node != next.Node:
		return fmt.Errorf("config: node changed, restart to apply")
	case old.Link.Port != next.Link.Port:
		return fmt.Errorf("config: link.port changed, restart to apply")
	case old.Link.TUN != next.Link.TUN:
		return fmt.Errorf("config: link.tun changed, restart to apply")
	case !slices.Equal(sortedEndpoints(old.Link.Endpoints), sortedEndpoints(next.Link.Endpoints)):
		// the listener answers to one identity per local endpoint and builds that set once
		// each endpoint runs its own dialers
		// every reader of the list builds a set from it
		// so two lines swapped are no change
		return fmt.Errorf("config: link.endpoints changed, restart to apply")
	case old.Transits() != next.Transits():
		return fmt.Errorf("config: cap.transit changed, restart to apply")
	case moved == "sourced id changed":
		return fmt.Errorf("config: cap.table.sourced id changed, restart to apply")
	case moved != "":
		return fmt.Errorf("config: cap.table %s, restart to apply", moved)
	case !sameCrypto(old, next):
		// accepted sessions take the timers and the window from the listener built at startup
		// so a change dialed sessions alone took would run two policies at once
		return fmt.Errorf("config: cap.crypto rekey or replay changed, restart to apply")
	case !sameEgress(old, next):
		// the translator is built once in main and owns the chains, sets and objects it wrote for the families it translated at startup
		// a new block applied here would leave the host holding rules from a configuration nothing runs any more
		return fmt.Errorf("config: cap.egress changed, restart to apply")
	case len(old.Segments().Egress()) == 0 && len(next.Segments().Egress()) > 0:
		// the translator's families are fixed at startup, and a first egress segment has it translate a family it advertises nothing for
		return fmt.Errorf("config: cap.segment adds the first egress segment, restart to apply")
	case len(old.Segments().Egress()) > 0 && len(next.Segments().Egress()) == 0:
		return fmt.Errorf("config: cap.segment removes the last egress segment, restart to apply")
	case old.Border() == nil && next.Border() != nil:
		// the filter's chain and the readers of the overlay are built once in main, as the translator is
		return fmt.Errorf("config: overlay added, restart to apply")
	case old.Border() != nil && next.Border() == nil:
		return fmt.Errorf("config: overlay removed, restart to apply")
	}
	return sameMeshSources(old, next)
}

// reborder hands the running antispoof filter the overlay, the exemptions and
// this node's own prefixes next carries, where any of them moved, before
// anything is stored, and the pass it wakes carves from them alone. The loader
// ran every check SetConfig runs, so after retable it adds no refusal a file
// can reach.
func (c *Client) reborder(old, next *config.Config) error {
	f := c.border.Load()
	if f == nil || next.Border() == nil || sameOverlay(old, next) && sameAntispoof(old, next) && sameOwnPrefixes(old, next) {
		return nil
	}
	return (*f).SetConfig(*next.Border())
}

// sameAntispoof compares cap.antispoof's exemptions as the filter runs them, in any order
func sameAntispoof(old, next *config.Config) bool {
	exemptions := func(cfg *config.Config) []egress.Exemption {
		if border := cfg.Border(); border != nil {
			return border.Exemptions()
		}
		return nil
	}
	return slices.Equal(exemptions(old), exemptions(next))
}

// sameOwnPrefixes compares what the exemptions take as this node's own, the ranges cap.route announces and the node's addresses, in any order
func sameOwnPrefixes(old, next *config.Config) bool {
	sorted := func(cfg *config.Config) ([]netip.Prefix, []netip.Prefix) {
		ranges, addresses := cfg.OwnPrefixes()
		return slices.SortedFunc(slices.Values(ranges), netip.Prefix.Compare), slices.SortedFunc(slices.Values(addresses), netip.Prefix.Compare)
	}
	oldRanges, oldAddresses := sorted(old)
	nextRanges, nextAddresses := sorted(next)
	return slices.Equal(oldRanges, nextRanges) && slices.Equal(oldAddresses, nextAddresses)
}

// sameOverlay compares the overlay as the filter runs it, in any order
func sameOverlay(old, next *config.Config) bool {
	sorted := func(cfg *config.Config) []schema.Prefix {
		return slices.SortedFunc(slices.Values(cfg.Overlay), schema.ComparePrefix)
	}
	return slices.Equal(sorted(old), sorted(next))
}

// sameMeshSources refuses a reload that moves a mesh source of a family cap.egress translates, which the translator read once, at startup
// they are the source the In direction translates to where no class names one, and those this node's own traffic out of another link leaves from under their class
// the capability and the families it translates are unchanged, since sameEgress and the egress segments' checks refuse a reload that changes them
// so with the sources unchanged the return source resolves as it did at startup
// a file whose addresses resolve no return source is refused as a restart on it would be, by the reason naming what settles it
func sameMeshSources(old, next *config.Config) error {
	exit := next.Egress()
	if exit == nil {
		return nil
	}
	if err := exit.CheckReturn(MeshAddresses(next)); err != nil {
		return err
	}
	for _, family := range exit.Translated(len(next.Segments().Egress()) != 0) {
		if !slices.Equal(egress.MeshSources(family, MeshAddresses(old)), egress.MeshSources(family, MeshAddresses(next))) {
			return errors.New("config: cap.route or cap.table moved a mesh address cap.egress translates under, restart to apply")
		}
	}
	return nil
}

// sameEgress compares the capability by what it was given rather than by how
// the file was written, as sameTable does. The capability itself says what
// that means, so a field that grows a default does not also have to be
// remembered here.
func sameEgress(old, next *config.Config) bool {
	normalize := func(e *egress.Egress) *egress.Egress {
		if e == nil {
			return nil
		}
		normalized := e.Normalized()
		return &normalized
	}
	return reflect.DeepEqual(normalize(old.Egress()), normalize(next.Egress()))
}

// sameCrypto compares the timers and the window a session captures when it is created
// as a session reads them
// so an omitted interval and one spelled out as its own default are no change
// the lists reload in place
// so it leaves them out
func sameCrypto(old, next *config.Config) bool {
	a, b := old.Crypto(), next.Crypto()
	return a.ChildInterval() == b.ChildInterval() &&
		a.IKEInterval() == b.IKEInterval() &&
		a.Margin() == b.Margin() &&
		a.Jitter() == b.Jitter() &&
		a.RetryFirst() == b.RetryFirst() &&
		a.RetryMax() == b.RetryMax() &&
		a.ReplayWindow() == b.ReplayWindow()
}

// tableMoved says what of cap.table only a restart applies, or is empty
// main builds the reconciler for the block written at startup
// and kernel.Table.Unreloadable names what that reconciler keeps for its life
func tableMoved(old, next *kernel.Table) string {
	switch {
	case old == nil && next != nil:
		return "added"
	case old != nil && next == nil:
		return "removed"
	case old == nil:
		return ""
	}
	if setting := old.Unreloadable(*next); setting != "" {
		return setting + " changed"
	}
	return ""
}

// sameTable reports that next gives the reconciler the capability it runs
// the two are compared as New resolves one, so a field spelled out as its own default is no change
// the addresses are compared as localize expands cap.route into them
func sameTable(old, next *config.Config) bool {
	if (old.Cap.Table == nil) != (next.Cap.Table == nil) {
		return false
	}
	if old.Cap.Table == nil {
		return true
	}
	if !reflect.DeepEqual(old.Cap.Table.Normalized(), next.Cap.Table.Normalized()) {
		return false
	}
	return slices.Equal(
		sortedPrefixes(old.Cap.Table.Assigned(old.Routes().Announced())),
		sortedPrefixes(next.Cap.Table.Assigned(next.Routes().Announced())))
}

// sameSourcedInputs compares the accepted table and announcements that SetTable
// takes, including unsourced own prefixes that are not assigned to the tun.
func sameSourcedInputs(old, next *config.Config) bool {
	return reflect.DeepEqual(old.ReconcilerTable().Normalized(), next.ReconcilerTable().Normalized()) &&
		slices.Equal(sortedPrefixes(old.Routes().Announced()), sortedPrefixes(next.Routes().Announced()))
}

// sameExitMode reports that next runs cap.exit as old does, forward, inbound or lan written in another order being no change
func sameExitMode(old, next *config.Config) bool {
	normalize := func(m *kernel.ExitMode) *kernel.ExitMode {
		if m == nil {
			return nil
		}
		normalized := m.Normalized()
		return &normalized
	}
	return reflect.DeepEqual(normalize(old.Cap.Exit), normalize(next.Cap.Exit))
}

// sameExit reports that next makes this node an exit exactly where old does,
// judged under next's overlay. Changes to nondefault sourced announcements
// are compared separately by sameSourcedInputs.
func sameExit(old, next *config.Config) bool {
	return old.ExitReason(next.Overlay).Is() == next.ExitReason(next.Overlay).Is()
}

// sortedEndpoints puts the local endpoints in one order, for the same reason
// sortedPrefixes does. The serial alone decides it, since two endpoints
// sharing one are refused where the file is read.
func sortedEndpoints(endpoints []config.Endpoint) []config.Endpoint {
	out := slices.Clone(endpoints)
	slices.SortFunc(out, func(a, b config.Endpoint) int { return cmp.Compare(a.Serial, b.Serial) })
	return out
}

// sortedPrefixes puts an address set in one order, so two of them compare as
// sets rather than as the lists two files happened to write.
func sortedPrefixes(prefixes []netip.Prefix) []netip.Prefix {
	out := slices.Clone(prefixes)
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if order := a.Addr().Compare(b.Addr()); order != 0 {
			return order
		}
		return a.Bits() - b.Bits()
	})
	return out
}

// announced is every prefix this node is putting into the mesh right now: the
// ones cap.route asks for unconditionally, plus the ones cap.egress is
// currently willing to stand behind, plus the /128 of each egress SID while
// the translator's last word says the SIDs are served. The second and third
// sets are read from what the translator last reported on every call rather
// than from the file, because an exit withholds a prefix whose chain does not
// read back as written and that answer changes under a running node.
// advertised is the second set, as the caller's one read of egressAdvertised gives it
func (c *Client) announced(cfg *config.Config, advertised []netip.Prefix) []babel.OriginatedRoute {
	routes := cfg.Routes().Originated()
	for _, prefix := range advertised {
		routes = append(routes, babel.OriginatedRoute{Destination: prefix})
	}
	if !c.egressServes.Load() {
		return routes
	}
	for _, segment := range cfg.Segments().Egress() {
		routes = append(routes, babel.OriginatedRoute{Destination: netip.PrefixFrom(segment.SID.Addr, segment.SID.BitLen())})
	}
	return routes
}

// egressAdvertised is the prefixes the exit may advertise now, and none on a
// node with no exit. See announced.
func (c *Client) egressAdvertised() []netip.Prefix {
	if exit := c.exit.Load(); exit != nil {
		return (*exit).Announce()
	}
	return nil
}

// Republish rebuilds the announcement set and hands it to the speaker, and the router-ids and the answer SID to the mesh,
// which End's answers to a packet past its session and transit's errors come from, as netstack's AnswerSources says.
// cap.egress calls it whenever the prefixes it may advertise change, which is
// how an exit whose rule stopped being installed retracts rather than going on
// attracting traffic it would have to drop.
// the mesh takes the families cap.egress may advertise before the speaker announces or retracts them, both from one read
// so a family Ready holds has its word set before its prefix is announced
// and mode 2 egress of a family that went is dropped before its retraction reaches anyone
func (c *Client) Republish() {
	c.republishMu.Lock()
	defer c.republishMu.Unlock()
	cfg := c.config()
	advertised := c.egressAdvertised()
	var v4, v6 bool
	for _, prefix := range advertised {
		v4, v6 = v4 || prefix.Addr().Is4(), v6 || prefix.Addr().Is6()
	}
	c.egressMu.Lock()
	c.advertised4, c.advertised6 = v4, v6
	c.moveMeshEgressLocked()
	c.egressMu.Unlock()
	c.speaker.SetOriginated(c.announced(cfg, advertised))
	c.Mesh.SetAnswerSources(answerSources(cfg))
}

// forgetDialer drops a dialer that ended by itself, and only if the map still
// holds this one, so a dialer stopped and immediately restarted by a reload
// cannot delete its own replacement.
func (c *Client) forgetDialer(path string, running *dialer) {
	c.dialersMu.Lock()
	defer c.dialersMu.Unlock()
	if c.dialers[path] == running {
		delete(c.dialers, path)
	}
}
