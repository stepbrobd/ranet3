// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

// Package client owns the mesh runtime: peer reconnection, IKE/ESP lifetimes,
// Babel registration, reload, down and up, and the readiness the exit and the
// antispoof filter hand it. cmd/ranet3 builds the antispoof filter, the route
// reconciler, the exit and the listeners around it, and orders their start and
// stop.
package client

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/egress"
	kernelexit "ranet3.com/pkgs/ranet3/internal/egress/kernel"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/underlay"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
	"ranet3.com/pkgs/ranet3/transport"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

type Client struct {
	Mesh *netstack.Mesh

	// serving is one published configuration, verified snapshot and index.
	// reloadMu owns loader effects.
	serving    atomic.Pointer[servingState]
	loader     *TrustRecord
	privateKey ed25519.PrivateKey
	speaker    *babel.Speaker
	hub        *transport.Hub
	closeHub   func(*transport.Hub) error
	hubOnce    sync.Once
	hubErr     error
	closeOnce  sync.Once
	closeErr   error
	// closeUnderlay releases whatever the transport's underlay had to open,
	// which on darwin is the selection and the watcher it shares with the
	// network watch.
	closeUnderlay func() error
	// underlayRoutes is the selection the transport names each underlay
	// datagram's interface from, as the rules view reads it, nil where the
	// transport selects none
	underlayRoutes underlayRoutes
	// selection is the same selection as the route reconciler reads it, nil where the transport selects none
	selection kernel.UnderlaySelection
	// underlaySelection is the same selection as the transport reads it, which scopes the userspace exit's sockets, nil where the transport selects none
	underlaySelection transport.Selection
	// prepare is handed to the node's endpoint lookups, and on linux and darwin readies the socket of each query toward a nameserver outside the overlay
	prepare underlay.Prepare
	// host is the machine the underlay and the route reconciler read and
	// write, nil for the one this process is running on. It is kept so the
	// reconciler this client hands the command is built against the same
	// machine the underlay was opened on.
	host     kernel.Host
	sessions *sessionSet
	workers  int
	ctx      context.Context
	cancel   context.CancelFunc

	// dialers is one cancel per running peer loop, keyed by the same path name
	// sessions uses, so a reload can start and stop them individually.
	dialersMu sync.Mutex
	dialers   map[string]*dialer
	// dialRetry overrides defaultReconnectDelay, and zero means the default.
	dialRetry time.Duration
	// probeTimeout overrides defaultProbeTimeout and confirmEvery confirmInterval, and zero means the default
	probeTimeout, confirmEvery time.Duration
	// stopped closes the door on new dialers. Run sets it under dialersMu
	// before waiting, so a reload arriving at the same moment cannot add to
	// the WaitGroup after the wait has begun, which panics.
	stopped bool
	peers   sync.WaitGroup
	// responder is the running acceptPeers, nil while link.listen is off, guarded by dialersMu so it is started and stopped against stopped as dialers are
	responder *responderRun
	// speakerRun is the running speaker, nil while it is stopped, guarded by dialersMu as responder is
	speakerRun *speakerRun
	// stateDir is where the down flag lives, set before the socket or Run can read it
	// a client nobody gave one refuses down and up
	stateDir string
	// trustDir is the directory New selected for trust.store, independent of SetStateDir
	trustDir string
	// downSince is when the node went off the mesh, nil while it is on it
	// down and up move it under reloadMu, and nothing of the mesh starts while it is set
	downSince atomic.Pointer[time.Time]
	// lastMove is the last move between up and down, nil before the first
	lastMove atomic.Pointer[control.UpDownChange]

	// reconciler is the route reconciler SetReconciler took, nil until then
	// and nil forever on a node whose routes are configured externally
	reconciler atomic.Pointer[Reconciler]
	// exit carries cap.egress, handed over by the command that built it and
	// nil on a node with no cap.egress. Its announcement is read on every
	// republication rather than captured, because an exit withholds a family
	// whenever it is not ready and the set it may announce changes under a
	// running node.
	exit atomic.Pointer[egress.Exit]
	// memory is Go's memory limit as the node holds it beside an exit sized within a budget
	memory memoryLimit
	// egressServes is the translator's last word on whether the egress SIDs are served
	egressServes atomic.Bool
	// republishMu runs one republish at a time, each reading the stored
	// configuration and egressServes once it holds it, so the last to finish
	// reads the last of both
	// it is taken after reloadMu and before egressMu and the speaker's own
	republishMu sync.Mutex
	// egressMu orders the mesh's moves of egress readiness, each computed from
	// the translator's pair and the families the last republish found
	// advertised, so the mesh holds the last of both
	// it never wraps a republish
	egressMu                 sync.Mutex
	translator4, translator6 bool
	advertised4, advertised6 bool
	// border is the antispoof filter, handed over by the command that built it
	// and nil where the platform runs none
	border atomic.Pointer[borderFilter]
	// borderNetwork carries one coalesced wake to the antispoof filter per change
	// of the host's network, which moves the carve-outs. A reload wakes the
	// filter through its SetConfig.
	borderNetwork chan struct{}
	// borderRefusal refuses an exemption's interface name that the antispoof
	// filter's backend cannot write
	borderRefusal func(*egress.Border) error
	// ruleDump reads every policy rule the host holds
	ruleDump func() ([]kernel.DumpedRule, error)
	// routeGet asks the kernel for one packet's route
	routeGet func(src, dst netip.Addr, iif string) (kernel.MatchedRoute, error)
	// sysctl reads a setting by its path under /proc/sys, the empty string
	// where it cannot
	sysctl func(path string) string
	// fallbackRead reads the kill switch
	fallbackRead func() (kernel.FallbackDebug, error)
	// unresolved is each endpoint name whose last lookup failed
	unresolved names
	// dialed is each running dialer's last resolved address
	dialed dialedAddresses

	// running is the control socket's write path state: whether each named
	// subsystem is acting. It is the record rather than the mechanism, since
	// each subsystem keeps its own flag where its hot path can read it. A
	// status reports this map and a second write compares against it.
	runningMu sync.Mutex
	running   map[control.Subsystem]bool
	// configPath is where the daemon read this node's configuration, so the
	// reload verb re-reads the same file SIGHUP does. Empty until SetConfigPath,
	// where the verb says so rather than guessing at a path.
	configPath atomic.Pointer[string]
	// reloadMu runs one reload at a time, so the reconciler takes each cap.table in the order the node stores the files
	reloadMu sync.Mutex
	// stopBegun is set once the daemon's stop has begun, ahead of reloadMu, and up, reload, redial and Run's first dial each
	// read it once they hold reloadMu
	stopBegun atomic.Bool

	// events is the daemon's bus
	events *events.Bus
	// network is the host's network watch, which Run follows and Close closes
	// nil on a platform without one
	network networkSource

	cookieAnswers  atomic.Uint64
	inboundPackets atomic.Uint64
	inboundDropped atomic.Uint64
	// inboundCE counts the packets the decapsulation set to CE from an ECT inner field, inboundECNUnused those of an ECN combination no tunnel sends, the dropped ones among them
	inboundCE        atomic.Uint64
	inboundECNUnused atomic.Uint64
	probes           probeTotals
	// dropReported is nanoseconds since started, read through time.Since so it
	// comes off the monotonic clock, and primed one interval in the past so
	// the first refused batch is still said out loud. See noteInboundDropped.
	dropReported atomic.Int64
	started      time.Time
}

type servingState struct {
	cfg    *config.Config
	held   *TrustHeld
	index  *trustdoc.Index
	result TrustResult
}

func (c *Client) config() *config.Config { return c.serving.Load().cfg }
func (c *Client) index() *trustdoc.Index { return c.serving.Load().index }

// suites is the cap.crypto lists in force
// each exchange of every session reads them
// so a reload reaches the next one
func (c *Client) suites() ike.Suites {
	// the configuration in force passed Validate
	// and Validate resolves the lists
	suites, _ := c.config().Crypto().Suites()
	return suites
}

func frozenTrust(result TrustResult, held *TrustHeld) TrustResult {
	result.Held, result.Prepared, result.Offered, result.Index, result.Events = held, nil, nil, nil, nil
	if result.Record != nil {
		record := *result.Record
		record.List = slices.Clone(record.List)
		record.Marker = nil
		result.Record = &record
	}
	result.NotPersisted = slices.Clone(result.NotPersisted)
	return result
}

func (c *Client) refusedTrust(result TrustResult) {
	previous := c.serving.Load()
	if result.Refused == nil {
		result.Refused = previous.result.Refused
	}
	if c.loader != nil && c.loader.FailureStage != "" && result.FailureStage == "" {
		pending := notPersisted(c.loader.List, c.loader.Marker)
		if len(pending) != 0 || c.loader.Marker != nil && !c.loader.Marker.Synced {
			result.NotPersisted = pending
			result.FailureStage = c.loader.FailureStage
		}
	}
	c.serving.Store(&servingState{cfg: previous.cfg, held: previous.held, index: previous.index, result: frozenTrust(result, previous.held)})
}

func emitTrustEvents(bus *events.Bus, result TrustResult) {
	for _, event := range result.Events {
		attrs := make([]slog.Attr, 0, len(event.Attrs))
		for _, key := range slices.Sorted(maps.Keys(event.Attrs)) {
			attrs = append(attrs, slog.String(key, event.Attrs[key]))
		}
		bus.Emit(event.Kind, "", attrs...)
	}
}

// Underlay is every eligible literal endpoint address in the serving trust document this node could
// have to reach and each running dialer's last resolved address, a name's
// among them
func (c *Client) Underlay() []netip.Addr {
	return append(slices.Clone(c.index().Underlay()), c.dialed.list()...)
}

// readsOwnedOnly is the mesh's ownedOnly for this build
const readsOwnedOnly = !kernelexit.EntryRuns

// New builds the node from its configuration and selected state directory, recording what it does on bus
func New(cfg *config.Config, dir string, bus *events.Bus) (_ *Client, err error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if len(cfg.Auth.Authority) == 0 {
		return nil, fmt.Errorf("config: auth.authority must contain at least one key")
	}
	if err := os.MkdirAll(dir, stateDirMode); err != nil {
		return nil, fmt.Errorf("state: %w", err)
	}
	result, privateKey, err := loadStartTrust(cfg, dir, syncedTrustStore)
	if err != nil {
		return nil, err
	}
	if !result.Applies || result.Index == nil {
		return nil, fmt.Errorf("trust: start refused: %s: %s", result.Row, result.Failure)
	}
	warnStart(cfg, &result, bus)
	// Before the tun exists, so a segment this node could not answer for
	// refuses the startup without a device to clean up.
	segments, steering, err := cfg.SegmentTables()
	if err != nil {
		return nil, err
	}
	// Every steered packet carries its segment list inside the tunnel, so the
	// device has to hand over packets small enough to still fit once it is
	// there. Taking it off the MTU is ordinary tunnel behavior, and the
	// alternative is a large packet arriving that cannot be encapsulated and
	// going out unsteered, which is a silent hole in the steering rather than
	// a smaller MSS.
	largest := cfg.Link.SessionMTU()
	mtu, err := steeredMTU(largest, steering)
	if err != nil {
		return nil, err
	}
	mesh, err := netstack.NewNamed(mtu, cfg.Link.TUN, readsOwnedOnly, bus.Emit)
	if err != nil {
		return nil, err
	}
	mesh.SetSegments(segments)
	mesh.SetSteering(steering)
	c, err := newClient(cfg, privateKey, result.Index, mesh, nil, bus)
	if err != nil {
		return nil, err
	}
	c.setInitialTrust(cfg, dir, result)
	warnKeyless(cfg, result.Index)
	emitTrustEvents(bus, result)
	return c, nil
}

// warnStart reports the selected trust's skipped peers and the platform's
// startup warnings after validation and trust loading, before opening a device.
func warnStart(cfg *config.Config, result *TrustResult, bus *events.Bus) {
	for _, problem := range result.skippedPeers {
		slog.Warn(problem.Error())
	}
	result.skippedPeers = nil
	warnUnbordered(cfg.Border(), hostForwarding)
	warnForwardedUnderExit(cfg, hostForwarding, bus)
	warnCountedAdvertisements(cfg)
}

func (c *Client) setInitialTrust(cfg *config.Config, dir string, result TrustResult) {
	held := result.Prepared
	if held == nil {
		held = result.Held
	}
	c.trustDir = dir
	c.loader = result.Record
	c.serving.Store(&servingState{cfg: cfg, held: held, index: result.Index, result: frozenTrust(result, held)})
}

// steeredMTU is the device MTU for sessions carrying packets of up to largest bytes
// the longest configured segment list comes off it
// a node that steers nothing runs the device at largest
// the arithmetic and the refusal are the capability's own
// config.Validate makes the same call with link.mtu, so a file the loader took is a file this starts on
func steeredMTU(largest int, steering *srv6.SteerTable) (int, error) {
	if steering.Overhead() == 0 {
		return largest, nil
	}
	return steering.CheckMTU(largest)
}

// newClient is New with the loading done, so a test can stand up a client
// around a mesh it built itself rather than a privileged TUN. host is the
// machine the underlay reads and writes, nil for the one this process is
// running on, as New passes and as a deployment gets.
func newClient(cfg *config.Config, privateKey ed25519.PrivateKey, x *trustdoc.Index, mesh *netstack.Mesh, host kernel.Host, bus *events.Bus) (*Client, error) {
	return newClientWith(cfg, privateKey, x, mesh, host, bus, underlayRuntime, openNetwork, refuseForwardedHere, (*transport.Hub).Close)
}

func newClientWith(cfg *config.Config, privateKey ed25519.PrivateKey, x *trustdoc.Index, mesh *netstack.Mesh, host kernel.Host, bus *events.Bus, openUnderlay func(string, kernel.Host) (transport.Runtime, kernel.Watcher, func() error, error), watch func(kernel.Host, string, kernel.Watcher) (networkSource, error), refuse func(*config.Config, string, networkSource) error, closeHub func(*transport.Hub) error) (_ *Client, err error) {
	defer func() {
		if err != nil {
			mesh.Close()
		}
	}()
	ttl, err := defaultTTL()
	if err != nil {
		return nil, err
	}
	mesh.SetAnswerTTL(ttl)
	hubRuntime, watcher, closeUnderlay, err := openUnderlay(mesh.Name, host)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			if closeErr := closeUnderlay(); closeErr != nil {
				err = errors.Join(err, fmt.Errorf("underlay: close: %w", closeErr))
			}
		}
	}()
	hubRuntime.Events = func(kind string, attrs ...slog.Attr) { bus.Emit(kind, "", attrs...) }
	hub, err := transport.NewHub(cfg.Link.Port, hubRuntime)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			if closeErr := closeHub(hub); closeErr != nil {
				err = errors.Join(err, fmt.Errorf("transport: close hub: %w", closeErr))
			}
		}
	}()
	sessions := newSessionSet()
	organization, _ := cfg.Node.NodeParts()
	speaker, err := babel.New(cfg.Babel(), cfg.Routes(), babel.Runtime{Events: bus, ProbeAcked: sessions.probeAcked, NoTransit: !cfg.Transits(), Organization: organization}, mesh)
	if err != nil {
		return nil, err
	}
	assigned := assignedAddresses(cfg)
	speaker.SetAssigned(assigned)
	mesh.SetTunAddresses(assigned)
	network, err := watch(host, mesh.Name, watcher)
	if err != nil {
		return nil, err
	}
	if err := refuse(cfg, mesh.Name, network); err != nil {
		if closeErr := network.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("network: close watch: %w", closeErr))
		}
		return nil, err
	}
	routes, _ := hubRuntime.Selection.(underlayRoutes)
	selection, _ := hubRuntime.Selection.(kernel.UnderlaySelection)
	ctx, cancel := context.WithCancel(context.Background())
	c := &Client{
		Mesh: mesh, privateKey: privateKey,
		speaker: speaker, hub: hub, closeHub: closeHub, closeUnderlay: closeUnderlay, underlayRoutes: routes, selection: selection, underlaySelection: hubRuntime.Selection, prepare: hubRuntime.Prepare,
		host:     host,
		sessions: sessions,
		workers:  max(1, runtime.GOMAXPROCS(0)),
		ctx:      ctx, cancel: cancel,
		dialers: make(map[string]*dialer),
		running: startedSubsystems(),
		started: time.Now(),
		events:  bus,
		network: network,

		borderNetwork: make(chan struct{}, 1),
		borderRefusal: kernelexit.RefuseBorder,
		ruleDump:      kernel.DumpRules,
		routeGet:      kernel.RouteGet,
		sysctl:        Sysctl,
		fallbackRead:  kernel.ReadFallback,
	}
	c.sessions.events = bus
	c.sessions.trust = liveTrust{c}
	c.sessions.steering = mesh.Steering()
	c.dropReported.Store(-int64(espDropReportInterval))
	c.serving.Store(&servingState{cfg: cfg, index: x})
	mesh.SetAnswerSources(answerSources(cfg))
	startDecision(mesh, cfg)
	return c, nil
}

// startDecision hands mesh what its forwarding decision reads of cfg from the start
func startDecision(mesh *netstack.Mesh, cfg *config.Config) {
	// a reload that changes cap.transit is refused, so the decision reads the start's
	mesh.SetTransit(cfg.Transits())
	mesh.SetOverlay(cfg.Overlay)
	// a reload that changes cap.egress is refused, so the start's prefixes hold
	mesh.SetEgressPrefixes(cfg.Advertised())
}

// Run is called once, and runs until ctx ends or Close is called. It returns
// only after peer handshakes, IKE sessions, ESP workers and Babel timers have
// stopped, including cancellation during dialing, and reports shutdown failures.
func (c *Client) Run(ctx context.Context) (err error) {
	// Tell every peer before the sessions go, rather than leaving each of them
	// sending ESP into an SPI we no longer accept until its own dead peer
	// detection expires. It runs before c.cancel because a canceled session
	// has no loop left to carry the Delete.
	stop := context.AfterFunc(ctx, func() {
		c.stopDialers()
		c.leave()
		c.cancel()
	})
	defer stop()
	defer func() { err = c.Close() }()
	if ctx.Err() != nil {
		c.cancel()
	}
	if c.network != nil {
		c.peers.Go(func() { c.followNetwork(c.ctx) })
	}
	c.firstDial()
	<-c.ctx.Done()
	// Done before the hub closes, so a dialer reads the session ending as
	// this node stopping. See stopping.
	_ = c.closeHubOnce()
	c.stopDialers()
	c.peers.Wait()
	return nil
}

// firstDial puts the node on the mesh as up does, under reloadMu, and dials
// nothing once the stop has begun
func (c *Client) firstDial() {
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	if c.refuseWhileStopping("dial") == nil {
		c.syncMesh()
	}
}

// MarkStopping refuses up, reload and redial from here on and returns at
// once, for the cancel that ends the daemon's run, which must not wait on a
// verb
func (c *Client) MarkStopping() { c.stopBegun.Store(true) }

// BeginStop refuses up, reload and redial from here on, then returns once one
// that held reloadMu as the stop began has returned
func (c *Client) BeginStop() {
	c.stopBegun.Store(true)
	// a verb that takes the lock after this one reads the flag set above
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
}

// refuseWhileStopping is the answer up, reload and redial get once the daemon's stop has begun, and nil before
// c.reloadMu is held
func (c *Client) refuseWhileStopping(verb string) error {
	if !c.stopBegun.Load() {
		return nil
	}
	return fmt.Errorf("control: this node is stopping, so it cannot %s", verb)
}

// leave closes every session, then stops the loops and waits for them
// it reports the paths of the sessions it closed
func (c *Client) leave() []string {
	closed := c.sessions.closeAll()
	c.syncMesh()
	return closed
}

// syncMesh brings the dialers, the responder and the speaker to what the node's place on the mesh asks for
// that is everything the file names while the node is on it and nothing once it is off
// it waits for each loop it stops to end
func (c *Client) syncMesh() {
	for _, stopped := range c.syncPeers() {
		<-stopped.done
	}
	c.syncResponder()
	c.syncSpeaker()
}

// onMeshLocked reports whether this node dials, answers and speaks Babel
// it does until the shutdown starts or somebody takes it down, and c.dialersMu is held
func (c *Client) onMeshLocked() bool {
	return !c.stopped && c.downSince.Load() == nil && c.ctx.Err() == nil
}

// speakerRun is one run of the speaker, with the cancel that ends it and done closed once it has
type speakerRun struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// syncSpeaker runs the speaker while the node is on the mesh and stops it once it is not, waiting for it to return
// nothing starts it again behind the flag that stopped it, so two runs of the one speaker never overlap
func (c *Client) syncSpeaker() {
	c.dialersMu.Lock()
	run, want := c.speakerRun, c.onMeshLocked()
	if want && run == nil {
		ctx, cancel := context.WithCancel(c.ctx)
		started := &speakerRun{cancel: cancel, done: make(chan struct{})}
		c.speakerRun = started
		c.peers.Go(func() {
			defer close(started.done)
			_ = c.speaker.Run(ctx)
		})
	}
	if want || run == nil {
		c.dialersMu.Unlock()
		return
	}
	c.speakerRun = nil
	c.dialersMu.Unlock()
	run.cancel()
	<-run.done
}

func (c *Client) closeHubOnce() error {
	c.hubOnce.Do(func() { c.hubErr = c.closeHub(c.hub) })
	return c.hubErr
}

// Close is idempotent and can interrupt Run.
// The network watch closes before the underlay, so on darwin both readers of
// the shared watcher are gone before the watcher closes.
func (c *Client) Close() error {
	if c.exit.Load() == nil {
		c.ExitStopped()
	}
	c.closeOnce.Do(func() {
		c.cancel()
		hubErr := c.closeHubOnce()
		var watchErr error
		if c.network != nil {
			watchErr = c.network.Close()
		}
		underlayErr := c.closeUnderlay()
		c.Mesh.Close()
		if hubErr != nil {
			hubErr = fmt.Errorf("transport: close hub: %w", hubErr)
		}
		if watchErr != nil {
			watchErr = fmt.Errorf("network: close watch: %w", watchErr)
		}
		if underlayErr != nil {
			underlayErr = fmt.Errorf("underlay: close: %w", underlayErr)
		}
		c.closeErr = errors.Join(hubErr, watchErr, underlayErr)
	})
	return c.closeErr
}

// SetExit hands the node and the mesh the exit the command built, before the
// sessions start and before the exit's first pass. The mesh reads the exit only
// once a readiness word names a family ready, and the exit's hooks set those
// words after SetExit, so a session that delivers earlier finds no family ready
// and leaves the exit unread. The mesh hands it both egress verdicts' batches,
// Republish reads its announcement, the status renders its Status, and down and
// up reach its SetEnabled, a node that starts down handing it its stop here.
// An exit that builds packets of its own takes the host's default TTL and hop
// limit here and at each reload. Go's memory limit is held for an exit sized
// within a budget here and at each reload, until ExitStopped.
func (c *Client) SetExit(exit egress.Exit) error {
	c.runningMu.Lock()
	defer c.runningMu.Unlock()
	if b, ok := exit.(budgeted); ok {
		if err := c.acquireMemoryLimit(); err != nil {
			return err
		}
		c.weigh(b, "start")
	}
	c.Mesh.SetExit(exit)
	c.exit.Store(&exit)
	if limited, ok := exit.(hopLimited); ok {
		c.handHopLimits(limited)
	}
	if c.downSince.Load() != nil {
		exit.SetEnabled(false)
	}
	return nil
}

// SetEgressReady takes the translator's readiness per family, which egress
// through the egress segments and through the prefixes it advertises both wait
// on, and its word on whether the egress SIDs are served. The mesh learns
// it before a SID's /128 or an advertised prefix is originated or retracted: a
// packet either attracts finds the mesh handing it to the exit, and a packet
// arriving after the translation went is dropped before the retraction reaches
// anyone.
func (c *Client) SetEgressReady(v4, v6, serves bool) {
	c.egressMu.Lock()
	c.translator4, c.translator6 = v4, v6
	c.moveMeshEgressLocked()
	c.egressMu.Unlock()
	c.egressServes.Store(serves)
	c.Republish()
}

// WithdrawEgress stops queued exit writes before a changed translation table
// can stall republication, leaving the announcement for the exit to withdraw
func (c *Client) WithdrawEgress() {
	c.egressMu.Lock()
	c.translator4, c.translator6 = false, false
	c.moveMeshEgressLocked()
	c.egressMu.Unlock()
	c.egressServes.Store(false)
}

// moveMeshEgressLocked runs with c.egressMu held.
func (c *Client) moveMeshEgressLocked() {
	c.Mesh.SetEgressReady(c.translator4, c.translator6)
	c.Mesh.SetAdvertisedReady(c.translator4 && c.advertised4, c.translator6 && c.advertised6)
}

// borderFilter is the antispoof filter as the node reloads and reports it. The
// command builds it, since it owns a table in the host's packet filter and
// this owns the mesh.
type borderFilter interface {
	SetConfig(egress.Border) error
	Apply(context.Context, egress.Border) error
	Capability() egress.Border
	Inside() []string
	Where() string
	Stats() egress.BorderStats
	Debug() egress.BorderDebug
}

// SetBorder hands the node the antispoof filter the command built, which a
// reload hands the overlay, the exemptions and this node's own prefixes and
// addresses, and the status reads
func (c *Client) SetBorder(f borderFilter) { c.border.Store(&f) }

// BorderInside is the devices the antispoof filter accepts after its drop of
// an IPv4-mapped source where it holds one: the mesh tun and the loopback
// link, through which a packet this host sends to its own address meets
// prerouting. A reload moves neither of them.
func (c *Client) BorderInside() []string {
	return []string{c.Mesh.Name, kernel.Loopback}
}

// BorderRuntime hands the antispoof filter what the node resolves at startup: the
// mesh tun, the devices inside the mesh, the bus, the sets as the mesh's table
// and the host's network give them now, a wake for each of those two, and the
// state directory, which SetStateDir names first. It takes a reader of the
// mesh's table, so the command calls it once.
func (c *Client) BorderRuntime() egress.BorderRuntime {
	return egress.BorderRuntime{
		Tun:      c.Mesh.Name,
		Inside:   c.BorderInside(),
		Events:   c.events,
		Sets:     c.borderSets,
		Routes:   c.Mesh.Routes.Changes(),
		Network:  c.borderNetwork,
		StateDir: c.stateDir,
	}
}

// borderSets is the antispoof filter's sets now, which it derives on each pass
// from the configuration the filter holds, border, and from the mesh's table
// and the host's links. Only cap.egress's classes are read from the file
// stored, and a reload refuses to move them.
func (c *Client) borderSets(border *egress.Border) egress.BorderSets {
	var overlay []schema.Prefix
	if border != nil {
		overlay = border.Overlay
	}
	snapshot := c.Mesh.Routes.Snapshot()
	var classes []egress.Class
	if exit := c.config().Egress(); exit != nil {
		classes = exit.Translate
	}
	sets := egress.BorderSets{
		Owned: kernel.OwnedSources(snapshot, overlay),
		None:  kernel.NoneDestinations(classes, snapshot, overlay),
	}
	if border != nil {
		network := c.networkState()
		for _, family := range []kernel.NetworkFamily{network.IPv4, network.IPv6} {
			for _, link := range family.Links {
				sets.Links = append(sets.Links, link.Name)
			}
		}
		slices.Sort(sets.Links)
		sets.Links = slices.Compact(sets.Links)
		sets.CarveOuts = kernel.CarveOuts(network, overlay)
		carved, conflicts := kernel.CarvedSets(border, sets.CarveOuts, snapshot)
		sets.Carved = carved
		for i, conflict := range conflicts {
			if origin, ok := c.speaker.SelectedOrigin(conflict.Prefix); ok {
				conflicts[i].RouterID = hex.EncodeToString(origin[:])
			}
		}
		conflicts = append(conflicts, kernel.OwnCopies(border.Exemptions(), border.Own, func(prefix netip.Prefix) (string, bool) {
			origin, ok := c.speaker.OfferedOrigin(prefix)
			return hex.EncodeToString(origin[:]), ok
		})...)
		sets.Conflicts = conflicts
	}
	return sets
}

// KernelRuntime assembles what cap.table's reconciler reads from outside the
// capability: the device the mesh actually got and the addresses the
// transport has to keep reaching, which only a running node knows, and what
// other capabilities write, the prefixes cap.route announces and the overlay.
//
// It is assembled here rather than in the command because most of it is this
// client's own and the rest is the configuration it runs. The command builds
// the reconciler from it. See kernel.Runtime for what each field decides.
func (c *Client) KernelRuntime() kernel.Runtime {
	cfg := c.config()
	var classes []egress.Class
	if exit := cfg.Egress(); exit != nil {
		classes = exit.Translate
	}
	return kernel.Runtime{
		Interface:     c.Mesh.Name,
		OwnsDevice:    c.Mesh.Created,
		Underlay:      c.Underlay,
		Announced:     cfg.Routes().Announced(),
		Overlay:       cfg.Overlay,
		Classes:       classes,
		Advertised:    cfg.Advertised(),
		EgressSegment: len(cfg.Segments().Egress()) > 0,
		Sessions:      c.LiveSessions,
		Sends:         c.liveSends,
		Host:          c.host,
		Events:        c.events,
		Network:       c.networkState,
		Resolvers:     kernel.ResolvedLinkServers,
		Selection:     c.selection,
	}
}

// LiveSessions is how many of this node's sessions have recently proved their
// peer is there. The route reconciler reads it before it hands this machine's
// own traffic to the mesh, so the answer is deliberately the narrow one: a
// session that is merely installed proves nothing, and a peer that rebooted
// leaves one looking established for over a minute.
func (c *Client) LiveSessions() int {
	return c.sessions.liveCount()
}

func (c *Client) liveSends() []kernel.Send {
	live := c.sessions.snapshot()
	out := make([]kernel.Send, 0, len(live))
	for _, session := range live {
		if send := session.session.Mux().Sends(); send.Destination.IsValid() {
			out = append(out, kernel.Send(send))
		}
	}
	return out
}

// dialer is one running peer loop. It is a pointer so an entry has an identity
// a later goroutine can compare against, which a func value cannot provide.
//
// wake cuts short the wait before the next dial, and is buffered so a redial
// arriving while the loop is dialing rather than waiting is not lost and does
// not block the caller. One place is enough: two asks that land before the
// loop comes round are one attempt either way.
//
// done is closed once the loop has returned, session and all. A sweep that
// stops the loop waits on it.
type dialer struct {
	cancel context.CancelFunc
	wake   chan struct{}
	done   chan struct{}
}

// stopDialers refuses any further dialer before the wait below begins. It is
// the write half of the check syncPeers makes under the same lock: without it
// a SIGHUP that reaches syncPeers as Run is shutting down can call Go on a
// WaitGroup whose counter has already reached zero and whose Wait has already
// started, which is a panic rather than a race the scheduler smooths over.
func (c *Client) stopDialers() {
	c.dialersMu.Lock()
	defer c.dialersMu.Unlock()
	c.stopped = true
}

// stopping lets a dialer tell this node going down from a peer worth retrying.
// The context does not: closeAll runs before c.cancel, deliberately, so a
// Delete still has a loop to carry it, and every dialer whose session ends in
// that window would otherwise say "reconnecting in 10s" at the one moment none
// of them will.
// down sweeps the same way before it cancels the dialers, so it counts as well
func (c *Client) stopping() bool {
	c.dialersMu.Lock()
	defer c.dialersMu.Unlock()
	return c.stopped || c.downSince.Load() != nil
}
