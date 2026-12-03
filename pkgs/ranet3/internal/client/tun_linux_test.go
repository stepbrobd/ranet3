// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/esp"
	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/packet"
	"ranet3.com/pkgs/ranet3/schema"
	"ranet3.com/pkgs/ranet3/srv6"
)

// captureWait is how long a read of the capture waits for a packet before the SYN is sent again
const captureWait = time.Second

// synPort is the port each SYN below goes to
// and tells it apart from anything else the capture reads
const synPort = 443

// a SYN a peer sends through its session reaches the tun with its MSS lowered to what this node's session carries back
// the MSS bravo's link.mtu leaves is that link.mtu less the IP and TCP headers of the SYN's family
// alpha hands each SYN straight to its session
// which leaves bravo's inbound path the only one that can have lowered it
// a steered SYN reaches bravo inside an outer IPv6 header to an End.DT46 SID of bravo's, which the session's own clamp passes over
// and its MSS is lowered to the same once bravo takes it out of that header
// a capture on bravo's tun reads the SYN as the kernel receives it
// with every byte but the MSS and the checksum as alpha sent it
// and bravo counts the clamp, at the session for a SYN it carries bare and at the End.DT46 for a steered one
func TestTUNClampsTheMSSOfASYNArrivingThroughASession(t *testing.T) {
	netnstest.RunIsolated(t, func(t *testing.T) {
		const session = 1300
		mesh, err := netstack.NewNamed(0, "synclamp0", false, nil)
		if err != nil {
			t.Fatalf("open bravo's mesh: %v", err)
		}
		t.Cleanup(mesh.Close)
		capture := captureInbound(t, mesh.Name)
		alpha, bravo := newLoopbackMeshOn(t, mesh)
		exit := netip.MustParseAddr("fd00:b::d7")
		cfg := *bravo.client.config()
		// no resolution closes the peer the SYNs go to, since only alpha dials
		cfg.Dial.To = nil
		cfg.Link.MTU = session
		cfg.Cap.Segment = &srv6.Segments{Local: []srv6.Segment{{SID: schema.AddrFrom(exit), Behavior: srv6.BehaviorEndDT46}}}
		// holding the headend's outer source below
		cfg.Overlay = overlayOf(alpha.prefix.Masked().String())
		segments, _, err := cfg.SegmentTables()
		if err != nil {
			t.Fatalf("build bravo's segment table: %v", err)
		}
		// as New installs the table of cap.segment
		mesh.SetSegments(segments)
		setServingConfig(bravo.client, &cfg)
		// the IPv4 destinations below are bravo's own, as a prefix it announced would make them, so its mesh writes them to the tun
		mesh.Routes.Set(netip.Prefix{}, netip.MustParsePrefix("192.0.2.0/24"), netstack.Local)
		run(t, alpha, bravo)
		var peer *netstack.Peer
		waitFor(t, convergeBudget, "alpha forwarding to bravo's prefix", func() bool {
			found, verdict, _ := alpha.client.Mesh.Routes.Resolve(netip.Addr{}, bravo.prefix.Addr().Next())
			peer = found
			return verdict == netstack.RoutePeer && found != nil
		})
		headend := alpha.prefix.Addr().Next()
		for _, arm := range []struct {
			name                string
			source, destination netip.Addr
			nextHeader          byte
			mss                 uint16
			steered             bool
		}{
			{"IPv4", netip.MustParseAddr("203.0.113.2"), netip.MustParseAddr("192.0.2.1"), esp.NextHeaderIPv4, session - 40, false},
			{"IPv6", headend, bravo.prefix.Addr().Next(), esp.NextHeaderIPv6, session - 60, false},
			{"IPv4 steered to an End.DT46 SID", netip.MustParseAddr("203.0.113.2"), netip.MustParseAddr("192.0.2.11"), esp.NextHeaderIPv4, session - 40, true},
			{"IPv6 steered to an End.DT46 SID", headend, netip.MustParseAddr("fd00:b::11"), esp.NextHeaderIPv6, session - 60, true},
		} {
			t.Run(arm.name, func(t *testing.T) {
				syn := synTo(arm.source, arm.destination, 1460)
				send, nextHeader := syn, arm.nextHeader
				if arm.steered {
					outer, err := srv6.Encapsulate(syn, headend, []netip.Addr{exit})
					if err != nil {
						t.Fatalf("encapsulate the SYN toward %s: %v", exit, err)
					}
					send, nextHeader = outer, esp.NextHeaderIPv6
				}
				clamped := mesh.MSSClamped()
				got := sendUntilCaptured(t, peer, send, nextHeader, capture, arm.destination)
				if want := withMSS(syn, arm.mss); !bytes.Equal(got, want) {
					t.Errorf("a SYN from %s with an MSS of 1460 reached bravo's tun with an MSS of %d, want %d, as %x where %x was wanted",
						arm.source, binary.BigEndian.Uint16(got[tcpOffset(got)+22:]), arm.mss, got, want)
				}
				if mesh.MSSClamped() == clamped {
					t.Errorf("bravo lowered the MSS of a SYN from %s and counted no clamp", arm.source)
				}
			})
		}
	})
}

// a reload moves the tun New opened to link.mtu less the longest steering list, read back from the kernel
// whether link.mtu moves or the list grows by a segment
func TestTUNFollowsAReloadOfLinkMTUOrTheSteering(t *testing.T) {
	header := func(segments int) int { return 40 + 8 + 16*segments }
	a, b := "3fff:b:0:206::1", "3fff:b:0:406::1"
	for name, move := range map[string]struct {
		old, next func(*config.Config)
		from, to  int
	}{
		"link.mtu raised": {func(*config.Config) {}, func(c *config.Config) { c.Link.MTU = 2000 }, 1400, 2000},
		"a list one segment longer": {
			func(c *config.Config) {
				// an overlay holding steering's outer source, where every steering's has to lie
				c.Overlay = overlayOf("3fff::/20")
				c.Cap.Segment = steering(a)
			},
			func(c *config.Config) { c.Cap.Segment = steering(a, b) },
			1400 - header(1), 1400 - header(2),
		},
	} {
		t.Run(name, func(t *testing.T) {
			netnstest.EnterEmpty(t)
			c, path := startOnTUN(t, move.old)
			if got := linkMTU(t, c.Mesh.Name); got != move.from {
				t.Fatalf("New opened the tun at %d bytes, want %d", got, move.from)
			}
			next := *c.config()
			move.next(&next)
			writeConfig(t, path, &next)
			if err := c.ReloadFrom(path); err != nil {
				t.Fatalf("the reload was refused: %v", err)
			}
			if got := linkMTU(t, c.Mesh.Name); got != move.to {
				t.Errorf("the tun holds %d bytes after the reload, want %d", got, move.to)
			}
		})
	}
}

// mtuTun is a routeTun that reads back the MTU its setter last took, as a kernel device does
type mtuTun struct {
	routeTun
	mtu atomic.Int64
}

func (d *mtuTun) MTU() (int, error) { return int(d.mtu.Load()), nil }

// a link.mtu reload whose device write is refused keeps the old configuration and the live session's link in force
// its event carries the refusal and the MTU the device reads back, and never link.mtu as applied
// and the identical reload reaches the write again
func TestReloadReportsTUNMTUInForceWhenSetterFails(t *testing.T) {
	c, path, _, bus := reloadOf(t, func(cfg *config.Config) {
		cfg.Dial.To = nil
		cfg.Link.Listen = true
	})
	refused := errors.New("tun mtu refused")
	dev := &mtuTun{}
	dev.mtu.Store(netstack.DefaultMTU)
	var writes []int
	c.Mesh = netstack.NewOnDeviceWithMTU(dev, func(_ string, mtu int) error {
		writes = append(writes, mtu)
		if len(writes) == 1 {
			return refused
		}
		dev.mtu.Store(int64(mtu))
		return nil
	})
	t.Cleanup(c.Mesh.Close)
	search := newPathDriver(nil, nil, c.events, &c.probes, defaultProbeTimeout, confirmInterval)
	search.peer = sinkPeer(t, "example/gateway:1@0")
	remote := identity.MustParse("example/gateway:1")
	key, err := c.index().Key(remote)
	if err != nil {
		t.Fatal(err)
	}
	c.sessions.live[search.peer.ID] = &liveSession{session: &ike.Session{}, peer: remote, key: key, pmtu: search}
	defer delete(c.sessions.live, search.peer.ID)
	old := c.config()
	next := *old
	next.Link.MTU = 2000
	writeConfig(t, path, &next)

	err = c.ReloadFrom(path)
	if !errors.Is(err, refused) {
		t.Fatalf("reload answered %v, want the tun setter error", err)
	}
	if c.config() != old {
		t.Errorf("refused write serves link.mtu %d, want the old configuration", c.config().Link.MTU)
	}
	if got := search.link.Load(); got != nil {
		t.Errorf("refused write relinked the live session to %+v", got)
	}
	got := lastReload(t, bus)
	if _, applied := got["applied"]; applied || got["stage"] != "tun mtu" || got["err"] != err.Error() || got["tun_mtu"] != strconv.Itoa(netstack.DefaultMTU) {
		t.Errorf("reload event was %v, want the setter error at stage tun mtu with tun_mtu %d and no applied", got, netstack.DefaultMTU)
	}

	if err := c.ReloadFrom(path); err != nil {
		t.Fatalf("identical retry refused: %v", err)
	}
	if len(writes) != 2 || writes[1] != writes[0] {
		t.Fatalf("the setter took %v, want the refused write and its retry", writes)
	}
	if mtu, _ := dev.MTU(); c.config().Link.MTU != next.Link.MTU || mtu != writes[len(writes)-1] {
		t.Errorf("retry serves link.mtu %d with device readback %d, want link.mtu %d on the device at %v", c.config().Link.MTU, mtu, next.Link.MTU, writes)
	}
	if got := search.link.Load(); got == nil || got.mtu != next.Link.SessionMTU() {
		t.Errorf("retry relinked the live session to %+v, want link.mtu %d", got, next.Link.SessionMTU())
	}
	if got := lastReload(t, bus); got["applied"] != "link.mtu" || got["err"] != "" || got["tun_mtu"] != "" {
		t.Errorf("retry event was %v, want link.mtu applied without error", got)
	}
}

// status carries the counts of the reads cap.exit via's path took off the tun, in place of the reconciler's stand-in
// and apart from the totals, which count a read a cap.segment steer entry took as well
// one read toward the internet goes along the path and one toward the entry's prefix by the entry, each steered and finding no route to its first segment
func TestTUNStatusCountsTheReadsThePathAloneTook(t *testing.T) {
	netnstest.EnterEmpty(t)
	mesh, err := netstack.NewNamed(0, "pathcount0", false, nil)
	if err != nil {
		t.Fatalf("open the mesh: %v", err)
	}
	t.Cleanup(mesh.Close)
	own := netip.MustParsePrefix("192.0.2.1/32")
	internet, entry := netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("198.51.100.0/24")
	link, err := net.InterfaceByName(mesh.Name)
	if err != nil {
		t.Fatalf("look up %s: %v", mesh.Name, err)
	}
	netlink, err := netnstest.OpenNetlink()
	if err != nil {
		t.Fatalf("open netlink: %v", err)
	}
	defer netlink.Close()
	if err := errors.Join(netlink.AddAddress(link.Index, own), netlink.RouteVia(link.Index, internet, netip.Addr{}), netlink.RouteVia(link.Index, entry, netip.Addr{})); err != nil {
		t.Fatalf("route both destinations into the tun: %v", err)
	}
	// a read the path takes leaves the mesh, so its source is this node's own
	mesh.Routes.Set(netip.Prefix{}, own, netstack.Local)
	source := netip.MustParseAddr("3fff::2")
	entries := []srv6.Steer{{To: schema.PrefixFrom(entry), Via: []schema.Addr{schema.AddrFrom(netip.MustParseAddr("3fff:b:0:206::1"))}}}
	steering, err := srv6.NewSteerTable(entries, schema.AddrFrom(source))
	if err == nil {
		steering, err = steering.WithDefault(source, []netip.Addr{netip.MustParseAddr("3fff:b:0:306::3")})
	}
	if err != nil {
		t.Fatalf("build the steering: %v", err)
	}
	mesh.SetSteering(steering)
	c, _ := reloadFixture(t)
	c.Mesh = mesh
	c.SetReconciler(Reconciler{Status: func() control.KernelStatus {
		return control.KernelStatus{Enabled: true, Table: 200, ExitPath: &control.KernelExitPath{Via: []string{"3fff:b:0:306::3"}, State: "up", Steered: 7, Unrouted: 5}}
	}})
	for _, to := range []netip.Prefix{internet, entry} {
		conn, err := net.Dial("udp4", netip.AddrPortFrom(to.Addr().Next(), 9).String())
		if err != nil {
			t.Fatalf("dial %s: %v", to, err)
		}
		_, err = conn.Write([]byte("steered"))
		_ = conn.Close()
		if err != nil {
			t.Fatalf("send toward %s: %v", to, err)
		}
	}
	waitFor(t, convergeBudget, "both reads steered and unrouted", func() bool {
		return mesh.SegmentCounters().Unrouted >= 2 && mesh.PathCounters().Unrouted >= 1
	})
	want := netstack.PathCounters{Steered: 1, Unrouted: 1}
	if got := mesh.PathCounters(); got != want {
		t.Fatalf("the path took %+v of the reads, want %+v", got, want)
	}
	if path := c.kernel().ExitPath; path == nil || path.Steered != want.Steered || path.Unrouted != want.Unrouted {
		t.Errorf("status carries the path %+v, want its counts %+v of the %+v the mesh steered in all", path, want, mesh.SegmentCounters())
	}
}

// a node New starts on Linux forwards a read from a neighbor toward another node's prefix, which the kernel's entry rule judges
func TestTUNNodeLeavesAnUnownedReadToTheEntryRule(t *testing.T) {
	netnstest.EnterEmpty(t)
	neighbor, far := netip.MustParseAddr("2001:db8:100::30"), netip.MustParseAddr("3fff:20::1")
	c, _ := startOnTUN(t, func(*config.Config) {})
	peer := netstack.NewPeer("another node", nil, nil, nil)
	t.Cleanup(peer.Close)
	c.Mesh.Routes.Set(netip.Prefix{}, netip.MustParsePrefix("3fff:20::/32"), peer)
	if e := c.Mesh.ExplainRead(udpPacket(neighbor, far, 40000, 9, []byte("neighbor"))); e.Decision != netstack.TraceForward {
		t.Errorf("a read from %s to %s on a node started on Linux is %s %q, want %s", neighbor, far, e.Decision, e.Reason, netstack.TraceForward)
	}
}

// startOnTUN starts a node through New on a tun of its own, from the reload fixture's configuration with change made to it
// it returns the node and the path a reload reads its next configuration from
func startOnTUN(t *testing.T, change func(*config.Config)) (*Client, string) {
	t.Helper()
	fixture, path := reloadFixture(t)
	cfg := *fixture.config()
	cfg.Link.TUN = "reload0"
	change(&cfg)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the configuration the node starts on is refused: %v", err)
	}
	c, err := New(&cfg, t.TempDir(), events.New())
	if err != nil {
		t.Fatalf("start the node: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return c, path
}

// sendUntilCaptured hands raw to peer until the capture reads a SYN to synPort of destination, and returns that SYN
// it sends again after each captureWait the capture reads nothing in
// the destination tells this caller's SYN from a copy an earlier one sent again
func sendUntilCaptured(t *testing.T, peer *netstack.Peer, raw []byte, nextHeader byte, capture int, destination netip.Addr) []byte {
	t.Helper()
	buf := make([]byte, 1<<16)
	for deadline := time.Now().Add(convergeBudget); time.Now().Before(deadline); {
		place, err := peer.ReserveRawOrDrop(bytes.Clone(raw), nextHeader)
		if err != nil {
			t.Fatalf("hand the SYN to the session: %v", err)
		}
		if err := place.Send(); err != nil {
			t.Fatalf("send the SYN: %v", err)
		}
		for {
			n, _, err := unix.Recvfrom(capture, buf, 0)
			if errors.Is(err, unix.EAGAIN) {
				break
			}
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil {
				t.Fatalf("read the capture: %v", err)
			}
			if got := buf[:n]; isSYNTo(got, destination, synPort) {
				return bytes.Clone(got)
			}
		}
	}
	t.Fatalf("no SYN to %s reached the tun within %s", destination, convergeBudget)
	return nil
}

// isSYNTo reports whether raw is an IP packet to destination carrying a TCP SYN to port
func isSYNTo(raw []byte, destination netip.Addr, port uint16) bool {
	offset := tcpOffset(raw)
	if offset == 0 || len(raw) < offset+20 || binary.BigEndian.Uint16(raw[offset+2:]) != port || raw[offset+13]&0x02 == 0 {
		return false
	}
	if raw[0]>>4 == 4 {
		return netip.AddrFrom4([4]byte(raw[16:20])) == destination
	}
	return netip.AddrFrom16([16]byte(raw[24:40])) == destination
}

// tcpOffset is where TCP starts in the IPv4 or IPv6 packet raw, zero for a packet that carries no TCP right after its header
func tcpOffset(raw []byte) int {
	switch {
	case len(raw) >= 20 && raw[0]>>4 == 4 && raw[9] == 6:
		return int(raw[0]&0x0f) * 4
	case len(raw) >= 40 && raw[0]>>4 == 6 && raw[6] == 6:
		return 40
	}
	return 0
}

// synTo is an IP packet from source to destination carrying a TCP SYN to synPort with one option, an MSS of mss
func synTo(source, destination netip.Addr, mss uint16) []byte {
	segment := make([]byte, 24)
	binary.BigEndian.PutUint16(segment[0:], 40000)
	binary.BigEndian.PutUint16(segment[2:], synPort)
	binary.BigEndian.PutUint32(segment[4:], 1)
	segment[12], segment[13] = 6<<4, 0x02
	binary.BigEndian.PutUint16(segment[14:], 64240)
	copy(segment[20:], []byte{2, 4, byte(mss >> 8), byte(mss)})
	var raw []byte
	if source.Is4() {
		raw = make([]byte, 20, 20+len(segment))
		raw[0] = 0x45
		binary.BigEndian.PutUint16(raw[2:], uint16(20+len(segment)))
		raw[8], raw[9] = 64, 6
		copy(raw[12:], source.AsSlice())
		copy(raw[16:], destination.AsSlice())
		binary.BigEndian.PutUint16(raw[10:], ^uint16(packet.Sum(0, raw)))
	} else {
		raw = make([]byte, 40, 40+len(segment))
		raw[0] = 0x60
		binary.BigEndian.PutUint16(raw[4:], uint16(len(segment)))
		raw[6], raw[7] = 6, 64
		copy(raw[8:], source.AsSlice())
		copy(raw[24:], destination.AsSlice())
	}
	raw = append(raw, segment...)
	sumTCP(raw)
	return raw
}

// withMSS is the SYN synTo built, its MSS set to mss and its checksum written again
func withMSS(syn []byte, mss uint16) []byte {
	out := bytes.Clone(syn)
	binary.BigEndian.PutUint16(out[tcpOffset(out)+22:], mss)
	sumTCP(out)
	return out
}

// sumTCP writes the checksum of the TCP segment in the IP packet raw
// over the pseudo-header of RFC 9293 section 3.1 under IPv4 and of RFC 8200 section 8.1 under IPv6
func sumTCP(raw []byte) {
	offset := tcpOffset(raw)
	segment := raw[offset:]
	length := binary.BigEndian.AppendUint16(nil, uint16(len(segment)))
	pseudo := slices.Concat(raw[12:20], []byte{0, 6}, length)
	if offset == 40 {
		pseudo = slices.Concat(raw[8:40], []byte{0, 0}, length, []byte{0, 0, 0, 6})
	}
	binary.BigEndian.PutUint16(segment[16:], 0)
	binary.BigEndian.PutUint16(segment[16:], ^uint16(packet.Sum(packet.Sum(0, pseudo), segment)))
}

// captureInbound opens a packet socket that reads each packet crossing the link name
// the ones the mesh writes into it among them
// a read waits captureWait for one
func captureInbound(t *testing.T, name string) int {
	t.Helper()
	fd, err := openCapture(name, captureWait)
	if err != nil {
		t.Fatalf("capture %s: %v", name, err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return fd
}

// openCapture opens a packet socket reading each packet crossing the link name in the calling thread's namespace, each read waiting wait
func openCapture(name string, wait time.Duration) (int, error) {
	link, err := net.InterfaceByName(name)
	if err != nil {
		return -1, err
	}
	// every protocol, in the network byte order packet(7) takes it in
	all := binary.NativeEndian.Uint16(binary.BigEndian.AppendUint16(nil, unix.ETH_P_ALL))
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(all))
	if err != nil {
		return -1, err
	}
	timeout := unix.NsecToTimeval(wait.Nanoseconds())
	if err := errors.Join(unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: all, Ifindex: link.Index}),
		unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &timeout)); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// linkMTU is the MTU the kernel holds for the link name
// read through the standard library rather than through the code under test
func linkMTU(t *testing.T, name string) int {
	t.Helper()
	link, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatalf("look up %s: %v", name, err)
	}
	return link.MTU
}
