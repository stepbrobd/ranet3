// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package egresstest

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/internal/nftables"
)

// plan is the Linux network's prefixes in one family
type plan struct {
	name string
	// leaf is the leaf's prefix on its tun and spare its second address there,
	// mesh the exit's on the mesh's tun, uplink the exit's on its uplink and
	// class the address it holds beside it
	leaf, spare, mesh, uplink, class netip.Prefix
	// up, far and narrow are the router's prefixes on its links to the exit
	// and to the server, farEnd and narrowEnd the server's ends of the last
	// two, and served the addresses the server holds behind them
	up, far, narrow   netip.Prefix
	farEnd, narrowEnd netip.Prefix
	served            [3]netip.Prefix
	// classes and serving are the prefixes the router routes to the exit's
	// class address and to the server's addresses
	classes, serving netip.Prefix
	// noHost sits on the router's link to the server where nothing holds it,
	// and noNetwork in nothing the router routes
	noHost, noNetwork netip.Addr
}

var plans = [2]plan{
	{
		name: "ipv4",
		leaf: netip.MustParsePrefix("192.0.2.2/24"), spare: netip.MustParsePrefix("192.0.2.3/24"), mesh: netip.MustParsePrefix("192.0.2.1/24"),
		uplink: netip.MustParsePrefix("198.51.100.1/28"), class: netip.MustParsePrefix("198.51.100.17/32"),
		up: netip.MustParsePrefix("198.51.100.2/28"), far: netip.MustParsePrefix("203.0.113.1/28"), narrow: netip.MustParsePrefix("203.0.113.33/28"),
		farEnd: netip.MustParsePrefix("203.0.113.2/28"), narrowEnd: netip.MustParsePrefix("203.0.113.34/28"),
		served:  [3]netip.Prefix{netip.MustParsePrefix("203.0.113.17/32"), netip.MustParsePrefix("203.0.113.18/32"), netip.MustParsePrefix("203.0.113.19/32")},
		classes: netip.MustParsePrefix("198.51.100.16/28"), serving: netip.MustParsePrefix("203.0.113.16/28"),
		noHost: netip.MustParseAddr("203.0.113.3"), noNetwork: netip.MustParseAddr("203.0.113.129"),
	},
	{
		name: "ipv6",
		leaf: netip.MustParsePrefix("3fff::2/64"), spare: netip.MustParsePrefix("3fff::3/64"), mesh: netip.MustParsePrefix("3fff::1/64"),
		uplink: netip.MustParsePrefix("2001:db8:1::1/64"), class: netip.MustParsePrefix("2001:db8:1:1::1/128"),
		up: netip.MustParsePrefix("2001:db8:1::2/64"), far: netip.MustParsePrefix("2001:db8:2::1/64"), narrow: netip.MustParsePrefix("2001:db8:4::1/64"),
		farEnd: netip.MustParsePrefix("2001:db8:2::2/64"), narrowEnd: netip.MustParsePrefix("2001:db8:4::2/64"),
		served:  [3]netip.Prefix{netip.MustParsePrefix("2001:db8:3::1/128"), netip.MustParsePrefix("2001:db8:3::2/128"), netip.MustParsePrefix("2001:db8:3::3/128")},
		classes: netip.MustParsePrefix("2001:db8:1:1::/64"), serving: netip.MustParsePrefix("2001:db8:3::/64"),
		noHost: netip.MustParseAddr("2001:db8:2::3"), noNetwork: netip.MustParseAddr("2001:db8:5::1"),
	},
}

func (p plan) family() Family {
	return Family{
		Name: p.name, Leaf: p.leaf.Addr(), Spare: p.spare.Addr(), Overlay: p.leaf.Masked(), Exit: []netip.Addr{p.mesh.Addr(), p.uplink.Addr(), p.class.Addr()},
		Uplink: p.uplink.Addr(), Class: p.class.Addr(),
		Server: p.served[0].Addr(), Transfer: p.served[1].Addr(), Second: p.served[2].Addr(),
		Router: p.up.Addr(), Narrow: p.narrowEnd.Addr(), NoHost: p.noHost, NoNetwork: p.noNetwork,
		MeshMTU: netstack.DefaultMTU, UplinkMTU: uplinkMTU, NarrowMTU: narrowMTU,
	}
}

// namespaces is the Linux network
type namespaces struct {
	leaf, exit, router, server *netnstest.Thread
	mesh                       *netstack.Mesh
	peer                       *netstack.Peer
	tun                        *os.File
	// read carries the leaf's packets from the tun's reader to the carrier,
	// until closed is
	read    chan []byte
	closed  chan struct{}
	running sync.WaitGroup

	mu   sync.Mutex
	back [][]byte

	// owned is whether the exit is the namespace the process runs in, its mesh
	// carrying only what its own nodes own
	owned bool
	// carrier is the datagram socket to the exit's host for a network whose
	// exit sits beyond it, nil for one whose exit has a namespace here, and
	// uplink the router's tun it carries
	carrier *net.UDPConn
	uplink  *os.File
}

// Namespaces builds the Linux network in four network namespaces, each new and
// empty and held by a thread of its own. The mesh routes the leaf's addresses
// to a peer whose session writes what it carries into the leaf's tun.
func Namespaces(t testing.TB) Network {
	t.Helper()
	return build(t, false, nil)
}

// Owned is Namespaces with the exit in the network namespace the whole process
// runs in, for a backend that opens sockets from whatever goroutine it runs
// on, and its mesh opened ownedOnly, as every platform that ships such a
// backend opens it. The caller has claimed that namespace, as
// netnstest.ClaimProcess does. Each Owned network takes its links and the
// class addresses back out of it when it closes.
func Owned(t testing.TB) Network {
	t.Helper()
	return build(t, true, nil)
}

// Carried is Namespaces with the exit on another host beyond carrier, a
// datagram socket connected to that host, which carries each packet of the
// exit's uplink whole in a datagram of its own. The exit's namespace keeps the
// mesh alone, opened as Owned opens it, and its veth gives way to a tun in the
// router's namespace named as the router's end, with the router's addresses
// on that link and the uplink's MTU, which the network pumps to and from
// carrier until it closes. The caller keeps carrier open across the networks
// it builds.
func Carried(t testing.TB, carrier *net.UDPConn) Network {
	t.Helper()
	return build(t, false, carrier)
}

func build(t testing.TB, owned bool, carrier *net.UDPConn) Network {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("creating a tun needs root on linux")
	}
	n := &namespaces{
		leaf: netnstest.StartThread(t), router: netnstest.StartThread(t), server: netnstest.StartThread(t),
		read: make(chan []byte, carryQueue), closed: make(chan struct{}), owned: owned, carrier: carrier,
	}
	if owned {
		process, err := os.Open(threadNamespace)
		if err != nil {
			t.Fatalf("open the process's network namespace: %v", err)
		}
		n.exit = netnstest.JoinThread(t, fmt.Sprintf("/proc/self/fd/%d", process.Fd()))
		_ = process.Close()
	} else {
		n.exit = netnstest.StartThread(t)
	}
	t.Cleanup(n.close)
	for _, step := range []struct {
		what  string
		where *netnstest.Thread
		do    func(netnstest.Netlink) error
	}{
		{"give the exit's links their addresses at once", n.exit, atOnce},
		{"give the router's links their addresses at once", n.router, atOnce},
		{"give the server's links their addresses at once", n.server, atOnce},
		{"keep the leaf's kernel off the ports the suite binds there", n.leaf, leafEphemeral},
		{"make the exit's uplink and the mesh's tun", n.exit, n.makeExit},
		{"make the router's links to the server", n.router, n.makeRouter},
		{"make the leaf's tun", n.leaf, n.makeLeaf},
		{"address the exit", n.exit, n.addressExit},
		{"address the router", n.router, n.addressRouter},
		{"address the server", n.server, n.addressServer},
		{"address the leaf", n.leaf, n.addressLeaf},
		{"route the exit", n.exit, n.routeExit},
		{"route the router", n.router, n.routeRouter},
		{"route the server", n.server, n.routeServer},
		{"route the leaf", n.leaf, n.routeLeaf},
		{"have the server drop a bare SYN to the simultaneous open's port", n.server, dropBareSYN},
		{"have the server lose what it sends at the held hop limit but a FIN, a SYN or a reset", n.server, loseHeld},
	} {
		if err := step.where.Do(func() error {
			netlink, err := netnstest.OpenNetlink()
			if err != nil {
				return err
			}
			defer netlink.Close()
			return step.do(netlink)
		}); err != nil {
			t.Fatalf("%s: %v", step.what, err)
		}
	}
	n.peer = netstack.NewPeer("example/leaf", func(int) (netstack.BatchSealer, error) { return seal, nil }, n.transmit, nil)
	for _, prefix := range leafHosts() {
		n.mesh.Routes.Set(netip.Prefix{}, prefix, n.peer)
	}
	n.running.Go(n.readLeaf)
	if n.carrier != nil {
		n.running.Go(n.readUplink)
		n.running.Go(n.readCarrier)
	}
	return n
}

// readUplink carries each packet the router sends toward the exit to the
// exit's host
func (n *namespaces) readUplink() {
	buf := make([]byte, readSize)
	for {
		size, err := n.uplink.Read(buf)
		if err != nil {
			return
		}
		// a datagram the far end refuses is a packet its uplink lost
		_, _ = n.carrier.Write(buf[:size])
	}
}

// readCarrier hands the router each IP packet the exit's host sends, until
// close moves the carrier's deadline to now. A refusal the last write drew
// from a far end not listening yet ends nothing.
func (n *namespaces) readCarrier() {
	buf := make([]byte, readSize)
	for {
		size, err := n.carrier.Read(buf)
		if errors.Is(err, syscall.ECONNREFUSED) {
			continue
		}
		if err != nil {
			return
		}
		if version := buf[0] >> 4; size == 0 || version != 4 && version != 6 {
			continue
		}
		_, _ = n.uplink.Write(buf[:size])
	}
}

func (n *namespaces) Family(v6 bool) Family {
	if v6 {
		return plans[1].family()
	}
	return plans[0].family()
}

func (n *namespaces) Exit() Host {
	return Host{
		Do: n.exit.Do, TUN: n.mesh.Name, Write: n.mesh.WriteHost,
		Mesh:    []netip.Addr{plans[0].mesh.Addr(), plans[1].mesh.Addr()},
		Members: leafHosts,
		Lanes:   n.mesh,
	}
}

func (n *namespaces) Leaf(f func() error) error { return n.leaf.Do(f) }

func (n *namespaces) Server(f func() error) error { return n.server.Do(f) }

func (n *namespaces) Carry(hand func(packets [][]byte)) {
	n.running.Go(func() {
		for {
			var batch [][]byte
			select {
			case packet := <-n.read:
				batch = append(batch, packet)
			case <-n.closed:
				return
			}
		waiting:
			for len(batch) < carryBatch {
				select {
				case packet := <-n.read:
					batch = append(batch, packet)
				default:
					break waiting
				}
			}
			hand(batch)
		}
	})
}

func (n *namespaces) Back() [][]byte {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.back[:len(n.back):len(n.back)]
}

// readLeaf reads the leaf's tun and passes on each packet from one of the
// leaf's own addresses, which a mesh carries, and none its stack sends from a
// link-local or unspecified source, which stays on the link
func (n *namespaces) readLeaf() {
	leaf := leafHosts()
	buf := make([]byte, readSize)
	for {
		size, err := n.tun.Read(buf)
		if err != nil {
			return
		}
		p, ok := parse(buf[:size])
		if !ok || !slices.ContainsFunc(leaf, func(own netip.Prefix) bool { return own.Addr() == p.src }) {
			continue
		}
		select {
		case n.read <- slices.Clone(buf[:size]):
		case <-n.closed:
			return
		}
	}
}

// transmit is the leaf's session sending what the mesh handed it, which comes
// back into the leaf's tun as a session's delivery would
func (n *namespaces) transmit(sealed [][]byte) error {
	n.mu.Lock()
	n.back = append(n.back, sealed...)
	n.mu.Unlock()
	for _, packet := range sealed {
		// a write the closing tun refuses is a packet no row reads any more
		_, _ = n.tun.Write(packet)
	}
	return nil
}

// seal carries the mesh's packets as they are, each copied out of the buffer
// the tun read it into
func seal(raw [][]byte, _ []byte, reuse [][]byte) ([][]byte, error) {
	sealed := reuse[:0]
	for _, packet := range raw {
		sealed = append(sealed, slices.Clone(packet))
	}
	return sealed, nil
}

// close stops the reader and the carrier, then the mesh and the leaf's peer
func (n *namespaces) close() {
	close(n.closed)
	if n.tun != nil {
		_ = n.tun.Close()
	}
	if n.uplink != nil {
		_ = n.uplink.Close()
	}
	if n.carrier != nil {
		_ = n.carrier.SetReadDeadline(time.Now())
	}
	n.running.Wait()
	if n.carrier != nil {
		// the next network the caller builds reads it again
		_ = n.carrier.SetReadDeadline(time.Time{})
	}
	if n.mesh != nil {
		n.mesh.Close()
	}
	if n.peer != nil {
		n.peer.Close()
	}
	if n.owned {
		// the namespace outlives the network, and the next one makes the same links
		_ = n.exit.Do(func() error {
			netlink, err := netnstest.OpenNetlink()
			if err != nil {
				return err
			}
			defer netlink.Close()
			for _, p := range plans {
				_ = netlink.DelAddress(loopbackIndex, p.class)
			}
			return netnstest.DelLink(exitUplink)
		})
	}
}

func (n *namespaces) makeExit(netlink netnstest.Netlink) error {
	if err := forward(); err != nil {
		return err
	}
	if n.carrier == nil {
		if err := netlink.AddVeth(exitUplink, routerUplink, uplinkMTU, n.router.Path); err != nil {
			return fmt.Errorf("make %s: %w", exitUplink, err)
		}
	}
	ownedOnly := n.owned || n.carrier != nil
	mesh, err := netstack.NewNamed(netstack.DefaultMTU, meshLink, ownedOnly, nil)
	if err != nil {
		return err
	}
	n.mesh = mesh
	if ownedOnly {
		// the exit's answers leave from its router-id, as a node's do, which is
		// its mesh address of each family here, and an ICMPv4 one carries the
		// host's default TTL as a client hands its mesh, without which the mesh
		// builds none, as RFC 1812 section 4.2.2.9 has no router send a TTL of 0
		mesh.SetAnswerSources(netstack.AnswerSources{Router4: plans[0].mesh.Addr(), Router6: plans[1].mesh.Addr()})
		mesh.SetAnswerTTL(answerTTL)
	}
	return nil
}

func (n *namespaces) makeRouter(netlink netnstest.Netlink) error {
	if err := forward(); err != nil {
		return err
	}
	if err := netlink.AddVeth(routerFar, serverFar, 0, n.server.Path); err != nil {
		return fmt.Errorf("make %s: %w", routerFar, err)
	}
	if err := netlink.AddVeth(routerNarrow, serverNarrow, narrowMTU, n.server.Path); err != nil {
		return fmt.Errorf("make %s: %w", routerNarrow, err)
	}
	if n.carrier != nil {
		uplink, err := openTUN(routerUplink, uplinkMTU)
		if err != nil {
			return err
		}
		n.uplink = uplink
	}
	return nil
}

// makeLeaf makes the leaf's tun
func (n *namespaces) makeLeaf(netnstest.Netlink) error {
	tun, err := openTUN(leafLink, netstack.DefaultMTU)
	if err != nil {
		return err
	}
	n.tun = tun
	return nil
}

// openTUN makes the tun name of mtu in the calling thread's namespace, which
// hands its reader each packet whole
func openTUN(name string, mtu int) (*os.File, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	ifr, err := unix.NewIfreq(name)
	if err == nil {
		ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
		err = unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr)
	}
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("make %s: %w", name, err)
	}
	tun := os.NewFile(uintptr(fd), name)
	link, err := net.InterfaceByName(name)
	if err == nil {
		err = netnstest.SetLinkMTU(link.Index, mtu)
	}
	if err != nil {
		_ = tun.Close()
		return nil, err
	}
	return tun, nil
}

func (n *namespaces) addressExit(netlink netnstest.Netlink) error {
	for _, p := range plans {
		links := map[string]netip.Prefix{n.mesh.Name: p.mesh, exitUplink: p.uplink, "lo": p.class}
		if n.carrier != nil {
			// the uplink and the class address are the exit host's
			links = map[string]netip.Prefix{n.mesh.Name: p.mesh}
		}
		for link, prefix := range links {
			if err := netlink.AddAddresses(link, prefix); err != nil {
				return err
			}
		}
	}
	return nil
}

// addressRouter addresses the router's links, and has its link to the server
// give up on an address nothing answers for after one probe
func (n *namespaces) addressRouter(netlink netnstest.Netlink) error {
	for _, family := range []string{"ipv4", "ipv6"} {
		for setting, value := range map[string]string{"mcast_solicit": neighborProbes, "retrans_time_ms": neighborRetransmit} {
			if err := os.WriteFile("/proc/sys/net/"+family+"/neigh/"+routerFar+"/"+setting, []byte(value), 0o644); err != nil {
				return err
			}
		}
	}
	for _, p := range plans {
		for link, prefix := range map[string]netip.Prefix{routerUplink: p.up, routerFar: p.far, routerNarrow: p.narrow} {
			if err := netlink.AddAddresses(link, prefix); err != nil {
				return err
			}
		}
	}
	return nil
}

func (n *namespaces) addressServer(netlink netnstest.Netlink) error {
	for _, p := range plans {
		if err := netlink.AddAddresses(serverFar, p.farEnd); err != nil {
			return err
		}
		if err := netlink.AddAddresses(serverNarrow, p.narrowEnd); err != nil {
			return err
		}
		if err := netlink.AddAddresses("lo", p.served[:]...); err != nil {
			return err
		}
	}
	return nil
}

// addressLeaf gives the leaf's tun its addresses, each spare after the leaf's
// own, so that a socket bound to neither takes the leaf's own as its source:
// IPv4 makes a later address of a subnet secondary, and IPv6 has a source
// avoid a deprecated address, RFC 6724 section 5's rule 3
func (n *namespaces) addressLeaf(netlink netnstest.Netlink) error {
	link, err := net.InterfaceByName(leafLink)
	if err != nil {
		return err
	}
	for _, p := range plans {
		spare := netlink.AddAddress
		if p.spare.Addr().Is6() {
			spare = netlink.AddDeprecated
		}
		if err := netlink.AddAddress(link.Index, p.leaf); err != nil {
			return fmt.Errorf("add %s to %s: %w", p.leaf, leafLink, err)
		}
		if err := spare(link.Index, p.spare); err != nil {
			return fmt.Errorf("add %s to %s: %w", p.spare, leafLink, err)
		}
	}
	return nil
}

// routeExit routes everything out of the uplink, as an exit does, where the
// exit is here
func (n *namespaces) routeExit(netlink netnstest.Netlink) error {
	if n.carrier != nil {
		return nil
	}
	for _, p := range plans {
		if err := via(netlink, exitUplink, every(p.uplink), p.up.Addr()); err != nil {
			return err
		}
	}
	return nil
}

// routeRouter routes the exit's class addresses and the leaf's overlay prefix
// to the exit and the server's addresses to the server, and nothing else beyond
// its own links. The overlay is the None class's way back, and under a class
// that translates, nothing is addressed to it.
func (n *namespaces) routeRouter(netlink netnstest.Netlink) error {
	for _, p := range plans {
		for _, to := range []netip.Prefix{p.classes, p.leaf.Masked()} {
			if err := via(netlink, routerUplink, to, p.uplink.Addr()); err != nil {
				return err
			}
		}
		if err := via(netlink, routerFar, p.serving, p.farEnd.Addr()); err != nil {
			return err
		}
	}
	return nil
}

func (n *namespaces) routeServer(netlink netnstest.Netlink) error {
	for _, p := range plans {
		if err := via(netlink, serverFar, every(p.farEnd), p.far.Addr()); err != nil {
			return err
		}
	}
	return nil
}

// routeLeaf routes everything into the leaf's tun, toward the exit
func (n *namespaces) routeLeaf(netlink netnstest.Netlink) error {
	for _, p := range plans {
		if err := via(netlink, leafLink, every(p.leaf), p.mesh.Addr()); err != nil {
			return err
		}
	}
	return nil
}

// via routes to through gateway on the link name
func via(netlink netnstest.Netlink, name string, to netip.Prefix, gateway netip.Addr) error {
	link, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	if err := netlink.RouteVia(link.Index, to, gateway); err != nil {
		return fmt.Errorf("route %s through %s on %s: %w", to, gateway, name, err)
	}
	return nil
}

// atOnce has every link made here from now on skip duplicate address
// detection. While a link's link-local address is still tentative, the kernel
// sends no neighbor solicitation for a packet it forwards out of that link,
// which would hold back or drop the first packets of a flow.
func atOnce(netnstest.Netlink) error {
	return os.WriteFile("/proc/sys/net/ipv6/conf/default/accept_dad", []byte("0\n"), 0o644)
}

// leafEphemeral has the kernel give a socket here a port of leafEphemeralLow
// to leafEphemeralHigh, in both families
func leafEphemeral(netnstest.Netlink) error {
	return os.WriteFile(localPortRange, fmt.Appendf(nil, "%d %d\n", leafEphemeralLow, leafEphemeralHigh), 0o644)
}

// nfDrop is NF_DROP, the verdict that ends a packet
const nfDrop = 0

// dropBareSYN has the server drop each SYN without ACK to simultaneousPort,
// in a table of its own at the input hook
func dropBareSYN(netnstest.Netlink) error {
	conn, err := nftables.Dial()
	if err != nil {
		return err
	}
	defer conn.Close()
	input := nftables.Chain{Table: "suite", Name: "input", Type: "filter", Hook: unix.NF_INET_LOCAL_IN}
	drop := nftables.PutAttrBE32(nil, unix.NFTA_IMMEDIATE_DREG, unix.NFT_REG_VERDICT)
	drop = netlink.PutAttr(drop, unix.NFTA_IMMEDIATE_DATA|unix.NLA_F_NESTED,
		netlink.PutAttr(nil, unix.NFTA_DATA_VERDICT|unix.NLA_F_NESTED, nftables.PutAttrBE32(nil, unix.NFTA_VERDICT_CODE, nfDrop)))
	rule, err := input.Rule(unix.NFPROTO_INET, "a bare syn to the simultaneous open's port dropped", slices.Concat(
		nftables.MetaCompareValue(unix.NFT_META_L4PROTO, unix.NFT_CMP_EQ, []byte{unix.IPPROTO_TCP}),
		[][]byte{
			nftables.TransportLoad(2, 2),
			nftables.Expression("cmp", nftables.Compare(unix.NFT_CMP_EQ, binary.BigEndian.AppendUint16(nil, simultaneousPort))),
			// SYN and ACK, the bits 0x02 and 0x10 of octet 13, RFC 9293 section 3.1
			nftables.TransportLoad(13, 1),
			nftables.Bitwise([]byte{0x12}),
			nftables.Expression("cmp", nftables.Compare(unix.NFT_CMP_EQ, []byte{0x02})),
			nftables.Expression("immediate", drop),
		},
	))
	if err != nil {
		return err
	}
	return conn.Batch([]nftables.Request{nftables.NewTable(unix.NFPROTO_INET, "suite"), input.Create(unix.NFPROTO_INET), rule})
}

// loseHeld has the server drop each TCP segment it sends at heldHops with none
// of FIN, SYN and RST set, in a table of its own at the output hook, reading
// the hop limit at its octet of the IPv4 header, RFC 791 section 3.1, and of
// the IPv6 header, RFC 8200 section 3
func loseHeld(netnstest.Netlink) error {
	conn, err := nftables.Dial()
	if err != nil {
		return err
	}
	defer conn.Close()
	output := nftables.Chain{Table: "held", Name: "output", Type: "filter", Hook: unix.NF_INET_LOCAL_OUT}
	requests := []nftables.Request{nftables.NewTable(unix.NFPROTO_INET, "held"), output.Create(unix.NFPROTO_INET)}
	for _, family := range []struct {
		proto  uint8
		offset uint32
	}{{unix.NFPROTO_IPV4, 8}, {unix.NFPROTO_IPV6, 7}} {
		rule, err := output.Rule(unix.NFPROTO_INET, "a segment sent at the held hop limit with no fin, syn or rst dropped", slices.Concat(
			nftables.NFProto(family.proto),
			nftables.MetaCompareValue(unix.NFT_META_L4PROTO, unix.NFT_CMP_EQ, []byte{unix.IPPROTO_TCP}),
			[][]byte{
				nftables.NetworkLoad(family.offset, 1),
				nftables.Expression("cmp", nftables.Compare(unix.NFT_CMP_EQ, []byte{heldHops})),
				// FIN, SYN and RST, the bits 0x01, 0x02 and 0x04 of octet 13, RFC 9293 section 3.1
				nftables.TransportLoad(13, 1),
				nftables.Bitwise([]byte{0x07}),
				nftables.Expression("cmp", nftables.Compare(unix.NFT_CMP_EQ, []byte{0})),
				nftables.Verdict(nftables.Drop),
			},
		))
		if err != nil {
			return err
		}
		requests = append(requests, rule)
	}
	return conn.Batch(requests)
}

// forward turns forwarding on in both families
func forward() error {
	for _, path := range []string{"/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding"} {
		if err := os.WriteFile(path, []byte("1\n"), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// host is prefix's address alone
func host(prefix netip.Prefix) netip.Prefix {
	return netip.PrefixFrom(prefix.Addr(), prefix.Addr().BitLen())
}

// leafHosts is each of the leaf's addresses alone, which the exit's mesh
// routes to the leaf
func leafHosts() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range plans {
		out = append(out, host(p.leaf), host(p.spare))
	}
	return out
}
