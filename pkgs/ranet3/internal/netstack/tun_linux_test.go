// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux

package netstack

import (
	"bytes"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/logtest"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/wireguard/tun"
)

// a GSO frame of more segments than one read holds comes back cut short
// the kernel splits it before the tun once gso_max_segs is the read batch
// and every way the mesh comes by its device has to set that value
func TestTUNSetsGSOMaxSegsToTheReadBatch(t *testing.T) {
	for _, path := range []struct {
		name string
		// asked is the name the mesh is opened with and device the one the kernel gives it
		asked, device string
		setup         func(t *testing.T, device string)
	}{
		{"created", "gsocap0", "gsocap0", func(*testing.T, string) {}},
		{"created under the default name", "", "ranet3", func(*testing.T, string) {}},
		{"created from a name the kernel numbers", "gsocap%d", "gsocap0", func(*testing.T, string) {}},
		{"multiqueue attach", "gsocap0", "gsocap0", func(t *testing.T, device string) {
			persistTUN(t, device, unix.IFF_MULTI_QUEUE)
		}},
		{"multiqueue attach at one core", "gsocap0", "gsocap0", func(t *testing.T, device string) {
			persistTUN(t, device, unix.IFF_MULTI_QUEUE)
			previous := runtime.GOMAXPROCS(1)
			t.Cleanup(func() { runtime.GOMAXPROCS(previous) })
		}},
		{"single-queue attach at one core", "gsocap0", "gsocap0", func(t *testing.T, device string) {
			persistTUN(t, device, 0)
			previous := runtime.GOMAXPROCS(1)
			t.Cleanup(func() { runtime.GOMAXPROCS(previous) })
		}},
	} {
		t.Run(path.name, func(t *testing.T) {
			netnstest.EnterEmpty(t)
			path.setup(t, path.device)
			if _, err := net.InterfaceByName(path.device); err == nil {
				t.Logf("gso_max_segs %d before the mesh attached", gsoMaxSegs(t, path.device))
			}

			m, err := NewNamed(0, path.asked, false, nil)
			if err != nil {
				t.Fatalf("open the mesh on %q: %v", path.asked, err)
			}
			t.Cleanup(m.Close)
			if m.Name != path.device {
				t.Fatalf("the mesh opened %q as %s, want %s", path.asked, m.Name, path.device)
			}
			batch := m.dev.BatchSize()
			if batch < 2 {
				t.Fatalf("the device reads %d packet at a time, so it takes no GSO frame and this proves nothing", batch)
			}
			got := gsoMaxSegs(t, m.Name)
			t.Logf("gso_max_segs %d with the mesh on it, reading %d packets at a time", got, batch)
			if got != uint32(batch) {
				t.Errorf("the kernel holds gso_max_segs %d for %s, want the read batch of %d", got, m.Name, batch)
			}
		})
	}
}

type capFailureDevice struct {
	tun.Device
	closed bool
}

func (d *capFailureDevice) Close() error {
	d.closed = true
	return nil
}

func TestTUNCapFailureClosesDevice(t *testing.T) {
	device := &capFailureDevice{Device: &recordingDevice{}}
	got, name, err := capTUN(device, "test0", func(batch int) error {
		if batch != device.BatchSize() {
			t.Errorf("cap %d, want the read batch %d", batch, device.BatchSize())
		}
		return unix.EPERM
	})
	if got != nil || name != "" || !errors.Is(err, unix.EPERM) {
		t.Fatalf("cap failure returned device %v, name %q, error %v", got, name, err)
	}
	if !device.closed {
		t.Error("tun device remained open after the cap failed")
	}
}

// a cut read of a mesh NewNamed warns at once rather than an interval later
func TestTUNMeshWarnsAtItsFirstCutRead(t *testing.T) {
	netnstest.EnterEmpty(t)
	m, err := NewNamed(0, "gsocap0", false, nil)
	if err != nil {
		t.Fatalf("open the mesh: %v", err)
	}
	t.Cleanup(m.Close)
	warned := warnedCounts(t, "reads")
	m.noteTruncatedRead()
	if got := warned(); !slices.Equal(got, []uint64{1}) {
		t.Errorf("the first cut read of a new mesh warned with counts %v, want one line at once", got)
	}
}

// a queue opened under the name of a multiqueue tun joins that device
// and a mesh under the default name has to be refused instead when a device of that name is there
// whether its link.tun is empty or names ranet3
// at one core the open is multiqueue all the same
// and a single-queue device of that name refuses the exclusive open before it compares the mode
// so no single-queue open follows
func TestTUNUnderTheDefaultNameIsNeverShared(t *testing.T) {
	heldByAMesh := func(t *testing.T) {
		first, err := NewNamed(0, "", false, nil)
		if err != nil {
			t.Fatalf("open the first mesh: %v", err)
		}
		t.Cleanup(first.Close)
	}
	singleQueueAtOneCore := func(t *testing.T) {
		persistTUN(t, "ranet3", 0)
		previous := runtime.GOMAXPROCS(1)
		t.Cleanup(func() { runtime.GOMAXPROCS(previous) })
	}
	for _, arm := range []struct {
		name  string
		asked string
		setup func(t *testing.T)
	}{
		{"held by a mesh, empty link.tun", "", heldByAMesh},
		{"held by a mesh, link.tun naming it", "ranet3", heldByAMesh},
		{"single-queue at one core, empty link.tun", "", singleQueueAtOneCore},
		{"single-queue at one core, link.tun naming it", "ranet3", singleQueueAtOneCore},
	} {
		t.Run(arm.name, func(t *testing.T) {
			netnstest.EnterEmpty(t)
			arm.setup(t)

			m, err := NewNamed(0, arm.asked, false, nil)
			if err == nil {
				m.Close()
				t.Fatalf("a mesh asking for %q joined %s, which was there before it", arm.asked, m.Name)
			}
			t.Logf("the refusal reads: %v", err)
			for _, want := range []string{`"ranet3"`, "link.tun"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("the refusal reads %q, which does not name %s", err, want)
				}
			}
		})
	}
}

// every lane after the first joins the device the first one made, under the name the kernel gave it
// only the first lane may refuse a device that exists, or the default name would never get a second lane
// a template asked of every lane would make one device per lane
// the lane count is given outright, so a runner of any core count opens several
func TestTUNLanesJoinTheDeviceTheFirstLaneMade(t *testing.T) {
	const lanes = 4
	for _, name := range []string{"ranet3", "gsocap%d"} {
		t.Run(name, func(t *testing.T) {
			netnstest.EnterEmpty(t)
			device, actualName, err := createTUNQueues(name, DefaultMTU, lanes)
			if err != nil {
				t.Fatalf("open %d lanes of %q: %v", lanes, name, err)
			}
			t.Cleanup(func() { _ = device.Close() })
			if got := len(tun.QueuesOf(device)); got != lanes {
				t.Fatalf("%q opened %d lanes, want %d", name, got, lanes)
			}
			links, err := net.Interfaces()
			if err != nil {
				t.Fatalf("list the links: %v", err)
			}
			var made []string
			for _, link := range links {
				if strings.HasPrefix(link.Name, strings.TrimSuffix(name, "%d")) {
					made = append(made, link.Name)
				}
			}
			if len(made) != 1 || made[0] != actualName {
				t.Errorf("%d lanes of %q made %v, want the one device %s", lanes, name, made, actualName)
			}
		})
	}
}

// a mesh of one lane, as on a host of one core, makes a multiqueue device all the same
// so a second instance under its name opens lanes on it, one or several
// a single-queue device would refuse it with EBUSY for one lane and EINVAL for several
func TestTUNMadeWithOneLaneTakesASecondInstance(t *testing.T) {
	netnstest.EnterEmpty(t)
	first, name, err := createTUNQueues("solo0", DefaultMTU, 1)
	if err != nil {
		t.Fatalf("open 1 lane: %v", err)
	}
	t.Cleanup(func() { _ = first.Close() })
	if flags := tunFlags(t, first); flags&unix.IFF_MULTI_QUEUE == 0 {
		t.Errorf("the device of 1 lane holds flags %#x, without IFF_MULTI_QUEUE", flags)
	}
	for _, lanes := range []int{1, 4} {
		second, got, err := createTUNQueues(name, DefaultMTU, lanes)
		if err != nil {
			t.Errorf("%s refused a second instance of %d lanes: %v", name, lanes, err)
			continue
		}
		if got != name {
			t.Errorf("a second instance of %d lanes opened %s, want %s", lanes, got, name)
		}
		_ = second.Close()
	}
}

// tunFlags are the flags the kernel holds for the device, read with TUNGETIFF on its first queue
func tunFlags(t *testing.T, device tun.Device) uint16 {
	t.Helper()
	conn, err := tun.QueuesOf(device)[0].File().SyscallConn()
	if err != nil {
		t.Fatalf("reach the descriptor of the first queue: %v", err)
	}
	ifr, err := unix.NewIfreq("")
	if err != nil {
		t.Fatalf("build an ifreq: %v", err)
	}
	var ioctlErr error
	if err := conn.Control(func(fd uintptr) { ioctlErr = unix.IoctlIfreq(int(fd), unix.TUNGETIFF, ifr) }); err != nil {
		t.Fatalf("reach the descriptor of the first queue: %v", err)
	}
	if ioctlErr != nil {
		t.Fatalf("read the device's flags: %v", ioctlErr)
	}
	return ifr.Uint16()
}

// the kernel attaches at most 256 queues to one tun and refuses the next with E2BIG
// so a mesh opens a lane a core up to 256, and 256 on a host with more cores than that
func TestTUNQueuesStopAtTheMostOneTunTakes(t *testing.T) {
	for _, procs := range []int{1, 2, 255, 256, 257, 300, 1024, 1 << 20} {
		if got, want := tunQueues(procs), min(procs, 256); got != want {
			t.Errorf("a host of %d cores opens %d queues, want %d", procs, got, want)
		}
	}
}

// a mesh asking the kernel for more lanes than one tun takes opens the 256 it takes
// rather than failing at the next one with E2BIG
func TestTUNOpensNoMoreLanesThanTheKernelAttaches(t *testing.T) {
	const asked = 300
	netnstest.EnterEmpty(t)
	device, actualName, err := createTUNQueues("lanes0", DefaultMTU, asked)
	if err != nil {
		t.Fatalf("open %d lanes: %v", asked, err)
	}
	t.Cleanup(func() { _ = device.Close() })
	if got := len(tun.QueuesOf(device)); got != 256 {
		t.Errorf("%d lanes asked of %s opened %d, want the 256 one tun takes", asked, actualName, got)
	}
}

// a process with CAP_NET_RAW can send a frame of one byte on the tun through AF_PACKET
// the read hands it to classify, which drops it, and the lane goes on reading
// the mesh has one lane, so the datagram after the frame is read by the reader that took the frame
func TestTUNLaneOutlivesAOneByteFrame(t *testing.T) {
	netnstest.EnterEmpty(t)
	previous := runtime.GOMAXPROCS(1)
	t.Cleanup(func() { runtime.GOMAXPROCS(previous) })
	m, err := NewNamed(DefaultMTU, "onebyte0", false, nil)
	if err != nil {
		t.Fatalf("open the mesh: %v", err)
	}
	t.Cleanup(m.Close)
	if lanes := m.QueueCount(); lanes != 1 {
		t.Fatalf("the mesh opened %d lanes, want 1", lanes)
	}
	sent := &recordingPeer{}
	peer := sent.peer(t, "peer")
	peer.SetMTU(DefaultMTU)
	m.Routes.Set(netip.Prefix{}, netip.PrefixFrom(tunPeer, 32), peer)
	assignPeer(t, m.Name, tunAddress, tunPeer)

	sendUDP(t, tunPeer, []byte("before"))
	waitUntil(t, "the datagram before the frame to reach the peer", func() bool { return len(sent.packets(t)) > 0 })
	link, err := net.InterfaceByName(m.Name)
	if err != nil {
		t.Fatalf("look up %s: %v", m.Name, err)
	}
	ipv4 := uint16(unix.ETH_P_IP)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(ipv4<<8|ipv4>>8))
	if err != nil {
		t.Fatalf("open an AF_PACKET socket: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	if err := unix.Sendto(fd, []byte{0x45}, 0, &unix.SockaddrLinklayer{Protocol: ipv4<<8 | ipv4>>8, Ifindex: link.Index}); err != nil {
		t.Fatalf("send a one byte frame on %s: %v", m.Name, err)
	}
	sendUDP(t, tunPeer, []byte("after"))
	waitUntil(t, "the datagram after the frame to reach the peer", func() bool { return len(sent.packets(t)) > 1 })
	if packets := sent.packets(t); len(packets) != 2 || !bytes.Equal(packets[1][20+8:], []byte("after")) {
		t.Errorf("the peer was sent %q, want the two datagrams and not the frame", packets)
	}
}

// a process with CAP_NET_RAW can send a GSO frame on the tun through AF_PACKET with a virtio-net header of its own
// the kernel hands a UDP GSO frame whose IP header claims version 5 to the tun as it was sent, and the read refuses it
// the lane counts it and goes on reading
// the mesh has one lane, so the datagram after the frame is read by the reader that refused the frame
func TestTUNLaneOutlivesARefusedFrame(t *testing.T) {
	netnstest.EnterEmpty(t)
	previous := runtime.GOMAXPROCS(1)
	t.Cleanup(func() { runtime.GOMAXPROCS(previous) })
	m, err := NewNamed(DefaultMTU, "refused0", false, nil)
	if err != nil {
		t.Fatalf("open the mesh: %v", err)
	}
	t.Cleanup(m.Close)
	if lanes := m.QueueCount(); lanes != 1 {
		t.Fatalf("the mesh opened %d lanes, want 1", lanes)
	}
	sent := &recordingPeer{}
	peer := sent.peer(t, "peer")
	peer.SetMTU(DefaultMTU)
	m.Routes.Set(netip.Prefix{}, netip.PrefixFrom(tunPeer, 32), peer)
	assignPeer(t, m.Name, tunAddress, tunPeer)

	sendUDP(t, tunPeer, []byte("before"))
	waitUntil(t, "the datagram before the frame to reach the peer", func() bool { return len(sent.packets(t)) > 0 })
	link, err := net.InterfaceByName(m.Name)
	if err != nil {
		t.Fatalf("look up %s: %v", m.Name, err)
	}
	ipv4 := uint16(unix.ETH_P_IP)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(ipv4<<8|ipv4>>8))
	if err != nil {
		t.Fatalf("open an AF_PACKET socket: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	if err := unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_VNET_HDR, 1); err != nil {
		t.Fatalf("have the AF_PACKET socket take a virtio-net header: %v", err)
	}
	// struct virtio_net_hdr of include/uapi/linux/virtio_net.h: 2 segments of UDP from the 28 byte header on
	frame := make([]byte, 10+20+8+1000)
	frame[0], frame[1] = unix.VIRTIO_NET_HDR_F_NEEDS_CSUM, unix.VIRTIO_NET_HDR_GSO_UDP_L4
	for i, field := range []uint16{28, 500, 20, 6} {
		binary.NativeEndian.PutUint16(frame[2+2*i:], field)
	}
	packet := frame[10:]
	packet[0], packet[9] = 5<<4|5, unix.IPPROTO_UDP
	binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
	copy(packet[12:], tunAddress.AsSlice())
	copy(packet[16:], tunPeer.AsSlice())
	if err := unix.Sendto(fd, frame, 0, &unix.SockaddrLinklayer{Protocol: ipv4<<8 | ipv4>>8, Ifindex: link.Index}); err != nil {
		t.Fatalf("send a GSO frame on %s: %v", m.Name, err)
	}
	sendUDP(t, tunPeer, []byte("after"))
	waitUntil(t, "the datagram after the frame to reach the peer", func() bool { return len(sent.packets(t)) > 1 })
	if packets := sent.packets(t); len(packets) != 2 || !bytes.Equal(packets[1][20+8:], []byte("after")) {
		t.Errorf("the peer was sent %q, want the two datagrams and not the frame", packets)
	}
	if got := m.TUNFramesRefused(); got != 1 {
		t.Errorf("the counter reads %d refused frames, want the 1", got)
	}
}

// a tun's link deleted under a running mesh leaves every queue's descriptor refusing reads
// so the failure is reported once and every reader stops, rather than reading on into nothing
// the mesh has several lanes, so every one of their readers has to see the device gone
func TestTUNLinkDeletedUnderTheMeshIsReportedOnce(t *testing.T) {
	const lanes = 4
	netnstest.EnterEmpty(t)
	previous := runtime.GOMAXPROCS(lanes)
	t.Cleanup(func() { runtime.GOMAXPROCS(previous) })
	var logs bytes.Buffer
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(&logs, nil)))
	bus := events.New()
	m, err := NewNamed(DefaultMTU, "gone0", false, bus.Emit)
	if err != nil {
		t.Fatalf("open the mesh: %v", err)
	}
	if got := m.QueueCount(); got != lanes {
		m.Close()
		t.Fatalf("the mesh opened %d lanes, want %d", got, lanes)
	}
	deleteLink(t, m.Name)

	select {
	case <-m.Failed():
	case <-time.After(deliveryTimeout):
		m.Close()
		t.Fatal("the mesh did not report its link deleted")
	}
	stopped := make(chan struct{})
	go func() { m.outboundReaderWG.Wait(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(deliveryTimeout):
		m.Close()
		t.Fatal("a reader went on after the device was gone")
	}
	if got := bytes.Count(logs.Bytes(), []byte("netstack tun failed")); got != 1 {
		t.Errorf("%d lanes of a deleted link wrote %d error lines, want 1: %s", lanes, got, logs.Bytes())
	}
	if got := tunEvents(bus); len(got) != 1 || got[0].Kind != "netstack.tun.failed" {
		t.Errorf("%d lanes of a deleted link recorded %+v, want one netstack.tun.failed", lanes, got)
	}
	closed := make(chan struct{})
	go func() { m.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(deliveryTimeout):
		t.Fatal("Close did not return on a mesh whose device was gone")
	}
}

// deleteLink deletes the link name with RTM_DELLINK
func deleteLink(t *testing.T, name string) {
	t.Helper()
	link, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatalf("look up %s: %v", name, err)
	}
	// struct ifinfomsg of include/uapi/linux/rtnetlink.h, whose index alone names the link
	body := make([]byte, unix.SizeofIfInfomsg)
	binary.NativeEndian.PutUint32(body[4:], uint32(link.Index))
	if err := routeRequest(t, unix.RTM_DELLINK, 0, body); err != nil {
		t.Fatalf("delete %s: %v", name, err)
	}
}

// routeRequest sends a route netlink message of type kind and flags with body after its header
// and returns the error the kernel acknowledged it with
func routeRequest(t *testing.T, kind, flags uint16, body []byte) error {
	t.Helper()
	netlink, err := netnstest.OpenNetlink()
	if err != nil {
		t.Fatal(err)
	}
	defer netlink.Close()
	return netlink.Request(kind, flags, body)
}

// listenerSettle is how long a route listener has to hear the link changes the kernel sends it
const listenerSettle = 500 * time.Millisecond

// ranet3 never reads the device's events, so a monitored device would queue link changes nothing takes
// and its route listener would outlive Close
// the mesh's MTU moves more times than the event channel's 5 slots hold
func TestTUNDeviceQueuesNoLinkEventsAndLeavesNoListener(t *testing.T) {
	const moves = 10
	netnstest.EnterEmpty(t)
	m, err := NewNamed(DefaultMTU, "events0", false, nil)
	if err != nil {
		t.Fatalf("open the mesh: %v", err)
	}
	closed := false
	t.Cleanup(func() {
		if !closed {
			m.Close()
		}
	})
	for i := range moves {
		if err := m.SetMTU(DefaultMTU-1-i, nil); err != nil {
			t.Fatalf("set the mtu of %s to %d: %v", m.Name, DefaultMTU-1-i, err)
		}
	}
	// a listener hears a change only after the kernel sends it, so the channel is read once it had time to fill
	time.Sleep(listenerSettle)
	queued := len(m.dev.Events())
	m.Close()
	closed = true
	if queued != 0 {
		t.Errorf("the device queued %d link events with nothing reading them", queued)
	}
	deadline := time.Now().Add(deliveryTimeout)
	for left := routeListeners(); left != 0; left = routeListeners() {
		if time.Now().After(deadline) {
			t.Fatalf("%d route listener goroutines outlived Close", left)
		}
		time.Sleep(deliveryPoll)
	}
}

// routeListeners counts the goroutines running the device's route listener
func routeListeners() int {
	buf := make([]byte, 1<<22)
	stacks := string(buf[:runtime.Stack(buf, true)])
	return strings.Count(stacks, ".routineNetlinkListener(") + strings.Count(stacks, ".routineHackListener(")
}

// persistTUN leaves a tun the way systemd-networkd does
// it outlives its descriptor with no queue attached
func persistTUN(t *testing.T, name string, flags uint16) {
	t.Helper()
	const cloneDevice = "/dev/net/tun"
	fd, err := unix.Open(cloneDevice, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open %s: %v", cloneDevice, err)
	}
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		t.Fatalf("build an ifreq for %s: %v", name, err)
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_VNET_HDR | flags)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		t.Fatalf("create tun %s: %v", name, err)
	}
	if err := unix.IoctlSetInt(fd, unix.TUNSETPERSIST, 1); err != nil {
		t.Fatalf("keep tun %s past its descriptor: %v", name, err)
	}
}

// gsoMaxSegs is the GSO segment limit the kernel holds for the link name
// read through the standard library rather than through the code under test
func gsoMaxSegs(t *testing.T, name string) uint32 {
	t.Helper()
	link, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatalf("look up %s: %v", name, err)
	}
	rib, err := syscall.NetlinkRIB(syscall.RTM_GETLINK, syscall.AF_UNSPEC)
	if err != nil {
		t.Fatalf("dump the links: %v", err)
	}
	messages, err := syscall.ParseNetlinkMessage(rib)
	if err != nil {
		t.Fatalf("parse the link dump: %v", err)
	}
	for _, message := range messages {
		if message.Header.Type != syscall.RTM_NEWLINK || binary.NativeEndian.Uint32(message.Data[4:]) != uint32(link.Index) {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(&message)
		if err != nil {
			t.Fatalf("parse the attributes of %s: %v", name, err)
		}
		for _, attr := range attrs {
			if attr.Attr.Type == unix.IFLA_GSO_MAX_SEGS {
				return binary.NativeEndian.Uint32(attr.Value)
			}
		}
	}
	t.Fatalf("the kernel reported no gso_max_segs for %s", name)
	return 0
}
