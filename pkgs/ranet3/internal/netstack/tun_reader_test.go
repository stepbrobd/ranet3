// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/logtest"
	"ranet3.com/pkgs/wireguard/conn"
	"ranet3.com/pkgs/wireguard/tun"
)

// scriptedRead is one answer of a scriptedDevice to Read
type scriptedRead struct {
	packets [][]byte
	err     error
}

// scriptedDevice answers each Read with the next scripted answer, laid out in the slab as a device lays out a read
// and reports closure once the mesh closes it
type scriptedDevice struct {
	recordingDevice
	reads  chan scriptedRead
	closed chan struct{}
}

func (d *scriptedDevice) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	select {
	case read := <-d.reads:
		return layOut(slab, packets, read.packets), read.err
	case <-d.closed:
		return 0, os.ErrClosed
	}
}

func (d *scriptedDevice) Close() error {
	close(d.closed)
	return nil
}

// deliveryTimeout bounds every wait of these tests for something they expect to happen
// and deliveryPoll is how often one looks again
const (
	deliveryTimeout = 5 * time.Second
	deliveryPoll    = time.Millisecond
)

// waitUntil looks at cond every deliveryPoll until it holds
// and fails the test with what it waited for once deliveryTimeout has passed
func waitUntil(tb testing.TB, what string, cond func() bool) {
	tb.Helper()
	for deadline := time.Now().Add(deliveryTimeout); !cond(); time.Sleep(deliveryPoll) {
		if time.Now().After(deadline) {
			tb.Fatalf("waited %s for %s", deliveryTimeout, what)
		}
	}
}

// a GSO frame of more segments than one read holds comes back cut short with ErrTooManySegments
// the n packets the read does hold are each whole and all go out
// and a reader that stopped there would leave its queue's flows unread
func TestReaderKeepsReadingPastACutGSOFrame(t *testing.T) {
	dev := &scriptedDevice{reads: make(chan scriptedRead, 2), closed: make(chan struct{})}
	sent := &recordingPeer{}
	m := &Mesh{Name: "test0", Routes: NewRouteTable(), closed: make(chan struct{})}
	m.setDevice(dev)
	m.Routes.Set(netip.Prefix{}, netip.MustParsePrefix("::/0"), sent.peer(t, "peer"))
	m.startOutboundPipeline()
	t.Cleanup(m.Close)

	source, destination := segAddr("fd00::1"), segAddr("fd00::2")
	want := [][]byte{
		plainV6(source, destination, "first segment of the frame"),
		plainV6(source, destination, "last segment the read held"),
		plainV6(source, destination, "next read"),
	}
	ownSources(m, want...)
	dev.reads <- scriptedRead{packets: want[:2], err: tun.ErrTooManySegments}
	dev.reads <- scriptedRead{packets: want[2:]}

	deadline := time.Now().Add(deliveryTimeout)
	for len(sent.packets(t)) < len(want) && time.Now().Before(deadline) {
		time.Sleep(deliveryPoll)
	}
	got := sent.packets(t)
	if len(got) != len(want) {
		t.Fatalf("the peer was sent %d packets, want the two of the cut read and the one after it", len(got))
	}
	for i := range want {
		if !bytes.Equal(got[i], want[i]) {
			t.Errorf("packet %d is %x, want %x", i, got[i], want[i])
		}
	}
	if cut := m.TUNReadsTruncated(); cut != 1 {
		t.Errorf("%d reads were counted as cut short, want the one", cut)
	}
}

// largestGSOFrame is the most a GSO frame the kernel hands a tun holds, GSO_LEGACY_MAX_SIZE, which a tun's tso_max_size stays at
const largestGSOFrame = 65536

// a GSO frame of any segment size the kernel hands a tun whose gso_max_segs is the read batch splits whole into one batch's slab
// under the longest TCP header and under UDP, in either family, as large as the frame and its segment count allow
// past a segment size of 2 KiB a frame splits into fewer segments, and the frames up to the largest stand for the rest
func TestSlabHoldsTheLargestGSOFrame(t *testing.T) {
	batch := conn.IdealBatchSize
	b := newOutboundBatch(batch)
	frame := make([]byte, largestGSOFrame)
	for _, shape := range []struct {
		name    string
		options tun.GSOOptions
	}{
		{"IPv4 TCP", tun.GSOOptions{GSOType: tun.GSOTCPv4, CsumStart: 20, HdrLen: 20 + 60, CsumOffset: 16}},
		{"IPv6 TCP", tun.GSOOptions{GSOType: tun.GSOTCPv6, CsumStart: 40, HdrLen: 40 + 60, CsumOffset: 16}},
		{"IPv4 UDP", tun.GSOOptions{GSOType: tun.GSOUDPL4, CsumStart: 20, HdrLen: 20 + 8, CsumOffset: 6}},
		{"IPv6 UDP", tun.GSOOptions{GSOType: tun.GSOUDPL4, CsumStart: 40, HdrLen: 40 + 8, CsumOffset: 6}},
	} {
		header := int(shape.options.HdrLen)
		sizes := []int{4 << 10, 9000, 16 << 10, largestGSOFrame - header - 1}
		for size := 1; size <= 2<<10; size++ {
			sizes = append(sizes, size)
		}
		for _, size := range sizes {
			payload := min(largestGSOFrame-header, batch*size)
			in := frame[:header+payload]
			in[0] = 4 << 4
			if shape.options.CsumStart == 40 {
				in[0] = 6 << 4
			}
			options := shape.options
			options.GSOSize = uint16(size)
			n, err := tun.GSOSplit(in, options, b.slab, b.reads, tun.ReadPacketSpacing)
			if want := (payload + size - 1) / size; err != nil || n != want {
				t.Fatalf("a %s frame of %d bytes in segments of %d split into %d of its %d segments: %v", shape.name, len(in), size, n, want, err)
			}
		}
	}
}

// a linux read hands over every segment of a GSO frame at once
// and a read off one queue can carry packets for several peers
// so every packet of the read goes to its own peer, in the order the read held them
func TestReaderRoutesEveryPacketOfOneRead(t *testing.T) {
	dev := &scriptedDevice{reads: make(chan scriptedRead, 1), closed: make(chan struct{})}
	a, b := &recordingPeer{}, &recordingPeer{}
	m := &Mesh{Name: "test0", Routes: NewRouteTable(), closed: make(chan struct{})}
	m.setDevice(dev)
	m.Routes.Set(netip.Prefix{}, netip.MustParsePrefix("fd00::a/128"), a.peer(t, "a"))
	m.Routes.Set(netip.Prefix{}, netip.MustParsePrefix("fd00::b/128"), b.peer(t, "b"))
	m.startOutboundPipeline()
	t.Cleanup(m.Close)

	source := segAddr("fd00::1")
	read := [][]byte{
		plainV6(source, segAddr("fd00::a"), "a first"),
		plainV6(source, segAddr("fd00::b"), "b first"),
		plainV6(source, segAddr("fd00::a"), "a second"),
		plainV6(source, segAddr("fd00::b"), "b second"),
		plainV6(source, segAddr("fd00::a"), "a third"),
	}
	want := map[*recordingPeer][][]byte{a: {read[0], read[2], read[4]}, b: {read[1], read[3]}}
	dev.reads <- scriptedRead{packets: read}

	waitUntil(t, "every packet of one read to reach its peer", func() bool {
		return len(a.packets(t)) >= len(want[a]) && len(b.packets(t)) >= len(want[b])
	})
	for peer, packets := range want {
		if got := peer.packets(t); !slices.EqualFunc(got, packets, bytes.Equal) {
			t.Errorf("peer %s was sent %q, want %q", peer.sender.ID, got, packets)
		}
	}
	if a.sender.Dropped() != 0 || b.sender.Dropped() != 0 {
		t.Errorf("the peers counted %d and %d packets dropped out of one read they had room for", a.sender.Dropped(), b.sender.Dropped())
	}
}

// warnedCounts points the default logger at a buffer for the test
// and returns the count under key of every warning written so far
func warnedCounts(t *testing.T, key string) func() []uint64 {
	t.Helper()
	var logs bytes.Buffer
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(&logs, nil)))
	return func() []uint64 {
		var counts []uint64
		for _, match := range regexp.MustCompile(key+`=(\d+)`).FindAllStringSubmatch(logs.String(), -1) {
			count, err := strconv.ParseUint(match[1], 10, 64)
			if err != nil {
				t.Fatalf("a warning carried %q: %v", match[0], err)
			}
			counts = append(counts, count)
		}
		return counts
	}
}

// startedMesh spaces its cut-read warnings the way NewNamed sets them up
func startedMesh() *Mesh {
	m := &Mesh{Name: "test0"}
	m.startSegmentReports()
	return m
}

// a sender with a small MSS cuts read after read
// the count stays exact while the log gets one line an interval
// and each line says how many reads were cut since the one before
func TestCutReadsAreCountedExactlyAndWarnedRarely(t *testing.T) {
	warned := warnedCounts(t, "reads")
	m := startedMesh()
	const cut = 1000
	for range cut {
		m.noteTruncatedRead()
	}
	if got := m.TUNReadsTruncated(); got != cut {
		t.Errorf("the counter reads %d for %d reads cut short", got, cut)
	}
	if got := warned(); !slices.Equal(got, []uint64{1}) {
		t.Fatalf("%d reads cut short warned with counts %v, want one line for the first", cut, got)
	}

	m.readsTruncated.next.Add(-int64(reportInterval))
	m.noteTruncatedRead()
	if got := warned(); !slices.Equal(got, []uint64{1, cut}) {
		t.Errorf("once the interval passed the warnings carried %v, want the %d cut since the first line", got, cut)
	}
}

// every queue has a reader of its own that can cut a read
// and all of them share one warning an interval
// whose counts add up to the counter
// each wave lets every reader go at once just as an interval has run out
func TestCutReadsOnEveryQueueShareOneWarning(t *testing.T) {
	warned := warnedCounts(t, "reads")
	m := startedMesh()
	const queues, waves = 8, 200
	for wave := range waves {
		var start atomic.Bool
		var readers sync.WaitGroup
		for range queues {
			readers.Go(func() {
				for !start.Load() {
					runtime.Gosched()
				}
				m.noteTruncatedRead()
			})
		}
		start.Store(true)
		readers.Wait()
		if got := warned(); len(got) != wave+1 {
			t.Fatalf("after wave %d of %d readers cutting reads at once the warnings are %v, want one a wave", wave, queues, got)
		}
		m.readsTruncated.next.Add(-int64(reportInterval))
	}

	m.noteTruncatedRead()
	got := warned()
	var sum uint64
	for _, count := range got {
		sum += count
	}
	if len(got) != waves+1 || sum != m.TUNReadsTruncated() {
		t.Errorf("the warnings carried %v, want %d whose counts add up to the %d reads counted", got, waves+1, m.TUNReadsTruncated())
	}
}

// readers that cut a read at the same moment can all load the same time for the next warning
// and only the first of them to claim it writes the line, which puts the next one an interval later, reportInterval where the count names none
// the claims are made one after another here, so the check holds on one cpu as on many
func TestOnlyOneReaderClaimsAWarning(t *testing.T) {
	for _, c := range []struct{ interval, want time.Duration }{
		{0, reportInterval},
		{sendErrReportInterval, sendErrReportInterval},
	} {
		t.Run(fmt.Sprintf("interval %s", c.interval), func(t *testing.T) {
			m := startedMesh()
			m.readsTruncated.interval = c.interval
			now, next := int64(time.Since(m.segmentsStarted)), m.readsTruncated.next.Load()
			if !m.readsTruncated.claim(now, next) {
				t.Fatal("the first reader to cut a read did not get to warn")
			}
			if m.readsTruncated.claim(now, next) {
				t.Fatal("a second reader warned as well, with the time it had loaded before the first claim")
			}
			later := m.readsTruncated.next.Load()
			if later != now+int64(c.want) {
				t.Fatalf("the claim put the next warning %s after it, want %s", time.Duration(later-now), c.want)
			}
			if m.readsTruncated.claim(later-1, later) {
				t.Error("a reader warned before the interval had passed")
			}
			if !m.readsTruncated.claim(later, later) {
				t.Error("the first reader once the interval had passed did not get to warn")
			}
		})
	}
}

// a count whose clock no constructor started reads time.Since of a zero time, which saturates
// so its first claim's now+interval wraps below now, and every claim whose next was loaded after it succeeds
// while one whose next was loaded before it fails, as on any clock
func TestClaimsOnASaturatedClockSucceedAfterTheFirst(t *testing.T) {
	saturated := int64(time.Since(time.Time{}))
	if saturated != math.MaxInt64 {
		t.Fatalf("time.Since of a zero time reads %d, not the saturated %d this test is about", saturated, int64(math.MaxInt64))
	}
	for _, interval := range []time.Duration{0, sendErrReportInterval} {
		var c reportedCount
		c.interval = interval
		stale := c.next.Load()
		if !c.claim(saturated, c.next.Load()) {
			t.Fatalf("the first claim at the saturated reading with interval %s did not succeed", interval)
		}
		wrapped := c.next.Load()
		if wrapped >= saturated {
			t.Errorf("the first claim with interval %s put next at %d, not below the reading", interval, wrapped)
		}
		if c.claim(saturated, stale) {
			t.Errorf("a claim with interval %s whose next was loaded before the first claim succeeded", interval)
		}
		for claim := range 2 {
			if !c.claim(saturated, wrapped) {
				t.Errorf("claim %d with the next loaded after the first claim, at the saturated reading with interval %s, did not succeed", claim, interval)
			}
		}
	}
}

// errRefusedFrame is the error a device returns for a frame it could not decode into packets
var errRefusedFrame = fmt.Errorf("%w: tcp header len is invalid: 12", tun.ErrInvalidFrame)

// tunEvents lists the events the tun's readers recorded on bus
func tunEvents(bus *events.Bus) []control.Event {
	return bus.Recorded(func(kind, _ string, _ []slog.Attr) bool { return strings.HasPrefix(kind, "netstack.tun.") }, 0)
}

// a frame the device could not decode is lost alone
// the reader counts it, says so once and reads the packet after it
func TestTunReaderOutlivesARefusedFrame(t *testing.T) {
	warned := warnedCounts(t, "frames")
	bus := events.New()
	dev := &scriptedDevice{reads: make(chan scriptedRead, 2), closed: make(chan struct{})}
	sent := &recordingPeer{}
	m := &Mesh{Name: "test0", Routes: NewRouteTable(), closed: make(chan struct{}), events: bus.Emit}
	m.startSegmentReports()
	m.setDevice(dev)
	m.Routes.Set(netip.Prefix{}, netip.MustParsePrefix("::/0"), sent.peer(t, "peer"))
	m.startOutboundPipeline()
	t.Cleanup(m.Close)

	want := plainV6(segAddr("fd00::1"), segAddr("fd00::2"), "after the refused frame")
	ownSources(m, want)
	dev.reads <- scriptedRead{err: errRefusedFrame}
	dev.reads <- scriptedRead{packets: [][]byte{want}}
	waitUntil(t, "the packet after the refused frame to reach the peer", func() bool { return len(sent.packets(t)) > 0 })
	if got := sent.packets(t); len(got) != 1 || !bytes.Equal(got[0], want) {
		t.Errorf("the peer was sent %x, want the one packet after the refused frame", got)
	}
	if got := m.TUNFramesRefused(); got != 1 {
		t.Errorf("the counter reads %d refused frames, want 1", got)
	}
	if got := warned(); !slices.Equal(got, []uint64{1}) {
		t.Errorf("the refused frame warned with counts %v, want one line for it", got)
	}
	got := tunEvents(bus)
	if len(got) != 1 || got[0].Kind != "netstack.tun.refused" || got[0].Attrs["frames"] != "1" || got[0].Attrs["interface"] != "test0" {
		t.Errorf("the refused frame recorded %+v, want one netstack.tun.refused of 1 frame on test0", got)
	}
	select {
	case <-m.Failed():
		t.Error("a refused frame was reported as the device gone")
	default:
	}
}

// a stream of refused frames costs a counter
// the log and the events get one line an interval, each with the frames refused since the one before
func TestRefusedFramesAreCountedExactlyAndWarnedRarely(t *testing.T) {
	warned := warnedCounts(t, "frames")
	bus := events.New()
	m := startedMesh()
	m.events = bus.Emit
	const refused = 1000
	for range refused {
		m.noteRefusedFrame(errRefusedFrame)
	}
	if got := m.TUNFramesRefused(); got != refused {
		t.Errorf("the counter reads %d for %d refused frames", got, refused)
	}
	if got := warned(); !slices.Equal(got, []uint64{1}) {
		t.Fatalf("%d refused frames warned with counts %v, want one line for the first", refused, got)
	}
	if got := tunEvents(bus); len(got) != 1 {
		t.Fatalf("%d refused frames recorded %d events, want one for the first", refused, len(got))
	}

	m.framesRefused.next.Add(-int64(reportInterval))
	m.noteRefusedFrame(errRefusedFrame)
	if got := warned(); !slices.Equal(got, []uint64{1, refused}) {
		t.Errorf("once the interval passed the warnings carried %v, want the %d refused since the first line", got, refused)
	}
	var frames []string
	for _, event := range tunEvents(bus) {
		frames = append(frames, event.Attrs["frames"])
	}
	if want := []string{"1", strconv.Itoa(refused)}; !slices.Equal(frames, want) {
		t.Errorf("the events carried frames %v, want %v", frames, want)
	}
}

// errRefusedWrite is the error a tun set down answers every write with
var errRefusedWrite = errors.New("input/output error")

// refusingDevice refuses every write and counts them
type refusingDevice struct {
	recordingDevice
	refused atomic.Uint64
}

func (d *refusingDevice) Write([][]byte, int) (int, error) {
	d.refused.Add(1)
	return 0, errRefusedWrite
}

// refusedFrames is count frames, each to a flow of its own, to a tun that refuses them
func refusedFrames(count int) [][]byte {
	frames := make([][]byte, count)
	for i := range frames {
		frames[i] = append(make([]byte, TUNHeadroom), ipv6TCPPacket(uint16(40000+i), 5201, 0)...)
	}
	return frames
}

// a tun that refuses every write costs a counter of the writes, each of a batch of several packets
// the log gets one line an interval, naming the interface and the writes refused since the one before
func TestRefusedWritesAreCountedExactlyAndWarnedRarely(t *testing.T) {
	warned := warnedCounts(t, "writes")
	m := startedMesh()
	device := &refusingDevice{}
	m.setDevice(device)
	const refused = 1000
	for range refused {
		m.WriteHost(refusedFrames(3), nil)
	}
	if got := m.TUNWritesFailed(); got != refused || device.refused.Load() != refused {
		t.Errorf("the counter reads %d for %d refused writes of 3 packets each", got, device.refused.Load())
	}
	if got := warned(); !slices.Equal(got, []uint64{1}) {
		t.Fatalf("%d refused writes warned with counts %v, want one line for the first", refused, got)
	}

	m.writesFailed.next.Add(-int64(reportInterval))
	m.WriteHost(refusedFrames(3), nil)
	if got := warned(); !slices.Equal(got, []uint64{1, refused}) {
		t.Errorf("once the interval passed the warnings carried %v, want the %d refused since the first line", got, refused)
	}
}

// after close the mesh refuses new writes, while a lost tun still counts failed writes without another warning
func TestRefusedWritesOfAClosingMeshAreCountedUnwarned(t *testing.T) {
	for name, ended := range map[string]func(*Mesh) chan struct{}{
		"closing":     func(m *Mesh) chan struct{} { return m.closed },
		"tun is gone": func(m *Mesh) chan struct{} { return m.failed },
	} {
		t.Run(name, func(t *testing.T) {
			warned := warnedCounts(t, "writes")
			m := startedMesh()
			m.closed = make(chan struct{})
			device := &refusingDevice{}
			m.setDevice(device)
			m.WriteHost(refusedFrames(1), nil)
			close(ended(m))
			m.writesFailed.next.Add(-int64(reportInterval))
			m.WriteHost(refusedFrames(1), nil)
			want := uint64(2)
			if name == "closing" {
				want = 1
			}
			if got := m.TUNWritesFailed(); got != want {
				t.Errorf("the counter reads %d for %d refused writes", got, want)
			}
			if got := device.refused.Load(); got != want {
				t.Errorf("the device saw %d for %d admitted writes", got, want)
			}
			if got := warned(); !slices.Equal(got, []uint64{1}) {
				t.Errorf("the writes warned with counts %v, want the first alone", got)
			}
		})
	}
}

// on a tun of several queues each lane's writer counts the writes its queue refuses, whoever delivered to it
func TestRefusedWritesOfEveryQueueAreCounted(t *testing.T) {
	warnedCounts(t, "writes")
	const queues = 4
	devices := make([]tun.Device, queues)
	refusing := make([]*refusingDevice, queues)
	for i := range devices {
		refusing[i] = &refusingDevice{}
		devices[i] = refusing[i]
	}
	m := ownEverything(&Mesh{Name: "test0", closed: make(chan struct{})})
	m.setDevice(lanesOf(devices...))
	m.startInboundWriters()
	var writers sync.WaitGroup
	for range 8 {
		writers.Go(func() {
			for range 50 {
				m.WriteHost(refusedFrames(16), nil)
			}
		})
	}
	writers.Wait()
	deadline := time.Now().Add(5 * time.Second)
	for m.TUNWritesFailed() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	m.Close()
	var made uint64
	lanes := 0
	for _, device := range refusing {
		made += device.refused.Load()
		if device.refused.Load() != 0 {
			lanes++
		}
	}
	if got := m.TUNWritesFailed(); got != made || lanes < 2 {
		t.Errorf("the counter reads %d for %d writes refused on %d of %d queues", got, made, lanes, queues)
	}
}
