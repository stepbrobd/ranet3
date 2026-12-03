// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package netstack

import (
	"bytes"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/logtest"
)

func TestCloseStopsSessionDeliveryToDevice(t *testing.T) {
	dev := &recordingDevice{writes: make(chan recordedWrite, 2)}
	m := ownEverything(NewOnDevice(dev))
	before := ipv6TCPPacket(40000, 5201, 1)
	after := ipv6TCPPacket(40000, 5201, 2)
	firstDelivered := make(chan struct{})
	continueDelivery := make(chan struct{})
	sessionDone := make(chan struct{})
	go func() {
		m.DeliverInboundBatch(framed(before), DefaultMTU, nil, nil)
		close(firstDelivered)
		<-continueDelivery
		m.DeliverInboundBatch(framed(after), DefaultMTU, nil, nil)
		close(sessionDone)
	}()

	<-firstDelivered
	if got := <-dev.writes; len(got.packets) != 1 || !bytes.Equal(got.packets[0], before) {
		t.Fatal("the session did not deliver its first packet before Close")
	}
	m.Close()
	close(continueDelivery)
	<-sessionDone
	select {
	case got := <-dev.writes:
		t.Errorf("the session delivered %x to the device after Close returned", got.packets)
	default:
	}
	m.WriteHost(framed(after), nil)
	select {
	case got := <-dev.writes:
		t.Errorf("a direct host write delivered %x after Close returned", got.packets)
	default:
	}
}

func TestCloseReleasesDeliveryBlockedByFullOutboundQueue(t *testing.T) {
	m := NewOnDevice(&recordingDevice{writes: make(chan recordedWrite, 1)})
	m.SetTransit(true)
	m.forwardFree = make(chan *outboundBatch, 1)
	m.outboundJobs = make(chan *outboundBatch, 1)
	m.forwardFree <- newForwardBatch(1, m.forwardFree)
	m.outboundJobs <- &outboundBatch{}

	reserved := make(chan struct{}, 1)
	transmitted := make(chan struct{}, 1)
	peer := NewPeer("out", func(int) (BatchSealer, error) {
		reserved <- struct{}{}
		return cloning, nil
	}, func([][]byte) error {
		transmitted <- struct{}{}
		return nil
	}, nil)
	defer peer.Close()
	peer.SetMTU(DefaultMTU)
	m.Routes.Set(netip.Prefix{}, hostPrefix(transitFar[6]), peer)

	releaseWorker := make(chan struct{})
	m.outboundWorkerWG.Add(1)
	go func() {
		<-releaseWorker
		m.outboundWorker()
	}()
	delivered := make(chan struct{})
	go func() {
		m.DeliverInboundBatch(framed(udpPacket(transitSender[6], transitFar[6], 100, false)), DefaultMTU, nil, nil)
		close(delivered)
	}()
	select {
	case <-reserved:
	case <-time.After(deliveryTimeout):
		close(releaseWorker)
		t.Fatal("delivery did not reserve a place in the full outbound queue")
	}

	closed := make(chan struct{})
	go func() { m.Close(); close(closed) }()
	<-m.closed
	select {
	case <-delivered:
	case <-time.After(deliveryTimeout):
		t.Error("delivery blocked on the full outbound queue after Close began")
	}
	close(releaseWorker)
	select {
	case <-closed:
	case <-time.After(deliveryTimeout):
		t.Fatal("Close did not return after the outbound worker resumed")
	}
	<-delivered
	if got := peer.Dropped(); got != 1 {
		t.Errorf("closing the full queue dropped %d packets, want 1", got)
	}
	m.DeliverInboundBatch(framed(udpPacket(transitSender[6], transitFar[6], 100, false)), DefaultMTU, nil, nil)
	select {
	case <-transmitted:
		t.Error("a blocked delivery transmitted after Close returned")
	default:
	}
}

func TestCloseWaitsForSingleQueueWrite(t *testing.T) {
	dev := &heldDevice{entered: make(chan struct{}, 1), release: make(chan struct{})}
	m := NewOnDevice(dev)
	written := make(chan struct{})
	go func() {
		m.WriteHost(framed(ipv6TCPPacket(40000, 5201, 1)), nil)
		close(written)
	}()
	select {
	case <-dev.entered:
	case <-time.After(deliveryTimeout):
		close(dev.release)
		t.Fatal("the single-queue write never started")
	}
	closed := make(chan struct{})
	go func() { m.Close(); close(closed) }()
	select {
	case <-closed:
		close(dev.release)
		t.Fatal("Close returned before the single-queue write finished")
	case <-time.After(closeHold):
	}
	close(dev.release)
	select {
	case <-closed:
	case <-time.After(deliveryTimeout):
		t.Fatal("Close did not return after the write finished")
	}
	<-written
}

type failedCloseDevice struct {
	recordingDevice
	err error
}

func (d *failedCloseDevice) Close() error { return d.err }

func TestCloseReportsDeviceError(t *testing.T) {
	var logs bytes.Buffer
	logtest.SetDefault(t, slog.New(slog.NewTextHandler(&logs, nil)))
	bus := events.New()
	err := errors.New("device close refused")
	m := NewOnDevice(&failedCloseDevice{err: err})
	m.Name, m.events = "test0", bus.Emit
	m.Close()
	if !strings.Contains(logs.String(), "netstack tun close failed") || !strings.Contains(logs.String(), err.Error()) {
		t.Errorf("device close failure missing from shutdown log: %s", logs.String())
	}
	got := tunEvents(bus)
	if len(got) != 1 || got[0].Kind != "netstack.tun.close_failed" || got[0].Attrs["interface"] != "test0" || got[0].Attrs["err"] != err.Error() {
		t.Errorf("shutdown recorded %+v, want the tun close failure", got)
	}
}
