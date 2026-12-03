// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/transport"
)

type startupDevice struct {
	*routeTun
	closes int
}

func (d *startupDevice) Close() error {
	d.closes++
	return nil
}

type startupWatch struct {
	*fakeNetwork
	closes int
	err    error
}

func (w *startupWatch) Close() error {
	w.closes++
	return w.err
}

func TestConstructionFailureReportsCleanupAndClosesResources(t *testing.T) {
	cfg, privateKey, document := runtimeFixture(t)
	device := &startupDevice{routeTun: &routeTun{}}
	mesh := netstack.NewOnDevice(device)
	watchErr := errors.New("watch close failed")
	hubErr := errors.New("hub close failed")
	underlayErr := errors.New("underlay close failed")
	cause := errors.New("startup refused")
	watch := &startupWatch{fakeNetwork: &fakeNetwork{}, err: watchErr}
	var hub *transport.Hub
	underlayCloses := 0

	client, err := newClientWith(cfg, privateKey, trust(t, document), mesh, nil, events.New(),
		func(name string, host kernel.Host) (transport.Runtime, kernel.Watcher, func() error, error) {
			rt, watcher, closeUnderlay, err := underlayRuntime(name, host)
			return rt, watcher, func() error {
				underlayCloses++
				return errors.Join(closeUnderlay(), underlayErr)
			}, err
		},
		func(kernel.Host, string, kernel.Watcher) (networkSource, error) { return watch, nil },
		func(*config.Config, string, networkSource) error { return cause },
		func(h *transport.Hub) error {
			hub = h
			return errors.Join(h.Close(), hubErr)
		})
	t.Cleanup(func() {
		if client != nil {
			client.Close()
		} else {
			mesh.Close()
			if hub != nil {
				_ = hub.Close()
			}
		}
	})
	if client != nil || !errors.Is(err, cause) || !errors.Is(err, watchErr) || !errors.Is(err, hubErr) || !errors.Is(err, underlayErr) {
		t.Fatalf("construction returned client %v and error %v, want the cause and all cleanup errors", client, err)
	}
	if !strings.HasPrefix(err.Error(), cause.Error()+"\n") || strings.Index(err.Error(), watchErr.Error()) > strings.Index(err.Error(), hubErr.Error()) || strings.Index(err.Error(), hubErr.Error()) > strings.Index(err.Error(), underlayErr.Error()) {
		t.Errorf("construction error order = %q, want cause, watch, hub, underlay", err)
	}
	if device.closes != 1 || watch.closes != 1 || underlayCloses != 1 {
		t.Errorf("resource closes: device %d, watch %d, underlay %d, want one each", device.closes, watch.closes, underlayCloses)
	}
	if hub == nil {
		t.Fatal("hub was not opened")
	}
	select {
	case <-hub.Done():
	default:
		t.Error("hub was not closed")
	}
	select {
	case <-mesh.Done():
	default:
		t.Error("mesh workers were not joined")
	}
}
