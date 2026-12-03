// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"context"
	"errors"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/transport"
)

func TestCloseReportsFailuresAfterClosingResources(t *testing.T) {
	c := testClient(t)
	hub := c.hub
	watch := c.network
	closeUnderlay := c.closeUnderlay
	hubFailure := errors.New("hub close failed")
	watchFailure := errors.New("network watch close failed")
	underlayFailure := errors.New("underlay close failed")
	var order []string
	watchClosed := false
	meshClosedBeforeUnderlay := false

	c.closeHub = func(h *transport.Hub) error {
		order = append(order, "hub")
		return errors.Join(hubFailure, h.Close())
	}
	c.network = &shutdownErrorNetwork{
		networkSource: watch,
		close: func() error {
			order = append(order, "watch")
			if watch != nil {
				if err := watch.Close(); err != nil {
					return errors.Join(watchFailure, err)
				}
			}
			watchClosed = true
			return watchFailure
		},
	}
	c.closeUnderlay = func() error {
		order = append(order, "underlay")
		select {
		case <-c.Mesh.Done():
			meshClosedBeforeUnderlay = true
		default:
		}
		return errors.Join(underlayFailure, closeUnderlay())
	}

	err := c.Close()
	if !errors.Is(err, hubFailure) || !errors.Is(err, watchFailure) || !errors.Is(err, underlayFailure) {
		t.Errorf("Close error = %v, want hub, watch and underlay failures", err)
	}
	if again := c.Close(); again != err {
		t.Errorf("second Close error = %v, want the same error", again)
	}
	if !slices.Equal(order, []string{"hub", "watch", "underlay"}) {
		t.Errorf("close order = %v, want hub, watch, underlay", order)
	}
	if !watchClosed {
		t.Error("network watch remained open")
	}
	if meshClosedBeforeUnderlay {
		t.Error("mesh closed before underlay")
	}
	select {
	case <-hub.Done():
	default:
		t.Error("hub remained open")
	}
	select {
	case <-c.Mesh.Done():
	default:
		t.Error("mesh remained open")
	}
	if c.ctx.Err() == nil {
		t.Error("client context remained active")
	}
}

func TestRunReportsHubCloseFailure(t *testing.T) {
	c := testClient(t)
	failure := errors.New("hub close failed")
	c.closeHub = func(h *transport.Hub) error {
		_ = h.Close()
		return failure
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.Run(ctx); !errors.Is(err, failure) {
		t.Errorf("Run error = %v, want hub close failure", err)
	}
	if err := c.Close(); !errors.Is(err, failure) {
		t.Errorf("Close error = %v, want cached hub close failure", err)
	}
}

type shutdownErrorNetwork struct {
	networkSource
	close func() error
}

func (n *shutdownErrorNetwork) Close() error { return n.close() }
