// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin && !ios

package client

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/kernel"
)

type failedUnderlayHost struct {
	*recordedKernel
	closeErr error
	closed   int
}

type failedUnderlayWatcher struct {
	kernel.Watcher
	host *failedUnderlayHost
}

func (h *failedUnderlayHost) Watch(index, mesh int) (kernel.Watcher, error) {
	watcher, err := h.recordedKernel.Watch(index, mesh)
	if err != nil {
		return nil, err
	}
	return &failedUnderlayWatcher{Watcher: watcher, host: h}, nil
}

func (w *failedUnderlayWatcher) Close() error {
	w.host.closed++
	return errors.Join(w.Watcher.Close(), w.host.closeErr)
}

func TestUnderlayOpenFailureReportsWatcherCloseFailure(t *testing.T) {
	cause := errors.New("routing table read failed")
	closeErr := errors.New("watcher close failed")
	host := &failedUnderlayHost{recordedKernel: newRecordedKernel(1, 2), closeErr: closeErr}
	host.dumpErr = cause
	_, _, _, err := underlayRuntime("", host)
	if !errors.Is(err, cause) || !errors.Is(err, closeErr) {
		t.Errorf("underlay open returned %v, want the read and close failures", err)
	}
	if host.closed != 1 || host.openWatchers != 0 {
		t.Errorf("watcher closed %d times with %d still open, want one close and none open", host.closed, host.openWatchers)
	}
}

func TestDarwinUnderlayCloseJoinsBothFailures(t *testing.T) {
	selectionErr := errors.New("selection close failed")
	watcherErr := errors.New("watcher close failed")
	var closed []string
	err := closeDarwinUnderlay(func() error {
		closed = append(closed, "selection")
		return selectionErr
	}, func() error {
		closed = append(closed, "watcher")
		return watcherErr
	})
	if !slices.Equal(closed, []string{"selection", "watcher"}) {
		t.Errorf("closed %v, want selection then watcher", closed)
	}
	if !errors.Is(err, selectionErr) || !errors.Is(err, watcherErr) || !strings.HasPrefix(err.Error(), selectionErr.Error()+"\n") {
		t.Errorf("underlay close returned %v, want both failures with selection first", err)
	}
}
