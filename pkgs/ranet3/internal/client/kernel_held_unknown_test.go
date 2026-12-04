// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"testing"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/kernel"
)

func TestKernelStatusReportsUnknownHeldRules(t *testing.T) {
	c := &Client{}
	c.SetReconciler(Reconciler{Status: func() control.KernelStatus {
		return kernelStatusOf("", kernel.Table{}, kernel.Stats{HeldUnknown: true})
	}})

	got := c.kernel()
	if got.Held != 0 || !got.HeldUnknown {
		t.Errorf("the status reports held %d and unknown %v, want held 0 and unknown", got.Held, got.HeldUnknown)
	}
}
