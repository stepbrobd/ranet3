// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"reflect"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/kernel"
)

func TestStatusResolverWiring(t *testing.T) {
	c, _, _, _ := reloadOf(t, func(*config.Config) {})
	runtime := c.KernelRuntime()
	if runtime.Resolvers == nil {
		t.Fatal("kernel runtime has no resolver source")
	}
	if got, want := reflect.ValueOf(runtime.Resolvers).Pointer(), reflect.ValueOf(kernel.ResolvedLinkServers).Pointer(); got != want {
		t.Fatal("kernel runtime does not use the platform resolver")
	}
	if ReconcilerOf(&kernel.Reconciler{}).Resolvers == nil {
		t.Fatal("status reconciler has no resolver source")
	}
}
