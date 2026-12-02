// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// A device write refused by the kernel cannot commit a link.mtu reload. The
// same file must retry the write and the actual device must then read back the
// new size, rather than only changing the serving configuration.
func TestReloadRetriesRefusedDeviceMTUWrite(t *testing.T) {
	netnstest.RunIsolated(t, func(t *testing.T) {
		c, path, _, bus := reloadOf(t, func(*config.Config) {})
		mesh, err := netstack.NewNamed(netstack.DefaultMTU, "mtureload0", false, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(mesh.Close)
		c.Mesh = mesh
		old := c.config()
		next := *old
		next.Link.MTU = 2048
		writeConfig(t, path, &next)
		deviceName := mesh.Name
		mesh.Name = "absentmtureload0"
		if err := c.ReloadFrom(path); err == nil {
			t.Fatal("the kernel refused no MTU write against the missing interface")
		}
		if c.config() != old || mesh.MTU() != netstack.DefaultMTU {
			t.Fatalf("refused write published MTU %d with device readback %d, want the old configuration and device", c.config().Link.SessionMTU(), mesh.MTU())
		}
		if got := lastReload(t, bus)["stage"]; got != "tun mtu" {
			t.Errorf("refused write recorded stage %q, want tun mtu", got)
		}
		mesh.Name = deviceName
		if err := c.ReloadFrom(path); err != nil {
			t.Fatalf("identical retry refused: %v", err)
		}
		if c.config().Link.SessionMTU() != 2048 || mesh.MTU() != 2048 {
			t.Errorf("identical retry serves MTU %d with device readback %d, want 2048 in both", c.config().Link.SessionMTU(), mesh.MTU())
		}
	})
}
