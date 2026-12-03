// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import "testing"

func TestReloadRefusesBorderWithoutHostReadback(t *testing.T) {
	c, path := reloadFixture(t)
	old := c.config()
	old.Overlay = overlayOf("192.0.2.0/24")
	border := &borderRecord{border: *old.Border()}
	c.SetBorder(border)
	if !border.Stats().Ready {
		t.Fatal("the prior border policy is not installed")
	}

	next := *old
	next.Overlay = overlayOf("192.0.2.0/24", "198.51.100.0/24")
	writeConfig(t, path, &next)
	border.missing = true
	got := c.ReloadFrom(path)
	if border.calls() == 0 {
		t.Fatal("the border was never handed the new configuration")
	}
	if border.Stats().Ready || border.Stats().Unready == "" {
		t.Fatal("the host installation failure was not observable")
	}
	if got == nil {
		t.Error("the reload acknowledged a border policy whose host installation did not read back")
	}
	if c.config() != old {
		t.Error("the reload published the new policy without host readback")
	}
}
