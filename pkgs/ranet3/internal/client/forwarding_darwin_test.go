// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin

package client

import (
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

// a setting the kernel does not answer for is neither on nor off, and each family's setting is one it answers for
func TestForwardingSettingThatCannotBeReadIsUnknown(t *testing.T) {
	if got := onOffUnread(sysctlIsOne("net.inet.ip.no_such_setting")); got != "unread" {
		t.Errorf("a setting the kernel does not name is read as %s, want it unread", got)
	}
	v4, v6 := forwardingEnabled()
	for _, setting := range []struct {
		name string
		got  *bool
	}{
		{"net.inet.ip.forwarding", v4},
		{"net.inet6.ip6.forwarding", v6},
	} {
		output, err := exec.Command("/usr/sbin/sysctl", "-n", setting.name).Output()
		if err != nil {
			t.Errorf("read %s independently: %v", setting.name, err)
			continue
		}
		value, err := strconv.ParseUint(strings.TrimSpace(string(output)), 10, 32)
		if err != nil {
			t.Errorf("parse %s value %q: %v", setting.name, output, err)
			continue
		}
		if setting.got == nil || *setting.got != (value != 0) {
			t.Errorf("%s read as %s, want %t for value %d", setting.name, onOffUnread(setting.got), value != 0, value)
		}
	}
}
