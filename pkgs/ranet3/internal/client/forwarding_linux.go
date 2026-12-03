// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux

package client

import (
	"os"
	"path/filepath"
	"strings"
)

// forwardingEnabled reports host forwarding per family, nil where the setting cannot be read
// the egress capability requires confirmed forwarding, while the mesh forwards transit itself
// status retains unknown, and the antispoof warning names only families known to forward
func forwardingEnabled() (v4, v6 *bool) {
	return sysctlIsOne("/proc/sys/net/ipv4/ip_forward"),
		sysctlIsOne("/proc/sys/net/ipv6/conf/all/forwarding")
}

// forwardedFollowsTheMode is false, since a link cap.exit forward leaves out
// keeps the routes it had
const forwardedFollowsTheMode = false

func sysctlIsOne(path string) *bool {
	value := readSysctl(path)
	if value == "" {
		return nil
	}
	return new(value != "0")
}

// Sysctl reads a setting by its path under /proc/sys, the empty string where it
// cannot or where path leaves /proc/sys
func Sysctl(path string) string {
	if !filepath.IsLocal(path) {
		return ""
	}
	return readSysctl(filepath.Join(sysctlRoot, path))
}

func readSysctl(path string) string {
	body, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(body))
}
