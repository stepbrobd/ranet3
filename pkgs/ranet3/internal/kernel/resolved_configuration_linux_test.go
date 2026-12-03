// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"strings"
	"testing"
)

func TestLinkServersRequiresConfiguration(t *testing.T) {
	for _, reply := range []string{
		`{}`,
		`{"parameters":{}}`,
		`{"parameters":{"configuration":null}}`,
	} {
		if got, err := linkServers([]byte(reply)); err == nil || !strings.Contains(err.Error(), "configuration") {
			t.Errorf("reply %s: servers %v, error %v, want a configuration refusal", reply, got, err)
		}
	}
	if got, err := linkServers([]byte(`{"parameters":{"configuration":[]}}`)); err != nil || len(got) != 0 {
		t.Errorf("empty configuration: servers %v, error %v, want empty success", got, err)
	}
}
