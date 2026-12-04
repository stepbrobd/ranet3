// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package config

import (
	"strings"
	"testing"
)

func TestEgressUnroutableFormatsRefused(t *testing.T) {
	const want = "egress: cap.egress advertise 224.0.0.0/3 holds no address the mesh forwards a unicast packet to, so no packet through it reaches an exit"
	for name, body := range map[string]struct{ extension, text string }{
		"yaml": {".yaml", nodeYAML + strings.Replace(egressExitYAML, "  egress: {}", "  egress:\n    advertise: [0.0.0.0/0, 224.0.0.0/3]", 1)},
		"json": {".json", strings.Replace(egressExitJSON, `"egress": {}`, `"egress": {"advertise": ["0.0.0.0/0", "224.0.0.0/3"]}`, 1)},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := load(t, body.extension, body.text); err == nil || err.Error() != want {
				t.Errorf("refused with %v, want %q", err, want)
			}
		})
	}
}
