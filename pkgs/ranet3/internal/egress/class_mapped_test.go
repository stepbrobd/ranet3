// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package egress

import (
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestMappedTranslationRefusedFromConfig(t *testing.T) {
	for _, one := range []struct {
		name   string
		text   string
		decode func([]byte, any) error
	}{
		{
			"yaml",
			"advertise: [\"0.0.0.0/0\"]\ntranslate: [{from: \"0.0.0.0/0\", to: \"::ffff:198.51.100.7\"}]\n",
			yaml.Unmarshal,
		},
		{
			"toml",
			"advertise = [\"0.0.0.0/0\"]\ntranslate = [{ from = \"0.0.0.0/0\", to = \"::ffff:198.51.100.7\" }]\n",
			decodeTOML,
		},
	} {
		t.Run(one.name, func(t *testing.T) {
			var cfg Egress
			if err := one.decode([]byte(one.text), &cfg); err != nil {
				t.Fatal(err)
			}
			const want = "egress: cap.egress translate class 0.0.0.0/0 to ::ffff:198.51.100.7 is an IPv4 address written as IPv6"
			if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("refused with %v, want %q", err, want)
			}
		})
	}
}
