// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/config"
)

func TestSignedZeroIsRefusedOnLoadAndReload(t *testing.T) {
	const body = `node = "example/local"
[auth]
key = "key.pem"
trust = "trust.cose"
[dial]
all = true
[link]
port = 13000
endpoints = [{ serial = "0", family = "ip4" }]
`
	c, _, _, _ := reloadOf(t, func(*config.Config) {})
	before := c.config()
	withKey := func(quoted string) string {
		return strings.Replace(body, `key = "key.pem"`, quoted, 1) + "mtu = -0\n"
	}
	for name, entry := range map[string]struct{ text, key string }{
		"link mtu":                     {body + "mtu = -0\n", "link.mtu"},
		"nested inline key":            {"cap = { egress = { share = -0 } }\n" + body, "cap.egress.share"},
		"basic one quote":              {withKey(`key = "key.pem\""`), "link.mtu"},
		"basic two quotes":             {withKey(`key = "key.pem\"\""`), "link.mtu"},
		"literal one quote":            {withKey(`key = 'key.pem"'`), "link.mtu"},
		"literal two quotes":           {withKey(`key = 'key.pem""'`), "link.mtu"},
		"multiline basic one quote":    {withKey(`key = """key.pem""""`), "link.mtu"},
		"multiline basic two quotes":   {withKey(`key = """key.pem"""""`), "link.mtu"},
		"multiline literal one quote":  {withKey(`key = '''key.pem''''`), "link.mtu"},
		"multiline literal two quotes": {withKey(`key = '''key.pem'''''`), "link.mtu"},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.toml")
			if err := os.WriteFile(path, []byte(entry.text), 0600); err != nil {
				t.Fatal(err)
			}
			want := `"` + entry.key + `" has a minus sign, and this field is never negative`
			if _, err := config.Load(path); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("load returned %v, want %q", err, want)
			}
			if err := c.ReloadFrom(path); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("reload returned %v, want %q", err, want)
			}
			if c.config() != before {
				t.Error("refused reload replaced the active configuration")
			}
		})
	}
}

func TestTOMLStringsAndCommentsWithSignedZeroStillLoad(t *testing.T) {
	const body = `node = "example/local"
# -0
[auth]
key = "-0"
trust = '-0'
[dial]
all = true
[link]
port = 13000 # -0
mtu = 0
endpoints = [{ serial = "0", family = "ip4" }]
`
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("strings and comments were refused: %v", err)
	}
	if cfg.Auth.Key != "-0" || cfg.Auth.Trust != "-0" {
		t.Errorf("quoted values changed: %+v", cfg.Auth)
	}
}
