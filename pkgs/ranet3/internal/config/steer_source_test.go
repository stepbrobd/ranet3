// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package config

import (
	"net/netip"
	"testing"
)

func TestSteerSourceMustLieInsideOverlayAtLoad(t *testing.T) {
	for _, tc := range []struct {
		name, overlay, blockSource, entrySource, want string
	}{
		{
			name:        "inherited source outside",
			overlay:     "overlay = [\"3fff::/20\"]\n",
			blockSource: "2001:db8::2",
			want:        "srv6: cap.segment source 2001:db8::2 lies outside overlay, so every segment refuses its packets by their outer source",
		},
		{
			name:        "entry source outside",
			overlay:     "overlay = [\"3fff::/20\"]\n",
			blockSource: "3fff::2",
			entrySource: "2001:db8::2",
			want:        "srv6: cap.segment steer source 2001:db8::2 lies outside overlay, so every segment refuses its packets by their outer source",
		},
		{
			name:        "overlay absent",
			blockSource: "3fff::2",
			want:        "srv6: cap.segment source 3fff::2 lies outside overlay, so every segment refuses its packets by their outer source",
		},
		{
			name:        "inherited source inside",
			overlay:     "overlay = [\"3fff::/20\"]\n",
			blockSource: "3fff::2",
		},
		{
			name:        "entry source inside overrides outside block source",
			overlay:     "overlay = [\"3fff::/20\"]\n",
			blockSource: "2001:db8::2",
			entrySource: "3fff::2",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := tc.overlay + nodeTOML + "[cap.segment]\nsource = \"" + tc.blockSource + "\"\n[[cap.segment.steer]]\nto = \"2001:db8:ffff:1::/64\"\n"
			if tc.entrySource != "" {
				body += "source = \"" + tc.entrySource + "\"\n"
			}
			body += "via = [\"3fff:b:0:206::1\"]\n"
			cfg, err := loadTOML(t, body)
			if tc.want != "" {
				if err == nil || err.Error() != tc.want {
					t.Fatalf("load returned %v, want %q", err, tc.want)
				}
				return
			}
			if err != nil {
				t.Fatalf("valid steering source was refused: %v", err)
			}
			_, steering, err := cfg.SegmentTables()
			if err != nil {
				t.Fatal(err)
			}
			source := tc.blockSource
			if tc.entrySource != "" {
				source = tc.entrySource
			}
			policy := steering.Lookup(netip.MustParseAddr("3fff::2"), netip.MustParseAddr("2001:db8:ffff:1::1"))
			if policy == nil || policy.Source != netip.MustParseAddr(source) {
				t.Errorf("loaded steering policy %v, want outer source %s", policy, source)
			}
		})
	}
}
