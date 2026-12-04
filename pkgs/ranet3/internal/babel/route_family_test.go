// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/schema"
)

func TestValidateRefusesMixedAddressFamilies(t *testing.T) {
	for name, entry := range map[string]schema.Announce{
		"IPv6 destination with IPv4 source": {
			Prefix: schema.MustPrefix("2001:db8::/32"),
			From:   schema.MustPrefix("192.0.2.0/24"),
		},
		"IPv4 destination with IPv6 source": {
			Prefix: schema.MustPrefix("198.51.100.0/24"),
			From:   schema.MustPrefix("2001:db8::/32"),
		},
	} {
		t.Run(name, func(t *testing.T) {
			err := (Routes{Announce: []schema.Announce{entry}}).Validate()
			if err == nil || !strings.Contains(err.Error(), "mismatched address families") {
				t.Errorf("Validate(%s) = %v, want mismatched address families", entry, err)
			}
		})
	}
}

func TestMicroDeltaAcrossWrap(t *testing.T) {
	for _, tt := range []struct {
		name string
		b, a uint32
		want time.Duration
	}{
		{"forward", 4, 0xfffffff0, 20 * time.Microsecond},
		{"backward", 0xfffffff0, 4, -20 * time.Microsecond},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := microDelta(tt.b, tt.a); got != tt.want {
				t.Errorf("microDelta(%d, %d) = %s, want %s", tt.b, tt.a, got, tt.want)
			}
		})
	}
}
