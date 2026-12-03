// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package identity

import (
	"strings"
	"testing"
)

func TestDNAttributeBoundsAndTypes(t *testing.T) {
	for _, tc := range []struct {
		name        string
		id          Identity
		orgTag      byte
		nameTag     byte
		serialTag   byte
		write, read bool
	}{
		{"organization at 64 characters", Identity{strings.Repeat("\u00e9", 64), "node", "1"}, 0x0c, 0x0c, 0x13, true, true},
		{"common name at 64 characters", Identity{"example", strings.Repeat("n", 64), "1"}, 0x0c, 0x0c, 0x13, true, true},
		{"serial at 64 characters", Identity{"example", "node", strings.Repeat("A", 64)}, 0x0c, 0x0c, 0x13, true, true},
		{"organization past 64 characters", Identity{strings.Repeat("a", 65), "node", "1"}, 0x0c, 0x0c, 0x13, false, false},
		{"common name past 64 characters", Identity{"example", strings.Repeat("n", 65), "1"}, 0x0c, 0x0c, 0x13, false, false},
		{"serial past 64 characters", Identity{"example", "node", strings.Repeat("1", 65)}, 0x0c, 0x0c, 0x13, false, false},
		{"serial outside PrintableString", Identity{"example", "node", "a@b"}, 0x0c, 0x0c, 0x13, false, false},
		{"serial non-ASCII", Identity{"example", "node", "\u00e9"}, 0x0c, 0x0c, 0x13, false, false},
		{"serial as UTF8String", Identity{"example", "node", "123"}, 0x0c, 0x0c, 0x0c, true, false},
		{"organization as invalid PrintableString", Identity{"a@b", "node", "1"}, 0x13, 0x0c, 0x13, true, false},
		{"common name as invalid PrintableString", Identity{"example", "n@me", "1"}, 0x0c, 0x13, 0x13, true, false},
		{"organization as invalid UTF8String", Identity{"\xff", "node", "1"}, 0x0c, 0x0c, 0x13, false, false},
		{"common name as invalid UTF8String", Identity{"example", "\xff", "1"}, 0x0c, 0x0c, 0x13, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if der, err := tc.id.DN(); (err == nil) != tc.write {
				t.Errorf("DN returned %x, %v, want accepted %t", der, err, tc.write)
			}
			rdn := func(oid []byte, tag byte, value string) []byte {
				return derSet(derSequence(oid, derTLV(tag, []byte(value))))
			}
			wire := derSequence(
				rdn(oidOrganizationName, tc.orgTag, tc.id.organization),
				rdn(oidCommonName, tc.nameTag, tc.id.name),
				rdn(oidSerialNumber, tc.serialTag, tc.id.serial),
			)
			got, err := FromDN(wire)
			if (err == nil) != tc.read || tc.read && got != tc.id {
				t.Errorf("FromDN returned %#v, %v, want accepted %t as %#v", got, err, tc.read, tc.id)
			}
		})
	}
}
