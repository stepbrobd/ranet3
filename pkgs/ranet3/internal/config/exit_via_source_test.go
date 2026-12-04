// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package config

import (
	"net/netip"
	"reflect"
	"testing"
)

func TestExitViaReconcilerTableUsesConfiguredPathSource(t *testing.T) {
	via := []string{"3fff:b:0:306::3", "3fff:b:0:206::1"}
	withSegmentSource := viaFixture(via...)
	withSegmentSource.source = "3fff:b:0:100::1"
	for _, c := range []struct {
		name   string
		node   viaNode
		source netip.Addr
	}{
		{"table default", viaFixture(via...), netip.MustParseAddr("3fff::2")},
		{"segment override", withSegmentSource, netip.MustParseAddr("3fff:b:0:100::1")},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg, err := loadNode(t, c.node, "json")
			if err != nil {
				t.Fatal(err)
			}
			got := cfg.ReconcilerTable()
			if got == nil {
				t.Fatal("reconciler table is nil")
			}
			want := cfg.Cap.Table.WithMode(cfg.Cap.Exit).WithPathSource(c.source)
			if !reflect.DeepEqual(*got, want) {
				t.Error("reconciler table does not carry the fixture's path source")
			}
		})
	}
}
