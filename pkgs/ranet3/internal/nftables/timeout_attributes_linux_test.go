// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package nftables

import (
	"bytes"
	"encoding/binary"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
)

func TestTimeoutStateAttributes(t *testing.T) {
	written := Timeout{
		Table: "filter", Name: "tcp", L3Proto: unix.NFPROTO_IPV4, L4Proto: unix.IPPROTO_TCP,
		Policy: []uint32{11, 22, 33, 44, 55, 66, 77, 88, 99, 110, 121},
	}
	// NFTA_CT_TIMEOUT_L3PROTO=1, _L4PROTO=2, _DATA=3 and CTA_TIMEOUT_TCP_SYN_SENT through _UNACK=1..11
	wantData := []byte{
		6, 0, 1, 0, 0, 2, 0, 0,
		5, 0, 2, 0, 6, 0, 0, 0,
		92, 0, 3, 128,
		8, 0, 1, 0, 0, 0, 0, 11,
		8, 0, 2, 0, 0, 0, 0, 22,
		8, 0, 3, 0, 0, 0, 0, 33,
		8, 0, 4, 0, 0, 0, 0, 44,
		8, 0, 5, 0, 0, 0, 0, 55,
		8, 0, 6, 0, 0, 0, 0, 66,
		8, 0, 7, 0, 0, 0, 0, 77,
		8, 0, 8, 0, 0, 0, 0, 88,
		8, 0, 9, 0, 0, 0, 0, 99,
		8, 0, 10, 0, 0, 0, 0, 110,
		8, 0, 11, 0, 0, 0, 0, 121,
	}
	var createdData []byte
	for kind, value := range (netlink.Message{Data: written.Create(unix.NFPROTO_INET).Body}).Attributes(SizeofNfgenmsg) {
		if kind == unix.NFTA_OBJ_DATA {
			createdData = value
		}
	}
	if !bytes.Equal(createdData, wantData) {
		t.Fatalf("ct timeout attributes = %x, want %x", createdData, wantData)
	}

	body := netlink.PutAttrString([]byte{unix.NFPROTO_INET, 0, 0, 0}, unix.NFTA_OBJ_TABLE, written.Table)
	body = netlink.PutAttrString(body, unix.NFTA_OBJ_NAME, written.Name)
	body = netlink.PutAttr(body, unix.NFTA_OBJ_TYPE, binary.BigEndian.AppendUint32(nil, unix.NFT_OBJECT_CT_TIMEOUT))
	body = netlink.PutAttr(body, unix.NFTA_OBJ_DATA, wantData)
	got, ok := DecodeTimeout(netlink.Message{Data: body})
	if !ok || got.Table != written.Table || got.Name != written.Name || got.L3Proto != written.L3Proto || got.L4Proto != written.L4Proto || !slices.Equal(got.Policy, written.Policy) {
		t.Fatalf("fixed ct timeout attributes decode as %+v, ok %v, want %+v", got, ok, written)
	}
}
