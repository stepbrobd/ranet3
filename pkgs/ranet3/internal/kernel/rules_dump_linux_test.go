// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"encoding/binary"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestInvalidFRAAddressRefused(t *testing.T) {
	tests := []struct {
		name   string
		family byte
		kind   uint16
		bits   byte
		value  []byte
	}{
		{"short destination", unix.AF_INET, unix.FRA_DST, 24, []byte{192, 0, 2}},
		{"wrong destination family", unix.AF_INET, unix.FRA_DST, 24, make([]byte, 16)},
		{"short source", unix.AF_INET6, unix.FRA_SRC, 32, make([]byte, 4)},
		{"wrong source family", unix.AF_INET6, unix.FRA_SRC, 32, make([]byte, 3)},
		{"destination prefix too long", unix.AF_INET, unix.FRA_DST, 33, []byte{192, 0, 2, 0}},
		{"source prefix too long", unix.AF_INET6, unix.FRA_SRC, 129, make([]byte, 16)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := make([]byte, sizeofFibRuleHdr)
			body[0] = tt.family
			if tt.kind == unix.FRA_DST {
				body[1] = tt.bits
			} else {
				body[2] = tt.bits
			}
			body[7] = unix.FR_ACT_TO_TBL
			body = netlink.PutAttr(body, tt.kind, tt.value)
			if rule, ok := decodeDumpedRule(netlink.Message{Data: body}); ok {
				t.Fatalf("malformed FRA address was read as %+v", rule)
			}
			valid := make([]byte, sizeofFibRuleHdr)
			valid[0] = unix.AF_INET
			rules, err := decodeRuleDump([]netlink.Message{{Data: valid}, {Data: body}})
			name := "FRA_SRC"
			if tt.kind == unix.FRA_DST {
				name = "FRA_DST"
			}
			if err == nil || !strings.Contains(err.Error(), name) || rules != nil {
				t.Fatalf("malformed %s returned rules %v and error %v", name, rules, err)
			}
		})
	}
}

func TestRuleReadbacksRefuseInvalidFRAAddress(t *testing.T) {
	plat, conn := writePlatform(t)
	valid := plat.ruleMessage(Rule{Family: FamilyIPv4, Table: 200, Priority: 100})
	for _, tc := range []struct {
		name      string
		rule      Rule
		byteIndex int
		bits      byte
	}{
		{"FRA_DST", Rule{Family: FamilyIPv4, To: schema.MustPrefix("192.0.2.0/24"), Table: 200, Priority: 101}, 1, 33},
		{"FRA_SRC", Rule{Family: FamilyIPv6, From: schema.MustPrefix("2001:db8::/32"), Table: 201, Priority: prioritySourcedMain}, 2, 129},
	} {
		t.Run(tc.name, func(t *testing.T) {
			malformed := plat.ruleMessage(tc.rule)
			malformed[tc.byteIndex] = tc.bits
			conn.replies = []netlink.Message{
				{Kind: unix.RTM_NEWRULE, Data: valid},
				{Kind: unix.RTM_NEWRULE, Data: malformed},
			}
			for name, read := range map[string]func() (bool, error){
				"Rules": func() (bool, error) {
					rules, err := plat.Rules()
					return rules == nil, err
				},
				"SourcedRules": func() (bool, error) {
					rules, err := plat.SourcedRules()
					return rules == nil, err
				},
			} {
				t.Run(name, func(t *testing.T) {
					empty, err := read()
					if !empty || err == nil || !strings.Contains(err.Error(), "kernel: dump rules: invalid "+tc.name) {
						t.Fatalf("mixed dump returned nil=%t, error=%v", empty, err)
					}
				})
			}
		})
	}
}

// A dump reads every policy rule, whoever wrote it and whatever it does: the
// kernel's own, the reconciler's, another writer's, one taking a packet to no
// table, one matching what its selectors do not and the l3mdev rule a VRF of
// any owner brings, each with its family, priority, selectors, action, table
// and protocol as the kernel holds them
func TestNetlinkDumpRulesReadsEveryOwner(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real netlink path needs root on linux")
	}
	netnstest.EnterEmpty(t)
	conn, err := dialNetlink()
	if err != nil {
		t.Fatalf("dial rtnetlink: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	const device = "ranettest0"
	createTUN(t, device)
	tbl, rt := platformFor(device)
	opened, err := newPlatform(tbl, rt)
	if err != nil {
		t.Fatalf("open the netlink platform: %v", err)
	}
	t.Cleanup(func() { _ = opened.Close() })
	plat := opened.(*netlinkPlatform)

	for _, rule := range []Rule{
		{Family: FamilyIPv4, To: schema.MustPrefix("203.0.113.0/24"), Table: DefaultTable, Priority: 100},
		{Family: FamilyIPv6, FWMark: 0x72, FWMask: 0xffff, Table: schema.TableMain, Priority: 40},
	} {
		if err := plat.AddRule(rule); err != nil {
			t.Fatalf("install %s: %v", rule, err)
		}
	}
	foreign := replaceProtocol(t, plat.ruleMessage(Rule{Family: FamilyIPv6, From: schema.MustPrefix("3fff:1::/32"), Table: 300, Priority: 101}), unix.RTPROT_STATIC)
	unreachable := make([]byte, sizeofFibRuleHdr)
	unreachable[0], unreachable[7] = unix.AF_INET, unix.FR_ACT_UNREACHABLE
	binary.NativeEndian.PutUint32(unreachable[8:], unix.FIB_RULE_INVERT)
	unreachable = netlink.PutAttrU32(unreachable, unix.FRA_PRIORITY, 200)
	unreachable = netlink.PutAttrString(unreachable, unix.FRA_IIFNAME, device)
	unreachable = netlink.PutAttr(unreachable, unix.FRA_PROTOCOL, []byte{unix.RTPROT_STATIC})
	l3mdev := make([]byte, sizeofFibRuleHdr)
	l3mdev[0], l3mdev[7] = unix.AF_INET6, unix.FR_ACT_TO_TBL
	l3mdev = netlink.PutAttrU32(l3mdev, unix.FRA_PRIORITY, 1000)
	l3mdev = netlink.PutAttr(l3mdev, unix.FRA_L3MDEV, []byte{1})
	l3mdev = netlink.PutAttr(l3mdev, unix.FRA_PROTOCOL, []byte{unix.RTPROT_KERNEL})
	// the selectors DumpedRule holds no value of, which the dump marks unread
	unread4 := make([]byte, sizeofFibRuleHdr)
	unread4[0], unread4[3], unread4[7] = unix.AF_INET, 0x10, unix.FR_ACT_TO_TBL
	unread4 = netlink.PutAttrU32(unread4, unix.FRA_PRIORITY, 300)
	unread4 = netlink.PutAttrU32(unread4, unix.FRA_TABLE, 400)
	// a user namespace maps uid 0 alone, and the kernel refuses a range it cannot map
	unread4 = netlink.PutAttr(unread4, unix.FRA_UID_RANGE, binary.NativeEndian.AppendUint64(nil, 0))
	unread4 = netlink.PutAttr(unread4, unix.FRA_IP_PROTO, []byte{unix.IPPROTO_UDP})
	unread4 = netlink.PutAttr(unread4, unix.FRA_DPORT_RANGE, binary.NativeEndian.AppendUint16(binary.NativeEndian.AppendUint16(nil, 53), 53))
	unread4 = netlink.PutAttr(unread4, unix.FRA_PROTOCOL, []byte{unix.RTPROT_STATIC})
	unread6 := make([]byte, sizeofFibRuleHdr)
	unread6[0], unread6[7] = unix.AF_INET6, unix.FR_ACT_TO_TBL
	unread6 = netlink.PutAttrU32(unread6, unix.FRA_PRIORITY, 301)
	unread6 = netlink.PutAttrU32(unread6, unix.FRA_TABLE, 400)
	unread6 = netlink.PutAttr(unread6, fraFlowlabel, binary.BigEndian.AppendUint32(nil, 0x12345))
	// FRA_FLOWLABEL_MASK
	unread6 = netlink.PutAttr(unread6, 27, binary.BigEndian.AppendUint32(nil, 0xfffff))
	unread6 = netlink.PutAttr(unread6, unix.FRA_SPORT_RANGE, binary.NativeEndian.AppendUint16(binary.NativeEndian.AppendUint16(nil, 1024), 2048))
	unread6 = netlink.PutAttr(unread6, unix.FRA_TUN_ID, binary.BigEndian.AppendUint64(nil, 7))
	unread6 = netlink.PutAttrU32(unread6, unix.FRA_SUPPRESS_IFGROUP, 3)
	unread6 = netlink.PutAttr(unread6, unix.FRA_PROTOCOL, []byte{unix.RTPROT_STATIC})
	for _, body := range [][]byte{foreign, unreachable, l3mdev, unread4, unread6} {
		if _, err := conn.execute(unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK, body); err != nil {
			t.Fatalf("install another writer's rule: %v", err)
		}
	}
	probe := make([]byte, sizeofFibRuleHdr)
	probe[0] = unix.AF_UNSPEC
	kernelRules, err := conn.execute(unix.RTM_GETRULE, unix.NLM_F_DUMP, probe)
	if err != nil {
		t.Fatalf("read back policy rules: %v", err)
	}
	flowlabelReadback := false
	for _, message := range kernelRules {
		if len(message.Data) < sizeofFibRuleHdr || message.Data[0] != unix.AF_INET6 {
			continue
		}
		var priority uint32
		hasFlowlabel := false
		for kind, value := range message.Attributes(sizeofFibRuleHdr) {
			switch kind {
			case unix.FRA_PRIORITY:
				if len(value) == 4 {
					priority = binary.NativeEndian.Uint32(value)
				}
			case fraFlowlabel:
				hasFlowlabel = true
			}
		}
		if priority == 301 && hasFlowlabel {
			flowlabelReadback = true
			break
		}
	}
	flowlabelUnread := SelectorSport | SelectorTunID | SelectorSuppressIfgroup
	if flowlabelReadback {
		flowlabelUnread |= SelectorFlowlabel
	}

	dumped, err := DumpRules()
	if err != nil {
		t.Fatalf("dump the rules: %v", err)
	}
	for _, want := range []DumpedRule{
		{Family: FamilyIPv4, Priority: 0, Action: "lookup", Table: unix.RT_TABLE_LOCAL, Protocol: unix.RTPROT_KERNEL},
		{Family: FamilyIPv4, Priority: 32766, Action: "lookup", Table: unix.RT_TABLE_MAIN, Protocol: unix.RTPROT_KERNEL},
		{Family: FamilyIPv4, Priority: 32767, Action: "lookup", Table: unix.RT_TABLE_DEFAULT, Protocol: unix.RTPROT_KERNEL},
		{Family: FamilyIPv6, Priority: 0, Action: "lookup", Table: unix.RT_TABLE_LOCAL, Protocol: unix.RTPROT_KERNEL},
		{Family: FamilyIPv6, Priority: 32766, Action: "lookup", Table: unix.RT_TABLE_MAIN, Protocol: unix.RTPROT_KERNEL},
		{Family: FamilyIPv4, Priority: 100, To: netip.MustParsePrefix("203.0.113.0/24"), Action: "lookup", Table: uint32(DefaultTable), Protocol: DefaultProtocol},
		{Family: FamilyIPv6, Priority: 40, FWMark: 0x72, FWMask: 0xffff, Action: "lookup", Table: unix.RT_TABLE_MAIN, Protocol: DefaultProtocol},
		{Family: FamilyIPv6, Priority: 101, From: netip.MustParsePrefix("3fff:1::/32"), Action: "lookup", Table: 300, Protocol: unix.RTPROT_STATIC},
		{Family: FamilyIPv4, Priority: 200, IIF: device, Invert: true, Action: "unreachable", Protocol: unix.RTPROT_STATIC},
		{Family: FamilyIPv6, Priority: 1000, L3mdev: true, Action: "lookup", Protocol: unix.RTPROT_KERNEL},
		{Family: FamilyIPv4, Priority: 300, Action: "lookup", Table: 400, Protocol: unix.RTPROT_STATIC, Unread: SelectorDSCP | SelectorUIDRange | SelectorIPProto | SelectorDport},
		{Family: FamilyIPv6, Priority: 301, Action: "lookup", Table: 400, Protocol: unix.RTPROT_STATIC, Unread: flowlabelUnread},
	} {
		if !slices.Contains(dumped, want) {
			t.Errorf("the dump does not hold %+v in:\n%+v", want, dumped)
		}
	}
	if len(dumped) != 12 {
		t.Errorf("the dump holds %d rules, want the kernel's five and the seven written:\n%+v", len(dumped), dumped)
	}
}
