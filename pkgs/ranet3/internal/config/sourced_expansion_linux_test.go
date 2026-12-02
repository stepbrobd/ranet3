// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package config

import (
	"fmt"
	"strings"
	"testing"
)

func TestSourcedExpansionAcceptsBudgetAndRefusesNextConfiguration(t *testing.T) {
	for _, destinations := range []int{16, 17} {
		var names []string
		for i := range destinations {
			names = append(names, fmt.Sprintf(`"2001:db8:%x::/96"`, 0x80+i))
		}
		_, err := loadTOML(t, nodeTOML+"[cap.table]\nsourced = { to = ["+strings.Join(names, ", ")+"] }\n"+
			"[cap.route]\nannounce = [\"2001:db8:40::/48\"]\n")
		if destinations == 16 {
			if err != nil {
				t.Fatalf("at-budget configuration: %v", err)
			}
		} else if err == nil || !strings.Contains(err.Error(), "sourced mirror expansion") {
			t.Fatalf("over-budget configuration was not refused at load: %v", err)
		}
	}
}
