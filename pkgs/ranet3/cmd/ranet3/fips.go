// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"crypto/fips140"
	"errors"
)

var errFIPSOnly = errors.New("fips140=only: no FIPS-only path is supported: SHA-1 NAT detection and AES-GCM arbitrary IV are refused")

func checkFIPSOnly(enforced bool) error {
	if enforced {
		return errFIPSOnly
	}
	return nil
}

func fipsOnlyStartupError() error { return checkFIPSOnly(fips140.Enforced()) }
