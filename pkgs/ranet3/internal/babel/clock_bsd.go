// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build freebsd || openbsd

package babel

import "golang.org/x/sys/unix"

const holdClockID = unix.CLOCK_MONOTONIC
