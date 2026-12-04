// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"time"

	"golang.org/x/sys/unix"
)

func bootTime() time.Duration {
	var ts unix.Timespec
	if err := unix.ClockGettime(holdClockID, &ts); err != nil {
		panic(err)
	}
	return time.Duration(ts.Sec)*time.Second + time.Duration(ts.Nsec)
}
