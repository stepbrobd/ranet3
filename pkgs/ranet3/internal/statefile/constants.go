// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build unix

package statefile

// mode lets the daemon's own user alone read and write a record, a lock and
// a state file, since a record names what this daemon holds in the kernel and
// the daemon alone takes a lock
const mode = 0o600

// tempSuffix prefixes the exclusive staging file's fresh suffix, leaving
// earlier staging entries untouched
const tempSuffix = ".tmp"

const (
	StageWrite         Stage = "write"
	StageFileSync      Stage = "file sync"
	StageRename        Stage = "rename"
	StageDirectorySync Stage = "directory sync"
)
