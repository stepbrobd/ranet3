// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import "testing"

// RFC 8966 forbids both reserved router ids even when random bytes draw them
func TestGeneratedRouterIDSkipsReservedValues(t *testing.T) {
	var zero, ones [8]byte
	for i := range ones {
		ones[i] = 0xff
	}
	valid := [8]byte{1}
	draws := [][8]byte{zero, ones, valid}
	index := 0
	got := randomRouterID(func(dst []byte) (int, error) {
		copy(dst, draws[index][:])
		index++
		return len(dst), nil
	})
	if got != valid || index != len(draws) {
		t.Errorf("generated router id %x after %d draws, want %x after %d", got, index, valid, len(draws))
	}
}
