//go:build amd64

package tun

import (
	"testing"

	"golang.org/x/sys/cpu"
)

var archChecksumFuncs = []archChecksumDetails{
	{
		name:      "generic32",
		available: true,
		f:         checksumGeneric32,
	},
	{
		name:      "generic64",
		available: true,
		f:         checksumGeneric64,
	},
	{
		name:      "generic32Alternate",
		available: true,
		f:         checksumGeneric32Alternate,
	},
	{
		name:      "generic64Alternate",
		available: true,
		f:         checksumGeneric64Alternate,
	},
	{
		name:      "AMD64",
		available: true,
		f:         checksumAMD64,
	},
	{
		name:      "SSE2",
		available: cpu.X86.HasSSE2,
		f:         checksumSSE2,
	},
	{
		name:      "AVX2",
		available: cpu.X86.HasAVX && cpu.X86.HasAVX2 && cpu.X86.HasBMI2,
		f:         checksumAVX2,
	},
}

func TestChecksumSIMDBound(t *testing.T) {
	data := make([]byte, 1048593)
	for i := range data {
		data[i] = 0xff
	}
	for _, length := range []int{524287, 524288, 524304, 524305, len(data)} {
		for _, initial := range []uint16{0, 0x1234, 0xffff} {
			buf := data[:length]
			want := checksumGeneric64(buf, initial)
			if length < 524288 {
				for _, fn := range []archChecksumDetails{
					{name: "SSE2", available: cpu.X86.HasSSE2, f: checksumSSE2},
					{name: "AVX2", available: cpu.X86.HasAVX && cpu.X86.HasAVX2 && cpu.X86.HasBMI2, f: checksumAVX2},
				} {
					if fn.available {
						if got := fn.f(buf, initial); got != want {
							t.Errorf("%s length %d initial %04x: got %04x, want %04x", fn.name, length, initial, got, want)
						}
					}
				}
			}
			if got := Checksum(buf, initial); got != want {
				t.Errorf("Checksum length %d initial %04x: got %04x, want %04x", length, initial, got, want)
			}
		}
	}
}
