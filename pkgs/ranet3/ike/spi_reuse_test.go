// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"errors"
	"testing"
)

func TestFailedChildKeyRemovalReservesSPIAfterMuxClose(t *testing.T) {
	first, next := lifecycleMuxes(t)
	const localSPI uint32 = 0x10203040
	const remoteSPI uint32 = 0x50607080
	if err := first.RegisterESP(localSPI); err != nil {
		t.Fatal(err)
	}

	s := &Session{mux: first, retiring: ChildSA{LocalSPI: localSPI, RemoteSPI: remoteSPI}}
	removeFailed := errors.New("kernel key removal failed")
	s.SetChildRetireHandler(func(spi uint32) error {
		if spi != localSPI {
			t.Fatalf("removed SPI %08x, want %08x", spi, localSPI)
		}
		return removeFailed
	})
	if err := s.retireChild(remoteSPI); !errors.Is(err, removeFailed) {
		t.Fatalf("failed removal returned %v, want %v", err, removeFailed)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if err := next.RegisterESP(localSPI); err == nil {
		t.Fatal("an SPI with unremoved kernel keys was reused after its mux closed")
	}

	removed := false
	s.SetChildRetireHandler(func(spi uint32) error {
		if spi != localSPI {
			t.Fatalf("removed SPI %08x, want %08x", spi, localSPI)
		}
		removed = true
		return nil
	})
	if err := s.retireChild(remoteSPI); err != nil {
		t.Fatal(err)
	}
	if !removed {
		t.Fatal("kernel key removal was not confirmed")
	}
	if err := next.RegisterESP(localSPI); err != nil {
		t.Fatalf("confirmed key removal kept SPI reserved: %v", err)
	}
}
