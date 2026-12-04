// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"encoding/binary"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

func TestDeleteWithForeignSessionSPIClosesOnlyItsOwnChildSA(t *testing.T) {
	bubble.Run(testDeleteWithForeignSessionSPIClosesOnlyItsOwnChildSA)(t)
}

func testDeleteWithForeignSessionSPIClosesOnlyItsOwnChildSA(t *testing.T) {
	const localSPI, foreignSPI, remoteSPI = 0x10203040, 0x50607080, 0x90a0b0c0
	mux, foreignMux := lifecycleMuxes(t)

	current, old := testContext(), testContext()
	old.spiI, old.spiR = 0x2122232425262728, 0x3132333435363738
	for _, ctx := range []*ikeContext{current, old} {
		if err := mux.RegisterIKE(ctx.spiI); err != nil {
			t.Fatal(err)
		}
	}
	s := seamed(&Session{mux: mux, current: current, old: old})
	if err := s.replaceChild(ChildSA{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 128, LocalSPI: localSPI, RemoteSPI: foreignSPI}); err != nil {
		t.Fatal(err)
	}

	foreignContext := testContext()
	foreignContext.spiI, foreignContext.spiR = 0x4142434445464748, 0x5152535455565758
	if err := foreignMux.RegisterIKE(foreignContext.spiI); err != nil {
		t.Fatal(err)
	}
	foreignSession := seamed(&Session{mux: foreignMux, current: foreignContext})
	if err := foreignSession.replaceChild(ChildSA{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 128, LocalSPI: foreignSPI, RemoteSPI: remoteSPI}); err != nil {
		t.Fatal(err)
	}

	response, err := s.handleRequest(old, &Header{ExchangeType: INFORMATIONAL}, nil, []RawPayload{
		{Type: PayloadD, Body: EncodeDelete(Delete{Protocol: ProtoESP, SPIs: [][]byte{binary.BigEndian.AppendUint32(nil, foreignSPI)}})},
	})
	if err != nil {
		t.Fatal(err)
	}
	message, err := DecodeMessage(response.whole)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := DecryptMessage(old.suite, old.localEncryptionKey(), response.whole, message)
	if err != nil {
		t.Fatal(err)
	}
	deletion := findType(answer, PayloadD)
	if deletion == nil {
		t.Fatalf("the session answered with %v, want its Child SA Delete", payloadTypes(answer))
	}
	deleted, err := DecodeDelete(deletion.Body)
	if err != nil || deleted.Protocol != ProtoESP || len(deleted.SPIs) != 1 || len(deleted.SPIs[0]) != 4 {
		t.Fatalf("the session answered with Delete %+v, %v, want one ESP SPI", deleted, err)
	}
	if got := binary.BigEndian.Uint32(deleted.SPIs[0]); got != localSPI {
		t.Errorf("the session deleted SPI %08x, want its own SPI %08x", got, uint32(localSPI))
	}
	if child := s.Child(); child.LocalSPI != 0 {
		t.Errorf("the session still holds Child SA %08x after its peer deleted it", child.LocalSPI)
	}
	if child := foreignSession.Child(); child.LocalSPI != foreignSPI {
		t.Errorf("the foreign session lost Child SA %08x, want %08x", child.LocalSPI, uint32(foreignSPI))
	}
	if foreignMux.IsClosed() {
		t.Error("the foreign session's mux closed")
	}
	if err := mux.RegisterESP(foreignSPI); err == nil {
		mux.UnregisterESP(foreignSPI)
		t.Error("the foreign session's SPI was released by another session's Delete")
	}
}
