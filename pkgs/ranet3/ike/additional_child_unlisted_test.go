// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"encoding/binary"
	"reflect"
	"testing"
)

func TestAdditionalChildRequestWithUnlistedCipherIsRefused(t *testing.T) {
	suite := SASuite{EncrID: ENCR_AES_GCM_16, EncrKeyBits: 128, PRFID: PRF_HMAC_SHA2_256}
	ikeCtx := &ikeContext{
		suite: suite,
		spiI:  0x0102030405060708,
		spiR:  0x1112131415161718,
		skei:  make([]byte, 20),
		sker:  make([]byte, 20),
	}
	child := ChildSA{
		EncrID:      ENCR_AES_GCM_16,
		EncrKeyBits: 128,
		LocalSPI:    0x10203040,
		RemoteSPI:   0x50607080,
		InboundKey:  make([]byte, 20),
		OutboundKey: make([]byte, 20),
	}
	wantChild := child
	wantChild.InboundKey = append([]byte(nil), child.InboundKey...)
	wantChild.OutboundKey = append([]byte(nil), child.OutboundKey...)
	lists := Suites{espCipher: []Transform{{Type: TransEncr, ID: ENCR_AES_GCM_16, KeyLengthBits: 128}}}
	s := &Session{
		current: ikeCtx,
		child:   child,
		suites:  func() Suites { return lists },
	}
	request := []RawPayload{
		{Type: PayloadSA, Body: EncodeSA([]Proposal{{
			Number: 1, Protocol: ProtoESP, SPI: binary.BigEndian.AppendUint32(nil, 0x90a0b0c0),
			Transforms: []Transform{
				{Type: TransEncr, ID: ENCR_AES_GCM_16, KeyLengthBits: 256},
				{Type: TransESN, ID: ESN_NO},
			},
		}})},
		{Type: PayloadNonce, Body: EncodeNonce(make([]byte, 32))},
		{Type: PayloadTSi, Body: fullRangeSelectors()},
		{Type: PayloadTSr, Body: fullRangeSelectors()},
	}

	response, err := s.handleChildRekey(ikeCtx, 1, request)
	if err != nil {
		t.Fatal(err)
	}
	message, err := DecodeMessage(response.whole)
	if err != nil {
		t.Fatal(err)
	}
	inner, err := DecryptMessage(suite, ikeCtx.skei, response.whole, message)
	if err != nil {
		t.Fatal(err)
	}
	if len(inner) != 1 || inner[0].Type != PayloadN {
		t.Fatalf("response payloads = %#v, want one Notify", inner)
	}
	notify, err := DecodeNotify(inner[0].Body)
	if err != nil {
		t.Fatal(err)
	}
	if notify.Type != N_NO_ADDITIONAL_SAS || notify.Protocol != 0 || len(notify.SPI) != 0 {
		t.Fatalf("additional Child SA rejection = %#v", notify)
	}
	if got := s.Child(); !reflect.DeepEqual(got, wantChild) {
		t.Errorf("additional Child SA request changed the active Child SA: got %#v, want %#v", got, wantChild)
	}
}
