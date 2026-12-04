// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package esp

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func FuzzDecapsulation(f *testing.F) {
	f.Add([]byte{})
	f.Add(make([]byte, headerLen-1))
	f.Add([]byte{1, 2, 3, 4})
	f.Add([]byte("ordinary inner packet"))
	child := ChildSA{EncrID: ENCRAESGCM16, EncrKeyBits: 128, RemoteSPI: 1, LocalSPI: 1, OutboundKey: make([]byte, 20)}
	out, err := NewOutbound(child)
	if err != nil {
		f.Fatal(err)
	}
	packet, err := out.Seal([]byte("inner"), NextHeaderIPv4)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(packet)
	for i, trailer := range [][]byte{
		{0, 0, 2, NextHeaderIPv4},
		{0, 0, 255, NextHeaderIPv4},
	} {
		frame := make([]byte, headerLen+out.params.IVLen)
		binary.BigEndian.PutUint32(frame[:4], child.RemoteSPI)
		binary.BigEndian.PutUint32(frame[4:8], uint32(i+2))
		binary.BigEndian.PutUint64(frame[headerLen:], uint64(i+2))
		nonce := append(bytes.Clone(out.salt), frame[headerLen:]...)
		f.Add(out.aead.Seal(frame, nonce, trailer, frame[:headerLen]))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 512 {
			return
		}
		key := make([]byte, 20)
		child := ChildSA{EncrID: ENCRAESGCM16, EncrKeyBits: 128, RemoteSPI: 1, LocalSPI: 1, OutboundKey: key, InboundKey: key}
		out, err := NewOutbound(child)
		if err != nil {
			t.Fatal(err)
		}
		in, err := NewInbound(child)
		if err != nil {
			t.Fatal(err)
		}
		results := in.AuthenticateBatchInPlace([][]byte{bytes.Clone(data)}, nil)
		malformed := false
		if results[0].Err == nil {
			raw := results[0].plain
			malformed = len(raw) < 2 || len(raw)%4 != 0
			if !malformed {
				padLen := int(raw[len(raw)-2])
				malformed = padLen+2 > len(raw)
				if !malformed {
					for i, value := range raw[len(raw)-2-padLen : len(raw)-2] {
						if value != byte(i+1) {
							malformed = true
							break
						}
					}
				}
			}
		}
		CommitBatch(results)
		plain, _, err := results[0].Plaintext()
		if err != nil && plain != nil {
			t.Fatal("rejected datagram yielded plaintext")
		}
		if malformed && (err == nil || plain != nil) {
			t.Fatal("authenticated malformed trailer yielded plaintext")
		}
		in, err = NewInbound(child)
		if err != nil {
			t.Fatal(err)
		}
		packet, err := out.Seal(data, NextHeaderIPv4)
		if err != nil {
			t.Fatal(err)
		}
		bad := bytes.Clone(packet)
		bad[len(bad)-1] ^= 1
		if plain, _, err := in.Open(bad); err == nil || plain != nil {
			t.Fatal("modified ciphertext authenticated")
		}
		got, next, err := in.Open(packet)
		if err != nil || next != NextHeaderIPv4 || !bytes.Equal(got, data) {
			t.Fatalf("sealed packet failed to decapsulate: %v", err)
		}
		if plain, _, err := in.Open(packet); err == nil || plain != nil {
			t.Fatal("replayed packet yielded plaintext")
		}
	})
}
