// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package identity

import (
	"bytes"
	"testing"

	"hegel.dev/go/hegel"

	"ranet3.com/pkgs/ranet3/internal/pbt"
)

// drawDNPart draws valid characters at lengths across the 64-character bound
func drawDNPart(tc hegel.TestCase, alphabet string, size int) string {
	part := hegel.Draw(tc, hegel.Binary(size, size))
	for i := range part {
		part[i] = alphabet[int(part[i])%len(alphabet)]
	}
	return string(part)
}

func drawEndpoint(tc hegel.TestCase, printable bool) Identity {
	alphabet := "azAZ09-/@?"
	if printable {
		alphabet = "azAZ09-/?"
	}
	size := func() int { return hegel.Draw(tc, pbt.Spanning(1, 64)) }
	id, err := From(
		drawDNPart(tc, alphabet, size()),
		drawDNPart(tc, alphabet, size()),
		drawDNPart(tc, "azAZ09-/?:= '()+,", size()),
	)
	if err != nil {
		panic(err)
	}
	return id
}

func TestEndpointReadsBackFromItsDN(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		id := drawEndpoint(ht, false)
		der, err := id.DN()
		if err != nil {
			ht.Fatalf("DN refused %#v: %v", id, err)
		}
		if got, err := FromDN(der); err != nil || got != id {
			ht.Fatalf("FromDN read %#v back as %#v, %v", id, got, err)
		}
		if der, err := id.Node().DN(); err == nil {
			ht.Fatalf("the node of %#v was written as %x", id, der)
		}
	})
}

// strongSwan may write valid PrintableString values for O and CN in any order
func TestEachStringTypeAndOrderOfTheRDNsReadsAsOneEndpoint(t *testing.T) {
	orders := [][3]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}}
	oids := [3][]byte{oidOrganizationName, oidCommonName, oidSerialNumber}
	pbt.Check(t, func(ht *hegel.T) {
		id := drawEndpoint(ht, true)
		values := [3]string{id.organization, id.name, id.serial}
		for printable := range 4 {
			for _, order := range orders {
				var rdns [][]byte
				for _, i := range order {
					value := derPrintableString(values[i])
					if i != 2 && printable>>i&1 == 0 {
						value = derUTF8String(values[i])
					}
					rdns = append(rdns, derSet(derSequence(oids[i], value)))
				}
				if got, err := FromDN(derSequence(rdns...)); err != nil || got != id {
					ht.Fatalf("PrintableString at %03b in order %v read %#v, %v, want %#v", printable, order, got, err, id)
				}
			}
		}
	})
}

func TestDNRefusesPartsBeyondTheBound(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		size := hegel.Draw(ht, pbt.Spanning(65, 80))
		part := drawDNPart(ht, "azAZ09", size)
		for i := range 3 {
			values := [3]string{"example", "node", "1"}
			values[i] = part
			id, err := From(values[0], values[1], values[2])
			if err != nil {
				panic(err)
			}
			if der, err := id.DN(); err == nil {
				ht.Fatalf("%#v was written as %x", id, der)
			}
			wire := derSequence(
				derSet(derSequence(oidOrganizationName, derUTF8String(values[0]))),
				derSet(derSequence(oidCommonName, derUTF8String(values[1]))),
				derSet(derSequence(oidSerialNumber, derPrintableString(values[2]))),
			)
			if got, err := FromDN(wire); err == nil {
				ht.Fatalf("overbound %d read as %#v", i, got)
			}
		}
	})
}

// the decoders return on any bytes a peer sends, a damaged name and every cut of one included, and a name cut short is refused
func TestDNDecodersReturnOnArbitraryBytes(t *testing.T) {
	pbt.Check(t, func(ht *hegel.T) {
		arbitrary := hegel.Draw(ht, hegel.Binary(0, 600))
		_, _ = FromDN(arbitrary)
		_, _, _ = derAttribute(arbitrary)
		der, err := drawEndpoint(ht, false).DN()
		if err != nil {
			panic(err)
		}
		damaged := bytes.Clone(der)
		damaged[hegel.Draw(ht, pbt.Spanning(0, len(der)-1))] = hegel.Draw(ht, pbt.Spanning[byte](0, 0xff))
		_, _ = FromDN(damaged)
		for n := range len(der) {
			if id, err := FromDN(der[:n:n]); err == nil {
				ht.Fatalf("%x cut to %d bytes read as %#v", der, n, id)
			}
		}
		_, rdns, _, err := derElement(der)
		if err != nil {
			panic(err)
		}
		for n := range len(rdns) + 1 {
			_, _, _ = derAttribute(rdns[:n:n])
		}
	})
}
