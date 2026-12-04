// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import "testing"

// RFC 7296 section 3.10.1: "The table below lists the notification messages and their corresponding values."
// RFC 7427 section 4: "When a Notify payload of type SIGNATURE_HASH_ALGORITHMS is sent, the Protocol ID field is set to 0, the SPI Size is set to 0, and the Notify Message Type is set to 16431."
// every other test names these constants on both sides of a comparison, so this one alone holds the numbers that reach the wire
func TestNotifyTypesAreRegistryValues(t *testing.T) {
	for name, pair := range map[string]struct {
		got  NotifyType
		want uint16
	}{
		"UNSUPPORTED_CRITICAL_PAYLOAD":    {N_UNSUPPORTED_CRITICAL_PAYLOAD, 1},
		"INVALID_MAJOR_VERSION":           {N_INVALID_MAJOR_VERSION, 5},
		"INVALID_SYNTAX":                  {N_INVALID_SYNTAX, 7},
		"INVALID_SPI":                     {N_INVALID_SPI, 11},
		"NO_PROPOSAL_CHOSEN":              {N_NO_PROPOSAL_CHOSEN, 14},
		"INVALID_KE_PAYLOAD":              {N_INVALID_KE_PAYLOAD, 17},
		"AUTHENTICATION_FAILED":           {N_AUTHENTICATION_FAILED, 24},
		"NO_ADDITIONAL_SAS":               {N_NO_ADDITIONAL_SAS, 35},
		"TS_UNACCEPTABLE":                 {N_TS_UNACCEPTABLE, 38},
		"TEMPORARY_FAILURE":               {N_TEMPORARY_FAILURE, 43},
		"CHILD_SA_NOT_FOUND":              {N_CHILD_SA_NOT_FOUND, 44},
		"STATE_NOT_FOUND":                 {N_STATE_NOT_FOUND, 47},
		"INITIAL_CONTACT":                 {N_INITIAL_CONTACT, 16384},
		"SET_WINDOW_SIZE":                 {N_SET_WINDOW_SIZE, 16385},
		"NAT_DETECTION_SOURCE_IP":         {N_NAT_DETECTION_SOURCE_IP, 16388},
		"NAT_DETECTION_DESTINATION_IP":    {N_NAT_DETECTION_DESTINATION_IP, 16389},
		"COOKIE":                          {N_COOKIE, 16390},
		"REKEY_SA":                        {N_REKEY_SA, 16393},
		"IKEV2_FRAGMENTATION_SUPPORTED":   {N_IKEV2_FRAGMENTATION_SUPPORTED, 16430},
		"SIGNATURE_HASH_ALGORITHMS":       {N_SIGNATURE_HASH_ALGORITHMS, 16431},
		"INTERMEDIATE_EXCHANGE_SUPPORTED": {N_INTERMEDIATE_EXCHANGE_SUPPORTED, 16438},
		"ADDITIONAL_KEY_EXCHANGE":         {N_ADDITIONAL_KEY_EXCHANGE, 16441},
	} {
		if uint16(pair.got) != pair.want {
			t.Errorf("N_%s is %d on the wire, want %d", name, pair.got, pair.want)
		}
	}
}

// The same argument for everything else that only exists as a number once it
// leaves this process.
func TestWireNumbersAreRegistryValues(t *testing.T) {
	for name, pair := range map[string]struct{ got, want uint16 }{
		"IKE_SA_INIT":      {uint16(IKE_SA_INIT), 34},
		"IKE_AUTH":         {uint16(IKE_AUTH), 35},
		"CREATE_CHILD_SA":  {uint16(CREATE_CHILD_SA), 36},
		"INFORMATIONAL":    {uint16(INFORMATIONAL), 37},
		"IKE_INTERMEDIATE": {uint16(IKE_INTERMEDIATE), 43},
		"IKE_FOLLOWUP_KE":  {uint16(IKE_FOLLOWUP_KE), 44},
		"PayloadNone":      {uint16(PayloadNone), 0},
		"PayloadSA":        {uint16(PayloadSA), 33},
		"PayloadKE":        {uint16(PayloadKE), 34},
		"PayloadIDi":       {uint16(PayloadIDi), 35},
		"PayloadIDr":       {uint16(PayloadIDr), 36},
		"PayloadCERT":      {uint16(PayloadCERT), 37},
		"PayloadCERTREQ":   {uint16(PayloadCERTREQ), 38},
		"PayloadAUTH":      {uint16(PayloadAUTH), 39},
		"PayloadNonce":     {uint16(PayloadNonce), 40},
		"PayloadN":         {uint16(PayloadN), 41},
		"PayloadD":         {uint16(PayloadD), 42},
		"PayloadV":         {uint16(PayloadV), 43},
		"PayloadTSi":       {uint16(PayloadTSi), 44},
		"PayloadTSr":       {uint16(PayloadTSr), 45},
		"PayloadSK":        {uint16(PayloadSK), 46},
		"PayloadCP":        {uint16(PayloadCP), 47},
		"PayloadEAP":       {uint16(PayloadEAP), 48},
		"PayloadSKF":       {uint16(PayloadSKF), 53},
		"AttrKeyLength":    {AttrKeyLength, 14},
	} {
		if pair.got != pair.want {
			t.Errorf("%s is %d on the wire, want %d", name, pair.got, pair.want)
		}
	}
}
