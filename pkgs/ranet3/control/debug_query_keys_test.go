// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestDebugPeerQueryRefusesRepeatedAndUnknownKeys(t *testing.T) {
	pmtuAsked := make(chan string, 1)
	senderAsked := make(chan string, 1)
	for _, view := range []struct {
		path   string
		source Source
		asked  <-chan string
	}{
		{PathDebugPMTU, pmtuSource{asked: pmtuAsked}, pmtuAsked},
		{PathDebugSender, senderSource{asked: senderAsked}, senderAsked},
	} {
		t.Run(view.path, func(t *testing.T) {
			server := served(t, view.source)
			for _, query := range []struct {
				suffix, peer, errorKey string
			}{
				{"", "", ""},
				{"?peer=", "", ""},
				{"?peer=example%2Fbravo", "example/bravo", ""},
				{"?peer=&peer=x", "", "peer"},
				{"?peer=a&peer=b", "", "peer"},
				{"?other=1", "", "other"},
				{"?peer=x&other=1", "", "other"},
			} {
				t.Run(query.suffix, func(t *testing.T) {
					status, body := get(t, server.Client(), server.URL+view.path+query.suffix)
					if query.errorKey != "" {
						if status != http.StatusBadRequest || !strings.Contains(body, query.errorKey) {
							t.Errorf("%q answered %d %q, want 400 naming %q", query.suffix, status, body, query.errorKey)
						}
						select {
						case peer := <-view.asked:
							t.Errorf("refused query reached the source with peer %q", peer)
						default:
						}
						return
					}
					if status != http.StatusOK {
						t.Errorf("%q answered %d %q, want 200", query.suffix, status, body)
					}
					select {
					case peer := <-view.asked:
						if peer != query.peer {
							t.Errorf("%q reached the source with peer %q, want %q", query.suffix, peer, query.peer)
						}
					default:
						t.Error("the query did not reach the source")
					}
				})
			}
		})
	}
}

func TestDebugReadsWithoutQueriesRefuseUnexpectedKeys(t *testing.T) {
	for path, source := range map[string]Source{
		PathDebugEgress:   egressSource{},
		PathDebugNetmon:   &netmonSource{},
		PathDebugRules:    &rulesSource{},
		PathDebugRuntime:  plainRuntime{},
		PathDebugSegments: segmentsSource{},
		PathDebugTrust:    trustSource{},
		PathDebugUpDown:   upDownSource{},
	} {
		t.Run(path, func(t *testing.T) {
			server := served(t, source)
			for _, suffix := range []string{"?unexpected=1", "?"} {
				status, body := get(t, server.Client(), server.URL+path+suffix)
				if status != http.StatusBadRequest || !strings.Contains(body, "query") {
					t.Errorf("%q answered %d %q, want a query refusal", suffix, status, body)
				}
			}
		})
	}
}

func TestDebugProbeRefusesUnexpectedQueryKeys(t *testing.T) {
	source := &netmonSource{}
	server := served(t, source)
	for _, suffix := range []string{"?unexpected=1", "?"} {
		response := post(t, server.URL+PathDebugProbe+suffix, `{"peer":"example/gateway"}`)
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "query") {
			t.Errorf("%q answered %s %q, want a query refusal", suffix, response.Status, body)
		}
		if source.peer != "" || source.all {
			t.Errorf("refused probe reached the source as %+v", source)
		}
	}
}
