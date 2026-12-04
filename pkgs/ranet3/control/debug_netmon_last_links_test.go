// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/kernel"
)

type emptyLastLinksSource struct {
	control.Source
	info control.NetmonInfo
}

func (s emptyLastLinksSource) DebugNetmon() control.NetmonInfo { return s.info }

func TestNetmonLastLinkChangeSaysNone(t *testing.T) {
	before := kernel.NetworkState{IPv4: kernel.NetworkFamily{Links: []kernel.Link{{Name: "uplink"}}}}
	change := kernel.NetworkChange{Before: before, After: kernel.NetworkState{}}
	families := change.Families()
	if len(families) != 1 || families[0].Family != kernel.FamilyIPv4 || families[0].PathMoved() || !families[0].LinksMoved() || len(families[0].LinksAfter) != 0 {
		t.Fatalf("the netwatch change is %+v, want only IPv4 links moved to none", families)
	}

	info := control.NetmonInfo{
		Watching: true,
		Families: []control.NetmonFamily{{Family: string(kernel.FamilyIPv4)}},
		LastChange: &control.NetmonChange{Families: []control.NetmonFamilyChange{{
			Family: string(families[0].Family),
			Links:  []control.NetmonLink{},
		}}},
	}
	var out strings.Builder
	control.RenderNetmon(&out, info)
	if !strings.Contains(out.String(), "IPv4 links") || !strings.Contains(out.String(), "now none") {
		t.Errorf("the last link change renders as %q, want IPv4 links now none", out.String())
	}

	server := httptest.NewServer(control.Handler(emptyLastLinksSource{info: info}))
	defer server.Close()
	response, err := server.Client().Get(server.URL + control.PathDebugNetmon)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || !strings.Contains(string(body), `"links":[]`) {
		t.Errorf("the netmon JSON view was answered %d %q, want an empty links list", response.StatusCode, body)
	}
}
