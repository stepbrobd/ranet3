// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// downFor is how long ago the fixtures went down, the same for every clock a render reads
const downFor = 3*time.Minute + 4*time.Second

// wentDown is when the fixtures went down
var wentDown = time.Date(2026, 10, 12, 21, 4, 5, 0, time.UTC)

// downStatus is a gateway taken off the mesh, its counts at zero and its reconciler withdrawn on the pass the down asked for
func downStatus() Status {
	height, nodes, organizations, shared := uint64(1), 12, 1, 0
	return Status{
		Version: "v0.1.0", Node: "example/gateway",
		Port: 13000, Endpoints: []string{"0/ip4", "1/ip6"},
		TUN: "ranet3", MTU: 1400, Queues: 4,
		Uptime:    Duration(26 * time.Hour),
		Initiator: true, Responder: true, ForwardsIPv4: new(true), ForwardsIPv6: new(true),
		Trust:     &TrustStatus{Path: "/etc/ranet3/trust.cose", Height: &height, Nodes: &nodes, Organizations: &organizations, Shared: &shared},
		Kernel:    KernelStatus{Enabled: true, Disabled: true, Where: "table 100", Table: 100, Protocol: 155, PassAt: time.Now().Add(-downFor)},
		Counts:    Counts{Originated: 1},
		Originate: []Originated{{Prefix: netip.MustParsePrefix("2001:db8:a::/48")}},
		Down:      &Down{Since: wentDown, For: Duration(downFor)},
	}
}

func TestStatusOfANodeOffTheMeshRendersAsTheGoldenFile(t *testing.T) {
	var out strings.Builder
	RenderStatus(&out, downStatus())
	golden(t, "status-down.txt", []byte(out.String()))
	goldenJSON(t, "status-down.json", downStatus().Down)
}

// babelState is the state file of the fixtures' state directory
const babelState = "/var/lib/ranet3/babel.json"

// upDownFixture is the debug view of the gateway an operator took off the mesh
func upDownFixture() UpDownInfo {
	return UpDownInfo{
		Down: &Down{Since: wentDown, For: Duration(downFor)},
		Flag: "/var/lib/ranet3/down", Flagged: new(true),
		Last:  &UpDownChange{Down: true, Cause: CauseRequest, At: wentDown, Ago: Duration(downFor)},
		Babel: BabelOrigin{RouterID: "7201020304050607", Seqno: 300, File: babelState, Limit: new(uint16(523))},
	}
}

func TestUpDownRendersAsTheGoldenFiles(t *testing.T) {
	info := upDownFixture()
	var out strings.Builder
	RenderUpDown(&out, info)
	golden(t, "updown.txt", []byte(out.String()))
	goldenJSON(t, "updown.json", info)

	// restarted an hour later past the limit the file held, and down again from the flag rather than from a request
	info.Down = &Down{Since: wentDown, For: Duration(time.Hour + time.Minute)}
	info.Last = &UpDownChange{Down: true, Cause: CauseFlag, At: wentDown.Add(time.Hour), Ago: Duration(time.Minute)}
	info.Babel = BabelOrigin{RouterID: "7201020304050607", Seqno: 524, File: babelState, Limit: new(uint16(780))}
	out.Reset()
	RenderUpDown(&out, info)
	golden(t, "updown-restarted.txt", []byte(out.String()))

	// put back by a request, the flag gone with it, and the run after the up a seqno further on
	info = UpDownInfo{
		Flag:  "/var/lib/ranet3/down",
		Last:  &UpDownChange{Cause: CauseRequest, At: wentDown, Ago: Duration(downFor)},
		Babel: BabelOrigin{RouterID: "7201020304050607", Seqno: 525, File: babelState, Limit: new(uint16(780))},
	}
	out.Reset()
	RenderUpDown(&out, info)
	golden(t, "updown-up.txt", []byte(out.String()))
}

// a flag and a state that disagree say what a restart would do, and a daemon without a state directory says it keeps none
// so do a router id the state file does not hold and a seqno past the limit it holds, in the order of RFC 8966 section 3.2.1
func TestUpDownSaysWhatARestartWouldDo(t *testing.T) {
	const id = "7201020304050607"
	for name, test := range map[string]struct {
		info UpDownInfo
		want string
	}{
		"down without its flag": {UpDownInfo{Down: &Down{Since: wentDown}, Flag: "/var/lib/ranet3/down"}, "a restart would put this node back on the mesh"},
		"up beside a flag":      {UpDownInfo{Flag: "/var/lib/ranet3/down", Flagged: new(true)}, "a restart would start this node down"},
		"no state directory":    {UpDownInfo{}, "keeps no state directory"},
		"never moved":           {UpDownInfo{Flag: "/var/lib/ranet3/down"}, "not since the daemon started"},
		"a router id without a state directory": {
			UpDownInfo{Babel: BabelOrigin{RouterID: id, Seqno: 1}},
			id + ", which a restart does not keep, as this daemon keeps no state directory",
		},
		"a router id the file does not hold": {
			UpDownInfo{Flag: "/var/lib/ranet3/down", Babel: BabelOrigin{RouterID: id, Seqno: 1, File: babelState}},
			id + ", which a restart does not keep, as " + babelState + " does not hold it",
		},
		"a seqno past the limit": {
			UpDownInfo{Flag: "/var/lib/ranet3/down", Babel: BabelOrigin{RouterID: id, Seqno: 268, File: babelState, Limit: new(uint16(267))}},
			"268, past 267, the limit the file holds, and a restart could reuse a seqno this node has sent",
		},
		"a seqno past the limit across the wrap": {
			UpDownInfo{Flag: "/var/lib/ranet3/down", Babel: BabelOrigin{RouterID: id, Seqno: 3, File: babelState, Limit: new(uint16(65530))}},
			"3, past 65530, the limit the file holds",
		},
		"a limit ahead across the wrap": {
			UpDownInfo{Flag: "/var/lib/ranet3/down", Babel: BabelOrigin{RouterID: id, Seqno: 65530, File: babelState, Limit: new(uint16(250))}},
			"65530, and a restart starts past 250, the limit the file holds",
		},
	} {
		t.Run(name, func(t *testing.T) {
			var out strings.Builder
			RenderUpDown(&out, test.info)
			if !strings.Contains(out.String(), test.want) {
				t.Errorf("the view reads %q, want it to say %q", out.String(), test.want)
			}
		})
	}
}

func TestUpDownUnreadableStateDoesNotPredictRestart(t *testing.T) {
	for name, test := range map[string]struct {
		info UpDownInfo
		want string
	}{
		"flag": {
			UpDownInfo{Down: &Down{Since: wentDown}, Flag: "/var/lib/ranet3/down", FlagError: "permission denied",
				Babel: BabelOrigin{RouterID: "7201020304050607", File: babelState, Limit: new(uint16(523))}},
			"unknown: permission denied",
		},
		"babel state": {
			UpDownInfo{Down: &Down{Since: wentDown}, Flag: "/var/lib/ranet3/down", Flagged: new(false),
				Babel: BabelOrigin{RouterID: "7201020304050607", Seqno: 30, File: babelState, Error: "input/output error"}},
			"limit unknown: input/output error",
		},
	} {
		t.Run(name, func(t *testing.T) {
			var out strings.Builder
			RenderUpDown(&out, test.info)
			if !strings.Contains(out.String(), "restart outcome unknown") || !strings.Contains(out.String(), test.want) ||
				strings.Contains(out.String(), "a restart would") || strings.Contains(out.String(), "a restart does not keep") {
				t.Errorf("unreadable %s rendered %q", name, out.String())
			}
		})
	}
}

// upDownSource serves the updown view
type upDownSource struct{ fakeSource }

func (upDownSource) DebugUpDown() UpDownInfo { return upDownFixture() }

// the view reads whether the node is down and the flag that keeps it so, and a POST is refused
// a source that cannot go down says so by name
func TestUpDownReadsTheFlag(t *testing.T) {
	server := served(t, upDownSource{})
	if status, body := get(t, server.Client(), server.URL+PathDebugUpDown); status != http.StatusOK || !strings.Contains(body, `"/var/lib/ranet3/down"`) {
		t.Errorf("the updown view was answered %d %q", status, body)
	}
	if refused := post(t, server.URL+PathDebugUpDown, ""); refused.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("a POST to the updown view was answered %s", refused.Status)
	}
	bare := served(t, fakeSource{})
	if status, body := get(t, bare.Client(), bare.URL+PathDebugUpDown); status != http.StatusNotImplemented {
		t.Errorf("a source that cannot go down answered %d %q", status, body)
	}
}
