// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"io"
	"net"
	"net/http"
	"testing"
)

func TestDebugSocketJSONKeepsPlainTextRaw(t *testing.T) {
	const want = "fixture response\n"

	socket := socketPath(t)
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, want)
	})}
	go server.Serve(listener)
	t.Cleanup(func() { server.Close() })

	stdout, _, err := executeApart(t, nil, "debug", "--json", "socket", "GET", "/fixture", "--control", socket)
	if err != nil {
		t.Fatalf("debug socket failed: %v", err)
	}
	if stdout != want {
		t.Errorf("debug socket printed %q, want raw fixture %q", stdout, want)
	}
}
