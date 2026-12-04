// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package site

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func symlinkSite(t *testing.T, page bool) string {
	t.Helper()
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.md")
	body := "private bytes"
	if page {
		body = landing + body
	}
	if err := os.WriteFile(outside, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"pages", "static"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		"site.yaml": `title: Example
url: https://example.com
metas:
  go-import: example.com git https://example.com/repo
  go-source: example.com https://example.com/repo https://example.com/tree https://example.com/blob
analytics:
  src: https://example.com/analytics
  domain: example.com
cta:
  title: Home
  href: /
footer:
  title: Example
`,
		"pages/docs/index.md": front,
		"static/favicon.svg":  "<svg/>",
		"static/docs.js":      "",
	}
	if !page {
		files["pages/index.md"] = landing
	}
	for file, body := range files {
		p := filepath.Join(root, file)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(root, "static", "probe.txt")
	if page {
		link = filepath.Join(root, "pages", "index.md")
	}
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestStaticSymlinkCannotEscapeSite(t *testing.T) {
	root := symlinkSite(t, false)
	t.Run("serve", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/probe.txt", nil)
		w := httptest.NewRecorder()
		Handler(root, Tools{}).ServeHTTP(w, r)
		if w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "private bytes") {
			t.Errorf("outside file served with status %d: %s", w.Code, w.Body.String())
		}
	})
	t.Run("build", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "out")
		err := Build(context.Background(), root, out, Tools{Tailwind: "true", Resvg: "true", Font: "unused"})
		if err == nil || !strings.Contains(err.Error(), "probe.txt") {
			t.Errorf("Build error %v, want outside symlink refusal", err)
		}
		if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
			t.Errorf("build created output after symlink refusal: %v", statErr)
		}
	})
}

func TestPageSymlinkCannotEscapeSite(t *testing.T) {
	root := symlinkSite(t, true)
	t.Run("serve", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		w := httptest.NewRecorder()
		Handler(root, Tools{}).ServeHTTP(w, r)
		if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "private bytes") {
			t.Errorf("outside page served with status %d, contains outside content: %t", w.Code, strings.Contains(w.Body.String(), "private bytes"))
		}
	})
	t.Run("build", func(t *testing.T) {
		out := filepath.Join(t.TempDir(), "out")
		err := Build(context.Background(), root, out, Tools{Tailwind: "true", Resvg: "true", Font: "unused"})
		if err == nil || !strings.Contains(err.Error(), "index.md") {
			t.Errorf("Build error %v, want outside page refusal", err)
		}
		if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
			t.Errorf("build created output after page refusal: %v", statErr)
		}
	})
}
