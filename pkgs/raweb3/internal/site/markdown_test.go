// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package site

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"ranet3.com/pkgs/raweb3/ui"
)

// renderPages renders the site of the pages in files.
func renderPages(t *testing.T, files map[string]string) map[string][]byte {
	t.Helper()
	ps, err := loadPages(os.DirFS(writePages(t, files)))
	if err != nil {
		t.Fatal(err)
	}
	static := fstest.MapFS{"favicon.svg": {Data: []byte("<svg/>")}, "docs.js": {}}
	s := &Site{pages: ps, static: static, files: fstest.MapFS{"docs/d.png": {}}, ui: ui.Site{Name: "Site", URL: "https://example.com"}}
	out, err := s.Render(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRenderWritesTheMarkdownOfADocsPageBesideIt(t *testing.T) {
	vetted := strings.Replace(front, "order", "vetted: 2026-10-02\norder", 1)
	out := renderPages(t, map[string]string{
		"index.md":      landing,
		"docs/index.md": front + "Hi.\n",
		"docs/d.png":    "",
		"docs/design/x.md": vetted + `
## A

[a](#a) [b](../index.md) [c](y.md#b) [d](/) [e](https://example.org/y.md) ![f](../d.png)
` + "`[c](y.md#b)` [`[c](y.md#b)`](y.md)" + `

[g][1] [h](<https://example.org/h>)

[1]: https://example.org/g

| one     | two   |
| ------- | ----: |
| [c](y.md)    | 2     |

` + "```text\n| one     | ------- |\n```\n",
		"docs/design/y.md": front + "## B\n",
	})
	want := `---
title: T
description: D
url: https://example.com/docs/design/x/
updated: "2026-10-02"
root: https://example.com/` + docsListFile + `
---

# T

D

## A

[a](#a) [b](https://example.com/docs/index.md) [c](https://example.com/docs/design/y/index.md#b) [d](https://example.com/) [e](https://example.org/y.md) ![f](https://example.com/docs/d.png)
` + "`[c](y.md#b)` [`[c](y.md#b)`](https://example.com/docs/design/y/index.md)" + `

[g][1] [h](<https://example.org/h>)

[1]: https://example.org/g

| one | two |
| --- | ---: |
| [c](https://example.com/docs/design/y/index.md) | 2 |

` + "```text\n| one     | ------- |\n```\n"
	if got := string(out["docs/design/x/index.md"]); got != want {
		t.Errorf("docs/design/x/index.md is\n%s\nwant\n%s", got, want)
	}
	if got := string(out["docs/design/y/index.md"]); !strings.Contains(got, "# T\n\n> This page may contain unreviewed machine generated text. Use with care.\n\nD\n") {
		t.Errorf("docs/design/y/index.md of a page that is not vetted carries no notice:\n%s", got)
	}
	if _, ok := out["index.md"]; ok {
		t.Error("the front page, which is no docs page, has a Markdown file")
	}
}

func TestRenderListsEveryDocsPageAtTheRoot(t *testing.T) {
	out := renderPages(t, map[string]string{
		"index.md":                  strings.Replace(landing, "description: D", "description: A mesh.", 1),
		"docs/index.md":             front + "Hi.\n",
		"docs/a.md":                 strings.Replace(strings.Replace(front, "order: 10", "order: 20", 1), "title: T", "title: A", 1),
		"docs/getting-started/b.md": strings.Replace(front, "title: T", "title: B", 1),
	})
	want := `# Site

> A mesh.

## Documentation

- [T](https://example.com/docs/index.md): D
- [A](https://example.com/docs/a/index.md): D

## Getting started

- [B](https://example.com/docs/getting-started/b/index.md): D
`
	if got := string(out[docsListFile]); got != want {
		t.Errorf("%s is\n%s\nwant\n%s", docsListFile, got, want)
	}
	if got := string(out["docs/index.md"]); !strings.HasSuffix(got, "\n\nD\n\nHi.\n") {
		t.Errorf("docs/index.md holds more than its page:\n%s", got)
	}
}

func TestLoadPagesRefusesALinkItCannotRewrite(t *testing.T) {
	_, err := loadPages(os.DirFS(writePages(t, map[string]string{
		"index.md":  landing,
		"docs/a.md": front + "[x][1]\n\n[1]: b.md\n",
		"docs/b.md": front + "[x](<a.md>)\n",
	})))
	for _, want := range []string{`docs/a.md: link "b.md" is not written as [text](destination)`, `docs/b.md: link "a.md" is not written as`} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("loadPages error %v, want one containing %s", err, want)
		}
	}
}

func TestLoadPagesRefusesReferenceBeforeInlineToSameDestination(t *testing.T) {
	_, err := loadPages(os.DirFS(writePages(t, map[string]string{
		"index.md":  landing,
		"docs/a.md": front + "[first][target]\n\n[second](b.md)\n\n[target]: b.md\n",
		"docs/b.md": front,
	})))
	if err == nil || !strings.Contains(err.Error(), `docs/a.md: link "b.md" is not written as [text](destination)`) {
		t.Fatalf("loadPages error %v, want the reference link's source and refusal", err)
	}
}

func TestRenderRepeatsInlineLinksToSameDestination(t *testing.T) {
	out := renderPages(t, map[string]string{
		"index.md":      landing,
		"docs/index.md": front,
		"docs/a.md":     front + "[first](b.md) and [second](b.md)\n",
		"docs/b.md":     front,
	})
	if got := string(out["docs/a/index.html"]); !strings.Contains(got, `href="/docs/b/">first</a> and <a href="/docs/b/">second</a>`) {
		t.Errorf("repeated inline links in HTML: %s", got)
	}
	if got := string(out["docs/a/index.md"]); !strings.Contains(got, "[first](https://example.com/docs/b/index.md) and [second](https://example.com/docs/b/index.md)") {
		t.Errorf("repeated inline links in Markdown: %s", got)
	}
}

func TestRenderIndexesDocsPagesByHeading(t *testing.T) {
	out := renderPages(t, map[string]string{
		"index.md":      landing + "## Not docs\n",
		"docs/index.md": front + "Intro `a<b`.\n\n## The `cap.x` block\n\nText &amp; a [link](#deep).\n\n```sh\ncd \"$HOME\"\n```\n\n#### Deep\n\n| k | v |\n| - | - |\n| 1 | 2 |\n",
	})
	var got []searchEntry
	if err := json.Unmarshal(out[searchFile], &got); err != nil {
		t.Fatal(err)
	}
	want := []searchEntry{
		{Page: "T", Path: "/docs/", Text: "D Intro a<b."},
		{Page: "T", Heading: "The cap.x block", Path: "/docs/#the-capx-block", Text: `Text & a link. cd "$HOME"`},
		{Page: "T", Heading: "Deep", Path: "/docs/#deep", Text: "k v 1 2"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("%s is\n%+v\nwant\n%+v", searchFile, got, want)
	}
}
