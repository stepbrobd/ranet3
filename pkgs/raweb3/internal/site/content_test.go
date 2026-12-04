// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package site

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/alecthomas/chroma/v2"

	"ranet3.com/pkgs/raweb3/ui"
)

func TestPagePathServesEveryPageAsADirectory(t *testing.T) {
	for src, want := range map[string]string{
		"index.md":              "/",
		"about.md":              "/about/",
		"about/index.md":        "/about/",
		"docs/index.md":         "/docs/",
		"docs/design/limits.md": "/docs/design/limits/",
	} {
		if got := pagePath(src); got != want {
			t.Errorf("pagePath(%q) = %q, want %q", src, got, want)
		}
	}
}

func TestUnvettedUntilVettedOnOrAfterTheLastUpdate(t *testing.T) {
	day := func(d int) time.Time { return time.Date(2026, 10, d, 0, 0, 0, 0, time.UTC) }
	for _, tc := range []struct {
		vetted time.Time
		want   bool
	}{
		{time.Time{}, true},
		{day(1), true},
		{day(2), false},
		{day(3), false},
	} {
		f := frontmatter{Updated: day(2), Vetted: tc.vetted}
		if got := f.unvetted(); got != tc.want {
			t.Errorf("unvetted with vetted %v and updated %v = %v, want %v", tc.vetted, f.Updated, got, tc.want)
		}
	}
}

// front is a frontmatter with every field a docs page needs.
const front = "---\ntitle: T\ndescription: D\ncreated: 2026-10-01\nupdated: 2026-10-02\norder: 10\n---\n"

const landing = "---\ntitle: T\ndescription: D\ncreated: 2026-10-01\nupdated: 2026-10-02\nlayout: bare\n---\n"

const buildConfig = "title: Test\nurl: https://example.invalid\nmetas:\n  go-import: example.invalid git https://example.invalid/repo\n  go-source: a b c d\nanalytics:\n  src: https://example.invalid/stats\n  domain: example.invalid\ncta:\n  title: Contact\n  href: /\nfooter:\n  title: Test\n"

func writePages(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		file := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestLoadPagesPointsLinksAtServedPaths(t *testing.T) {
	dir := writePages(t, map[string]string{
		"index.md":          landing,
		"docs/index.md":     front + "[a](design/x.md#heading-one) [b](#local) [c](https://example.com/x.md) ![d](design/d.png)\n\n## Local\n",
		"docs/design/d.png": "",
		"docs/design/x.md":  front + "## Heading one\n\n[back](../index.md)\n",
	})
	ps, err := loadPages(os.DirFS(dir))
	if err != nil {
		t.Fatal(err)
	}
	html := map[string]string{}
	for _, p := range ps {
		html[p.src] = p.html
	}
	for src, want := range map[string][]string{
		"docs/index.md":    {`href="/docs/design/x/#heading-one"`, `href="#local"`, `href="https://example.com/x.md"`, `src="/docs/design/d.png"`},
		"docs/design/x.md": {`href="/docs/"`},
	} {
		for _, w := range want {
			if !strings.Contains(html[src], w) {
				t.Errorf("%s renders without %s:\n%s", src, w, html[src])
			}
		}
	}
}

func TestLoadPagesHighlightsCodeBlocks(t *testing.T) {
	dir := writePages(t, map[string]string{
		"index.md": landing + "```sh\n# a comment\ncd \"$HOME\" && go vet ./...\nsudo nix run . -- --config x.toml \\\n  --dry\n```\n\n" +
			"```nix\n{\n  networking.ranet3.enable = true;\n  imports = [ inputs.x ];\n}\n```\n\n" +
			"```\n<plain> & \"text\"\n```\n",
	})
	ps, err := loadPages(os.DirFS(dir))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`<code class="language-sh"><span class="c"># a comment</span>`,
		`<span class="nf">cd</span>`,
		`<span class="k">&amp;&amp;</span> <span class="nf">go</span> vet ./...` + "\n",
		`<span class="nf">sudo</span> <span class="nf">nix</span> run . <span class="k">--</span> <span class="k">--config</span> x.toml <span class="se">`,
		"<span class=\"se\">\\\n</span>  <span class=\"k\">--dry</span>\n</code></pre>",
		`<span class="na">networking</span><span class="k">.</span><span class="na">ranet3</span><span class="k">.</span><span class="na">enable</span> <span class="k">=</span> <span class="k">true;</span>`,
		`<span class="na">imports</span> <span class="k">=</span> <span class="p">[</span> inputs<span class="k">.</span>x <span class="p">]</span>`,
		"<code>&lt;plain&gt; &amp; &quot;text&quot;\n</code></pre>",
	} {
		if !strings.Contains(ps[0].html, want) {
			t.Errorf("renders without %s:\n%s", want, ps[0].html)
		}
	}
}

func TestCodeBlocksEscapeHTML(t *testing.T) {
	dir := writePages(t, map[string]string{
		"index.md": landing + "```\n<script>alert(1)</script>\n```\n\n" +
			"```html\n<script>alert(2)</script>\n```\n\n" +
			"<strong>authored markup</strong>\n",
	})
	ps, err := loadPages(os.DirFS(dir))
	if err != nil {
		t.Fatal(err)
	}
	html := ps[0].html
	if !strings.Contains(html, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Errorf("unlabeled code is not escaped:\n%s", html)
	}
	if !strings.Contains(html, `<code class="language-html">`) ||
		!strings.Contains(html, `<span class="p">&lt;</span>`) ||
		strings.Contains(html, "<script") {
		t.Errorf("labeled code contains executable markup:\n%s", html)
	}
	if !strings.Contains(html, "<strong>authored markup</strong>") {
		t.Errorf("authored HTML is not rendered:\n%s", html)
	}
}

func TestLoadPagesPlacesComponentsNamedByEmptyElements(t *testing.T) {
	dir := writePages(t, map[string]string{
		"index.md": landing + "<div class=\"text-[13px]\">\n<ui-ascii-mark></ui-ascii-mark>\n</div>\n",
	})
	ps, err := loadPages(os.DirFS(dir))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ps[0].html, `<div class="text-[13px]">`+"\n"+`<pre class="m-0`) || !strings.Contains(ps[0].html, "..::----::..") {
		t.Errorf("renders without the ascii mark in place:\n%s", ps[0].html)
	}
	if strings.Contains(ps[0].html, "<ui-") {
		t.Errorf("renders the component's element:\n%s", ps[0].html)
	}
}

func TestTokenClassFollowsNordsSyntaxGuide(t *testing.T) {
	for _, tc := range []struct {
		kind  chroma.TokenType
		value string
		want  string
	}{
		{chroma.Text, "go", ""},
		{chroma.Text, " \n", ""},
		{chroma.Error, "\n", ""},
		{chroma.Punctuation, "{", "p"},
		{chroma.Punctuation, ",", "k"},
		{chroma.KeywordDeclaration, "let", "k"},
		{chroma.KeywordType, "int", "kt"},
		{chroma.NameBuiltin, "cd", "nf"},
		{chroma.NameBuiltinPseudo, "self", "k"},
		{chroma.CommentSingle, "# x", "c"},
		{chroma.CommentPreproc, "#include", "cp"},
		{chroma.GenericPrompt, "$", "c"},
		{chroma.GenericOutput, "Node example/laptop", ""},
		{chroma.LiteralStringDouble, `"x"`, "s"},
		{chroma.LiteralStringEscape, `\n`, "se"},
		{chroma.LiteralNumberInteger, "1", "m"},
		{chroma.NameVariable, "$HOME", ""},
		{chroma.NameConstant, "true", "k"},
		{chroma.NameOther, "port", "na"},
		{chroma.NameTag, `"nodes"`, "na"},
		{chroma.Error, "?", "err"},
	} {
		if got := tokenClass(chroma.Token{Type: tc.kind, Value: tc.value}); got != tc.want {
			t.Errorf("tokenClass(%v %q) = %q, want %q", tc.kind, tc.value, got, tc.want)
		}
	}
}

func TestLoadPagesRefusesBrokenSources(t *testing.T) {
	for name, tc := range map[string]struct {
		files map[string]string
		want  string
	}{
		"link to a missing page": {
			map[string]string{"index.md": landing, "docs/a.md": front + "[x](b.md)\n"},
			`link "b.md" names no page`,
		},
		"link to a missing heading": {
			map[string]string{"index.md": landing, "docs/a.md": front + "[x](b.md#nope)\n", "docs/b.md": front + "## Yes\n"},
			"names no heading of docs/b.md",
		},
		"relative link to a file outside the pages": {
			map[string]string{"index.md": landing, "docs/a.md": front + "[x](../../license.txt)\n"},
			`link "../../license.txt" names no file beside the pages`,
		},
		"page and directory index on one path": {
			map[string]string{"index.md": landing, "about.md": front, "about/index.md": front},
			"both serve /about/",
		},
		"docs page without an order": {
			map[string]string{"index.md": landing, "docs/a.md": strings.Replace(front, "order: 10\n", "", 1)},
			"order missing",
		},
		"unknown frontmatter field": {
			map[string]string{"index.md": landing, "a.md": strings.Replace(front, "order", "weight", 1)},
			"field weight not found",
		},
		"code block in a language chroma has no lexer for": {
			map[string]string{"index.md": landing, "docs/a.md": front + "```tmol\nx = 1\n```\n"},
			`code block language "tmol" has no lexer`,
		},
		"element that names no component": {
			map[string]string{"index.md": landing + "<ui-nope></ui-nope>\n"},
			"<ui-nope></ui-nope> names no component",
		},
		"component element with content": {
			map[string]string{"index.md": landing + "<ui-ascii-mark>x</ui-ascii-mark>\n"},
			"a component takes none",
		},
		"news post without authors": {
			map[string]string{"index.md": landing, "news/index.md": front, "news/a.md": front},
			"authors missing",
		},
		"layout named under news": {
			map[string]string{"index.md": landing, "news/a.md": landing},
			"layout bare under news/",
		},
		"no front page": {
			map[string]string{"a.md": front},
			"no index.md for the front page",
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := loadPages(os.DirFS(writePages(t, tc.files)))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("loadPages error %v, want one containing %q", err, tc.want)
			}
		})
	}
}

func TestLoadPagesRefusesSymlinkedMarkdownEntry(t *testing.T) {
	for _, target := range []string{"a.md", "missing.md"} {
		t.Run(target, func(t *testing.T) {
			dir := writePages(t, map[string]string{
				"index.md":  landing,
				"docs/a.md": front,
			})
			if err := os.Symlink(target, filepath.Join(dir, "docs/b.md")); err != nil {
				t.Fatal(err)
			}
			_, err := loadPages(os.DirFS(dir))
			if err == nil || !strings.Contains(err.Error(), "docs/b.md: symlinked Markdown page") {
				t.Fatalf("loadPages error %v, want the symlinked source path", err)
			}
		})
	}
}

func siteRoot(t *testing.T) string {
	t.Helper()
	return writePages(t, map[string]string{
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
	})
}

func TestLoadRefusesSymlinkedPagesDirectory(t *testing.T) {
	root := siteRoot(t)
	outside := writePages(t, map[string]string{"index.md": landing})
	if err := os.Symlink(outside, filepath.Join(root, pagesDir)); err != nil {
		t.Fatal(err)
	}
	s, err := Load(root)
	if s != nil {
		s.Close()
	}
	if err == nil || !strings.Contains(err.Error(), filepath.Join(root, pagesDir)) {
		t.Fatalf("Load error %v, want pages directory symlink refusal naming its path", err)
	}
}

func TestLoadRefusesSymlinkedPagesDirectoryInsideRoot(t *testing.T) {
	root := siteRoot(t)
	target := filepath.Join(root, "content")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "index.md"), []byte(landing), 0o644); err != nil {
		t.Fatal(err)
	}
	pages := filepath.Join(root, pagesDir)
	if err := os.Symlink(target, pages); err != nil {
		t.Fatal(err)
	}
	s, err := Load(root)
	if s != nil {
		s.Close()
		t.Fatal("Load accepted a symlinked pages directory inside the root")
	}
	if err == nil || !strings.Contains(err.Error(), pages) {
		t.Fatalf("Load error %v, want pages directory symlink refusal naming %s", err, pages)
	}
}

func TestRenderListsEveryPageInTheSitemapThatRobotsNames(t *testing.T) {
	ps, err := loadPages(os.DirFS(writePages(t, map[string]string{
		"index.md":      landing,
		"docs/index.md": front,
	})))
	if err != nil {
		t.Fatal(err)
	}
	s := &Site{pages: ps, static: fstest.MapFS{"favicon.svg": {Data: []byte("<svg/>")}, "docs.js": {}}, files: fstest.MapFS{}, ui: ui.Site{URL: "https://example.com"}}
	files, err := s.Render(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"<url>\n    <loc>https://example.com/</loc>\n    <lastmod>2026-10-02</lastmod>\n  </url>",
		"<loc>https://example.com/docs/</loc>",
	} {
		if !strings.Contains(string(files[sitemapFile]), want) {
			t.Errorf("sitemap lacks %s:\n%s", want, files[sitemapFile])
		}
	}
	if strings.Contains(string(files[sitemapFile]), notFoundFile) {
		t.Errorf("sitemap lists the 404 page:\n%s", files[sitemapFile])
	}
	if want := "Sitemap: https://example.com/sitemap.xml\n"; !strings.Contains(string(files[robotsFile]), want) {
		t.Errorf("robots.txt lacks %s:\n%s", want, files[robotsFile])
	}
	for file := range files {
		if _, err := mediaType(file); err != nil {
			t.Error(err)
		}
	}
}

func TestRenderRefusesLinksThatLeadNowhere(t *testing.T) {
	ps, err := loadPages(os.DirFS(writePages(t, map[string]string{
		"index.md":      landing + "<a href=\"/nope/\">x</a> <a href=\"/docs/#nope\">x</a> <a href=\"docs/\">x</a> <a href=\"/docs/#a\">x</a> <a href=\"/favicon.svg\">x</a> <a href=\"/style.css\">x</a> <a href=\"//example.com/\">x</a>\n",
		"docs/index.md": front + "## A\n",
	})))
	if err != nil {
		t.Fatal(err)
	}
	s := &Site{pages: ps, static: fstest.MapFS{"favicon.svg": {Data: []byte("<svg/>")}, "docs.js": {}}, files: fstest.MapFS{}}
	_, err = s.Render(context.Background())
	for _, want := range []string{
		`index.html: link "/nope/" leads to nothing`,
		`index.html: link "/docs/#nope" names no element`,
		`index.html: link "docs/" is relative`,
	} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Render error %v, want one containing %s", err, want)
		}
	}
	for _, ok := range []string{"/docs/#a", "/favicon.svg", "/style.css", "//example.com/"} {
		if err != nil && strings.Contains(err.Error(), `"`+ok+`"`) {
			t.Errorf("Render refuses %s, which the site serves or which leaves it: %v", ok, err)
		}
	}
}

func TestBuildNeverPublishesPartialSite(t *testing.T) {
	root := writePages(t, map[string]string{
		"site.yaml":                   buildConfig,
		"pages/index.md":              landing,
		"pages/docs/index.md":         front + "## Local\n",
		"static/favicon.svg":          "<svg/>",
		"static/docs.js":              "",
		"static/index.html/child.txt": "conflicts with the rendered index.html",
	})
	out := filepath.Join(t.TempDir(), "published")
	tool, err := exec.LookPath("echo")
	if err != nil {
		t.Fatal(err)
	}
	err = Build(context.Background(), root, out, Tools{Tailwind: tool, Resvg: tool, Font: "test-font"})
	if err == nil {
		t.Fatal("Build succeeded with a file below index.html")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Errorf("failed build published %s: %v", out, err)
	}
	entries, err := os.ReadDir(filepath.Dir(out))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("failed build left output or temporary directories: %v", entries)
	}
}

func TestBuildPublishesCompleteSiteAndRefusesExistingOutput(t *testing.T) {
	root := writePages(t, map[string]string{
		"site.yaml":           buildConfig,
		"pages/index.md":      landing,
		"pages/docs/index.md": front + "## Local\n",
		"static/docs.js":      "",
		"static/favicon.svg":  "<svg/>",
		"static/.keep":        "",
	})
	tool, err := exec.LookPath("echo")
	if err != nil {
		t.Fatal(err)
	}
	tools := Tools{Tailwind: tool, Resvg: tool, Font: "test-font"}
	parent := t.TempDir()
	out := filepath.Join(parent, "published")
	if err := Build(context.Background(), root, out, tools); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(out, indexFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(out, "docs.js")); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != dirMode {
		t.Errorf("published directory mode = %04o, want %04o", got, dirMode)
	}
	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "published" {
		t.Errorf("successful build left temporary directories: %v", entries)
	}
	existing := filepath.Join(parent, "existing")
	if err := os.Mkdir(existing, dirMode); err != nil {
		t.Fatal(err)
	}
	if err := Build(context.Background(), root, existing, tools); !errors.Is(err, os.ErrExist) {
		t.Errorf("Build to existing empty directory: %v, want existence error", err)
	}
	entries, err = os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || entries[0].Name() != "existing" || entries[1].Name() != "published" {
		t.Errorf("refused build changed output directories: %v", entries)
	}
	if entries, err := os.ReadDir(existing); err != nil || len(entries) != 0 {
		t.Errorf("refused build changed existing empty directory: %v, %v", entries, err)
	}
}

func TestRenderRefusesAlternateHTMLLinkAttributes(t *testing.T) {
	for _, tc := range []struct {
		name string
		html string
		link string
	}{
		{"uppercase and single quoted", "<A HREF = '/missing-upper/'>x</A>\n", "/missing-upper/"},
		{"unquoted and mixed case", "<img Src=/missing-image.png>\n", "/missing-image.png"},
		{"whitespace before value", "<a\nhref= '/missing-space/'>x</a>\n", "/missing-space/"},
		{"embedded svg", "<svg><a href='/missing-svg/'><text>x</text></a></svg>\n", "/missing-svg/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ps, err := loadPages(os.DirFS(writePages(t, map[string]string{
				"index.md": landing + tc.html,
			})))
			if err != nil {
				t.Fatal(err)
			}
			s := &Site{pages: ps, static: fstest.MapFS{}, files: fstest.MapFS{}}
			_, err = s.Render(context.Background())
			if err == nil || !strings.Contains(err.Error(), `link "`+tc.link+`" leads to nothing`) {
				t.Errorf("Render error %v, want invalid link %q", err, tc.link)
			}
		})
	}
}

func TestRenderAcceptsAlternateHTMLLocalLinks(t *testing.T) {
	ps, err := loadPages(os.DirFS(writePages(t, map[string]string{
		"index.md":      landing + "## Local\n\n<a HREF='#local'>one</a>\n<a href=#local>two</a>\n<a hReF = \"#local\">three</a>\n",
		"docs/index.md": front + "## Local\n",
	})))
	if err != nil {
		t.Fatal(err)
	}
	s := &Site{pages: ps, static: fstest.MapFS{"favicon.svg": {Data: []byte("<svg/>")}, "docs.js": {}}, files: fstest.MapFS{}}
	if _, err := s.Render(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestRenderIgnoresLinkShapedProse(t *testing.T) {
	ps, err := loadPages(os.DirFS(writePages(t, map[string]string{
		"index.md":      landing + "The words href=/missing are not a link.\n\n<aside title='href=/missing'>visible</aside>\n\n<!-- <a href=/missing> -->\n\n<script>const text = 'href=/missing';</script>\n",
		"docs/index.md": front + "## Local\n",
	})))
	if err != nil {
		t.Fatal(err)
	}
	s := &Site{pages: ps, static: fstest.MapFS{"favicon.svg": {Data: []byte("<svg/>")}, "docs.js": {}}, files: fstest.MapFS{}}
	if _, err := s.Render(context.Background()); err != nil {
		t.Fatal(err)
	}
}
