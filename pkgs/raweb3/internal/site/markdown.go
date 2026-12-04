// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package site

import (
	"bytes"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/yuin/goldmark/ast"
	"go.yaml.in/yaml/v3"

	"ranet3.com/pkgs/raweb3/internal/pages"
)

// sourceLink is a link as a page's markdown writes it.
type sourceLink struct {
	// at is where the destination starts in the page's body
	at int
	// dest is the destination as written, and to where the site serves it
	dest, to string
}

// newSourceLink finds the destination of n, a link or an image, in body. It
// is the one after the text of n, which can hold code that reads like a link.
func newSourceLink(body []byte, n ast.Node, dest, to string) (sourceLink, error) {
	end := n.Pos()
	ast.Walk(n, func(c ast.Node, _ bool) (ast.WalkStatus, error) {
		if t, ok := c.(*ast.Text); ok {
			end = max(end, t.Segment.Stop)
		}
		return ast.WalkContinue, nil
	})
	_, after, ok := bytes.Cut(body[end:], []byte("]"))
	after, inline := bytes.CutPrefix(after, []byte("("))
	rest, found := bytes.CutPrefix(after, []byte(dest))
	if !ok || !inline || !found || len(rest) == 0 || !strings.ContainsRune(") \n", rune(rest[0])) {
		return sourceLink{}, fmt.Errorf("link %q is not written as [text](destination), which its Markdown file needs", dest)
	}
	return sourceLink{at: len(body) - len(after), dest: dest, to: to}, nil
}

// markdownFront is the frontmatter of a page's Markdown file.
type markdownFront struct {
	Title       string `yaml:"title"`
	Description string `yaml:"description"`
	URL         string `yaml:"url"`
	Updated     string `yaml:"updated"`
	// Root is the address of the list of every docs page
	Root string `yaml:"root"`
}

// markdown is the Markdown file of a docs page: its source under its title,
// the notice and the description, with every link absolute, so a copy of it
// keeps them.
func (s *Site) markdown(p *page) ([]byte, error) {
	front, err := yaml.Marshal(markdownFront{
		Title:       p.front.Title,
		Description: p.front.Description,
		URL:         s.ui.URL + p.path,
		Updated:     p.front.Updated.Format(time.DateOnly),
		Root:        s.ui.URL + "/" + docsListFile,
	})
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s%s%s\n# %s\n\n", fence, front, fence, p.front.Title)
	if p.front.unvetted() {
		fmt.Fprintf(&b, "> %s\n\n", pages.Notice)
	}
	fmt.Fprintf(&b, "%s\n\n", p.front.Description)
	var body bytes.Buffer
	from := 0
	for _, l := range p.links {
		body.Write(p.body[from:l.at])
		body.WriteString(s.absolute(l.to))
		from = l.at + len(l.dest)
	}
	body.Write(p.body[from:])
	b.Write(bytes.TrimSpace(narrowTables(body.Bytes())))
	b.WriteByte('\n')
	return b.Bytes(), nil
}

// docsList is the list of every docs page by directory, each with the address
// of its Markdown file.
func (s *Site) docsList() []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "# %s\n", s.ui.Name)
	for _, p := range s.pages {
		if p.path == "/" {
			fmt.Fprintf(&b, "\n> %s\n", p.front.Description)
		}
	}
	for _, g := range docsGroups(s.pages) {
		fmt.Fprintf(&b, "\n## %s\n\n", g.title)
		for _, p := range g.pages {
			fmt.Fprintf(&b, "- [%s](%s): %s\n", p.front.Title, s.absolute(p.path), p.front.Description)
		}
	}
	return b.Bytes()
}

// absolute is the address of a resolved link, a docs page's that of its
// Markdown file. A fragment alone stays, as it names a heading of the file.
func (s *Site) absolute(to string) string {
	if !strings.HasPrefix(to, "/") || strings.HasPrefix(to, "//") {
		return to
	}
	file, fragment, _ := strings.Cut(to, "#")
	if slices.ContainsFunc(s.pages, func(p *page) bool { return p.layout == layoutDocs && p.path == file }) {
		file += markdownFile
	}
	if fragment != "" {
		file += "#" + fragment
	}
	return s.ui.URL + file
}

var (
	fenceLine  = regexp.MustCompile("^\\s*(`{3,}|~{3,})")
	tableSpace = regexp.MustCompile(` {2,}`)
	tableRule  = regexp.MustCompile(`-{4,}`)
)

// narrowTables drops the padding that aligns the columns of tables, which
// markdown ignores.
func narrowTables(b []byte) []byte {
	lines := bytes.Split(b, []byte("\n"))
	var open []byte
	for i, line := range lines {
		m := fenceLine.FindSubmatch(line)
		switch {
		case open == nil && m != nil:
			open = m[1]
		case open != nil:
			if m != nil && bytes.HasPrefix(m[1], open) {
				open = nil
			}
		case bytes.HasPrefix(line, []byte("|")):
			line = tableSpace.ReplaceAll(line, []byte(" "))
			if len(bytes.Trim(line, "|-: ")) == 0 {
				line = tableRule.ReplaceAll(line, []byte("---"))
			}
			lines[i] = line
		}
	}
	return bytes.Join(lines, []byte("\n"))
}

// docsGroup is the docs pages of one directory.
type docsGroup struct {
	title string
	pages []*page
}

// docsGroups are the docs pages by directory, in the order loadPages sorts
// them, by directory and so the top level first.
func docsGroups(ps []*page) []docsGroup {
	var out []docsGroup
	dir := ""
	for _, p := range ps {
		if p.layout != layoutDocs {
			continue
		}
		if d := path.Dir(p.src); d != dir {
			dir = d
			out = append(out, docsGroup{title: groupTitle(d)})
		}
		g := &out[len(out)-1]
		g.pages = append(g.pages, p)
	}
	return out
}
