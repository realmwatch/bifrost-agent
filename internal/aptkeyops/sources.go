package aptkeyops

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// uriPrefix matches apt source URIs against a repository prefix: the same
// host (case-insensitive), http or https, and a path equal to the prefix's
// or below it on a segment boundary.
type uriPrefix struct {
	host string
	path string
}

func parseURIPrefix(s string) (uriPrefix, error) {
	u, err := url.Parse(s)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return uriPrefix{}, fmt.Errorf("repo_uri_prefix %q isn't an https URL", s)
	}
	return uriPrefix{host: strings.ToLower(u.Host), path: strings.TrimRight(u.Path, "/")}, nil
}

func (p uriPrefix) matches(uri string) bool {
	u, err := url.Parse(uri)
	if err != nil {
		return false
	}
	if s := strings.ToLower(u.Scheme); s != "http" && s != "https" {
		return false
	}
	if strings.ToLower(u.Host) != p.host {
		return false
	}
	path := strings.TrimRight(u.Path, "/")
	return path == p.path || strings.HasPrefix(path, p.path+"/")
}

// sourceEdit is the result of rewriting one sources file.
type sourceEdit struct {
	content    string
	matched    int
	duplicates int
	// signedBy lists the keyring paths the matching entries named before.
	signedBy []string
	// otherSignedBy lists the keyring paths the other entries name.
	otherSignedBy []string
	// inlineKeys are the inline Signed-By key blocks of entries left alone.
	inlineKeys []string
}

func (s sourceEdit) changed(before string) bool { return s.content != before }

// rewriteSources points every enabled entry of a sources file whose URI
// matches prefix at keyring, by its signed-by option (one-line format) or
// Signed-By field (deb822), and drops matching entries that then
// duplicate an earlier one.
func rewriteSources(name, content string, prefix uriPrefix, keyring string) (sourceEdit, error) {
	if strings.HasSuffix(name, ".sources") {
		return rewriteDeb822(content, prefix, keyring)
	}
	return rewriteOneLine(content, prefix, keyring), nil
}

// oneLine is a parsed "deb [options] uri suite components" line.
type oneLine struct {
	typ     string
	options []string
	uri     string
	rest    []string
	comment string
}

func parseOneLine(line string) (oneLine, bool) {
	body, comment, _ := strings.Cut(line, "#")
	body = strings.TrimSpace(body)
	if body == "" {
		return oneLine{}, false
	}
	typ, rest, _ := strings.Cut(body, " ")
	if t, r, ok := strings.Cut(body, "\t"); ok && len(t) < len(typ) {
		typ, rest = t, r
	}
	if typ != "deb" && typ != "deb-src" {
		return oneLine{}, false
	}
	l := oneLine{typ: typ}
	rest = strings.TrimSpace(rest)
	if strings.HasPrefix(rest, "[") {
		end := strings.Index(rest, "]")
		if end < 0 {
			return oneLine{}, false
		}
		l.options = strings.Fields(rest[1:end])
		rest = rest[end+1:]
	}
	f := strings.Fields(rest)
	if len(f) < 2 {
		return oneLine{}, false
	}
	l.uri, l.rest = f[0], f[1:]
	if strings.Contains(line, "#") {
		l.comment = "#" + comment
	}
	return l, true
}

func (l oneLine) String() string {
	parts := []string{l.typ}
	if len(l.options) > 0 {
		parts = append(parts, "["+strings.Join(l.options, " ")+"]")
	}
	parts = append(parts, l.uri)
	parts = append(parts, l.rest...)
	s := strings.Join(parts, " ")
	if l.comment != "" {
		s += " " + l.comment
	}
	return s
}

// signedBy returns the values of the line's signed-by options.
func (l oneLine) signedBy() []string {
	var out []string
	for _, o := range l.options {
		k, v, ok := strings.Cut(o, "=")
		k = strings.TrimRight(k, "+-")
		if ok && strings.EqualFold(k, "signed-by") {
			out = append(out, strings.Split(v, ",")...)
		}
	}
	return out
}

// withSignedBy replaces the line's signed-by options with one naming
// keyring, keeping every other option in order.
func (l oneLine) withSignedBy(keyring string) oneLine {
	out := l
	out.options = nil
	set := false
	for _, o := range l.options {
		k, _, ok := strings.Cut(o, "=")
		if ok && strings.EqualFold(strings.TrimRight(k, "+-"), "signed-by") {
			if !set {
				out.options = append(out.options, "signed-by="+keyring)
				set = true
			}
			continue
		}
		out.options = append(out.options, o)
	}
	if !set {
		out.options = append(out.options, "signed-by="+keyring)
	}
	return out
}

func rewriteOneLine(content string, prefix uriPrefix, keyring string) sourceEdit {
	var ed sourceEdit
	lines := strings.Split(content, "\n")
	out := make([]string, 0, len(lines))
	seen := map[string]bool{}
	for _, line := range lines {
		l, ok := parseOneLine(line)
		if !ok {
			out = append(out, line)
			continue
		}
		if !prefix.matches(l.uri) {
			ed.otherSignedBy = append(ed.otherSignedBy, l.signedBy()...)
			out = append(out, line)
			continue
		}
		ed.matched++
		ed.signedBy = append(ed.signedBy, l.signedBy()...)
		nl := l.withSignedBy(keyring)
		key := nl.String()
		if nl.comment != "" {
			key = strings.TrimSpace(strings.TrimSuffix(key, nl.comment))
		}
		if seen[key] {
			ed.duplicates++
			continue
		}
		seen[key] = true
		sameAsBefore := len(l.signedBy()) == 1 && l.signedBy()[0] == keyring && len(nl.options) == len(l.options)
		if sameAsBefore {
			out = append(out, line)
		} else {
			out = append(out, nl.String())
		}
	}
	ed.content = strings.Join(out, "\n")
	return ed
}

// paragraph is a run of non-blank lines in a deb822 file, or a run of
// blank lines between them.
type paragraph struct {
	lines []string
	blank bool
}

func splitParagraphs(content string) []paragraph {
	var out []paragraph
	for _, line := range strings.Split(content, "\n") {
		blank := strings.TrimSpace(line) == ""
		if n := len(out); n > 0 && out[n-1].blank == blank {
			out[n-1].lines = append(out[n-1].lines, line)
			continue
		}
		out = append(out, paragraph{lines: []string{line}, blank: blank})
	}
	return out
}

// field is one deb822 field: its name and value lines, from line start to
// end (exclusive) of the paragraph.
type field struct {
	name       string
	value      string
	start, end int
	multiline  bool
}

func (p paragraph) fields() []field {
	var out []field
	for i, line := range p.lines {
		switch {
		case strings.HasPrefix(line, "#"):
			continue
		case strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t"):
			if n := len(out); n > 0 && out[n-1].end == i {
				out[n-1].end = i + 1
				out[n-1].multiline = true
				out[n-1].value += "\n" + line
			}
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		out = append(out, field{name: strings.TrimSpace(k), value: strings.TrimSpace(v), start: i, end: i + 1})
	}
	return out
}

func (p paragraph) field(name string) (field, bool) {
	for _, f := range p.fields() {
		if strings.EqualFold(f.name, name) {
			return f, true
		}
	}
	return field{}, false
}

// inlineKey reports whether a Signed-By value is an inline key block
// rather than paths or fingerprints.
func inlineKey(f field) bool {
	return f.multiline || strings.Contains(f.value, "BEGIN PGP")
}

// deb822Key is an inline Signed-By key with deb822's " ." blank lines
// turned back into armor.
func deb822Key(value string) string {
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(value), "\n") {
		l = strings.TrimSpace(l)
		if l == "." {
			l = ""
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n") + "\n"
}

func rewriteDeb822(content string, prefix uriPrefix, keyring string) (sourceEdit, error) {
	var ed sourceEdit
	paras := splitParagraphs(content)
	var out []paragraph
	seen := map[string]bool{}
	for _, p := range paras {
		if p.blank {
			out = append(out, p)
			continue
		}
		uris, _ := p.field("URIs")
		types, _ := p.field("Types")
		enabled, _ := p.field("Enabled")
		sb, hasSB := p.field("Signed-By")
		isDeb := false
		for _, t := range strings.Fields(types.value) {
			isDeb = isDeb || t == "deb" || t == "deb-src"
		}
		var matching, other int
		for _, u := range strings.Fields(uris.value) {
			if prefix.matches(u) {
				matching++
			} else {
				other++
			}
		}
		active := isDeb && !strings.EqualFold(enabled.value, "no")
		if !active || matching == 0 {
			if active && hasSB {
				if inlineKey(sb) {
					ed.inlineKeys = append(ed.inlineKeys, deb822Key(sb.value))
				} else {
					ed.otherSignedBy = append(ed.otherSignedBy, strings.FieldsFunc(sb.value, splitList)...)
				}
			}
			out = append(out, p)
			continue
		}
		if other > 0 {
			return sourceEdit{}, fmt.Errorf("a stanza lists URIs %q, only some under the repository; split it into its own stanza first", uris.value)
		}
		ed.matched++
		if hasSB && !inlineKey(sb) {
			ed.signedBy = append(ed.signedBy, strings.FieldsFunc(sb.value, splitList)...)
		}
		np := p
		if !hasSB || sb.multiline || sb.value != keyring {
			np = paragraph{}
			line := "Signed-By: " + keyring
			if hasSB {
				np.lines = append(np.lines, p.lines[:sb.start]...)
				np.lines = append(np.lines, line)
				np.lines = append(np.lines, p.lines[sb.end:]...)
			} else {
				np.lines = append(append(np.lines, p.lines...), line)
			}
		}
		key := normalizedStanza(np)
		if seen[key] {
			ed.duplicates++
			// Drop the blank lines before it too.
			if n := len(out); n > 0 && out[n-1].blank {
				out = out[:n-1]
			}
			continue
		}
		seen[key] = true
		out = append(out, np)
	}
	var lines []string
	for _, p := range out {
		lines = append(lines, p.lines...)
	}
	ed.content = strings.Join(lines, "\n")
	if strings.HasSuffix(content, "\n") && !strings.HasSuffix(ed.content, "\n") {
		ed.content += "\n"
	}
	return ed, nil
}

// normalizedStanza is a stanza's fields as sorted "name: value" lines,
// names lowercased and comments dropped, for spotting duplicates.
func normalizedStanza(p paragraph) string {
	var parts []string
	for _, f := range p.fields() {
		parts = append(parts, strings.ToLower(f.name)+": "+strings.Join(strings.Fields(f.value), " "))
	}
	sort.Strings(parts)
	return strings.Join(parts, "\n")
}

func splitList(r rune) bool { return r == ',' || r == ' ' || r == '\t' }

// isPath reports whether a signed-by value is a keyring path rather than
// a fingerprint.
func isPath(v string) bool { return strings.HasPrefix(v, "/") }
