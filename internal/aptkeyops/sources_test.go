package aptkeyops

import (
	"reflect"
	"strings"
	"testing"
)

const newKeyring = "/etc/apt/keyrings/repo.gpg"

func prefix(t *testing.T, s string) uriPrefix {
	t.Helper()
	p, err := parseURIPrefix(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestURIPrefix(t *testing.T) {
	p := prefix(t, "https://Packages.Example.com/deb/")
	for uri, want := range map[string]bool{
		"https://packages.example.com/deb":          true,
		"https://packages.example.com/deb/":         true,
		"http://PACKAGES.example.com/deb":           true,
		"https://packages.example.com/deb/stable":   true,
		"https://packages.example.com/debian":       false,
		"https://packages.example.com/":             false,
		"https://other.example.com/deb":             false,
		"ftp://packages.example.com/deb":            false,
		"https://packages.example.com:8443/deb":     false,
		"https://user:pw@packages.example.com/deb/": true,
	} {
		if got := p.matches(uri); got != want {
			t.Errorf("matches(%q) = %v, want %v", uri, got, want)
		}
	}
	if !prefix(t, "https://packages.example.com").matches("https://packages.example.com/anything") {
		t.Error("a host-only prefix doesn't match its paths")
	}
	for _, bad := range []string{"http://packages.example.com/deb", "https:///deb", "https://packages.example.com/deb?x=1", "packages.example.com/deb"} {
		if _, err := parseURIPrefix(bad); err == nil {
			t.Errorf("parseURIPrefix(%q) accepted", bad)
		}
	}
}

func TestRewriteOneLine(t *testing.T) {
	in := strings.Join([]string{
		"# Repository",
		"deb [arch=amd64 signed-by=/usr/share/keyrings/repo-archive-keyring.gpg] https://packages.example.com/deb bookworm main",
		"deb-src [ signed-by=/usr/share/keyrings/repo-archive-keyring.gpg ] https://packages.example.com/deb bookworm main",
		"deb [arch=amd64] https://packages.example.com/deb bookworm main # a copy",
		"deb http://packages.example.com/deb/ bookworm main contrib",
		"# deb [arch=amd64] https://packages.example.com/deb bullseye main",
		"deb [signed-by=/usr/share/keyrings/other.gpg] https://other.example.net/apt stable main",
		"deb https://packages.example.com/debian bookworm main",
		"",
	}, "\n")
	ed, err := rewriteSources("repo.list", in, prefix(t, "https://packages.example.com/deb"), newKeyring)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		"# Repository",
		"deb [arch=amd64 signed-by=/etc/apt/keyrings/repo.gpg] https://packages.example.com/deb bookworm main",
		"deb-src [signed-by=/etc/apt/keyrings/repo.gpg] https://packages.example.com/deb bookworm main",
		"deb [signed-by=/etc/apt/keyrings/repo.gpg] http://packages.example.com/deb/ bookworm main contrib",
		"# deb [arch=amd64] https://packages.example.com/deb bullseye main",
		"deb [signed-by=/usr/share/keyrings/other.gpg] https://other.example.net/apt stable main",
		"deb https://packages.example.com/debian bookworm main",
		"",
	}, "\n")
	if ed.content != want {
		t.Errorf("content =\n%s\nwant\n%s", ed.content, want)
	}
	if ed.matched != 4 || ed.duplicates != 1 {
		t.Errorf("matched %d, duplicates %d", ed.matched, ed.duplicates)
	}
	if !reflect.DeepEqual(ed.signedBy, []string{"/usr/share/keyrings/repo-archive-keyring.gpg", "/usr/share/keyrings/repo-archive-keyring.gpg"}) {
		t.Errorf("signedBy = %v", ed.signedBy)
	}
	if !reflect.DeepEqual(ed.otherSignedBy, []string{"/usr/share/keyrings/other.gpg"}) {
		t.Errorf("otherSignedBy = %v", ed.otherSignedBy)
	}

	// Already pointed at the keyring: unchanged, byte for byte.
	again, _ := rewriteSources("repo.list", ed.content, prefix(t, "https://packages.example.com/deb"), newKeyring)
	if again.changed(ed.content) || again.matched != 3 {
		t.Errorf("second rewrite changed:\n%s", again.content)
	}
	odd := "deb  [ arch=arm64   signed-by=/etc/apt/keyrings/repo.gpg ]   https://packages.example.com/deb  bookworm main\n"
	if ed, _ := rewriteSources("repo.list", odd, prefix(t, "https://packages.example.com/deb"), newKeyring); ed.changed(odd) {
		t.Errorf("spacing alone changed the line: %q", ed.content)
	}
	// Nothing matches.
	if ed, _ := rewriteSources("x.list", "deb https://other.example.net/apt stable main\n", prefix(t, "https://packages.example.com/deb"), newKeyring); ed.matched != 0 || ed.changed("deb https://other.example.net/apt stable main\n") {
		t.Errorf("non-matching file: %+v", ed)
	}
}

const inlineSignedBy = `Signed-By:
 -----BEGIN PGP PUBLIC KEY BLOCK-----
 .
 mDMEZQAAABYJKwYBBAHaRw8BAQdA
 -----END PGP PUBLIC KEY BLOCK-----`

func TestRewriteDeb822(t *testing.T) {
	in := strings.Join([]string{
		"# Repository",
		"Types: deb",
		"URIs: https://packages.example.com/deb",
		"Suites: bookworm",
		"Components: main",
		"Signed-By: /usr/share/keyrings/repo-archive-keyring.gpg",
		"Architectures: amd64",
		"",
		"Types: deb deb-src",
		"URIs: http://packages.example.com/deb/",
		"Suites: bookworm",
		"Components: main",
		inlineSignedBy,
		"",
		"Types: deb",
		"URIs: https://other.example.net/apt",
		"Suites: stable",
		"Components: main",
		"Signed-By: /usr/share/keyrings/other.gpg",
		"",
		"Enabled: no",
		"Types: deb",
		"URIs: https://packages.example.com/deb",
		"Suites: bullseye",
		"Components: main",
		"",
		"",
		"Types: deb",
		"URIs: https://packages.example.com/deb",
		"Suites: bookworm",
		"Components: main",
		"Architectures: amd64",
		"",
	}, "\n")
	ed, err := rewriteSources("repo.sources", in, prefix(t, "https://packages.example.com/deb"), newKeyring)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		"# Repository",
		"Types: deb",
		"URIs: https://packages.example.com/deb",
		"Suites: bookworm",
		"Components: main",
		"Signed-By: /etc/apt/keyrings/repo.gpg",
		"Architectures: amd64",
		"",
		"Types: deb deb-src",
		"URIs: http://packages.example.com/deb/",
		"Suites: bookworm",
		"Components: main",
		"Signed-By: /etc/apt/keyrings/repo.gpg",
		"",
		"Types: deb",
		"URIs: https://other.example.net/apt",
		"Suites: stable",
		"Components: main",
		"Signed-By: /usr/share/keyrings/other.gpg",
		"",
		"Enabled: no",
		"Types: deb",
		"URIs: https://packages.example.com/deb",
		"Suites: bullseye",
		"Components: main",
		"",
	}, "\n")
	if ed.content != want {
		t.Errorf("content =\n%s\nwant\n%s", ed.content, want)
	}
	// The last stanza duplicates the first once it names the keyring.
	if ed.matched != 3 || ed.duplicates != 1 {
		t.Errorf("matched = %d", ed.matched)
	}
	if !reflect.DeepEqual(ed.otherSignedBy, []string{"/usr/share/keyrings/other.gpg"}) {
		t.Errorf("otherSignedBy = %v", ed.otherSignedBy)
	}
	again, _ := rewriteSources("repo.sources", ed.content, prefix(t, "https://packages.example.com/deb"), newKeyring)
	if again.changed(ed.content) {
		t.Errorf("second rewrite changed:\n%s", again.content)
	}

	// A stanza mixing the repository with other URIs is refused.
	mixed := "Types: deb\nURIs: https://packages.example.com/deb https://other.example.net/apt\nSuites: bookworm\nComponents: main\n"
	if _, err := rewriteSources("mixed.sources", mixed, prefix(t, "https://packages.example.com/deb"), newKeyring); err == nil || !strings.Contains(err.Error(), "split it") {
		t.Errorf("mixed stanza: %v", err)
	}
	// An inline key outside the repository is reported, not changed.
	other := "Types: deb\nURIs: https://other.example.net/apt\nSuites: stable\nComponents: main\n" + inlineSignedBy + "\n"
	ed, err = rewriteSources("other.sources", other, prefix(t, "https://packages.example.com/deb"), newKeyring)
	if err != nil || ed.changed(other) || len(ed.inlineKeys) != 1 || !strings.HasPrefix(ed.inlineKeys[0], "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmDME") {
		t.Errorf("inline key elsewhere: %+v %v", ed, err)
	}
}

func TestRewriteDeb822Duplicates(t *testing.T) {
	stanza := "Types: deb\nURIs: https://packages.example.com/deb\nSuites: bookworm\nComponents: main\n"
	in := stanza + "Signed-By: /usr/share/keyrings/old.gpg\n\n" + stanza + "\n# trailing comment\n"
	ed, err := rewriteSources("repo.sources", in, prefix(t, "https://packages.example.com/deb"), newKeyring)
	if err != nil {
		t.Fatal(err)
	}
	want := stanza + "Signed-By: /etc/apt/keyrings/repo.gpg\n\n# trailing comment\n"
	if ed.content != want || ed.duplicates != 1 || ed.matched != 2 {
		t.Errorf("content =\n%q\nwant\n%q (dups %d)", ed.content, want, ed.duplicates)
	}
}
