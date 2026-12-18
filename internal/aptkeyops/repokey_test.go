package aptkeyops

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/realmwatch/bifrost-agent/internal/filebackup"
	"github.com/realmwatch/bifrost-agent/internal/runner"
)

const (
	repoList    = "/etc/apt/sources.list.d/repo.list"
	oldKeyring  = "/usr/share/keyrings/repo-archive-keyring.gpg"
	otherRing   = "/usr/share/keyrings/other.gpg"
	repoListIn  = "deb [arch=amd64 signed-by=" + oldKeyring + "] https://packages.example.com/deb bookworm main\ndeb [signed-by=" + otherRing + "] https://other.example.net/apt stable main\n"
	refreshArgv = "/usr/bin/apt-get -q -o Dir::Etc::sourcelist=" + repoList + " -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 update"
)

// otherRepoFails is apt-get update output where the repository verifies
// and another repository in the same file doesn't.
const otherRepoFails = "Hit:1 https://packages.example.com/deb bookworm InRelease\n" +
	"Err:2 https://other.example.net/apt stable InRelease\n" +
	"  The following signatures couldn't be verified because the public key is not available: NO_PUBKEY 1234567890ABCDEF\n" +
	"Reading package lists...\n" +
	"W: GPG error: https://other.example.net/apt stable InRelease: The following signatures couldn't be verified because the public key is not available: NO_PUBKEY 1234567890ABCDEF\n" +
	"E: The repository 'https://other.example.net/apt stable InRelease' is not signed.\n"

func write(t *testing.T, root, p string, b []byte) {
	t.Helper()
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, root, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, p))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func exists(root, p string) bool {
	_, err := os.Lstat(filepath.Join(root, p))
	return err == nil
}

func cat(parts ...[]byte) []byte {
	var b []byte
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

type fixtureEnv struct {
	*Env
	root   string
	fake   *runner.Fake
	out    *bytes.Buffer
	key    []byte
	params Params
}

// newFixture builds a host: one sources file with the repository (old key
// A) and another repository (key C), key A alone and next to C in
// trusted.gpg.d (binary and armored), a link to A's keyring, and a
// keybox trusted.gpg nothing here can read.
func newFixture(t *testing.T) *fixtureEnv {
	t.Helper()
	root := t.TempDir()
	a, c := fixture(t, "a.gpg"), fixture(t, "c.gpg")
	write(t, root, "/etc/os-release", []byte("ID=debian\nVERSION_ID=\"12\"\n"))
	write(t, root, "/etc/apt/sources.list", []byte("deb http://deb.debian.org/debian bookworm main\n"))
	write(t, root, repoList, []byte(repoListIn))
	write(t, root, oldKeyring, a)
	write(t, root, otherRing, c)
	write(t, root, "/etc/apt/trusted.gpg.d/mixed.gpg", cat(a, c))
	write(t, root, "/etc/apt/trusted.gpg.d/mixed.asc", armor(cat(a, c)))
	write(t, root, "/etc/apt/trusted.gpg.d/old.asc", fixture(t, "a.asc"))
	write(t, root, "/etc/apt/trusted.gpg", fixture(t, "ab.kbx"))
	write(t, root, "/etc/apt/keyrings/clean.gpg", c)
	if err := os.Symlink(oldKeyring, filepath.Join(root, "/etc/apt/trusted.gpg.d/link.gpg")); err != nil {
		t.Fatal(err)
	}
	f := &fixtureEnv{root: root, out: &bytes.Buffer{}, key: fixture(t, "b.asc"),
		fake: &runner.Fake{Responses: map[string]runner.Response{refreshArgv: {Stdout: otherRepoFails, ExitCode: 100}}}}
	f.params = Params{ID: "repo-key", Rev: 1, RepoURIPrefix: "https://packages.example.com/deb", KeyURL: "https://packages.example.com/gpg",
		Fpr: fprB, CompromisedFprs: []string{fprA}, KeyringPath: newKeyring}
	f.Env = &Env{Runner: f.fake, Root: root, Out: f.out,
		Now:   func() time.Time { return time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC) },
		Fetch: func(context.Context, string) ([]byte, error) { return f.key, nil },
		Busy:  func() string { return "" }}
	return f
}

func (f *fixtureEnv) result(t *testing.T) Result {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(f.out.String()), "\n")
	last := lines[len(lines)-1]
	if !strings.HasPrefix(last, "result: ") {
		t.Fatalf("last line isn't the result:\n%s", f.out.String())
	}
	var r Result
	if err := json.Unmarshal([]byte(strings.TrimPrefix(last, "result: ")), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func fprsOf(t *testing.T, b []byte) []string {
	t.Helper()
	kr, err := parseKeyring(b)
	if err != nil {
		t.Fatal(err)
	}
	return kr.fprs()
}

func TestRepoKey(t *testing.T) {
	f := newFixture(t)
	if err := f.RepoKey(context.Background(), f.params); err != nil {
		t.Fatalf("%v\n%s", err, f.out)
	}
	root := f.root

	if got := read(t, root, newKeyring); !bytes.Equal(got, binaryOf(t, "b.asc")) {
		t.Error("the new keyring isn't key B, dearmored")
	}
	if info, _ := os.Stat(filepath.Join(root, newKeyring)); info.Mode().Perm() != 0o644 {
		t.Errorf("keyring mode %v", info.Mode())
	}
	wantList := "deb [arch=amd64 signed-by=" + newKeyring + "] https://packages.example.com/deb bookworm main\ndeb [signed-by=" + otherRing + "] https://other.example.net/apt stable main\n"
	if got := string(read(t, root, repoList)); got != wantList {
		t.Errorf("repo.list =\n%s", got)
	}
	for _, gone := range []string{oldKeyring, "/etc/apt/trusted.gpg.d/old.asc", "/etc/apt/trusted.gpg.d/link.gpg"} {
		if exists(root, gone) {
			t.Errorf("%s is still there", gone)
		}
	}
	if !bytes.Equal(read(t, root, "/etc/apt/trusted.gpg.d/mixed.gpg"), fixture(t, "c.gpg")) {
		t.Error("mixed.gpg isn't just key C")
	}
	if m := read(t, root, "/etc/apt/trusted.gpg.d/mixed.asc"); !isArmored(m) || !reflect.DeepEqual(fprsOf(t, m), []string{fprC}) {
		t.Errorf("mixed.asc = %v", fprsOf(t, m))
	}
	for p, want := range map[string][]byte{"/etc/apt/trusted.gpg": fixture(t, "ab.kbx"), otherRing: fixture(t, "c.gpg"), "/etc/apt/keyrings/clean.gpg": fixture(t, "c.gpg"),
		"/etc/apt/sources.list": []byte("deb http://deb.debian.org/debian bookworm main\n")} {
		if !bytes.Equal(read(t, root, p), want) {
			t.Errorf("%s changed", p)
		}
	}
	if got := f.fake.Argvs(); !reflect.DeepEqual(got, []string{refreshArgv}) {
		t.Errorf("commands = %v", got)
	}

	r := f.result(t)
	if r.Keyring != "created" || r.SourcesMatched != 1 || !reflect.DeepEqual(r.SourcesChanged, []string{repoList}) {
		t.Errorf("result = %+v", r)
	}
	if !reflect.DeepEqual(r.KeyringsDeleted, []string{"/etc/apt/trusted.gpg.d/old.asc", oldKeyring, "/etc/apt/trusted.gpg.d/link.gpg"}) {
		t.Errorf("deleted = %v", r.KeyringsDeleted)
	}
	if !reflect.DeepEqual(r.KeyringsEdited, []string{"/etc/apt/trusted.gpg.d/mixed.asc", "/etc/apt/trusted.gpg.d/mixed.gpg"}) {
		t.Errorf("edited = %v", r.KeyringsEdited)
	}
	if len(r.Unreadable) != 1 || r.Unreadable[0].Path != "/etc/apt/trusted.gpg" || !r.Unreadable[0].MayHoldCompromised {
		t.Errorf("unreadable = %+v", r.Unreadable)
	}
	wantAuth := []AuthProblem{
		{URI: "https://other.example.net/apt", Kind: "no_pubkey", Line: "The following signatures couldn't be verified because the public key is not available: NO_PUBKEY 1234567890ABCDEF"},
		{URI: "https://other.example.net/apt", Kind: "not_signed", Line: "E: The repository 'https://other.example.net/apt stable InRelease' is not signed."},
	}
	if !reflect.DeepEqual(r.UnrelatedAuth, wantAuth) {
		t.Errorf("unrelated_auth = %+v", r.UnrelatedAuth)
	}
	if !strings.Contains(f.out.String(), "Left /etc/apt/trusted.gpg alone: it can't be read as an OpenPGP keyring") || !strings.Contains(f.out.String(), "may hold a compromised key") {
		t.Errorf("output:\n%s", f.out)
	}

	// The manifest records every path and which deletions held only
	// compromised keys.
	backups, err := filebackup.Unrestored[Manifest](root, backupRoot)
	if err != nil || len(backups) != 1 {
		t.Fatalf("backups = %v, %v", backups, err)
	}
	m := backups[0].M
	if m.ID != "repo-key" || m.Rev != 1 || m.Fpr != fprB || len(m.Entries) != 7 {
		t.Errorf("manifest = %+v", m)
	}
	only := 0
	for _, c := range m.Changes {
		if c.OnlyCompromised {
			only++
		}
	}
	if only != 3 {
		t.Errorf("changes = %+v", m.Changes)
	}

	// Run again: nothing to change.
	f.out.Reset()
	if err := f.RepoKey(context.Background(), f.params); err != nil || !strings.Contains(f.out.String(), "Nothing to change") {
		t.Fatalf("second run: %v\n%s", err, f.out)
	}
	if r := f.result(t); r.Keyring != "unchanged" || len(r.SourcesChanged) != 0 {
		t.Errorf("second result = %+v", r)
	}

	// The rollback puts the sources back, leaves the new keyring, and
	// never brings key A back.
	f.out.Reset()
	f.fake.Responses[refreshArgv] = runner.Response{Stdout: "Err:1 https://packages.example.com/deb bookworm InRelease\n  NO_PUBKEY 0123456789ABCDEF\n", ExitCode: 100}
	if err := f.RepoKeyRestore(context.Background(), "repo-key"); err != nil {
		t.Fatalf("restore: %v\n%s", err, f.out)
	}
	if got := string(read(t, root, repoList)); got != repoListIn {
		t.Errorf("repo.list after restore =\n%s", got)
	}
	if !exists(root, newKeyring) || exists(root, oldKeyring) || exists(root, "/etc/apt/trusted.gpg.d/old.asc") {
		t.Error("restore changed the keyrings")
	}
	if !bytes.Equal(read(t, root, "/etc/apt/trusted.gpg.d/mixed.gpg"), fixture(t, "c.gpg")) {
		t.Error("restore put key A back in mixed.gpg")
	}
	if !strings.Contains(f.out.String(), "Left "+oldKeyring+" deleted: it held only compromised key(s) "+fprA) || !strings.Contains(f.out.String(), "NO_PUBKEY") {
		t.Errorf("restore output:\n%s", f.out)
	}
	f.out.Reset()
	if err := f.RepoKeyRestore(context.Background(), "repo-key"); err != nil || !strings.Contains(f.out.String(), "Nothing to put back") {
		t.Errorf("second restore: %v %s", err, f.out)
	}
}

func TestRepoKeyRestoreRefusesAChangedSource(t *testing.T) {
	f := newFixture(t)
	if err := f.RepoKey(context.Background(), f.params); err != nil {
		t.Fatal(err)
	}
	write(t, f.root, repoList, []byte("deb https://packages.example.com/deb bookworm main\n"))
	if err := f.RepoKeyRestore(context.Background(), "repo-key"); err == nil || !strings.Contains(err.Error(), "has changed since") {
		t.Fatalf("err = %v", err)
	}
	if err := f.RepoKeyRestore(context.Background(), "other-id"); err != nil {
		t.Fatal(err)
	}
}

func TestRepoKeyVerifyFailurePutsBackWithoutTheCompromisedKey(t *testing.T) {
	for name, stdout := range map[string]string{
		"gpgv": "Get:1 https://packages.example.com/deb bookworm InRelease [3,000 B]\n" +
			"W: GPG error: https://packages.example.com/deb bookworm InRelease: The following signatures couldn't be verified because the public key is not available: NO_PUBKEY 0123456789ABCDEF\n" +
			"E: The repository 'https://packages.example.com/deb bookworm InRelease' is not signed.\n",
		"sqv": "Get:1 https://packages.example.com/deb bookworm InRelease [3,000 B]\n" +
			"W: OpenPGP signature verification failed: https://packages.example.com/deb bookworm InRelease: Sub-process /usr/bin/sqv returned an error code (1), error message is: Missing key 0123456789ABCDEF0123456789ABCDEF01234567, which is needed to verify signature.\n",
		"unreachable": "Err:1 https://packages.example.com/deb bookworm InRelease\n  Could not resolve 'packages.example.com'\n",
		"not fetched": "",
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			// The old keyring is also the new one's path.
			f.params.KeyringPath = oldKeyring
			f.fake.Responses[refreshArgv] = runner.Response{Stdout: stdout, ExitCode: 100}
			err := f.RepoKey(context.Background(), f.params)
			if err == nil || !strings.Contains(err.Error(), "verification failed") || !strings.Contains(err.Error(), "were put back") {
				t.Fatalf("err = %v\n%s", err, f.out)
			}
			if got := string(read(t, f.root, repoList)); got != repoListIn {
				t.Errorf("repo.list =\n%s", got)
			}
			// The old keyring held only key A, so it isn't put back.
			if exists(f.root, oldKeyring) || exists(f.root, "/etc/apt/trusted.gpg.d/old.asc") {
				t.Error("a keyring holding only the compromised key was put back")
			}
			if !bytes.Equal(read(t, f.root, "/etc/apt/trusted.gpg.d/mixed.gpg"), fixture(t, "c.gpg")) {
				t.Error("mixed.gpg got key A back")
			}
			if backups, _ := filebackup.Unrestored[Manifest](f.root, backupRoot); len(backups) != 0 {
				t.Errorf("backup not marked restored: %v", backups)
			}
		})
	}
}

func TestRepoKeyVerifyFailureRestoresAKeyringWithoutTheCompromisedKey(t *testing.T) {
	f := newFixture(t)
	// The keyring at keyring_path holds A and C; a failure puts back only C.
	write(t, f.root, oldKeyring, cat(fixture(t, "a.gpg"), fixture(t, "c.gpg")))
	f.params.KeyringPath = oldKeyring
	f.fake.Responses[refreshArgv] = runner.Response{Stdout: "W: GPG error: https://packages.example.com/deb bookworm InRelease: The following signatures were invalid: EXPKEYSIG 3D2B44467514D275 Repo Test B\n", ExitCode: 100}
	if err := f.RepoKey(context.Background(), f.params); err == nil || !strings.Contains(err.Error(), "EXPKEYSIG") {
		t.Fatalf("err = %v", err)
	}
	if got := fprsOf(t, read(t, f.root, oldKeyring)); !reflect.DeepEqual(got, []string{fprC}) {
		t.Errorf("keyring after put back = %v", got)
	}
}

func TestRepoKeyReplacesTheOldKeyring(t *testing.T) {
	f := newFixture(t)
	f.params.KeyringPath = oldKeyring
	if err := f.RepoKey(context.Background(), f.params); err != nil {
		t.Fatalf("%v\n%s", err, f.out)
	}
	if !reflect.DeepEqual(fprsOf(t, read(t, f.root, oldKeyring)), []string{fprB}) {
		t.Error("not replaced")
	}
	// The source already named that path.
	if r := f.result(t); r.Keyring != "replaced" || len(r.SourcesChanged) != 0 || string(read(t, f.root, repoList)) != repoListIn {
		t.Errorf("result = %+v", r)
	}
	backups, _ := filebackup.Unrestored[Manifest](f.root, backupRoot)
	if c := backups[0].M.Changes[0]; c.Path != oldKeyring || c.Action != "replaced" || !c.HeldCompromised {
		t.Errorf("change = %+v", c)
	}
	// The link to it now points at key B and stays.
	if !exists(f.root, "/etc/apt/trusted.gpg.d/link.gpg") {
		t.Error("link removed")
	}
}

func TestRepoKeyRefusals(t *testing.T) {
	armoredV6 := func() []byte {
		body := ed25519Body(3)
		body[0] = 6
		return armor(append([]byte{0xC6, byte(len(body))}, body...))
	}
	cases := map[string]struct {
		change func(f *fixtureEnv)
		want   string
	}{
		"busy": {func(f *fixtureEnv) {
			f.Busy = func() string { return "apt-get, PID 42, holds /var/lib/dpkg/lock-frontend" }
		}, "apt is busy"},
		"download": {func(f *fixtureEnv) {
			f.Fetch = func(context.Context, string) ([]byte, error) { return nil, errors.New("timeout") }
		}, "downloading"},
		"not a key":   {func(f *fixtureEnv) { f.key = []byte("<html>not found</html>") }, "isn't an OpenPGP public key"},
		"wrong key":   {func(f *fixtureEnv) { f.key = fixture(t, "a.asc") }, "holds key " + fprA + ", not " + fprB},
		"two keys":    {func(f *fixtureEnv) { f.key = cat(fixture(t, "b.asc"), fixture(t, "a.asc")) }, "holds 2 keys"},
		"v6 key":      {func(f *fixtureEnv) { f.key = armoredV6() }, "version 6 key"},
		"no source":   {func(f *fixtureEnv) { f.params.RepoURIPrefix = "https://packages.example.com/other" }, "no apt source uses https://packages.example.com/other"},
		"shared ring": {func(f *fixtureEnv) { f.params.KeyringPath = otherRing }, "also the keyring of sources outside"},
		"dnf host": {func(f *fixtureEnv) {
			write(t, f.root, "/etc/os-release", []byte("ID=rocky\nID_LIKE=\"rhel fedora\"\n"))
		}, "only supported on apt hosts"},
		"bad params": {func(f *fixtureEnv) { f.params.Rev = 0 }, "rev 0"},
		"compromised subkey": {func(f *fixtureEnv) {
			f.key = fixture(t, "a.asc")
			f.params.Fpr, f.params.CompromisedFprs = fprA, []string{fprASub}
		}, "subkey listed as compromised"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			c.change(f)
			err := f.RepoKey(context.Background(), f.params)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
			if name != "bad params" && !strings.HasPrefix(err.Error(), "refused: ") {
				t.Errorf("err = %v", err)
			}
			if string(read(t, f.root, repoList)) != repoListIn || exists(f.root, newKeyring) || !exists(f.root, oldKeyring) || exists(f.root, backupRoot) {
				t.Error("a refusal changed something")
			}
			if len(f.fake.Calls) != 0 {
				t.Errorf("commands = %v", f.fake.Argvs())
			}
		})
	}
}

func TestParamsValidate(t *testing.T) {
	good := Params{ID: "redis-2026", Rev: 3, RepoURIPrefix: "https://packages.example.com/deb", KeyURL: "https://packages.example.com/gpg",
		Fpr: fprB, CompromisedFprs: []string{fprA, fprC}, KeyringPath: "/usr/share/keyrings/repo-archive-keyring.gpg"}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	none := good
	none.CompromisedFprs = nil
	if err := none.Validate(); err != nil {
		t.Errorf("no compromised keys: %v", err)
	}
	many := make([]string, 21)
	for i := range many {
		many[i] = strings.Repeat(string("0123456789ABCDEFGHIJKL"[i%16]), 40)
	}
	for name, change := range map[string]func(p *Params){
		"id uppercase":       func(p *Params) { p.ID = "Repo" },
		"id leading dash":    func(p *Params) { p.ID = "-repo" },
		"id too long":        func(p *Params) { p.ID = strings.Repeat("a", 65) },
		"rev 0":              func(p *Params) { p.Rev = 0 },
		"prefix http":        func(p *Params) { p.RepoURIPrefix = "http://packages.example.com/deb" },
		"prefix query":       func(p *Params) { p.RepoURIPrefix = "https://packages.example.com/deb?x" },
		"prefix credentials": func(p *Params) { p.RepoURIPrefix = "https://u:p@packages.example.com/deb" },
		"key http":           func(p *Params) { p.KeyURL = "http://packages.example.com/gpg" },
		"key no host":        func(p *Params) { p.KeyURL = "https:///gpg" },
		"fpr lowercase":      func(p *Params) { p.Fpr = strings.ToLower(fprB) },
		"fpr long id":        func(p *Params) { p.Fpr = fprB[24:] },
		"fpr compromised":    func(p *Params) { p.CompromisedFprs = []string{fprB} },
		"compromised dup":    func(p *Params) { p.CompromisedFprs = []string{fprA, fprA} },
		"compromised short":  func(p *Params) { p.CompromisedFprs = []string{"63FCBEDA0AF2AD71"} },
		"too many":           func(p *Params) { p.CompromisedFprs = many },
		"keyring elsewhere":  func(p *Params) { p.KeyringPath = "/etc/apt/trusted.gpg.d/repo.gpg" },
		"keyring dots":       func(p *Params) { p.KeyringPath = "/usr/share/keyrings/../repo.gpg" },
		"keyring asc":        func(p *Params) { p.KeyringPath = "/etc/apt/keyrings/repo.asc" },
		"keyring subdir":     func(p *Params) { p.KeyringPath = "/etc/apt/keyrings/x/repo.gpg" },
	} {
		p := good
		p.CompromisedFprs = append([]string{}, good.CompromisedFprs...)
		change(&p)
		if err := p.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := ValidID("../x"); err == nil {
		t.Error("ValidID accepted ../x")
	}
}

func TestAuthProblems(t *testing.T) {
	out := "Hit:1 http://deb.debian.org/debian bookworm InRelease\n" +
		"Err:2 https://packages.example.com/deb bookworm InRelease\n" +
		"  The following signatures couldn't be verified because the public key is not available: NO_PUBKEY 0123456789ABCDEF\n" +
		"Err:3 https://third.example.org/repo stable InRelease\n" +
		"  Sub-process /usr/bin/sqv returned an error code (1), error message is: Missing key 89ABCDEF, which is needed to verify signature.\n" +
		"W: GPG error: https://packages.example.com/deb bookworm InRelease: The following signatures couldn't be verified because the public key is not available: NO_PUBKEY 0123456789ABCDEF\n" +
		"E: The repository 'https://packages.example.com/deb bookworm InRelease' is not signed.\n" +
		"W: GPG error: https://other.example.net/apt stable InRelease: The following signatures were invalid: BADSIG 1111111111111111 Someone\n" +
		"W: GPG error: https://old.example.net/apt stable InRelease: The following signatures were invalid: EXPKEYSIG 2222222222222222 Someone\n" +
		"E: Failed to fetch https://packages.example.com/deb/dists/bookworm/InRelease  403  Forbidden\n"
	got := authProblems(out)
	var kinds []string
	for _, a := range got {
		kinds = append(kinds, a.URI+" "+a.Kind)
	}
	want := []string{
		"https://packages.example.com/deb no_pubkey",
		"https://third.example.org/repo missing_key",
		"https://packages.example.com/deb not_signed",
		"https://other.example.net/apt badsig",
		"https://old.example.net/apt expkeysig",
	}
	if !reflect.DeepEqual(kinds, want) {
		t.Errorf("problems =\n%s", strings.Join(kinds, "\n"))
	}
	related, unrelated := splitAuth(got, prefix(t, "https://packages.example.com/deb"))
	if len(related) != 2 || len(unrelated) != 3 {
		t.Errorf("related %v, unrelated %v", related, unrelated)
	}
	if err := fetched(out, prefix(t, "https://packages.example.com/deb")); err == nil {
		t.Error("an Err line for the repository passed")
	}
	if err := fetched("Hit:1 https://packages.example.com/deb bookworm InRelease\n", prefix(t, "https://packages.example.com/deb")); err != nil {
		t.Error(err)
	}
}

func TestFetch(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/key":
			w.Write([]byte(rfcKey))
		case "/moved":
			http.Redirect(w, r, "/key", http.StatusFound)
		case "/insecure":
			http.Redirect(w, r, "http://"+r.Host+"/key", http.StatusFound)
		case "/big":
			w.Write(make([]byte, maxKeyBytes+1))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	tr := srv.Client().Transport
	ctx := context.Background()
	if b, err := fetchWith(ctx, tr, srv.URL+"/key"); err != nil || string(b) != rfcKey {
		t.Fatalf("key: %q %v", b, err)
	}
	if _, err := fetchWith(ctx, tr, srv.URL+"/moved"); err != nil {
		t.Errorf("https redirect: %v", err)
	}
	for path, want := range map[string]string{"/insecure": "isn't https", "/big": "larger than", "/missing": "404"} {
		if _, err := fetchWith(ctx, tr, srv.URL+path); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", path, err)
		}
	}
	if _, err := fetchWith(ctx, tr, "http://packages.example.com/gpg"); err == nil {
		t.Error("http URL fetched")
	}
}

func TestLockHolderWithoutLocks(t *testing.T) {
	e := &Env{Root: t.TempDir()}
	if got := e.lockHolder(); got != "" {
		t.Errorf("lockHolder = %q", got)
	}
	write(t, e.Root, "/var/lib/dpkg/lock-frontend", nil)
	if got := e.lockHolder(); got != "" {
		t.Errorf("unheld lock: lockHolder = %q", got)
	}
}
