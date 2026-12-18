// Package aptkeyops rotates an apt repository's signing key for the
// apt.repo_key operations: it installs the repository's new key from an
// https URL, checked by its full fingerprint, points the repository's
// sources at it, and takes compromised keys out of every keyring apt
// trusts. The job carries the whole definition; nothing here knows any
// vendor. It parses OpenPGP itself and never runs apt-key or gpg. It runs
// as root through sudo.
package aptkeyops

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/realmwatch/bifrost-agent/internal/catalog"
	"github.com/realmwatch/bifrost-agent/internal/filebackup"
	"github.com/realmwatch/bifrost-agent/internal/runner"
	"github.com/realmwatch/bifrost-agent/internal/state"
)

const (
	backupRoot  = "/var/backups/apt-repo-key"
	aptGet      = "/usr/bin/apt-get"
	sourcesList = "/etc/apt/sources.list"
	sourcesDir  = "/etc/apt/sources.list.d"
	trustedGPG  = "/etc/apt/trusted.gpg"
	trustedDir  = "/etc/apt/trusted.gpg.d"
	keyringsDir = "/etc/apt/keyrings"

	// MaxCompromised is how many compromised fingerprints one job may name.
	MaxCompromised = 20
	// maxKeyBytes caps the downloaded key.
	maxKeyBytes = 1 << 20
	// fetchTimeout bounds the key download.
	fetchTimeout = 30 * time.Second
	// maxAuthProblems caps the unrelated_auth list.
	maxAuthProblems = 20

	groupKeyring = "keyring"
	groupSource  = "source"
	groupTrusted = "trusted"
)

var (
	// IDRe is the job's id: a slug.
	IDRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	fprRe = regexp.MustCompile(`^[0-9A-F]{40}$`)
	// urlRe is the catalog's pattern for repo_uri_prefix and key_url.
	urlRe         = regexp.MustCompile(`^https://[A-Za-z0-9]([A-Za-z0-9.-]{0,252}[A-Za-z0-9])?(:[0-9]{1,5})?(/[A-Za-z0-9._~%+-]+)*/?$`)
	keyringPathRe = regexp.MustCompile(`^/(usr/share/keyrings|etc/apt/keyrings)/[A-Za-z0-9][A-Za-z0-9._-]{0,100}\.gpg$`)
	// sourceNameRe is the file names apt reads in sources.list.d.
	sourceNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+\.(list|sources)$`)

	// lockFiles are the locks apt and dpkg hold while they change
	// anything; one held means apt is busy.
	lockFiles = []string{"/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock", "/var/lib/apt/lists/lock"}

	aptEnv = []string{"DEBIAN_FRONTEND=noninteractive"}
)

// Params is one apt.repo_key job.
type Params struct {
	ID              string   `json:"id"`
	Rev             int      `json:"rev"`
	RepoURIPrefix   string   `json:"repo_uri_prefix"`
	KeyURL          string   `json:"key_url"`
	Fpr             string   `json:"fpr"`
	CompromisedFprs []string `json:"compromised_fprs"`
	KeyringPath     string   `json:"keyring_path"`
}

// ValidID checks a job id.
func ValidID(id string) error {
	if !IDRe.MatchString(id) {
		return fmt.Errorf("refused: %q isn't an apt.repo_key id", id)
	}
	return nil
}

// httpsURL checks an https URL with a host and no credentials, query or
// fragment.
func httpsURL(name, s string) error {
	u, err := url.Parse(s)
	if err != nil || !urlRe.MatchString(s) || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || len(s) > 512 || strings.ContainsAny(s, " \t\r\n") {
		return fmt.Errorf("refused: %s %q isn't an https URL", name, s)
	}
	return nil
}

// Validate checks the params as strictly as the catalog's schema, plus
// what the schema can't say.
func (p Params) Validate() error {
	if err := ValidID(p.ID); err != nil {
		return err
	}
	if p.Rev < 1 || p.Rev > 1000000 {
		return fmt.Errorf("refused: rev %d isn't between 1 and 1000000", p.Rev)
	}
	if err := httpsURL("repo_uri_prefix", p.RepoURIPrefix); err != nil {
		return err
	}
	if _, err := parseURIPrefix(p.RepoURIPrefix); err != nil {
		return fmt.Errorf("refused: %w", err)
	}
	if err := httpsURL("key_url", p.KeyURL); err != nil {
		return err
	}
	if !fprRe.MatchString(p.Fpr) {
		return fmt.Errorf("refused: fpr %q isn't 40 uppercase hex digits", p.Fpr)
	}
	if len(p.CompromisedFprs) > MaxCompromised {
		return fmt.Errorf("refused: more than %d compromised fingerprints", MaxCompromised)
	}
	seen := map[string]bool{}
	for _, f := range p.CompromisedFprs {
		if !fprRe.MatchString(f) {
			return fmt.Errorf("refused: compromised fingerprint %q isn't 40 uppercase hex digits", f)
		}
		if f == p.Fpr {
			return fmt.Errorf("refused: the new key %s is also listed as compromised", f)
		}
		if seen[f] {
			return fmt.Errorf("refused: compromised fingerprint %s is listed twice", f)
		}
		seen[f] = true
	}
	if !keyringPathRe.MatchString(p.KeyringPath) || strings.Contains(p.KeyringPath, "..") {
		return fmt.Errorf("refused: keyring_path %q isn't a .gpg file in /usr/share/keyrings or /etc/apt/keyrings", p.KeyringPath)
	}
	return nil
}

func (p Params) compromised() map[string]bool {
	m := map[string]bool{}
	for _, f := range p.CompromisedFprs {
		m[f] = true
	}
	return m
}

// Env holds what the operations need; tests replace all of it.
type Env struct {
	Runner runner.Runner
	// Root prefixes every host path (tests).
	Root string
	Now  func() time.Time
	Out  io.Writer
	// Fetch downloads the key over https.
	Fetch func(ctx context.Context, url string) ([]byte, error)
	// Busy says which process holds one of apt's locks, or "" when none.
	Busy func() string
}

// NewEnv returns an Env for the real system.
func NewEnv(r runner.Runner, out io.Writer) *Env {
	e := &Env{Runner: r, Now: time.Now, Out: out, Fetch: fetchHTTPS}
	e.Busy = e.lockHolder
	return e
}

func (e *Env) path(p string) string { return filepath.Join(e.Root, p) }

func (e *Env) say(format string, a ...any) { fmt.Fprintf(e.Out, format+"\n", a...) }

// owner is root when running as root; tests can't chown.
func owner() int {
	if os.Geteuid() == 0 {
		return 0
	}
	return -1
}

// lockHolder asks, without taking it, whether another process holds one
// of apt's locks (fcntl F_GETLK, the lock apt and dpkg take).
func (e *Env) lockHolder() string {
	for _, lf := range lockFiles {
		f, err := os.OpenFile(e.path(lf), os.O_RDWR, 0)
		if err != nil {
			continue
		}
		lk := syscall.Flock_t{Type: syscall.F_WRLCK, Whence: 0, Start: 0, Len: 0}
		err = syscall.FcntlFlock(f.Fd(), syscall.F_GETLK, &lk)
		f.Close()
		if err == nil && lk.Type != syscall.F_UNLCK {
			comm, _ := os.ReadFile(e.path(fmt.Sprintf("/proc/%d/comm", lk.Pid)))
			return fmt.Sprintf("%s, PID %d, holds %s", strings.TrimSpace(string(comm)), lk.Pid, lf)
		}
	}
	return ""
}

// fetchHTTPS downloads url over https only, following at most 5 https
// redirects, up to maxKeyBytes.
func fetchHTTPS(ctx context.Context, raw string) ([]byte, error) {
	return fetchWith(ctx, http.DefaultTransport, raw)
}

func fetchWith(ctx context.Context, transport http.RoundTripper, raw string) ([]byte, error) {
	if u, err := url.Parse(raw); err != nil || u.Scheme != "https" {
		return nil, fmt.Errorf("%s isn't an https URL", raw)
	}
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	client := &http.Client{Transport: transport, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return fmt.Errorf("redirected to %s, which isn't https", req.URL.Redacted())
		}
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		return nil
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", raw, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxKeyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxKeyBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", raw, maxKeyBytes)
	}
	return b, nil
}

// Change is one path the operation created, changed or deleted.
type Change struct {
	Path   string `json:"path"`
	Group  string `json:"group"`
	Action string `json:"action"` // created, replaced, edited or deleted
	// RemovedFprs are the primary fingerprints of the compromised keys
	// taken out of a keyring.
	RemovedFprs []string `json:"removed_fprs,omitempty"`
	// OnlyCompromised marks a deleted keyring that held only compromised
	// keys.
	OnlyCompromised bool `json:"only_compromised,omitempty"`
	// HeldCompromised marks a replaced keyring whose old content held a
	// compromised key, so it is never put back as it was.
	HeldCompromised bool `json:"held_compromised,omitempty"`
	// AfterSHA256 is the content this wrote, so a restore can tell the
	// file hasn't changed since.
	AfterSHA256 string `json:"after_sha256,omitempty"`
}

// Manifest is what a backup records.
type Manifest struct {
	Created         string             `json:"created"`
	ID              string             `json:"id"`
	Rev             int                `json:"rev"`
	RepoURIPrefix   string             `json:"repo_uri_prefix"`
	KeyURL          string             `json:"key_url"`
	Fpr             string             `json:"fpr"`
	KeyringPath     string             `json:"keyring_path"`
	CompromisedFprs []string           `json:"compromised_fprs"`
	Entries         []filebackup.Entry `json:"entries"`
	Changes         []Change           `json:"changes"`
}

// AuthProblem is an apt-get update line saying a repository's signature
// couldn't be verified.
type AuthProblem struct {
	URI string `json:"uri"`
	// Kind is no_pubkey, missing_key, expkeysig, revkeysig, badsig,
	// not_signed or signature.
	Kind string `json:"kind"`
	Line string `json:"line"`
}

// Unreadable is a keyring file this couldn't parse, left alone.
type Unreadable struct {
	Path string `json:"path"`
	// MayHoldCompromised is true when its bytes contain a compromised
	// fingerprint.
	MayHoldCompromised bool   `json:"may_hold_compromised"`
	Reason             string `json:"reason"`
}

// Result is what apt.repo_key prints as its last line, after "result: ".
type Result struct {
	ID          string `json:"id"`
	Rev         int    `json:"rev"`
	Fpr         string `json:"fpr"`
	KeyringPath string `json:"keyring_path"`
	// Keyring is created, replaced or unchanged.
	Keyring           string        `json:"keyring"`
	SourcesMatched    int           `json:"sources_matched"`
	SourcesChanged    []string      `json:"sources_changed"`
	DuplicatesRemoved int           `json:"duplicates_removed"`
	KeyringsDeleted   []string      `json:"keyrings_deleted"`
	KeyringsEdited    []string      `json:"keyrings_edited"`
	Unreadable        []Unreadable  `json:"keyrings_unreadable"`
	InlineCompromised []string      `json:"inline_keys_compromised"`
	UnrelatedAuth     []AuthProblem `json:"unrelated_auth"`
	Backup            string        `json:"backup"`
}

func newResult(p Params) Result {
	return Result{ID: p.ID, Rev: p.Rev, Fpr: p.Fpr, KeyringPath: p.KeyringPath, Keyring: "unchanged",
		SourcesChanged: []string{}, KeyringsDeleted: []string{}, KeyringsEdited: []string{},
		Unreadable: []Unreadable{}, InlineCompromised: []string{}, UnrelatedAuth: []AuthProblem{}}
}

func (e *Env) printResult(r Result) {
	b, _ := json.Marshal(r)
	e.say("result: %s", b)
}

// fileState is a file's content, mode and owner.
type fileState struct {
	data     []byte
	mode     uint32
	uid, gid int
}

func (e *Env) readState(p string) (fileState, error) {
	full := e.path(p)
	info, err := os.Stat(full)
	if err != nil {
		return fileState{}, err
	}
	b, err := os.ReadFile(full)
	if err != nil {
		return fileState{}, err
	}
	st := fileState{data: b, mode: uint32(info.Mode().Perm()), uid: -1, gid: -1}
	if s, ok := info.Sys().(*syscall.Stat_t); ok && os.Geteuid() == 0 {
		st.uid, st.gid = int(s.Uid), int(s.Gid)
	}
	return st, nil
}

// sourceFiles lists the files apt reads sources from.
func (e *Env) sourceFiles() ([]string, error) {
	var out []string
	if info, err := os.Stat(e.path(sourcesList)); err == nil && info.Mode().IsRegular() {
		out = append(out, sourcesList)
	}
	des, err := os.ReadDir(e.path(sourcesDir))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, de := range des {
		if sourceNameRe.MatchString(de.Name()) {
			p := filepath.Join(sourcesDir, de.Name())
			if info, err := os.Stat(e.path(p)); err == nil && info.Mode().IsRegular() {
				out = append(out, p)
			}
		}
	}
	return out, nil
}

// sourcePlan is every sources file's rewrite.
type sourcePlan struct {
	files         []string // with a matching entry
	changed       map[string]sourceEdit
	before        map[string]fileState
	matched       int
	duplicates    int
	signedBy      []string
	otherSignedBy []string
	inlineKeys    map[string][]string // file → inline keys left alone
}

func (e *Env) planSources(prefix uriPrefix, keyring string) (sourcePlan, error) {
	sp := sourcePlan{changed: map[string]sourceEdit{}, before: map[string]fileState{}, inlineKeys: map[string][]string{}}
	files, err := e.sourceFiles()
	if err != nil {
		return sp, err
	}
	for _, f := range files {
		st, err := e.readState(f)
		if err != nil {
			return sp, err
		}
		ed, err := rewriteSources(f, string(st.data), prefix, keyring)
		if err != nil {
			return sp, fmt.Errorf("refused: %s: %w", f, err)
		}
		sp.otherSignedBy = append(sp.otherSignedBy, ed.otherSignedBy...)
		if len(ed.inlineKeys) > 0 {
			sp.inlineKeys[f] = ed.inlineKeys
		}
		if ed.matched == 0 {
			continue
		}
		sp.files = append(sp.files, f)
		sp.matched += ed.matched
		sp.duplicates += ed.duplicates
		sp.signedBy = append(sp.signedBy, ed.signedBy...)
		if ed.changed(string(st.data)) {
			sp.changed[f] = ed
			sp.before[f] = st
		}
	}
	return sp, nil
}

// keyringAction is what happens to one trusted keyring file.
type keyringAction struct {
	path    string
	action  string // deleted or edited
	content []byte // edited
	removed []string
	state   fileState
	// symlink marks a link removed because its target was deleted.
	symlink bool
}

// keyringScan is every keyring apt trusts, read.
type keyringScan struct {
	actions    []keyringAction
	unreadable []Unreadable
	// holding lists files still holding a compromised key (after actions,
	// when scanning to verify).
	holding []string
}

// trustedKeyrings lists the keyring files apt may trust: trusted.gpg,
// trusted.gpg.d, /etc/apt/keyrings and every path a source's signed-by
// names, except skip.
func (e *Env) trustedKeyrings(signedBy []string, skip string) []string {
	set := map[string]bool{}
	if _, err := os.Lstat(e.path(trustedGPG)); err == nil {
		set[trustedGPG] = true
	}
	for _, dir := range []string{trustedDir, keyringsDir} {
		des, _ := os.ReadDir(e.path(dir))
		for _, de := range des {
			n := de.Name()
			if dir == trustedDir && !strings.HasSuffix(n, ".gpg") && !strings.HasSuffix(n, ".asc") {
				continue
			}
			if strings.HasPrefix(n, ".") {
				continue
			}
			set[filepath.Join(dir, n)] = true
		}
	}
	for _, p := range signedBy {
		if isPath(p) && filepath.Clean(p) == p {
			if _, err := os.Lstat(e.path(p)); err == nil {
				set[p] = true
			}
		}
	}
	delete(set, skip)
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// resolve follows a symlink at host path p to a host path, at most 8
// levels deep.
func (e *Env) resolve(p string) (string, bool) {
	for i := 0; i < 8; i++ {
		info, err := os.Lstat(e.path(p))
		if err != nil {
			return "", false
		}
		if info.Mode()&os.ModeSymlink == 0 {
			return p, info.Mode().IsRegular()
		}
		t, err := os.Readlink(e.path(p))
		if err != nil {
			return "", false
		}
		if !filepath.IsAbs(t) {
			t = filepath.Join(filepath.Dir(p), t)
		}
		p = filepath.Clean(t)
	}
	return "", false
}

// mayHold reports whether raw bytes contain one of the fingerprints, as
// binary or hex.
func mayHold(data []byte, fprs map[string]bool) bool {
	upper := bytes.ToUpper(data)
	for f := range fprs {
		bin, _ := hex.DecodeString(f)
		if bytes.Contains(data, bin) || bytes.Contains(upper, []byte(f)) {
			return true
		}
	}
	return false
}

// scanKeyrings reads every trusted keyring and works out how to take the
// compromised keys out of it.
func (e *Env) scanKeyrings(paths []string, skip string, compromised map[string]bool) (keyringScan, error) {
	var ks keyringScan
	if len(compromised) == 0 {
		return ks, nil
	}
	links := map[string]string{} // symlink → its target
	var regular []string
	seen := map[string]bool{}
	for _, p := range paths {
		real, ok := e.resolve(p)
		if !ok || real == skip {
			continue
		}
		if real != p {
			links[p] = real
		}
		if !seen[real] {
			seen[real] = true
			regular = append(regular, real)
		}
	}
	sort.Strings(regular)
	deleted := map[string]bool{}
	for _, p := range regular {
		st, err := e.readState(p)
		if err != nil {
			return ks, err
		}
		if len(bytes.TrimSpace(st.data)) == 0 {
			continue
		}
		kr, err := parseKeyring(st.data)
		if err != nil {
			ks.unreadable = append(ks.unreadable, Unreadable{Path: p, MayHoldCompromised: mayHold(st.data, compromised), Reason: err.Error()})
			continue
		}
		rest, dropped := kr.without(compromised)
		if len(dropped) == 0 {
			continue
		}
		ks.holding = append(ks.holding, p)
		if len(rest.keys) == 0 {
			ks.actions = append(ks.actions, keyringAction{path: p, action: "deleted", removed: dropped, state: st})
			deleted[p] = true
			continue
		}
		ks.actions = append(ks.actions, keyringAction{path: p, action: "edited", content: rest.encode(), removed: dropped, state: st})
	}
	var linkPaths []string
	for l := range links {
		linkPaths = append(linkPaths, l)
	}
	sort.Strings(linkPaths)
	for _, l := range linkPaths {
		if deleted[links[l]] {
			ks.actions = append(ks.actions, keyringAction{path: l, action: "deleted", symlink: true})
		}
	}
	return ks, nil
}

// RepoKey rotates a repository's signing key.
func (e *Env) RepoKey(ctx context.Context, p Params) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if pm := (&state.Env{Root: e.Root}).DetectPackageManager(); pm != catalog.PackageManagerApt {
		return errors.New("refused: apt.repo_key is only supported on apt hosts")
	}
	if holder := e.Busy(); holder != "" {
		return fmt.Errorf("refused: apt is busy: another process (%s); try again when it's done", holder)
	}
	prefix, _ := parseURIPrefix(p.RepoURIPrefix)
	compromised := p.compromised()

	// The new key, checked by its full fingerprint.
	raw, err := e.Fetch(ctx, p.KeyURL)
	if err != nil {
		return fmt.Errorf("refused: downloading %s: %w", p.KeyURL, err)
	}
	newKey, err := parseKeyring(raw)
	if err != nil {
		return fmt.Errorf("refused: %s isn't an OpenPGP public key: %w", p.KeyURL, err)
	}
	if len(newKey.keys) != 1 {
		return fmt.Errorf("refused: %s holds %d keys (%s); it must hold exactly one", p.KeyURL, len(newKey.keys), strings.Join(newKey.fprs(), ", "))
	}
	if v := newKey.keys[0].version; v != 4 {
		return fmt.Errorf("refused: %s holds a version %d key; only version 4 keys are supported", p.KeyURL, v)
	}
	if got := newKey.keys[0].fpr; got != p.Fpr {
		return fmt.Errorf("refused: %s holds key %s, not %s", p.KeyURL, got, p.Fpr)
	}
	if newKey.keys[0].hasAny(compromised) {
		return fmt.Errorf("refused: %s has a subkey listed as compromised", p.KeyURL)
	}
	newKey.armored = false
	keyBytes := newKey.binary()
	e.say("Downloaded %s: key %s", p.KeyURL, p.Fpr)

	// The sources.
	sp, err := e.planSources(prefix, p.KeyringPath)
	if err != nil {
		return err
	}
	if sp.matched == 0 {
		return fmt.Errorf("refused: no apt source uses %s", p.RepoURIPrefix)
	}
	for _, o := range sp.otherSignedBy {
		if o == p.KeyringPath {
			return fmt.Errorf("refused: %s is also the keyring of sources outside %s", p.KeyringPath, p.RepoURIPrefix)
		}
	}

	// The keyrings.
	res := newResult(p)
	res.SourcesMatched = sp.matched
	res.DuplicatesRemoved = sp.duplicates
	ks, err := e.scanKeyrings(e.trustedKeyrings(append(append([]string{}, sp.signedBy...), sp.otherSignedBy...), p.KeyringPath), p.KeyringPath, compromised)
	if err != nil {
		return err
	}
	res.Unreadable = append(res.Unreadable, ks.unreadable...)
	for f, keys := range sp.inlineKeys {
		for _, k := range keys {
			if kr, err := parseKeyring([]byte(k)); err == nil {
				if _, dropped := kr.without(compromised); len(dropped) > 0 {
					res.InlineCompromised = append(res.InlineCompromised, f)
				}
			}
		}
	}
	sort.Strings(res.InlineCompromised)

	oldKeyring, oldErr := e.readState(p.KeyringPath)
	keyringExists := oldErr == nil
	if oldErr != nil && !errors.Is(oldErr, os.ErrNotExist) {
		return oldErr
	}
	keyringSame := keyringExists && bytes.Equal(oldKeyring.data, keyBytes)
	if keyringSame && len(sp.changed) == 0 && len(ks.actions) == 0 {
		e.say("Nothing to change: every source under %s already uses %s, which holds only %s, and no keyring apt trusts holds a compromised key", p.RepoURIPrefix, p.KeyringPath, p.Fpr)
		e.reportLeftAlone(res)
		e.printResult(res)
		return nil
	}

	// Back up everything first.
	m := Manifest{Created: e.Now().UTC().Format(time.RFC3339), ID: p.ID, Rev: p.Rev, RepoURIPrefix: p.RepoURIPrefix,
		KeyURL: p.KeyURL, Fpr: p.Fpr, KeyringPath: p.KeyringPath, CompromisedFprs: append([]string{}, p.CompromisedFprs...)}
	if m.CompromisedFprs == nil {
		m.CompromisedFprs = []string{}
	}
	dir, err := filebackup.NewDir(e.Root, backupRoot, e.Now())
	if err != nil {
		return fmt.Errorf("backup failed, nothing was changed: %w", err)
	}
	res.Backup = dir
	n := 0
	save := func(path, group string) error {
		n++
		en, err := filebackup.Save(e.Root, dir, strconv.Itoa(n), path, group)
		if err != nil {
			return fmt.Errorf("backup failed, nothing was changed: %w", err)
		}
		m.Entries = append(m.Entries, en)
		return nil
	}
	if !keyringSame {
		if err := save(p.KeyringPath, groupKeyring); err != nil {
			return err
		}
		c := Change{Path: p.KeyringPath, Group: groupKeyring, Action: "created", AfterSHA256: sha(keyBytes)}
		if keyringExists {
			c.Action = "replaced"
			if kr, err := parseKeyring(oldKeyring.data); err == nil {
				_, dropped := kr.without(compromised)
				c.HeldCompromised = len(dropped) > 0
			} else {
				c.HeldCompromised = mayHold(oldKeyring.data, compromised)
			}
		}
		m.Changes = append(m.Changes, c)
	}
	changedSources := make([]string, 0, len(sp.changed))
	for f := range sp.changed {
		changedSources = append(changedSources, f)
	}
	sort.Strings(changedSources)
	for _, f := range changedSources {
		if err := save(f, groupSource); err != nil {
			return err
		}
		m.Changes = append(m.Changes, Change{Path: f, Group: groupSource, Action: "edited", AfterSHA256: sha([]byte(sp.changed[f].content))})
	}
	for _, a := range ks.actions {
		if err := save(a.path, groupTrusted); err != nil {
			return err
		}
		c := Change{Path: a.path, Group: groupTrusted, Action: a.action, RemovedFprs: a.removed, OnlyCompromised: a.action == "deleted"}
		if a.action == "edited" {
			c.AfterSHA256 = sha(a.content)
		}
		m.Changes = append(m.Changes, c)
	}
	if err := filebackup.WriteManifest(dir, m); err != nil {
		return fmt.Errorf("backup failed, nothing was changed: %w", err)
	}
	e.say("Backed up %d path(s) to %s", len(m.Entries), dir)

	putBack := func(cause error) error {
		if err := e.putBack(m, dir, compromised); err != nil {
			return fmt.Errorf("%w; putting things back failed too (backup in %s): %v", cause, dir, err)
		}
		_ = filebackup.MarkRestored(dir, e.Now(), "put back after a failure")
		return fmt.Errorf("%w; the sources files and %s were put back, and keyrings holding a compromised key were left without it (backup in %s)", cause, p.KeyringPath, dir)
	}

	// Write the keyring, the sources, and take the compromised keys out.
	if !keyringSame {
		full := e.path(p.KeyringPath)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return putBack(err)
		}
		if err := filebackup.WriteLike(full, 0o644, owner(), owner(), keyBytes); err != nil {
			return putBack(err)
		}
		if keyringExists {
			res.Keyring = "replaced"
			e.say("Replaced %s with key %s", p.KeyringPath, p.Fpr)
		} else {
			res.Keyring = "created"
			e.say("Wrote key %s to %s", p.Fpr, p.KeyringPath)
		}
	}
	for _, f := range changedSources {
		st := sp.before[f]
		if err := filebackup.WriteLike(e.path(f), st.mode, st.uid, st.gid, []byte(sp.changed[f].content)); err != nil {
			return putBack(err)
		}
		res.SourcesChanged = append(res.SourcesChanged, f)
		e.say("Pointed the entries under %s in %s at %s", p.RepoURIPrefix, f, p.KeyringPath)
	}
	if sp.duplicates > 0 {
		e.say("Dropped %d duplicate entr(ies) under %s", sp.duplicates, p.RepoURIPrefix)
	}
	for _, a := range ks.actions {
		switch a.action {
		case "deleted":
			if err := os.Remove(e.path(a.path)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return putBack(err)
			}
			res.KeyringsDeleted = append(res.KeyringsDeleted, a.path)
			if a.symlink {
				e.say("Removed %s, a link to a keyring this deleted", a.path)
			} else {
				e.say("Deleted %s, which held only compromised key(s) %s", a.path, strings.Join(a.removed, ", "))
			}
		case "edited":
			if err := filebackup.WriteLike(e.path(a.path), a.state.mode, a.state.uid, a.state.gid, a.content); err != nil {
				return putBack(err)
			}
			res.KeyringsEdited = append(res.KeyringsEdited, a.path)
			e.say("Took compromised key(s) %s out of %s, keeping its other keys", strings.Join(a.removed, ", "), a.path)
		}
	}

	// Verify.
	if err := e.verify(ctx, p, prefix, sp.files, &res); err != nil {
		return putBack(err)
	}
	e.reportLeftAlone(res)
	e.printResult(res)
	return nil
}

func (e *Env) reportLeftAlone(res Result) {
	for _, u := range res.Unreadable {
		if u.MayHoldCompromised {
			e.say("Left %s alone: it can't be read as an OpenPGP keyring (%s), and it may hold a compromised key", u.Path, u.Reason)
		} else {
			e.say("Left %s alone: it can't be read as an OpenPGP keyring (%s)", u.Path, u.Reason)
		}
	}
	for _, f := range res.InlineCompromised {
		e.say("Left %s alone: an entry outside the repository has an inline Signed-By key holding a compromised key", f)
	}
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// verify checks the keyring holds the key, every matching source names
// it, apt-get update verifies the repository with it, and no keyring apt
// trusts still holds a compromised key.
func (e *Env) verify(ctx context.Context, p Params, prefix uriPrefix, files []string, res *Result) error {
	b, err := os.ReadFile(e.path(p.KeyringPath))
	if err != nil {
		return fmt.Errorf("verification failed: %w", err)
	}
	if kr, err := parseKeyring(b); err != nil || !kr.has(p.Fpr) || len(kr.keys) != 1 {
		return fmt.Errorf("verification failed: %s doesn't hold exactly key %s", p.KeyringPath, p.Fpr)
	}
	sp, err := e.planSources(prefix, p.KeyringPath)
	if err != nil {
		return fmt.Errorf("verification failed: %w", err)
	}
	if sp.matched == 0 || len(sp.changed) > 0 {
		return fmt.Errorf("verification failed: not every source under %s uses %s", p.RepoURIPrefix, p.KeyringPath)
	}
	for _, f := range files {
		out, code, err := e.refresh(ctx, f)
		if err != nil {
			return fmt.Errorf("verification failed: refreshing %s: %w", f, err)
		}
		related, unrelated := splitAuth(authProblems(out), prefix)
		res.UnrelatedAuth = mergeAuth(res.UnrelatedAuth, unrelated)
		if len(related) > 0 {
			var lines []string
			for _, a := range related {
				lines = append(lines, a.Line)
			}
			return fmt.Errorf("verification failed: apt-get update still can't verify %s:\n%s", p.RepoURIPrefix, strings.Join(lines, "\n"))
		}
		if err := fetched(out, prefix); err != nil {
			return fmt.Errorf("verification failed: refreshing %s (exit status %d): %w", f, code, err)
		}
		e.say("apt-get update verified %s with %s (%s)", p.RepoURIPrefix, p.KeyringPath, f)
	}
	for _, a := range res.UnrelatedAuth {
		e.say("Not this job's: apt-get update can't verify %s (%s)", a.URI, a.Kind)
	}
	ks, err := e.scanKeyrings(e.trustedKeyrings(append(append([]string{}, sp.signedBy...), sp.otherSignedBy...), ""), "", p.compromised())
	if err != nil {
		return fmt.Errorf("verification failed: %w", err)
	}
	if len(ks.holding) > 0 {
		return fmt.Errorf("verification failed: %s still hold(s) a compromised key", strings.Join(ks.holding, ", "))
	}
	return nil
}

// refresh runs apt-get update for one sources file and returns stdout and
// stderr together.
func (e *Env) refresh(ctx context.Context, file string) (string, int, error) {
	var out strings.Builder
	argv := []string{aptGet, "-q", "-o", "Dir::Etc::sourcelist=" + file, "-o", "Dir::Etc::sourceparts=-", "-o", "APT::Get::List-Cleanup=0", "update"}
	code, err := e.Runner.Run(ctx, runner.Command{Argv: argv, Env: aptEnv, Stdout: &out, Stderr: &out})
	if err != nil {
		return "", code, err
	}
	return out.String(), code, nil
}

var (
	uriRe     = regexp.MustCompile(`[a-z][a-z0-9+.-]*://[^\s'"]+`)
	errLineRe = regexp.MustCompile(`^(?:Err|Ign):[0-9]+\s+(\S+)`)
	hitLineRe = regexp.MustCompile(`^(?:Hit|Get):[0-9]+\s+(\S+)`)
)

// authKind classifies an apt-get update line about a signature, or "".
func authKind(line string) string {
	for _, k := range []struct{ needle, kind string }{
		{"NO_PUBKEY", "no_pubkey"}, {"Missing key", "missing_key"}, {"EXPKEYSIG", "expkeysig"},
		{"REVKEYSIG", "revkeysig"}, {"BADSIG", "badsig"}, {"is not signed", "not_signed"},
		{"OpenPGP signature verification failed", "signature"}, {"GPG error", "signature"},
	} {
		if strings.Contains(line, k.needle) {
			return k.kind
		}
	}
	return ""
}

// authProblems finds the lines of apt-get update output saying a
// signature couldn't be verified, each with the URI it concerns: the one
// in the line, or for an indented detail line the one on the Err line
// above it.
func authProblems(out string) []AuthProblem {
	var found []AuthProblem
	lastErr := ""
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if m := errLineRe.FindStringSubmatch(trimmed); m != nil {
			lastErr = m[1]
			continue
		}
		indented := strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")
		if !indented {
			lastErr = ""
		}
		kind := authKind(trimmed)
		if kind == "" {
			continue
		}
		uri := strings.TrimRight(uriRe.FindString(trimmed), ":,.")
		if uri == "" && indented {
			uri = lastErr
		}
		if len(trimmed) > 400 {
			trimmed = strings.ToValidUTF8(trimmed[:400], "") + " …"
		}
		found = mergeAuth(found, []AuthProblem{{URI: uri, Kind: kind, Line: trimmed}})
	}
	return found
}

// mergeAuth adds problems not already listed (by URI and kind), up to
// maxAuthProblems.
func mergeAuth(list, add []AuthProblem) []AuthProblem {
	for _, a := range add {
		dup := false
		for _, x := range list {
			if x.URI == a.URI && (x.Kind == a.Kind || a.Kind == "signature" || x.Kind == "signature") {
				dup = true
				break
			}
		}
		if !dup && len(list) < maxAuthProblems {
			list = append(list, a)
		}
	}
	return list
}

// splitAuth separates the problems with the repository from the rest.
func splitAuth(all []AuthProblem, prefix uriPrefix) (related, unrelated []AuthProblem) {
	for _, a := range all {
		if a.URI != "" && prefix.matches(a.URI) {
			related = append(related, a)
		} else {
			unrelated = append(unrelated, a)
		}
	}
	return related, unrelated
}

// fetched checks apt-get update reached the repository: a Hit or Get line
// for it and no Err line.
func fetched(out string, prefix uriPrefix) error {
	hit := false
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if m := hitLineRe.FindStringSubmatch(line); m != nil && prefix.matches(m[1]) {
			hit = true
		}
		if strings.HasPrefix(line, "Err:") {
			if m := errLineRe.FindStringSubmatch(line); m != nil && prefix.matches(m[1]) {
				return fmt.Errorf("apt-get update failed for %s: %s", m[1], line)
			}
		}
	}
	if !hit {
		return errors.New("apt-get update didn't reach the repository")
	}
	return nil
}

// putBack undoes a failed rotation: the sources files as they were, and
// the keyring at keyring_path as it was, but never with a compromised key
// in it. Keyrings the compromised keys were taken out of stay as they are.
func (e *Env) putBack(m Manifest, dir string, compromised map[string]bool) error {
	var errs []error
	if err := filebackup.Restore(e.Root, m.Entries, dir, map[string]bool{groupSource: true}); err != nil {
		errs = append(errs, err)
	}
	for _, en := range m.Entries {
		if en.Group != groupKeyring {
			continue
		}
		if err := e.restoreKeyring(en, dir, compromised); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// restoreKeyring puts the keyring at keyring_path back as it was, minus
// any compromised key: removed when nothing else is left (or it can't be
// read and may hold one).
func (e *Env) restoreKeyring(en filebackup.Entry, dir string, compromised map[string]bool) error {
	full := e.path(en.Path)
	if en.Kind != "file" {
		return filebackup.Restore(e.Root, []filebackup.Entry{en}, dir, nil)
	}
	b, err := os.ReadFile(filepath.Join(dir, en.Backup))
	if err != nil {
		return err
	}
	kr, perr := parseKeyring(b)
	switch {
	case perr != nil && mayHold(b, compromised):
		e.say("Left %s out: its old content can't be read and may hold a compromised key", en.Path)
		return removeIfThere(full)
	case perr != nil:
	default:
		rest, dropped := kr.without(compromised)
		if len(dropped) > 0 {
			if len(rest.keys) == 0 {
				e.say("Left %s out: its old content held only compromised key(s) %s", en.Path, strings.Join(dropped, ", "))
				return removeIfThere(full)
			}
			b = rest.encode()
			e.say("Put %s back without compromised key(s) %s", en.Path, strings.Join(dropped, ", "))
		}
	}
	return filebackup.WriteLike(full, en.Mode, en.UID, en.GID, b)
}

func removeIfThere(p string) error {
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// RepoKeyRestore puts back the sources files of the newest unrestored
// apt.repo_key backup with that id. The keyring it wrote stays (it only
// holds the new key), and keyrings it took compromised keys out of are
// never put back with them.
func (e *Env) RepoKeyRestore(ctx context.Context, id string) error {
	if err := ValidID(id); err != nil {
		return err
	}
	all, err := filebackup.Unrestored[Manifest](e.Root, backupRoot)
	if err != nil {
		return err
	}
	var b *filebackup.Backup[Manifest]
	for i := range all {
		if all[i].M.ID == id {
			b = &all[i]
			break
		}
	}
	if b == nil {
		e.say("Nothing to put back: no unrestored apt.repo_key backup with id %s", id)
		return nil
	}
	for _, c := range b.M.Changes {
		if c.Group != groupSource {
			continue
		}
		cur, err := os.ReadFile(e.path(c.Path))
		if err != nil || sha(cur) != c.AfterSHA256 {
			return fmt.Errorf("refused: %s has changed since apt.repo_key %s wrote it, so nothing was put back (backup in %s)", c.Path, id, b.Dir)
		}
	}
	if err := filebackup.Restore(e.Root, b.M.Entries, b.Dir, map[string]bool{groupSource: true}); err != nil {
		return fmt.Errorf("putting the sources files back: %w (backup in %s)", err, b.Dir)
	}
	var restored []string
	for _, c := range b.M.Changes {
		switch c.Group {
		case groupSource:
			restored = append(restored, c.Path)
			e.say("Put %s back", c.Path)
		case groupKeyring:
			e.say("Left %s in place: it holds only key %s", c.Path, b.M.Fpr)
		case groupTrusted:
			switch {
			case len(c.RemovedFprs) == 0:
				e.say("Left %s deleted: it linked to a keyring holding only compromised keys", c.Path)
			case c.Action == "deleted":
				e.say("Left %s deleted: it held only compromised key(s) %s", c.Path, strings.Join(c.RemovedFprs, ", "))
			default:
				e.say("Left %s without compromised key(s) %s", c.Path, strings.Join(c.RemovedFprs, ", "))
			}
		}
	}
	if err := filebackup.MarkRestored(b.Dir, e.Now(), ""); err != nil {
		return err
	}
	// Refresh what was put back, for the record only.
	for _, f := range restored {
		out, code, err := e.refresh(ctx, f)
		if err != nil {
			e.say("Couldn't refresh %s: %v", f, err)
			continue
		}
		problems := authProblems(out)
		if code == 0 && len(problems) == 0 {
			e.say("apt-get update for %s passed", f)
			continue
		}
		e.say("apt-get update for %s exited with status %d", f, code)
		for _, a := range problems {
			e.say("  %s", a.Line)
		}
	}
	return nil
}
