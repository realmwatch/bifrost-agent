package nodeops

import (
	"context"
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/realmwatch/bifrost-agent/internal/filebackup"
)

// NodeSource's apt source, one-line or deb822.
var nodesourceFiles = []string{"/etc/apt/sources.list.d/nodesource.list", "/etc/apt/sources.list.d/nodesource.sources"}

var (
	nodesourceRe = regexp.MustCompile(`deb\.nodesource\.com/node_([0-9]+)\.x`)
	debVersionRe = regexp.MustCompile(`^[0-9][A-Za-z0-9.+~:_-]*$`)
)

// nodesourceKeyring is where the switch writes NodeSource's repository
// key, where NodeSource's own setup scripts put it.
const nodesourceKeyring = "/etc/apt/keyrings/nodesource.gpg"

// nodesourceKey is NodeSource's current repository signing key (NSolid
// <nsolid-gpg@nodesource.com>, 6F71 F525 2828 41EE DAF8 51B4 2F59 B5F9
// 9B1B E0B4), dearmored from
// https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key. It signs every
// node_NN.x/dists/nodistro suite. NodeSource's older layout, one suite per
// distribution release (node_16.x jammy), was signed by a different key
// and stops at Node.js 16, so a switch always moves the source to the
// current layout. When NodeSource rotates the key, trusting the new one
// takes an agent release: until then apt refuses the source and the
// switch fails closed and puts everything back.
//
//go:embed nodesource-repo.gpg
var nodesourceKey []byte

// nodesourceSourceFor is NodeSource's current apt source for a major, in
// the form of the file it replaces: one-line (.list) or deb822 (.sources).
func nodesourceSourceFor(file, major string) string {
	uri := "https://deb.nodesource.com/node_" + major + ".x"
	if strings.HasSuffix(file, ".sources") {
		return "Types: deb\nURIs: " + uri + "\nSuites: nodistro\nComponents: main\nSigned-By: " + nodesourceKeyring + "\n"
	}
	return "deb [signed-by=" + nodesourceKeyring + "] " + uri + " nodistro main\n"
}

// defaultManifest is the default switch's backup manifest.
type defaultManifest struct {
	From    string             `json:"from"`
	To      string             `json:"to"`
	Nodejs  string             `json:"nodejs"`
	Entries []filebackup.Entry `json:"entries"`
}

// nodesourceSource finds NodeSource's source file and the majors it names.
func (e *Env) nodesourceSource() (path string, content string, majors map[string]bool, err error) {
	for _, p := range nodesourceFiles {
		b, err := os.ReadFile(e.path(p))
		if err != nil {
			continue
		}
		majors = map[string]bool{}
		for _, line := range strings.Split(string(b), "\n") {
			if isComment(line) {
				continue
			}
			for _, m := range nodesourceRe.FindAllStringSubmatch(line, -1) {
				majors[m[1]] = true
			}
		}
		return p, string(b), majors, nil
	}
	return "", "", nil, fmt.Errorf("refused: no NodeSource apt source (%s)", strings.Join(nodesourceFiles, " or "))
}

// nodejsVersion is the installed nodejs package's version, or "".
func (e *Env) nodejsVersion(ctx context.Context) (string, error) {
	out, _, code, err := e.run(ctx, nil, "/usr/bin/dpkg-query", "-W", "-f", "${db:Status-Abbrev}\t${Version}\n", "nodejs")
	if err != nil {
		return "", err
	}
	if code != 0 {
		return "", nil
	}
	status, version, _ := strings.Cut(strings.TrimSpace(out), "\t")
	if len(status) < 2 || status[1] != 'i' {
		return "", nil
	}
	return version, nil
}

// DefaultSwitch moves the host's NodeSource nodejs from major from to to:
// it points the apt source at node_TO.x and installs nodejs from it, then
// restarts what runs /usr/bin/node. On any failure it puts the source and
// the recorded package version back.
func (e *Env) DefaultSwitch(ctx context.Context, from, to string) error {
	if err := checkMajor(from); err != nil {
		return err
	}
	if err := checkMajor(to); err != nil {
		return err
	}
	if from == to {
		return fmt.Errorf("refused: from and to are the same major")
	}
	if err := e.checkHost(); err != nil {
		return err
	}
	src, _, majors, err := e.nodesourceSource()
	if err != nil {
		return err
	}
	current, err := e.nodeVersion(ctx, e.path(DefaultNode))
	if err != nil {
		return fmt.Errorf("refused: can't tell which Node.js %s is: %w", DefaultNode, err)
	}
	if majorOf(current) == to && majors[to] && !majors[from] {
		e.say("%s is already Node.js v%s from NodeSource's node_%s.x: nothing to do", DefaultNode, current, to)
		return nil
	}
	if !majors[from] || len(majors) != 1 {
		return fmt.Errorf("refused: %s doesn't name deb.nodesource.com/node_%s.x alone", src, from)
	}
	if majorOf(current) != from {
		return fmt.Errorf("refused: %s is v%s, not Node.js %s", DefaultNode, current, from)
	}
	pkgVersion, err := e.nodejsVersion(ctx)
	if err != nil {
		return err
	}
	if pkgVersion == "" || !debVersionRe.MatchString(pkgVersion) {
		return fmt.Errorf("refused: the nodejs package isn't installed, so %s isn't NodeSource's", DefaultNode)
	}
	targets, err := e.targetsFor(ctx, DefaultNode, false)
	if err != nil {
		return err
	}

	dir, err := filebackup.NewDir(e.Root, defaultBackupRoot, e.Now())
	if err != nil {
		return fmt.Errorf("backup failed, nothing was changed: %w", err)
	}
	en, err := filebackup.Save(e.Root, dir, "source", src, "apt")
	if err != nil {
		return fmt.Errorf("backup failed, nothing was changed: %w", err)
	}
	key, err := filebackup.Save(e.Root, dir, "keyring", nodesourceKeyring, "apt")
	if err != nil {
		return fmt.Errorf("backup failed, nothing was changed: %w", err)
	}
	m := defaultManifest{From: from, To: to, Nodejs: pkgVersion, Entries: []filebackup.Entry{en, key}}
	if err := filebackup.WriteManifest(dir, m); err != nil {
		return fmt.Errorf("backup failed, nothing was changed: %w", err)
	}
	e.say("Backed up %s and the installed nodejs %s to %s", src, pkgVersion, e.host(dir))

	fail := func(cause error) error {
		if err := e.putDefaultBack(ctx, dir, m, targets); err != nil {
			return fmt.Errorf("%w; putting Node.js %s back failed too (backup in %s): %v", cause, from, e.host(dir), err)
		}
		return fmt.Errorf("%w; the source and nodejs %s were put back (backup in %s)", cause, pkgVersion, e.host(dir))
	}

	if err := os.MkdirAll(e.path(filepath.Dir(nodesourceKeyring)), 0o755); err != nil {
		return fail(err)
	}
	if err := filebackup.WriteLike(e.path(nodesourceKeyring), 0o644, -1, -1, nodesourceKey); err != nil {
		return fail(err)
	}
	if err := writeSame(e.path(src), []byte(nodesourceSourceFor(src, to))); err != nil {
		return fail(err)
	}
	e.say("%s now names node_%s.x nodistro, signed by NodeSource's key in %s", src, to, nodesourceKeyring)
	if err := e.refreshNodesource(ctx, src); err != nil {
		return fail(err)
	}
	candidate, err := e.nodesourceCandidate(ctx, to)
	if err != nil {
		return fail(err)
	}
	if err := e.aptInstall(ctx, "nodejs="+candidate); err != nil {
		return fail(err)
	}
	now, err := e.nodeVersion(ctx, e.path(DefaultNode))
	if err != nil {
		return fail(err)
	}
	if majorOf(now) != to {
		return fail(fmt.Errorf("%s is v%s after the install, not Node.js %s", DefaultNode, now, to))
	}
	e.say("%s is Node.js v%s", DefaultNode, now)
	if err := e.restart(ctx, targets); err != nil {
		return fail(err)
	}
	if err := e.healthy(ctx, targets); err != nil {
		return fail(err)
	}
	e.say("The host's Node.js is now %s (v%s)", to, now)
	return nil
}

// refreshNodesource refreshes apt's lists for NodeSource's source alone,
// keeping every other list as it is, so another repository that fails
// (a mirror mid-sync, a dead PPA) can't fail the switch or putting it back.
func (e *Env) refreshNodesource(ctx context.Context, src string) error {
	return e.stream(ctx, "apt-get update for "+src, "/usr/bin/apt-get", "-q",
		"-o", "Dir::Etc::sourcelist="+e.path(src), "-o", "Dir::Etc::sourceparts=-", "-o", "APT::Get::List-Cleanup=0", "update")
}

// nodesourceCandidate is the newest nodejs NodeSource's node_MAJOR.x
// source offers, from the refreshed lists. The switch installs exactly
// that version: a plain "install nodejs" never moves to a lower major, so
// switching back (a rollback) would leave the newer one in place.
func (e *Env) nodesourceCandidate(ctx context.Context, major string) (string, error) {
	out, stderr, code, err := e.run(ctx, nil, "/usr/bin/apt-cache", "madison", "nodejs")
	if err != nil {
		return "", err
	}
	if code != 0 {
		return "", fmt.Errorf("apt-cache madison nodejs exited with status %d: %s", code, tail(stderr))
	}
	repo := "deb.nodesource.com/node_" + major + ".x "
	// madison lists the newest version first.
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(line, "|")
		if len(f) != 3 {
			continue
		}
		v := strings.TrimSpace(f[1])
		if strings.Contains(f[2], repo) && strings.HasPrefix(v, major+".") && debVersionRe.MatchString(v) {
			return v, nil
		}
	}
	return "", fmt.Errorf("NodeSource's node_%s.x source offers no nodejs %s.x", major, major)
}

func (e *Env) aptInstall(ctx context.Context, spec string) error {
	return e.stream(ctx, "apt-get install "+spec, "/usr/bin/apt-get", "-q", "-y", "--allow-downgrades",
		"-o", "Dpkg::Options::=--force-confold", "install", spec)
}

// putDefaultBack restores the source, reinstalls the recorded nodejs (or
// the newest the old source has) and restarts what runs it.
func (e *Env) putDefaultBack(ctx context.Context, dir string, m defaultManifest, targets []target) error {
	if err := filebackup.Restore(e.Root, m.Entries, dir, nil); err != nil {
		return err
	}
	// The recorded version may still be installed (the switch failed before
	// installing) or in apt's cache, so a failed refresh doesn't stop the
	// reinstall.
	if err := e.refreshNodesource(ctx, m.Entries[0].Path); err != nil {
		e.say("refreshing NodeSource's source failed (%v); reinstalling nodejs %s from what apt has", err, m.Nodejs)
	}
	if err := e.aptInstall(ctx, "nodejs="+m.Nodejs); err != nil {
		e.say("nodejs %s isn't available any more; installing the newest Node.js %s instead", m.Nodejs, m.From)
		candidate, err := e.nodesourceCandidate(ctx, m.From)
		if err != nil {
			return err
		}
		if err := e.aptInstall(ctx, "nodejs="+candidate); err != nil {
			return err
		}
	}
	if err := e.restart(ctx, targets); err != nil {
		return err
	}
	_ = filebackup.MarkRestored(dir, e.Now(), "the switch failed")
	return nil
}

// writeSame replaces a file's content, keeping its mode and owner.
func writeSame(p string, content []byte) error {
	info, err := os.Lstat(p)
	if err != nil {
		return err
	}
	uid, gid := -1, -1
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		uid, gid = int(st.Uid), int(st.Gid)
	}
	return filebackup.WriteLike(p, uint32(info.Mode().Perm()), uid, gid, content)
}
