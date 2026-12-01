package sshops

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/realmwatch/bifrost-agent/internal/filebackup"
	"github.com/realmwatch/bifrost-agent/internal/runner"
)

const (
	cryptoBackupRoot = "/var/backups/ssh-crypto"
	// commentPrefix marks a line crypto_defaults commented out.
	commentPrefix = "# bifrost: "
	probeTimeout  = 10 * time.Second
	// probeTries is how often a probe that fails is tried, a second apart,
	// while sshd re-executes itself after the reload.
	probeTries = 3
)

// cryptoKeywords maps each algorithm keyword to the sshd -T keyword that
// holds its value.
var cryptoKeywords = map[string]string{
	"kexalgorithms":            "kexalgorithms",
	"ciphers":                  "ciphers",
	"macs":                     "macs",
	"hostkeyalgorithms":        "hostkeyalgorithms",
	"pubkeyacceptedalgorithms": "pubkeyacceptedalgorithms",
	"pubkeyacceptedkeytypes":   "pubkeyacceptedalgorithms",
	"casignaturealgorithms":    "casignaturealgorithms",
}

// Change is one line changed in one file.
type Change = filebackup.Change

// Manifest is what a crypto backup records: the lines it changed and the
// files.
type Manifest = filebackup.LineManifest

// CryptoPlan is what ssh.crypto_defaults would change now, and the earlier
// changes ssh.crypto_restore can still put back.
type CryptoPlan struct {
	Changes    []Change     `json:"changes"`
	FilesRead  int          `json:"files_read"`
	Notes      []string     `json:"notes"`
	Restorable []Restorable `json:"restorable"`
}

// Restorable is one earlier change that ssh.crypto_restore would undo.
type Restorable struct {
	Backup  string   `json:"backup"`
	Changes []Change `json:"changes"`
}

// weakAdds lists the algorithms a value enables beyond defaults: a "+" or
// "^" list adds its algorithms to the defaults (at the end or the front),
// a "-" list only removes, and any other list replaces them.
func weakAdds(value string, defaults []string) []string {
	if value == "" || value[0] == '-' {
		return nil
	}
	if value[0] == '+' || value[0] == '^' {
		value = value[1:]
	}
	def := map[string]bool{}
	for _, d := range defaults {
		def[d] = true
	}
	var out []string
	for _, n := range strings.Split(value, ",") {
		if n = strings.TrimSpace(n); n != "" && !def[n] {
			out = append(out, n)
		}
	}
	return out
}

// defaults is what sshd -T reports with no configuration but one of the
// host keys sshd uses: OpenSSH's compiled-in defaults.
func (e *Env) defaults(ctx context.Context, eff effective) (effective, error) {
	keys := eff["hostkey"]
	if len(keys) == 0 {
		return nil, fmt.Errorf("sshd -T lists no host key")
	}
	return e.sshdT(ctx, "-f", "/dev/null", "-o", "HostKey="+keys[0])
}

// cryptoPlan reads sshd's configuration and works out which lines to
// comment out: each algorithm line that enables an algorithm outside
// OpenSSH's defaults for its keyword, Match blocks included. Files outside
// /etc/ssh (a system crypto policy, for example) are left alone.
func (e *Env) cryptoPlan(ctx context.Context) (*config, []filebackup.Edit, []Change, []string, error) {
	c, err := load(e.Root)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	eff, err := e.sshdT(ctx, matchArgs...)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	defs, err := e.defaults(ctx, eff)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	var notes []string
	edits := map[*file][]int{}
	for _, l := range c.lines {
		key, ok := cryptoKeywords[l.keyword]
		if !ok {
			continue
		}
		def := defs[key]
		if len(def) == 0 && key == "pubkeyacceptedalgorithms" {
			def = defs["pubkeyacceptedkeytypes"]
		}
		where := fmt.Sprintf("%s:%d", l.file.path, l.index+1)
		if len(def) == 0 {
			notes = append(notes, fmt.Sprintf("%s: sshd -T reports no default for %s, so the line is left alone", where, l.keyword))
			continue
		}
		adds := weakAdds(l.value, strings.Split(def[0], ","))
		if len(adds) == 0 {
			continue
		}
		in := ""
		if l.match != "" {
			in = " (under " + l.match + ")"
		}
		if !strings.HasPrefix(e.hostPath(l.file.real), sshDir+"/") {
			notes = append(notes, fmt.Sprintf("%s%s enables %s, outside OpenSSH's defaults, but the file is %s, outside %s, so it is left alone", where, in, strings.Join(adds, ", "), e.hostPath(l.file.real), sshDir))
			continue
		}
		notes = append(notes, fmt.Sprintf("%s%s enables %s, outside OpenSSH's defaults", where, in, strings.Join(adds, ", ")))
		edits[l.file] = append(edits[l.file], l.index)
	}
	var files []filebackup.Edit
	var changes []Change
	for _, f := range c.files {
		idx := edits[f]
		if len(idx) == 0 {
			continue
		}
		lines := append([]string(nil), f.lines...)
		for _, i := range idx {
			lines[i] = commentPrefix + lines[i]
		}
		content := []byte(strings.Join(lines, "\n"))
		fe, err := filebackup.StatEdit(f.path, f.real, f.content)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		fe.New = content
		files = append(files, fe)
		changes = append(changes, filebackup.LineChanges(f.path, f.content, content)...)
	}
	return c, files, changes, notes, nil
}

// CryptoPlanFor reports what CryptoDefaults would change and what
// CryptoRestore would put back, changing nothing.
func (e *Env) CryptoPlanFor(ctx context.Context) (*CryptoPlan, error) {
	c, _, changes, notes, err := e.cryptoPlan(ctx)
	if err != nil {
		return nil, err
	}
	backups, err := filebackup.Unrestored[Manifest](e.Root, cryptoBackupRoot)
	if err != nil {
		return nil, err
	}
	p := &CryptoPlan{Changes: changes, FilesRead: len(c.files), Notes: notes, Restorable: []Restorable{}}
	if p.Changes == nil {
		p.Changes = []Change{}
	}
	if p.Notes == nil {
		p.Notes = []string{}
	}
	for _, b := range backups {
		p.Restorable = append(p.Restorable, Restorable{Backup: filepath.Base(b.Dir), Changes: b.M.Changes})
	}
	return p, nil
}

// CryptoDefaults comments out every sshd_config line (Includes and Match
// blocks too) that enables an algorithm outside OpenSSH's defaults, backing
// up each file first, then runs sshd -t, reloads sshd and checks that every
// listen address still offers each host key and gets as far as
// authentication. If any step fails, every file is put back, sshd -t runs
// and sshd is reloaded.
func (e *Env) CryptoDefaults(ctx context.Context) error {
	if _, err := os.Stat(e.path(sshdBin)); err != nil {
		return fmt.Errorf("refused: no sshd at %s", sshdBin)
	}
	if err := e.check(ctx, "sshd -t", sshdBin, "-t"); err != nil {
		return fmt.Errorf("refused, nothing was changed: sshd's configuration already fails its test, so fix that first: %w", err)
	}
	c, files, changes, notes, err := e.cryptoPlan(ctx)
	if err != nil {
		return err
	}
	for _, n := range notes {
		e.say("%s", n)
	}
	if len(changes) == 0 {
		e.say("sshd enables no algorithm outside OpenSSH's defaults in the %d files it reads: nothing to change", len(c.files))
		return nil
	}
	dir, err := filebackup.NewDir(e.Root, cryptoBackupRoot, e.Now())
	if err == nil {
		err = filebackup.SaveLines(dir, Manifest{Created: e.Now().UTC().Format(time.RFC3339), Changes: changes, Files: files})
	}
	if err != nil {
		return fmt.Errorf("backup failed, nothing was changed: %w", err)
	}
	e.say("Backed up %d file(s) to %s", len(files), dir)
	filebackup.PrintDiff(e.Out, changes)
	fail := func(cause error) error {
		perr := e.putBack(ctx, files)
		// Nothing is left changed, so there's nothing to restore later.
		_ = filebackup.MarkRestored(dir, e.Now(), "put back after a failure")
		if perr != nil {
			return fmt.Errorf("%w; putting the files back failed too (backup in %s): %v", cause, dir, perr)
		}
		return fmt.Errorf("%w; every file was put back (backup in %s)", cause, dir)
	}
	if err := filebackup.WriteEdits(files, false); err != nil {
		return fail(err)
	}
	if err := e.check(ctx, "sshd -t", sshdBin, "-t"); err != nil {
		return fail(err)
	}
	if err := e.reload(ctx); err != nil {
		return fail(err)
	}
	if err := e.verifySSH(ctx); err != nil {
		return fail(err)
	}
	e.say("sshd uses OpenSSH's default algorithms: %d line(s) in %d file(s) commented out, sshd -t passed, sshd reloaded and every listen address offers its host keys", len(changes), len(files))
	return nil
}

// CryptoRestore puts back exactly the lines earlier CryptoDefaults runs
// commented out, newest first, then runs sshd -t and reloads. It refuses,
// changing nothing, if any of those lines has changed since.
func (e *Env) CryptoRestore(ctx context.Context) error {
	backups, err := filebackup.Unrestored[Manifest](e.Root, cryptoBackupRoot)
	if err != nil {
		return err
	}
	if len(backups) == 0 {
		e.say("No sshd algorithm change to put back: nothing to do")
		return nil
	}
	files, n, problems, err := filebackup.LinesBack(e.Root, backups)
	if err != nil {
		return err
	}
	if len(problems) > 0 {
		return fmt.Errorf("refused, nothing was changed: %s", strings.Join(problems, "; "))
	}
	if err := e.check(ctx, "sshd -t", sshdBin, "-t"); err != nil {
		return fmt.Errorf("refused, nothing was changed: sshd's configuration already fails its test, so fix that first: %w", err)
	}
	fail := func(cause error) error {
		if err := e.putBack(ctx, files); err != nil {
			return fmt.Errorf("%w; putting the files back failed too: %v", cause, err)
		}
		return fmt.Errorf("%w; every file was put back as it was", cause)
	}
	if err := filebackup.WriteEdits(files, false); err != nil {
		return fail(err)
	}
	if err := e.check(ctx, "sshd -t", sshdBin, "-t"); err != nil {
		return fail(err)
	}
	if err := e.reload(ctx); err != nil {
		return fail(err)
	}
	for _, b := range backups {
		if err := filebackup.MarkRestored(b.Dir, e.Now(), ""); err != nil {
			return fmt.Errorf("the lines are back, but marking %s restored failed: %w", b.Dir, err)
		}
		filebackup.PrintDiff(e.Out, filebackup.Reversed(b.M.Changes))
	}
	e.say("sshd's algorithm settings are back as they were: %d line(s) restored, sshd -t passed and sshd reloaded", n)
	return nil
}

var hostKeyFileRe = regexp.MustCompile(`ssh_host_([a-z0-9]+)_key$`)

// keyType is the ssh-keyscan -t type of a host key: from its .pub file,
// or else its file name.
func (e *Env) keyType(path string) string {
	if b, err := os.ReadFile(e.path(path + ".pub")); err == nil {
		alg, _, _ := strings.Cut(strings.TrimSpace(string(b)), " ")
		switch {
		case alg == "ssh-rsa":
			return "rsa"
		case alg == "ssh-ed25519":
			return "ed25519"
		case alg == "ssh-dss":
			return "dsa"
		case strings.HasPrefix(alg, "ecdsa-sha2-"):
			return "ecdsa"
		}
	}
	if m := hostKeyFileRe.FindStringSubmatch(path); m != nil {
		return m[1]
	}
	return ""
}

// offered says whether hostkeyalgorithms lets sshd offer a key of this
// type, so ssh-keyscan should find it.
func offered(typ string, algs []string) bool {
	for _, a := range algs {
		switch typ {
		case "rsa":
			if a == "ssh-rsa" || a == "rsa-sha2-256" || a == "rsa-sha2-512" {
				return true
			}
		case "ecdsa":
			if strings.HasPrefix(a, "ecdsa-sha2-") && !strings.Contains(a, "-cert-") {
				return true
			}
		case "ed25519":
			if a == "ssh-ed25519" {
				return true
			}
		case "dsa":
			if a == "ssh-dss" {
				return true
			}
		}
	}
	return false
}

// listenTarget turns a ListenAddress from sshd -T into a host and port to
// connect to: 0.0.0.0 is 127.0.0.1 and :: is ::1.
func listenTarget(a string) (string, string, bool) {
	a, _, _ = strings.Cut(a, " ")
	var host, port string
	if strings.HasPrefix(a, "[") {
		i := strings.Index(a, "]:")
		if i < 0 {
			return "", "", false
		}
		host, port = a[1:i], a[i+2:]
	} else {
		var ok bool
		if host, port, ok = strings.Cut(a, ":"); !ok {
			return "", "", false
		}
	}
	switch host {
	case "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	return host, port, true
}

// verifySSH checks every listen address sshd -T reports: ssh-keyscan finds
// each host key type sshd offers, and ssh without credentials gets as far
// as "Permission denied", which takes a key exchange, a cipher, a MAC and a
// host key both sides accept.
func (e *Env) verifySSH(ctx context.Context) error {
	e.sleep(time.Second)
	eff, err := e.sshdT(ctx, matchArgs...)
	if err != nil {
		return err
	}
	var algs []string
	for _, v := range eff["hostkeyalgorithms"] {
		algs = append(algs, strings.Split(v, ",")...)
	}
	var types []string
	seenType := map[string]bool{}
	for _, k := range eff["hostkey"] {
		t := e.keyType(k)
		if t == "" || seenType[t] || !offered(t, algs) {
			continue
		}
		seenType[t] = true
		types = append(types, t)
	}
	var problems []string
	seen := map[string]bool{}
	for _, la := range eff["listenaddress"] {
		host, port, ok := listenTarget(la)
		if !ok || seen[host+" "+port] {
			continue
		}
		seen[host+" "+port] = true
		var found []string
		for _, t := range types {
			if e.retry(func() bool { return e.keyscan(ctx, host, port, t) }) {
				found = append(found, t)
			} else {
				problems = append(problems, fmt.Sprintf("ssh-keyscan found no %s key at %s port %s", t, host, port))
			}
		}
		keys := strings.Join(found, ", ")
		if keys == "" {
			keys = "none"
		}
		var msg string
		if e.retry(func() bool { msg = e.authProbe(ctx, host, port); return strings.Contains(msg, "Permission denied") }) {
			e.say("  %s port %s: host keys %s, and ssh reaches authentication (Permission denied)", host, port, keys)
		} else {
			e.say("  %s port %s: host keys %s, but ssh failed: %s", host, port, keys, msg)
			problems = append(problems, fmt.Sprintf("ssh to %s port %s didn't reach authentication: %s", host, port, msg))
		}
	}
	if len(seen) == 0 {
		problems = append(problems, "sshd -T lists no listen address to check")
	}
	if len(problems) > 0 {
		return fmt.Errorf("the SSH check failed: %s", strings.Join(problems, "; "))
	}
	return nil
}

func (e *Env) retry(probe func() bool) bool {
	for try := 1; ; try++ {
		if probe() {
			return true
		}
		if try == probeTries {
			return false
		}
		e.sleep(time.Second)
	}
}

func (e *Env) keyscan(ctx context.Context, host, port, typ string) bool {
	pctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	var out strings.Builder
	_, _ = e.Runner.Run(pctx, runner.Command{Argv: []string{keyscanBin, "-T", "5", "-p", port, "-t", typ, host}, Stdout: &out})
	for _, l := range strings.Split(out.String(), "\n") {
		if l != "" && !strings.HasPrefix(l, "#") && len(strings.Fields(l)) >= 3 {
			return true
		}
	}
	return false
}

// authProbe connects without any credentials and returns ssh's last error
// line. It reads no ssh_config, so the host's client settings can't
// change what it offers.
func (e *Env) authProbe(ctx context.Context, host, port string) string {
	pctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	var out strings.Builder
	argv := []string{sshBin, "-F", "none", "-o", "BatchMode=yes", "-o", "PreferredAuthentications=none",
		"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=5",
		"-p", port, "nobody@" + host, "true"}
	if _, err := e.Runner.Run(pctx, runner.Command{Argv: argv, Stdout: &out, Stderr: &out}); err != nil {
		return err.Error()
	}
	return lastLines(out.String(), 1)
}
