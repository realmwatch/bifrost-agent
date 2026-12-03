package sshops

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/realmwatch/bifrost-agent/internal/filebackup"
	"github.com/realmwatch/bifrost-agent/internal/runner"
)

const (
	pqBackupRoot = "/var/backups/ssh-pq"
	// pqDropIn is where ssh.pq_kex adds KexAlgorithms when sshd_config sets
	// none and OpenSSH's defaults have no post-quantum key exchange. It
	// sorts first, so sshd reads it before the other drop-ins.
	pqDropIn = "/etc/ssh/sshd_config.d/00-bifrost-pq-kex.conf"

	kexMLKEM       = "mlkem768x25519-sha256"
	kexSNTRUP      = "sntrup761x25519-sha512@openssh.com"
	kexSNTRUPAlias = "sntrup761x25519-sha512"
)

var (
	opensshVersionRe = regexp.MustCompile(`OpenSSH_([0-9]+)\.([0-9]+)`)
	pqKexNames       = map[string]bool{kexMLKEM: true, kexSNTRUP: true, kexSNTRUPAlias: true}
)

// PQManifest is what an ssh.pq_kex backup records: the lines it changed,
// the files, and the files it created.
type PQManifest struct {
	filebackup.LineManifest
	Created []CreatedFile `json:"created,omitempty"`
}

// CreatedFile is a file ssh.pq_kex created, with what it wrote.
type CreatedFile struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// PQPlan is what ssh.pq_kex would change now, and the earlier changes
// ssh.pq_kex_restore can still put back.
type PQPlan struct {
	OpenSSH    string        `json:"openssh_version"`
	Changes    []Change      `json:"changes"`
	Created    []CreatedFile `json:"created"`
	FilesRead  int           `json:"files_read"`
	Notes      []string      `json:"notes"`
	Restorable []Restorable  `json:"restorable"`
}

// opensshVersion reads OpenSSH's major and minor version from ssh -V
// (which prints to stderr). The client and server come from the same
// OpenSSH release.
func (e *Env) opensshVersion(ctx context.Context) ([2]int, error) {
	var out strings.Builder
	if _, err := e.Runner.Run(ctx, runner.Command{Argv: []string{sshBin, "-V"}, Stdout: &out, Stderr: &out}); err != nil {
		return [2]int{}, fmt.Errorf("ssh -V: %w", err)
	}
	m := opensshVersionRe.FindStringSubmatch(out.String())
	if m == nil {
		return [2]int{}, fmt.Errorf("couldn't read OpenSSH's version from ssh -V: %q", lastLines(out.String(), 2))
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	return [2]int{major, minor}, nil
}

func atLeast(v [2]int, major, minor int) bool {
	return v[0] > major || v[0] == major && v[1] >= minor
}

// pqNames are the post-quantum key exchanges this OpenSSH has, best first:
// mlkem768x25519-sha256 from 9.9, sntrup761x25519-sha512@openssh.com from
// 8.5.
func pqNames(v [2]int) []string {
	if atLeast(v, 9, 9) {
		return []string{kexMLKEM, kexSNTRUP}
	}
	if atLeast(v, 8, 5) {
		return []string{kexSNTRUP}
	}
	return nil
}

func splitList(s string) []string {
	var out []string
	for _, n := range strings.Split(s, ",") {
		if n = strings.TrimSpace(n); n != "" {
			out = append(out, n)
		}
	}
	return out
}

// withFirst is names, then the items that aren't among them, in order and
// without duplicates.
func withFirst(names, items []string) []string {
	out := append([]string(nil), names...)
	seen := map[string]bool{}
	for _, n := range names {
		seen[n] = true
	}
	for _, it := range items {
		if !seen[it] {
			seen[it] = true
			out = append(out, it)
		}
	}
	return out
}

// pqKexValue works out a KexAlgorithms value that offers the post-quantum
// names first, from the current one:
//   - a plain list (it replaces the defaults) gets them in front;
//   - "^list" (in front of the defaults) gets them in front too;
//   - "+list" (after the defaults) becomes "^names,list": the same set of
//     algorithms with the names added (the client's order picks the
//     algorithm, not the server's);
//   - "-list" (removed from the defaults) drops every entry that removes
//     one of them. From 9.0 the defaults hold them, so that is enough, and
//     an empty list means the line goes (comment is true). Before 9.0 the
//     defaults don't, so it becomes an explicit list: the names, then
//     what sshd uses now (effective).
//
// It returns the value unchanged when there is nothing to do.
func pqKexValue(value string, v [2]int, effective []string) (string, bool) {
	names := pqNames(v)
	if value == "" {
		return value, false
	}
	switch value[0] {
	case '^':
		return "^" + strings.Join(withFirst(names, splitList(value[1:])), ","), false
	case '+':
		return "^" + strings.Join(withFirst(names, splitList(value[1:])), ","), false
	case '-':
		var kept []string
		for _, pattern := range splitList(value[1:]) {
			removes := false
			for _, n := range names {
				if ok, _ := filepath.Match(pattern, n); ok {
					removes = true
				}
			}
			if !removes {
				kept = append(kept, pattern)
			}
		}
		if !atLeast(v, 9, 0) {
			return strings.Join(withFirst(names, effective), ","), false
		}
		if len(kept) == 0 {
			return value, true
		}
		return "-" + strings.Join(kept, ","), false
	}
	return strings.Join(withFirst(names, splitList(value)), ","), false
}

// rewriteValue replaces a configuration line's value, keeping its
// indentation and keyword as written.
func rewriteValue(l, value string) string {
	indent := l[:len(l)-len(strings.TrimLeft(l, " \t"))]
	rest := strings.TrimLeft(l, " \t")
	kw := rest
	if i := strings.IndexAny(rest, " \t="); i >= 0 {
		kw = rest[:i]
	}
	return indent + kw + " " + value
}

// pqPlan works out the change: the first KexAlgorithms sshd reads (the
// first value obtained wins; one under Match isn't allowed) is rewritten
// in place to offer the post-quantum names first, or, with no
// KexAlgorithms before OpenSSH 9.0 (whose defaults have none), a drop-in
// adds "KexAlgorithms ^sntrup761x25519-sha512@openssh.com". done says why
// nothing needs changing.
func (e *Env) pqPlan(ctx context.Context) (c *config, v [2]int, files []filebackup.Edit, changes []Change, created []CreatedFile, notes []string, done string, err error) {
	if c, err = load(e.Root); err != nil {
		return
	}
	if v, err = e.opensshVersion(ctx); err != nil {
		return
	}
	vs := fmt.Sprintf("%d.%d", v[0], v[1])
	if !atLeast(v, 8, 5) {
		err = fmt.Errorf("refused, nothing was changed: OpenSSH %s has no post-quantum key exchange; it needs 8.5 or newer", vs)
		return
	}
	names := pqNames(v)
	var first *line
	for i := range c.lines {
		l := &c.lines[i]
		if l.keyword == "kexalgorithms" && l.match == "" {
			first = l
			break
		}
	}
	if first == nil {
		if atLeast(v, 9, 0) {
			done = fmt.Sprintf("sshd sets no KexAlgorithms, and OpenSSH %s's defaults already include post-quantum key exchange: nothing to change", vs)
			return
		}
		var where string
		if where, err = e.dropInSafe(c); err != nil {
			return
		}
		content := "# Added by bifrost ssh.pq_kex; ssh.pq_kex_restore removes it.\nKexAlgorithms ^" + strings.Join(names, ",") + "\n"
		created = []CreatedFile{{Path: pqDropIn, Content: content}}
		notes = append(notes, fmt.Sprintf("sshd sets no KexAlgorithms and OpenSSH %s's defaults have no post-quantum key exchange, so %s adds KexAlgorithms ^%s (read through %s)", vs, pqDropIn, strings.Join(names, ","), where))
		return
	}
	where := fmt.Sprintf("%s:%d", first.file.path, first.index+1)
	if !strings.HasPrefix(e.hostPath(first.file.real), sshDir+"/") {
		err = fmt.Errorf("refused, nothing was changed: the KexAlgorithms sshd uses is at %s, in %s, outside %s (a system crypto policy?), so it is left alone", where, e.hostPath(first.file.real), sshDir)
		return
	}
	var current []string
	if strings.HasPrefix(first.value, "-") && !atLeast(v, 9, 0) {
		eff, terr := e.sshdT(ctx, matchArgs...)
		if terr != nil {
			err = terr
			return
		}
		if len(eff["kexalgorithms"]) == 0 {
			err = fmt.Errorf("sshd -T reports no kexalgorithms")
			return
		}
		current = splitList(eff["kexalgorithms"][0])
	}
	value, comment := pqKexValue(first.value, v, current)
	lines := append([]string(nil), first.file.lines...)
	switch {
	case comment:
		lines[first.index] = commentPrefix + lines[first.index]
		notes = append(notes, fmt.Sprintf("%s: KexAlgorithms %s only removes post-quantum key exchange from OpenSSH's defaults, so it is commented out", where, first.value))
	case value == first.value:
		done = fmt.Sprintf("the KexAlgorithms sshd uses (%s) already offers %s first: nothing to change", where, strings.Join(names, ", "))
		return
	default:
		lines[first.index] = rewriteValue(lines[first.index], value)
		notes = append(notes, fmt.Sprintf("%s: KexAlgorithms %s becomes %s", where, first.value, value))
	}
	content := []byte(strings.Join(lines, "\n"))
	fe, serr := filebackup.StatEdit(first.file.path, first.file.real, first.file.content)
	if serr != nil {
		err = serr
		return
	}
	fe.New = content
	files = []filebackup.Edit{fe}
	changes = filebackup.LineChanges(first.file.path, first.file.content, content)
	for _, l := range c.lines {
		if l.keyword == "kexalgorithms" && (l.file != first.file || l.index != first.index) && l.match == "" {
			notes = append(notes, fmt.Sprintf("%s:%d: a later KexAlgorithms is ignored by sshd (the first one wins) and left alone", l.file.path, l.index+1))
		}
	}
	return
}

// dropInSafe checks that sshd reads pqDropIn outside any Match block: an
// Include outside Match names a pattern it matches, and no file that
// pattern reads before it has a Match line. It returns the Include.
func (e *Env) dropInSafe(c *config) (string, error) {
	for _, l := range c.lines {
		if l.keyword != "include" || l.match != "" {
			continue
		}
		for _, pattern := range strings.Fields(l.value) {
			if !filepath.IsAbs(pattern) {
				pattern = filepath.Join(sshDir, pattern)
			}
			if ok, _ := filepath.Match(pattern, pqDropIn); !ok {
				continue
			}
			matches, _ := filepath.Glob(filepath.Join(e.Root, pattern))
			safe := true
			for _, m := range matches {
				if e.hostPath(m) >= pqDropIn {
					continue
				}
				for _, other := range c.lines {
					if other.keyword == "match" && e.hostPath(other.file.real) == e.hostPath(m) {
						safe = false
					}
				}
			}
			if safe {
				return fmt.Sprintf("%s:%d Include %s", l.file.path, l.index+1, l.value), nil
			}
		}
	}
	return "", fmt.Errorf("refused, nothing was changed: sshd sets no KexAlgorithms and no Include outside a Match block reads %s first, so there is nowhere safe to add one; add KexAlgorithms ^%s at the top of %s by hand", pqDropIn, kexSNTRUP, mainConfig)
}

// PQPlanFor reports what PQKex would change and what PQKexRestore would
// put back, changing nothing.
func (e *Env) PQPlanFor(ctx context.Context) (*PQPlan, error) {
	c, v, _, changes, created, notes, done, err := e.pqPlan(ctx)
	if err != nil {
		return nil, err
	}
	backups, err := filebackup.Unrestored[PQManifest](e.Root, pqBackupRoot)
	if err != nil {
		return nil, err
	}
	p := &PQPlan{OpenSSH: fmt.Sprintf("%d.%d", v[0], v[1]), Changes: changes, Created: created, FilesRead: len(c.files), Notes: notes, Restorable: []Restorable{}}
	if p.Changes == nil {
		p.Changes = []Change{}
	}
	if p.Created == nil {
		p.Created = []CreatedFile{}
	}
	if done != "" {
		p.Notes = append(p.Notes, done)
	}
	if p.Notes == nil {
		p.Notes = []string{}
	}
	for _, b := range backups {
		ch := b.M.Changes
		for _, cf := range b.M.Created {
			ch = append(ch, Change{File: cf.Path, Before: "", After: strings.TrimSpace(cf.Content)})
		}
		p.Restorable = append(p.Restorable, Restorable{Backup: filepath.Base(b.Dir), Changes: ch})
	}
	return p, nil
}

// PQKex makes sshd offer post-quantum key exchange first, backing up the
// file it changes. Unless sshd -t, the reload and the SSH probes (a
// connection with only the post-quantum key exchange among them) pass,
// everything is put back, sshd -t runs and sshd is reloaded.
func (e *Env) PQKex(ctx context.Context) error {
	if _, err := os.Stat(e.path(sshdBin)); err != nil {
		return fmt.Errorf("refused: no sshd at %s", sshdBin)
	}
	if err := e.check(ctx, "sshd -t", sshdBin, "-t"); err != nil {
		return fmt.Errorf("refused, nothing was changed: sshd's configuration already fails its test, so fix that first: %w", err)
	}
	_, v, files, changes, created, notes, done, err := e.pqPlan(ctx)
	if err != nil {
		return err
	}
	for _, n := range notes {
		e.say("%s", n)
	}
	if done != "" {
		e.say("%s", done)
		return nil
	}
	kex := pqNames(v)[0]
	dir, err := filebackup.NewDir(e.Root, pqBackupRoot, e.Now())
	if err == nil {
		m := PQManifest{LineManifest: filebackup.LineManifest{Created: e.Now().UTC().Format(time.RFC3339), Changes: changes, Files: files}, Created: created}
		err = savePQ(dir, m)
	}
	if err != nil {
		return fmt.Errorf("backup failed, nothing was changed: %w", err)
	}
	e.say("Backed up %d file(s) to %s", len(files), dir)
	filebackup.PrintDiff(e.Out, changes)
	for _, cf := range created {
		e.say("+++ %s (new)\n%s", cf.Path, cf.Content)
	}
	fail := func(cause error) error {
		var errs []error
		for _, cf := range created {
			if err := os.Remove(e.path(cf.Path)); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
		}
		if err := e.putBack(ctx, files); err != nil {
			errs = append(errs, err)
		}
		_ = filebackup.MarkRestored(dir, e.Now(), "put back after a failure")
		if perr := errors.Join(errs...); perr != nil {
			return fmt.Errorf("%w; putting the files back failed too (backup in %s): %v", cause, dir, perr)
		}
		return fmt.Errorf("%w; every file was put back (backup in %s)", cause, dir)
	}
	if err := filebackup.WriteEdits(files, false); err != nil {
		return fail(err)
	}
	for _, cf := range created {
		if err := writeNew(e.path(cf.Path), cf.Content); err != nil {
			return fail(fmt.Errorf("writing %s: %w", cf.Path, err))
		}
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
	if err := e.verifyKex(ctx, kex); err != nil {
		return fail(err)
	}
	e.say("sshd offers post-quantum key exchange first (%s): %d line(s) changed and %d file(s) created, sshd -t passed, sshd reloaded and every listen address negotiates %s", strings.Join(pqNames(v), ", "), len(changes), len(created), kex)
	return nil
}

func savePQ(dir string, m PQManifest) error {
	if err := filebackup.SaveLines(dir, m.LineManifest); err != nil {
		return err
	}
	return filebackup.WriteManifest(dir, m)
}

// writeNew creates a file 0644 that must not exist yet.
func writeNew(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(content); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}

// verifyKex checks sshd -T lists kex among its key exchanges and that, on
// every listen address, ssh offering only kex gets as far as "Permission
// denied".
func (e *Env) verifyKex(ctx context.Context, kex string) error {
	eff, err := e.sshdT(ctx, matchArgs...)
	if err != nil {
		return err
	}
	found := false
	for _, v := range eff["kexalgorithms"] {
		for _, n := range splitList(v) {
			found = found || n == kex
		}
	}
	if !found {
		return fmt.Errorf("the SSH check failed: sshd -T doesn't list %s among its key exchanges", kex)
	}
	var problems []string
	seen := map[string]bool{}
	for _, la := range eff["listenaddress"] {
		host, port, ok := listenTarget(la)
		if !ok || seen[host+" "+port] {
			continue
		}
		seen[host+" "+port] = true
		var msg string
		if e.retry(func() bool { msg = e.kexProbe(ctx, host, port, kex); return strings.Contains(msg, "Permission denied") }) {
			e.say("  %s port %s: ssh with only %s reaches authentication (Permission denied)", host, port, kex)
		} else {
			e.say("  %s port %s: ssh with only %s failed: %s", host, port, kex, msg)
			problems = append(problems, fmt.Sprintf("ssh to %s port %s with only %s didn't reach authentication: %s", host, port, kex, msg))
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("the SSH check failed: %s", strings.Join(problems, "; "))
	}
	return nil
}

// kexProbe is authProbe offering only one key exchange.
func (e *Env) kexProbe(ctx context.Context, host, port, kex string) string {
	pctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	var out strings.Builder
	argv := []string{sshBin, "-F", "none", "-o", "BatchMode=yes", "-o", "PreferredAuthentications=none",
		"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "ConnectTimeout=5",
		"-o", "KexAlgorithms=" + kex, "-p", port, "nobody@" + host, "true"}
	if _, err := e.Runner.Run(pctx, runner.Command{Argv: argv, Stdout: &out, Stderr: &out}); err != nil {
		return err.Error()
	}
	return lastLines(out.String(), 1)
}

// PQKexRestore puts back exactly the lines earlier PQKex runs changed and
// removes the files they created, newest first, then runs sshd -t and
// reloads. It refuses, changing nothing, if any of those lines or files
// has changed since.
func (e *Env) PQKexRestore(ctx context.Context) error {
	backups, err := filebackup.Unrestored[PQManifest](e.Root, pqBackupRoot)
	if err != nil {
		return err
	}
	if len(backups) == 0 {
		e.say("No post-quantum key exchange change to put back: nothing to do")
		return nil
	}
	lineBackups := make([]filebackup.Backup[filebackup.LineManifest], len(backups))
	var problems []string
	var remove []CreatedFile
	for i, b := range backups {
		lineBackups[i] = filebackup.Backup[filebackup.LineManifest]{Dir: b.Dir, M: b.M.LineManifest}
		for _, cf := range b.M.Created {
			got, err := os.ReadFile(e.path(cf.Path))
			switch {
			case errors.Is(err, os.ErrNotExist):
				// Already gone.
			case err != nil:
				return err
			case string(got) != cf.Content:
				problems = append(problems, fmt.Sprintf("%s has changed since", cf.Path))
			default:
				remove = append(remove, cf)
			}
		}
	}
	files, n, lineProblems, err := filebackup.LinesBack(e.Root, lineBackups)
	if err != nil {
		return err
	}
	problems = append(problems, lineProblems...)
	if len(problems) > 0 {
		return fmt.Errorf("refused, nothing was changed: %s", strings.Join(problems, "; "))
	}
	if err := e.check(ctx, "sshd -t", sshdBin, "-t"); err != nil {
		return fmt.Errorf("refused, nothing was changed: sshd's configuration already fails its test, so fix that first: %w", err)
	}
	fail := func(cause error) error {
		var errs []error
		for _, cf := range remove {
			if err := writeNew(e.path(cf.Path), cf.Content); err != nil && !errors.Is(err, os.ErrExist) {
				errs = append(errs, err)
			}
		}
		if err := e.putBack(ctx, files); err != nil {
			errs = append(errs, err)
		}
		if perr := errors.Join(errs...); perr != nil {
			return fmt.Errorf("%w; putting the files back failed too: %v", cause, perr)
		}
		return fmt.Errorf("%w; every file was put back as it was", cause)
	}
	if err := filebackup.WriteEdits(files, false); err != nil {
		return fail(err)
	}
	for _, cf := range remove {
		if err := os.Remove(e.path(cf.Path)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fail(err)
		}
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
	for _, cf := range remove {
		e.say("Removed %s", cf.Path)
	}
	e.say("sshd's key exchange settings are back as they were: %d line(s) restored and %d file(s) removed, sshd -t passed and sshd reloaded", n, len(remove))
	return nil
}
