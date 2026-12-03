package nginxops

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/realmwatch/bifrost-agent/internal/filebackup"
	"github.com/realmwatch/bifrost-agent/internal/runner"
)

const (
	backupRoot = "/var/backups/nginx-http2"
	nginxBin   = "/usr/sbin/nginx"
	systemctl  = "/usr/bin/systemctl"
)

// Env holds what the operations need; tests replace all of it.
type Env struct {
	Runner runner.Runner
	Root   string
	Now    func() time.Time
	Out    io.Writer
	// Sleep waits between TLS probes; nil sleeps (tests skip it).
	Sleep func(time.Duration)
	// Chown sets a path's owner; nil is os.Chown (tests record it).
	Chown func(path string, uid, gid int) error
}

func (e *Env) path(p string) string { return filepath.Join(e.Root, p) }

func (e *Env) say(format string, a ...any) { fmt.Fprintf(e.Out, format+"\n", a...) }

// Change is one line changed in one file.
type Change = filebackup.Change

// fileEdit is one file's new content and how to write it back.
type fileEdit = filebackup.Edit

// Manifest is what a backup records: the lines it changed and the files.
type Manifest = filebackup.LineManifest

// Plan is what turning HTTP/2 off would change now, and the earlier
// changes that can still be put back. The nginx_http2 state tool reports it.
type Plan struct {
	Changes    []Change     `json:"changes"`
	FilesRead  int          `json:"files_read"`
	Skipped    []string     `json:"skipped_includes"`
	Restorable []Restorable `json:"restorable"`
}

// Restorable is one earlier change that turning HTTP/2 back on would undo.
type Restorable struct {
	Backup  string   `json:"backup"`
	Changes []Change `json:"changes"`
}

type span struct {
	start, end int
	with       string
}

// http2Edits finds what to change: an http2 flag on any listen in an http
// server block (except QUIC listens, which are HTTP/3), and http2 on in
// http{} or a server.
func http2Edits(c *config) map[*file][]span {
	out := map[*file][]span{}
	seen := map[*file]map[int]bool{}
	add := func(f *file, s span) {
		if seen[f] == nil {
			seen[f] = map[int]bool{}
		}
		if !seen[f][s.start] {
			seen[f][s.start] = true
			out[f] = append(out[f], s)
		}
	}
	for _, d := range c.directives {
		switch {
		case d.name.text == "listen" && d.in("http", "server"):
			quic := false
			for _, a := range d.args {
				quic = quic || (!a.quoted && a.text == "quic")
			}
			if quic {
				continue
			}
			for _, a := range d.args {
				if a.quoted || a.text != "http2" {
					continue
				}
				start := a.offset
				for start > 0 && (d.file.content[start-1] == ' ' || d.file.content[start-1] == '\t') {
					start--
				}
				add(d.file, span{start: start, end: a.offset + len("http2")})
			}
		case d.name.text == "http2" && (d.in("http") || d.in("http", "server")) && len(d.args) == 1 && d.args[0].text == "on":
			a := d.args[0]
			end := a.offset + len("on")
			if a.quoted {
				end += 2
			}
			add(d.file, span{start: a.offset, end: end, with: "off"})
		}
	}
	return out
}

// plan works out every file's new content and the lines that change for
// turning HTTP/2 off.
func plan(c *config) ([]fileEdit, []Change, error) {
	return planSpans(c, http2Edits(c))
}

// planSpans works out every file's new content and the lines that change
// when each span is replaced.
func planSpans(c *config, edits map[*file][]span) ([]fileEdit, []Change, error) {
	var files []fileEdit
	var changes []Change
	for _, f := range c.files {
		spans := edits[f]
		if len(spans) == 0 {
			continue
		}
		sort.Slice(spans, func(i, j int) bool { return spans[i].start > spans[j].start })
		content := append([]byte(nil), f.content...)
		for _, s := range spans {
			content = append(content[:s.start], append([]byte(s.with), content[s.end:]...)...)
		}
		fe, err := filebackup.StatEdit(f.path, f.real, f.content)
		if err != nil {
			return nil, nil, err
		}
		fe.New = content
		files = append(files, fe)
		changes = append(changes, filebackup.LineChanges(f.path, f.content, content)...)
	}
	return files, changes, nil
}

// HTTP2Plan reports what HTTP2Off would change, changing nothing.
func (e *Env) HTTP2Plan() (*Plan, error) {
	c, err := load(e.Root)
	if err != nil {
		return nil, err
	}
	_, changes, err := plan(c)
	if err != nil {
		return nil, err
	}
	backups, err := filebackup.Unrestored[Manifest](e.Root, backupRoot)
	if err != nil {
		return nil, err
	}
	p := &Plan{Changes: changes, FilesRead: len(c.files), Skipped: c.skipped, Restorable: []Restorable{}}
	if p.Changes == nil {
		p.Changes = []Change{}
	}
	if p.Skipped == nil {
		p.Skipped = []string{}
	}
	for _, b := range backups {
		p.Restorable = append(p.Restorable, Restorable{Backup: filepath.Base(b.Dir), Changes: b.M.Changes})
	}
	return p, nil
}

// HTTP2Off turns HTTP/2 off everywhere nginx reads config, backing up each
// file it changes first. Unless nginx -t and the reload pass, every file is
// put back and nginx reloaded as it was.
func (e *Env) HTTP2Off(ctx context.Context) error {
	if _, err := os.Stat(e.path(nginxBin)); err != nil {
		return fmt.Errorf("refused: no nginx at %s", nginxBin)
	}
	c, err := load(e.Root)
	if err != nil {
		return err
	}
	files, changes, err := plan(c)
	if err != nil {
		return err
	}
	for _, s := range c.skipped {
		e.say("Not read: include %s", s)
	}
	if len(changes) == 0 {
		e.say("HTTP/2 is already off in the %d files nginx reads: nothing to change", len(c.files))
		return nil
	}
	if err := e.check(ctx, "nginx -t", nginxBin, "-t"); err != nil {
		return fmt.Errorf("refused, nothing was changed: nginx's configuration already fails its test, so fix that first: %w", err)
	}
	if _, err := e.applyLines(ctx, backupRoot, files, changes, nil); err != nil {
		return err
	}
	e.say("HTTP/2 is off: %d line(s) in %d file(s) changed, nginx -t passed and nginx reloaded", len(changes), len(files))
	return nil
}

// applyLines backs up the files under backupRoot, writes their new
// content, runs nginx -t, reloads nginx and then verify, if there is one.
// If any step fails, every file is put back, nginx -t runs and nginx is
// reloaded, and the backup is marked restored.
func (e *Env) applyLines(ctx context.Context, backupRoot string, files []fileEdit, changes []Change, verify func() error) (string, error) {
	dir, err := filebackup.NewDir(e.Root, backupRoot, e.Now())
	if err == nil {
		err = filebackup.SaveLines(dir, Manifest{Created: e.Now().UTC().Format(time.RFC3339), Changes: changes, Files: files})
	}
	if err != nil {
		return "", fmt.Errorf("backup failed, nothing was changed: %w", err)
	}
	e.say("Backed up %d file(s) to %s", len(files), dir)
	filebackup.PrintDiff(e.Out, changes)
	fail := func(cause error) (string, error) {
		perr := e.putBack(ctx, files)
		// Nothing is left changed, so there's nothing to restore later.
		_ = filebackup.MarkRestored(dir, e.Now(), "put back after a failure")
		if perr != nil {
			return dir, fmt.Errorf("%w; putting the files back failed too (backup in %s): %v", cause, dir, perr)
		}
		return dir, fmt.Errorf("%w; every file was put back (backup in %s)", cause, dir)
	}
	if err := filebackup.WriteEdits(files, false); err != nil {
		return fail(err)
	}
	if err := e.check(ctx, "nginx -t", nginxBin, "-t"); err != nil {
		return fail(err)
	}
	if err := e.check(ctx, "reloading nginx", systemctl, "reload", "nginx"); err != nil {
		return fail(err)
	}
	if verify != nil {
		if err := verify(); err != nil {
			return fail(err)
		}
	}
	return dir, nil
}

// HTTP2Restore puts back exactly the lines earlier HTTP2Off runs changed,
// newest first, then runs nginx -t and reloads. It refuses, changing
// nothing, if any of those lines has changed since.
func (e *Env) HTTP2Restore(ctx context.Context) error {
	n, err := e.restoreLines(ctx, backupRoot)
	if err != nil || n < 0 {
		if n < 0 {
			e.say("No HTTP/2 change to put back: nothing to do")
		}
		return err
	}
	e.say("HTTP/2 is back as it was: %d line(s) restored, nginx -t passed and nginx reloaded", n)
	return nil
}

// restoreLines puts back exactly the lines the unrestored backups under
// backupRoot changed, newest first, then runs nginx -t and reloads, and
// returns how many lines it put back (-1 when there was no backup). It
// refuses, changing nothing, if any of those lines has changed since, and
// puts every file back if nginx -t or the reload fails.
func (e *Env) restoreLines(ctx context.Context, backupRoot string) (int, error) {
	backups, err := filebackup.Unrestored[Manifest](e.Root, backupRoot)
	if err != nil {
		return 0, err
	}
	if len(backups) == 0 {
		return -1, nil
	}
	files, n, problems, err := filebackup.LinesBack(e.Root, backups)
	if err != nil {
		return 0, err
	}
	if len(problems) > 0 {
		return 0, fmt.Errorf("refused, nothing was changed: %s", strings.Join(problems, "; "))
	}
	if err := e.check(ctx, "nginx -t", nginxBin, "-t"); err != nil {
		return 0, fmt.Errorf("refused, nothing was changed: nginx's configuration already fails its test, so fix that first: %w", err)
	}
	fail := func(cause error) (int, error) {
		if err := e.putBack(ctx, files); err != nil {
			return 0, fmt.Errorf("%w; putting the files back failed too: %v", cause, err)
		}
		return 0, fmt.Errorf("%w; every file was put back as it was", cause)
	}
	if err := filebackup.WriteEdits(files, false); err != nil {
		return fail(err)
	}
	if err := e.check(ctx, "nginx -t", nginxBin, "-t"); err != nil {
		return fail(err)
	}
	if err := e.check(ctx, "reloading nginx", systemctl, "reload", "nginx"); err != nil {
		return fail(err)
	}
	for _, b := range backups {
		if err := filebackup.MarkRestored(b.Dir, e.Now(), ""); err != nil {
			return 0, fmt.Errorf("the lines are back, but marking %s restored failed: %w", b.Dir, err)
		}
		filebackup.PrintDiff(e.Out, filebackup.Reversed(b.M.Changes))
	}
	return n, nil
}

// putBack writes every file's old content back and reloads nginx.
func (e *Env) putBack(ctx context.Context, files []fileEdit) error {
	var errs []error
	for _, f := range files {
		if err := filebackup.WriteLike(f.Real, f.Mode, f.UID, f.GID, f.Old); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", f.Path, err))
		}
	}
	if err := e.check(ctx, "nginx -t", nginxBin, "-t"); err != nil {
		errs = append(errs, err)
	} else if err := e.check(ctx, "reloading nginx", systemctl, "reload", "nginx"); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (e *Env) check(ctx context.Context, what string, argv ...string) error {
	var out, errOut strings.Builder
	code, err := e.Runner.Run(ctx, runner.Command{Argv: argv, Stdout: &out, Stderr: &errOut})
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if code != 0 {
		return fmt.Errorf("%s failed with status %d:\n%s", what, code, lastLines(errOut.String()+out.String(), 20))
	}
	return nil
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
