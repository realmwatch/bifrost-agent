// Package sshops changes OpenSSH's server configuration for the ssh.*
// operations: moving an unused DSA host key aside and back, and commenting
// out the sshd_config lines that enable algorithms outside OpenSSH's
// defaults, and back. It reads the configuration the way sshd does, from
// sshd_config through every Include in place, and runs as root through
// sudo.
package sshops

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
	sshDir     = "/etc/ssh"
	mainConfig = "/etc/ssh/sshd_config"
	sshdBin    = "/usr/sbin/sshd"
	sshBin     = "/usr/bin/ssh"
	keyscanBin = "/usr/bin/ssh-keyscan"
	systemctl  = "/usr/bin/systemctl"
	// maxFiles and maxDepth bound a configuration that includes itself or
	// globs far too much.
	maxFiles = 500
	maxDepth = 16
)

// matchArgs gives sshd -T a connection to evaluate Match blocks for, which
// older sshd needs when the configuration has any.
var matchArgs = []string{"-C", "user=root,host=localhost,addr=127.0.0.1"}

// Env holds what the operations need; tests replace all of it.
type Env struct {
	Runner runner.Runner
	// Root prefixes every host path (tests).
	Root string
	Now  func() time.Time
	Out  io.Writer
	// Sleep waits between probes; nil sleeps (tests skip it).
	Sleep func(time.Duration)
}

func (e *Env) path(p string) string { return filepath.Join(e.Root, p) }

func (e *Env) say(format string, a ...any) { fmt.Fprintf(e.Out, format+"\n", a...) }

func (e *Env) sleep(d time.Duration) {
	if e.Sleep != nil {
		e.Sleep(d)
		return
	}
	time.Sleep(d)
}

// file is one configuration file sshd reads.
type file struct {
	path    string // as sshd names it
	real    string // the file itself under Root, symlinks resolved
	content []byte
	lines   []string
}

// line is one keyword line, with where it is.
type line struct {
	file    *file
	index   int    // 0-based
	keyword string // lower case
	value   string // the rest, unquoted
	match   string // the Match line it sits under, if any
}

// config is sshd's configuration: every file it reads, in order, and every
// keyword line.
type config struct {
	files []*file
	lines []line
}

// splitLine splits a configuration line into its keyword and value, as sshd
// does: the keyword ends at whitespace or "=".
func splitLine(s string) (string, string, bool) {
	s = strings.TrimSpace(s)
	if s == "" || strings.HasPrefix(s, "#") {
		return "", "", false
	}
	i := strings.IndexAny(s, " \t=")
	if i < 0 {
		return strings.ToLower(s), "", true
	}
	kw := strings.ToLower(s[:i])
	rest := strings.TrimLeft(s[i:], " \t")
	rest = strings.TrimPrefix(rest, "=")
	rest = strings.TrimSpace(rest)
	if len(rest) >= 2 && rest[0] == '"' && rest[len(rest)-1] == '"' {
		rest = rest[1 : len(rest)-1]
	}
	return kw, rest, true
}

// load reads sshd's configuration under root ("" in production).
func load(root string) (*config, error) {
	c := &config{}
	seen := map[string]bool{}
	match := ""
	if err := c.walk(root, mainConfig, 0, seen, &match); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *config) walk(root, path string, depth int, seen map[string]bool, match *string) error {
	if depth > maxDepth {
		return fmt.Errorf("%s: includes nest more than %d deep", path, maxDepth)
	}
	real, err := filepath.EvalSymlinks(filepath.Join(root, path))
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}
	if seen[real] {
		return nil
	}
	if len(seen) >= maxFiles {
		return fmt.Errorf("sshd reads more than %d files; refusing to go on", maxFiles)
	}
	seen[real] = true
	content, err := os.ReadFile(real)
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}
	f := &file{path: path, real: real, content: content, lines: strings.Split(string(content), "\n")}
	c.files = append(c.files, f)
	for i, l := range f.lines {
		kw, value, ok := splitLine(l)
		if !ok {
			continue
		}
		if kw == "match" {
			*match = strings.TrimSpace(l)
			if strings.EqualFold(value, "all") {
				*match = ""
			}
		}
		c.lines = append(c.lines, line{file: f, index: i, keyword: kw, value: value, match: *match})
		if kw == "include" {
			for _, pattern := range strings.Fields(value) {
				if err := c.include(root, pattern, depth, seen, match); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// include reads what one Include names, in place, as sshd does: a path
// relative to /etc/ssh, and globs in sorted order.
func (c *config) include(root, pattern string, depth int, seen map[string]bool, match *string) error {
	if !filepath.IsAbs(pattern) {
		pattern = filepath.Join(sshDir, pattern)
	}
	matches, err := filepath.Glob(filepath.Join(root, pattern))
	if err != nil {
		return fmt.Errorf("Include %s: %w", pattern, err)
	}
	sort.Strings(matches)
	for _, m := range matches {
		if info, err := os.Stat(m); err != nil || info.IsDir() {
			continue
		}
		rel := m
		if root != "" {
			rel = strings.TrimPrefix(m, filepath.Clean(root))
		}
		if err := c.walk(root, rel, depth+1, seen, match); err != nil {
			return err
		}
	}
	return nil
}

// effective is sshd -T's output: each keyword's values, lower case.
type effective map[string][]string

func (e *Env) sshdT(ctx context.Context, args ...string) (effective, error) {
	var out, errOut strings.Builder
	argv := append([]string{sshdBin, "-T"}, args...)
	code, err := e.Runner.Run(ctx, runner.Command{Argv: argv, Stdout: &out, Stderr: &errOut})
	if err != nil {
		return nil, fmt.Errorf("sshd -T: %w", err)
	}
	if code != 0 {
		return nil, fmt.Errorf("sshd -T failed with status %d:\n%s", code, lastLines(errOut.String()+out.String(), 10))
	}
	eff := effective{}
	for _, l := range strings.Split(out.String(), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), " ")
		if ok {
			eff[strings.ToLower(k)] = append(eff[strings.ToLower(k)], v)
		}
	}
	return eff, nil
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

func (e *Env) output(ctx context.Context, argv ...string) string {
	var out strings.Builder
	_, _ = e.Runner.Run(ctx, runner.Command{Argv: argv, Stdout: &out})
	return strings.TrimSpace(out.String())
}

// reload reloads sshd through whichever unit runs it, ssh (Debian and
// Ubuntu) or sshd. It never restarts: existing sessions stay up. A unit
// that isn't running (socket activation) has nothing to reload, and the
// next connection reads the new configuration.
func (e *Env) reload(ctx context.Context) error {
	unit := ""
	for _, u := range []string{"ssh.service", "sshd.service"} {
		if e.output(ctx, systemctl, "show", "-p", "LoadState", "--value", u) == "loaded" {
			unit = u
			break
		}
	}
	if unit == "" {
		return errors.New("reloading sshd: neither ssh.service nor sshd.service exists")
	}
	if state := e.output(ctx, systemctl, "is-active", unit); state != "active" {
		e.say("%s is %s, so there's nothing to reload: the next connection reads the new configuration", unit, state)
		return nil
	}
	return e.check(ctx, "reloading sshd", systemctl, "reload", unit)
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// hostPath is a path under Root as a host path.
func (e *Env) hostPath(p string) string {
	if e.Root == "" {
		return p
	}
	return strings.TrimPrefix(p, filepath.Clean(e.Root))
}

// putBack writes every file's old content back, runs sshd -t and reloads.
func (e *Env) putBack(ctx context.Context, files []filebackup.Edit) error {
	var errs []error
	for _, f := range files {
		if err := filebackup.WriteLike(f.Real, f.Mode, f.UID, f.GID, f.Old); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", f.Path, err))
		}
	}
	if err := e.check(ctx, "sshd -t", sshdBin, "-t"); err != nil {
		errs = append(errs, err)
	} else if err := e.reload(ctx); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
