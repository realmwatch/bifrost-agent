package nginxops

import (
	"bufio"
	"bytes"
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
)

const (
	tlsLogBackupRoot = "/var/backups/nginx-tls-log"
	// tlsLogDir is where nginx writes the TLS log, root:heimdall 0750 so
	// Heimdall's collector (group heimdall) can read it.
	tlsLogDir    = "/var/log/heimdall-tls"
	tlsLogFile   = tlsLogDir + "/tls.log"
	tlsLogFormat = "heimdall_tls"
	tlsLogLine   = "$time_iso8601 $server_name $ssl_protocol $ssl_cipher $ssl_curve"
	tlsLogGroup  = "heimdall"
	logrotateTLS = "/etc/logrotate.d/heimdall-tls"
	groupFile    = "/etc/group"
)

// tlsLogrotate is the logrotate rule for the TLS log.
const tlsLogrotate = tlsLogFile + ` {
	daily
	rotate 7
	missingok
	notifempty
	compress
	delaycompress
	create 0640 root heimdall
	sharedscripts
	postrotate
		[ -s /run/nginx.pid ] && kill -USR1 $(cat /run/nginx.pid)
	endscript
}
`

var httpLogPathRe = regexp.MustCompile(`--http-log-path=(\S+)`)

// TLSLogPlan is what nginx.tls_log would change now, and the earlier
// changes nginx.tls_log_remove can still put back.
type TLSLogPlan struct {
	NginxVersion string       `json:"nginx_version"`
	Changes      []Change     `json:"changes"`
	FilesRead    int          `json:"files_read"`
	Skipped      []string     `json:"skipped_includes"`
	Notes        []string     `json:"notes"`
	Restorable   []Restorable `json:"restorable"`
}

// directiveText is a directive as one line: its words, quoted where they
// were, and the closing ";".
func directiveText(d directive) string {
	parts := []string{d.name.text}
	for _, a := range d.args {
		if a.quoted {
			parts = append(parts, "'"+strings.ReplaceAll(a.text, "'", `\'`)+"'")
		} else {
			parts = append(parts, a.text)
		}
	}
	return strings.Join(parts, " ") + ";"
}

// tlsLogEdits finds what to add for the TLS log:
//   - log_format heimdall_tls in http{}, right after "http {", unless http{}
//     already has it (with another format it refuses);
//   - in every server{} that serves TLS (a listen with ssl or quic, or
//     "ssl on"), right after its "{": access_log to the TLS log, unless the
//     server already logs there or has access_log off (skipped and
//     noted). nginx doesn't inherit access_log into a level that sets its
//     own, so a server with no access_log of its own also gets http{}'s
//     access_log lines (or, when http{} has none, nginx's default log)
//     copied, and keeps logging where it did.
//
// Everything goes on existing lines, so no line numbers move.
func tlsLogEdits(c *config, defaultLog string) (map[*file][]span, []string, int, error) {
	edits := newSpanSet()
	var notes []string
	hasFormat := false
	var httpLogs []string
	for _, d := range c.directives {
		switch {
		case d.name.text == "log_format" && d.in("http") && len(d.args) > 0 && d.args[0].text == tlsLogFormat:
			parts := d.args[1:]
			if len(parts) > 0 && strings.HasPrefix(parts[0].text, "escape=") {
				parts = parts[1:]
			}
			got := ""
			for _, a := range parts {
				got += a.text
			}
			if got != tlsLogLine {
				return nil, nil, 0, fmt.Errorf("refused, nothing was changed: %s:%d already defines log_format %s with another format (%q)", d.file.path, d.name.line, tlsLogFormat, got)
			}
			hasFormat = true
		case d.name.text == "access_log" && d.in("http"):
			httpLogs = append(httpLogs, directiveText(d))
		}
	}
	type srv struct {
		d       directive
		tls     bool
		off     bool
		logged  bool
		ownLogs int
	}
	var servers []*srv
	byBlock := map[int]*srv{}
	for _, d := range c.directives {
		if d.name.text == "server" && d.opens > 0 && d.in("http") {
			s := &srv{d: d}
			servers = append(servers, s)
			byBlock[d.opens] = s
		}
	}
	for _, d := range c.directives {
		s := byBlock[d.block]
		if s == nil || !d.in("http", "server") {
			continue
		}
		switch d.name.text {
		case "listen":
			for _, a := range d.args {
				if !a.quoted && (a.text == "ssl" || a.text == "quic") {
					s.tls = true
				}
			}
		case "ssl":
			if len(d.args) == 1 && d.args[0].text == "on" {
				s.tls = true
			}
		case "access_log":
			s.ownLogs++
			if len(d.args) > 0 && d.args[0].text == "off" {
				s.off = true
			}
			if len(d.args) > 0 && d.args[0].text == tlsLogFile {
				s.logged = true
			}
		}
	}
	tlsServers := 0
	for _, s := range servers {
		if !s.tls {
			continue
		}
		where := fmt.Sprintf("%s:%d", s.d.file.path, s.d.name.line)
		if s.off {
			notes = append(notes, fmt.Sprintf("%s: the server has access_log off, so it is skipped and its TLS connections aren't logged", where))
			continue
		}
		tlsServers++
		if s.logged {
			continue
		}
		brace := -1
		for _, t := range s.d.file.tokens {
			if !t.quoted && t.text == "{" && t.offset > s.d.name.offset {
				brace = t.offset
				break
			}
		}
		if brace < 0 {
			return nil, nil, 0, fmt.Errorf("%s: server block without {", where)
		}
		with := " access_log " + tlsLogFile + " " + tlsLogFormat + ";"
		if s.ownLogs == 0 {
			kept := httpLogs
			if len(kept) == 0 {
				kept = []string{"access_log " + defaultLog + " combined;"}
			}
			for _, k := range kept {
				if k == "access_log off;" {
					continue
				}
				with += " " + k
			}
			notes = append(notes, fmt.Sprintf("%s: the server had no access_log of its own, so the ones it inherited are copied alongside the TLS log (%s)", where, strings.Join(kept, " ")))
		}
		edits.add(s.d.file, span{start: brace + 1, end: brace + 1, with: with})
	}
	if !hasFormat && tlsServers > 0 {
		d, at, ok := httpOpen(c)
		if !ok {
			return nil, nil, 0, fmt.Errorf("nginx's configuration has no http{} block")
		}
		edits.add(d.file, span{start: at, end: at, with: " log_format " + tlsLogFormat + " '" + tlsLogLine + "';"})
	}
	return edits.out, notes, tlsServers, nil
}

// defaultAccessLog is the access log nginx was built to use when the
// configuration names none.
func defaultAccessLog(nginxV string) string {
	if m := httpLogPathRe.FindStringSubmatch(nginxV); m != nil {
		return m[1]
	}
	return "logs/access.log"
}

// heimdallGID is the heimdall group's id from /etc/group.
func (e *Env) heimdallGID() (int, bool) {
	b, err := os.ReadFile(e.path(groupFile))
	if err != nil {
		return 0, false
	}
	scanner := bufio.NewScanner(bytes.NewReader(b))
	for scanner.Scan() {
		f := strings.Split(scanner.Text(), ":")
		if len(f) >= 3 && f[0] == tlsLogGroup {
			gid, err := strconv.Atoi(f[2])
			return gid, err == nil
		}
	}
	return 0, false
}

func (e *Env) chown(path string, uid, gid int) error {
	if e.Chown != nil {
		return e.Chown(path, uid, gid)
	}
	return os.Chown(path, uid, gid)
}

func (e *Env) tlsLogPlan(ctx context.Context) (*config, string, []fileEdit, []Change, []string, int, error) {
	c, err := load(e.Root)
	if err != nil {
		return nil, "", nil, nil, nil, 0, err
	}
	_, vs, err := e.nginxVersion(ctx)
	if err != nil {
		return nil, "", nil, nil, nil, 0, err
	}
	out, err := e.nginxV(ctx)
	if err != nil {
		return nil, "", nil, nil, nil, 0, err
	}
	edits, notes, n, err := tlsLogEdits(c, defaultAccessLog(out))
	if err != nil {
		return nil, "", nil, nil, nil, 0, err
	}
	files, changes, err := planSpans(c, edits)
	return c, vs, files, changes, notes, n, err
}

// TLSLogPlanFor reports what TLSLog would change and what TLSLogRemove
// would put back, changing nothing.
func (e *Env) TLSLogPlanFor(ctx context.Context) (*TLSLogPlan, error) {
	c, vs, _, changes, notes, _, err := e.tlsLogPlan(ctx)
	if err != nil {
		return nil, err
	}
	backups, err := filebackup.Unrestored[Manifest](e.Root, tlsLogBackupRoot)
	if err != nil {
		return nil, err
	}
	p := &TLSLogPlan{NginxVersion: vs, Changes: changes, FilesRead: len(c.files), Skipped: c.skipped, Notes: notes, Restorable: []Restorable{}}
	if p.Changes == nil {
		p.Changes = []Change{}
	}
	if p.Skipped == nil {
		p.Skipped = []string{}
	}
	if p.Notes == nil {
		p.Notes = []string{}
	}
	for _, b := range backups {
		p.Restorable = append(p.Restorable, Restorable{Backup: filepath.Base(b.Dir), Changes: b.M.Changes})
	}
	return p, nil
}

// TLSLog makes every TLS server in nginx log each connection's protocol,
// cipher and key exchange group to /var/log/heimdall-tls/tls.log for
// Heimdall's collector, with a logrotate rule. Unless nginx -t, the reload
// and the log file appearing pass, every file is put back.
func (e *Env) TLSLog(ctx context.Context) error {
	if _, err := os.Stat(e.path(nginxBin)); err != nil {
		return fmt.Errorf("refused: no nginx at %s", nginxBin)
	}
	gid, ok := e.heimdallGID()
	if !ok {
		return fmt.Errorf("refused, nothing was changed: there is no %s group, so the monitoring collector isn't installed", tlsLogGroup)
	}
	v, vs, err := e.nginxVersion(ctx)
	if err != nil {
		return err
	}
	if versionBefore(v, [3]int{1, 21, 5}) {
		return fmt.Errorf("refused, nothing was changed: nginx %s has no $ssl_curve; it needs 1.21.5 or newer", vs)
	}
	c, _, files, changes, notes, n, err := e.tlsLogPlan(ctx)
	if err != nil {
		return err
	}
	for _, s := range c.skipped {
		e.say("Not read: include %s", s)
	}
	for _, note := range notes {
		e.say("%s", note)
	}
	if n == 0 {
		return fmt.Errorf("refused, nothing was changed: no server{} in the %d files nginx reads serves TLS with logging on", len(c.files))
	}
	if err := e.check(ctx, "nginx -t", nginxBin, "-t"); err != nil {
		return fmt.Errorf("refused, nothing was changed: nginx's configuration already fails its test, so fix that first: %w", err)
	}
	undo, err := e.tlsLogFiles(gid)
	if err != nil {
		return err
	}
	if len(changes) == 0 {
		e.say("nginx %s already logs TLS connections of its %d TLS server(s) to %s: nothing to change (the directory and %s are in place)", vs, n, tlsLogFile, logrotateTLS)
		return nil
	}
	verify := func() error {
		var err error
		for try := 1; try <= probeTries; try++ {
			if _, err = os.Stat(e.path(tlsLogFile)); err == nil {
				return e.tlsLogFileMode(gid)
			}
			e.sleep(time.Second)
		}
		return fmt.Errorf("nginx reloaded, but %s doesn't exist: %w", tlsLogFile, err)
	}
	if _, err := e.applyLines(ctx, tlsLogBackupRoot, files, changes, verify); err != nil {
		if uerr := undo(); uerr != nil {
			return fmt.Errorf("%w; undoing the log directory and logrotate rule failed too: %v", err, uerr)
		}
		return err
	}
	e.say("nginx logs TLS connections of %d server(s) to %s: %d line(s) in %d file(s) changed, %s written, nginx -t passed and nginx reloaded", n, tlsLogFile, len(changes), len(files), logrotateTLS)
	return nil
}

// tlsLogFileMode makes the log nginx just created 0640 and group heimdall,
// as logrotate's create line makes every later one, keeping its owner
// (nginx's master creates it as root, and gives it to the worker user when
// it reopens logs), then checks it took.
func (e *Env) tlsLogFileMode(gid int) error {
	path := e.path(tlsLogFile)
	if err := os.Chmod(path, 0o640); err != nil {
		return fmt.Errorf("setting %s to 0640: %w", tlsLogFile, err)
	}
	if err := e.chown(path, -1, gid); err != nil {
		return fmt.Errorf("setting %s's group to %s: %w", tlsLogFile, tlsLogGroup, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.Mode().Perm() != 0o640 {
		return fmt.Errorf("%s is %04o, not 0640", tlsLogFile, info.Mode().Perm())
	}
	return nil
}

// tlsLogFiles makes the log directory root:heimdall 0750 and writes the
// logrotate rule, and returns how to undo both: the rule put back as it
// was (or removed), and the directory removed if it was new and is still
// empty.
func (e *Env) tlsLogFiles(gid int) (func() error, error) {
	dir := e.path(tlsLogDir)
	_, statErr := os.Stat(dir)
	newDir := errors.Is(statErr, os.ErrNotExist)
	rule := e.path(logrotateTLS)
	old, readErr := os.ReadFile(rule)
	hadRule := readErr == nil
	undo := func() error {
		var errs []error
		if hadRule {
			if err := filebackup.WriteLike(rule, 0o644, 0, 0, old); err != nil {
				errs = append(errs, err)
			}
		} else if err := os.Remove(rule); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
		if newDir {
			// Only removes it while it is empty.
			_ = os.Remove(dir)
		}
		return errors.Join(errs...)
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("creating %s: %w", tlsLogDir, err)
	}
	if err := os.Chmod(dir, 0o750); err == nil {
		err = e.chown(dir, 0, gid)
		if err != nil {
			_ = undo()
			return nil, fmt.Errorf("setting %s to root:%s: %w", tlsLogDir, tlsLogGroup, err)
		}
	} else {
		_ = undo()
		return nil, fmt.Errorf("setting %s to 0750: %w", tlsLogDir, err)
	}
	if err := os.MkdirAll(filepath.Dir(rule), 0o755); err != nil {
		_ = undo()
		return nil, err
	}
	if !hadRule || string(old) != tlsLogrotate {
		tmp, err := os.CreateTemp(filepath.Dir(rule), ".bifrost-*")
		if err == nil {
			name := tmp.Name()
			_, err = tmp.WriteString(tlsLogrotate)
			if cerr := tmp.Close(); err == nil {
				err = cerr
			}
			if err == nil {
				err = os.Chmod(name, 0o644)
			}
			if err == nil {
				err = e.chown(name, 0, 0)
			}
			if err == nil {
				err = os.Rename(name, rule)
			}
			if err != nil {
				os.Remove(name)
			}
		}
		if err != nil {
			_ = undo()
			return nil, fmt.Errorf("writing %s: %w", logrotateTLS, err)
		}
	}
	e.say("%s is root:%s 0750 and %s is written", tlsLogDir, tlsLogGroup, logrotateTLS)
	return undo, nil
}

// TLSLogRemove puts back exactly the lines earlier TLSLog runs added,
// newest first, then runs nginx -t and reloads, and removes the logrotate
// rule. The log directory and the log stay. It refuses, changing nothing,
// if any of those lines has changed since.
func (e *Env) TLSLogRemove(ctx context.Context) error {
	n, err := e.restoreLines(ctx, tlsLogBackupRoot)
	if err != nil {
		return err
	}
	removed := false
	if err := os.Remove(e.path(logrotateTLS)); err == nil {
		removed = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("removing %s: %w", logrotateTLS, err)
	}
	switch {
	case n < 0 && !removed:
		e.say("No TLS log change to put back: nothing to do")
	case n < 0:
		e.say("No TLS log lines to put back; %s removed", logrotateTLS)
	default:
		e.say("nginx no longer writes the TLS log: %d line(s) restored, nginx -t passed, nginx reloaded and %s removed (%s and its logs are left in place)", n, logrotateTLS, tlsLogDir)
	}
	return nil
}
