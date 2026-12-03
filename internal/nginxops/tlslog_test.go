package nginxops

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/realmwatch/bifrost-agent/internal/runner"
)

const logMain = `events { worker_connections 768; }
http {
	access_log /var/log/nginx/access.log;
	include sites-enabled/*;
}
`

// A TLS site with no access_log of its own, one with its own, one with
// access_log off, and a plain HTTP site.
const (
	logSiteInherits = "server {\n\tlisten 443 ssl;\n\tserver_name example.com;\n}\n"
	logSiteOwn      = "server {\n\tlisten 443 quic;\n\tlisten 443 ssl;\n\tserver_name www.example.com;\n\taccess_log /var/log/nginx/www.log combined;\n}\n"
	logSiteOff      = "server {\n\tlisten 8443 ssl;\n\taccess_log off;\n}\n"
	logSitePlain    = "server {\n\tlisten 80;\n\tserver_name example.net;\n}\n"
)

// logRunner answers nginx -v and -V; a reload creates the TLS log unless
// noLog is set.
type logRunner struct {
	*runner.Fake
	root    string
	version string
	noLog   bool
}

func (r *logRunner) Run(ctx context.Context, c runner.Command) (int, error) {
	argv := strings.Join(c.Argv, " ")
	switch argv {
	case "/usr/sbin/nginx -v":
		r.Fake.Calls = append(r.Fake.Calls, runner.Command{Argv: c.Argv})
		c.Stderr.Write([]byte("nginx version: nginx/" + r.version + "\n"))
		return 0, nil
	case "/usr/sbin/nginx -V":
		r.Fake.Calls = append(r.Fake.Calls, runner.Command{Argv: c.Argv})
		c.Stderr.Write([]byte(nginxV35))
		return 0, nil
	case "/usr/bin/systemctl reload nginx":
		if !r.noLog && strings.Contains(read0(r.root, "/etc/nginx/sites-enabled/a"), tlsLogFile) {
			_ = os.WriteFile(filepath.Join(r.root, tlsLogFile), nil, 0o644)
		}
	}
	return r.Fake.Run(ctx, c)
}

func read0(root, p string) string {
	b, _ := os.ReadFile(filepath.Join(root, p))
	return string(b)
}

type chownCall struct {
	path     string
	uid, gid int
}

func logTree(t *testing.T, sites map[string]string) (*Env, *logRunner, *bytes.Buffer, *[]chownCall) {
	t.Helper()
	root := t.TempDir()
	write(t, root, mainConf, logMain)
	write(t, root, "/usr/sbin/nginx", "")
	write(t, root, groupFile, "root:x:0:\nadm:x:4:syslog\nheimdall:x:998:\n")
	if err := os.MkdirAll(filepath.Join(root, "/etc/nginx/sites-enabled"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range sites {
		write(t, root, "/etc/nginx/sites-enabled/"+name, content)
	}
	r := &logRunner{Fake: &runner.Fake{Default: &runner.Response{}}, root: root, version: "1.24.0"}
	out := &bytes.Buffer{}
	var chowns []chownCall
	now := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	e := &Env{Runner: r, Root: root, Out: out, Sleep: func(time.Duration) {},
		Now: func() time.Time { now = now.Add(time.Second); return now },
		Chown: func(p string, uid, gid int) error {
			chowns = append(chowns, chownCall{strings.TrimPrefix(p, root), uid, gid})
			return nil
		}}
	return e, r, out, &chowns
}

var logSites = map[string]string{"a": logSiteInherits, "b": logSiteOwn, "c": logSiteOff, "d": logSitePlain}

func TestTLSLogPlan(t *testing.T) {
	e, _, _, _ := logTree(t, logSites)
	p, err := e.TLSLogPlanFor(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []Change{
		{File: mainConf, Line: 2, Before: "http {", After: "http { log_format heimdall_tls '" + tlsLogLine + "';"},
		{File: "/etc/nginx/sites-enabled/a", Line: 1, Before: "server {", After: "server { access_log /var/log/heimdall-tls/tls.log heimdall_tls; access_log /var/log/nginx/access.log;"},
		{File: "/etc/nginx/sites-enabled/b", Line: 1, Before: "server {", After: "server { access_log /var/log/heimdall-tls/tls.log heimdall_tls;"},
	}
	if !reflect.DeepEqual(p.Changes, want) {
		t.Errorf("changes:\n got %+v\nwant %+v", p.Changes, want)
	}
	if len(p.Notes) != 2 || !strings.Contains(p.Notes[0], "copied alongside the TLS log") || !strings.Contains(p.Notes[1], "access_log off, so it is skipped") {
		t.Errorf("notes = %q", p.Notes)
	}
}

func TestTLSLogDefaultLogWhenHTTPHasNone(t *testing.T) {
	e, _, _, _ := logTree(t, map[string]string{"a": logSiteInherits})
	write(t, e.Root, mainConf, "events {}\nhttp {\n\tinclude sites-enabled/*;\n}\n")
	p, err := e.TLSLogPlanFor(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Changes) != 2 || p.Changes[1].After != "server { access_log /var/log/heimdall-tls/tls.log heimdall_tls; access_log /var/log/nginx/access.log combined;" {
		t.Errorf("changes = %+v", p.Changes)
	}
}

func TestTLSLogThenRemove(t *testing.T) {
	e, r, out, chowns := logTree(t, logSites)
	ctx := context.Background()
	if err := e.TLSLog(ctx); err != nil {
		t.Fatalf("tls_log: %v\n%s", err, out)
	}
	if got := r.Argvs(); !reflect.DeepEqual(got, []string{"/usr/sbin/nginx -v", "/usr/sbin/nginx -v", "/usr/sbin/nginx -V", "/usr/sbin/nginx -t", "/usr/sbin/nginx -t", "/usr/bin/systemctl reload nginx"}) {
		t.Errorf("commands: %v", got)
	}
	if got := read(t, e.Root, logrotateTLS); got != tlsLogrotate {
		t.Errorf("logrotate rule:\n%s", got)
	}
	for _, want := range []string{"create 0640 root heimdall", "[ -s /run/nginx.pid ] && kill -USR1 $(cat /run/nginx.pid)", "daily", "rotate 7", "delaycompress"} {
		if !strings.Contains(tlsLogrotate, want) {
			t.Errorf("logrotate rule lacks %q", want)
		}
	}
	info, err := os.Stat(filepath.Join(e.Root, tlsLogDir))
	if err != nil || info.Mode().Perm() != 0o750 {
		t.Errorf("log dir: %v %v", info, err)
	}
	if len(*chowns) == 0 || (*chowns)[0] != (chownCall{tlsLogDir, 0, 998}) || (*chowns)[len(*chowns)-1] != (chownCall{tlsLogFile, -1, 998}) {
		t.Errorf("chowns = %+v", *chowns)
	}
	if info, err := os.Stat(filepath.Join(e.Root, tlsLogFile)); err != nil || info.Mode().Perm() != 0o640 {
		t.Errorf("log file: %v %v", info, err)
	}
	if !strings.Contains(out.String(), "nginx logs TLS connections of 2 server(s) to /var/log/heimdall-tls/tls.log: 3 line(s) in 3 file(s) changed") {
		t.Errorf("output:\n%s", out)
	}
	if read(t, e.Root, "/etc/nginx/sites-enabled/c") != logSiteOff || read(t, e.Root, "/etc/nginx/sites-enabled/d") != logSitePlain {
		t.Error("a skipped site changed")
	}

	out.Reset()
	if err := e.TLSLog(ctx); err != nil || !strings.Contains(out.String(), "nothing to change") {
		t.Fatalf("second run: %v\n%s", err, out)
	}

	out.Reset()
	if err := e.TLSLogRemove(ctx); err != nil {
		t.Fatalf("remove: %v\n%s", err, out)
	}
	if read(t, e.Root, mainConf) != logMain || read(t, e.Root, "/etc/nginx/sites-enabled/a") != logSiteInherits || read(t, e.Root, "/etc/nginx/sites-enabled/b") != logSiteOwn {
		t.Error("remove didn't put the files back")
	}
	if _, err := os.Stat(filepath.Join(e.Root, logrotateTLS)); !os.IsNotExist(err) {
		t.Errorf("the logrotate rule is still there: %v", err)
	}
	if _, err := os.Stat(filepath.Join(e.Root, tlsLogFile)); err != nil {
		t.Errorf("remove took the log: %v", err)
	}
	out.Reset()
	if err := e.TLSLogRemove(ctx); err != nil || !strings.Contains(out.String(), "nothing to do") {
		t.Errorf("second remove: %v %s", err, out)
	}
}

func TestTLSLogRefusals(t *testing.T) {
	e, r, out, _ := logTree(t, logSites)
	write(t, e.Root, groupFile, "root:x:0:\n")
	err := e.TLSLog(context.Background())
	if err == nil || !strings.Contains(err.Error(), "there is no heimdall group, so the monitoring collector isn't installed") {
		t.Fatalf("got %v\n%s", err, out)
	}

	write(t, e.Root, groupFile, "heimdall:x:998:\n")
	r.version = "1.18.0"
	err = e.TLSLog(context.Background())
	if err == nil || !strings.Contains(err.Error(), "nginx 1.18.0 has no $ssl_curve; it needs 1.21.5 or newer") {
		t.Fatalf("got %v", err)
	}

	r.version = "1.24.0"
	write(t, e.Root, mainConf, strings.Replace(logMain, "http {", "http {\n\tlog_format heimdall_tls '$remote_addr';", 1))
	err = e.TLSLog(context.Background())
	if err == nil || !strings.Contains(err.Error(), "already defines log_format heimdall_tls with another format") {
		t.Fatalf("got %v", err)
	}

	e2, _, _, _ := logTree(t, map[string]string{"c": logSiteOff, "d": logSitePlain})
	err = e2.TLSLog(context.Background())
	if err == nil || !strings.Contains(err.Error(), "no server{} in the 3 files nginx reads serves TLS with logging on") {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(filepath.Join(e2.Root, logrotateTLS)); !os.IsNotExist(err) {
		t.Error("a refused run wrote the logrotate rule")
	}
}

func TestTLSLogVerifyFailurePutsEverythingBack(t *testing.T) {
	e, r, out, _ := logTree(t, logSites)
	r.noLog = true
	err := e.TLSLog(context.Background())
	if err == nil || !strings.Contains(err.Error(), "doesn't exist") || !strings.Contains(err.Error(), "every file was put back") {
		t.Fatalf("got %v\n%s", err, out)
	}
	if read(t, e.Root, mainConf) != logMain || read(t, e.Root, "/etc/nginx/sites-enabled/a") != logSiteInherits {
		t.Error("the files weren't put back")
	}
	if _, err := os.Stat(filepath.Join(e.Root, logrotateTLS)); !os.IsNotExist(err) {
		t.Error("the logrotate rule wasn't removed")
	}
	if _, err := os.Stat(filepath.Join(e.Root, tlsLogDir)); !os.IsNotExist(err) {
		t.Error("the new, empty log directory wasn't removed")
	}
	if p, _ := e.TLSLogPlanFor(context.Background()); len(p.Restorable) != 0 {
		t.Errorf("a put-back change is still restorable: %+v", p.Restorable)
	}
}
