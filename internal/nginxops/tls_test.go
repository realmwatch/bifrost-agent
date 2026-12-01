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

const tlsMain = `events { worker_connections 768; }
http {
	ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3; # Dropping SSLv3
	ssl_prefer_server_ciphers on;
	include sites-enabled/*;
}
`

// A site whose ciphers are weak, with a stricter protocol list, and a site
// already inside the intermediate set.
const tlsSiteWeak = `server {
	listen 443 ssl;
	listen [::]:443 ssl;
	server_name example.com *.example.com;
	ssl_protocols TLSv1.3;
	ssl_ciphers "HIGH:3DES:@SECLEVEL=0";
}
`

const tlsSiteStrict = `server {
	listen 8443 ssl;
	ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384;
	ssl_prefer_server_ciphers on;
}
`

// tlsRunner answers nginx -v, openssl ciphers and openssl s_client: before
// the first reload of nginx, accept says which probes are accepted, and
// after it, acceptAfter.
type tlsRunner struct {
	*runner.Fake
	version     string
	accept      map[string]bool
	acceptAfter map[string]bool
	reloads     int
}

var probeFlags = map[string]string{"-tls1": "TLS 1.0", "-tls1_1": "TLS 1.1", "DES-CBC3-SHA:@SECLEVEL=0": "3DES", "-tls1_2": "TLS 1.2", "-tls1_3": "TLS 1.3"}

func (r *tlsRunner) Run(ctx context.Context, c runner.Command) (int, error) {
	argv := strings.Join(c.Argv, " ")
	switch {
	case argv == "/usr/bin/systemctl reload nginx":
		r.reloads++
	case argv == "/usr/sbin/nginx -v":
		r.Fake.Calls = append(r.Fake.Calls, runner.Command{Argv: c.Argv})
		c.Stderr.Write([]byte("nginx version: nginx/" + r.version + " (Ubuntu)\n"))
		return 0, nil
	case strings.HasPrefix(argv, "/usr/bin/openssl ciphers -s -tls1_2 "):
		list := c.Argv[len(c.Argv)-1]
		r.Fake.Calls = append(r.Fake.Calls, runner.Command{Argv: c.Argv})
		out := map[string]string{
			"HIGH:3DES:@SECLEVEL=0":                                   "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256:AES128-SHA:DES-CBC3-SHA",
			"ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384": "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384",
		}[list]
		c.Stdout.Write([]byte(out + "\n"))
		return 0, nil
	case strings.HasPrefix(argv, "/usr/bin/openssl s_client "):
		label := ""
		for _, a := range c.Argv {
			if l, ok := probeFlags[a]; ok && (label == "" || l == "3DES") {
				label = l
			}
		}
		accept := r.accept
		if r.reloads > 0 {
			accept = r.acceptAfter
		}
		if label == "3DES" && accept[label] == false {
			c.Stdout.Write([]byte("no cipher match\n"))
			return 1, nil
		}
		if accept[label] {
			c.Stdout.Write([]byte("New, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256\n"))
			return 0, nil
		}
		c.Stdout.Write([]byte("alert protocol version\n"))
		return 1, nil
	}
	return r.Fake.Run(ctx, c)
}

func (r *tlsRunner) commands() []string {
	var out []string
	for _, a := range r.Argvs() {
		if !strings.HasPrefix(a, "/usr/bin/openssl") {
			out = append(out, a)
		}
	}
	return out
}

func tlsTree(t *testing.T, main string, sites map[string]string) (*Env, *tlsRunner, *bytes.Buffer) {
	t.Helper()
	root := t.TempDir()
	write(t, root, mainConf, main)
	write(t, root, "/usr/sbin/nginx", "")
	if err := os.MkdirAll(filepath.Join(root, "/etc/nginx/sites-enabled"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range sites {
		write(t, root, "/etc/nginx/sites-enabled/"+name, content)
	}
	r := &tlsRunner{
		Fake:        &runner.Fake{Default: &runner.Response{}},
		version:     "1.18.0",
		accept:      map[string]bool{"TLS 1.0": true, "TLS 1.1": true, "TLS 1.2": true, "TLS 1.3": true},
		acceptAfter: map[string]bool{"TLS 1.2": true, "TLS 1.3": true},
	}
	out := &bytes.Buffer{}
	now := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	e := &Env{Runner: r, Root: root, Out: out, Sleep: func(time.Duration) {},
		Now: func() time.Time { now = now.Add(time.Second); return now }}
	return e, r, out
}

func TestTLSPlanRewritesOnlyWhatIsWeak(t *testing.T) {
	e, _, _ := tlsTree(t, tlsMain, map[string]string{"a": tlsSiteWeak, "b": tlsSiteStrict})
	p, err := e.TLSPlanFor(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []Change{
		{File: mainConf, Line: 3, Before: "\tssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3; # Dropping SSLv3", After: "\tssl_protocols TLSv1.2 TLSv1.3; # Dropping SSLv3"},
		{File: "/etc/nginx/sites-enabled/a", Line: 6, Before: "\tssl_ciphers \"HIGH:3DES:@SECLEVEL=0\";", After: "\tssl_ciphers " + intermediateCiphers + "; ssl_prefer_server_ciphers off;"},
	}
	if !reflect.DeepEqual(p.Changes, want) {
		t.Errorf("changes:\n got %+v\nwant %+v", p.Changes, want)
	}
	if p.NginxVersion != "1.18.0" || len(p.Notes) != 1 || !strings.Contains(p.Notes[0], "such as AES128-SHA, DES-CBC3-SHA") {
		t.Errorf("plan = %+v", p)
	}
}

func TestTLSIntermediateThenRestore(t *testing.T) {
	e, r, out := tlsTree(t, tlsMain, map[string]string{"a": tlsSiteWeak, "b": tlsSiteStrict})
	ctx := context.Background()
	if err := e.TLSIntermediate(ctx); err != nil {
		t.Fatalf("intermediate: %v\n%s", err, out)
	}
	if got := r.commands(); !reflect.DeepEqual(got, []string{"/usr/sbin/nginx -v", "/usr/sbin/nginx -t", "/usr/sbin/nginx -t", "/usr/bin/systemctl reload nginx"}) {
		t.Errorf("commands: %v", got)
	}
	for _, want := range []string{
		"Before the change:\n  127.0.0.1:443 example.com: TLS 1.0 accepted, TLS 1.1 accepted, 3DES n/a (this OpenSSL can't offer it), TLS 1.2 accepted, TLS 1.3 accepted\n",
		"  [::1]:443 example.com: ", "  127.0.0.1:8443 (no name): ",
		"After the change:\n  127.0.0.1:443 example.com: TLS 1.0 refused, TLS 1.1 refused",
		"nginx uses the intermediate TLS profile: 2 line(s) in 2 file(s) changed",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if site := read(t, e.Root, "/etc/nginx/sites-enabled/b"); site != tlsSiteStrict {
		t.Errorf("the strict site changed:\n%s", site)
	}
	if site := read(t, e.Root, "/etc/nginx/sites-enabled/a"); !strings.Contains(site, "ssl_protocols TLSv1.3;") {
		t.Errorf("the stricter protocol list changed:\n%s", site)
	}

	// Again: nothing left to change.
	out.Reset()
	if err := e.TLSIntermediate(ctx); err != nil || !strings.Contains(out.String(), "nothing to change") {
		t.Fatalf("second run: %v\n%s", err, out)
	}

	if err := e.TLSRestore(ctx); err != nil {
		t.Fatalf("restore: %v\n%s", err, out)
	}
	if read(t, e.Root, mainConf) != tlsMain || read(t, e.Root, "/etc/nginx/sites-enabled/a") != tlsSiteWeak {
		t.Error("restore didn't put the files back")
	}
	out.Reset()
	if err := e.TLSRestore(ctx); err != nil || !strings.Contains(out.String(), "nothing to do") {
		t.Errorf("second restore: %v %s", err, out)
	}
}

func TestTLSNothingToChange(t *testing.T) {
	main := strings.Replace(tlsMain, "TLSv1 TLSv1.1 TLSv1.2 TLSv1.3", "TLSv1.2 TLSv1.3", 1)
	e, r, out := tlsTree(t, main, map[string]string{"b": tlsSiteStrict})
	if err := e.TLSIntermediate(context.Background()); err != nil || !strings.Contains(out.String(), "nothing to change") {
		t.Fatalf("got %v\n%s", err, out)
	}
	if got := r.commands(); !reflect.DeepEqual(got, []string{"/usr/sbin/nginx -v"}) {
		t.Errorf("commands: %v", got)
	}
}

func TestTLSDefaultWeakNginxGetsAnHTTPLine(t *testing.T) {
	main := "events {}\nhttp {\n\tinclude sites-enabled/*;\n}\n"
	site := "server {\n\tlisten 443 ssl;\n\tserver_name example.com;\n}\n"
	e, _, _ := tlsTree(t, main, map[string]string{"a": site})
	p, err := e.TLSPlanFor(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []Change{{File: mainConf, Line: 2, Before: "http {", After: "http { ssl_protocols TLSv1.2 TLSv1.3;"}}
	if !reflect.DeepEqual(p.Changes, want) || len(p.Notes) != 1 || !strings.Contains(p.Notes[0], "nginx 1.18.0 enables TLS 1.0 and 1.1 by default") {
		t.Errorf("plan = %+v", p)
	}

	// nginx 1.23.4 and later default to TLS 1.2 and 1.3.
	e.Runner.(*tlsRunner).version = "1.24.0"
	if p, err := e.TLSPlanFor(context.Background()); err != nil || len(p.Changes) != 0 {
		t.Errorf("plan on 1.24.0 = %+v, %v", p, err)
	}
}

func TestTLSVerifyFailurePutsEverythingBack(t *testing.T) {
	e, r, out := tlsTree(t, tlsMain, map[string]string{"a": tlsSiteWeak, "b": tlsSiteStrict})
	// Something nginx's config doesn't show still enables TLS 1.0.
	r.acceptAfter["TLS 1.0"] = true
	err := e.TLSIntermediate(context.Background())
	if err == nil || !strings.Contains(err.Error(), "127.0.0.1:443 example.com still accepts TLS 1.0") || !strings.Contains(err.Error(), "every file was put back") {
		t.Fatalf("got %v\n%s", err, out)
	}
	if read(t, e.Root, mainConf) != tlsMain || read(t, e.Root, "/etc/nginx/sites-enabled/a") != tlsSiteWeak {
		t.Error("the files weren't put back")
	}
	if got := r.commands(); !reflect.DeepEqual(got, []string{"/usr/sbin/nginx -v", "/usr/sbin/nginx -t", "/usr/sbin/nginx -t", "/usr/bin/systemctl reload nginx", "/usr/sbin/nginx -t", "/usr/bin/systemctl reload nginx"}) {
		t.Errorf("commands: %v", got)
	}
	if p, _ := e.TLSPlanFor(context.Background()); len(p.Restorable) != 0 {
		t.Errorf("a put-back change is still restorable: %+v", p.Restorable)
	}

	// TLS 1.2 that worked before and doesn't now fails it too.
	r.acceptAfter = map[string]bool{"TLS 1.3": true}
	r.reloads = 0
	err = e.TLSIntermediate(context.Background())
	if err == nil || !strings.Contains(err.Error(), "accepted TLS 1.2 before but not now") {
		t.Fatalf("got %v", err)
	}
}

func TestTLSRestoreRefusesWhenALineChangedSince(t *testing.T) {
	e, _, out := tlsTree(t, tlsMain, map[string]string{"a": tlsSiteWeak})
	ctx := context.Background()
	if err := e.TLSIntermediate(ctx); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	edited := strings.Replace(read(t, e.Root, mainConf), "TLSv1.2 TLSv1.3;", "TLSv1.3;", 1)
	write(t, e.Root, mainConf, edited)
	before := read(t, e.Root, "/etc/nginx/sites-enabled/a")
	err := e.TLSRestore(ctx)
	if err == nil || !strings.Contains(err.Error(), "nginx.conf:3 has changed since") {
		t.Fatalf("got %v", err)
	}
	if read(t, e.Root, "/etc/nginx/sites-enabled/a") != before || read(t, e.Root, mainConf) != edited {
		t.Error("the refused restore changed a file")
	}
}

func TestTLSMultiLineArgsKeepTheirLines(t *testing.T) {
	main := "events {}\nhttp {\n\tssl_protocols TLSv1\n\t\tTLSv1.2;\n\tinclude sites-enabled/*;\n}\n"
	e, _, _ := tlsTree(t, main, nil)
	p, err := e.TLSPlanFor(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []Change{
		{File: mainConf, Line: 3, Before: "\tssl_protocols TLSv1", After: "\tssl_protocols TLSv1.2 TLSv1.3"},
		{File: mainConf, Line: 4, Before: "\t\tTLSv1.2;", After: ";"},
	}
	if !reflect.DeepEqual(p.Changes, want) {
		t.Errorf("changes = %+v", p.Changes)
	}
}
