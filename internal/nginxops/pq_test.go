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

const pqMain = `events { worker_connections 768; }
http {
	ssl_protocols TLSv1.2 TLSv1.3;
	ssl_ecdh_curve X25519:prime256v1:secp384r1; # set by hand
	include sites-enabled/*;
}
`

// A site with its own classic list over two lines, and one that already
// offers ML-KEM.
const pqSiteClassic = `server {
	listen 443 ssl;
	server_name example.com;
	ssl_ecdh_curve secp384r1:
		prime256v1;
}
`

const pqSiteHybrid = `server {
	listen 8443 ssl;
	ssl_ecdh_curve X25519MLKEM768:X25519;
}
`

// pqRunner answers nginx -v and -V, openssl version and openssl s_client:
// before the first reload the server negotiates before, after it after
// ("" for a failed handshake); TLS 1.2 works unless tls12After is false
// after the reload.
type pqRunner struct {
	*runner.Fake
	nginxV    string
	openssl   string
	before    string
	after     string
	tls12Off  bool
	reloads   int
	groupArgs []string
}

func (r *pqRunner) Run(ctx context.Context, c runner.Command) (int, error) {
	argv := strings.Join(c.Argv, " ")
	switch {
	case argv == "/usr/bin/systemctl reload nginx":
		r.reloads++
	case argv == "/usr/sbin/nginx -v":
		r.Fake.Calls = append(r.Fake.Calls, runner.Command{Argv: c.Argv})
		c.Stderr.Write([]byte("nginx version: nginx/1.26.3 (Ubuntu)\n"))
		return 0, nil
	case argv == "/usr/sbin/nginx -V":
		r.Fake.Calls = append(r.Fake.Calls, runner.Command{Argv: c.Argv})
		c.Stderr.Write([]byte(r.nginxV))
		return 0, nil
	case argv == "/usr/bin/openssl version":
		c.Stdout.Write([]byte(r.openssl))
		return 0, nil
	case strings.HasPrefix(argv, "/usr/bin/openssl s_client "):
		if strings.Contains(argv, "-tls1_2") {
			if r.tls12Off && r.reloads > 0 {
				c.Stdout.Write([]byte("alert handshake failure\n"))
				return 1, nil
			}
			c.Stdout.Write([]byte("Server Temp Key: X25519, 253 bits\nNew, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256\n"))
			return 0, nil
		}
		group := c.Argv[len(c.Argv)-1]
		r.groupArgs = append(r.groupArgs, group)
		got := r.before
		if r.reloads > 0 {
			got = r.after
		}
		if got == "" {
			c.Stdout.Write([]byte("40E7:error:0A000410:SSL routines:ssl3_read_bytes:sslv3 alert handshake failure\n"))
			return 1, nil
		}
		c.Stdout.Write([]byte("---\nNegotiated TLS1.3 group: " + got + "\n---\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n"))
		return 0, nil
	}
	return r.Fake.Run(ctx, c)
}

func (r *pqRunner) commands() []string {
	var out []string
	for _, a := range r.Argvs() {
		if !strings.HasPrefix(a, "/usr/bin/openssl") {
			out = append(out, a)
		}
	}
	return out
}

const nginxV35 = "nginx version: nginx/1.26.3 (Ubuntu)\nbuilt with OpenSSL 3.5.3 16 Sep 2025\nTLS SNI support enabled\nconfigure arguments: --with-cc-opt='-g' --http-log-path=/var/log/nginx/access.log --error-log-path=stderr\n"

func pqTree(t *testing.T, main string, sites map[string]string) (*Env, *pqRunner, *bytes.Buffer) {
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
	r := &pqRunner{
		Fake:    &runner.Fake{Default: &runner.Response{}},
		nginxV:  nginxV35,
		openssl: "OpenSSL 3.5.3 16 Sep 2025 (Library: OpenSSL 3.5.3 16 Sep 2025)\n",
		before:  "X25519",
		after:   "X25519MLKEM768",
	}
	out := &bytes.Buffer{}
	now := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	e := &Env{Runner: r, Root: root, Out: out, Sleep: func(time.Duration) {},
		Now: func() time.Time { now = now.Add(time.Second); return now }}
	return e, r, out
}

func TestNginxOpenSSL(t *testing.T) {
	for in, want := range map[string]string{
		"built with OpenSSL 3.0.2 15 Mar 2022 (running with OpenSSL 3.5.1 1 Jul 2025)": "3.5.1",
		"built with OpenSSL 3.5.0 8 Apr 2025":                                          "3.5.0",
		"built with OpenSSL 1.1.1f  31 Mar 2020":                                       "1.1.1",
		"built with BoringSSL":                                                         "",
	} {
		v, ok := nginxOpenSSL(in)
		got := ""
		if ok {
			got = versionString(v)
		}
		if got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestNegotiatedGroup(t *testing.T) {
	for in, want := range map[string]string{
		"Peer signature type: rsa_pss_rsae_sha256\nNegotiated TLS1.3 group: X25519MLKEM768\n---\n": "X25519MLKEM768",
		"Server Temp Key: X25519, 253 bits\n":                                                      "X25519",
		"Peer Temp Key: ECDH, prime256v1, 256 bits\n":                                              "ECDH",
		"    Negotiated TLS1.3 group: SecP384r1MLKEM1024\nServer Temp Key: X25519, 253 bits\n":     "SecP384r1MLKEM1024",
		"no peer certificate available\n":                                                          "",
	} {
		if got := negotiatedGroup(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestHasPQGroup(t *testing.T) {
	for in, want := range map[string]bool{
		"X25519:prime256v1":          false,
		"x25519mlkem768:X25519":      true,
		"*SecP384r1MLKEM1024/X25519": true,
		"?X25519MLKEM768:secp384r1":  true,
		"DEFAULT:-X25519MLKEM768":    true,
		"-X25519MLKEM768:X25519":     false,
		"auto":                       true,
		"secp384r1":                  false,
	} {
		if got := hasPQGroup(in); got != want {
			t.Errorf("%q: got %v, want %v", in, got, want)
		}
	}
}

func TestPQPracticalPlan(t *testing.T) {
	e, _, _ := pqTree(t, pqMain, map[string]string{"a": pqSiteClassic, "b": pqSiteHybrid})
	p, err := e.PQPlanFor(context.Background(), PolicyPractical)
	if err != nil {
		t.Fatal(err)
	}
	want := []Change{
		{File: mainConf, Line: 4, Before: "\tssl_ecdh_curve X25519:prime256v1:secp384r1; # set by hand", After: "# bifrost: \tssl_ecdh_curve X25519:prime256v1:secp384r1; # set by hand"},
		{File: "/etc/nginx/sites-enabled/a", Line: 4, Before: "\tssl_ecdh_curve secp384r1:", After: "# bifrost: \tssl_ecdh_curve secp384r1:"},
		{File: "/etc/nginx/sites-enabled/a", Line: 5, Before: "\t\tprime256v1;", After: "# bifrost: \t\tprime256v1;"},
	}
	if !reflect.DeepEqual(p.Changes, want) {
		t.Errorf("changes:\n got %+v\nwant %+v", p.Changes, want)
	}
	if p.NginxOpenSSL != "3.5.3" || !p.OpenSSLCanDoPQ || len(p.Notes) != 2 {
		t.Errorf("plan = %+v", p)
	}
}

func TestPQCNSA2Plan(t *testing.T) {
	e, _, _ := pqTree(t, pqMain, map[string]string{"a": pqSiteClassic, "b": pqSiteHybrid})
	p, err := e.PQPlanFor(context.Background(), PolicyCNSA2)
	if err != nil {
		t.Fatal(err)
	}
	want := []Change{
		{File: mainConf, Line: 4, Before: "\tssl_ecdh_curve X25519:prime256v1:secp384r1; # set by hand", After: "\tssl_ecdh_curve " + cnsa2Groups + "; # set by hand"},
		{File: "/etc/nginx/sites-enabled/a", Line: 4, Before: "\tssl_ecdh_curve secp384r1:", After: "# bifrost: \tssl_ecdh_curve secp384r1:"},
		{File: "/etc/nginx/sites-enabled/a", Line: 5, Before: "\t\tprime256v1;", After: "# bifrost: \t\tprime256v1;"},
		{File: "/etc/nginx/sites-enabled/b", Line: 3, Before: "\tssl_ecdh_curve X25519MLKEM768:X25519;", After: "# bifrost: \tssl_ecdh_curve X25519MLKEM768:X25519;"},
	}
	if !reflect.DeepEqual(p.Changes, want) {
		t.Errorf("changes:\n got %+v\nwant %+v", p.Changes, want)
	}

	// With no ssl_ecdh_curve in http{}, one is added after "http {".
	main := strings.Replace(pqMain, "\tssl_ecdh_curve X25519:prime256v1:secp384r1; # set by hand\n", "", 1)
	e, _, _ = pqTree(t, main, map[string]string{"b": pqSiteHybrid})
	p, err = e.PQPlanFor(context.Background(), PolicyCNSA2)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Changes) != 2 || p.Changes[0].After != "http { ssl_ecdh_curve "+cnsa2Groups+";" {
		t.Errorf("changes = %+v", p.Changes)
	}
}

func TestTLSPQThenRestore(t *testing.T) {
	e, r, out := pqTree(t, pqMain, map[string]string{"a": pqSiteClassic, "b": pqSiteHybrid})
	ctx := context.Background()
	if err := e.TLSPQ(ctx, PolicyPractical); err != nil {
		t.Fatalf("tls_pq: %v\n%s", err, out)
	}
	if got := r.commands(); !reflect.DeepEqual(got, []string{"/usr/sbin/nginx -v", "/usr/sbin/nginx -V", "/usr/sbin/nginx -t", "/usr/sbin/nginx -t", "/usr/bin/systemctl reload nginx"}) {
		t.Errorf("commands: %v", got)
	}
	for _, want := range []string{
		"Before the change:\n  127.0.0.1:443 example.com: X25519MLKEM768 X25519, TLS 1.2 accepted\n",
		"After the change:\n  127.0.0.1:443 example.com: X25519MLKEM768 X25519MLKEM768, TLS 1.2 accepted\n",
		"nginx offers post-quantum key exchange (practical policy): 3 line(s) in 2 file(s) changed",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if read(t, e.Root, "/etc/nginx/sites-enabled/b") != pqSiteHybrid {
		t.Error("the site already offering ML-KEM changed")
	}
	for _, g := range r.groupArgs {
		if g != "X25519MLKEM768" {
			t.Errorf("probed group %q", g)
		}
	}

	out.Reset()
	if err := e.TLSPQ(ctx, PolicyPractical); err != nil || !strings.Contains(out.String(), "nothing to change") {
		t.Fatalf("second run: %v\n%s", err, out)
	}

	if err := e.TLSPQRestore(ctx); err != nil {
		t.Fatalf("restore: %v\n%s", err, out)
	}
	if read(t, e.Root, mainConf) != pqMain || read(t, e.Root, "/etc/nginx/sites-enabled/a") != pqSiteClassic {
		t.Error("restore didn't put the files back")
	}
	out.Reset()
	if err := e.TLSPQRestore(ctx); err != nil || !strings.Contains(out.String(), "nothing to do") {
		t.Errorf("second restore: %v %s", err, out)
	}
}

func TestTLSPQCNSA2ProbesItsGroup(t *testing.T) {
	e, r, out := pqTree(t, pqMain, map[string]string{"a": pqSiteClassic})
	r.after = "SecP384r1MLKEM1024"
	if err := e.TLSPQ(context.Background(), PolicyCNSA2); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(read(t, e.Root, mainConf), "ssl_ecdh_curve "+cnsa2Groups+"; # set by hand") {
		t.Errorf("nginx.conf:\n%s", read(t, e.Root, mainConf))
	}
	for _, g := range r.groupArgs {
		if g != "SecP384r1MLKEM1024" {
			t.Errorf("probed group %q", g)
		}
	}
}

func TestTLSPQRefusesOldOpenSSL(t *testing.T) {
	e, r, out := pqTree(t, pqMain, nil)
	r.nginxV = "nginx version: nginx/1.24.0 (Ubuntu)\nbuilt with OpenSSL 3.0.13 30 Jan 2024\n"
	err := e.TLSPQ(context.Background(), PolicyPractical)
	if err == nil || !strings.Contains(err.Error(), "nginx runs with OpenSSL 3.0.13, which can't do ML-KEM; it needs 3.5 or newer (Ubuntu 26.04, Debian 13)") {
		t.Fatalf("got %v\n%s", err, out)
	}
	if read(t, e.Root, mainConf) != pqMain {
		t.Error("a refused change changed nginx.conf")
	}

	// "running with" wins over "built with".
	r.nginxV = "built with OpenSSL 3.0.13 30 Jan 2024 (running with OpenSSL 3.5.0 8 Apr 2025)\n"
	if p, err := e.PQPlanFor(context.Background(), PolicyPractical); err != nil || !p.OpenSSLCanDoPQ || p.NginxOpenSSL != "3.5.0" {
		t.Errorf("plan = %+v, %v", p, err)
	}

	// The probes' openssl must do ML-KEM too.
	r.openssl = "OpenSSL 3.0.13 30 Jan 2024\n"
	err = e.TLSPQ(context.Background(), PolicyPractical)
	if err == nil || !strings.Contains(err.Error(), "is version 3.0.13, which can't offer ML-KEM") {
		t.Fatalf("got %v", err)
	}
	if read(t, e.Root, mainConf) != pqMain {
		t.Error("a refused change changed nginx.conf")
	}
}

func TestTLSPQNothingToChange(t *testing.T) {
	main := strings.Replace(pqMain, "\tssl_ecdh_curve X25519:prime256v1:secp384r1; # set by hand\n", "", 1)
	e, r, out := pqTree(t, main, map[string]string{"b": pqSiteHybrid})
	if err := e.TLSPQ(context.Background(), PolicyPractical); err != nil || !strings.Contains(out.String(), "already offers post-quantum key exchange") {
		t.Fatalf("got %v\n%s", err, out)
	}
	if got := r.commands(); !reflect.DeepEqual(got, []string{"/usr/sbin/nginx -v", "/usr/sbin/nginx -V"}) {
		t.Errorf("commands: %v", got)
	}
}

func TestTLSPQVerifyFailurePutsEverythingBack(t *testing.T) {
	e, r, out := pqTree(t, pqMain, map[string]string{"a": pqSiteClassic})
	r.after = "X25519"
	err := e.TLSPQ(context.Background(), PolicyPractical)
	if err == nil || !strings.Contains(err.Error(), "127.0.0.1:443 example.com didn't negotiate X25519MLKEM768 (negotiated X25519)") || !strings.Contains(err.Error(), "every file was put back") {
		t.Fatalf("got %v\n%s", err, out)
	}
	if read(t, e.Root, mainConf) != pqMain || read(t, e.Root, "/etc/nginx/sites-enabled/a") != pqSiteClassic {
		t.Error("the files weren't put back")
	}
	if got := r.commands(); !reflect.DeepEqual(got, []string{"/usr/sbin/nginx -v", "/usr/sbin/nginx -V", "/usr/sbin/nginx -t", "/usr/sbin/nginx -t", "/usr/bin/systemctl reload nginx", "/usr/sbin/nginx -t", "/usr/bin/systemctl reload nginx"}) {
		t.Errorf("commands: %v", got)
	}
	if p, _ := e.PQPlanFor(context.Background(), PolicyPractical); len(p.Restorable) != 0 {
		t.Errorf("a put-back change is still restorable: %+v", p.Restorable)
	}

	// TLS 1.2 that worked before and doesn't now fails it too.
	r.after, r.tls12Off, r.reloads = "X25519MLKEM768", true, 0
	err = e.TLSPQ(context.Background(), PolicyPractical)
	if err == nil || !strings.Contains(err.Error(), "accepted TLS 1.2 before but not now") {
		t.Fatalf("got %v", err)
	}
}

func TestTLSPQRefusesASharedLine(t *testing.T) {
	site := "server { listen 443 ssl; ssl_ecdh_curve X25519; }\n"
	e, _, _ := pqTree(t, pqMain, map[string]string{"a": site})
	_, err := e.PQPlanFor(context.Background(), PolicyPractical)
	if err == nil || !strings.Contains(err.Error(), "sites-enabled/a:1: ssl_ecdh_curve shares its line with another directive") {
		t.Fatalf("got %v", err)
	}
}

func TestTLSPQRestoreRefusesWhenALineChangedSince(t *testing.T) {
	e, _, out := pqTree(t, pqMain, map[string]string{"a": pqSiteClassic})
	ctx := context.Background()
	if err := e.TLSPQ(ctx, PolicyPractical); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	edited := strings.Replace(read(t, e.Root, mainConf), "# bifrost: \tssl_ecdh_curve", "\tssl_ecdh_curve", 1)
	write(t, e.Root, mainConf, edited)
	err := e.TLSPQRestore(ctx)
	if err == nil || !strings.Contains(err.Error(), "nginx.conf:4 has changed since") {
		t.Fatalf("got %v", err)
	}
	if read(t, e.Root, mainConf) != edited {
		t.Error("the refused restore changed a file")
	}
}
