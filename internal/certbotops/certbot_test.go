package certbotops

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/realmwatch/bifrost-agent/internal/runner"
)

const renewArgv = "/usr/bin/certbot renew --cert-name example.com --key-type ecdsa --elliptic-curve secp384r1 --force-renewal --non-interactive --no-random-sleep-on-renew"

const confText = `# renew_before_expiry = 30 days
version = 2.9.0
archive_dir = /etc/letsencrypt/archive/example.com
cert = /etc/letsencrypt/live/example.com/cert.pem

# Options used in the renewal process
[renewalparams]
account = 0123456789abcdef
authenticator = nginx
installer = nginx
server = https://acme-v02.api.letsencrypt.org/directory
key_type = rsa
`

func certPEM(t *testing.T, key crypto.Signer) []byte {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func writeFile(t *testing.T, root, p string, b []byte) {
	t.Helper()
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// writeVersion writes archive version n of example.com with key and
// points the live symlinks at it.
func writeVersion(t *testing.T, root string, n string, key crypto.Signer) {
	t.Helper()
	c := certPEM(t, key)
	for _, l := range liveLinks {
		writeFile(t, root, "/etc/letsencrypt/archive/example.com/"+l+n+".pem", c)
		link := filepath.Join(root, "/etc/letsencrypt/live/example.com", l+".pem")
		if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
			t.Fatal(err)
		}
		os.Remove(link)
		if err := os.Symlink("../../archive/example.com/"+l+n+".pem", link); err != nil {
			t.Fatal(err)
		}
	}
}

// renewRunner answers certbot --version and, for certbot renew, issues
// version 2 with renewKey (nil: fails) and updates the renewal file.
type renewRunner struct {
	*runner.Fake
	t        *testing.T
	root     string
	version  string
	renewKey crypto.Signer
}

func (r *renewRunner) Run(ctx context.Context, c runner.Command) (int, error) {
	argv := strings.Join(c.Argv, " ")
	switch {
	case argv == "/usr/bin/certbot --version":
		c.Stdout.Write([]byte("certbot " + r.version + "\n"))
		return 0, nil
	case argv == renewArgv:
		r.Fake.Calls = append(r.Fake.Calls, runner.Command{Argv: c.Argv})
		if r.renewKey == nil {
			c.Stderr.Write([]byte("Challenge failed for domain example.com\n"))
			return 1, nil
		}
		writeVersion(r.t, r.root, "2", r.renewKey)
		writeFile(r.t, r.root, "/etc/letsencrypt/renewal/example.com.conf", []byte(strings.Replace(confText, "key_type = rsa", "key_type = ecdsa\nelliptic_curve = secp384r1", 1)))
		return 0, nil
	}
	return r.Fake.Run(ctx, c)
}

func certTree(t *testing.T) (*Env, *renewRunner, *bytes.Buffer) {
	t.Helper()
	root := t.TempDir()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	writeVersion(t, root, "1", rsaKey)
	writeFile(t, root, "/etc/letsencrypt/renewal/example.com.conf", []byte(confText))
	writeFile(t, root, "/usr/bin/certbot", nil)
	writeFile(t, root, nginxBin, nil)
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r := &renewRunner{Fake: &runner.Fake{Default: &runner.Response{}}, t: t, root: root, version: "2.9.0", renewKey: ecKey}
	out := &bytes.Buffer{}
	now := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	e := &Env{Runner: r, Root: root, Out: out, Now: func() time.Time { now = now.Add(time.Second); return now }}
	return e, r, out
}

func link(t *testing.T, e *Env, l string) string {
	t.Helper()
	got, err := os.Readlink(filepath.Join(e.Root, "/etc/letsencrypt/live/example.com", l+".pem"))
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestValidCertName(t *testing.T) {
	for name, ok := range map[string]bool{"example.com": true, "example.com-0001": true, "a_b": true, "../etc": false, "a/b": false, "a..b": false, ".hidden": false, "": false, "-x": false} {
		if got := ValidCertName(name) == nil; got != ok {
			t.Errorf("%q: got %v, want %v", name, got, ok)
		}
	}
}

func TestRenewalConfAndCertKey(t *testing.T) {
	rc := renewalConf([]byte(confText))
	if rc["renewalparams.authenticator"] != "nginx" || rc["renewalparams.key_type"] != "rsa" || rc["version"] != "2.9.0" {
		t.Errorf("conf = %v", rc)
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if got, err := certKey(certPEM(t, ec)); err != nil || got != "ecdsa secp256r1" {
		t.Errorf("got %q %v", got, err)
	}
}

func TestKeyTypeThenRestore(t *testing.T) {
	e, r, out := certTree(t)
	ctx := context.Background()
	if err := e.KeyType(ctx, "example.com", "ecdsa", "secp384r1"); err != nil {
		t.Fatalf("key_type: %v\n%s", err, out)
	}
	if got := r.Argvs(); !reflect.DeepEqual(got, []string{"/usr/sbin/nginx -t", renewArgv, "/usr/sbin/nginx -t", "/usr/bin/systemctl reload nginx"}) {
		t.Errorf("commands: %v", got)
	}
	if !strings.Contains(out.String(), "example.com now has an ecdsa secp384r1 key (it had rsa)") || link(t, e, "cert") != "../../archive/example.com/cert2.pem" {
		t.Errorf("output:\n%s", out)
	}

	out.Reset()
	if err := e.KeyType(ctx, "example.com", "ecdsa", "secp384r1"); err != nil || !strings.Contains(out.String(), "already has an ecdsa secp384r1 key: nothing to change") {
		t.Fatalf("second run: %v\n%s", err, out)
	}

	out.Reset()
	if err := e.KeyTypeRestore(ctx, "example.com"); err != nil {
		t.Fatalf("restore: %v\n%s", err, out)
	}
	for _, l := range liveLinks {
		if got := link(t, e, l); got != "../../archive/example.com/"+l+"1.pem" {
			t.Errorf("%s -> %s", l, got)
		}
		if _, err := os.Stat(filepath.Join(e.Root, "/etc/letsencrypt/archive/example.com", l+"2.pem")); !os.IsNotExist(err) {
			t.Errorf("%s2.pem is still in the archive", l)
		}
	}
	b, _ := os.ReadFile(filepath.Join(e.Root, "/etc/letsencrypt/renewal/example.com.conf"))
	if string(b) != confText {
		t.Errorf("renewal file:\n%s", b)
	}
	if !strings.Contains(out.String(), "example.com is back as it was (rsa key)") {
		t.Errorf("output:\n%s", out)
	}
	out.Reset()
	if err := e.KeyTypeRestore(ctx, "example.com"); err != nil || !strings.Contains(out.String(), "nothing to do") {
		t.Errorf("second restore: %v %s", err, out)
	}
}

func TestKeyTypeFailurePutsTheCertificateBack(t *testing.T) {
	e, r, out := certTree(t)
	// certbot "renews" with a P-256 key, not the P-384 asked for.
	r.renewKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	err := e.KeyType(context.Background(), "example.com", "ecdsa", "secp384r1")
	if err == nil || !strings.Contains(err.Error(), "has an ecdsa secp256r1 key, not ecdsa secp384r1") || !strings.Contains(err.Error(), "were put back") {
		t.Fatalf("got %v\n%s", err, out)
	}
	if link(t, e, "privkey") != "../../archive/example.com/privkey1.pem" {
		t.Error("the links weren't put back")
	}
	b, _ := os.ReadFile(filepath.Join(e.Root, "/etc/letsencrypt/renewal/example.com.conf"))
	if string(b) != confText {
		t.Error("the renewal file wasn't put back")
	}
	out.Reset()
	if err := e.KeyTypeRestore(context.Background(), "example.com"); err != nil || !strings.Contains(out.String(), "nothing to do") {
		t.Errorf("a put-back change is still restorable: %v %s", err, out)
	}

	// A failed renewal changes nothing.
	r.renewKey = nil
	err = e.KeyType(context.Background(), "example.com", "ecdsa", "secp384r1")
	if err == nil || !strings.Contains(err.Error(), "certbot renew failed with status 1") || link(t, e, "cert") != "../../archive/example.com/cert1.pem" {
		t.Fatalf("got %v", err)
	}
}

func TestKeyTypeRefusals(t *testing.T) {
	e, r, _ := certTree(t)
	ctx := context.Background()
	for _, c := range []struct {
		cert, keyType, curve, want string
	}{
		{"../x", "ecdsa", "secp384r1", "isn't a certbot certificate name"},
		{"example.com", "rsa", "secp384r1", "only ecdsa"},
		{"example.com", "ecdsa", "secp521r1", "secp256r1 or secp384r1"},
		{"example.org", "ecdsa", "secp384r1", "no certbot certificate example.org"},
	} {
		if err := e.KeyType(ctx, c.cert, c.keyType, c.curve); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: got %v", c, err)
		}
	}
	conf := filepath.Join(e.Root, "/etc/letsencrypt/renewal/example.com.conf")
	writeFile(t, e.Root, "/etc/letsencrypt/renewal/example.com.conf", []byte(strings.Replace(confText, "authenticator = nginx", "authenticator = manual", 1)))
	if err := e.KeyType(ctx, "example.com", "ecdsa", "secp384r1"); err == nil || !strings.Contains(err.Error(), "manual authenticator") {
		t.Errorf("manual: got %v", err)
	}
	writeFile(t, e.Root, "/etc/letsencrypt/renewal/example.com.conf", []byte(confText+"reuse_key = True\n"))
	if err := e.KeyType(ctx, "example.com", "ecdsa", "secp384r1"); err == nil || !strings.Contains(err.Error(), "reuse_key on") {
		t.Errorf("reuse_key: got %v", err)
	}
	if err := os.WriteFile(conf, []byte(confText), 0o644); err != nil {
		t.Fatal(err)
	}
	r.version = "1.9.0"
	if err := e.KeyType(ctx, "example.com", "ecdsa", "secp384r1"); err == nil || !strings.Contains(err.Error(), "certbot 1.9 can't issue ECDSA certificates; it needs 1.10 or newer") {
		t.Errorf("old certbot: got %v", err)
	}
	os.Remove(filepath.Join(e.Root, "/usr/bin/certbot"))
	if err := e.KeyType(ctx, "example.com", "ecdsa", "secp384r1"); err == nil || !strings.Contains(err.Error(), "certbot isn't installed") {
		t.Errorf("no certbot: got %v", err)
	}
	for _, a := range r.Argvs() {
		if strings.Contains(a, "renew") {
			t.Errorf("a refused run renewed: %s", a)
		}
	}
}

func TestKeyTypeRestoreRefusesWhenTheOldFilesAreGone(t *testing.T) {
	e, _, out := certTree(t)
	ctx := context.Background()
	if err := e.KeyType(ctx, "example.com", "ecdsa", "secp384r1"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	os.Remove(filepath.Join(e.Root, "/etc/letsencrypt/archive/example.com/privkey1.pem"))
	err := e.KeyTypeRestore(ctx, "example.com")
	if err == nil || !strings.Contains(err.Error(), "the previous certificate's files are gone: /etc/letsencrypt/archive/example.com/privkey1.pem") {
		t.Fatalf("got %v", err)
	}
	if link(t, e, "cert") != "../../archive/example.com/cert2.pem" {
		t.Error("a refused restore changed a link")
	}
}
