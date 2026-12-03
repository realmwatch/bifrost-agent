// Package certbotops changes a certbot certificate for the certbot.*
// operations: moving one lineage to an ECDSA key by renewing it, and
// putting the previous certificate and renewal settings back. It runs as
// root through sudo.
package certbotops

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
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
	backupRoot  = "/var/backups/certbot-key"
	letsencrypt = "/etc/letsencrypt"
	renewalDir  = letsencrypt + "/renewal"
	liveDir     = letsencrypt + "/live"
	nginxBin    = "/usr/sbin/nginx"
	systemctl   = "/usr/bin/systemctl"
	// renewTimeout bounds certbot renew: the ACME challenge, issuance and
	// any hooks.
	renewTimeout = 10 * time.Minute
)

var (
	// certbotBins are where certbot is installed: the snap, the distro
	// package and pip, in that order.
	certbotBins = []string{"/snap/bin/certbot", "/usr/bin/certbot", "/usr/local/bin/certbot"}

	certNameRe       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$`)
	certbotVersionRe = regexp.MustCompile(`certbot ([0-9]+)\.([0-9]+)`)
	archiveFileRe    = regexp.MustCompile(`^(cert|chain|fullchain|privkey)([0-9]+)\.pem$`)

	// liveLinks are the four symlinks certbot keeps in live/<cert>/.
	liveLinks = []string{"cert", "chain", "fullchain", "privkey"}

	// curves maps the curve param to Go's curve name.
	curves = map[string]string{"secp256r1": "P-256", "secp384r1": "P-384"}
)

// Env holds what the operations need; tests replace all of it.
type Env struct {
	Runner runner.Runner
	// Root prefixes every host path (tests).
	Root string
	Now  func() time.Time
	Out  io.Writer
}

func (e *Env) path(p string) string { return filepath.Join(e.Root, p) }

func (e *Env) say(format string, a ...any) { fmt.Fprintf(e.Out, format+"\n", a...) }

// Manifest is what a key type backup records: the certificate, the
// renewal configuration and live symlinks as they were, and, once
// restored, nothing more (the restored mark).
type Manifest struct {
	Created string             `json:"created"`
	Cert    string             `json:"cert"`
	KeyType string             `json:"key_type"`
	Curve   string             `json:"curve"`
	Before  string             `json:"before"`
	Entries []filebackup.Entry `json:"entries"`
}

// ValidCertName checks a certbot lineage name: a plain file name, no "/"
// and no "..".
func ValidCertName(cert string) error {
	if !certNameRe.MatchString(cert) || strings.Contains(cert, "..") {
		return fmt.Errorf("refused: %q isn't a certbot certificate name", cert)
	}
	return nil
}

// renewalConf reads a certbot renewal configuration: top-level keys and
// [renewalparams] keys, the latter prefixed "renewalparams.".
func renewalConf(b []byte) map[string]string {
	out := map[string]string{}
	section := ""
	scanner := bufio.NewScanner(strings.NewReader(string(b)))
	for scanner.Scan() {
		l := strings.TrimSpace(scanner.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if strings.HasPrefix(l, "[") && strings.HasSuffix(l, "]") {
			section = strings.TrimSpace(l[1 : len(l)-1])
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if section != "" {
			k = section + "." + k
		}
		out[k] = strings.TrimSpace(v)
	}
	return out
}

// certKey describes the key of a PEM certificate: "ecdsa secp384r1",
// "rsa 2048" and so on.
func certKey(b []byte) (string, error) {
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", errors.New("no PEM certificate")
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", err
	}
	switch k := c.PublicKey.(type) {
	case *ecdsa.PublicKey:
		name := k.Curve.Params().Name
		for param, goName := range curves {
			if goName == name {
				return "ecdsa " + param, nil
			}
		}
		return "ecdsa " + name, nil
	}
	return strings.ToLower(c.PublicKeyAlgorithm.String()), nil
}

func (e *Env) liveKey(cert string) (string, error) {
	b, err := os.ReadFile(e.path(filepath.Join(liveDir, cert, "cert.pem")))
	if err != nil {
		return "", err
	}
	return certKey(b)
}

func (e *Env) certbot() (string, error) {
	for _, b := range certbotBins {
		if _, err := os.Stat(e.path(b)); err == nil {
			return b, nil
		}
	}
	return "", fmt.Errorf("refused, nothing was changed: certbot isn't installed (looked for %s)", strings.Join(certbotBins, ", "))
}

func (e *Env) certbotVersion(ctx context.Context, bin string) ([2]int, string, error) {
	var out strings.Builder
	if _, err := e.Runner.Run(ctx, runner.Command{Argv: []string{bin, "--version"}, Stdout: &out, Stderr: &out}); err != nil {
		return [2]int{}, "", fmt.Errorf("certbot --version: %w", err)
	}
	m := certbotVersionRe.FindStringSubmatch(out.String())
	if m == nil {
		return [2]int{}, "", fmt.Errorf("couldn't read certbot's version from certbot --version: %q", strings.TrimSpace(out.String()))
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	return [2]int{major, minor}, m[1] + "." + m[2], nil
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

// reloadNginx runs nginx -t and reloads nginx, when nginx is installed.
func (e *Env) reloadNginx(ctx context.Context) error {
	if _, err := os.Stat(e.path(nginxBin)); err != nil {
		return nil
	}
	if err := e.check(ctx, "nginx -t", nginxBin, "-t"); err != nil {
		return err
	}
	return e.check(ctx, "reloading nginx", systemctl, "reload", "nginx")
}

// KeyType moves one certbot lineage to an ECDSA key on curve by renewing
// it now with that key type, which certbot then keeps for later renewals.
// The renewal configuration and the live symlinks are backed up first;
// unless the renewal, nginx -t, the reload and the new certificate's key
// check pass, they are put back (and the new archive files moved into the
// backup) and nginx reloaded.
func (e *Env) KeyType(ctx context.Context, cert, keyType, curve string) error {
	if err := ValidCertName(cert); err != nil {
		return err
	}
	if keyType != "ecdsa" {
		return fmt.Errorf("refused: key type %q isn't supported (only ecdsa)", keyType)
	}
	if _, ok := curves[curve]; !ok {
		return fmt.Errorf("refused: curve %q isn't supported (secp256r1 or secp384r1)", curve)
	}
	conf := filepath.Join(renewalDir, cert+".conf")
	b, err := os.ReadFile(e.path(conf))
	if err != nil {
		return fmt.Errorf("refused, nothing was changed: no certbot certificate %s (%s: %v)", cert, conf, err)
	}
	rc := renewalConf(b)
	if a := rc["renewalparams.authenticator"]; a == "manual" {
		return fmt.Errorf("refused, nothing was changed: %s was issued with the manual authenticator, so it can't be renewed unattended", cert)
	}
	if strings.EqualFold(rc["renewalparams.reuse_key"], "true") {
		return fmt.Errorf("refused, nothing was changed: %s has reuse_key on, so certbot would keep its current key; turn it off first (reuse_key = False in %s)", cert, conf)
	}
	bin, err := e.certbot()
	if err != nil {
		return err
	}
	v, vs, err := e.certbotVersion(ctx, bin)
	if err != nil {
		return err
	}
	if v[0] < 1 || v[0] == 1 && v[1] < 10 {
		return fmt.Errorf("refused, nothing was changed: certbot %s can't issue ECDSA certificates; it needs 1.10 or newer", vs)
	}
	if _, err := os.Stat(e.path(nginxBin)); err == nil {
		if err := e.check(ctx, "nginx -t", nginxBin, "-t"); err != nil {
			return fmt.Errorf("refused, nothing was changed: nginx's configuration already fails its test, so fix that first: %w", err)
		}
	}
	before, err := e.liveKey(cert)
	if err != nil {
		return fmt.Errorf("refused, nothing was changed: reading %s/%s/cert.pem: %w", liveDir, cert, err)
	}
	want := keyType + " " + curve
	if before == want {
		e.say("%s already has an %s key: nothing to change", cert, want)
		return nil
	}
	links := map[string]string{}
	for _, l := range liveLinks {
		p := filepath.Join(liveDir, cert, l+".pem")
		target, err := os.Readlink(e.path(p))
		if err != nil {
			return fmt.Errorf("refused, nothing was changed: %s isn't a symlink certbot manages: %w", p, err)
		}
		links[l] = target
	}
	dir, err := filebackup.NewDir(e.Root, backupRoot, e.Now())
	if err != nil {
		return fmt.Errorf("backup failed, nothing was changed: %w", err)
	}
	m := Manifest{Created: e.Now().UTC().Format(time.RFC3339), Cert: cert, KeyType: keyType, Curve: curve, Before: before}
	en, err := filebackup.Save(e.Root, dir, "renewal.conf", conf, "renewal")
	if err != nil {
		return fmt.Errorf("backup failed, nothing was changed: %w", err)
	}
	m.Entries = append(m.Entries, en)
	for _, l := range liveLinks {
		en, err := filebackup.Save(e.Root, dir, l, filepath.Join(liveDir, cert, l+".pem"), "live")
		if err != nil {
			return fmt.Errorf("backup failed, nothing was changed: %w", err)
		}
		m.Entries = append(m.Entries, en)
	}
	if err := filebackup.WriteManifest(dir, m); err != nil {
		return fmt.Errorf("backup failed, nothing was changed: %w", err)
	}
	e.say("Backed up %s and the live symlinks of %s (%s) to %s", conf, cert, before, dir)
	fail := func(cause error) error {
		perr := e.putBack(ctx, dir, m)
		_ = filebackup.MarkRestored(dir, e.Now(), "put back after a failure")
		if perr != nil {
			return fmt.Errorf("%w; putting the certificate back failed too (backup in %s): %v", cause, dir, perr)
		}
		return fmt.Errorf("%w; the previous certificate and renewal settings were put back (backup in %s)", cause, dir)
	}
	// "certbot renew" is what certbot documents for changing an existing
	// lineage's key type ("certbot renew --key-type ecdsa --cert-name
	// example.com --force-renewal"): it reads the authenticator, installer
	// and hooks from the renewal configuration, which "certonly" wouldn't
	// unattended, and saves the key type and curve given on the command
	// line into it for later renewals. --force-renewal renews now whatever
	// the expiry; --no-random-sleep-on-renew skips the random delay certbot
	// adds when renew runs without a terminal.
	argv := []string{bin, "renew", "--cert-name", cert, "--key-type", keyType, "--elliptic-curve", curve,
		"--force-renewal", "--non-interactive", "--no-random-sleep-on-renew"}
	e.say("Running %s", strings.Join(argv, " "))
	rctx, cancel := context.WithTimeout(ctx, renewTimeout)
	defer cancel()
	var out strings.Builder
	code, err := e.Runner.Run(rctx, runner.Command{Argv: argv, Stdout: &out, Stderr: &out})
	if err != nil {
		return fail(fmt.Errorf("certbot renew: %w", err))
	}
	if code != 0 {
		return fail(fmt.Errorf("certbot renew failed with status %d:\n%s", code, lastLines(out.String(), 20)))
	}
	after, err := e.liveKey(cert)
	if err != nil {
		return fail(fmt.Errorf("reading the renewed certificate: %w", err))
	}
	if after != want {
		return fail(fmt.Errorf("the renewed certificate has an %s key, not %s", after, want))
	}
	if err := e.reloadNginx(ctx); err != nil {
		return fail(err)
	}
	e.say("%s now has an %s key (it had %s): certbot renewed it, saved the key type for later renewals, and nginx -t and the reload passed", cert, want, before)
	return nil
}

// archiveTargets maps each live link to the archive file it pointed at
// in the backup, as a host path.
func archiveTargets(m Manifest) (map[string]string, error) {
	out := map[string]string{}
	for _, en := range m.Entries {
		if en.Group != "live" {
			continue
		}
		if en.Kind != "symlink" {
			return nil, fmt.Errorf("the backup's %s isn't a symlink", en.Path)
		}
		target := en.Link
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(en.Path), target)
		}
		out[en.Path] = filepath.Clean(target)
	}
	return out, nil
}

// putBack puts the renewal configuration and live symlinks back as the
// backup recorded them, moves archive files newer than the ones they point
// to into the backup (so certbot doesn't see a pending newer version), and
// runs nginx -t and reloads.
func (e *Env) putBack(ctx context.Context, dir string, m Manifest) error {
	targets, err := archiveTargets(m)
	if err != nil {
		return err
	}
	var errs []error
	if err := filebackup.Restore(e.Root, m.Entries, dir, nil); err != nil {
		errs = append(errs, err)
	}
	if err := e.moveNewer(dir, targets); err != nil {
		errs = append(errs, err)
	}
	if err := e.reloadNginx(ctx); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// moveNewer moves archive files of a higher version than the restored
// links point to into dir/archive.
func (e *Env) moveNewer(dir string, targets map[string]string) error {
	keep := map[string]int{}
	archive := ""
	for _, t := range targets {
		m := archiveFileRe.FindStringSubmatch(filepath.Base(t))
		if m == nil {
			return nil
		}
		n, _ := strconv.Atoi(m[2])
		keep[m[1]] = n
		archive = filepath.Dir(t)
	}
	if archive == "" {
		return nil
	}
	ents, err := os.ReadDir(e.path(archive))
	if err != nil {
		return err
	}
	var errs []error
	for _, ent := range ents {
		m := archiveFileRe.FindStringSubmatch(ent.Name())
		if m == nil {
			continue
		}
		n, _ := strconv.Atoi(m[2])
		if limit, ok := keep[m[1]]; !ok || n <= limit {
			continue
		}
		dst := filepath.Join(dir, "archive", ent.Name())
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := os.Rename(e.path(filepath.Join(archive, ent.Name())), dst); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// KeyTypeRestore puts back the newest unrestored KeyType backup of cert:
// the renewal configuration and the live symlinks, pointing at the archive
// files they pointed at before (the newer ones move into the backup), then
// runs nginx -t and reloads. Nothing is issued. It refuses, changing
// nothing, if those archive files are gone.
func (e *Env) KeyTypeRestore(ctx context.Context, cert string) error {
	if err := ValidCertName(cert); err != nil {
		return err
	}
	backups, err := filebackup.Unrestored[Manifest](e.Root, backupRoot)
	if err != nil {
		return err
	}
	var b *filebackup.Backup[Manifest]
	for i := range backups {
		if backups[i].M.Cert == cert {
			b = &backups[i]
			break
		}
	}
	if b == nil {
		e.say("No key type change of %s to put back: nothing to do", cert)
		return nil
	}
	targets, err := archiveTargets(b.M)
	if err != nil {
		return err
	}
	var missing []string
	for link, t := range targets {
		if _, err := os.Stat(e.path(t)); err != nil {
			missing = append(missing, fmt.Sprintf("%s (for %s)", t, filepath.Base(link)))
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("refused, nothing was changed: the previous certificate's files are gone: %s", strings.Join(missing, ", "))
	}
	if _, err := os.Stat(e.path(nginxBin)); err == nil {
		if err := e.check(ctx, "nginx -t", nginxBin, "-t"); err != nil {
			return fmt.Errorf("refused, nothing was changed: nginx's configuration already fails its test, so fix that first: %w", err)
		}
	}
	if err := e.putBack(ctx, b.Dir, b.M); err != nil {
		return fmt.Errorf("putting %s back: %w (backup in %s)", cert, err, b.Dir)
	}
	if err := filebackup.MarkRestored(b.Dir, e.Now(), ""); err != nil {
		return fmt.Errorf("the certificate is back, but marking %s restored failed: %w", b.Dir, err)
	}
	key, _ := e.liveKey(cert)
	e.say("%s is back as it was (%s key): the renewal settings and live symlinks are restored, nothing was issued, and nginx -t and the reload passed", cert, orUnknown(key))
	return nil
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}
