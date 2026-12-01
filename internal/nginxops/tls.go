package nginxops

import (
	"context"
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
	tlsBackupRoot = "/var/backups/nginx-tls"
	opensslBin    = "/usr/bin/openssl"

	// The Mozilla "intermediate" profile (v5.7).
	intermediateProtocols = "TLSv1.2 TLSv1.3"
	intermediateCiphers   = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384:DHE-RSA-CHACHA20-POLY1305"

	// maxProbeTargets caps the listen and server_name pairs probed.
	maxProbeTargets = 50
	probeTimeout    = 5 * time.Second
	// probeTries is how often a probe that doesn't give the expected
	// answer is tried, a second apart, while nginx's old workers finish.
	probeTries = 3
)

var (
	weakProtocols  = map[string]bool{"SSLv2": true, "SSLv3": true, "TLSv1": true, "TLSv1.1": true}
	nginxVersionRe = regexp.MustCompile(`nginx/([0-9]+)\.([0-9]+)\.([0-9]+)`)
)

func intermediateSet() map[string]bool {
	set := map[string]bool{}
	for _, c := range strings.Split(intermediateCiphers, ":") {
		set[c] = true
	}
	return set
}

// TLSPlan is what moving nginx to the intermediate TLS profile would change
// now, and the earlier changes nginx.tls_restore can still put back.
type TLSPlan struct {
	NginxVersion string       `json:"nginx_version"`
	Changes      []Change     `json:"changes"`
	FilesRead    int          `json:"files_read"`
	Skipped      []string     `json:"skipped_includes"`
	Notes        []string     `json:"notes"`
	Restorable   []Restorable `json:"restorable"`
}

// tlsEdits finds what to change for the intermediate profile:
//   - an ssl_protocols naming SSLv2, SSLv3, TLSv1 or TLSv1.1 becomes
//     TLSv1.2 TLSv1.3 (a stricter list is left alone);
//   - an ssl_ciphers that OpenSSL expands to any TLS 1.2 cipher outside the
//     intermediate set becomes that set, and ssl_prefer_server_ciphers is
//     set to off in that block (added to the same line when the block has
//     none and an enclosing block turns it on);
//   - before nginx 1.23.4, whose default protocols include TLS 1.0 and 1.1,
//     when http{} itself sets no ssl_protocols, one is added there.
func (e *Env) tlsEdits(ctx context.Context, c *config, version [3]int) (map[*file][]span, []string, error) {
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
	var notes []string
	parent := map[int]int{}
	prefer := map[int]directive{}
	for _, d := range c.directives {
		if d.opens > 0 {
			parent[d.opens] = d.block
		}
		if d.name.text == "ssl_prefer_server_ciphers" && len(d.args) == 1 {
			prefer[d.block] = d
		}
	}
	httpProtocols := false
	expanded := map[string][]string{}
	allowed := intermediateSet()
	for _, d := range c.directives {
		switch d.name.text {
		case "ssl_protocols":
			if d.in("http") {
				httpProtocols = true
			}
			weak := false
			for _, a := range d.args {
				weak = weak || weakProtocols[a.text]
			}
			if weak && len(d.args) > 0 {
				add(d.file, replaceArgs(d, intermediateProtocols))
			}
		case "ssl_ciphers":
			if len(d.args) != 1 {
				continue
			}
			list := d.args[0].text
			names, ok := expanded[list]
			if !ok {
				var err error
				if names, err = e.expandCiphers(ctx, list); err != nil {
					return nil, nil, fmt.Errorf("%s:%d: %w", d.file.path, d.name.line, err)
				}
				expanded[list] = names
			}
			var outside []string
			for _, n := range names {
				if !allowed[n] {
					outside = append(outside, n)
				}
			}
			if len(outside) == 0 {
				continue
			}
			with := intermediateCiphers
			if p, ok := prefer[d.block]; ok {
				if p.args[0].text != "off" {
					add(p.file, replaceArgs(p, "off"))
				}
			} else if preferOnAbove(prefer, parent, d.block) {
				with += "; ssl_prefer_server_ciphers off"
			}
			add(d.file, replaceArgs(d, with))
			notes = append(notes, fmt.Sprintf("%s:%d: ssl_ciphers enables %d cipher(s) outside the intermediate profile, such as %s", d.file.path, d.name.line, len(outside), strings.Join(outside[:min(3, len(outside))], ", ")))
		}
	}
	if !httpProtocols && versionBefore(version, [3]int{1, 23, 4}) {
		for _, d := range c.directives {
			if d.name.text != "http" || d.opens == 0 || len(d.context) != 0 {
				continue
			}
			brace := -1
			for _, t := range d.file.tokens {
				if !t.quoted && t.text == "{" && t.offset > d.name.offset {
					brace = t.offset
					break
				}
			}
			if brace < 0 {
				break
			}
			add(d.file, span{start: brace + 1, end: brace + 1, with: " ssl_protocols " + intermediateProtocols + ";"})
			notes = append(notes, fmt.Sprintf("nginx %d.%d.%d enables TLS 1.0 and 1.1 by default (before 1.23.4) and http{} sets no ssl_protocols, so one is added at %s:%d", version[0], version[1], version[2], d.file.path, d.name.line))
			break
		}
	}
	return out, notes, nil
}

// preferOnAbove says whether a block enclosing block turns
// ssl_prefer_server_ciphers on (the nearest one setting it wins).
func preferOnAbove(prefer map[int]directive, parent map[int]int, block int) bool {
	for b := block; b != 0; {
		b = parent[b]
		if p, ok := prefer[b]; ok {
			return p.args[0].text == "on"
		}
	}
	return false
}

// replaceArgs replaces a directive's arguments with text, keeping any
// newlines between them so line numbers don't move.
func replaceArgs(d directive, with string) span {
	start := d.args[0].offset
	end := tokenEnd(d.file, d.args[len(d.args)-1])
	with += strings.Repeat("\n", strings.Count(string(d.file.content[start:end]), "\n"))
	return span{start: start, end: end, with: with}
}

// tokenEnd is the offset just past a token, closing quote included.
func tokenEnd(f *file, t token) int {
	if !t.quoted {
		return t.offset + len(t.text)
	}
	q := f.content[t.offset]
	for i := t.offset + 1; i < len(f.content); i++ {
		switch f.content[i] {
		case '\\':
			i++
		case q:
			return i + 1
		}
	}
	return len(f.content)
}

// expandCiphers lists the TLS 1.2 ciphers an ssl_ciphers string enables
// with this host's OpenSSL, which nginx uses too.
func (e *Env) expandCiphers(ctx context.Context, list string) ([]string, error) {
	var out, errOut strings.Builder
	code, err := e.Runner.Run(ctx, runner.Command{Argv: []string{opensslBin, "ciphers", "-s", "-tls1_2", list}, Stdout: &out, Stderr: &errOut})
	if err != nil {
		return nil, fmt.Errorf("openssl ciphers: %w", err)
	}
	if code != 0 {
		return nil, fmt.Errorf("openssl ciphers can't expand %q: %s", list, lastLines(errOut.String(), 3))
	}
	var names []string
	for _, n := range strings.Split(strings.TrimSpace(out.String()), ":") {
		// TLS 1.3 suites aren't set by ssl_ciphers.
		if n != "" && !strings.HasPrefix(n, "TLS_") {
			names = append(names, n)
		}
	}
	return names, nil
}

func (e *Env) nginxVersion(ctx context.Context) ([3]int, string, error) {
	var out strings.Builder
	if _, err := e.Runner.Run(ctx, runner.Command{Argv: []string{nginxBin, "-v"}, Stdout: &out, Stderr: &out}); err != nil {
		return [3]int{}, "", fmt.Errorf("nginx -v: %w", err)
	}
	m := nginxVersionRe.FindStringSubmatch(out.String())
	if m == nil {
		return [3]int{}, "", fmt.Errorf("couldn't read nginx's version from nginx -v: %q", lastLines(out.String(), 2))
	}
	var v [3]int
	for i := range v {
		v[i], _ = strconv.Atoi(m[i+1])
	}
	return v, fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2]), nil
}

func versionBefore(v, than [3]int) bool {
	for i := range v {
		if v[i] != than[i] {
			return v[i] < than[i]
		}
	}
	return false
}

// tlsPlan reads nginx's configuration and works out the change.
func (e *Env) tlsPlan(ctx context.Context) (*config, string, []fileEdit, []Change, []string, error) {
	c, err := load(e.Root)
	if err != nil {
		return nil, "", nil, nil, nil, err
	}
	v, vs, err := e.nginxVersion(ctx)
	if err != nil {
		return nil, "", nil, nil, nil, err
	}
	edits, notes, err := e.tlsEdits(ctx, c, v)
	if err != nil {
		return nil, "", nil, nil, nil, err
	}
	files, changes, err := planSpans(c, edits)
	return c, vs, files, changes, notes, err
}

// TLSPlanFor reports what TLSIntermediate would change and what
// TLSRestore would put back, changing nothing.
func (e *Env) TLSPlanFor(ctx context.Context) (*TLSPlan, error) {
	c, vs, _, changes, notes, err := e.tlsPlan(ctx)
	if err != nil {
		return nil, err
	}
	backups, err := filebackup.Unrestored[Manifest](e.Root, tlsBackupRoot)
	if err != nil {
		return nil, err
	}
	p := &TLSPlan{NginxVersion: vs, Changes: changes, FilesRead: len(c.files), Skipped: c.skipped, Notes: notes, Restorable: []Restorable{}}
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

// TLSIntermediate moves every place nginx reads config to Mozilla's
// intermediate TLS profile, backing up each file it changes first. Unless
// nginx -t, the reload and the TLS probes pass, every file is put back and
// nginx reloaded as it was.
func (e *Env) TLSIntermediate(ctx context.Context) error {
	if _, err := os.Stat(e.path(nginxBin)); err != nil {
		return fmt.Errorf("refused: no nginx at %s", nginxBin)
	}
	c, vs, files, changes, notes, err := e.tlsPlan(ctx)
	if err != nil {
		return err
	}
	for _, s := range c.skipped {
		e.say("Not read: include %s", s)
	}
	if len(changes) == 0 {
		e.say("nginx %s already uses TLS 1.2 or newer and no weak ciphers in the %d files it reads: nothing to change", vs, len(c.files))
		return nil
	}
	for _, n := range notes {
		e.say("%s", n)
	}
	if err := e.check(ctx, "nginx -t", nginxBin, "-t"); err != nil {
		return fmt.Errorf("refused, nothing was changed: nginx's configuration already fails its test, so fix that first: %w", err)
	}
	targets, more := tlsTargets(c)
	e.say("Before the change:")
	baseline, _ := e.probeAll(ctx, targets, nil)
	if more > 0 {
		e.say("(%d more listen and name pairs were not probed)", more)
	}
	verify := func() error {
		e.say("After the change:")
		_, problems := e.probeAll(ctx, targets, func(i int, p tlsProbe, got probeResult) string {
			switch {
			case p.weak && got == accepted:
				return fmt.Sprintf("%s %s still accepts %s", targets[i].addr, targets[i].nameOrNone(), p.label)
			case !p.weak && baseline[i][p.label] == accepted && got != accepted:
				return fmt.Sprintf("%s %s accepted %s before but not now", targets[i].addr, targets[i].nameOrNone(), p.label)
			}
			return ""
		})
		if len(problems) > 0 {
			return fmt.Errorf("the TLS check failed: %s", strings.Join(problems, "; "))
		}
		return nil
	}
	if _, err := e.applyLines(ctx, tlsBackupRoot, files, changes, verify); err != nil {
		return err
	}
	e.say("nginx uses the intermediate TLS profile: %d line(s) in %d file(s) changed, nginx -t passed, nginx reloaded and %d listen and name pair(s) refuse TLS 1.0, TLS 1.1 and 3DES", len(changes), len(files), len(targets))
	return nil
}

// TLSRestore puts back exactly the lines earlier TLSIntermediate runs
// changed, newest first, then runs nginx -t and reloads. It refuses,
// changing nothing, if any of those lines has changed since.
func (e *Env) TLSRestore(ctx context.Context) error {
	n, err := e.restoreLines(ctx, tlsBackupRoot)
	if err != nil {
		return err
	}
	if n < 0 {
		e.say("No TLS change to put back: nothing to do")
		return nil
	}
	e.say("nginx's TLS settings are back as they were: %d line(s) restored, nginx -t passed and nginx reloaded", n)
	return nil
}

// tlsTarget is one address and port nginx serves TLS on, with one of the
// names its servers there answer to ("" for none).
type tlsTarget struct {
	addr string
	name string
}

func (t tlsTarget) nameOrNone() string {
	if t.name == "" {
		return "(no name)"
	}
	return t.name
}

// tlsTargets lists each ssl listen's address (a wildcard as loopback) with
// each server_name of the servers there, skipping wildcard and regex names,
// up to maxProbeTargets, and how many more there were.
func tlsTargets(c *config) ([]tlsTarget, int) {
	names := map[int][]string{}
	for _, d := range c.directives {
		if d.name.text == "server_name" && d.in("http", "server") {
			for _, a := range d.args {
				n := a.text
				if n == "" || n == "_" || strings.ContainsAny(n, "*~$") {
					continue
				}
				names[d.block] = append(names[d.block], n)
			}
		}
	}
	var out []tlsTarget
	seen := map[tlsTarget]bool{}
	more := 0
	for _, d := range c.directives {
		if d.name.text != "listen" || !d.in("http", "server") || len(d.args) == 0 {
			continue
		}
		ssl, quic := false, false
		for _, a := range d.args[1:] {
			ssl = ssl || a.text == "ssl"
			quic = quic || a.text == "quic"
		}
		if !ssl || quic {
			continue
		}
		addr := probeAddress(listenAddress(d.args[0].text))
		if addr == "" {
			continue
		}
		ns := names[d.block]
		if len(ns) == 0 {
			ns = []string{""}
		}
		for _, n := range ns {
			t := tlsTarget{addr: addr, name: n}
			if seen[t] {
				continue
			}
			seen[t] = true
			if len(out) >= maxProbeTargets {
				more++
				continue
			}
			out = append(out, t)
		}
	}
	return out, more
}

// probeAddress turns a listen address into one to connect to: a wildcard
// becomes loopback. Unix sockets are skipped.
func probeAddress(a string) string {
	switch {
	case strings.HasPrefix(a, "unix:"):
		return ""
	case strings.HasPrefix(a, "*:"):
		return "127.0.0.1" + a[1:]
	case strings.HasPrefix(a, "[::]:"):
		return "[::1]" + a[4:]
	}
	return a
}

type probeResult string

const (
	accepted    probeResult = "accepted"
	refused     probeResult = "refused"
	unavailable probeResult = "n/a (this OpenSSL can't offer it)"
)

// tlsProbe is one s_client handshake: weak ones must be refused after the
// change, the others must still work where they worked before.
type tlsProbe struct {
	label string
	args  []string
	weak  bool
}

// tlsProbes are the handshakes tried at each target. OpenSSL 3 refuses old
// TLS client-side at its default security level, so the weak probes lower
// it: without that, "refused" would prove nothing.
var tlsProbes = []tlsProbe{
	{label: "TLS 1.0", args: []string{"-tls1", "-cipher", "DEFAULT:@SECLEVEL=0"}, weak: true},
	{label: "TLS 1.1", args: []string{"-tls1_1", "-cipher", "DEFAULT:@SECLEVEL=0"}, weak: true},
	{label: "3DES", args: []string{"-tls1_2", "-cipher", "DES-CBC3-SHA:@SECLEVEL=0"}, weak: true},
	{label: "TLS 1.2", args: []string{"-tls1_2"}},
	{label: "TLS 1.3", args: []string{"-tls1_3"}},
}

// probeAll runs every probe at every target and prints the results. With
// check, a probe whose result check finds a problem with is tried again,
// up to probeTries times a second apart, and the problems left are
// returned.
func (e *Env) probeAll(ctx context.Context, targets []tlsTarget, check func(int, tlsProbe, probeResult) string) ([]map[string]probeResult, []string) {
	var problems []string
	if len(targets) == 0 {
		e.say("  no ssl listen to probe")
	}
	if check != nil {
		e.sleep(time.Second)
	}
	out := make([]map[string]probeResult, len(targets))
	for i, t := range targets {
		out[i] = map[string]probeResult{}
		var parts []string
		for _, p := range tlsProbes {
			got := e.probe(ctx, t, p)
			problem := ""
			if check != nil {
				for try := 1; ; try++ {
					if problem = check(i, p, got); problem == "" || try == probeTries {
						break
					}
					e.sleep(time.Second)
					got = e.probe(ctx, t, p)
				}
			}
			if problem != "" {
				problems = append(problems, problem)
			}
			out[i][p.label] = got
			parts = append(parts, fmt.Sprintf("%s %s", p.label, got))
		}
		e.say("  %s %s: %s", t.addr, t.nameOrNone(), strings.Join(parts, ", "))
	}
	return out, problems
}

func (e *Env) probe(ctx context.Context, t tlsTarget, p tlsProbe) probeResult {
	argv := []string{opensslBin, "s_client", "-connect", t.addr}
	if t.name != "" {
		argv = append(argv, "-servername", t.name)
	}
	argv = append(argv, p.args...)
	pctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	var out strings.Builder
	code, err := e.Runner.Run(pctx, runner.Command{Argv: argv, Stdout: &out, Stderr: &out})
	s := out.String()
	switch {
	case err == nil && code == 0 && strings.Contains(s, "Cipher is ") && !strings.Contains(s, "Cipher is (NONE)"):
		return accepted
	case strings.Contains(s, "no cipher match") || strings.Contains(s, "no protocols available"):
		return unavailable
	}
	return refused
}

func (e *Env) sleep(d time.Duration) {
	if e.Sleep != nil {
		e.Sleep(d)
		return
	}
	time.Sleep(d)
}
