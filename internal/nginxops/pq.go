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
	pqBackupRoot = "/var/backups/nginx-tls-pq"
	// PolicyPractical lets OpenSSL's default groups apply, which from
	// OpenSSL 3.5 put X25519MLKEM768 first.
	PolicyPractical = "practical"
	// PolicyCNSA2 sets the CNSA 2.0 group list in http{}.
	PolicyCNSA2 = "cnsa2"
	// cnsa2Groups is what PolicyCNSA2 sets: ML-KEM-1024 hybrid first, then
	// ML-KEM-768 hybrid for clients without it, then classic P-384 for
	// TLS 1.2 and older clients.
	cnsa2Groups = "SecP384r1MLKEM1024:X25519MLKEM768:secp384r1"
	// commentPrefix marks a line an operation commented out.
	commentPrefix = "# bifrost: "
)

var (
	// pqGroups are the hybrid ML-KEM groups OpenSSL 3.5 offers, lower case.
	pqGroups = map[string]bool{"x25519mlkem768": true, "secp256r1mlkem768": true, "secp384r1mlkem1024": true}

	runningOpenSSLRe = regexp.MustCompile(`running with OpenSSL ([0-9]+)\.([0-9]+)\.([0-9]+)`)
	builtOpenSSLRe   = regexp.MustCompile(`built with OpenSSL ([0-9]+)\.([0-9]+)\.([0-9]+)`)
	opensslVersionRe = regexp.MustCompile(`^OpenSSL ([0-9]+)\.([0-9]+)\.([0-9]+)`)
	negotiatedRe     = regexp.MustCompile(`(?m)^\s*Negotiated TLS1\.3 group:\s*([A-Za-z0-9_-]+)`)
	tempKeyRe        = regexp.MustCompile(`(?m)^\s*(?:Server|Peer) Temp Key:\s*([A-Za-z0-9_-]+)`)
)

// PQPlan is what nginx.tls_pq would change now with one policy, and the
// earlier changes nginx.tls_pq_restore can still put back.
type PQPlan struct {
	Policy         string       `json:"policy"`
	NginxVersion   string       `json:"nginx_version"`
	NginxOpenSSL   string       `json:"nginx_openssl"`
	OpenSSLCanDoPQ bool         `json:"openssl_supports_mlkem"`
	Changes        []Change     `json:"changes"`
	FilesRead      int          `json:"files_read"`
	Skipped        []string     `json:"skipped_includes"`
	Notes          []string     `json:"notes"`
	Restorable     []Restorable `json:"restorable"`
}

// parseVersion3 reads the three numbers a regexp matched.
func parseVersion3(m []string) [3]int {
	var v [3]int
	for i := range v {
		v[i], _ = strconv.Atoi(m[i+1])
	}
	return v
}

func versionString(v [3]int) string { return fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2]) }

// nginxOpenSSL reads the OpenSSL nginx uses from nginx -V: the "running
// with" version when nginx was built against another one, else the "built
// with" version. ok is false when nginx -V names no OpenSSL (BoringSSL,
// LibreSSL).
func nginxOpenSSL(out string) (v [3]int, ok bool) {
	if m := runningOpenSSLRe.FindStringSubmatch(out); m != nil {
		return parseVersion3(m), true
	}
	if m := builtOpenSSLRe.FindStringSubmatch(out); m != nil {
		return parseVersion3(m), true
	}
	return v, false
}

// nginxV is nginx -V's output (it prints to stderr).
func (e *Env) nginxV(ctx context.Context) (string, error) {
	var out strings.Builder
	if _, err := e.Runner.Run(ctx, runner.Command{Argv: []string{nginxBin, "-V"}, Stdout: &out, Stderr: &out}); err != nil {
		return "", fmt.Errorf("nginx -V: %w", err)
	}
	return out.String(), nil
}

// opensslVersion is the version of the openssl command the probes use.
func (e *Env) opensslVersion(ctx context.Context) ([3]int, string) {
	var out strings.Builder
	_, _ = e.Runner.Run(ctx, runner.Command{Argv: []string{opensslBin, "version"}, Stdout: &out, Stderr: &out})
	m := opensslVersionRe.FindStringSubmatch(strings.TrimSpace(out.String()))
	if m == nil {
		return [3]int{}, ""
	}
	v := parseVersion3(m)
	return v, versionString(v)
}

// hasPQGroup says whether an ssl_ecdh_curve value lets a hybrid ML-KEM
// group be negotiated: it names one (OpenSSL 3.5's "*" key share and "?"
// ignore-if-unknown prefixes and "/" tuples allowed; a "-" removal doesn't
// count), or it is "auto" or names DEFAULT, which under OpenSSL 3.5 put
// X25519MLKEM768 first.
func hasPQGroup(value string) bool {
	if strings.EqualFold(value, "auto") {
		return true
	}
	for _, g := range strings.FieldsFunc(value, func(r rune) bool { return r == ':' || r == '/' }) {
		if strings.HasPrefix(g, "-") {
			continue
		}
		g = strings.ToLower(strings.TrimLeft(g, "*?"))
		if pqGroups[g] || g == "default" {
			return true
		}
	}
	return false
}

// directiveEnd is the offset of the ";" that ends a simple directive.
func directiveEnd(d directive) (int, bool) {
	after := d.name.offset
	if len(d.args) > 0 {
		after = d.args[len(d.args)-1].offset
	}
	for _, t := range d.file.tokens {
		if !t.quoted && t.text == ";" && t.offset > after {
			return t.offset, true
		}
	}
	return 0, false
}

// lineStart is the offset where the line holding offset starts.
func lineStart(b []byte, offset int) int {
	for offset > 0 && b[offset-1] != '\n' {
		offset--
	}
	return offset
}

// commentOut comments out a directive by prefixing each line it spans
// with commentPrefix, so the exact lines can be put back. It refuses a
// directive that shares a line with anything but whitespace or a trailing
// comment, since commenting that line out would take the rest with it.
func commentOut(d directive) ([]span, error) {
	where := fmt.Sprintf("%s:%d", d.file.path, d.name.line)
	end, ok := directiveEnd(d)
	if !ok {
		return nil, fmt.Errorf("%s: %s has no closing ;", where, d.name.text)
	}
	b := d.file.content
	first := lineStart(b, d.name.offset)
	if strings.TrimSpace(string(b[first:d.name.offset])) != "" {
		return nil, fmt.Errorf("%s: %s shares its line with another directive, so it can't be commented out on its own; put it on a line of its own first", where, d.name.text)
	}
	rest := end + 1
	for rest < len(b) && b[rest] != '\n' {
		rest++
	}
	if tail := strings.TrimSpace(string(b[end+1 : rest])); tail != "" && !strings.HasPrefix(tail, "#") {
		return nil, fmt.Errorf("%s: %s shares its line with another directive, so it can't be commented out on its own; put it on a line of its own first", where, d.name.text)
	}
	spans := []span{{start: first, end: first, with: commentPrefix}}
	for i := first; i < end; i++ {
		if b[i] == '\n' {
			spans = append(spans, span{start: i + 1, end: i + 1, with: commentPrefix})
		}
	}
	return spans, nil
}

// httpOpen finds the offset just past the "{" that opens http{}, and the
// http directive.
func httpOpen(c *config) (directive, int, bool) {
	for _, d := range c.directives {
		if d.name.text != "http" || d.opens == 0 || len(d.context) != 0 {
			continue
		}
		for _, t := range d.file.tokens {
			if !t.quoted && t.text == "{" && t.offset > d.name.offset {
				return d, t.offset + 1, true
			}
		}
		return d, 0, false
	}
	return directive{}, 0, false
}

// spanSet collects spans per file, once per start offset.
type spanSet struct {
	out  map[*file][]span
	seen map[*file]map[int]bool
}

func newSpanSet() *spanSet {
	return &spanSet{out: map[*file][]span{}, seen: map[*file]map[int]bool{}}
}

func (s *spanSet) add(f *file, sp span) {
	if s.seen[f] == nil {
		s.seen[f] = map[int]bool{}
	}
	if !s.seen[f][sp.start] {
		s.seen[f][sp.start] = true
		s.out[f] = append(s.out[f], sp)
	}
}

// pqEdits finds what to change for a policy, in http{} and everything in
// it (stream{} isn't touched, and is noted):
//   - practical: every ssl_ecdh_curve whose list has no hybrid ML-KEM group
//     is commented out, so nginx's default ("auto": OpenSSL's defaults,
//     X25519MLKEM768 first from 3.5) applies;
//   - cnsa2: http{}'s ssl_ecdh_curve becomes cnsa2Groups (added right after
//     "http {" when there is none), and every other ssl_ecdh_curve that
//     differs is commented out so servers inherit it.
func pqEdits(c *config, policy string) (map[*file][]span, []string, error) {
	if policy != PolicyPractical && policy != PolicyCNSA2 {
		return nil, nil, fmt.Errorf("unknown policy %q (want %s or %s)", policy, PolicyPractical, PolicyCNSA2)
	}
	edits := newSpanSet()
	var notes []string
	httpLevel := false
	for _, d := range c.directives {
		if d.name.text != "ssl_ecdh_curve" {
			continue
		}
		where := fmt.Sprintf("%s:%d", d.file.path, d.name.line)
		if len(d.context) == 0 || d.context[0] != "http" {
			notes = append(notes, fmt.Sprintf("%s: an ssl_ecdh_curve outside http{} (%s) is left alone", where, strings.Join(d.context, " ")))
			continue
		}
		value := ""
		for _, a := range d.args {
			value += a.text
		}
		switch policy {
		case PolicyPractical:
			if hasPQGroup(value) {
				continue
			}
			spans, err := commentOut(d)
			if err != nil {
				return nil, nil, err
			}
			for _, s := range spans {
				edits.add(d.file, s)
			}
			notes = append(notes, fmt.Sprintf("%s: ssl_ecdh_curve %s offers no post-quantum group, so it is commented out and OpenSSL's defaults apply", where, value))
		case PolicyCNSA2:
			if d.in("http") && len(d.args) > 0 {
				httpLevel = true
				if strings.EqualFold(value, cnsa2Groups) {
					continue
				}
				edits.add(d.file, replaceArgs(d, cnsa2Groups))
				notes = append(notes, fmt.Sprintf("%s: http{}'s ssl_ecdh_curve %s becomes %s", where, value, cnsa2Groups))
				continue
			}
			if strings.EqualFold(value, cnsa2Groups) {
				continue
			}
			spans, err := commentOut(d)
			if err != nil {
				return nil, nil, err
			}
			for _, s := range spans {
				edits.add(d.file, s)
			}
			notes = append(notes, fmt.Sprintf("%s: ssl_ecdh_curve %s (under %s) overrides http{}'s, so it is commented out", where, value, strings.Join(d.context, " ")))
		}
	}
	if policy == PolicyCNSA2 && !httpLevel {
		d, at, ok := httpOpen(c)
		if !ok {
			return nil, nil, fmt.Errorf("nginx's configuration has no http{} block")
		}
		edits.add(d.file, span{start: at, end: at, with: " ssl_ecdh_curve " + cnsa2Groups + ";"})
		notes = append(notes, fmt.Sprintf("http{} sets no ssl_ecdh_curve, so ssl_ecdh_curve %s is added at %s:%d", cnsa2Groups, d.file.path, d.name.line))
	}
	return edits.out, notes, nil
}

// pqState is what the checks before a PQ change found.
type pqState struct {
	nginxVersion string
	nginxOpenSSL [3]int
	hasOpenSSL   bool
}

func (s pqState) canDoPQ() bool {
	return s.hasOpenSSL && !versionBefore(s.nginxOpenSSL, [3]int{3, 5, 0})
}

func (e *Env) pqState(ctx context.Context) (pqState, error) {
	var s pqState
	_, vs, err := e.nginxVersion(ctx)
	if err != nil {
		return s, err
	}
	s.nginxVersion = vs
	out, err := e.nginxV(ctx)
	if err != nil {
		return s, err
	}
	s.nginxOpenSSL, s.hasOpenSSL = nginxOpenSSL(out)
	return s, nil
}

// pqPlan reads nginx's configuration and works out the change.
func (e *Env) pqPlan(ctx context.Context, policy string) (*config, pqState, []fileEdit, []Change, []string, error) {
	c, err := load(e.Root)
	if err != nil {
		return nil, pqState{}, nil, nil, nil, err
	}
	s, err := e.pqState(ctx)
	if err != nil {
		return nil, s, nil, nil, nil, err
	}
	edits, notes, err := pqEdits(c, policy)
	if err != nil {
		return nil, s, nil, nil, nil, err
	}
	files, changes, err := planSpans(c, edits)
	return c, s, files, changes, notes, err
}

// PQPlanFor reports what TLSPQ would change with policy and what
// TLSPQRestore would put back, changing nothing.
func (e *Env) PQPlanFor(ctx context.Context, policy string) (*PQPlan, error) {
	c, s, _, changes, notes, err := e.pqPlan(ctx, policy)
	if err != nil {
		return nil, err
	}
	backups, err := filebackup.Unrestored[Manifest](e.Root, pqBackupRoot)
	if err != nil {
		return nil, err
	}
	p := &PQPlan{Policy: policy, NginxVersion: s.nginxVersion, OpenSSLCanDoPQ: s.canDoPQ(), Changes: changes, FilesRead: len(c.files), Skipped: c.skipped, Notes: notes, Restorable: []Restorable{}}
	if s.hasOpenSSL {
		p.NginxOpenSSL = versionString(s.nginxOpenSSL)
	}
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

// TLSPQ turns on post-quantum (hybrid ML-KEM) key exchange in nginx with
// one policy, backing up each file it changes first. Unless nginx -t, the
// reload and the TLS probes pass, every file is put back and nginx
// reloaded as it was.
func (e *Env) TLSPQ(ctx context.Context, policy string) error {
	if _, err := os.Stat(e.path(nginxBin)); err != nil {
		return fmt.Errorf("refused: no nginx at %s", nginxBin)
	}
	c, s, files, changes, notes, err := e.pqPlan(ctx, policy)
	if err != nil {
		return err
	}
	if !s.hasOpenSSL {
		return fmt.Errorf("refused, nothing was changed: nginx -V names no OpenSSL (BoringSSL or LibreSSL?), so ML-KEM can't be checked")
	}
	if !s.canDoPQ() {
		return fmt.Errorf("refused, nothing was changed: nginx runs with OpenSSL %s, which can't do ML-KEM; it needs 3.5 or newer (Ubuntu 26.04, Debian 13)", versionString(s.nginxOpenSSL))
	}
	for _, sk := range c.skipped {
		e.say("Not read: include %s", sk)
	}
	for _, n := range notes {
		e.say("%s", n)
	}
	if len(changes) == 0 {
		if policy == PolicyCNSA2 {
			e.say("nginx %s with OpenSSL %s already sets ssl_ecdh_curve %s in http{} and nothing overrides it in the %d files it reads: nothing to change", s.nginxVersion, versionString(s.nginxOpenSSL), cnsa2Groups, len(c.files))
		} else {
			e.say("nginx %s with OpenSSL %s already offers post-quantum key exchange: no ssl_ecdh_curve in the %d files it reads leaves out ML-KEM, so nothing to change", s.nginxVersion, versionString(s.nginxOpenSSL), len(c.files))
		}
		return nil
	}
	if err := e.check(ctx, "nginx -t", nginxBin, "-t"); err != nil {
		return fmt.Errorf("refused, nothing was changed: nginx's configuration already fails its test, so fix that first: %w", err)
	}
	if v, vs := e.opensslVersion(ctx); vs == "" || versionBefore(v, [3]int{3, 5, 0}) {
		if vs == "" {
			vs = "unknown"
		}
		return fmt.Errorf("refused, nothing was changed: the openssl command (%s) is version %s, which can't offer ML-KEM, so the change couldn't be checked; it needs 3.5 or newer", opensslBin, vs)
	}
	group := "X25519MLKEM768"
	if policy == PolicyCNSA2 {
		group = "SecP384r1MLKEM1024"
	}
	targets, more := tlsTargets(c)
	if len(targets) == 0 {
		return fmt.Errorf("refused, nothing was changed: nginx has no ssl listen to check the change on")
	}
	e.say("Before the change:")
	tls12 := tlsProbe{label: "TLS 1.2", args: []string{"-tls1_2"}}
	before := make([]probeResult, len(targets))
	for i, t := range targets {
		before[i] = e.probe(ctx, t, tls12)
		got, _ := e.groupProbe(ctx, t, group)
		e.say("  %s %s: %s %s, TLS 1.2 %s", t.addr, t.nameOrNone(), group, orNone(got), before[i])
	}
	if more > 0 {
		e.say("(%d more listen and name pairs were not probed)", more)
	}
	verify := func() error {
		e.say("After the change:")
		e.sleep(time.Second)
		var problems []string
		for i, t := range targets {
			var got, msg string
			ok := false
			for try := 1; ; try++ {
				if got, msg = e.groupProbe(ctx, t, group); strings.EqualFold(got, group) {
					ok = true
					break
				}
				if try == probeTries {
					break
				}
				e.sleep(time.Second)
			}
			r12 := e.probe(ctx, t, tls12)
			for try := 1; before[i] == accepted && r12 != accepted && try < probeTries; try++ {
				e.sleep(time.Second)
				r12 = e.probe(ctx, t, tls12)
			}
			e.say("  %s %s: %s %s, TLS 1.2 %s", t.addr, t.nameOrNone(), group, orNone(got), r12)
			if !ok {
				detail := "negotiated " + orNone(got)
				if got == "" {
					detail = msg
				}
				problems = append(problems, fmt.Sprintf("%s %s didn't negotiate %s (%s)", t.addr, t.nameOrNone(), group, detail))
			}
			if before[i] == accepted && r12 != accepted {
				problems = append(problems, fmt.Sprintf("%s %s accepted TLS 1.2 before but not now", t.addr, t.nameOrNone()))
			}
		}
		if len(problems) > 0 {
			return fmt.Errorf("the TLS check failed: %s", strings.Join(problems, "; "))
		}
		return nil
	}
	if _, err := e.applyLines(ctx, pqBackupRoot, files, changes, verify); err != nil {
		return err
	}
	e.say("nginx offers post-quantum key exchange (%s policy): %d line(s) in %d file(s) changed, nginx -t passed, nginx reloaded and %d listen and name pair(s) negotiate %s", policy, len(changes), len(files), len(targets), group)
	return nil
}

// TLSPQRestore puts back exactly the lines earlier TLSPQ runs changed,
// newest first, then runs nginx -t and reloads. It refuses, changing
// nothing, if any of those lines has changed since.
func (e *Env) TLSPQRestore(ctx context.Context) error {
	n, err := e.restoreLines(ctx, pqBackupRoot)
	if err != nil {
		return err
	}
	if n < 0 {
		e.say("No post-quantum TLS change to put back: nothing to do")
		return nil
	}
	e.say("nginx's key exchange groups are back as they were: %d line(s) restored, nginx -t passed and nginx reloaded", n)
	return nil
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// negotiatedGroup reads the key exchange group from openssl s_client's
// output: OpenSSL 3.5 prints "Negotiated TLS1.3 group: X25519MLKEM768";
// older ones, and 3.5 for a classic group, print "Server Temp Key: X25519,
// 253 bits" (or "Peer Temp Key"). It is "" when the output names none.
func negotiatedGroup(out string) string {
	if m := negotiatedRe.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	if m := tempKeyRe.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return ""
}

// groupProbe connects with TLS 1.3 offering only group, and returns the
// group negotiated ("" when the handshake failed) and, when it failed, the
// last line openssl printed.
func (e *Env) groupProbe(ctx context.Context, t tlsTarget, group string) (string, string) {
	argv := []string{opensslBin, "s_client", "-connect", t.addr}
	if t.name != "" {
		argv = append(argv, "-servername", t.name)
	}
	argv = append(argv, "-tls1_3", "-groups", group)
	pctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	var out strings.Builder
	code, err := e.Runner.Run(pctx, runner.Command{Argv: argv, Stdout: &out, Stderr: &out})
	s := out.String()
	if err != nil {
		return "", err.Error()
	}
	if code != 0 || !strings.Contains(s, "Cipher is ") || strings.Contains(s, "Cipher is (NONE)") {
		return "", "handshake failed: " + lastLines(s, 1)
	}
	return negotiatedGroup(s), ""
}
