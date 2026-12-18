// Command bifrost-agent is the Bifrost server agent. See README.md.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/realmwatch/bifrost-agent/internal/aptkeyops"
	"github.com/realmwatch/bifrost-agent/internal/catalog"
	"github.com/realmwatch/bifrost-agent/internal/certbotops"
	"github.com/realmwatch/bifrost-agent/internal/config"
	"github.com/realmwatch/bifrost-agent/internal/daemon"
	"github.com/realmwatch/bifrost-agent/internal/enroll"
	"github.com/realmwatch/bifrost-agent/internal/executor"
	"github.com/realmwatch/bifrost-agent/internal/hubclient"
	"github.com/realmwatch/bifrost-agent/internal/kernelops"
	"github.com/realmwatch/bifrost-agent/internal/keystore"
	"github.com/realmwatch/bifrost-agent/internal/nginxops"
	"github.com/realmwatch/bifrost-agent/internal/nodeops"
	"github.com/realmwatch/bifrost-agent/internal/nonce"
	"github.com/realmwatch/bifrost-agent/internal/phpops"
	"github.com/realmwatch/bifrost-agent/internal/releaseops"
	"github.com/realmwatch/bifrost-agent/internal/runner"
	"github.com/realmwatch/bifrost-agent/internal/sshops"
	"github.com/realmwatch/bifrost-agent/internal/state"
	"github.com/realmwatch/bifrost-agent/internal/verify"
	"github.com/realmwatch/bifrost-agent/internal/version"
)

// Exit codes. ExitRevoked tells systemd not to restart (see the unit).
const (
	ExitOK      = 0
	ExitError   = 1
	ExitUsage   = 2
	ExitRevoked = 3
)

const usage = `Usage: bifrost-agent <command> [flags]

Commands:
  enroll --hub URL (--key KEY | --key-stdin) [--config PATH] [--force]
                       Enroll with a hub and save the agent token.
  run [--config PATH]  Run the agent: heartbeat, poll for work, run it.
  operations export    Print the hub-facing operations catalog (JSON).
  operations sudoers [--user NAME]
                       Print the sudoers rules for the compiled operations.
  state <tool> [--arg key=value ...] [--config PATH]
                       Run a read-only state tool and print its JSON result.
                       Tools: %s
  verify --envelope FILE --approvals FILE [--config PATH] [--machine-id ID]
                       Run every pre-run check locally and print the result.
                       FILE holds the exact envelope bytes, or their base64url.
  trusted-keys check FILE
                       Check a trusted keys file the way the agent reads it.
  trusted-keys status [--config PATH]
                       Print the key set trusted now: the anchor plus the
                       signed updates stored since.
  php remove VERSION   Remove one PHP version if nothing uses it (root, apt).
  php restore VERSION [BACKUP]
                       Reinstall a removed PHP version from its backup.
  php source-plan | to-sury-org | source-restore
                       Move PHP's apt source from the deprecated ondrej/php
                       PPA to packages.sury.org, print what that would change,
                       or put the PPA back (root, Ubuntu).
  node report | install NN | update NN | remove NN | restore NN
                       Node.js majors from nodejs.org at /opt/node/NN, checked
                       against the release keys compiled in: print what's
                       installed and what runs node, install one, update it
                       to its newest release, move it to a backup or back
                       (root, apt).
  node switch ROOT FROM TO | default-switch FROM TO
                       Move one site's supervisor, systemd and cron lines from
                       one node binary to another, or move NodeSource's host
                       node from one major to another (root, apt).
  site plan disable|enable ROOT [VHOST] | disable ROOT [VHOST] | enable ROOT [VHOST]
                       Retire a site without deleting anything: take its
                       vhost out of nginx, stop its workers and units and
                       comment out its cron lines, put it all back, or print
                       what either would change (root, apt).
  kernel remove RELEASE...
                       Purge old kernels that aren't running (root, apt).
  nginx http2-plan | http2-off | http2-restore | check
                       Turn HTTP/2 off everywhere nginx reads config and back
                       on, print what that would change, or run nginx -t and
                       check its default servers (root).
  nginx source-plan | to-nginx-org | source-restore
                       Move nginx from the ondrej/nginx PPA to nginx.org's
                       packages, print what that would change, or put the
                       apt sources back (root, Ubuntu 22.04+).
  nginx tls-plan | tls-intermediate | tls-restore
                       Move nginx to Mozilla's intermediate TLS profile (no
                       TLS 1.0, 1.1 or weak ciphers) and back, or print what
                       that would change (root).
  ssh crypto-plan | crypto-defaults | crypto-restore
                       Comment out the sshd_config lines enabling algorithms
                       outside OpenSSH's defaults and back, or print what that
                       would change (root).
  nginx tls-pq-plan [POLICY] | tls-pq practical|cnsa2 | tls-pq-restore
                       Offer post-quantum (ML-KEM) key exchange in nginx and
                       back, or print what that would change (root).
  nginx tls-log-plan | tls-log | tls-log-remove
                       Log each TLS connection's protocol, cipher and group
                       to /var/log/heimdall-tls/tls.log and back, or print
                       what that would change (root).
  ssh pq-kex-plan | pq-kex | pq-kex-restore
                       Make sshd offer post-quantum key exchange first and
                       back, or print what that would change (root).
  certbot key-type CERT ecdsa secp256r1|secp384r1 | key-type-restore CERT
                       Renew one certbot certificate with an ECDSA key, or
                       put the previous certificate back (root).
  ssh hostkey-remove dsa | hostkey-restore dsa
                       Move an unused DSA host key to a backup, or back
                       (root).
  apt repo-key ID REV REPO_URI_PREFIX KEY_URL FPR KEYRING [COMPROMISED_FPR...]
                       Rotate an apt repository's signing key: install the
                       new key, point the repository's sources at it and take
                       compromised keys out of every keyring apt trusts
                       (root, apt).
  apt repo-key-restore ID
                       Put back the sources files that apt repo-key changed
                       (root, apt).
  release leftovers | retarget FILE | disable FILE | restore FILE | remove-obsolete PACKAGE...
                       Clean up after an in-place release upgrade (root, apt).
  kernel check RELEASE...
                       Show what kernel remove would purge, changing nothing.
  version              Print the agent version.
`

// stdin is where enroll --key-stdin reads the key; tests replace it.
var stdin io.Reader = os.Stdin

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintf(stderr, usage, strings.Join(state.ToolNames(), ", "))
		return ExitUsage
	}
	cmd, rest := args[0], args[1:]
	var err error
	switch cmd {
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, version.Version)
		return ExitOK
	case "enroll":
		err = cmdEnroll(rest, stdout, stderr)
	case "run":
		err = cmdRun(rest, stderr)
	case "operations":
		err = cmdOperations(rest, stdout, stderr)
	case "state":
		err = cmdState(rest, stdout, stderr)
	case "verify":
		return cmdVerify(rest, stdout, stderr)
	case "trusted-keys":
		err = cmdTrustedKeys(rest, stdout, stderr)
	case "php":
		err = cmdPHP(rest, stdout)
	case "node":
		err = cmdNode(rest, stdout)
	case "site":
		err = cmdSite(rest, stdout)
	case "kernel":
		err = cmdKernel(rest, stdout)
	case "release":
		err = cmdRelease(rest, stdout)
	case "apt":
		err = cmdApt(rest, stdout)
	case "nginx":
		err = cmdNginx(rest, stdout)
	case "ssh":
		err = cmdSSH(rest, stdout)
	case "certbot":
		err = cmdCertbot(rest, stdout)
	case "help", "-h", "--help":
		fmt.Fprintf(stdout, usage, strings.Join(state.ToolNames(), ", "))
		return ExitOK
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", cmd)
		fmt.Fprintf(stderr, usage, strings.Join(state.ToolNames(), ", "))
		return ExitUsage
	}
	var ue usageError
	switch {
	case err == nil:
		return ExitOK
	case errors.Is(err, flag.ErrHelp):
		return ExitOK
	case errors.As(err, &ue):
		fmt.Fprintln(stderr, "bifrost-agent:", err)
		return ExitUsage
	case errors.Is(err, daemon.ErrRevoked):
		fmt.Fprintln(stderr, "bifrost-agent:", err)
		return ExitRevoked
	default:
		fmt.Fprintln(stderr, "bifrost-agent:", err)
		return ExitError
	}
}

// cmdNginx runs the nginx operations through sudo: nginx.http2_off,
// nginx.http2_restore, nginx.check, nginx.source.nginx_org,
// nginx.source.restore, nginx.tls_intermediate, nginx.tls_restore,
// nginx.tls_pq, nginx.tls_pq_restore, nginx.tls_log and
// nginx.tls_log_remove, and the nginx_http2, nginx_source, TLS, PQ and TLS
// log plan reports.
func cmdNginx(args []string, stdout io.Writer) error {
	n := len(args)
	policy := map[string]bool{nginxops.PolicyPractical: true, nginxops.PolicyCNSA2: true}
	valid := n == 1 && map[string]bool{"http2-plan": true, "http2-off": true, "http2-restore": true, "check": true, "source-plan": true, "to-nginx-org": true, "source-restore": true, "tls-plan": true, "tls-intermediate": true, "tls-restore": true, "tls-pq-plan": true, "tls-pq-restore": true, "tls-log-plan": true, "tls-log": true, "tls-log-remove": true}[args[0]] ||
		n == 2 && (args[0] == "tls-pq" || args[0] == "tls-pq-plan") && policy[args[1]]
	if !valid {
		return usageError{"usage: bifrost-agent nginx http2-plan | http2-off | http2-restore | check | source-plan | to-nginx-org | source-restore | tls-plan | tls-intermediate | tls-restore | tls-pq-plan [POLICY] | tls-pq POLICY | tls-pq-restore | tls-log-plan | tls-log | tls-log-remove"}
	}
	if os.Geteuid() != 0 {
		return errors.New("nginx " + args[0] + " must run as root")
	}
	e := &nginxops.Env{Runner: runner.Exec{}, Now: time.Now, Out: stdout}
	ctx := context.Background()
	switch args[0] {
	case "http2-plan":
		p, err := e.HTTP2Plan()
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(p)
	case "http2-off":
		return e.HTTP2Off(ctx)
	case "http2-restore":
		return e.HTTP2Restore(ctx)
	case "source-plan":
		p, err := e.SourcePlanFor(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(p)
	case "to-nginx-org":
		return e.MoveToNginxOrg(ctx)
	case "source-restore":
		return e.RestoreSource(ctx)
	case "tls-plan":
		p, err := e.TLSPlanFor(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(p)
	case "tls-intermediate":
		return e.TLSIntermediate(ctx)
	case "tls-restore":
		return e.TLSRestore(ctx)
	case "tls-pq-plan":
		pol := nginxops.PolicyPractical
		if n == 2 {
			pol = args[1]
		}
		p, err := e.PQPlanFor(ctx, pol)
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(p)
	case "tls-pq":
		return e.TLSPQ(ctx, args[1])
	case "tls-pq-restore":
		return e.TLSPQRestore(ctx)
	case "tls-log-plan":
		p, err := e.TLSLogPlanFor(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(p)
	case "tls-log":
		return e.TLSLog(ctx)
	case "tls-log-remove":
		return e.TLSLogRemove(ctx)
	}
	return e.Check(ctx)
}

// cmdSSH runs the OpenSSH server operations through sudo:
// ssh.crypto_defaults, ssh.crypto_restore, ssh.pq_kex, ssh.pq_kex_restore,
// ssh.hostkey_remove and ssh.hostkey_restore, and the crypto and PQ plan
// reports.
func cmdSSH(args []string, stdout io.Writer) error {
	n := len(args)
	valid := n >= 1 && ((args[0] == "crypto-plan" || args[0] == "crypto-defaults" || args[0] == "crypto-restore" ||
		args[0] == "pq-kex-plan" || args[0] == "pq-kex" || args[0] == "pq-kex-restore") && n == 1 ||
		(args[0] == "hostkey-remove" || args[0] == "hostkey-restore") && n == 2)
	if !valid {
		return usageError{"usage: bifrost-agent ssh crypto-plan | crypto-defaults | crypto-restore | pq-kex-plan | pq-kex | pq-kex-restore | hostkey-remove TYPE | hostkey-restore TYPE"}
	}
	if os.Geteuid() != 0 {
		return errors.New("ssh " + args[0] + " must run as root")
	}
	e := &sshops.Env{Runner: runner.Exec{}, Now: time.Now, Out: stdout}
	ctx := context.Background()
	switch args[0] {
	case "crypto-plan":
		p, err := e.CryptoPlanFor(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(p)
	case "crypto-defaults":
		return e.CryptoDefaults(ctx)
	case "crypto-restore":
		return e.CryptoRestore(ctx)
	case "pq-kex-plan":
		p, err := e.PQPlanFor(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(p)
	case "pq-kex":
		return e.PQKex(ctx)
	case "pq-kex-restore":
		return e.PQKexRestore(ctx)
	case "hostkey-remove":
		return e.HostKeyRemove(ctx, args[1])
	}
	return e.HostKeyRestore(ctx, args[1])
}

// cmdCertbot runs the certbot operations through sudo: certbot.key_type
// and certbot.key_type_restore.
func cmdCertbot(args []string, stdout io.Writer) error {
	n := len(args)
	valid := n >= 1 && (args[0] == "key-type" && n == 4 || args[0] == "key-type-restore" && n == 2)
	if !valid {
		return usageError{"usage: bifrost-agent certbot key-type CERT ecdsa CURVE | key-type-restore CERT"}
	}
	if err := certbotops.ValidCertName(args[1]); err != nil {
		return usageError{err.Error()}
	}
	if os.Geteuid() != 0 {
		return errors.New("certbot " + args[0] + " must run as root")
	}
	e := &certbotops.Env{Runner: runner.Exec{}, Now: time.Now, Out: stdout}
	ctx := context.Background()
	if args[0] == "key-type" {
		return e.KeyType(ctx, args[1], args[2], args[3])
	}
	return e.KeyTypeRestore(ctx, args[1])
}

// cmdPHP runs the PHP operations through sudo: php.remove, php.restore,
// php.install, php.switch_site, php.source.sury_org and php.source.restore,
// and the php_sites and php_source reports.
func cmdPHP(args []string, stdout io.Writer) error {
	n := len(args)
	valid := n >= 1 && (args[0] == "sites" && n == 1 ||
		(args[0] == "source-plan" || args[0] == "to-sury-org" || args[0] == "source-restore") && n == 1 ||
		args[0] == "remove" && n == 2 ||
		args[0] == "restore" && (n == 2 || n == 3) ||
		args[0] == "install" && n == 3 ||
		args[0] == "switch" && n == 4)
	if !valid {
		return usageError{"usage: bifrost-agent php sites | source-plan | to-sury-org | source-restore | remove VERSION | restore VERSION [BACKUP] | install VERSION LIKE | switch ROOT FROM TO"}
	}
	if os.Geteuid() != 0 {
		return errors.New("php " + args[0] + " must run as root")
	}
	e := &phpops.Env{Runner: runner.Exec{}, Now: time.Now, Out: stdout}
	ctx := context.Background()
	switch args[0] {
	case "sites":
		r, err := e.Sites(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(r)
	case "source-plan":
		p, err := e.SourcePlanFor(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(p)
	case "to-sury-org":
		return e.MoveToSury(ctx)
	case "source-restore":
		return e.RestoreSource(ctx)
	case "remove":
		return e.Remove(ctx, args[1])
	case "install":
		return e.Install(ctx, args[1], args[2])
	case "switch":
		return e.Switch(ctx, args[1], args[2], args[3])
	}
	backup := ""
	if n == 3 {
		backup = args[2]
	}
	return e.Restore(ctx, args[1], backup)
}

// cmdNode runs the Node.js operations through sudo: nodejs.install,
// nodejs.update, nodejs.remove, nodejs.restore, nodejs.switch_site and
// nodejs.default_switch, and the node_installs report.
func cmdNode(args []string, stdout io.Writer) error {
	n := len(args)
	valid := n >= 1 && (args[0] == "report" && n == 1 ||
		(args[0] == "install" || args[0] == "update" || args[0] == "remove" || args[0] == "restore") && n == 2 ||
		args[0] == "switch" && n == 4 ||
		args[0] == "default-switch" && n == 3)
	if !valid {
		return usageError{"usage: bifrost-agent node report | install NN | update NN | remove NN | restore NN | switch ROOT FROM TO | default-switch FROM TO"}
	}
	if os.Geteuid() != 0 {
		return errors.New("node " + args[0] + " must run as root")
	}
	e := &nodeops.Env{Runner: runner.Exec{}, Now: time.Now, Out: stdout}
	ctx := context.Background()
	switch args[0] {
	case "report":
		r, err := e.Report(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(r)
	case "install":
		return e.Install(ctx, args[1])
	case "update":
		return e.Update(ctx, args[1])
	case "remove":
		return e.Remove(ctx, args[1])
	case "restore":
		return e.Restore(ctx, args[1])
	case "switch":
		return e.SwitchSite(ctx, args[1], args[2], args[3])
	}
	return e.DefaultSwitch(ctx, args[1], args[2])
}

// cmdSite runs site.disable and site.enable through sudo, and the
// site_plan report.
func cmdSite(args []string, stdout io.Writer) error {
	n := len(args)
	usage := usageError{"usage: bifrost-agent site plan disable|enable ROOT [VHOST] | disable ROOT [VHOST] | enable ROOT [VHOST]"}
	if n < 1 {
		return usage
	}
	if os.Geteuid() != 0 {
		return errors.New("site " + args[0] + " must run as root")
	}
	e := &phpops.Env{Runner: runner.Exec{}, Now: time.Now, Out: stdout}
	ctx := context.Background()
	optional := func(i int) string {
		if n > i {
			return args[i]
		}
		return ""
	}
	switch {
	case args[0] == "plan" && (n == 3 || n == 4):
		p, err := e.PlanSite(ctx, args[1], args[2], optional(3))
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(p)
	case args[0] == "disable" && (n == 2 || n == 3):
		return e.DisableSite(ctx, args[1], optional(2))
	case args[0] == "enable" && (n == 2 || n == 3):
		return e.EnableSite(ctx, args[1], optional(2))
	}
	return usage
}

// cmdKernel runs kernel.remove through sudo, and its dry run as any user.
func cmdKernel(args []string, stdout io.Writer) error {
	if len(args) < 2 || (args[0] != "remove" && args[0] != "check") {
		return usageError{"usage: bifrost-agent kernel remove|check RELEASE..."}
	}
	e := &kernelops.Env{Runner: runner.Exec{}, Out: stdout}
	if args[0] == "check" {
		return e.Check(context.Background(), args[1:])
	}
	if os.Geteuid() != 0 {
		return errors.New("kernel remove must run as root")
	}
	return e.Remove(context.Background(), args[1:])
}

// cmdRelease runs the release cleanup: the leftovers report (for the
// release_leftovers state tool) and the operations, all as root.
func cmdRelease(args []string, stdout io.Writer) error {
	usage := usageError{"usage: bifrost-agent release leftovers | retarget FILE | disable FILE | restore FILE | remove-obsolete PACKAGE..."}
	if len(args) == 0 {
		return usage
	}
	switch {
	case args[0] == "leftovers" && len(args) == 1,
		(args[0] == "retarget" || args[0] == "disable" || args[0] == "restore") && len(args) == 2,
		args[0] == "remove-obsolete" && len(args) >= 2:
	default:
		return usage
	}
	if os.Geteuid() != 0 {
		return errors.New("release " + args[0] + " must run as root")
	}
	e := releaseops.NewEnv(runner.Exec{}, stdout)
	ctx := context.Background()
	switch args[0] {
	case "leftovers":
		r, err := e.Leftovers(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(r)
	case "retarget":
		return e.Retarget(ctx, args[1])
	case "disable":
		return e.Disable(ctx, args[1])
	case "restore":
		return e.Restore(ctx, args[1])
	default:
		return e.RemoveObsolete(ctx, args[1:])
	}
}

// cmdApt runs the apt repository key operations through sudo:
// apt.repo_key and apt.repo_key_restore.
func cmdApt(args []string, stdout io.Writer) error {
	usage := usageError{"usage: bifrost-agent apt repo-key ID REV REPO_URI_PREFIX KEY_URL FPR KEYRING [COMPROMISED_FPR...] | repo-key-restore ID"}
	n := len(args)
	if !(n >= 7 && n <= 7+aptkeyops.MaxCompromised && args[0] == "repo-key" || n == 2 && args[0] == "repo-key-restore") {
		return usage
	}
	if err := aptkeyops.ValidID(args[1]); err != nil {
		return usageError{err.Error()}
	}
	var p aptkeyops.Params
	if args[0] == "repo-key" {
		rev, err := strconv.Atoi(args[2])
		if err != nil {
			return usageError{"rev " + strconv.Quote(args[2]) + " isn't an integer"}
		}
		p = aptkeyops.Params{ID: args[1], Rev: rev, RepoURIPrefix: args[3], KeyURL: args[4], Fpr: args[5], KeyringPath: args[6], CompromisedFprs: args[7:]}
		if err := p.Validate(); err != nil {
			return usageError{err.Error()}
		}
	}
	if os.Geteuid() != 0 {
		return errors.New("apt " + args[0] + " must run as root")
	}
	e := aptkeyops.NewEnv(runner.Exec{}, stdout)
	if args[0] == "repo-key" {
		return e.RepoKey(context.Background(), p)
	}
	return e.RepoKeyRestore(context.Background(), args[1])
}

type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func newFlags(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func newLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo}))
}

func resolvePM(cfg config.Config, env *state.Env) string {
	if cfg.PackageManager == "auto" {
		return env.DetectPackageManager()
	}
	return cfg.PackageManager
}

func cmdEnroll(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("enroll", stderr)
	hub := fs.String("hub", "", "hub base URL, for example https://bifrost.example.com")
	key := fs.String("key", "", "enrollment key (bfe_...); prefer --key-stdin, which keeps it off the command line")
	keyStdin := fs.Bool("key-stdin", false, "read the enrollment key from the first line of stdin")
	cfgPath := fs.String("config", config.DefaultPath, "config file")
	force := fs.Bool("force", false, "enroll again over an existing state file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyStdin {
		if *key != "" {
			return usageError{"pass --key or --key-stdin, not both"}
		}
		line, err := bufio.NewReader(stdin).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("reading the enrollment key from stdin: %w", err)
		}
		*key = strings.TrimSpace(line)
	}
	if *hub == "" || *key == "" {
		return usageError{"enroll needs --hub and --key (or --key-stdin)"}
	}
	cfg, err := config.Load(*cfgPath, true)
	if err != nil {
		return err
	}
	log := newLogger(stderr)
	if cfg.InsecureSkipTLSVerify {
		log.Warn("INSECURE: TLS certificate verification is disabled (insecure_skip_tls_verify); never use this in production")
	}
	env := state.NewEnv(runner.Exec{}, "")
	st, err := enroll.Run(context.Background(), enroll.Options{
		HubURL: *hub, Key: *key, Force: *force, Config: cfg, Env: env, Catalog: catalog.MustEmbedded(),
	})
	if err != nil {
		return err
	}
	if _, statErr := os.Stat(*cfgPath); errors.Is(statErr, os.ErrNotExist) {
		cfg.HubURL = *hub
		data, _ := json.MarshalIndent(cfg, "", "  ")
		if werr := config.WriteFileAtomic(*cfgPath, append(data, '\n'), 0o644); werr != nil {
			log.Warn("could not write a config file; pass the hub URL in one before running", "path", *cfgPath, "err", werr)
		}
	}
	if err := matchStateDirOwner(cfg.StatePath()); err != nil {
		log.Warn("could not give the state file its directory's owner; chown it to the agent's user", "path", cfg.StatePath(), "err", err)
	}
	fmt.Fprintf(stdout, "enrolled: agent %s, server %s; state saved to %s\n", st.AgentID, st.ServerID, cfg.StatePath())
	return nil
}

// matchStateDirOwner gives the state file the owner of its directory, when
// enroll runs as root: the service's user (bifrost) owns
// /var/lib/bifrost-agent, so a root enroll or forced re-enroll leaves a
// state file the running service can still read.
func matchStateDirOwner(path string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	info, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	return os.Chown(path, int(owner.Uid), int(owner.Gid))
}

func cmdTrustedKeys(args []string, stdout, stderr io.Writer) error {
	switch {
	case len(args) == 2 && args[0] == "check":
		keys, err := verify.LoadTrustedKeys(args[1])
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "ok: %s is a valid trusted keys file\n", args[1])
		printKeySet(stdout, keys)
		if err := keys.Usable(); err != nil && !keys.Legacy {
			fmt.Fprintf(stdout, "warning: no update can be accepted over this key set: %v\n", err)
		}
		return nil
	case len(args) >= 1 && args[0] == "status":
		fs := newFlags("trusted-keys status", stderr)
		cfgPath := fs.String("config", config.DefaultPath, "config file")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		cfg, err := config.Load(*cfgPath, true)
		if err != nil {
			return err
		}
		st, err := keystore.New(cfg, newLogger(stderr)).Status()
		if err != nil {
			return err
		}
		printKeySet(stdout, st.Keys)
		fmt.Fprintf(stdout, "anchor: %s (serial %d)\nstored updates applied: %d\n", cfg.TrustedKeysPath, st.AnchorSerial, st.Applied)
		return nil
	}
	return usageError{"usage: trusted-keys check FILE | trusted-keys status [--config PATH]"}
}

func printKeySet(w io.Writer, k *verify.TrustedKeys) {
	org := k.OrganizationID
	if k.Legacy {
		org = "none (legacy file)"
	}
	fmt.Fprintf(w, "serial: %d\norganization: %s\nupdate threshold: %d\nkeys: %d (%d passkeys)\nowners: %s\n",
		k.Serial, org, k.UpdateThreshold, k.Len(), k.PasskeyCount(), strings.Join(k.Owners(), ", "))
}

func cmdRun(args []string, stderr io.Writer) error {
	fs := newFlags("run", stderr)
	cfgPath := fs.String("config", config.DefaultPath, "config file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	log := newLogger(stderr)
	slog.SetDefault(log)
	cfg, err := config.Load(*cfgPath, false)
	if err != nil {
		return err
	}
	st, err := config.LoadState(cfg.StatePath())
	if err != nil {
		return err
	}
	hubURL := cfg.HubURL
	if hubURL == "" {
		hubURL = st.HubURL
	} else if st.HubURL != "" && st.HubURL != hubURL {
		log.Warn("config hub_url differs from the hub this agent enrolled with; using the config", "config", hubURL, "enrolled", st.HubURL)
	}
	if _, err := config.ParseHubURL(hubURL); err != nil {
		return err
	}
	if cfg.InsecureSkipTLSVerify {
		log.Warn("INSECURE: TLS certificate verification is disabled (insecure_skip_tls_verify); never use this in production")
	}
	if cfg.Simulate {
		log.Warn("SIMULATE: operations are logged and reported as succeeded without running")
	}

	cat := catalog.MustEmbedded()
	env := state.NewEnv(runner.Exec{}, "")
	env.PackageManager = resolvePM(cfg, env)
	env.UseSudo = cfg.Sudo()
	if env.PackageManager == "" {
		log.Warn("no supported package manager detected; package operations and tools are unavailable")
	}
	machineID, err := env.MachineID()
	if err != nil {
		return fmt.Errorf("reading machine id: %w", err)
	}
	store, err := nonce.Open(cfg.NoncePath())
	if err != nil {
		return err
	}
	keys := keystore.New(cfg, log)
	if st, err := keys.Status(); err != nil {
		log.Warn("trusted keys are not usable yet; every execution will be rejected until they are", "err", err)
	} else {
		log.Info("trusted keys loaded", "serial", st.Keys.Serial, "organization", st.Keys.OrganizationID,
			"keys", st.Keys.Len(), "stored_updates_applied", st.Applied)
	}
	v := &verify.Verifier{
		Catalog: cat, MachineID: machineID, PackageManager: env.PackageManager, Nonces: store,
		DenyRules: verify.CompiledDenyRules, InstalledVersions: installedVersions(env),
	}
	x := &executor.Executor{
		Verifier: v, Runner: runner.Exec{}, State: env, PackageManager: env.PackageManager,
		UseSudo: cfg.Sudo(), Simulate: cfg.Simulate, Log: log, CheckFailedUnits: true,
	}
	d := &daemon.Daemon{
		Hub: hubclient.New(hubURL, st.Token, cfg.InsecureSkipTLSVerify), State: env, Catalog: cat,
		Executor: x, Keys: keys, Log: log,
		PollInterval: cfg.PollInterval(), HeartbeatInterval: cfg.HeartbeatInterval(),
		HeartbeatOK: filepath.Join(cfg.StateDir, "heartbeat-ok"),
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		stop()
		// A second signal exits at once, even mid-operation.
		again := make(chan os.Signal, 1)
		signal.Notify(again, syscall.SIGINT, syscall.SIGTERM)
		<-again
		log.Error("second signal: exiting without waiting for running work")
		os.Exit(ExitError)
	}()
	log.Info("bifrost-agent starting", "version", version.Version, "hub", hubURL, "agent_id", st.AgentID,
		"package_manager", env.PackageManager, "operations", cat.Keys())
	err = d.Run(ctx)
	if err == nil {
		log.Info("bifrost-agent stopped")
	}
	return err
}

func cmdOperations(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageError{"operations needs a subcommand: export or sudoers"}
	}
	cat := catalog.MustEmbedded()
	switch args[0] {
	case "export":
		out, err := cat.Export(version.Version)
		if err != nil {
			return err
		}
		_, err = stdout.Write(out)
		return err
	case "sudoers":
		fs := newFlags("operations sudoers", stderr)
		user := fs.String("user", "bifrost", "the agent's system user")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		_, err := io.WriteString(stdout, cat.Sudoers(*user))
		return err
	}
	return usageError{fmt.Sprintf("unknown operations subcommand %q", args[0])}
}

type argList []string

func (a *argList) String() string     { return strings.Join(*a, ",") }
func (a *argList) Set(v string) error { *a = append(*a, v); return nil }

// parseArgs turns key=value pairs into tool args. A value that parses as
// JSON (a number, a list) is used as such; otherwise it is a string.
func parseArgs(pairs []string) (map[string]any, error) {
	out := map[string]any{}
	for _, p := range pairs {
		k, v, ok := strings.Cut(p, "=")
		if !ok || k == "" {
			return nil, usageError{fmt.Sprintf("--arg %q is not key=value", p)}
		}
		var parsed any
		dec := json.NewDecoder(strings.NewReader(v))
		dec.UseNumber()
		if err := dec.Decode(&parsed); err == nil && !dec.More() {
			if _, isString := parsed.(string); !isString {
				out[k] = parsed
				continue
			}
		}
		out[k] = v
	}
	return out, nil
}

func cmdState(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return usageError{"state needs a tool name: " + strings.Join(state.ToolNames(), ", ")}
	}
	tool := args[0]
	fs := newFlags("state", stderr)
	var pairs argList
	fs.Var(&pairs, "arg", "tool argument as key=value (repeatable)")
	cfgPath := fs.String("config", config.DefaultPath, "config file")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath, true)
	if err != nil {
		return err
	}
	toolArgs, err := parseArgs(pairs)
	if err != nil {
		return err
	}
	env := state.NewEnv(runner.Exec{}, "")
	env.PackageManager = resolvePM(cfg, env)
	res, err := env.RunTool(context.Background(), tool, toolArgs)
	if err != nil {
		return err
	}
	return writeJSON(stdout, res)
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

// readEnvelope returns exact envelope bytes from a file holding either the
// raw JSON or its base64url text.
func readEnvelope(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if t := bytes.TrimSpace(data); len(t) > 0 && t[0] != '{' {
		return verify.DecodeB64U(string(t))
	}
	return data, nil
}

func cmdVerify(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("verify", stderr)
	envPath := fs.String("envelope", "", "file with the envelope bytes (raw JSON or base64url)")
	apprPath := fs.String("approvals", "", "file with the approvals JSON array")
	cfgPath := fs.String("config", config.DefaultPath, "config file")
	machineID := fs.String("machine-id", "", "machine id to check against (default: /etc/machine-id)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if *envPath == "" || *apprPath == "" {
		fmt.Fprintln(stderr, "bifrost-agent: verify needs --envelope and --approvals")
		return ExitUsage
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "bifrost-agent:", err)
		return ExitError
	}
	cfg, err := config.Load(*cfgPath, true)
	if err != nil {
		return fail(err)
	}
	raw, err := readEnvelope(*envPath)
	if err != nil {
		return fail(err)
	}
	apprData, err := os.ReadFile(*apprPath)
	if err != nil {
		return fail(err)
	}
	var approvals []verify.Approval
	if err := json.Unmarshal(apprData, &approvals); err != nil {
		return fail(fmt.Errorf("approvals: %w", err))
	}
	keys, err := keystore.New(cfg, newLogger(stderr)).Load()
	if err != nil {
		return fail(err)
	}
	env := state.NewEnv(runner.Exec{}, "")
	mid := *machineID
	if mid == "" {
		if mid, err = env.MachineID(); err != nil {
			return fail(fmt.Errorf("reading machine id: %w (or pass --machine-id)", err))
		}
	}
	store, err := nonce.Open(cfg.NoncePath())
	if err != nil {
		fmt.Fprintln(stderr, "bifrost-agent: warning: nonce store unreadable, checking without it:", err)
		store, _ = nonce.Open("")
	}
	env.PackageManager = resolvePM(cfg, env)
	v := &verify.Verifier{
		Catalog: catalog.MustEmbedded(), Keys: keys, MachineID: mid,
		PackageManager: env.PackageManager, Nonces: store, DenyRules: verify.CompiledDenyRules,
		InstalledVersions: installedVersions(env),
	}
	res, err := v.Verify(raw, approvals)
	if err != nil {
		out := map[string]any{"ok": false, "reason": err.Error()}
		var r *verify.Rejection
		if errors.As(err, &r) {
			out["check"], out["reason"] = r.Check, r.Reason
			if r.Detail != "" {
				out["detail"] = r.Detail
			}
		}
		_ = writeJSON(stdout, out)
		return ExitError
	}
	_ = writeJSON(stdout, map[string]any{
		"ok": true, "hash": verify.B64U(res.Envelope.Hash[:]), "tier": res.Tier.String(),
		"owners": res.Owners, "policy_only": res.PolicyOnly, "ignored_approvals": res.Ignored,
	})
	return ExitOK
}

// installedVersions reads installed package versions for the verifier.
func installedVersions(env *state.Env) func(names []string) (map[string]string, error) {
	return func(names []string) (map[string]string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		return env.InstalledVersions(ctx, names)
	}
}
