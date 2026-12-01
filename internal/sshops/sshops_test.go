package sshops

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

const mainText = `Include /etc/ssh/sshd_config.d/*.conf
Include /usr/share/crypto-policy/sshd.conf
KbdInteractiveAuthentication no
Ciphers aes128-ctr,aes256-ctr
Match User deploy
	PubkeyAcceptedKeyTypes +ssh-rsa
	PubkeyAcceptedAlgorithms -ssh-ed25519
`

const weakText = `# weak algorithms for an old client
KexAlgorithms ^diffie-hellman-group1-sha1
Ciphers aes128-ctr,3des-cbc
MACs +hmac-md5
HostKeyAlgorithms=ssh-ed25519
CASignatureAlgorithms "ssh-ed25519,rsa-sha2-512"
`

const policyText = "MACs hmac-md5\n"

const (
	defaultsArgv = "/usr/sbin/sshd -T -f /dev/null -o HostKey=/etc/ssh/ssh_host_ed25519_key"
	effArgv      = "/usr/sbin/sshd -T -C user=root,host=localhost,addr=127.0.0.1"
	probeArgv    = "/usr/bin/ssh -F none -o BatchMode=yes -o PreferredAuthentications=none -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -p 22 nobody@127.0.0.1 true"
	probeArgv6   = "/usr/bin/ssh -F none -o BatchMode=yes -o PreferredAuthentications=none -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -p 22 nobody@::1 true"
)

const defaultsOut = `kexalgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,diffie-hellman-group14-sha256
ciphers chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com
macs hmac-sha2-256-etm@openssh.com,hmac-sha2-256,hmac-sha1
hostkeyalgorithms ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256
pubkeyacceptedalgorithms ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256
casignaturealgorithms ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256
`

const effOut = `port 22
listenaddress [::]:22
listenaddress 0.0.0.0:22
hostkey /etc/ssh/ssh_host_ed25519_key
hostkey /etc/ssh/ssh_host_rsa_key
hostkeyalgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256
`

func write(t *testing.T, root, p, content string, mode os.FileMode) {
	t.Helper()
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(full, mode); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, root, p string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, p))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// tree builds a host: sshd_config including a weak drop-in, a crypto
// policy file outside /etc/ssh, and two host keys, with a runner that
// answers like a working sshd.
func tree(t *testing.T) (*Env, *runner.Fake, *bytes.Buffer) {
	t.Helper()
	root := t.TempDir()
	write(t, root, mainConfig, mainText, 0o644)
	write(t, root, "/etc/ssh/sshd_config.d/50-weak.conf", weakText, 0o600)
	write(t, root, "/usr/share/crypto-policy/sshd.conf", policyText, 0o644)
	write(t, root, "/etc/ssh/ssh_host_ed25519_key.pub", "ssh-ed25519 AAAA root@web-01\n", 0o644)
	write(t, root, "/etc/ssh/ssh_host_rsa_key.pub", "ssh-rsa AAAA root@web-01\n", 0o644)
	write(t, root, sshdBin, "", 0o755)
	fake := &runner.Fake{
		Default: &runner.Response{},
		Responses: map[string]runner.Response{
			defaultsArgv: {Stdout: defaultsOut},
			effArgv:      {Stdout: effOut},
			"/usr/bin/systemctl show -p LoadState --value ssh.service": {Stdout: "loaded\n"},
			"/usr/bin/systemctl is-active ssh.service":                 {Stdout: "active\n"},
			"/usr/bin/ssh-keyscan -T 5 -p 22 -t ed25519 127.0.0.1":     {Stdout: "127.0.0.1 ssh-ed25519 AAAA\n"},
			"/usr/bin/ssh-keyscan -T 5 -p 22 -t rsa 127.0.0.1":         {Stdout: "127.0.0.1 ssh-rsa AAAA\n"},
			"/usr/bin/ssh-keyscan -T 5 -p 22 -t ed25519 ::1":           {Stdout: "::1 ssh-ed25519 AAAA\n"},
			"/usr/bin/ssh-keyscan -T 5 -p 22 -t rsa ::1":               {Stdout: "::1 ssh-rsa AAAA\n"},
			probeArgv:  {Stderr: "nobody@127.0.0.1: Permission denied (publickey,password).\n", ExitCode: 255},
			probeArgv6: {Stderr: "nobody@::1: Permission denied (publickey,password).\n", ExitCode: 255},
		},
	}
	out := &bytes.Buffer{}
	now := time.Date(2026, 11, 30, 9, 0, 0, 0, time.UTC)
	e := &Env{Runner: fake, Root: root, Out: out, Sleep: func(time.Duration) {},
		Now: func() time.Time { now = now.Add(time.Second); return now }}
	return e, fake, out
}

func TestWeakAdds(t *testing.T) {
	def := []string{"a", "b", "c"}
	for value, want := range map[string][]string{
		"a,b":    nil,
		"a,x":    {"x"},
		"+x,a":   {"x"},
		"^x":     {"x"},
		"^a":     nil,
		"-a,x*":  nil,
		"":       nil,
		"b , y ": {"y"},
	} {
		if got := weakAdds(value, def); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: got %q, want %q", value, got, want)
		}
	}
	for in, want := range map[string]string{"Ciphers a,b": "ciphers|a,b", "MACs=x": "macs|x", "  KexAlgorithms   = \"y\"": "kexalgorithms|y", "# Ciphers x": "", "Match User deploy": "match|User deploy"} {
		kw, v, ok := splitLine(in)
		got := ""
		if ok {
			got = kw + "|" + v
		}
		if got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestCryptoPlanCommentsOutOnlyWhatIsWeak(t *testing.T) {
	e, _, _ := tree(t)
	p, err := e.CryptoPlanFor(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	const weak = "/etc/ssh/sshd_config.d/50-weak.conf"
	want := []Change{
		{File: mainConfig, Line: 6, Before: "\tPubkeyAcceptedKeyTypes +ssh-rsa", After: "# bifrost: \tPubkeyAcceptedKeyTypes +ssh-rsa"},
		{File: weak, Line: 2, Before: "KexAlgorithms ^diffie-hellman-group1-sha1", After: "# bifrost: KexAlgorithms ^diffie-hellman-group1-sha1"},
		{File: weak, Line: 3, Before: "Ciphers aes128-ctr,3des-cbc", After: "# bifrost: Ciphers aes128-ctr,3des-cbc"},
		{File: weak, Line: 4, Before: "MACs +hmac-md5", After: "# bifrost: MACs +hmac-md5"},
	}
	if !reflect.DeepEqual(p.Changes, want) {
		t.Errorf("changes:\n got %+v\nwant %+v", p.Changes, want)
	}
	notes := strings.Join(p.Notes, "\n")
	for _, w := range []string{
		"/etc/ssh/sshd_config:6 (under Match User deploy) enables ssh-rsa",
		"/usr/share/crypto-policy/sshd.conf:1 enables hmac-md5, outside OpenSSH's defaults, but the file is /usr/share/crypto-policy/sshd.conf, outside /etc/ssh, so it is left alone",
	} {
		if !strings.Contains(notes, w) {
			t.Errorf("notes lack %q:\n%s", w, notes)
		}
	}
	if p.FilesRead != 3 {
		t.Errorf("files read = %d", p.FilesRead)
	}
}

func TestCryptoDefaultsThenRestore(t *testing.T) {
	e, fake, out := tree(t)
	ctx := context.Background()
	if err := e.CryptoDefaults(ctx); err != nil {
		t.Fatalf("defaults: %v\n%s", err, out)
	}
	wantCmds := []string{
		"/usr/sbin/sshd -t", effArgv, defaultsArgv, "/usr/sbin/sshd -t",
		"/usr/bin/systemctl show -p LoadState --value ssh.service", "/usr/bin/systemctl is-active ssh.service", "/usr/bin/systemctl reload ssh.service",
		effArgv,
		"/usr/bin/ssh-keyscan -T 5 -p 22 -t ed25519 ::1", "/usr/bin/ssh-keyscan -T 5 -p 22 -t rsa ::1", probeArgv6,
		"/usr/bin/ssh-keyscan -T 5 -p 22 -t ed25519 127.0.0.1", "/usr/bin/ssh-keyscan -T 5 -p 22 -t rsa 127.0.0.1", probeArgv,
	}
	if got := fake.Argvs(); !reflect.DeepEqual(got, wantCmds) {
		t.Errorf("commands:\n got %q\nwant %q", got, wantCmds)
	}
	weak := read(t, e.Root, "/etc/ssh/sshd_config.d/50-weak.conf")
	if !strings.Contains(weak, "# bifrost: Ciphers aes128-ctr,3des-cbc\n") || !strings.Contains(weak, "\nHostKeyAlgorithms=ssh-ed25519\n") {
		t.Errorf("drop-in after:\n%s", weak)
	}
	if info, _ := os.Stat(filepath.Join(e.Root, "/etc/ssh/sshd_config.d/50-weak.conf")); info.Mode().Perm() != 0o600 {
		t.Errorf("mode changed to %v", info.Mode().Perm())
	}
	if read(t, e.Root, "/usr/share/crypto-policy/sshd.conf") != policyText {
		t.Error("a file outside /etc/ssh changed")
	}
	if !strings.Contains(out.String(), "127.0.0.1 port 22: host keys ed25519, rsa, and ssh reaches authentication") {
		t.Errorf("output:\n%s", out)
	}

	if err := e.CryptoRestore(ctx); err != nil {
		t.Fatalf("restore: %v\n%s", err, out)
	}
	if read(t, e.Root, "/etc/ssh/sshd_config.d/50-weak.conf") != weakText || read(t, e.Root, mainConfig) != mainText {
		t.Error("restore didn't put the lines back")
	}
	out.Reset()
	if err := e.CryptoRestore(ctx); err != nil || !strings.Contains(out.String(), "nothing to do") {
		t.Errorf("second restore: %v %s", err, out)
	}
}

func TestCryptoDefaultsNothingToChange(t *testing.T) {
	e, fake, out := tree(t)
	write(t, e.Root, "/etc/ssh/sshd_config.d/50-weak.conf", "Ciphers -3des-cbc\nKexAlgorithms curve25519-sha256\n", 0o600)
	write(t, e.Root, mainConfig, "Include /etc/ssh/sshd_config.d/*.conf\n", 0o644)
	if err := e.CryptoDefaults(context.Background()); err != nil || !strings.Contains(out.String(), "nothing to change") {
		t.Fatalf("got %v\n%s", err, out)
	}
	if got := fake.Argvs(); !reflect.DeepEqual(got, []string{"/usr/sbin/sshd -t", effArgv, defaultsArgv}) {
		t.Errorf("commands: %v", got)
	}
}

func TestCryptoDefaultsPutsEverythingBackWhenSSHFails(t *testing.T) {
	e, fake, out := tree(t)
	fake.Responses[probeArgv] = runner.Response{Stderr: "Unable to negotiate with 127.0.0.1 port 22: no matching host key type found.\n", ExitCode: 255}
	err := e.CryptoDefaults(context.Background())
	if err == nil || !strings.Contains(err.Error(), "ssh to 127.0.0.1 port 22 didn't reach authentication: Unable to negotiate") || !strings.Contains(err.Error(), "every file was put back") {
		t.Fatalf("got %v\n%s", err, out)
	}
	if read(t, e.Root, "/etc/ssh/sshd_config.d/50-weak.conf") != weakText || read(t, e.Root, mainConfig) != mainText {
		t.Error("the files weren't put back")
	}
	reloads := 0
	for _, a := range fake.Argvs() {
		if a == "/usr/bin/systemctl reload ssh.service" {
			reloads++
		}
	}
	if reloads != 2 {
		t.Errorf("reloads = %d: %v", reloads, fake.Argvs())
	}
	if p, _ := e.CryptoPlanFor(context.Background()); len(p.Restorable) != 0 {
		t.Errorf("a put-back change is still restorable: %+v", p.Restorable)
	}
}

func TestCryptoDefaultsRefusesWhenSSHDAlreadyFails(t *testing.T) {
	e, fake, _ := tree(t)
	fake.Responses["/usr/sbin/sshd -t"] = runner.Response{ExitCode: 255, Stderr: "Bad configuration option"}
	if err := e.CryptoDefaults(context.Background()); err == nil || !strings.Contains(err.Error(), "already fails its test") {
		t.Fatalf("got %v", err)
	}
	if read(t, e.Root, "/etc/ssh/sshd_config.d/50-weak.conf") != weakText {
		t.Error("a file changed")
	}
}

func TestCryptoRestoreRefusesWhenALineChangedSince(t *testing.T) {
	e, _, out := tree(t)
	ctx := context.Background()
	if err := e.CryptoDefaults(ctx); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	edited := strings.Replace(read(t, e.Root, "/etc/ssh/sshd_config.d/50-weak.conf"), "# bifrost: MACs +hmac-md5", "MACs hmac-sha2-256", 1)
	write(t, e.Root, "/etc/ssh/sshd_config.d/50-weak.conf", edited, 0o600)
	before := read(t, e.Root, mainConfig)
	err := e.CryptoRestore(ctx)
	if err == nil || !strings.Contains(err.Error(), "50-weak.conf:4 has changed since") {
		t.Fatalf("got %v", err)
	}
	if read(t, e.Root, mainConfig) != before {
		t.Error("the refused restore changed a file")
	}
}

func TestReloadWithSocketActivatedSSH(t *testing.T) {
	e, fake, out := tree(t)
	fake.Responses["/usr/bin/systemctl is-active ssh.service"] = runner.Response{Stdout: "inactive\n", ExitCode: 3}
	if err := e.reload(context.Background()); err != nil || !strings.Contains(out.String(), "nothing to reload") {
		t.Fatalf("got %v %s", err, out)
	}
	fake.Responses["/usr/bin/systemctl show -p LoadState --value ssh.service"] = runner.Response{Stdout: "not-found\n"}
	fake.Responses["/usr/bin/systemctl show -p LoadState --value sshd.service"] = runner.Response{Stdout: "not-found\n"}
	if err := e.reload(context.Background()); err == nil {
		t.Fatal("no unit, but the reload passed")
	}
}

func TestHostKeyRemoveAndRestore(t *testing.T) {
	e, fake, out := tree(t)
	ctx := context.Background()
	const key = "/etc/ssh/ssh_host_dsa_key"
	write(t, e.Root, key, "PRIVATE\n", 0o600)
	write(t, e.Root, key+".pub", "ssh-dss AAAA root@web-01\n", 0o644)
	if err := e.HostKeyRemove(ctx, "dsa"); err != nil {
		t.Fatalf("remove: %v\n%s", err, out)
	}
	for _, p := range []string{key, key + ".pub"} {
		if _, err := os.Lstat(filepath.Join(e.Root, p)); !os.IsNotExist(err) {
			t.Errorf("%s is still there", p)
		}
	}
	dirs, _ := filepath.Glob(filepath.Join(e.Root, hostKeyBackupRoot, "*"))
	if len(dirs) != 1 {
		t.Fatalf("backups: %v", dirs)
	}
	if info, _ := os.Stat(dirs[0]); info.Mode().Perm() != 0o700 {
		t.Errorf("backup dir mode %v", info.Mode().Perm())
	}
	if got := fake.Argvs(); !reflect.DeepEqual(got, []string{effArgv, "/usr/sbin/sshd -t"}) {
		t.Errorf("commands: %v", got)
	}

	// Removing again finds nothing.
	out.Reset()
	if err := e.HostKeyRemove(ctx, "dsa"); err != nil || !strings.Contains(out.String(), "nothing to do") {
		t.Fatalf("second remove: %v %s", err, out)
	}

	// Restore refuses while a file is back, then puts both back.
	write(t, e.Root, key+".pub", "other\n", 0o644)
	if err := e.HostKeyRestore(ctx, "dsa"); err == nil || !strings.Contains(err.Error(), "is there again") {
		t.Fatalf("restore over a file: %v", err)
	}
	if err := os.Remove(filepath.Join(e.Root, key+".pub")); err != nil {
		t.Fatal(err)
	}
	if err := e.HostKeyRestore(ctx, "dsa"); err != nil {
		t.Fatalf("restore: %v\n%s", err, out)
	}
	if read(t, e.Root, key) != "PRIVATE\n" || read(t, e.Root, key+".pub") != "ssh-dss AAAA root@web-01\n" {
		t.Error("the files didn't come back")
	}
	if info, _ := os.Stat(filepath.Join(e.Root, key)); info.Mode().Perm() != 0o600 {
		t.Errorf("key mode %v", info.Mode().Perm())
	}
	out.Reset()
	if err := e.HostKeyRestore(ctx, "dsa"); err != nil || !strings.Contains(out.String(), "nothing to do") {
		t.Errorf("second restore: %v %s", err, out)
	}
}

func TestHostKeyRemoveRefusesWhenSSHDUsesTheKey(t *testing.T) {
	e, fake, _ := tree(t)
	ctx := context.Background()
	const key = "/etc/ssh/ssh_host_dsa_key"
	write(t, e.Root, key, "PRIVATE\n", 0o600)

	fake.Responses[effArgv] = runner.Response{Stdout: effOut + "hostkey " + key + "\n"}
	if err := e.HostKeyRemove(ctx, "dsa"); err == nil || !strings.Contains(err.Error(), "sshd -T lists it") {
		t.Fatalf("listed by sshd -T: %v", err)
	}

	fake.Responses[effArgv] = runner.Response{Stdout: effOut}
	write(t, e.Root, "/etc/ssh/sshd_config.d/10-keys.conf", "HostKey /etc/ssh/ssh_host_dsa_key\n", 0o644)
	if err := e.HostKeyRemove(ctx, "dsa"); err == nil || !strings.Contains(err.Error(), "10-keys.conf:1 names /etc/ssh/ssh_host_dsa_key in a HostKey line") {
		t.Fatalf("named by a HostKey line: %v", err)
	}
	if read(t, e.Root, key) != "PRIVATE\n" {
		t.Error("the key moved")
	}
	if dirs, _ := filepath.Glob(filepath.Join(e.Root, hostKeyBackupRoot, "*")); len(dirs) != 0 {
		t.Errorf("a backup was made: %v", dirs)
	}
	// A refused remove moved nothing, so its rollback does nothing.
	if err := e.HostKeyRestore(ctx, "dsa"); err != nil {
		t.Errorf("restore after a refusal: %v", err)
	}
	if err := e.HostKeyRemove(ctx, "rsa"); err == nil || !strings.Contains(err.Error(), "only dsa") {
		t.Errorf("rsa: %v", err)
	}
}

func TestHostKeyRemovePutsBackWhenSSHDFails(t *testing.T) {
	e, fake, _ := tree(t)
	const key = "/etc/ssh/ssh_host_dsa_key"
	write(t, e.Root, key, "PRIVATE\n", 0o600)
	fake.Responses["/usr/sbin/sshd -t"] = runner.Response{ExitCode: 255, Stderr: "sshd: no hostkeys available"}
	err := e.HostKeyRemove(context.Background(), "dsa")
	if err == nil || !strings.Contains(err.Error(), "the files were put back") {
		t.Fatalf("got %v", err)
	}
	if read(t, e.Root, key) != "PRIVATE\n" {
		t.Error("the key wasn't put back")
	}
	if err := e.HostKeyRestore(context.Background(), "dsa"); err != nil {
		t.Errorf("restore after a failed remove: %v", err)
	}
}

func TestListenTarget(t *testing.T) {
	for in, want := range map[string]string{"0.0.0.0:22": "127.0.0.1 22", "[::]:2222": "::1 2222", "192.0.2.10:22": "192.0.2.10 22", "[2001:db8::1]:22": "2001:db8::1 22"} {
		h, p, ok := listenTarget(in)
		if got := h + " " + p; !ok || got != want {
			t.Errorf("%s: got %q", in, got)
		}
	}
}
