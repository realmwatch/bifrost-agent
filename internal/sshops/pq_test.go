package sshops

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/realmwatch/bifrost-agent/internal/runner"
)

const (
	kexProbeArgv  = "/usr/bin/ssh -F none -o BatchMode=yes -o PreferredAuthentications=none -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o KexAlgorithms=mlkem768x25519-sha256 -p 22 nobody@127.0.0.1 true"
	kexProbeArgv6 = "/usr/bin/ssh -F none -o BatchMode=yes -o PreferredAuthentications=none -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o KexAlgorithms=mlkem768x25519-sha256 -p 22 nobody@::1 true"
)

// pqTree is tree with ssh -V answering version, and sshd -T and the
// post-quantum probes answering like an sshd offering mlkem768x25519-sha256.
func pqTree(t *testing.T, version string) (*Env, *runner.Fake, func() string) {
	t.Helper()
	e, fake, out := tree(t)
	fake.Responses["/usr/bin/ssh -V"] = runner.Response{Stderr: "OpenSSH_" + version + " Ubuntu-1, OpenSSL 3.5.3 16 Sep 2025\n"}
	fake.Responses[effArgv] = runner.Response{Stdout: effOut + "kexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256\n"}
	fake.Responses[kexProbeArgv] = runner.Response{Stderr: "nobody@127.0.0.1: Permission denied (publickey).\n", ExitCode: 255}
	fake.Responses[kexProbeArgv6] = runner.Response{Stderr: "nobody@::1: Permission denied (publickey).\n", ExitCode: 255}
	return e, fake, out.String
}

func TestPQKexValue(t *testing.T) {
	v99, v96, v89 := [2]int{9, 9}, [2]int{9, 6}, [2]int{8, 9}
	current := []string{"curve25519-sha256", "ecdh-sha2-nistp256"}
	for _, c := range []struct {
		value   string
		v       [2]int
		want    string
		comment bool
	}{
		{"curve25519-sha256,diffie-hellman-group14-sha256", v99, "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256,diffie-hellman-group14-sha256", false},
		{"curve25519-sha256,sntrup761x25519-sha512@openssh.com", v96, "sntrup761x25519-sha512@openssh.com,curve25519-sha256", false},
		{"mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256", v99, "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256", false},
		{"^diffie-hellman-group14-sha1", v99, "^mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,diffie-hellman-group14-sha1", false},
		{"+diffie-hellman-group14-sha1", v96, "^sntrup761x25519-sha512@openssh.com,diffie-hellman-group14-sha1", false},
		{"-sntrup761x25519-sha512@openssh.com,ecdh-sha2-nistp521", v96, "-ecdh-sha2-nistp521", false},
		{"-sntrup*,mlkem*", v99, "-sntrup*,mlkem*", true},
		{"-ecdh-sha2-nistp521", v99, "-ecdh-sha2-nistp521", false},
		{"-ecdh-sha2-nistp521", v89, "sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256", false},
	} {
		got, comment := pqKexValue(c.value, c.v, current)
		if got != c.want || comment != c.comment {
			t.Errorf("%q on %v: got %q %v, want %q %v", c.value, c.v, got, comment, c.want, c.comment)
		}
	}
	if got := rewriteValue("\tKexAlgorithms=\"a,b\"", "x,y"); got != "\tKexAlgorithms x,y" {
		t.Errorf("rewriteValue = %q", got)
	}
}

func TestPQKexThenRestore(t *testing.T) {
	e, fake, out := pqTree(t, "9.9p1")
	ctx := context.Background()
	p, err := e.PQPlanFor(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []Change{{File: "/etc/ssh/sshd_config.d/50-weak.conf", Line: 2, Before: "KexAlgorithms ^diffie-hellman-group1-sha1", After: "KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,diffie-hellman-group1-sha1"}}
	if !reflect.DeepEqual(p.Changes, want) || p.OpenSSH != "9.9" || len(p.Created) != 0 {
		t.Fatalf("plan = %+v", p)
	}
	if err := e.PQKex(ctx); err != nil {
		t.Fatalf("pq_kex: %v\n%s", err, out())
	}
	if got := read(t, e.Root, "/etc/ssh/sshd_config.d/50-weak.conf"); !strings.Contains(got, want[0].After+"\n") {
		t.Errorf("drop-in:\n%s", got)
	}
	argvs := strings.Join(fake.Argvs(), "\n")
	for _, w := range []string{"/usr/sbin/sshd -t", "/usr/bin/systemctl reload ssh.service", kexProbeArgv, kexProbeArgv6, probeArgv} {
		if !strings.Contains(argvs, w) {
			t.Errorf("no %q in:\n%s", w, argvs)
		}
	}
	if strings.Contains(argvs, "restart") {
		t.Errorf("sshd was restarted:\n%s", argvs)
	}
	if !strings.Contains(out(), "every listen address negotiates mlkem768x25519-sha256") {
		t.Errorf("output:\n%s", out())
	}

	if err := e.PQKex(ctx); err != nil || !strings.Contains(out(), "already offers mlkem768x25519-sha256, sntrup761x25519-sha512@openssh.com first: nothing to change") {
		t.Fatalf("second run: %v\n%s", err, out())
	}

	if err := e.PQKexRestore(ctx); err != nil {
		t.Fatalf("restore: %v\n%s", err, out())
	}
	if read(t, e.Root, "/etc/ssh/sshd_config.d/50-weak.conf") != weakText {
		t.Error("restore didn't put the line back")
	}
	if err := e.PQKexRestore(ctx); err != nil || !strings.Contains(out(), "nothing to do") {
		t.Errorf("second restore: %v %s", err, out())
	}
}

func TestPQKexNoLine(t *testing.T) {
	e, fake, out := pqTree(t, "9.6p1")
	write(t, e.Root, "/etc/ssh/sshd_config.d/50-weak.conf", "Ciphers aes128-ctr\n", 0o600)
	if err := e.PQKex(context.Background()); err != nil || !strings.Contains(out(), "OpenSSH 9.6's defaults already include post-quantum key exchange: nothing to change") {
		t.Fatalf("got %v\n%s", err, out())
	}
	if strings.Contains(strings.Join(fake.Argvs(), "\n"), "reload") {
		t.Error("a no-op reloaded sshd")
	}
}

func TestPQKexAddsADropInBefore90(t *testing.T) {
	e, fake, out := pqTree(t, "8.9p1")
	write(t, e.Root, "/etc/ssh/sshd_config.d/50-weak.conf", "Ciphers aes128-ctr\n", 0o600)
	fake.Responses[effArgv] = runner.Response{Stdout: effOut + "kexalgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256\n"}
	sntrupProbe := strings.Replace(kexProbeArgv, "mlkem768x25519-sha256", kexSNTRUP, 1)
	sntrupProbe6 := strings.Replace(kexProbeArgv6, "mlkem768x25519-sha256", kexSNTRUP, 1)
	fake.Responses[sntrupProbe] = runner.Response{Stderr: "Permission denied (publickey).\n", ExitCode: 255}
	fake.Responses[sntrupProbe6] = runner.Response{Stderr: "Permission denied (publickey).\n", ExitCode: 255}
	ctx := context.Background()
	if err := e.PQKex(ctx); err != nil {
		t.Fatalf("pq_kex: %v\n%s", err, out())
	}
	if got := read(t, e.Root, pqDropIn); !strings.Contains(got, "\nKexAlgorithms ^sntrup761x25519-sha512@openssh.com\n") {
		t.Errorf("drop-in:\n%s", got)
	}
	p, err := e.PQPlanFor(ctx)
	if err != nil || len(p.Restorable) != 1 || len(p.Restorable[0].Changes) != 1 || p.Restorable[0].Changes[0].File != pqDropIn {
		t.Errorf("plan = %+v, %v", p, err)
	}

	// A drop-in edited since isn't removed.
	write(t, e.Root, pqDropIn, "KexAlgorithms curve25519-sha256\n", 0o644)
	if err := e.PQKexRestore(ctx); err == nil || !strings.Contains(err.Error(), pqDropIn+" has changed since") {
		t.Fatalf("got %v", err)
	}
	os.Remove(filepath.Join(e.Root, pqDropIn))
	if err := e.PQKexRestore(ctx); err != nil {
		t.Fatalf("restore: %v\n%s", err, out())
	}
}

func TestPQKexDropInNeedsASafeInclude(t *testing.T) {
	e, _, _ := pqTree(t, "8.9p1")
	write(t, e.Root, "/etc/ssh/sshd_config.d/50-weak.conf", "Ciphers aes128-ctr\n", 0o600)
	write(t, e.Root, mainConfig, "Port 22\nMatch User deploy\n\tInclude /etc/ssh/sshd_config.d/*.conf\n", 0o644)
	_, err := e.PQPlanFor(context.Background())
	if err == nil || !strings.Contains(err.Error(), "no Include outside a Match block reads "+pqDropIn) {
		t.Fatalf("got %v", err)
	}
	// A drop-in read before it with a Match line would put it under Match.
	write(t, e.Root, mainConfig, mainText, 0o644)
	write(t, e.Root, "/etc/ssh/sshd_config.d/00-aaa.conf", "Match User deploy\n\tX11Forwarding no\n", 0o644)
	if _, err := e.PQPlanFor(context.Background()); err == nil || !strings.Contains(err.Error(), "nowhere safe") {
		t.Fatalf("got %v", err)
	}
}

func TestPQKexRefusals(t *testing.T) {
	e, _, out := pqTree(t, "8.4p1")
	err := e.PQKex(context.Background())
	if err == nil || !strings.Contains(err.Error(), "OpenSSH 8.4 has no post-quantum key exchange; it needs 8.5 or newer") {
		t.Fatalf("got %v\n%s", err, out())
	}

	e, _, _ = pqTree(t, "9.9p1")
	write(t, e.Root, "/etc/ssh/sshd_config.d/50-weak.conf", "Ciphers aes128-ctr\n", 0o600)
	write(t, e.Root, "/usr/share/crypto-policy/sshd.conf", "KexAlgorithms curve25519-sha256\n", 0o644)
	err = e.PQKex(context.Background())
	if err == nil || !strings.Contains(err.Error(), "outside /etc/ssh (a system crypto policy?)") {
		t.Fatalf("got %v", err)
	}
	if read(t, e.Root, "/usr/share/crypto-policy/sshd.conf") != "KexAlgorithms curve25519-sha256\n" {
		t.Error("the policy file changed")
	}
}

func TestPQKexProbeFailurePutsEverythingBack(t *testing.T) {
	e, fake, out := pqTree(t, "9.9p1")
	fake.Responses[kexProbeArgv] = runner.Response{Stderr: "Unable to negotiate with 127.0.0.1 port 22: no matching key exchange method found.\n", ExitCode: 255}
	err := e.PQKex(context.Background())
	if err == nil || !strings.Contains(err.Error(), "with only mlkem768x25519-sha256 didn't reach authentication: Unable to negotiate") || !strings.Contains(err.Error(), "every file was put back") {
		t.Fatalf("got %v\n%s", err, out())
	}
	if read(t, e.Root, "/etc/ssh/sshd_config.d/50-weak.conf") != weakText {
		t.Error("the file wasn't put back")
	}
	if p, _ := e.PQPlanFor(context.Background()); len(p.Restorable) != 0 {
		t.Errorf("a put-back change is still restorable: %+v", p.Restorable)
	}
}
