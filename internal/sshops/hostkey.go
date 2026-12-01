package sshops

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/realmwatch/bifrost-agent/internal/filebackup"
)

const hostKeyBackupRoot = "/var/backups/ssh-hostkeys"

// hostKeyPaths are the host keys hostkey_remove can move aside, by type.
var hostKeyPaths = map[string]string{"dsa": "/etc/ssh/ssh_host_dsa_key"}

// hostKeyManifest records the files one hostkey_remove moved.
type hostKeyManifest struct {
	Created string             `json:"created"`
	Type    string             `json:"type"`
	Entries []filebackup.Entry `json:"entries"`
}

func hostKeyPath(typ string) (string, error) {
	p, ok := hostKeyPaths[typ]
	if !ok {
		return "", fmt.Errorf("refused: unknown host key type %q (only dsa)", typ)
	}
	return p, nil
}

// HostKeyRemove moves an unused host key and its .pub to a backup. It
// refuses while sshd -T lists the key or any HostKey line in sshd_config
// or the files it includes names it, and puts the files back unless sshd -t
// still passes afterwards. No reload: sshd doesn't load a key it doesn't
// use.
func (e *Env) HostKeyRemove(ctx context.Context, typ string) error {
	key, err := hostKeyPath(typ)
	if err != nil {
		return err
	}
	var present []string
	for _, p := range []string{key, key + ".pub"} {
		if _, err := os.Lstat(e.path(p)); err == nil {
			present = append(present, p)
		}
	}
	if len(present) == 0 {
		e.say("There is no %s host key at %s: nothing to do", typ, key)
		return nil
	}
	eff, err := e.sshdT(ctx, matchArgs...)
	if err != nil {
		return fmt.Errorf("refused, nothing was changed: %w", err)
	}
	for _, k := range eff["hostkey"] {
		if filepath.Clean(k) == key {
			return fmt.Errorf("refused, nothing was changed: sshd uses %s (sshd -T lists it as a hostkey)", key)
		}
	}
	c, err := load(e.Root)
	if err != nil {
		return fmt.Errorf("refused, nothing was changed: %w", err)
	}
	for _, l := range c.lines {
		if l.keyword == "hostkey" && filepath.Clean(l.value) == key {
			return fmt.Errorf("refused, nothing was changed: %s:%d names %s in a HostKey line", l.file.path, l.index+1, key)
		}
	}
	dir, err := filebackup.NewDir(e.Root, hostKeyBackupRoot, e.Now())
	if err != nil {
		return fmt.Errorf("backup failed, nothing was changed: %w", err)
	}
	m := hostKeyManifest{Created: e.Now().UTC().Format(time.RFC3339), Type: typ}
	for i, p := range present {
		en, err := filebackup.Save(e.Root, dir, strconv.Itoa(i), p, "hostkey")
		if err != nil {
			return fmt.Errorf("backup failed, nothing was changed: %w", err)
		}
		m.Entries = append(m.Entries, en)
	}
	if err := filebackup.WriteManifest(dir, m); err != nil {
		return fmt.Errorf("backup failed, nothing was changed: %w", err)
	}
	fail := func(cause error) error {
		err := filebackup.Restore(e.Root, m.Entries, dir, nil)
		_ = filebackup.MarkRestored(dir, e.Now(), "put back after a failure")
		if err != nil {
			return fmt.Errorf("%w; putting the files back failed too (backup in %s): %v", cause, dir, err)
		}
		return fmt.Errorf("%w; the files were put back (backup in %s)", cause, dir)
	}
	for _, p := range present {
		if err := os.Remove(e.path(p)); err != nil {
			return fail(err)
		}
		e.say("Moved %s to %s", p, dir)
	}
	if err := e.check(ctx, "sshd -t", sshdBin, "-t"); err != nil {
		return fail(err)
	}
	for _, p := range present {
		if _, err := os.Lstat(e.path(p)); !errors.Is(err, os.ErrNotExist) {
			return fail(fmt.Errorf("%s is still there", p))
		}
	}
	e.say("The unused %s host key is gone: %s moved to %s and sshd -t passed", typ, strings.Join(present, " and "), dir)
	return nil
}

// HostKeyRestore puts back the files the newest unrestored hostkey_remove
// of this type moved, refusing if any of them is there again, then runs
// sshd -t. It does nothing when there is no such backup (a refused remove
// moved nothing).
func (e *Env) HostKeyRestore(ctx context.Context, typ string) error {
	if _, err := hostKeyPath(typ); err != nil {
		return err
	}
	backups, err := filebackup.Unrestored[hostKeyManifest](e.Root, hostKeyBackupRoot)
	if err != nil {
		return err
	}
	var b *filebackup.Backup[hostKeyManifest]
	for i := range backups {
		if backups[i].M.Type == typ {
			b = &backups[i]
			break
		}
	}
	if b == nil {
		e.say("No %s host key to put back: nothing to do", typ)
		return nil
	}
	var paths []string
	for _, en := range b.M.Entries {
		if _, err := os.Lstat(e.path(en.Path)); err == nil {
			return fmt.Errorf("refused, nothing was changed: %s is there again", en.Path)
		}
		paths = append(paths, en.Path)
	}
	if err := filebackup.Restore(e.Root, b.M.Entries, b.Dir, nil); err != nil {
		return fmt.Errorf("putting the files back from %s: %w", b.Dir, err)
	}
	if err := filebackup.MarkRestored(b.Dir, e.Now(), ""); err != nil {
		return fmt.Errorf("the files are back, but marking %s restored failed: %w", b.Dir, err)
	}
	if err := e.check(ctx, "sshd -t", sshdBin, "-t"); err != nil {
		return fmt.Errorf("the files are back, but %w", err)
	}
	e.say("The %s host key is back: %s restored from %s and sshd -t passed", typ, strings.Join(paths, " and "), b.Dir)
	return nil
}
