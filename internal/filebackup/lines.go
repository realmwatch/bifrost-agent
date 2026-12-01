package filebackup

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// Change is one line changed in one file.
type Change struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Before string `json:"before"`
	After  string `json:"after"`
}

// Edit is one file's content before and after a line change, and how to
// write it back. Path is the file as the program reading it names it (an
// include may go through a symlink); Real is the file itself.
type Edit struct {
	Path string `json:"path"`
	Real string `json:"real"`
	Mode uint32 `json:"mode"`
	UID  int    `json:"uid"`
	GID  int    `json:"gid"`
	Old  []byte `json:"-"`
	New  []byte `json:"-"`
}

// LineManifest is what a line-change backup records: the lines it changed
// and the files.
type LineManifest struct {
	Created string   `json:"created"`
	Changes []Change `json:"changes"`
	Files   []Edit   `json:"files"`
}

// StatEdit records real's mode and owner, with old as its content.
func StatEdit(path, real string, old []byte) (Edit, error) {
	info, err := os.Stat(real)
	if err != nil {
		return Edit{}, err
	}
	fe := Edit{Path: path, Real: real, Mode: uint32(info.Mode().Perm()), UID: -1, GID: -1, Old: old}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		fe.UID, fe.GID = int(st.Uid), int(st.Gid)
	}
	return fe, nil
}

// LineChanges lists the lines that differ. The edits never add or remove a
// newline, so line numbers match.
func LineChanges(path string, before, after []byte) []Change {
	a, b := strings.Split(string(before), "\n"), strings.Split(string(after), "\n")
	var out []Change
	for i := range a {
		if i < len(b) && a[i] != b[i] {
			out = append(out, Change{File: path, Line: i + 1, Before: a[i], After: b[i]})
		}
	}
	return out
}

// Reversed swaps each change's before and after.
func Reversed(changes []Change) []Change {
	out := make([]Change, len(changes))
	for i, c := range changes {
		out[i] = Change{File: c.File, Line: c.Line, Before: c.After, After: c.Before}
	}
	return out
}

// PrintDiff prints the changes as a unified diff, one hunk per line.
func PrintDiff(w io.Writer, changes []Change) {
	last := ""
	for _, c := range changes {
		if c.File != last {
			fmt.Fprintf(w, "--- %s\n+++ %s\n", c.File, c.File)
			last = c.File
		}
		fmt.Fprintf(w, "@@ -%d +%d @@\n-%s\n+%s\n", c.Line, c.Line, c.Before, c.After)
	}
}

// SaveLines writes each file's old content into dir (as 0, 1, ...) and the
// manifest.
func SaveLines(dir string, m LineManifest) error {
	for i, f := range m.Files {
		if err := os.WriteFile(filepath.Join(dir, strconv.Itoa(i)), f.Old, 0o600); err != nil {
			return err
		}
	}
	return WriteManifest(dir, m)
}

// WriteEdits writes each file's new content, or its old content when old is
// true, keeping mode and owner. It stops at the first failure.
func WriteEdits(files []Edit, old bool) error {
	for _, f := range files {
		content := f.New
		if old {
			content = f.Old
		}
		if err := WriteLike(f.Real, f.Mode, f.UID, f.GID, content); err != nil {
			return fmt.Errorf("writing %s: %w", f.Path, err)
		}
	}
	return nil
}

// hostPath is p under root, whether or not p already starts with root.
func hostPath(root, p string) string {
	if root == "" {
		return p
	}
	return filepath.Join(root, strings.TrimPrefix(p, root))
}

// LinesBack works out each file's content with the lines the backups
// changed put back, newest backup first. Real paths in the manifests are
// host paths under root. Old is each file's content now and New its content
// with the lines back. problems lists each line that has changed since, in
// which case nothing should be written.
func LinesBack(root string, backups []Backup[LineManifest]) (files []Edit, restored int, problems []string, err error) {
	current := map[string]*Edit{}
	var order []string
	for _, b := range backups {
		for _, f := range b.M.Files {
			real := hostPath(root, f.Real)
			if _, ok := current[real]; ok {
				continue
			}
			content, err := os.ReadFile(real)
			if err != nil {
				return nil, 0, nil, fmt.Errorf("reading %s: %w", f.Path, err)
			}
			fe := f
			fe.Real, fe.Old, fe.New = real, content, content
			current[real] = &fe
			order = append(order, real)
		}
		for _, ch := range b.M.Changes {
			var fe *Edit
			for _, f := range b.M.Files {
				if f.Path == ch.File {
					fe = current[hostPath(root, f.Real)]
				}
			}
			if fe == nil {
				problems = append(problems, fmt.Sprintf("%s:%d: the backup doesn't list the file", ch.File, ch.Line))
				continue
			}
			lines := strings.Split(string(fe.New), "\n")
			if ch.Line > len(lines) || lines[ch.Line-1] != ch.After {
				problems = append(problems, fmt.Sprintf("%s:%d has changed since (expected %q)", ch.File, ch.Line, strings.TrimSpace(ch.After)))
				continue
			}
			lines[ch.Line-1] = ch.Before
			fe.New = []byte(strings.Join(lines, "\n"))
			restored++
		}
	}
	for _, real := range order {
		files = append(files, *current[real])
	}
	return files, restored, problems, nil
}
