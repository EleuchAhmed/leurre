package fixes

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	maxFile = 1 << 20
	// JournalFile lists what Leurre installed, in its data directory.
	JournalFile = "install.json"
	backupDir   = "backups"
)

// Errors.
var (
	ErrUnsafeFile = errors.New("not a private regular file of this user")
	// ErrChanged: someone wrote the file after the preview.
	ErrChanged = errors.New("the file changed meanwhile, nothing was written")
)

// Change is a file to write, or to delete when After is nil.
type Change struct {
	Path    string // links resolved
	Before  []byte
	Existed bool
	After   []byte
	mode    fs.FileMode
}

// Plan reads path and prepares its new content. edit receives nil when the
// file does not exist, and returns nil to delete it.
func Plan(ctx context.Context, path string, edit func([]byte) ([]byte, error)) (Change, error) {
	if err := ctx.Err(); err != nil {
		return Change{}, fmt.Errorf("plan: %w", err)
	}
	c := Change{Path: path, mode: 0o600}
	real, err := filepath.EvalSymlinks(path) // dotfiles directories
	switch {
	case err == nil:
		c.Path = real
		if c.Before, c.mode, err = read(real); err != nil {
			return Change{}, err
		}
		c.Existed = true
	case !errors.Is(err, fs.ErrNotExist):
		return Change{}, fmt.Errorf("plan: %w", err)
	default:
		if _, err := os.Lstat(path); err == nil {
			return Change{}, fmt.Errorf("%w: a link that leads nowhere", ErrUnsafeFile)
		}
	}
	c.After, err = edit(bytes.Clone(c.Before))
	return c, err
}

// PlanShared is Plan for a system file, that every user can read. The caller
// is root.
func PlanShared(ctx context.Context, path string, edit func([]byte) ([]byte, error)) (Change, error) {
	c, err := Plan(ctx, path, edit)
	c.mode = 0o644
	return c, err
}

// Needed reports whether the change does something.
func (c Change) Needed() bool {
	return c.Existed != (c.After != nil) || !bytes.Equal(c.Before, c.After)
}

func read(path string) ([]byte, fs.FileMode, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0) //nolint:gosec // the user's own file, checked below
	if err != nil {
		return nil, 0, fmt.Errorf("open: %w", err)
	}
	defer func() { _ = f.Close() }()
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil { //nolint:gosec // a valid file descriptor
		return nil, 0, fmt.Errorf("stat: %w", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || int(st.Uid) != os.Getuid() || st.Nlink != 1 {
		return nil, 0, ErrUnsafeFile
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, 0, fmt.Errorf("read: %w", err)
	}
	if len(data) > maxFile {
		return nil, 0, fmt.Errorf("%w: too large", ErrUnsafeFile)
	}
	return data, fs.FileMode(st.Mode & 0o777), nil
}

// Entry is one file in the journal.
type Entry struct {
	Path    string    `json:"path"`
	Time    time.Time `json:"time"`
	Existed bool      `json:"existed"`
	Backup  string    `json:"backup,omitempty"` // name in the backup directory
	After   string    `json:"after"`            // SHA-256 of what Leurre wrote
}

// Journal remembers what was installed, to undo it.
type Journal struct {
	dir     string
	Entries []Entry `json:"entries"`
}

// OpenJournal reads the journal in Leurre's data directory; a missing one is
// empty.
func OpenJournal(dataDir string) (*Journal, error) {
	j := &Journal{dir: dataDir}
	b, _, err := read(filepath.Join(dataDir, JournalFile))
	if errors.Is(err, fs.ErrNotExist) {
		return j, nil
	}
	if err != nil {
		return nil, fmt.Errorf("journal: %w", err)
	}
	if err := json.Unmarshal(b, j); err != nil {
		return nil, fmt.Errorf("journal: %w", err)
	}
	return j, nil
}

func (j *Journal) save() error {
	b, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return fmt.Errorf("journal: %w", err)
	}
	return write(filepath.Join(j.dir, JournalFile), append(b, '\n'), 0o600)
}

func (j *Journal) find(path string) int {
	for i, e := range j.Entries {
		if e.Path == path {
			return i
		}
	}
	return -1
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Apply writes a confirmed change: backup, journal, then the file in one
// step. The first backup is kept when Leurre changes its own work.
func (j *Journal) Apply(ctx context.Context, c Change) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("apply: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(j.dir, backupDir), 0o700); err != nil {
		return fmt.Errorf("backup: %w", err)
	}
	e := Entry{Path: c.Path, Time: time.Now().UTC(), Existed: c.Existed, After: sum(c.After)}
	i := j.find(c.Path)
	if i >= 0 && c.Existed && j.Entries[i].After == sum(c.Before) {
		e.Existed, e.Backup = j.Entries[i].Existed, j.Entries[i].Backup
	} else if c.Existed {
		e.Backup = fmt.Sprintf("%s-%s", e.Time.Format("20060102T150405.000000000"), filepath.Base(c.Path))
		if err := write(filepath.Join(j.dir, backupDir, e.Backup), c.Before, 0o600); err != nil {
			return fmt.Errorf("backup: %w", err)
		}
	}
	if i >= 0 {
		j.Entries[i] = e
	} else {
		j.Entries = append(j.Entries, e)
	}
	if err := j.save(); err != nil {
		return err
	}
	return c.write()
}

func (c Change) write() error {
	now, _, err := read(c.Path)
	if missing := errors.Is(err, fs.ErrNotExist); missing == c.Existed || !missing && (err != nil || !bytes.Equal(now, c.Before)) {
		return ErrChanged
	}
	if c.After == nil {
		if !c.Existed {
			return nil
		}
		if err := os.Remove(c.Path); err != nil {
			return fmt.Errorf("remove: %w", err)
		}
		return nil
	}
	dirMode := fs.FileMode(0o700)
	if c.mode&0o004 != 0 && !c.Existed {
		dirMode = 0o755
	}
	if err := os.MkdirAll(filepath.Dir(c.Path), dirMode); err != nil {
		return fmt.Errorf("create directory: %w", err)
	}
	return write(c.Path, c.After, c.mode)
}

// write replaces a file in one step, through a temporary file next to it.
func write(path string, data []byte, mode fs.FileMode) (err error) {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp") // 0600
	if err != nil {
		return fmt.Errorf("write: %w", err)
	}
	defer func() {
		if err != nil {
			_ = os.Remove(f.Name())
		}
	}()
	_, err = f.Write(data)
	if err = errors.Join(err, f.Chmod(mode), f.Sync(), f.Close()); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	return nil
}

// Undo prepares the way back for a file in the journal: the backup when the
// file is still what Leurre wrote, else clean on its present content, so that
// later changes of the user stay.
func (j *Journal) Undo(ctx context.Context, path string, clean func([]byte) ([]byte, error)) (Change, error) {
	return Plan(ctx, path, func(now []byte) ([]byte, error) {
		real := path
		if r, err := filepath.EvalSymlinks(path); err == nil {
			real = r
		}
		if i := j.find(real); i >= 0 && j.Entries[i].After == sum(now) {
			e := j.Entries[i]
			if !e.Existed {
				return nil, nil
			}
			if b, _, err := read(filepath.Join(j.dir, backupDir, filepath.Base(e.Backup))); err == nil {
				return b, nil
			}
		}
		if now == nil {
			return nil, nil
		}
		return clean(now)
	})
}

// Undone writes a confirmed way back and forgets the file. The backup stays
// unless it was put back.
func (j *Journal) Undone(ctx context.Context, c Change) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("undo: %w", err)
	}
	if err := c.write(); err != nil {
		return err
	}
	if i := j.find(c.Path); i >= 0 {
		// Restored exactly: a second copy of the user's file has no use.
		if b := filepath.Join(j.dir, backupDir, filepath.Base(j.Entries[i].Backup)); j.Entries[i].Backup != "" {
			if old, _, err := read(b); err == nil && c.After != nil && bytes.Equal(old, c.After) {
				_ = os.Remove(b)
			}
		}
		j.Entries = append(j.Entries[:i], j.Entries[i+1:]...)
		return j.save()
	}
	return nil
}

// Clean deletes an empty journal and its empty directories.
func (j *Journal) Clean() {
	if len(j.Entries) > 0 {
		return
	}
	_ = os.Remove(filepath.Join(j.dir, JournalFile))
	_ = os.Remove(filepath.Join(j.dir, backupDir)) // fails if there is a backup
	_ = os.Remove(j.dir)
}

// Preview shows the lines that change. A settings file can hold secrets
// (rule 1), so a line that is not in ours is announced, not shown.
func (c Change) Preview(ours []byte) string {
	known := map[string]bool{}
	for l := range strings.Lines(string(ours)) {
		known[normal(l)] = true
	}
	var out strings.Builder
	hidden, last := 0, byte(0)
	flush := func() {
		if hidden > 0 {
			fmt.Fprintf(&out, "  %c (%d line(s) of yours, not shown: they may hold secrets)\n", last, hidden)
		}
		hidden = 0
	}
	at := 0
	for _, d := range diff(lines(c.Before), lines(c.After)) {
		if d.sign != last {
			flush()
			last = d.sign
		}
		if d.sign == ' ' {
			continue
		}
		if at == 0 || d.line > at+1 {
			fmt.Fprintf(&out, "  at line %d:\n", d.line)
		}
		at = d.line
		if known[normal(d.text)] {
			flush()
			fmt.Fprintf(&out, "  %c %s\n", d.sign, d.text)
		} else {
			hidden++
		}
	}
	flush()
	return out.String()
}

type edit struct {
	sign byte // ' ', '-' or '+'
	text string
	line int // in the new file
}

const maxDiffCells = 4_000_000

// diff is a longest-common-subsequence line diff.
func diff(a, b []string) []edit {
	var out []edit
	start := 0
	for start < len(a) && start < len(b) && a[start] == b[start] {
		start++
	}
	end := 0
	for end < len(a)-start && end < len(b)-start && a[len(a)-1-end] == b[len(b)-1-end] {
		end++
	}
	x, y := a[start:len(a)-end], b[start:len(b)-end]
	if len(x)*len(y) > maxDiffCells { // one big block
		for _, l := range x {
			out = append(out, edit{'-', l, start + 1})
		}
		for i, l := range y {
			out = append(out, edit{'+', l, start + 1 + i})
		}
		return out
	}
	w := len(y) + 1
	lcs := make([]int, (len(x)+1)*w)
	for i := len(x) - 1; i >= 0; i-- {
		for j := len(y) - 1; j >= 0; j-- {
			if x[i] == y[j] {
				lcs[i*w+j] = lcs[(i+1)*w+j+1] + 1
			} else {
				lcs[i*w+j] = max(lcs[(i+1)*w+j], lcs[i*w+j+1])
			}
		}
	}
	for i, j := 0, 0; i < len(x) || j < len(y); {
		n := start + 1 + j
		switch {
		case i < len(x) && j < len(y) && x[i] == y[j]:
			out = append(out, edit{' ', "", n})
			i, j = i+1, j+1
		case i < len(x) && (j == len(y) || lcs[(i+1)*w+j] >= lcs[i*w+j+1]):
			out = append(out, edit{'-', x[i], n})
			i++
		default:
			out = append(out, edit{'+', y[j], n})
			j++
		}
	}
	return out
}

// normal ignores what depends on the place of a line.
func normal(l string) string { return strings.TrimSuffix(strings.TrimSpace(l), ",") }

func lines(b []byte) []string {
	if len(b) == 0 {
		return nil
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}
