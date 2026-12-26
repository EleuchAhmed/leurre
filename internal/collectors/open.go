package collectors

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Limits of what is read from disk.
const (
	maxJSONBytes  = 4 << 20 // the Claude Code state file grows with use
	maxTOMLBytes  = 1 << 20
	maxLinks      = 40 // as the kernel
	maxDirEntries = 1000
)

// Reasons to skip a file. A skipped file is reported, never fatal (L4).
var (
	errNotRegular  = errors.New("not a regular file")
	errOutside     = errors.New("symbolic link leaves the allowed directory")
	errLoop        = errors.New("too many symbolic links")
	errExcluded    = errors.New("inside a trap or a FUSE mount")
	errForeign     = errors.New("not readable by the user")
	errTooLarge    = errors.New("file too large")
	errTooManyDirs = errors.New("too many files in the directory")
)

// Access reads single files with the protections of the collectors, for the
// daemon's guard: traps and FUSE mounts are never touched (rule 7), only
// regular files are opened, sizes are bounded.
type Access struct{ g guard }

// Access returns the access rules of this machine.
func (e Env) Access() Access { return Access{e.guard()} }

// ReadFile returns the content of a file; fs.ErrNotExist when it is missing.
func (a Access) ReadFile(ctx context.Context, path string, limit int64) ([]byte, error) {
	return a.g.readFile(ctx, "/", path, limit)
}

// List returns the sorted names of a directory that end with suffix.
func (a Access) List(ctx context.Context, dir, suffix string) ([]string, error) {
	return a.g.list(ctx, "/", dir, suffix)
}

// Resolve follows the links of a path without touching a trap.
func (a Access) Resolve(ctx context.Context, path string) (string, error) {
	real, _, err := a.g.resolve(ctx, "/", path)
	return real, err
}

// guard says which paths must not be touched, not even by lstat (rule 7).
// It is lexical.
type guard struct {
	walker Walker
	mounts []string
	user   *uint32
}

// allowed reports whether g.user can read the open file: its own, or one that
// everyone can read. Groups are not looked up.
func (g guard) allowed(fi fs.FileInfo) bool {
	if g.user == nil {
		return true
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && (st.Uid == *g.user || st.Mode&0o004 != 0)
}

func (g guard) blocked(path string) bool {
	if g.walker.Contains(path) {
		return true
	}
	return slices.ContainsFunc(g.mounts, func(m string) bool { return within(m, path) })
}

// within reports whether path is dir or below it. Both must be clean.
func within(dir, path string) bool {
	return path == dir || dir == "/" || strings.HasPrefix(path, dir+"/")
}

// resolve follows the symbolic links of path one component at a time, so
// that each step is checked by the guard before it is touched. The result
// must be inside root (itself already resolved).
func (g guard) resolve(ctx context.Context, root, path string) (string, fs.FileInfo, error) {
	const sep = string(filepath.Separator)
	if !filepath.IsAbs(path) {
		return "", nil, fmt.Errorf("%w: relative path", errOutside)
	}
	cur := sep
	todo := strings.Split(filepath.Clean(path), sep)
	links := 0
	var fi fs.FileInfo
	for len(todo) > 0 {
		if err := ctx.Err(); err != nil {
			return "", nil, fmt.Errorf("resolve path: %w", err)
		}
		name := todo[0]
		todo = todo[1:]
		switch name {
		case "", ".":
			continue
		case "..":
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, name)
		if g.blocked(next) {
			return "", nil, errExcluded
		}
		var err error
		if fi, err = os.Lstat(next); err != nil {
			return "", nil, fmt.Errorf("resolve path: %w", err)
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			cur = next
			continue
		}
		if links++; links > maxLinks {
			return "", nil, errLoop
		}
		target, err := os.Readlink(next)
		if err != nil {
			return "", nil, fmt.Errorf("resolve path: %w", err)
		}
		if filepath.IsAbs(target) {
			cur = sep
		}
		todo = append(strings.Split(target, sep), todo...)
	}
	if !within(root, cur) {
		return "", nil, errOutside
	}
	// ".." may have been the last step: describe the final path itself.
	fi, err := os.Lstat(cur)
	if err != nil {
		return "", nil, fmt.Errorf("resolve path: %w", err)
	}
	return cur, fi, nil
}

// open opens path if it resolves inside root to a file (or a directory) that
// passes the guard. os.Root keeps the open inside root even if a component is
// swapped for a link after resolve.
func (g guard) open(ctx context.Context, root, path string, dir bool) (*os.File, error) {
	real, fi, err := g.resolve(ctx, root, path)
	if err != nil {
		return nil, err
	}
	// Checked before opening: opening a FIFO or a device has side effects.
	if fi.IsDir() != dir || (!dir && !fi.Mode().IsRegular()) {
		return nil, errNotRegular
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, fmt.Errorf("open directory: %w", err)
	}
	defer func() { _ = r.Close() }()
	rel, err := filepath.Rel(root, real)
	if err != nil {
		return nil, fmt.Errorf("open file: %w", err)
	}
	f, err := r.OpenFile(rel, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open file: %w", err)
	}
	now, err := f.Stat()
	if err != nil || !os.SameFile(fi, now) {
		_ = f.Close()
		return nil, errNotRegular
	}
	if !g.allowed(now) {
		_ = f.Close()
		return nil, errForeign
	}
	return f, nil
}

// readFile returns the whole content of path, or errTooLarge: a truncated
// configuration would be misread.
func (g guard) readFile(ctx context.Context, root, path string, limit int64) ([]byte, error) {
	f, err := g.open(ctx, root, path, false)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read file: %w", err)
	}
	if int64(len(data)) > limit {
		return nil, errTooLarge
	}
	return data, nil
}

// list returns the names in directory path that end with suffix, sorted.
func (g guard) list(ctx context.Context, root, path, suffix string) ([]string, error) {
	f, err := g.open(ctx, root, path, true)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	names, err := f.Readdirnames(maxDirEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("list directory: %w", err)
	}
	if len(names) > maxDirEntries {
		return nil, errTooManyDirs
	}
	names = slices.DeleteFunc(names, func(n string) bool { return !strings.HasSuffix(n, suffix) || n == suffix })
	slices.Sort(names)
	return names, nil
}
