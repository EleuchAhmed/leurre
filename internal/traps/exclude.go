package traps

import (
	"io/fs"
	"path/filepath"
	"strings"
)

// Exclusion lists the trap directories the daemon must never read: reading
// its own FUSE mount can deadlock it (rule 7, D6). Every walker of the
// daemon goes through Walk, or asks Contains before opening a path.
type Exclusion struct{ dirs []string }

// NewExclusion excludes the directories of the traps in reg.
func NewExclusion(reg Registry) Exclusion {
	var e Exclusion
	for _, t := range reg.Traps {
		e.dirs = append(e.dirs, filepath.Dir(filepath.Clean(t.Placement)))
	}
	return e
}

// Contains reports whether path is in an excluded directory. It is lexical
// and touches no file, so symlinks must not be followed by the caller.
func (e Exclusion) Contains(path string) bool {
	path = filepath.Clean(path)
	for _, d := range e.dirs {
		if path == d || strings.HasPrefix(path, d+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// Walk is filepath.WalkDir without the excluded directories: fn never sees
// them and nothing in them is opened. root must be absolute. Symlinks are not
// followed.
func (e Exclusion) Walk(root string, fn fs.WalkDirFunc) error {
	if e.Contains(root) {
		return nil
	}
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error { //nolint:wrapcheck // fn's errors pass through unchanged
		if e.Contains(p) {
			return fs.SkipDir
		}
		return fn(p, d, err)
	})
}
