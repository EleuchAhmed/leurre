package traps

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestExclusion(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	e := NewExclusion(Registry{Traps: []Trap{{Placement: filepath.Join(home, "archive", "a.env")}}})
	for p, want := range map[string]bool{
		"archive": true, "archive/": true, "archive/x/y": true, "x/../archive/a": true,
		"archive-2": false, "arch": false, ".": false, "x/archive": false,
	} {
		if got := e.Contains(home + "/" + p); got != want {
			t.Errorf("Contains(%s) = %v", p, got)
		}
	}
	for _, d := range []string{"archive/sub", "archive-2"} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// Unreadable, so that opening it would be an error.
	if err := os.Chmod(filepath.Join(home, "archive"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(home, "archive"), 0o700) }) //nolint:gosec // a directory
	var got []string
	err := e.Walk(home, func(p string, _ fs.DirEntry, err error) error {
		got = append(got, filepath.Base(p))
		return err
	})
	if err != nil || len(got) != 2 || got[1] != "archive-2" {
		t.Errorf("Walk = %v, %v", got, err)
	}
	if err := e.Walk(filepath.Join(home, "archive"), func(string, fs.DirEntry, error) error { t.Error("walked"); return nil }); err != nil {
		t.Error(err)
	}
}
