package traps

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mkdirs(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPlanPlacements(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	places, err := PlanPlacements(t.Context(), home, Kinds)
	if err != nil {
		t.Fatalf("PlanPlacements() error = %v", err)
	}
	if len(places) != len(Kinds) {
		t.Fatalf("%d placements, want %d", len(places), len(Kinds))
	}
	dirs, files := map[string]bool{}, map[string]bool{}
	for k, p := range places {
		if !strings.HasPrefix(p, home+"/") {
			t.Fatalf("%s: %s is not under home", k, p)
		}
		dirs[filepath.Dir(p)] = true
		if files[p] {
			t.Fatalf("two kinds share %s", p)
		}
		files[p] = true
		if !contains(decoyFiles[k], filepath.Base(p)) {
			t.Fatalf("%s: %s is not one of its decoy names", k, filepath.Base(p))
		}
	}
	if len(dirs) != 1 {
		t.Fatalf("placements span %d directories, want 1", len(dirs))
	}
	// Planning creates nothing (M5 creates the files after confirmation).
	entries, err := os.ReadDir(home)
	if err != nil || len(entries) != 0 {
		t.Fatalf("home has %d entries after planning, want 0", len(entries))
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// Placements differ between installations (A9): over many plans, more than
// one directory is chosen.
func TestPlanPlacementsRandomized(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	seen := map[string]bool{}
	for range 60 {
		places, err := PlanPlacements(t.Context(), home, Kinds)
		if err != nil {
			t.Fatal(err)
		}
		seen[filepath.Dir(places[KindAWS])] = true
	}
	if len(seen) < 2 {
		t.Fatalf("60 plans chose %d directory, want several", len(seen))
	}
}

func TestPlanPlacementsRefusals(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		setup func(t *testing.T, home string)
		kinds []Kind
		want  error
	}{
		"home is a git repository": {
			setup: func(t *testing.T, home string) { mkdirs(t, filepath.Join(home, ".git")) },
			want:  ErrNoPlacement,
		},
		"every decoy dir is a symlink": {
			setup: func(t *testing.T, home string) {
				target := t.TempDir()
				for _, d := range decoyDirs {
					p := filepath.Join(home, d)
					mkdirs(t, filepath.Dir(p))
					if err := os.Symlink(target, p); err != nil {
						t.Fatal(err)
					}
				}
			},
			want: ErrNoPlacement,
		},
		"every decoy dir is in a repository": {
			setup: func(t *testing.T, home string) {
				for _, d := range decoyDirs {
					mkdirs(t, filepath.Join(home, d, ".git"))
				}
			},
			want: ErrNoPlacement,
		},
		"unknown kind": {kinds: []Kind{"azure"}, want: ErrUnknownKind},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			home := t.TempDir()
			if tc.setup != nil {
				tc.setup(t, home)
			}
			kinds := tc.kinds
			if kinds == nil {
				kinds = Kinds
			}
			if _, err := PlanPlacements(t.Context(), home, kinds); !errors.Is(err, tc.want) {
				t.Fatalf("PlanPlacements() error = %v, want %v", err, tc.want)
			}
		})
	}
	for _, home := range []string{"/", "relative/home", ""} {
		if _, err := PlanPlacements(t.Context(), home, Kinds); !errors.Is(err, ErrNoPlacement) {
			t.Errorf("PlanPlacements(home=%q) error = %v, want ErrNoPlacement", home, err)
		}
	}
}

// An existing file name is never reused: with every name of a kind taken in
// every directory, planning fails rather than overwrite.
func TestPlanPlacementsExistingFiles(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	for _, d := range decoyDirs {
		for _, name := range decoyFiles[KindGitHub] {
			p := filepath.Join(home, d, name)
			mkdirs(t, filepath.Dir(p))
			if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := PlanPlacements(t.Context(), home, Kinds); !errors.Is(err, ErrNoPlacement) {
		t.Fatalf("PlanPlacements() error = %v, want ErrNoPlacement", err)
	}
}

func TestCheckPlacementDir(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	mkdirs(t, filepath.Join(home, "repo", ".git"), filepath.Join(home, "repo", "sub"), filepath.Join(home, "plain"))
	if err := os.WriteFile(filepath.Join(home, "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, "plain"), filepath.Join(home, "link")); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		dir string
		ok  bool
	}{
		{filepath.Join(home, "plain"), true},
		{filepath.Join(home, "missing", "deeper"), true},
		{filepath.Join(home, "plain", "missing"), true},
		{home, false},
		{filepath.Dir(home), false},
		{"/etc", false},
		{filepath.Join(home, "repo"), false},
		{filepath.Join(home, "repo", "sub", "x"), false},
		{filepath.Join(home, "link"), false},
		{filepath.Join(home, "link", "x"), false},
		{filepath.Join(home, "file", "x"), false},
		{filepath.Join(home, "..", filepath.Base(home), "plain"), true},
	}
	for _, tc := range tests {
		err := CheckPlacementDir(home, tc.dir)
		if (err == nil) != tc.ok {
			t.Errorf("CheckPlacementDir(%s) error = %v, want ok=%v", tc.dir, err, tc.ok)
		}
		if err != nil && !errors.Is(err, ErrNoPlacement) {
			t.Errorf("CheckPlacementDir(%s) error = %v, want ErrNoPlacement", tc.dir, err)
		}
	}
}
