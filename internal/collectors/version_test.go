package collectors

import (
	"os"
	"path/filepath"
	"testing"
)

func TestVersion(t *testing.T) {
	t.Parallel()
	link := func(t *testing.T, target, at string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(at), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, at); err != nil {
			t.Fatal(err)
		}
	}
	for name, tt := range map[string]struct {
		setup func(t *testing.T, home string)
		want  string
	}{
		"none": {func(*testing.T, string) {}, ""},
		"native": {func(t *testing.T, home string) {
			write(t, home+"/.local/share/claude/versions/2.1.358", "")
			link(t, home+"/.local/share/claude/versions/2.1.358", home+"/.local/bin/claude")
		}, "2.1.358"},
		"npm": {func(t *testing.T, home string) {
			pkg := home + "/node/lib/node_modules/@anthropic-ai/claude-code"
			write(t, pkg+"/cli.js", "")
			write(t, pkg+"/package.json", `{"version": "2.1.300"}`)
			link(t, "../lib/node_modules/@anthropic-ai/claude-code/cli.js", home+"/node/bin/claude")
		}, "2.1.300"},
		"another program": {func(t *testing.T, home string) { write(t, home+"/.local/bin/claude", "") }, ""},
		"hostile text": {func(t *testing.T, home string) {
			pkg := home + "/node/lib/node_modules/@anthropic-ai/claude-code"
			write(t, pkg+"/cli.js", "")
			write(t, pkg+"/package.json", `{"version": "1.0\u001b[2J"}`)
			link(t, pkg+"/cli.js", home+"/node/bin/claude")
		}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			env := testEnv(t.TempDir())
			env.Getenv = func(k string) string { return map[string]string{"PATH": "relative:" + env.Home + "/node/bin"}[k] }
			tt.setup(t, env.Home)
			if got := Version(t.Context(), definition(t, "claude-code"), env); got != tt.want {
				t.Errorf("%q, want %q", got, tt.want)
			}
		})
	}
}

// TestFingerprints: only when asked, only for memory and rules, and never
// through a link that leaves a project.
func TestFingerprints(t *testing.T) {
	t.Parallel()
	env := testEnv(t.TempDir())
	project := filepath.Join(env.Home, "p")
	write(t, env.Home+"/.claude/CLAUDE.md", "a")
	write(t, env.Home+"/.claude/.credentials.json", "leurre:fake-secret")
	write(t, env.Home+"/.claude/projects/x/memory/MEMORY.md", "b")
	write(t, env.Home+"/.claude/projects/file", "")
	write(t, project+"/.claude/rules/deep/r.md", "c")
	if err := os.Symlink(env.Home+"/.claude/.credentials.json", project+"/CLAUDE.md"); err != nil {
		t.Fatal(err)
	}
	for _, on := range []bool{false, true} {
		env.Fingerprints = on
		inv := collect(t, "claude-code", env, project)
		n := 0
		for _, f := range inv.Files {
			if f.Sum != "" {
				n++
			}
			if (f.Holds == "credentials" || f.File == "~/p/CLAUDE.md") && f.Sum != "" {
				t.Errorf("%s was read", f.File)
			}
		}
		if want := map[bool]int{false: 0, true: 3}[on]; n != want {
			t.Errorf("%d fingerprints, want %d: %+v", n, want, inv.Files)
		}
		for _, w := range inv.Warnings {
			if w.File != "~/p/CLAUDE.md" {
				t.Errorf("warning %+v", w)
			}
		}
	}
}
