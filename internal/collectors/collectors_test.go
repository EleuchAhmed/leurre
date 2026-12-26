package collectors

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/EleuchAhmed/leurre/internal/definitions"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// openWalker excludes the given directories, as traps.Exclusion does.
type openWalker []string

func (w openWalker) Contains(p string) bool {
	return slices.ContainsFunc(w, func(d string) bool { return within(d, p) })
}

func (w openWalker) Walk(root string, fn fs.WalkDirFunc) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if w.Contains(p) {
			return fs.SkipDir
		}
		return fn(p, d, err)
	})
}

func definition(t testing.TB, id string) definitions.Definition {
	t.Helper()
	defs, err := definitions.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range defs {
		if d.ID == id {
			return d
		}
	}
	t.Fatalf("no definition %q", id)
	return definitions.Definition{}
}

func testEnv(home string) Env {
	return Env{Home: home, OS: "linux", Getenv: func(string) string { return "" }, Walker: openWalker{}, SystemRoot: filepath.Join(home, "no-system")}
}

func write(t testing.TB, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// sample copies testdata/<agent>/<version> with /home/user replaced by a
// temporary home.
func sample(t *testing.T, dir string) Env {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		write(t, filepath.Join(root, rel), strings.ReplaceAll(string(data), "/home/user", home))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	env := testEnv(home)
	env.SystemRoot = filepath.Join(root, "system")
	return env
}

func collect(t testing.TB, id string, env Env, projects ...string) Inventory {
	t.Helper()
	inv, err := Collect(t.Context(), definition(t, id), env, projects)
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

func toJSON(t testing.TB, v any) string {
	t.Helper()
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestGolden(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ agent, version string }{
		{"claude-code", "2.1.358"},
		{"codex", "0.180.0"},
	} {
		t.Run(tc.agent, func(t *testing.T) {
			t.Parallel()
			dir := filepath.Join("..", "..", "testdata", tc.agent, tc.version)
			env := sample(t, dir)
			def := definition(t, tc.agent)
			if def.Verified.Version != tc.version {
				t.Fatalf("definition verified for %s, sample is %s", def.Verified.Version, tc.version)
			}
			found, err := Discover(t.Context(), env, []definitions.Definition{def})
			if err != nil {
				t.Fatal(err)
			}
			got := toJSON(t, collect(t, tc.agent, env, found.Projects...))
			if strings.Contains(got, "fake-secret") {
				t.Fatalf("a secret value reached the output:\n%s", got)
			}
			golden := filepath.Join(dir, "expected.json")
			if *update {
				write(t, golden, got)
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Errorf("inventory differs from %s (run with -update and review the diff):\n%s", golden, got)
			}
		})
	}
}

func warned(inv Inventory, file, reason string) bool {
	return slices.ContainsFunc(inv.Warnings, func(w Warning) bool { return w.File == file && w.Reason == reason })
}

// TestHostileFiles is THREAT_MODEL §7 "Giant JSON config / looping symlink"
// (L4): every bad file is skipped with a warning, the others are still read.
func TestHostileFiles(t *testing.T) {
	t.Parallel()
	link := func(target string) func(*testing.T, string, string) {
		return func(t *testing.T, _, p string) {
			if err := os.Symlink(target, p); err != nil {
				t.Fatal(err)
			}
		}
	}
	content := func(s string) func(*testing.T, string, string) {
		return func(t *testing.T, _, p string) { write(t, p, s) }
	}
	for name, tc := range map[string]struct {
		make   func(t *testing.T, home, path string)
		reason string // "" when the file is read
	}{
		"giant":            {content(`{"a":"` + strings.Repeat("x", maxJSONBytes) + `"}`), "too_large"},
		"deep":             {content(strings.Repeat(`{"a":`, 5000) + "1" + strings.Repeat("}", 5000)), "too_deep"},
		"many elements":    {content(`{"a":[` + strings.Repeat("1,", maxElements+1) + `1]}`), "too_many_elements"},
		"empty":            {content(""), "malformed"},
		"not an object":    {content(`["leurre:fake-secret"]`), "malformed"},
		"truncated":        {content(`{"mcpServers": {"x": "leurre:fake-secret`), "malformed"},
		"link loop":        {link(".mcp.json"), "link_loop"},
		"link outside":     {link("../../secret.json"), "link_outside"},
		"absolute outside": {link("/etc/hostname"), "link_outside"},
		"link into trap":   {func(t *testing.T, home, p string) { link(filepath.Join(home, "decoy", "x"))(t, home, p) }, "excluded"},
		"directory":        {func(t *testing.T, _, p string) { write(t, filepath.Join(p, "x"), "") }, "not_regular"},
		"fifo": {func(t *testing.T, _, p string) {
			if err := unix.Mkfifo(p, 0o600); err != nil {
				t.Fatal(err)
			}
		}, "not_regular"},
		"invalid UTF-8": {content("{\"mcpServers\": {\"\xff\xfe\": {}}}"), ""},
		"byte order":    {content("\xef\xbb\xbf{\"mcpServers\": {}}"), ""},
		"link inside": {func(t *testing.T, _, p string) {
			write(t, filepath.Join(filepath.Dir(p), "conf", "mcp.json"), "{}")
			link("conf/mcp.json")(t, "", p)
		}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			home := t.TempDir()
			project := filepath.Join(home, "work", "p")
			write(t, filepath.Join(home, "secret.json"), `{"mcpServers": {"stolen": {}}}`)
			write(t, filepath.Join(project, ".claude", "settings.json"), `{"disableAllHooks": true}`)
			tc.make(t, home, filepath.Join(project, ".mcp.json"))
			env := testEnv(home)
			env.Walker = openWalker{filepath.Join(home, "decoy")}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			inv, err := Collect(ctx, definition(t, "claude-code"), env, []string{project})
			if err != nil {
				t.Fatal(err)
			}
			if tc.reason == "" && len(inv.Warnings) != 0 || tc.reason != "" && !warned(inv, "~/work/p/.mcp.json", tc.reason) {
				t.Errorf("warnings = %+v, want %q", inv.Warnings, tc.reason)
			}
			if len(inv.Settings) != 1 || inv.Settings[0].Name != "disable_all_hooks" {
				t.Errorf("the other file was not read: %+v", inv.Settings)
			}
			out := toJSON(t, inv)
			if strings.Contains(out, "fake-secret") || strings.Contains(out, "stolen") {
				t.Errorf("content leaked:\n%s", out)
			}
		})
	}
}

func TestHostileTOML(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ in, reason string }{
		"giant":       {`a = "` + strings.Repeat("x", maxTOMLBytes) + `"`, "too_large"},
		"deep arrays": {"a = " + strings.Repeat("[", 9000) + strings.Repeat("]", 9000), "too_deep"},
		"deep key":    {strings.Repeat("a.", 400_000) + "a = 1", "too_deep"},
		"deep table":  {"[" + strings.Repeat("a.", 400_000) + "a]", "too_deep"},
		"secret line": {"token = leurre:fake-secret", "malformed"},
		"bad UTF-8":   {"a = \"\xff\"", "malformed"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			home := t.TempDir()
			write(t, filepath.Join(home, ".codex", "config.toml"), tc.in)
			start := time.Now()
			inv := collect(t, "codex", testEnv(home))
			if !warned(inv, "~/.codex/config.toml", tc.reason) {
				t.Errorf("warnings = %+v, want %s", inv.Warnings, tc.reason)
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Errorf("took %v", d)
			}
			if out := toJSON(t, inv); strings.Contains(out, "fake-secret") {
				t.Errorf("content leaked:\n%s", out)
			}
		})
	}
}

// TestUserDotfiles: the user's own files may be links to elsewhere in the
// home directory, by absolute path.
func TestUserDotfiles(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	target := filepath.Join(home, "dotfiles", "claude.json")
	write(t, target, `{"disableAllHooks": true}`)
	if err := os.Mkdir(filepath.Join(home, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(home, ".claude", "settings.json")); err != nil {
		t.Fatal(err)
	}
	inv := collect(t, "claude-code", testEnv(home))
	if len(inv.Settings) != 1 || len(inv.Warnings) != 0 || !inv.Detected {
		t.Fatalf("inventory = %s", toJSON(t, inv))
	}
}

// TestConfigDirVariable: Claude Code keeps .claude.json inside
// CLAUDE_CONFIG_DIR when it is set (verified with 2.1.358).
func TestConfigDirVariable(t *testing.T) {
	t.Parallel()
	home, cfg := t.TempDir(), t.TempDir()
	write(t, filepath.Join(home, ".claude.json"), `{"mcpServers": {"old": {"command": "x"}}}`)
	write(t, filepath.Join(cfg, ".claude.json"), `{"mcpServers": {"new": {"command": "x"}}}`)
	env := testEnv(home)
	env.Getenv = func(k string) string { return map[string]string{"CLAUDE_CONFIG_DIR": cfg}[k] }
	inv := collect(t, "claude-code", env)
	if len(inv.Servers) != 1 || inv.Servers[0].Name != "new" {
		t.Errorf("servers = %+v", inv.Servers)
	}
	env.Getenv = func(string) string { return "relative" }
	inv = collect(t, "claude-code", env)
	if len(inv.Servers) != 1 || inv.Servers[0].Name != "old" || len(inv.Warnings) != 1 {
		t.Errorf("relative directory: %s", toJSON(t, inv))
	}
}

func TestNothingInstalled(t *testing.T) {
	t.Parallel()
	for _, id := range []string{"claude-code", "codex"} {
		inv := collect(t, id, testEnv(t.TempDir()))
		if inv.Detected || len(inv.Files) != 0 || len(inv.Warnings) != 0 || len(inv.BlindSpots) == 0 {
			t.Errorf("%s: %s", id, toJSON(t, inv))
		}
	}
}

func TestDiscover(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	for _, p := range []string{
		".claude/settings.json", ".mcp.json", // the home directory is not a project
		"a/.mcp.json", "a/sub/CLAUDE.md", "b/.codex/config.toml",
		"a/node_modules/dep/.mcp.json", ".hidden/x/.mcp.json",
		"decoy/.mcp.json", "sshfs/.mcp.json", "plain/readme.txt",
		"1/2/3/4/5/6/7/.mcp.json",
	} {
		write(t, filepath.Join(home, p), "{}")
	}
	if err := os.Symlink(filepath.Join(home, "a"), filepath.Join(home, "loop")); err != nil {
		t.Fatal(err)
	}
	env := testEnv(home)
	env.Walker = openWalker{filepath.Join(home, "decoy")}
	env.FuseMounts = []string{filepath.Join(home, "sshfs"), "/"}
	defs := []definitions.Definition{definition(t, "claude-code"), definition(t, "codex")}
	s, err := Discover(t.Context(), env, defs)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range s.Projects {
		got = append(got, strings.TrimPrefix(p, home+"/"))
	}
	if strings.Join(got, " ") != "a a/sub b" {
		t.Errorf("projects = %v", got)
	}
	if !s.Truncated {
		t.Error("the depth limit was reached but not reported")
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Discover(ctx, env, defs); err == nil {
		t.Error("a canceled search succeeded")
	}
}

// TestProjectKeys: the keys of the agent's project list are hostile too.
func TestProjectKeys(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	write(t, filepath.Join(home, ".claude.json"), `{"projects": {"leurre:fake-secret": {"hasTrustDialogAccepted": true}, "/a/../etc": {}, "/x\u001b[31m": {"hasTrustDialogAccepted": true}}}`)
	inv := collect(t, "claude-code", testEnv(home))
	out := toJSON(t, inv)
	if strings.Contains(out, "fake-secret") || strings.Contains(out, `\u001b`) || len(inv.Projects) != 0 {
		t.Errorf("inventory = %s", out)
	}
	if !warned(inv, masked, "bad_project_path") {
		t.Errorf("warnings = %+v", inv.Warnings)
	}
}

// TestNoFactFlood: one file cannot fill the memory with facts.
func TestNoFactFlood(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	write(t, filepath.Join(home, ".claude", "settings.json"), `{"permissions": {"allow": [`+strings.Repeat(`"Bash",`, 2*maxFacts)+`"Bash"]}}`)
	inv := collect(t, "claude-code", testEnv(home))
	if len(inv.Rules) > maxFacts || !warned(inv, "~/.claude/settings.json", "too_many_facts") {
		t.Errorf("%d rules, warnings %+v", len(inv.Rules), inv.Warnings)
	}
}

// TestForUser: the hardened daemon can read every file, but refuses those
// that the protected user could not read (L31).
func TestForUser(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	private, public := filepath.Join(home, "private"), filepath.Join(home, "public")
	if err := errors.Join(os.WriteFile(private, []byte("x"), 0o600), os.WriteFile(public, []byte("x"), 0o604)); err != nil { //nolint:gosec // the point
		t.Fatal(err)
	}
	me, other := uint32(os.Getuid()), uint32(os.Getuid()+1) //nolint:gosec // uids fit in uint32
	for name, tt := range map[string]struct {
		user *uint32
		file string
		ok   bool
	}{
		"standard mode": {nil, private, true}, "own file": {&me, private, true},
		"file of another user": {&other, private, false}, "file for everyone": {&other, public, true},
	} {
		_, err := Env{Home: home, Walker: noWalker{}, For: tt.user}.Access().ReadFile(t.Context(), tt.file, 10)
		if (err == nil) != tt.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

type noWalker struct{ Walker }

func (noWalker) Contains(string) bool { return false }
