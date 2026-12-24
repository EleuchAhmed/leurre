package main

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/EleuchAhmed/leurre/internal/report"
)

// copyHome copies the home directory of an agent's sample into home.
func copyHome(t *testing.T, agent, home string) {
	t.Helper()
	src := filepath.Join("..", "..", "testdata", agent, "home")
	if err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		writeFile(t, filepath.Join(home, rel), strings.ReplaceAll(string(data), "/home/user", home))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func homeEnv(home string) func(string) string {
	return func(k string) string { return map[string]string{"HOME": home}[k] }
}

func scanText(t *testing.T, home string) string {
	t.Helper()
	s, err := scan(t.Context(), homeEnv(home), filepath.Join(home, "no-system"))
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := report.Text(&b, s); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestScanSamples(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	copyHome(t, "claude-code/2.1.358", home)
	copyHome(t, "codex/0.180.0", home)
	out := scanText(t, home)
	for _, want := range []string{
		"2 agent(s) detected: Claude Code, Codex", "possible", "~/work/cloned/.claude/settings.json switches off every hook",
		"demo (Claude Code, ~/.claude.json)", "ASSUMED", "NOT SEEN",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	for _, never := range []string{"fake-secret", home, "CRITICAL", "observed ·"} {
		if strings.Contains(out, never) {
			t.Errorf("%q in:\n%s", never, out)
		}
	}
	if again := scanText(t, home); again != out {
		t.Error("two scans differ")
	}
	if entries, err := os.ReadDir(filepath.Join(home, ".local")); err == nil {
		t.Errorf("a scan created %v", entries)
	}
	if testing.Verbose() {
		t.Log("\n" + out)
	}
}

func TestScanClasses(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	copyHome(t, "claude-code/2.1.358", home)
	conf := filepath.Join(home, ".config", "leurre", classesFile)
	writeFile(t, conf, "servers:\n  - {match: \"package:@example/demo-mcp\", gives: [untrusted]}\n")
	if out := scanText(t, home); !strings.Contains(out, "demo (Claude Code, ~/.claude.json): untrusted content, set by you") {
		t.Errorf("correction ignored:\n%s", out)
	}
	writeFile(t, conf, "servers: 3")
	if _, err := scan(t.Context(), homeEnv(home), home); err == nil {
		t.Error("a broken classification file was ignored")
	}
}

// TestScanTime keeps a large home directory far below the 60 s of DESIGN §8.
func TestScanTime(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	writeFile(t, filepath.Join(home, ".claude.json"), "{}")
	writeFile(t, filepath.Join(home, ".codex", "config.toml"), "")
	for i := range 400 {
		p := filepath.Join(home, "work", fmt.Sprintf("p%03d", i))
		writeFile(t, filepath.Join(p, ".mcp.json"), `{"mcpServers": {"a": {"command": "x"}, "b": {"url": "https://b.example.com"}}}`)
		writeFile(t, filepath.Join(p, ".claude", "settings.json"), fmt.Sprintf(`{"permissions": {"allow": ["Bash(tool%d *)"]}}`, i))
		for j := range 10 {
			if err := os.MkdirAll(filepath.Join(p, "src", fmt.Sprint(j)), 0o700); err != nil {
				t.Fatal(err)
			}
		}
	}
	start := time.Now()
	scanText(t, home)
	d := time.Since(start)
	t.Logf("400 projects: %v", d)
	if d > 20*time.Second {
		t.Errorf("scan took %v", d)
	}
}
