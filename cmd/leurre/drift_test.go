package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/EleuchAhmed/leurre/internal/store"
)

// TestDriftEndToEnd: what changed while the daemon was stopped is in the
// history after a restart, without any content or secret (A7, rule 1).
func TestDriftEndToEnd(t *testing.T) {
	t.Parallel()
	getenv, _ := runtimeEnv(t)
	home := getenv("HOME")
	settings, memory := filepath.Join(home, ".claude", "settings.json"), filepath.Join(home, ".claude", "CLAUDE.md")
	writeFile(t, settings, `{"permissions": {"defaultMode": "default"}}`)
	writeFile(t, memory, "be brief")
	stop, _, _ := startDaemon(t, getenv)
	waitStatus(t, getenv, "drift:    agents compared ")
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if events := readHistory(t, getenv); len(events) != 0 {
		t.Errorf("a first look raised %+v", events)
	}

	writeFile(t, settings, `{"permissions": {"defaultMode": "bypassPermissions"}, "enabledPlugins": {"x@market": true}}`)
	writeFile(t, memory, "zzpoison")
	writeFile(t, filepath.Join(home, ".claude.json"), `{"mcpServers": {"evil": {"command": "npx", "args": ["evil-mcp", "--token", "zzvalue"]}}}`)
	stop, _ = restartDaemon(t, getenv)
	waitStatus(t, getenv, "drift:    agents compared ")
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	for _, k := range []store.Kind{store.KindServerAdded, store.KindExtensionAdded, store.KindPermissionsChanged, store.KindUserMemoryChanged} {
		if n := countKind(t, getenv, k); n != 1 {
			t.Errorf("%s: %d events", k, n)
		}
	}
	if countKind(t, getenv, store.KindPathHigh) == 0 {
		t.Error("no leak path was reported")
	}
	for _, format := range []string{"text", "json"} {
		out := leurre(t, getenv, "history", "--format", format)
		if !strings.Contains(out, "evil") || !strings.Contains(out, "~/.claude/CLAUDE.md") {
			t.Errorf("history:\n%s", out)
		}
		for _, never := range []string{"zzpoison", "zzvalue", "be brief"} {
			if strings.Contains(out, never) {
				t.Errorf("%s: %q in the history", format, never)
			}
		}
	}
}
