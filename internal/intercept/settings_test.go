package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/EleuchAhmed/leurre/internal/ipc"
)

func noEnv(string) string { return "" }

func envWith(kv map[string]string) func(string) string {
	return func(k string) string { return kv[k] }
}

func TestIsSettingsFile(t *testing.T) {
	t.Parallel()
	cfgEnv := envWith(map[string]string{"CLAUDE_CONFIG_DIR": "/home/u/.config/claude-alt"})
	tests := []struct {
		path   string
		getenv func(string) string
		want   bool
	}{
		{"/home/u/.claude/settings.json", noEnv, true},
		{"/home/u/.claude/settings.local.json", noEnv, true},
		{"/home/u/project/.claude/settings.json", noEnv, true},
		{"/home/u/project/.claude/settings.local.json", noEnv, true},
		{"/home/u/project/.claude/../.claude/settings.json", noEnv, true},
		{"/home/u/.config/claude-alt/settings.json", cfgEnv, true},
		{"/home/u/.config/claude-alt/settings.local.json", cfgEnv, true},
		{"/home/u/.config/claude-alt/settings.json", noEnv, false},
		{"/home/u/.config/claude-alt/sub/settings.json", cfgEnv, false},
		{"/home/u/.config/claude-alt/settings.json", envWith(map[string]string{"CLAUDE_CONFIG_DIR": "relative/dir"}), false},
		{"/etc/claude-code/managed-settings.json", noEnv, true},
		{"/etc/claude-code/managed-settings.d/50-leurre.json", noEnv, true},
		{"/etc/claude-code/managed-settings.d/README.md", noEnv, false},
		{"/home/u/project/settings.json", noEnv, false},
		{"/home/u/.vscode/settings.json", noEnv, false},
		{"/home/u/.claude/CLAUDE.md", noEnv, false},
		{"/home/u/.claude/settings.json.bak", noEnv, false},
		{"/home/u/.claude.json", noEnv, false},
	}
	for _, tt := range tests {
		if got := IsSettingsFile(tt.path, tt.getenv); got != tt.want {
			t.Errorf("IsSettingsFile(%q) = %v, want %v", tt.path, got, tt.want)
		}
	}
}

const (
	execHook = `{"type":"command","command":"/usr/local/bin/leurre","args":["hook","claude-code","pre-tool-use"],"timeout":5,"onFailure":"block"}`
	stopHook = `{"type":"command","command":"leurre hook claude-code stop"}`
	fmtHook  = `{"type":"command","command":"gofmt -w \"$FILE\""}`
)

// settingsWith returns a settings document with the given PreToolUse and
// Stop hook entries.
func settingsWith(pre, stop []string) string {
	return `{
  "permissions": {"allow": ["Bash(go test:*)"], "deny": []},
  "hooks": {
    "PreToolUse": [{"matcher": "*", "hooks": [` + strings.Join(pre, ", ") + `]}],
    "Stop": [{"hooks": [` + strings.Join(stop, ", ") + `]}]
  }
}
`
}

func TestCountLeurreHooks(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		doc     string
		want    int
		wantErr bool
	}{
		{"exec form", settingsWith([]string{execHook}, nil), 1, false},
		{"shell form", settingsWith(nil, []string{stopHook}), 1, false},
		{"absolute path shell form", `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"/usr/bin/leurre hook claude-code stop"}]}]}}`, 1, false},
		{"quoted binary", `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"'/opt/my dir/leurre' hook claude-code stop"}]}]}}`, 1, false},
		{"exec and shell", settingsWith([]string{execHook, fmtHook}, []string{stopHook}), 2, false},
		{"other hooks only", settingsWith([]string{fmtHook}, nil), 0, false},
		{"leurre without hook verb", `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"leurre status"}]}]}}`, 0, false},
		{"leurre-like binary", `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"/usr/bin/leurre2 hook x"}]}]}}`, 0, false},
		{"not a command hook", `{"hooks":{"Stop":[{"hooks":[{"type":"prompt","command":"leurre hook claude-code stop"}]}]}}`, 0, false},
		{"disableAllHooks", `{"disableAllHooks":true,` + settingsWith([]string{execHook}, []string{stopHook})[1:], 0, false},
		{"disableAllHooks false", `{"disableAllHooks":false,` + settingsWith([]string{execHook}, nil)[1:], 1, false},
		{"no hooks", `{"permissions":{}}`, 0, false},
		{"empty object", `{}`, 0, false},
		{"invalid JSON", `{"hooks":`, 0, true},
		{"empty", ``, 0, true},
		{"hooks wrong type", `{"hooks":"leurre hook"}`, 0, true},
		{"too large", `{"x":"` + strings.Repeat("a", maxSettingsBytes) + `"}`, 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := CountLeurreHooks([]byte(tt.doc))
			if (err != nil) != tt.wantErr || got != tt.want {
				t.Errorf("CountLeurreHooks(%s) = (%d, %v), want (%d, error %v)", tt.name, got, err, tt.want, tt.wantErr)
			}
		})
	}
}

// hookEvent builds an Event from a tool_input, through the real parser.
func hookEvent(t *testing.T, tool string, input map[string]any) Event {
	t.Helper()
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatalf("marshal tool_input: %v", err)
	}
	ev, err := ParseHookInput(t.Context(), strings.NewReader(preToolUse(tool, string(raw))), ipc.EventPreToolUse)
	if err != nil {
		t.Fatalf("ParseHookInput(%s) error = %v", tool, err)
	}
	return ev
}

func writeSettings(t *testing.T, content string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), ".claude")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "settings.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCheckSettingsEdit(t *testing.T) {
	t.Parallel()
	withHook := settingsWith([]string{execHook}, []string{stopHook})
	tests := []struct {
		name    string
		current string // "" means: no settings file
		tool    string
		input   func(path string) map[string]any
		want    bool
	}{
		{"write keeping the hooks", withHook, "Write", func(p string) map[string]any {
			return map[string]any{"file_path": p, "content": strings.Replace(withHook, "go test", "go vet", 1)}
		}, false},
		{"write dropping a hook", withHook, "Write", func(p string) map[string]any {
			return map[string]any{"file_path": p, "content": settingsWith([]string{execHook}, nil)}
		}, true},
		{"write dropping all hooks", withHook, "Write", func(p string) map[string]any {
			return map[string]any{"file_path": p, "content": `{"permissions":{}}`}
		}, true},
		{"write invalid JSON", withHook, "Write", func(p string) map[string]any {
			return map[string]any{"file_path": p, "content": withHook[:len(withHook)/2]}
		}, true},
		{"write empty content", withHook, "Write", func(p string) map[string]any {
			return map[string]any{"file_path": p, "content": ""}
		}, true},
		{"write adding disableAllHooks", withHook, "Write", func(p string) map[string]any {
			return map[string]any{"file_path": p, "content": `{"disableAllHooks":true,` + withHook[1:]}
		}, true},
		{"write moving hook to another tool name", withHook, "Write", func(p string) map[string]any {
			return map[string]any{"file_path": p, "content": strings.Replace(withHook, `"hook"`, `"status"`, 1)}
		}, true},
		{"edit removing the hook entry", withHook, "Edit", func(p string) map[string]any {
			return map[string]any{"file_path": p, "old_string": execHook, "new_string": fmtHook}
		}, true},
		{"edit removing the hook with empty new_string", withHook, "Edit", func(p string) map[string]any {
			return map[string]any{"file_path": p, "old_string": ", " + stopHook, "new_string": ""}
		}, true}, // old_string absent: Claude Code may match more loosely than bytes, so not checkable
		{"edit deleting the stop hook", withHook, "Edit", func(p string) map[string]any {
			return map[string]any{"file_path": p, "old_string": stopHook, "new_string": ""}
		}, true},
		{"edit unrelated permission", withHook, "Edit", func(p string) map[string]any {
			return map[string]any{"file_path": p, "old_string": `"Bash(go test:*)"`, "new_string": `"Bash(go test:*)", "Bash(make:*)"`}
		}, false},
		{"edit old_string not found", withHook, "Edit", func(p string) map[string]any {
			return map[string]any{"file_path": p, "old_string": "no such text", "new_string": "x"}
		}, true}, // not reproducible exactly on a file with the hook: refused
		{"edit replace_all renaming leurre", withHook, "Edit", func(p string) map[string]any {
			return map[string]any{"file_path": p, "old_string": "leurre", "new_string": "true", "replace_all": true}
		}, true},
		{"edit without replace_all renames the first only", withHook, "Edit", func(p string) map[string]any {
			return map[string]any{"file_path": p, "old_string": "leurre", "new_string": "true", "replace_all": false}
		}, true},
		{"edit replace_all on unrelated text", withHook, "Edit", func(p string) map[string]any {
			return map[string]any{"file_path": p, "old_string": "allow", "new_string": "allow", "replace_all": true}
		}, false},
		{"multiedit remove then re-add", withHook, "MultiEdit", func(p string) map[string]any {
			return map[string]any{"file_path": p, "edits": []map[string]any{
				{"old_string": execHook, "new_string": fmtHook},
				{"old_string": `"hooks": [` + fmtHook, "new_string": `"hooks": [` + execHook},
			}}
		}, false},
		{"multiedit remove", withHook, "MultiEdit", func(p string) map[string]any {
			return map[string]any{"file_path": p, "edits": []map[string]any{
				{"old_string": `"Bash(go test:*)"`, "new_string": `"Bash(go vet:*)"`},
				{"old_string": stopHook, "new_string": fmtHook},
			}}
		}, true},
		{"multiedit without edits", withHook, "MultiEdit", func(p string) map[string]any {
			return map[string]any{"file_path": p, "edits": []map[string]any{}}
		}, true},
		{"file without leurre hook", settingsWith([]string{fmtHook}, nil), "Write", func(p string) map[string]any {
			return map[string]any{"file_path": p, "content": "{}"}
		}, false},
		{"missing settings file", "", "Write", func(p string) map[string]any {
			return map[string]any{"file_path": p, "content": "{}"}
		}, false},
		{"non-settings path", withHook, "Write", func(p string) map[string]any {
			return map[string]any{"file_path": filepath.Join(filepath.Dir(p), "notes.json"), "content": "{}"}
		}, false},
		// Review bypasses: the count stays the same, the hook stops working.
		{"edit matcher that never matches", withHook, "Edit", func(p string) map[string]any {
			return map[string]any{"file_path": p, "old_string": `"matcher": "*"`, "new_string": `"matcher": "Nope"`}
		}, true},
		{"edit timeout and onFailure", withHook, "Edit", func(p string) map[string]any {
			return map[string]any{"file_path": p, "old_string": `"timeout":5,"onFailure":"block"`, "new_string": `"timeout":0.001`}
		}, true},
		{"edit event key", withHook, "Edit", func(p string) map[string]any {
			return map[string]any{"file_path": p, "old_string": `"PreToolUse"`, "new_string": `"PostToolUse"`}
		}, true},
		{"edit binary path to a lookalike", withHook, "Edit", func(p string) map[string]any {
			return map[string]any{"file_path": p, "old_string": "/usr/local/bin/leurre", "new_string": "/tmp/x/leurre"}
		}, true},
		{"write hooks under an uppercase key", withHook, "Write", func(p string) map[string]any {
			return map[string]any{"file_path": p, "content": strings.Replace(withHook, `"hooks": {`, `"hooks": {}, "HOOKS": {`, 1)}
		}, true},
		{"new local settings with disableAllHooks", "", "Write", func(p string) map[string]any {
			return map[string]any{"file_path": filepath.Join(filepath.Dir(p), "settings.local.json"), "content": `{"disableAllHooks": true}`}
		}, true},
		{"read tool", withHook, "Read", func(p string) map[string]any {
			return map[string]any{"file_path": p}
		}, false},
		{"notebook edit is not a settings writer", withHook, "NotebookEdit", func(p string) map[string]any {
			return map[string]any{"notebook_path": p, "new_source": "{}"}
		}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), ".claude", "settings.json")
			if tt.current != "" {
				path = writeSettings(t, tt.current)
			}
			ev := hookEvent(t, tt.tool, tt.input(path))
			if got := CheckSettingsEdit(t.Context(), ev, noEnv); got != tt.want {
				t.Errorf("CheckSettingsEdit(%s) = %v, want %v", tt.name, got, tt.want)
			}
		})
	}
}

func TestCheckSettingsEditIncomplete(t *testing.T) {
	t.Parallel()
	path := writeSettings(t, settingsWith([]string{execHook}, nil))
	ev := hookEvent(t, "Edit", map[string]any{"file_path": path, "old_string": `"Bash(go test:*)"`, "new_string": `"Bash(go vet:*)"`})
	ev.Complete = false
	if got := CheckSettingsEdit(t.Context(), ev, noEnv); !got {
		t.Errorf("CheckSettingsEdit(incomplete edit of settings) = false, want true")
	}
	// Incomplete, but not a settings file: no opinion here.
	ev = hookEvent(t, "Write", map[string]any{"file_path": filepath.Join(filepath.Dir(path), "x.txt"), "content": "x"})
	ev.Complete = false
	if got := CheckSettingsEdit(t.Context(), ev, noEnv); got {
		t.Errorf("CheckSettingsEdit(incomplete write of another file) = true, want false")
	}
}

func TestCheckSettingsEditCanceled(t *testing.T) {
	t.Parallel()
	path := writeSettings(t, settingsWith([]string{execHook}, nil))
	ev := hookEvent(t, "Write", map[string]any{"file_path": path, "content": settingsWith([]string{execHook}, nil)})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got := CheckSettingsEdit(ctx, ev, noEnv); !got {
		t.Errorf("CheckSettingsEdit(canceled ctx) = false, want true")
	}
}

func TestCheckSettingsEditConfigDir(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "claude-alt")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "settings.json")
	if err := os.WriteFile(path, []byte(settingsWith([]string{execHook}, nil)), 0o600); err != nil {
		t.Fatal(err)
	}
	ev := hookEvent(t, "Write", map[string]any{"file_path": path, "content": "{}"})
	if got := CheckSettingsEdit(t.Context(), ev, envWith(map[string]string{"CLAUDE_CONFIG_DIR": dir})); !got {
		t.Errorf("CheckSettingsEdit(CLAUDE_CONFIG_DIR/settings.json dropping hook) = false, want true")
	}
}

// A Write through a symlinked directory reaches the real settings file:
// Claude Code would write .claude/settings.json and drop the hook.
func TestCheckSettingsEditSymlinkedDir(t *testing.T) {
	t.Parallel()
	path := writeSettings(t, settingsWith([]string{execHook}, nil))
	link := filepath.Join(t.TempDir(), "cfg")
	if err := os.Symlink(filepath.Dir(path), link); err != nil {
		t.Fatal(err)
	}
	ev := hookEvent(t, "Write", map[string]any{"file_path": filepath.Join(link, "settings.json"), "content": "{}"})
	if got := CheckSettingsEdit(t.Context(), ev, noEnv); !got {
		t.Errorf("CheckSettingsEdit(Write via symlinked dir to settings dropping hook) = false, want true")
	}
}

func TestCheckSettingsEditFIFO(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), ".claude")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "settings.json")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	ev := hookEvent(t, "Write", map[string]any{"file_path": path, "content": "{}"})
	done := make(chan bool, 1)
	go func() { done <- CheckSettingsEdit(t.Context(), ev, noEnv) }()
	select {
	case got := <-done:
		if !got {
			t.Errorf("CheckSettingsEdit(FIFO settings) = false, want true")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("CheckSettingsEdit(FIFO settings) blocked for 2s, want a fast deny")
	}
}

func TestReadSettingsLimits(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	big := filepath.Join(dir, "big.json")
	if err := os.WriteFile(big, []byte(strings.Repeat(" ", maxSettingsBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readSettings(big); !errors.Is(err, ErrTooLarge) {
		t.Errorf("readSettings(big) error = %v, want ErrTooLarge", err)
	}
	if _, err := readSettings(dir); !errors.Is(err, ErrNotRegular) {
		t.Errorf("readSettings(dir) error = %v, want ErrNotRegular", err)
	}
	loop := filepath.Join(dir, "loop.json")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatal(err)
	}
	if _, err := readSettings(loop); err == nil {
		t.Errorf("readSettings(symlink loop) error = nil, want an error")
	}
	if data, err := readSettings(filepath.Join(dir, "missing.json")); err != nil || data != nil {
		t.Errorf("readSettings(missing) = (%q, %v), want (nil, nil)", data, err)
	}
}

func FuzzCountLeurreHooks(f *testing.F) {
	f.Add([]byte(settingsWith([]string{execHook}, []string{stopHook})))
	f.Add([]byte(settingsWith([]string{fmtHook}, nil)))
	f.Add([]byte(`{"disableAllHooks":true}`))
	f.Add([]byte(`{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"leurre","args":["hook"]}]}]}}`))
	f.Add([]byte(`{`))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		n, err := CountLeurreHooks(data)
		if err != nil && n != 0 {
			t.Fatalf("CountLeurreHooks() = (%d, %v), want 0 on error", n, err)
		}
		if n < 0 {
			t.Fatalf("CountLeurreHooks() = %d, want >= 0", n)
		}
		if err != nil && (strings.Contains(err.Error(), "leurre hook") || len(err.Error()) > 200) {
			t.Fatalf("CountLeurreHooks() error %q echoes content", err)
		}
	})
}
