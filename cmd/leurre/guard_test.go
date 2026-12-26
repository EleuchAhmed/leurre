package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/EleuchAhmed/leurre/internal/ipc"
	"github.com/EleuchAhmed/leurre/internal/keys"
	"github.com/EleuchAhmed/leurre/internal/store"
)

const testHooks = `{"hooks": {
	"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "/usr/bin/leurre", "args": ["hook", "claude-code", "pre-tool-use"]}]}],
	"Stop": [{"hooks": [{"type": "command", "command": "/usr/bin/leurre", "args": ["hook", "claude-code", "stop"]}]}],
	"SubagentStop": [{"hooks": [{"type": "command", "command": "/usr/bin/leurre", "args": ["hook", "claude-code", "subagent-stop"]}]}]}}`

func waitStatus(t *testing.T, getenv func(string) string, want string) {
	t.Helper()
	var s string
	for range 300 {
		if s = statusText(t, getenv); strings.Contains(s, want) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("no %q in the status:\n%s", want, s)
}

func countKind(t *testing.T, getenv func(string) string, kind store.Kind) int {
	t.Helper()
	n := 0
	for _, e := range readHistory(t, getenv) {
		if e.Kind == kind {
			n++
		}
	}
	return n
}

// TestHookRemovedEndToEnd: THREAT_MODEL §7, "Hook removed from the settings
// file" (L1), until the user accepts it.
func TestHookRemovedEndToEnd(t *testing.T) {
	t.Parallel()
	getenv, _ := runtimeEnv(t)
	settings := filepath.Join(getenv("HOME"), ".claude", "settings.json")
	writeFile(t, settings, testHooks)
	stop, _, _ := startDaemon(t, getenv)
	waitStatus(t, getenv, "on in the settings; NO CALL seen")
	runHookCmd(t, getenv, "pre-tool-use", preToolUse("Read", map[string]any{"file_path": "/tmp/x"}))
	waitStatus(t, getenv, "on in the settings; last call ")
	if s := statusText(t, getenv); !strings.Contains(s, "alerts:   NOT shown on the desktop") {
		t.Errorf("status:\n%s", s)
	}

	writeFile(t, settings, `{}`)
	waitStatus(t, getenv, "hook:     LOST")
	if out := leurre(t, getenv, "scan"); !strings.Contains(out, "possible tampering") {
		t.Errorf("not in the scan:\n%s", out)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if n := countKind(t, getenv, store.KindHooksLost); n != 1 {
		t.Errorf("%d alerts in the history", n)
	}

	for _, answer := range []string{"", "y\n", "no\n"} {
		if _, err := command(t, getenv, answer, "guard", "accept"); err == nil {
			t.Errorf("%q was taken as a confirmation", answer)
		}
	}
	stop, _ = restartDaemon(t, getenv)
	waitStatus(t, getenv, "hook:     LOST")
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if out, err := command(t, getenv, "yes\n", "guard", "accept"); err != nil || !strings.Contains(out, "Accepted") {
		t.Fatalf("%s, %v", out, err)
	}
	stop, _ = restartDaemon(t, getenv)
	waitStatus(t, getenv, "hook:     off")
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if n := countKind(t, getenv, store.KindHooksLost); n != 1 {
		t.Errorf("%d alerts in the history after the acceptance", n)
	}
}

// TestLossesReported: a history or a registry deleted while the daemon is
// stopped is reported at the next start (L21, L26), and a first start is not.
func TestLossesReported(t *testing.T) {
	t.Parallel()
	getenv, _ := runtimeEnv(t)
	stop, _, _ := startDaemon(t, getenv)
	waitStatus(t, getenv, "hook:     off")
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if events := readHistory(t, getenv); len(events) != 0 {
		t.Errorf("a first start raised %+v", events)
	}
	dir := keys.DataDir(getenv)
	if err := os.Remove(filepath.Join(dir, "traps.reg")); err != nil {
		t.Fatal(err)
	}
	stop, _ = restartDaemon(t, getenv)
	waitStatus(t, getenv, "hook:     off")
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if n := countKind(t, getenv, store.KindTrapsRenewed); n != 1 {
		t.Errorf("renewed traps: %d alerts", n)
	}
	files, err := filepath.Glob(filepath.Join(dir, store.FileName+"*"))
	if err != nil || len(files) == 0 {
		t.Fatal(files, err)
	}
	for _, f := range files {
		if err := os.Remove(f); err != nil {
			t.Fatal(err)
		}
	}
	stop, _ = restartDaemon(t, getenv)
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if n := countKind(t, getenv, store.KindHistoryLost); n != 1 {
		t.Errorf("lost history: %d alerts", n)
	}
}

func TestAcceptWithoutDaemon(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	if out, err := command(t, homeEnv(home), "yes\n", "guard", "accept"); err != nil || !strings.Contains(out, "Nothing to accept") {
		t.Errorf("%s, %v", out, err)
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Errorf("created %v (%v)", entries, err)
	}
}

// TestWatch: the heartbeat starts and stops cleanly without a daemon or a
// desktop.
func TestWatch(t *testing.T) {
	t.Parallel()
	getenv, _ := runtimeEnv(t)
	getenv, states := withSystemd(t, getenv, nil)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- runWatch(ctx, getenv, io.Discard) }()
	waitFor(t, states, "READY=1")
	cancel()
	if err := <-done; err != nil {
		t.Error(err)
	}
}

func TestHooksText(t *testing.T) {
	t.Parallel()
	now := time.Now()
	for _, tt := range []struct {
		g    *ipc.GuardStatus
		want string
	}{
		{nil, "not watched"},
		{&ipc.GuardStatus{}, "checking"},
		{&ipc.GuardStatus{Hooks: ipc.HooksPartial}, "PARTIAL"},
		{&ipc.GuardStatus{Hooks: ipc.HooksOn, LastHook: now.Add(-time.Minute)}, "last call 1m0s ago"},
		{&ipc.GuardStatus{Hooks: ipc.HooksOn, DisabledIn: 2}, "switched off by 2 project file(s)"},
	} {
		if got := hooksText(tt.g, now); !strings.Contains(got, tt.want) {
			t.Errorf("%q, want %q", got, tt.want)
		}
	}
}
