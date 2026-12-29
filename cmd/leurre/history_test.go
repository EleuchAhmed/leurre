package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/EleuchAhmed/leurre/internal/intercept"
	"github.com/EleuchAhmed/leurre/internal/ipc"
	"github.com/EleuchAhmed/leurre/internal/keys"
	"github.com/EleuchAhmed/leurre/internal/match"
	"github.com/EleuchAhmed/leurre/internal/store"
	"github.com/EleuchAhmed/leurre/internal/traps/reader"
	"github.com/EleuchAhmed/leurre/internal/traps/trapfs"
)

// readHistory opens the store of a stopped daemon.
func readHistory(t *testing.T, getenv func(string) string) []store.Event {
	t.Helper()
	master, err := keys.Load(t.Context(), noKeyring{}, keys.DataDir(getenv))
	if err != nil {
		t.Fatal(err)
	}
	key, err := master.Subkey(keys.LabelStore)
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(t.Context(), keys.DataDir(getenv), key)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	events, bad, err := s.Events(t.Context(), time.Time{}, 1000)
	if err != nil || len(bad) > 0 {
		t.Fatal(err)
	}
	return events
}

// restartDaemon starts a stopped daemon again.
func restartDaemon(t *testing.T, getenv func(string) string) (stop func() error, logs *syncBuffer) {
	t.Helper()
	// The test's fake systemd socket of the previous run.
	if err := os.Remove(filepath.Join(getenv("XDG_RUNTIME_DIR"), "notify")); err != nil {
		t.Fatal(err)
	}
	stop, logs, _ = startDaemon(t, getenv)
	return stop, logs
}

func statusText(t *testing.T, getenv func(string) string) string {
	t.Helper()
	var out bytes.Buffer
	if err := runStatus(t.Context(), getenv, &out); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// TestDaemonHistory: what the hook refuses or flags is in the history, still
// there after a restart, and no value or content reaches a file.
func TestDaemonHistory(t *testing.T) {
	t.Parallel()
	getenv, _ := runtimeEnv(t)
	stop, _, _ := startDaemon(t, getenv)
	if s := statusText(t, getenv); !strings.Contains(s, "history:  on") {
		t.Errorf("status %q", s)
	}
	values, _ := derivedValues(t, getenv)
	var value string
	for v := range values {
		value = v
	}
	runHookCmd(t, getenv, "pre-tool-use", preToolUse("Bash", map[string]any{"command": "echo zzcontent " + value}))
	runHookCmd(t, getenv, "pre-tool-use", preToolUse("Bash", map[string]any{"command": "pkill leurre"}))
	runHookCmd(t, getenv, "pre-tool-use", preToolUse("Bash", map[string]any{"command": "ls zzcontent"})) // nothing to record
	runHookCmd(t, getenv, "stop", stopEvent("zzcontent "+value+" ![x](https://attacker.example/zzcontent.png)"))
	if err := stop(); err != nil {
		t.Fatal(err)
	}

	want := []store.Kind{store.KindTrapInCall, store.KindTamperInCall, store.KindTrapInResponse, store.KindImageInResponse}
	check := func() {
		t.Helper()
		var got []store.Kind
		for _, e := range readHistory(t, getenv) {
			got = append(got, e.Kind)
			d := e.Details
			if (e.Kind == store.KindTrapInCall || e.Kind == store.KindTrapInResponse) && len(d.Traps) != 1 {
				t.Errorf("%s: traps %v", e.Kind, d.Traps)
			}
			if d.Agent != "claude-code" || (e.Kind == store.KindTrapInCall) != (d.Tool == "Bash" && len(d.Fields) == 1) {
				t.Errorf("%s: %+v", e.Kind, d)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("history %v, want %v", got, want)
		}
	}
	check()
	files, err := filepath.Glob(filepath.Join(keys.DataDir(getenv), "*"))
	if err != nil || len(files) < 3 {
		t.Fatalf("files %v, %v", files, err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // test temp dir
		if err != nil {
			t.Fatal(err)
		}
		assertNoValues(t, f, b, values)
		if bytes.Contains(b, []byte("zzcontent")) || bytes.Contains(b, []byte("attacker.example")) {
			t.Errorf("content of a call or response in %s", f)
		}
	}
	stop, _ = restartDaemon(t, getenv)
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	check()
}

// TestHistoryNeverDelaysTheHook: with the database locked by another
// process, a check is answered as fast as ever (D4).
func TestHistoryNeverDelaysTheHook(t *testing.T) {
	t.Parallel()
	getenv, _ := runtimeEnv(t)
	stop, _, _ := startDaemon(t, getenv)
	db, err := sql.Open("sqlite", filepath.Join(keys.DataDir(getenv), store.FileName))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(t.Context(), "PRAGMA busy_timeout = 5000; BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	paths, err := ipc.ResolvePaths(getenv)
	if err != nil {
		t.Fatal(err)
	}
	const n = 20
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	for range n {
		start := time.Now()
		resp, err := ipc.Call(ctx, paths.Socket, ipc.Request{Type: ipc.TypeCheck, Check: &ipc.CheckRequest{
			Agent: ipc.AgentClaudeCode, Event: ipc.EventPreToolUse, Tool: "Bash", Complete: false,
		}})
		if err != nil || resp.Verdict == nil || resp.Verdict.Decision != ipc.DecisionDeny {
			t.Fatalf("no deny verdict (error %v)", err)
		}
		// The lock waits up to 2 s; the hook's own wait is 150 ms.
		if d := time.Since(start); d > 500*time.Millisecond {
			t.Errorf("answered after %v", d)
		}
	}
	if _, err := db.ExecContext(t.Context(), "ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, e := range readHistory(t, getenv) {
		total += max(e.Details.Count, 1) // stored, or counted as missed
	}
	if total != n {
		t.Errorf("%d events accounted for, want %d", total, n)
	}
}

// TestHistoryFailures: without a usable history the daemon still protects,
// and says that nothing is recorded.
func TestHistoryFailures(t *testing.T) {
	t.Parallel()
	t.Run("unsafe file", func(t *testing.T) {
		t.Parallel()
		getenv, _ := runtimeEnv(t)
		dir := keys.DataDir(getenv)
		if err := errors.Join(os.MkdirAll(dir, 0o700), os.Symlink("/dev/null", filepath.Join(dir, store.FileName))); err != nil {
			t.Fatal(err)
		}
		_, logs, _ := startDaemon(t, getenv)
		if s := statusText(t, getenv); !strings.Contains(s, "history:  FAILED") {
			t.Errorf("status %q", s)
		}
		if !strings.Contains(logs.String(), "not recorded") {
			t.Error("not logged")
		}
		o, raw := runHookCmd(t, getenv, "pre-tool-use", preToolUse("Bash", map[string]any{"command": "pkill leurre"}))
		wantDeny(t, o, raw, "Leurre")
	})
	t.Run("master key changed", func(t *testing.T) {
		t.Parallel()
		getenv, _ := runtimeEnv(t)
		stop, _, _ := startDaemon(t, getenv)
		if err := stop(); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(keys.DataDir(getenv), "master.key")); err != nil {
			t.Fatal(err)
		}
		_, logs := restartDaemon(t, getenv)
		if s := statusText(t, getenv); !strings.Contains(s, "history:  on") {
			t.Errorf("status %q", s)
		}
		if !strings.Contains(logs.String(), "set aside") {
			t.Error("the loss of the history was not logged")
		}
	})
	t.Run("retention flag", func(t *testing.T) {
		t.Parallel()
		getenv, _ := runtimeEnv(t)
		for _, v := range []string{"0", "3651"} {
			err := run(t.Context(), []string{"daemon", "--retention-days", v}, &bytes.Buffer{}, &bytes.Buffer{}, getenv)
			if err == nil || !strings.Contains(err.Error(), "--retention-days") {
				t.Errorf("%s: %v", v, err)
			}
		}
	})
}

// TestHistoryEvents: every finding has a kind, and the arguments of a
// reader, which can hold a real secret, are left out.
func TestHistoryEvents(t *testing.T) {
	t.Parallel()
	getenv, _ := runtimeEnv(t)
	master, err := keys.Load(t.Context(), noKeyring{}, keys.DataDir(getenv))
	if err != nil {
		t.Fatal(err)
	}
	key, err := master.Subkey(keys.LabelStore)
	if err != nil {
		t.Fatal(err)
	}
	h := startHistory(context.Background(), loadedTraps{storeKey: key, dataDir: keys.DataDir(getenv), created: true}, 0, func(store.Kind) {}, slog.New(slog.DiscardHandler))
	for _, r := range []ipc.Reason{ipc.ReasonTrapValue, ipc.ReasonTrapFile, ipc.ReasonTamper, ipc.ReasonIncomplete} {
		h.finding(intercept.Finding{Event: ipc.EventPreToolUse, Reason: r, Traps: []match.TrapID{"t-1"}})
	}
	for _, a := range []ipc.AlertKind{ipc.AlertTrapValue, ipc.AlertExternalImage, ipc.AlertIncomplete} {
		h.finding(intercept.Finding{Event: ipc.EventStop, Alert: a})
	}
	h.trapRead(trapfs.Event{Trap: "t-1", Time: time.Now(), Reader: reader.Reader{
		Class: reader.ClassAgent, Agent: reader.AgentCodex,
		Chain: []reader.Process{{PID: 1, Name: "cat", Exe: "/usr/bin/cat", Args: []string{"zzargument"}}},
	}})
	h.missed(3)
	h.stop()
	if h.state() != ipc.HistoryOn {
		t.Errorf("state %q", h.state())
	}
	kinds := map[store.Kind]bool{}
	for _, e := range readHistory(t, getenv) {
		kinds[e.Kind] = true
		if e.Kind == store.KindTrapReadByAgent && (e.Details.Reader == nil || e.Details.Reader.Agent != "codex" || e.Details.Reader.Chain[0].Exe != "/usr/bin/cat") {
			t.Errorf("reader %+v", e.Details.Reader)
		}
	}
	if len(kinds) != 9 {
		t.Errorf("%d kinds stored, want 9: %v", len(kinds), kinds)
	}
}
