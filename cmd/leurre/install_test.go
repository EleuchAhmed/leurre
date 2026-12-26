package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const mySettings = "{\n  \"env\": {\"TOKEN\": \"leurre:fake-secret\"},\n  \"model\": \"x\"\n}\n"

// testSetup installs into a temporary home. Its systemctl only runs the
// test's own daemon: the services of the machine are never touched.
type testSetup struct {
	t        *testing.T
	getenv   func(string) string
	noDaemon bool // systemctl starts nothing
	calls    []string
	stop     func() error
	exe      string
}

func newTestSetup(t *testing.T) *testSetup {
	t.Helper()
	getenv, home := runtimeEnv(t)
	s := &testSetup{t: t, getenv: getenv, exe: filepath.Join(home, ".local", "bin", "leurre")}
	writeFile(t, s.exe, "")
	return s
}

func (s *testSetup) settings() string {
	return filepath.Join(s.getenv("HOME"), ".claude", "settings.json")
}

func (s *testSetup) unit(name string) string {
	return filepath.Join(s.getenv("HOME"), ".config", "systemd", "user", name)
}

//nolint:contextcheck // the daemon outlives the command, as with systemd
func (s *testSetup) run(answers string, f func(context.Context, *setup) error) (string, error) {
	s.t.Helper()
	var out bytes.Buffer
	x := &setup{
		getenv: s.getenv, in: strings.NewReader(answers), out: &out, exe: s.exe,
		checkExe: func(string) error { return nil }, // /tmp is refused; see TestCheckExe
		tryHook: func(context.Context) error {
			if _, raw := runHookCmd(s.t, s.getenv, "pre-tool-use", preToolUse("Read", map[string]any{"file_path": "/nonexistent"})); raw != "" {
				return errors.New(raw)
			}
			return nil
		},
		systemctl: func(_ context.Context, args ...string) error {
			s.calls = append(s.calls, args[0])
			switch {
			case args[0] == "restart" && !s.noDaemon:
				if s.stop != nil {
					s.stop, _ = restartDaemon(s.t, s.getenv)
				} else {
					s.stop, _, _ = startDaemon(s.t, s.getenv)
				}
			case args[0] == "disable" && s.stop != nil:
				return s.stop()
			}
			return nil
		},
	}
	if err := x.prepare(); err != nil {
		s.t.Fatal(err)
	}
	err := f(s.t.Context(), x)
	if strings.Contains(out.String(), "fake-secret") {
		s.t.Errorf("a value of the user is shown:\n%s", out.String())
	}
	return out.String(), err
}

func doInstall(ctx context.Context, s *setup) error   { return s.install(ctx, false) }
func doUninstall(ctx context.Context, s *setup) error { return s.uninstall(ctx) }

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestInstallUninstall(t *testing.T) {
	t.Parallel()
	s := newTestSetup(t)
	writeFile(t, s.settings(), mySettings)
	out, err := s.run("yes\nyes\n", doInstall)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{"ExecStart=" + s.exe + " daemon", "~/.config/systemd/user/leurre-watch.service", `"onFailure": "block"`, "~/.claude/settings.json", "Installed."} {
		if !strings.Contains(out, want) {
			t.Errorf("the output does not say %q:\n%s", want, out)
		}
	}
	if !slices.Equal(s.calls, []string{"daemon-reload", "enable", "restart"}) {
		t.Errorf("systemctl %v", s.calls)
	}
	waitStatus(t, s.getenv, "on in the settings; last call")

	// Again: nothing to write.
	before := read(t, s.settings())
	if err := s.stop(); err != nil {
		t.Fatal(err)
	}
	if out, err = s.run("yes\n", doInstall); err != nil || !strings.Contains(out, "already in place") || !strings.Contains(out, "already in ~/.claude") || read(t, s.settings()) != before {
		t.Errorf("second run: %v\n%s", err, out)
	}

	// Refused: nothing changes, and the daemon goes on.
	if _, err := s.run("no\n", doUninstall); !errors.Is(err, errNotConfirmed) || read(t, s.settings()) != before {
		t.Errorf("refused: %v", err)
	}
	s.calls = nil
	if out, err = s.run("yes\nyes\n", doUninstall); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got := read(t, s.settings()); got != mySettings {
		t.Errorf("settings after the removal:\n%s", got)
	}
	for _, u := range units {
		if _, err := os.Lstat(s.unit(u)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s is still there", u)
		}
	}
	if !slices.Equal(s.calls, []string{"disable", "daemon-reload"}) {
		t.Errorf("systemctl %v", s.calls)
	}
	if out, err = s.run("", doUninstall); err != nil || !strings.Contains(out, "not installed") {
		t.Errorf("nothing left: %v\n%s", err, out)
	}
	// The user agreed to all of it: no alert when Leurre comes back.
	stop, _ := restartDaemon(t, s.getenv)
	waitStatus(t, s.getenv, "hook:     off")
	if err := stop(); err != nil {
		t.Fatal(err)
	}
}

// TestInstallRefused: each write waits for its own yes (rule 4), and the hook
// is never written without a daemon to answer it.
func TestInstallRefused(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		answers  string
		noDaemon bool
		units    bool
		says     string
	}{
		"nothing":        {"", false, false, "daemon"},
		"no to services": {"no\nyes\n", false, false, "not running"},
		"y is not yes":   {"y\ny\n", false, false, "not running"},
		"no to the hook": {"yes\nno\n", false, true, "not checked"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newTestSetup(t)
			s.noDaemon = tt.noDaemon
			writeFile(t, s.settings(), mySettings)
			ctx := t.Context()
			_, err := s.run(tt.answers, func(_ context.Context, x *setup) error { return x.install(ctx, false) })
			if err == nil || !strings.Contains(err.Error(), tt.says) {
				t.Errorf("err = %v", err)
			}
			if got := read(t, s.settings()); got != mySettings {
				t.Errorf("the settings were changed:\n%s", got)
			}
			if _, err := os.Lstat(s.unit("leurre.service")); (err == nil) != tt.units {
				t.Errorf("units: %v", err)
			}
		})
	}
}

func TestInstallStops(t *testing.T) {
	t.Parallel()
	s := newTestSetup(t)
	writeFile(t, s.settings(), mySettings)
	out, err := s.run("", func(ctx context.Context, x *setup) error { return x.install(ctx, true) })
	if err != nil || !strings.Contains(out, "Nothing was changed") || !strings.Contains(out, `"SubagentStop"`) {
		t.Errorf("dry run: %v\n%s", err, out)
	}
	for _, in := range []string{`{"a": `, `{"disableAllHooks": true}`} {
		writeFile(t, s.settings(), in)
		if out, err := s.run("yes\nyes\n", doInstall); err == nil || out != "" {
			t.Errorf("%s: %v\n%s", in, err, out)
		}
	}
	if len(s.calls) != 0 {
		t.Errorf("systemctl %v", s.calls)
	}
	entries, err := os.ReadDir(s.getenv("HOME"))
	if err != nil || slices.ContainsFunc(entries, func(e os.DirEntry) bool { return e.Name() == ".config" }) {
		t.Errorf("written: %v, %v", entries, err)
	}
}

func TestUnitText(t *testing.T) {
	t.Parallel()
	env := map[string]string{"XDG_DATA_HOME": "/data/u", "CLAUDE_CONFIG_DIR": "relative"}
	getenv := func(k string) string { return env[k] }
	for _, u := range units {
		b, err := unitText(u, "/opt/x/leurre", getenv)
		s := string(b)
		if err != nil || strings.Contains(s, "#") || strings.Contains(s, packagedExe) || strings.Count(s, "ExecStart=/opt/x/leurre ") != 1 ||
			strings.Count(s, "[Service]\nEnvironment=XDG_DATA_HOME=/data/u\n") != 1 || strings.Contains(s, "relative") {
			t.Errorf("%s: %v\n%s", u, err, s)
		}
	}
	env["XDG_DATA_HOME"] = "/data/u\nExecStartPre=/bin/evil"
	if _, err := unitText(units[0], "/opt/x/leurre", getenv); err == nil {
		t.Error("a line was added to the unit")
	}
}

func TestCheckExe(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	bin := filepath.Join(dir, "leurre")
	writeFile(t, bin, "")
	for path, want := range map[string]string{
		bin: "temporary", "/usr/bin/env": "named leurre", dir + "/none/leurre": "no such file", "/": "named leurre",
	} {
		if err := checkExe(path); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", path, err)
		}
	}
}

// TestVerify: a way out removed from the settings closes the path only if no
// other one is left.
func TestVerify(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	getenv := homeEnv(home)
	settings := filepath.Join(home, ".claude", "settings.json")
	writeFile(t, settings, `{"permissions": {"defaultMode": "bypassPermissions"}}`)
	old := filepath.Join(home, "scan.json")
	writeFile(t, old, leurre(t, getenv, "scan", "--format", "json"))
	check := func() string {
		t.Helper()
		var b bytes.Buffer
		if err := verify(t.Context(), getenv, filepath.Join(home, "none"), old, &b); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	if out := check(); !strings.Contains(out, "OPEN ") || !strings.Contains(out, "0 closed") {
		t.Errorf("no change:\n%s", out)
	}
	writeFile(t, settings, `{"permissions": {"defaultMode": "default", "deny": ["Bash"]}}`)
	if out := check(); strings.Contains(out, "OPEN ") || !strings.Contains(out, "0 closed") || !strings.Contains(out, "still possible") {
		t.Errorf("another channel is left:\n%s", out)
	}
	writeFile(t, settings, `{`)
	if out := check(); !strings.Contains(out, "NOT PROVEN") {
		t.Errorf("unreadable file:\n%s", out)
	}
	for name, content := range map[string]string{"text": "hello", "other version": `{"schema_version": 9}`, "no steps": `{"schema_version": 1, "paths": [{"id": "x"}]}`} {
		writeFile(t, old, content)
		if err := verify(t.Context(), getenv, "", old, io.Discard); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	b, _ := json.Marshal(map[string]any{"schema_version": 1, "paths": []any{map[string]any{"id": "\x1b[2J", "steps": []any{map[string]any{"channel": "\x1b[2J"}}}}})
	writeFile(t, old, string(b))
	if out := check(); strings.Contains(out, "\x1b") {
		t.Errorf("a terminal escape is printed: %q", out)
	}
}
