package guard

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EleuchAhmed/leurre/internal/collectors"
	"github.com/EleuchAhmed/leurre/internal/definitions"
	"github.com/EleuchAhmed/leurre/internal/ipc"
	"github.com/EleuchAhmed/leurre/internal/store"
	"github.com/EleuchAhmed/leurre/internal/traps"
)

const (
	entry      = `{"type": "command", "command": "/usr/bin/leurre", "args": ["hook", "claude-code", "EVENT"], "onFailure": "block"}`
	weakenedBy = `"onFailure": "allow"`
)

// hooked is a settings file with Leurre's hook on every event.
func hooked() string {
	var events []string
	for name, arg := range map[string]string{"PreToolUse": "pre-tool-use", "Stop": "stop", "SubagentStop": "subagent-stop"} {
		events = append(events, `"`+name+`": [{"matcher": "*", "hooks": [`+strings.ReplaceAll(entry, "EVENT", arg)+`]}]`)
	}
	slices.Sort(events)
	return `{"hooks": {` + strings.Join(events, ", ") + `}}`
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, []byte(content), 0o600)); err != nil {
		t.Fatal(err)
	}
}

type machine struct {
	t      *testing.T
	home   string
	states States
	ids    []string

	mu     sync.Mutex
	events []store.Event
}

func newMachine(t *testing.T) *machine {
	t.Helper()
	return &machine{t: t, home: t.TempDir(), states: &Memory{}, ids: []string{"t-1"}}
}

func (m *machine) settings() string { return filepath.Join(m.home, ".claude", "settings.json") }

func (m *machine) guard() *Guard {
	m.t.Helper()
	defs, err := definitions.Load()
	if err != nil {
		m.t.Fatal(err)
	}
	i := slices.IndexFunc(defs, func(d definitions.Definition) bool { return d.ID == "claude-code" })
	unit := filepath.Join(m.home, "units", "leurre.service")
	return New(Config{
		Def: defs[i], Projects: (&collectors.Finder{Defs: defs}).Projects,
		Env: func(context.Context) (collectors.Env, error) {
			return collectors.Env{Home: m.home, OS: "linux", Getenv: func(string) string { return "" }, SystemRoot: filepath.Join(m.home, "root"), Walker: traps.Exclusion{}}, nil
		},
		Files: []string{unit}, Dirs: []string{unit + ".d"},
		TrapIDs: m.ids, States: m.states, Logger: slog.New(slog.DiscardHandler),
		Report: func(e store.Event) {
			m.mu.Lock()
			defer m.mu.Unlock()
			m.events = append(m.events, e)
		},
	})
}

// kinds returns the alerts since the last call.
func (m *machine) kinds() []store.Kind {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []store.Kind{}
	for _, e := range m.events {
		out = append(out, e.Kind)
	}
	m.events = nil
	return out
}

func (m *machine) want(g *Guard, state ipc.HookState, kinds ...store.Kind) {
	m.t.Helper()
	g.check(m.t.Context())
	if got := m.kinds(); !slices.Equal(got, kinds) {
		m.t.Errorf("alerts %v, want %v", got, kinds)
	}
	if got := g.Status().Hooks; got != state {
		m.t.Errorf("hooks %q, want %q", got, state)
	}
}

// TestHookLost: each way to stop Leurre's hook raises one alert, not one per
// check, and putting it back is noticed (L1, L12).
func TestHookLost(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(m *machine){
		"entry removed": func(m *machine) { write(t, m.settings(), `{"hooks": {}}`) },
		"file deleted":  func(m *machine) { _ = os.Remove(m.settings()) },
		"broken file":   func(m *machine) { write(t, m.settings(), `{"hooks": `) },
		"weakened entry": func(m *machine) {
			write(t, m.settings(), strings.Replace(hooked(), `"onFailure": "block"`, weakenedBy, 1))
		},
		"narrower matcher": func(m *machine) { write(t, m.settings(), strings.Replace(hooked(), `"*"`, `"Read"`, 1)) },
		"hooks disabled": func(m *machine) {
			write(t, m.settings(), strings.Replace(hooked(), `{`, `{"disableAllHooks": true, `, 1))
		},
		"overridden by managed settings": func(m *machine) {
			write(t, filepath.Join(m.home, "root/etc/claude-code/managed-settings.d/10-it.json"), `{"allowManagedHooksOnly": true}`)
		},
		"managed settings disable hooks": func(m *machine) {
			write(t, filepath.Join(m.home, "root/etc/claude-code/managed-settings.json"), `{"disableAllHooks": true}`)
		},
		"replaced by a FIFO or link to a device": func(m *machine) {
			_ = os.Remove(m.settings())
			_ = os.Symlink("/dev/zero", m.settings())
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			m := newMachine(t)
			m.t = t
			write(t, m.settings(), hooked())
			g := m.guard()
			m.want(g, ipc.HooksOn)
			change(m)
			m.want(g, ipc.HooksLost, store.KindHooksLost)
			m.want(g, ipc.HooksLost)
			// A restart does not make it normal, nor repeat it.
			m.want(m.guard(), ipc.HooksLost)

			_ = os.RemoveAll(filepath.Join(m.home, "root"))
			_ = os.Remove(m.settings())
			write(t, m.settings(), hooked())
			m.want(g, ipc.HooksOn, store.KindHooksRestored)
		})
	}
}

// TestHookStates: no alert for what the user never installed, or adds.
func TestHookStates(t *testing.T) {
	t.Parallel()
	m := newMachine(t)
	g := m.guard()
	m.want(g, ipc.HooksOff)
	write(t, m.settings(), `{"hooks": {"Stop": [{"hooks": [`+strings.ReplaceAll(entry, "EVENT", "stop")+`]}]}}`)
	m.want(g, ipc.HooksPartial)
	_ = os.Remove(m.settings())
	managed := filepath.Join(m.home, "root/etc/claude-code/managed-settings.d/50-leurre.json")
	write(t, managed, hooked()) // the user's entry is gone, managed ones are there
	m.want(g, ipc.HooksLost, store.KindHooksLost)

	m = newMachine(t)
	write(t, filepath.Join(m.home, "root/etc/claude-code/managed-settings.d/50-leurre.json"), hooked())
	m.want(m.guard(), ipc.HooksOn)
	// Another setting changes: not Leurre's business.
	write(t, m.settings(), `{"model": "x", "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "say done"}]}]}}`)
	m.want(m.guard(), ipc.HooksOn)

	m = newMachine(t)
	write(t, m.settings(), strings.Replace(hooked(), `"matcher": "*"`, `"matcher": "Bash"`, 1))
	m.want(m.guard(), ipc.HooksPartial)
}

// TestChangedWhileStopped: a change made while the daemon was down is seen at
// the next start.
func TestChangedWhileStopped(t *testing.T) {
	t.Parallel()
	m := newMachine(t)
	unit := filepath.Join(m.home, "units", "leurre.service")
	write(t, m.settings(), hooked())
	write(t, unit, "[Service]")
	m.want(m.guard(), ipc.HooksOn)
	m.want(m.guard(), ipc.HooksOn)

	write(t, m.settings(), `{}`)
	write(t, unit, "[Service]\nExecStart=/bin/true")
	write(t, unit+".d/override.conf", "[Service]")
	m.ids = []string{"t-2"}
	m.want(m.guard(), ipc.HooksLost, store.KindHooksLost, store.KindConfigChanged, store.KindConfigChanged, store.KindTrapsRenewed)
	m.want(m.guard(), ipc.HooksLost)
}

// TestProjectDisablesHooks: reported once per file, with its name (L19).
func TestProjectDisablesHooks(t *testing.T) {
	t.Parallel()
	m := newMachine(t)
	write(t, m.settings(), hooked())
	project := filepath.Join(m.home, "code", "cloned")
	write(t, filepath.Join(m.home, ".claude.json"), `{"projects": {"`+project+`": {}}}`)
	g := m.guard()
	m.want(g, ipc.HooksOn)
	for i, name := range []string{"settings.json", "settings.local.json"} {
		write(t, filepath.Join(project, ".claude", name), `{"disableAllHooks": true}`)
		g.check(t.Context())
		m.mu.Lock()
		if len(m.events) != 1 || m.events[0].Kind != store.KindHooksDisabled || !strings.HasSuffix(m.events[0].Details.File, "code/cloned/.claude/"+name) {
			t.Errorf("events %+v", m.events)
		}
		m.events = nil
		m.mu.Unlock()
		if n := g.Status().DisabledIn; n != i+1 {
			t.Errorf("disabled in %d files", n)
		}
		m.want(g, ipc.HooksOn)
	}
}

// TestGap: a stop that was not clean is reported at the next start.
func TestGap(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		last *lastSeen
		want []store.Kind
	}{
		{"first start", nil, []store.Kind{}},
		{"quick restart", &lastSeen{At: time.Now(), Clean: true}, []store.Kind{}},
		{"killed", &lastSeen{At: time.Now()}, []store.Kind{store.KindNotRunning}},
		{"stopped for long", &lastSeen{At: time.Now().Add(-time.Hour), Clean: true}, []store.Kind{store.KindNotRunning}},
	} {
		m := newMachine(t)
		if tt.last != nil {
			b, _ := json.Marshal(tt.last)
			_ = m.states.SaveState(t.Context(), seenName, b)
		}
		m.guard().gap(t.Context())
		if got := m.kinds(); !slices.Equal(got, tt.want) {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
}

// TestNewWatch: sync says when a directory was not watched before, so that
// Run looks again at what changed in between.
func TestNewWatch(t *testing.T) {
	t.Parallel()
	w, err := newWatcher()
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()
	a, b := t.TempDir(), filepath.Join(t.TempDir(), "b")
	for i, want := range []bool{true, false} {
		if got := w.sync([]string{a, b}); got != want {
			t.Errorf("sync %d: %v", i, got)
		}
	}
	for range 2 { // created, then deleted and created again
		if err := errors.Join(os.RemoveAll(b), os.Mkdir(b, 0o700)); err != nil {
			t.Fatal(err)
		}
		if !w.sync([]string{a, b}) {
			t.Error("a new directory was not noticed")
		}
	}
}

// TestRunImmediate: the alert comes from the file change, long before the
// periodic check, and the end is recorded as normal.
func TestRunImmediate(t *testing.T) {
	t.Parallel()
	m := newMachine(t)
	write(t, m.settings(), hooked())
	g := m.guard()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); g.Run(ctx) }()
	wait := func(what string, ok func() bool) {
		t.Helper()
		for start := time.Now(); !ok(); time.Sleep(20 * time.Millisecond) {
			if time.Since(start) > 15*time.Second {
				t.Fatal("too late: " + what)
			}
		}
	}
	wait("first check", func() bool { return g.Status().Hooks == ipc.HooksOn })
	time.Sleep(quiet + 200*time.Millisecond) // no change pending
	// As editors do: a temporary file renamed over the old one.
	write(t, m.settings()+".tmp", `{}`)
	if err := os.Rename(m.settings()+".tmp", m.settings()); err != nil {
		t.Fatal(err)
	}
	wait("alert", func() bool { return slices.Contains(m.kinds(), store.KindHooksLost) })
	cancel()
	<-done
	var last lastSeen
	if !g.load(t.Context(), seenName, &last) || !last.Clean {
		t.Errorf("the end was not recorded: %+v", last)
	}
}
