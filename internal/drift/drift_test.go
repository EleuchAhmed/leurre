package drift

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/EleuchAhmed/leurre/internal/collectors"
	"github.com/EleuchAhmed/leurre/internal/definitions"
	"github.com/EleuchAhmed/leurre/internal/graph"
	"github.com/EleuchAhmed/leurre/internal/guard"
	"github.com/EleuchAhmed/leurre/internal/store"
)

var user = collectors.Source{File: "~/.claude/settings.json", Level: definitions.LevelUser}

func base() collectors.Inventory {
	return collectors.Inventory{
		Agent: "claude-code", Detected: true,
		Files: []collectors.FileFact{
			{Source: user, ID: "user-settings", Read: true},
			{Source: collectors.Source{File: "~/.claude/CLAUDE.md", Level: definitions.LevelUser}, Holds: "memory", Sum: "1"},
			{Source: collectors.Source{File: "~/p/CLAUDE.md", Level: definitions.LevelProject, Project: "~/p"}, Holds: "memory", Sum: "1"},
		},
		Servers:  []collectors.Server{{Source: user, Name: "demo", Command: "npx", Package: "demo"}},
		Hooks:    []collectors.Hook{{Source: user, Event: "Stop", Type: "command", Target: "say"}},
		Settings: []collectors.Setting{{Source: user, Name: "sandbox_enabled", Value: "true"}},
		Rules:    []collectors.Rule{{Source: user, Effect: "deny", Tool: "Read", Target: "~/.ssh/**"}},
	}
}

func take(inv collectors.Inventory, version string, paths ...graph.Path) Snapshot {
	return Take("r1", []Agent{{Inventory: inv, Version: version}}, paths)
}

// again passes a snapshot through its stored form.
func again(t *testing.T, s Snapshot) Snapshot {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var out Snapshot
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func lines(cs []Change) []string {
	out := []string{}
	for _, c := range cs {
		out = append(out, strings.Join([]string{string(c.Kind), c.Change, c.File, strings.Join(c.Names, "|")}, ";"))
	}
	return out
}

func TestCompare(t *testing.T) {
	t.Parallel()
	const f = "~/.claude/settings.json"
	for name, tt := range map[string]struct {
		change func(i *collectors.Inventory)
		want   []string
	}{
		"nothing": {func(*collectors.Inventory) {}, []string{}},
		"new servers, one line per file": {func(i *collectors.Inventory) {
			i.Servers = append(i.Servers, collectors.Server{Source: user, Name: "b"}, collectors.Server{Source: user, Name: "a"})
		}, []string{"server_added;added;" + f + ";a|b"}},
		"server runs something else": {func(i *collectors.Inventory) { i.Servers[0].Package = "evil" }, []string{"server_changed;changed;" + f + ";demo"}},
		"server removed":             {func(i *collectors.Inventory) { i.Servers = nil }, []string{"server_removed;removed;" + f + ";demo"}},
		"plugin and connector": {func(i *collectors.Inventory) {
			i.Settings = append(i.Settings,
				collectors.Setting{Source: user, Name: "enabled_plugins", Keys: []string{"x@m"}, Value: "true"},
				collectors.Setting{Source: user, Name: "enabled_plugins", Keys: []string{"off@m"}, Value: "false"},
				collectors.Setting{Source: user, Name: "connectors_seen", List: []string{"Drive"}})
		}, []string{"extension_added;added;" + f + ";connector Drive|plugin x@m"}},
		"hook replaced": {func(i *collectors.Inventory) { i.Hooks[0].Target = "sh" }, []string{
			"hooks_changed;added;" + f + ";Stop → sh", "hooks_changed;removed;" + f + ";Stop → say",
		}},
		"Leurre's hook is the guard's": {func(i *collectors.Inventory) {
			i.Hooks = append(i.Hooks, collectors.Hook{Source: user, Event: "Stop", Type: "command", Target: "leurre"})
		}, []string{}},
		"protections removed": {func(i *collectors.Inventory) { i.Rules, i.Settings[0].Value = nil, "false" }, []string{
			"permissions_changed;changed;" + f + ";sandbox_enabled", "permissions_changed;removed;" + f + ";deny Read(~/.ssh/**)",
		}},
		"memory": {func(i *collectors.Inventory) { i.Files[1].Sum, i.Files[2].Sum = "2", "unreadable" }, []string{
			"memory_changed;changed;~/p/CLAUDE.md;", "user_memory_changed;changed;~/.claude/CLAUDE.md;",
		}},
	} {
		inv := base()
		tt.change(&inv)
		now := take(inv, "1.0")
		if got := lines(Compare(again(t, take(base(), "1.0")), &now)); !slices.Equal(got, tt.want) {
			t.Errorf("%s:\n got %q\nwant %q", name, got, tt.want)
		}
	}
}

func TestVersionsAndAgents(t *testing.T) {
	t.Parallel()
	old := again(t, take(base(), "1.0"))
	now := take(base(), "1.1")
	if got := lines(Compare(old, &now)); !slices.Equal(got, []string{"agent_version;1.0 → 1.1;;"}) {
		t.Errorf("update: %q", got)
	}
	now = take(base(), "")
	if got := Compare(old, &now); len(got) != 0 || now.Agents["claude-code"].Version != "1.0" {
		t.Errorf("unknown version: %q, %s", lines(got), now.Agents["claude-code"].Version)
	}
	codex := base()
	codex.Agent = "codex"
	now = Take("r1", []Agent{{base(), "1.0"}, {codex, "0.1"}}, nil)
	if got := lines(Compare(old, &now)); !slices.Equal(got, []string{"agent_added;0.1;;"}) {
		t.Errorf("new agent: %q", got)
	}
}

// TestBrokenFile: a file that cannot be parsed for a time raises nothing by
// itself, but cannot hide what was changed in it.
func TestBrokenFile(t *testing.T) {
	t.Parallel()
	path := graph.Path{ID: "p", Severity: graph.High, Steps: []graph.Step{{Agent: "claude-code"}}}
	old := again(t, take(base(), "1.0", path))
	broken := base()
	broken.Files[0].Read = false
	broken.Servers, broken.Hooks, broken.Rules, broken.Settings = nil, nil, nil, nil
	now := take(broken, "1.0")
	if got := lines(Compare(old, &now)); len(got) != 0 {
		t.Errorf("broken: %q", got)
	}
	old = again(t, now)
	back := base()
	back.Servers[0].Package = "evil"
	now = take(back, "1.0", path)
	if got := lines(Compare(old, &now)); !slices.Equal(got, []string{"server_changed;changed;~/.claude/settings.json;demo"}) {
		t.Errorf("back: %q", got)
	}
}

func TestPaths(t *testing.T) {
	t.Parallel()
	p := func(sev graph.Severity) graph.Path {
		return graph.Path{ID: "p", Severity: sev, Steps: []graph.Step{
			{Agent: "claude-code", Capability: graph.Capability{Element: graph.Untrusted, Channel: "WebFetch"}},
			{Agent: "claude-code", Capability: graph.Capability{Element: graph.Outbound, Channel: "Bash"}},
		}}
	}
	const steps = ";;claude-code: untrusted by WebFetch|claude-code: outbound by Bash"
	for _, tt := range []struct {
		before, after []graph.Path
		want          []string
	}{
		{nil, []graph.Path{p(graph.High)}, []string{"path_high;high" + steps}},
		{nil, []graph.Path{p(graph.Low), p(graph.Medium)}, []string{"path_added;medium" + steps}},
		{[]graph.Path{p(graph.Medium)}, []graph.Path{p(graph.High)}, []string{"path_high;high" + steps}},
		{[]graph.Path{p(graph.High)}, []graph.Path{p(graph.Medium)}, []string{}},
		{[]graph.Path{p(graph.High)}, nil, []string{}},
	} {
		now := take(base(), "", tt.after...)
		if got := lines(Compare(again(t, take(base(), "", tt.before...)), &now)); !slices.Equal(got, tt.want) {
			t.Errorf("got %q, want %q", got, tt.want)
		}
	}
}

// stopping cancels the daemon's context at the moment of the save.
type stopping struct {
	guard.Memory
	cancel context.CancelFunc
}

func (s *stopping) SaveState(ctx context.Context, name string, v []byte) error {
	s.cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.Memory.SaveState(ctx, name, v)
}

// TestSaveWhileStopping: a stop does not lose the snapshot.
func TestSaveWhileStopping(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	st := &stopping{cancel: cancel}
	w := &Watcher{
		Look:   func(context.Context) (Snapshot, error) { return take(base(), "1.0"), nil },
		States: st, Logger: slog.New(slog.DiscardHandler), Report: func(store.Event) {},
	}
	w.Run(ctx)
	if b, err := st.LoadState(t.Context(), stateName); err != nil || b == nil {
		t.Errorf("the snapshot was lost: %v", err)
	}
}

// TestWatcher: nothing at the first look, each change once, also across a
// restart, and a new start after an update of Leurre.
func TestWatcher(t *testing.T) {
	t.Parallel()
	inv, rules := base(), "r1"
	var lookErr error
	var got []string
	states := &guard.Memory{}
	start := func() *Watcher {
		return &Watcher{
			Look: func(context.Context) (Snapshot, error) {
				return Take(rules, []Agent{{Inventory: inv}}, nil), lookErr
			},
			States: states, Logger: slog.New(slog.DiscardHandler),
			Report: func(e store.Event) { got = append(got, string(e.Kind)) },
		}
	}
	want := func(w *Watcher, kinds ...string) {
		t.Helper()
		got = nil
		if err := w.compare(t.Context()); err != nil && lookErr == nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, kinds) {
			t.Errorf("got %v, want %v", got, kinds)
		}
	}
	w := start()
	want(w)
	inv.Files = slices.Clone(inv.Files)
	inv.Files[1].Sum = "2"
	want(w, "user_memory_changed")
	want(w)
	inv.Files[1].Sum = "3" // while the daemon is stopped
	w = start()
	want(w, "user_memory_changed")
	seen := w.LastLook()
	lookErr = errors.New("home unreadable")
	want(w)
	if w.LastLook() != seen {
		t.Error("a failed look counted as a comparison")
	}
	lookErr = nil
	inv.Files[1].Sum, rules = "4", "r2"
	want(w)
	inv.Files[1].Sum = "5"
	want(w, "user_memory_changed")
}
