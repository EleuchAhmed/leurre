package fixes

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/EleuchAhmed/leurre/internal/graph"
	"github.com/EleuchAhmed/leurre/internal/intercept"
)

const exe = "/home/u/.local/bin/leurre"

const userSettings = `{
  "env": {"TOKEN": "leurre:fake-secret"},
  "hooks": {
    "PreToolUse": [
      {"matcher": "Bash", "hooks": [{"type": "command", "command": "lint"}]}
    ],
    "Notification": []
  },
  "model": "x"
}
`

// add installs the hook in a settings text.
func add(t testing.TB, in string) string {
	t.Helper()
	out, err := AddHooks([]byte(in), exe)
	if err != nil {
		t.Fatalf("%q: %v", in, err)
	}
	return string(out)
}

func TestAddHooks(t *testing.T) {
	t.Parallel()
	const fresh = `{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "/home/u/.local/bin/leurre",
            "args": [
              "hook",
              "claude-code",
              "pre-tool-use"
            ],
            "timeout": 5,
            "onFailure": "block"
          }
        ]
      }
    ],`
	if got := add(t, ""); !strings.HasPrefix(got, fresh) || !strings.HasSuffix(got, "\n}\n") {
		t.Errorf("new file:\n%s", got)
	}
	for name, in := range map[string]string{
		"empty object": "{}", "one line": `{"a": 1}`, "compact": `{"a":1,"hooks":{"Stop":[]}}`, "tabs": "{\n\t\"a\": 1\n}\n",
		"null hooks": `{"hooks": null, "b": [1]}`, "existing hooks": userSettings, "blank lines": "\n{\n\n    \"a\": {\n    }\n\n}\n\n",
	} {
		got := add(t, in)
		if ok, err := HasHooks([]byte(got), exe); !ok || err != nil {
			t.Errorf("%s: not installed: %v\n%s", name, err, got)
		}
		if again := add(t, got); again != got {
			t.Errorf("%s: a second installation changes the file", name)
		}
		// Everything of the user is still there.
		back, err := RemoveHooks([]byte(got))
		if err != nil {
			t.Fatal(err)
		}
		if name != "null hooks" && !same(t, string(back), strings.ReplaceAll(strings.ReplaceAll(in, `,"hooks":{"Stop":[]}`, ""), `"Stop":[]`, "")) {
			t.Errorf("%s: after removal:\n%s", name, back)
		}
	}
	got := add(t, userSettings)
	for l := range strings.Lines(userSettings) {
		if !strings.Contains(got, strings.TrimRight(l, ",\n")) {
			t.Errorf("the line %q was rewritten:\n%s", l, got)
		}
	}
	// Another version of the entry is replaced, not doubled.
	moved, err := AddHooks([]byte(got), "/usr/bin/leurre")
	if err != nil || strings.Contains(string(moved), exe) || strings.Count(string(moved), "/usr/bin/leurre") != 3 {
		t.Errorf("moved binary: %v\n%s", err, moved)
	}
}

func same(t testing.TB, a, b string) bool {
	t.Helper()
	var x, y any
	if err := errors.Join(json.Unmarshal([]byte(a), &x), json.Unmarshal([]byte(b), &y)); err != nil {
		t.Fatal(err)
	}
	p, _ := json.Marshal(x)
	q, _ := json.Marshal(y)
	return bytes.Equal(p, q)
}

func TestAddHooksRefused(t *testing.T) {
	t.Parallel()
	for name, in := range map[string]string{
		"broken": `{"a": `, "array": `[]`, "comment": "{\n// x\n}", "trailing comma": `{"a": 1,}`, "hooks is a list": `{"hooks": []}`,
		"event is a string": `{"hooks": {"Stop": "x"}}`, "name twice": `{"hooks": {}, "hooks": {}}`, "event twice": `{"hooks": {"Stop": [], "Stop": []}}`,
		"escaped twice": `{"hooks": {}, "\u0068ooks": {}}`,
	} {
		if _, err := AddHooks([]byte(in), exe); !errors.Is(err, ErrSettings) || strings.Contains(err.Error(), in) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := AddHooks([]byte(`{"disableAllHooks": true}`), exe); !errors.Is(err, ErrDisabled) {
		t.Errorf("hooks off: %v", err)
	}
}

// FuzzHooks: whatever the file, adding then removing keeps the user's data,
// and what is written is always valid.
func FuzzHooks(f *testing.F) {
	for _, s := range []string{"", "{}", userSettings, `{"a":1,"hooks":{"Stop":[{"hooks":[]}]}}`, "{\n\n \"hooks\" : { } }", `{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"leurre hook x"},{}]}]}}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		out, err := AddHooks(in, exe)
		if err != nil {
			return
		}
		if ok, err := HasHooks(out, exe); !ok || err != nil {
			t.Fatalf("not installed: %v", err)
		}
		clean, err := RemoveHooks(out)
		if err != nil {
			t.Fatal(err)
		}
		if left, err := intercept.ReadHooks(clean); err != nil || len(left.Entries) != 0 {
			t.Fatalf("left %v, %v", left, err)
		}
		twice, err := AddHooks(clean, exe)
		if err != nil {
			t.Fatal(err)
		}
		if again, err := RemoveHooks(twice); err != nil || !same(t, string(again), string(clean)) {
			t.Fatalf("not stable: %v\n%s\n%s", err, clean, again)
		}
	})
}

// TestPreview: the user's own lines never show (rule 1).
func TestPreview(t *testing.T) {
	t.Parallel()
	ours := []byte(add(t, ""))
	for name, in := range map[string]string{
		"lines":       userSettings,
		"one line":    `{"env": {"TOKEN": "leurre:fake-secret"}}`,
		"last member": "{\n  \"token\": \"leurre:fake-secret\"\n}\n",
	} {
		c := Change{Before: []byte(in), Existed: true, After: []byte(add(t, in))}
		for _, c := range []Change{c, {Before: c.After, After: c.Before, Existed: true}} {
			p := c.Preview(ours)
			if strings.Contains(p, "fake-secret") || strings.Contains(p, "lint") {
				t.Errorf("%s: the preview shows a line of the user:\n%s", name, p)
			}
			if name != "one line" && !strings.Contains(p, exe) || name != "lines" && !strings.Contains(p, "not shown") {
				t.Errorf("%s: preview:\n%s", name, p)
			}
		}
	}
}

func journal(t *testing.T) (*Journal, string) {
	t.Helper()
	dir := t.TempDir()
	j, err := OpenJournal(filepath.Join(dir, "data"))
	if err != nil {
		t.Fatal(err)
	}
	return j, dir
}

func install(b []byte) ([]byte, error) { return AddHooks(b, exe) }

func TestApplyUndo(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		start string // "" is no file
		later func(string) string
		want  string
	}{
		"put back exactly":            {userSettings, nil, userSettings},
		"file made by Leurre":         {"", nil, ""},
		"changed since by the user":   {userSettings, func(s string) string { return strings.Replace(s, `"x"`, `"y"`, 1) }, strings.Replace(userSettings, `"x"`, `"y"`, 1)},
		"made by Leurre, then edited": {"", func(s string) string { return strings.Replace(s, "{", "{\n  \"a\": 1,", 1) }, `{"a": 1}`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			j, dir := journal(t)
			path := filepath.Join(dir, "conf", "settings.json")
			if tt.start != "" {
				if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, []byte(tt.start), 0o640)); err != nil { //nolint:gosec // to check that the mode stays
					t.Fatal(err)
				}
			}
			c, err := Plan(t.Context(), path, install)
			if err != nil || !c.Needed() {
				t.Fatal(c.Needed(), err)
			}
			if err := j.Apply(t.Context(), c); err != nil {
				t.Fatal(err)
			}
			want := os.FileMode(0o600)
			if tt.start != "" {
				want = 0o640
			}
			if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != want {
				t.Errorf("mode %v, %v", fi.Mode(), err)
			}
			if tt.later != nil {
				b, _ := os.ReadFile(path)
				if err := os.WriteFile(path, []byte(tt.later(string(b))), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if j, err = OpenJournal(j.dir); err != nil { // another run
				t.Fatal(err)
			}
			u, err := j.Undo(t.Context(), path, RemoveHooks)
			if err != nil {
				t.Fatal(err)
			}
			if err := j.Undone(t.Context(), u); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(path)
			switch {
			case tt.want == "":
				if !errors.Is(err, os.ErrNotExist) {
					t.Errorf("the file is still there: %s", got)
				}
			case tt.later == nil && string(got) != tt.want, !same(t, string(got), tt.want):
				t.Errorf("got:\n%s", got)
			}
			left, _ := os.ReadDir(filepath.Join(j.dir, "backups"))
			if kept := tt.start != "" && tt.later != nil; len(left) > 0 != kept || len(j.Entries) != 0 {
				t.Errorf("%d backups, entries %v", len(left), j.Entries)
			}
			for _, e := range left {
				if fi, _ := e.Info(); fi.Mode().Perm() != 0o600 {
					t.Errorf("backup mode %v", fi.Mode())
				}
			}
		})
	}
}

// TestUnsafeFiles: nothing but a private regular file is read or replaced,
// and a write by someone else after the preview wins.
func TestUnsafeFiles(t *testing.T) {
	t.Parallel()
	j, dir := journal(t)
	at := func(n string) string { return filepath.Join(dir, n) }
	if err := errors.Join(
		os.WriteFile(at("real"), []byte("{}"), 0o600), os.Symlink(at("real"), at("link")),
		os.Symlink(at("gone"), at("dangling")), unix.Mkfifo(at("fifo"), 0o600), os.Symlink("/dev/zero", at("device")),
		os.WriteFile(at("a"), nil, 0o600), os.Link(at("a"), at("hard")), os.WriteFile(at("big"), make([]byte, maxFile+1), 0o600),
	); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"dangling", "fifo", "device", "hard", "big"} {
		if _, err := Plan(t.Context(), at(n), install); !errors.Is(err, ErrUnsafeFile) {
			t.Errorf("%s: %v", n, err)
		}
	}
	c, err := Plan(t.Context(), at("link"), install)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Apply(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if to, err := os.Readlink(at("link")); err != nil || to != at("real") {
		t.Error("the link was replaced")
	}
	u, err := j.Undo(t.Context(), at("link"), RemoveHooks)
	if err != nil || string(u.After) != "{}" {
		t.Errorf("undo through a link: %q, %v", u.After, err)
	}

	for name, meddle := range map[string]func(string) error{
		"written": func(p string) error { return os.WriteFile(p, []byte(`{"b":1}`), 0o600) },
		"deleted": os.Remove,
	} {
		p := at("x-" + name)
		if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := Plan(t.Context(), p, install)
		if err := errors.Join(err, meddle(p)); err != nil {
			t.Fatal(err)
		}
		if err := j.Apply(t.Context(), c); !errors.Is(err, ErrChanged) {
			t.Errorf("%s: %v", name, err)
		}
	}
	c, err = Plan(t.Context(), at("new"), install)
	if err := errors.Join(err, os.WriteFile(at("new"), []byte("{}"), 0o600)); err != nil {
		t.Fatal(err)
	}
	if err := j.Apply(t.Context(), c); !errors.Is(err, ErrChanged) {
		t.Errorf("created meanwhile: %v", err)
	}
}

// TestCompare: a path is closed only when its agents have none left.
func TestCompare(t *testing.T) {
	t.Parallel()
	p := func(id string, score float64, agents ...string) graph.Path {
		out := graph.Path{ID: id, Score: score}
		for _, a := range agents {
			out.Steps = append(out.Steps, graph.Step{Agent: a})
		}
		return out
	}
	before := []graph.Path{p("1", 1, "a"), p("1", 0.5, "a"), p("2", 1, "b"), p("3", 1, "b", "a"), p("4", 1, "c"), p("5", 1, "d")}
	after := []graph.Path{p("9", 1, "a"), p("4", 0.3, "c"), p("5", 1, "d"), p("8", 1, "e")}
	want := []struct {
		id    string
		state State
		left  int
	}{{"1", Moved, 1}, {"2", Closed, 0}, {"3", Closed, 0}, {"4", Weaker, 0}, {"5", Open, 0}, {"9", New, 0}, {"8", New, 0}}
	got := Compare(before, after)
	if len(got) != len(want) {
		t.Fatalf("%+v", got)
	}
	for i, w := range want {
		if got[i].Path.ID != w.id || got[i].State != w.state || len(got[i].Left) != w.left {
			t.Errorf("%d: %s %s %d, want %+v", i, got[i].Path.ID, got[i].State, len(got[i].Left), w)
		}
	}
}
