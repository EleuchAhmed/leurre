package report

import (
	"bytes"
	"encoding/json"
	"flag"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/EleuchAhmed/leurre/internal/collectors"
	"github.com/EleuchAhmed/leurre/internal/definitions"
	"github.com/EleuchAhmed/leurre/internal/graph"
	"github.com/EleuchAhmed/leurre/internal/store"
	"github.com/EleuchAhmed/leurre/internal/traps"
)

var update = flag.Bool("update", false, "rewrite the golden files")

var formats = map[string]func(io.Writer, Scan) error{"text": Text, "json": JSON, "md": Markdown, "sarif": SARIF}

// Seeds: secrets no format may show, and names the shared one may not.
var (
	secrets = []string{
		"ghp_R8kfQ2mZt7LxW4vN9cJp3HsA6dYbE1uK0gTo", // leurre:fake-secret
		"sk_live_51HqT9xKbR2mVw8ZpL3nYc7Ad",        // leurre:fake-secret
		"hunter2hunter2",                           // leurre:fake-secret
	}
	identities = []string{"zzalice", "zzclient", "zzcorp", "zzdb", "zztool"}
)

// sampleScan runs the real collectors and graph on a home full of seeds.
func sampleScan(t *testing.T) Scan {
	t.Helper()
	home := filepath.Join(t.TempDir(), "zzalice")
	for name, content := range map[string]string{
		".claude.json": `{"mcpServers": {
			"zzdb": {"command": "npx", "args": ["-y", "@zzcorp/db", "--token", "` + secrets[0] + `"], "env": {"DB_PASSWORD": "` + secrets[2] + `"}},
			"zzfiles": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "~/zzclient/private"]},
			"zzweb": {"type": "http", "url": "https://mcp.zzcorp.example/sse", "headers": {"Authorization": "Bearer ` + secrets[1] + `"}}},
			"projects": {"HOME/work/zzclient": {"hasTrustDialogAccepted": true}}}`,
		".claude/settings.json": `{"env": {"TOKEN": "` + secrets[0] + `"}, "permissions": {"defaultMode": "default",
			"additionalDirectories": ["~/zzclient/docs"],
			"allow": ["WebFetch(domain:wiki.zzcorp.example)", "Bash(curl:*)", "mcp__zzdb"]}}`,
		"work/zzclient/.claude/settings.json": `{"disableAllHooks": true, "permissions": {"allow": ["Bash"]},
			"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "./zztool --key ` + secrets[1] + `"}]}]}}`,
		"work/zzclient/.mcp.json":   `{"mcpServers": {"zztool": {"command": "./zztool", "env": {"K": "` + secrets[2] + `"}}}}`,
		"work/other/.mcp.json":      `{broken ` + secrets[0],
		".codex/config.toml":        "sandbox_mode = \"danger-full-access\"\napproval_policy = \"never\"\n",
		".codex/zzcorp.config.toml": "broken = = " + secrets[1],
	} {
		p := filepath.Join(home, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(strings.ReplaceAll(content, "HOME", home)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	defs, err := definitions.Load()
	if err != nil {
		t.Fatal(err)
	}
	env := collectors.Env{Home: home, OS: "linux", Getenv: func(string) string { return "" }, SystemRoot: filepath.Join(home, "none"), Walker: traps.Exclusion{}}
	found, err := collectors.Discover(t.Context(), env, defs)
	if err != nil {
		t.Fatal(err)
	}
	s := Scan{
		Version: "test", Time: time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC), Names: map[string]string{},
		Truncated: true, Limits: []string{"A limit of this scan."}, Degraded: []string{"A protection is off."},
	}
	for _, d := range defs {
		inv, err := collectors.Collect(t.Context(), d, env, found.Projects)
		if err != nil {
			t.Fatal(err)
		}
		inv.BlindSpots = []string{"a blind spot"} // the definitions' own texts have their golden files
		s.Names[d.ID] = d.Name
		s.Inventories = append(s.Inventories, inv)
	}
	s.Map = graph.Build(s.Inventories, graph.Classes{}, []graph.Observation{{Agent: "claude-code", Channel: "Bash"}})
	return s
}

func render(t *testing.T, f func(io.Writer, Scan) error, s Scan) string {
	t.Helper()
	var b bytes.Buffer
	if err := f(&b, s); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path) //nolint:gosec // fixed names
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("%s differs from the golden file (run with -update and review the diff):\n%s", name, got)
	}
}

// TestGolden: each format, twice the same.
func TestGolden(t *testing.T) {
	t.Parallel()
	s := sampleScan(t)
	for name, f := range formats {
		got := render(t, f, s)
		if again := render(t, f, s); again != got {
			t.Errorf("%s: two reports of one scan differ", name)
		}
		golden(t, "scan."+name, got)
	}
}

// TestNothingLeaks: no seeded secret in any format, and no name chosen by
// the user or a repository in the one made to be shared.
func TestNothingLeaks(t *testing.T) {
	t.Parallel()
	s := sampleScan(t)
	for name, f := range formats {
		got := render(t, f, s)
		for _, x := range secrets {
			if strings.Contains(got, x) || strings.Contains(got, x[:10]) {
				t.Errorf("a secret is in %s", name)
			}
		}
		if strings.Contains(got, "zzalice") {
			t.Errorf("the user name is in %s", name)
		}
	}
	got := render(t, Markdown, s)
	for _, x := range identities {
		if strings.Contains(got, x) {
			t.Errorf("%q is in the shared report", x)
		}
	}
	// The seeds are really there: the local format names them.
	text := render(t, Text, s)
	for _, x := range identities[1:] {
		if !strings.Contains(text, x) {
			t.Errorf("%q is not in the sample", x)
		}
	}
	for _, p := range s.Map.Paths {
		if strings.Contains(got, p.ID) {
			t.Error("a path ID is in the shared report")
		}
	}
}

// TestHonest is rule 10: every format for people says what was not seen,
// which risks are accepted, what is off, and tells possible from observed.
func TestHonest(t *testing.T) {
	t.Parallel()
	full, empty := sampleScan(t), Scan{}
	for _, name := range []string{"text", "json", "md"} {
		got := strings.ToLower(render(t, formats[name], full))
		for _, want := range []string{"r1", "r2", "r3", "r4", "a protection is off", "a limit of this scan", "a blind spot", "reached a limit", "observed", "possible", "malformed", "not started", "not probabilities"} {
			if !strings.Contains(got, want) {
				t.Errorf("%s does not say %q", name, want)
			}
		}
		if got := render(t, formats[name], empty); !strings.Contains(got, "R1") || strings.Contains(got, "null") {
			t.Errorf("%s of an empty scan:\n%s", name, got)
		}
	}
	// THREAT_MODEL §6 is the source of the accepted risks.
	b, err := os.ReadFile("../../docs/THREAT_MODEL.md")
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(b), "\n- **R"); n != len(acceptedRisks) {
		t.Errorf("%d accepted risks in the threat model, %d in the reports", n, len(acceptedRisks))
	}
}

// hostile is a scan whose names attack the reader of the report.
func hostile() Scan {
	name := "x\x1b[2J\n\u202e](https://evil.example)![a](https://evil.example/p.png)<img src=x>|`"
	steps := []graph.Step{
		{Agent: "claude-code", Capability: graph.Capability{Element: graph.Untrusted, Channel: "mcp:" + name, Approval: graph.Auto, Scope: graph.Full}},
		{Agent: "claude-code", Capability: graph.Capability{Element: graph.Private, Channel: name, Approval: graph.Auto, Scope: graph.Limited, Detail: name}},
		{Agent: "claude-code", Capability: graph.Capability{Element: graph.Outbound, Channel: "mcp:" + name, Approval: graph.Auto, Scope: graph.Full}, Also: []string{name}},
	}
	return Scan{
		Inventories: []collectors.Inventory{{
			Agent: "claude-code", Detected: true, Warnings: []collectors.Warning{{File: name, Field: name, Reason: name}},
			Hooks: []collectors.Hook{{Source: collectors.Source{File: name}, Event: name, Target: name}},
		}},
		Map: graph.Result{
			Paths:   []graph.Path{{ID: "1", Steps: steps, Projects: []string{name}}},
			Servers: []graph.Server{{Agent: "claude-code", Name: name, File: name, Origin: graph.OriginAssumed}},
			Notices: []graph.Notice{{File: name, Text: name}},
		},
	}
}

func TestHostileNames(t *testing.T) {
	t.Parallel()
	for name, f := range formats {
		got := render(t, f, hostile())
		if strings.ContainsAny(got, "\x1b\u202e") {
			t.Errorf("%s: a control character is printed", name)
		}
	}
	var doc Document
	if err := json.Unmarshal([]byte(render(t, JSON, hostile())), &doc); err != nil || doc.Servers[0].Name != hostile().Map.Servers[0].Name {
		t.Errorf("JSON changed a name: %v", err)
	}
	md := strings.NewReplacer(`\]`, "", `\!`, "").Replace(render(t, Markdown, hostile())) // escaped
	for _, bad := range []string{"](", "![", "<img"} {
		if strings.Contains(md, bad) {
			t.Errorf("Markdown holds %q:\n%s", bad, md)
		}
	}
	for l := range strings.Lines(render(t, Text, hostile())) {
		if strings.HasPrefix(l, "\ufffd") || strings.HasPrefix(l, "](") {
			t.Errorf("a name starts a line of its own: %q", l)
		}
	}
	if s := render(t, SARIF, hostile()); strings.Contains(strings.ReplaceAll(s, `\\]`, ""), "](") {
		t.Errorf("SARIF holds a link:\n%s", s)
	}
}

// TestSARIF checks what GitHub code scanning requires.
func TestSARIF(t *testing.T) {
	t.Parallel()
	var log sarifLog
	if err := json.Unmarshal([]byte(render(t, SARIF, sampleScan(t))), &log); err != nil {
		t.Fatal(err)
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 {
		t.Fatalf("version %q, %d runs", log.Version, len(log.Runs))
	}
	run := log.Runs[0]
	var rules []string
	prints := map[string]bool{}
	for _, r := range run.Results {
		if run.Tool.Driver.Rules[r.Index].ID != r.Rule || r.Message.Text == "" || len(r.Locations) != 1 {
			t.Errorf("result %+v", r)
		}
		uri := r.Locations[0].Physical.Artifact.URI
		if uri == "" || strings.HasPrefix(uri, "/") || strings.HasPrefix(uri, "~") {
			t.Errorf("address %q is not relative to the repository", uri)
		}
		if p := r.Fingerprints["leurre/v1"]; p == "" || prints[p] {
			t.Errorf("fingerprint %q is empty or repeated", p)
		} else {
			prints[p] = true
		}
		rules = append(rules, r.Rule)
	}
	for _, r := range run.Tool.Driver.Rules {
		if !slices.Contains(rules, r.ID) {
			t.Errorf("%s (%s) was not found in the sample", r.ID, r.Name)
		}
	}
}

func sampleHistory() History {
	at := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	h := History{Version: "test", Since: at.Add(-24 * time.Hour), More: true, Unreadable: 2, Degraded: []string{"A protection is off."}}
	for i, k := range store.Kinds {
		e := store.Event{ID: int64(i + 1), At: at.Add(time.Duration(i) * time.Minute), Kind: k}
		switch k {
		case store.KindTrapInCall:
			e.Details = store.Details{Agent: "claude-code", Hook: "pre-tool-use", Tool: "Bash", Traps: []string{"t-aaaaaaaaaa"}, Fields: []string{"tool_input.command"}}
		case store.KindTrapRead, store.KindTrapReadByAgent:
			e.Details = store.Details{Traps: []string{"t-bbbbbbbbbb"}, Reader: &store.Reader{Class: "agent", Agent: "codex", Partial: true, Chain: []store.Process{{PID: 7, Name: "cat\x1b[2J\n", Exe: "/usr/bin/cat"}}}}
		case store.KindNotRecorded:
			e.Details = store.Details{Count: 12, Clipped: true}
		}
		h.Events = append(h.Events, e)
	}
	return h
}

func TestHistory(t *testing.T) {
	t.Parallel()
	for name, f := range map[string]func(io.Writer, History) error{"text": HistoryText, "json": HistoryJSON} {
		var b bytes.Buffer
		if err := f(&b, sampleHistory()); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(b.String(), "\x1b") {
			t.Errorf("%s: a program's name reaches the terminal as it is", name)
		}
		golden(t, "history."+name, b.String())
	}
	var b bytes.Buffer
	if err := HistoryText(&b, History{}); err != nil || !strings.Contains(b.String(), "not a proof") || !strings.Contains(b.String(), "R1") {
		t.Errorf("empty history: %v\n%s", err, b.String())
	}
}
