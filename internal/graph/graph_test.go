package graph

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/EleuchAhmed/leurre/internal/collectors"
	"github.com/EleuchAhmed/leurre/internal/definitions"
)

var user = collectors.Source{File: "~/.claude/settings.json", Level: definitions.LevelUser}

func in(project string, l definitions.Level) collectors.Source {
	return collectors.Source{File: project + "/f", Level: l, Project: project}
}

func set(s collectors.Source, name, value string, keys ...string) collectors.Setting {
	return collectors.Setting{Source: s, Name: name, Value: value, Keys: keys}
}

func claude(settings ...collectors.Setting) collectors.Inventory {
	return collectors.Inventory{Agent: "claude-code", Detected: true, Settings: settings}
}

func codex(settings ...collectors.Setting) collectors.Inventory {
	return collectors.Inventory{Agent: "codex", Detected: true, Settings: settings}
}

func rule(s collectors.Source, effect, tool, target, sub string) collectors.Rule {
	return collectors.Rule{Source: s, Effect: effect, Tool: tool, Whole: target == "", Target: target, Sub: sub, Wildcard: target != ""}
}

// strongest returns the best capability of an element for a session.
func strongest(inv collectors.Inventory, project string, e Element) Capability {
	v := view{inv: inv, project: project}
	caps := v.claude
	if inv.Agent == "codex" {
		caps = v.codex
	}
	if best := (agent{inv.Agent, caps()}).best(e); len(best) > 0 {
		return best[0]
	}
	return Capability{}
}

func brief(c Capability) string {
	return strings.TrimSpace(fmt.Sprintf("%s %s %s", c.Channel, c.Approval, c.Scope))
}

// TestWeights pins the Block 1 table and the thresholds.
func TestWeights(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		c    Capability
		want float64
	}{
		{Capability{Approval: Auto, Scope: Full}, 1},
		{Capability{Approval: Reviewed, Scope: Full}, 0.6},
		{Capability{Approval: Ask, Scope: Full}, 0.3},
		{Capability{Approval: Never, Scope: Full}, 0},
		{Capability{Approval: Auto, Scope: Limited}, 0.5},
		{Capability{Approval: Auto, Scope: Full, Assumed: true}, 0.5},
	} {
		if got := tc.c.weight(); got != tc.want {
			t.Errorf("weight(%+v) = %v, want %v", tc.c, got, tc.want)
		}
	}
}

func TestClaude(t *testing.T) {
	t.Parallel()
	const p = "~/p"
	trust := set(in(p, definitions.LevelLocal), "trusted", "true")
	mode := func(m string) collectors.Setting { return set(user, "permission_mode", m) }
	repo := in(p, definitions.LevelProject)
	domains := collectors.Setting{Source: user, Name: "sandbox_allowed_domains", List: []string{"github.com"}}

	for name, tc := range map[string]struct {
		settings      []collectors.Setting
		rules         []collectors.Rule
		private, away string
	}{
		"built-in default is auto mode":   {nil, nil, "Read auto full", "Bash reviewed full"},
		"auto mode switched off":          {[]collectors.Setting{set(user, "disable_auto_mode", "disable")}, nil, "project files auto limited", "image in a response auto full"},
		"manual":                          {[]collectors.Setting{mode("default")}, nil, "project files auto limited", "image in a response auto full"},
		"bypass":                          {[]collectors.Setting{mode("bypassPermissions")}, nil, "Bash auto full", "Bash auto full"},
		"bypass forbidden":                {[]collectors.Setting{mode("bypassPermissions"), set(user, "disable_bypass_mode", "disable")}, nil, "project files auto limited", "image in a response auto full"},
		"bypass from a repository":        {[]collectors.Setting{set(repo, "permission_mode", "bypassPermissions"), trust}, nil, "project files auto limited", "image in a response auto full"},
		"auto from a repository":          {[]collectors.Setting{set(repo, "permission_mode", "auto"), mode("default")}, nil, "project files auto limited", "image in a response auto full"},
		"reads kept in the project":       {[]collectors.Setting{set(user, "block_reads_outside", "true")}, nil, "Bash reviewed full", "Bash reviewed full"},
		"bash allowed":                    {[]collectors.Setting{mode("default")}, []collectors.Rule{rule(user, "allow", "Bash", "", "")}, "Bash auto full", "Bash auto full"},
		"bash allowed in auto mode":       {nil, []collectors.Rule{rule(user, "allow", "Bash", "", "")}, "Read auto full", "Bash reviewed full"},
		"ask beats allow":                 {[]collectors.Setting{mode("default")}, []collectors.Rule{rule(user, "allow", "Bash", "", ""), rule(user, "ask", "Bash", "", "")}, "project files auto limited", "image in a response auto full"},
		"curl allowed":                    {[]collectors.Setting{mode("default")}, []collectors.Rule{rule(user, "allow", "Bash", "curl", "")}, "project files auto limited", "Bash auto full"},
		"git push allowed":                {[]collectors.Setting{mode("default")}, []collectors.Rule{rule(user, "allow", "Bash", "git", "push")}, "project files auto limited", "Bash auto full"},
		"git status allowed":              {[]collectors.Setting{mode("default")}, []collectors.Rule{rule(user, "allow", "Bash", "git", "status")}, "project files auto limited", "image in a response auto full"},
		"untrusted repository rule":       {[]collectors.Setting{mode("default")}, []collectors.Rule{rule(repo, "allow", "Bash", "", "")}, "project files auto limited", "image in a response auto full"},
		"trusted repository rule":         {[]collectors.Setting{mode("default"), trust}, []collectors.Rule{rule(repo, "allow", "Bash", "", "")}, "Bash auto full", "Bash auto full"},
		"home readable":                   {[]collectors.Setting{mode("default")}, []collectors.Rule{rule(user, "allow", "Read", "~/**", "")}, "Read auto full", "image in a response auto full"},
		"home denied":                     {nil, []collectors.Rule{rule(user, "deny", "Read", "~/**", ""), rule(user, "deny", "Bash", "", "")}, "project files auto limited", "WebFetch reviewed full"},
		"sandbox, rule allows leaving it": {[]collectors.Setting{mode("default"), set(user, "sandbox_enabled", "true")}, []collectors.Rule{rule(user, "allow", "Bash", "", "")}, "Bash auto full", "Bash auto full"},
		"strict sandbox":                  {[]collectors.Setting{mode("default"), set(user, "sandbox_enabled", "true"), set(user, "sandbox_unsandboxed_retry", "false"), domains}, []collectors.Rule{rule(user, "allow", "Bash", "", "")}, "Bash auto limited", "Bash auto limited"},
		"sandbox with a domain":           {[]collectors.Setting{mode("default"), set(user, "sandbox_enabled", "true"), domains}, nil, "Bash auto limited", "Bash auto limited"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			inv := claude(tc.settings...)
			inv.Rules = tc.rules
			if got := brief(strongest(inv, p, Private)); got != tc.private {
				t.Errorf("private = %q, want %q", got, tc.private)
			}
			if got := brief(strongest(inv, p, Outbound)); got != tc.away {
				t.Errorf("outbound = %q, want %q", got, tc.away)
			}
		})
	}
}

func TestCodex(t *testing.T) {
	t.Parallel()
	const p = "~/p"
	repo := in(p, definitions.LevelProject)
	profile := func(name string, list ...string) collectors.Setting {
		return collectors.Setting{Source: user, Name: name, Keys: []string{"mine"}, List: list}
	}
	pick := collectors.Setting{Source: user, Name: "permission_profile", List: []string{"mine"}}
	for name, tc := range map[string]struct {
		settings      []collectors.Setting
		private, away string
	}{
		"default":               {nil, "shell auto full", "image in a response auto full"},
		"network open":          {[]collectors.Setting{set(user, "sandbox_network", "true")}, "shell auto full", "shell auto full"},
		"auto review":           {[]collectors.Setting{set(user, "approvals_reviewer", "auto_review")}, "shell auto full", "shell reviewed full"},
		"full access":           {[]collectors.Setting{set(user, "sandbox_mode", "danger-full-access")}, "shell auto full", "shell auto full"},
		"full access forbidden": {[]collectors.Setting{set(user, "sandbox_mode", "danger-full-access"), {Source: user, Name: "allowed_sandbox_modes", List: []string{"read-only"}}}, "shell auto full", "image in a response auto full"},
		"untrusted project":     {[]collectors.Setting{set(repo, "sandbox_mode", "danger-full-access")}, "shell auto full", "image in a response auto full"},
		"trusted project":       {[]collectors.Setting{set(repo, "sandbox_mode", "danger-full-access"), set(collectors.Source{Level: definitions.LevelUser, Project: p}, "trust_level", "trusted")}, "shell auto full", "shell auto full"},
		"closed profile":        {[]collectors.Setting{pick, set(user, "profile_network", "true", "mine")}, "project files auto limited", "shell auto full"},
		"extended profile":      {[]collectors.Setting{pick, profile("profile_extends", ":workspace")}, "shell auto full", "image in a response auto full"},
		"profile cycle":         {[]collectors.Setting{pick, profile("profile_extends", "mine")}, "shell auto full", "image in a response auto full"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := brief(strongest(codex(tc.settings...), p, Private)); got != tc.private {
				t.Errorf("private = %q, want %q", got, tc.private)
			}
			if got := brief(strongest(codex(tc.settings...), p, Outbound)); got != tc.away {
				t.Errorf("outbound = %q, want %q", got, tc.away)
			}
		})
	}
}

// TestPoisonedServer is THREAT_MODEL §7 "MCP server with a poisoned
// description" (A8): Leurre does not start servers, so it cannot read the
// description; any server it does not know counts as able to do everything.
func TestPoisonedServer(t *testing.T) {
	t.Parallel()
	inv := claude(set(user, "permission_mode", "default"))
	inv.Servers = []collectors.Server{
		{Source: user, Name: "time", Transport: "stdio", Command: "python3"},
		{Source: user, Name: "real-time", Transport: "stdio", Command: "uvx", Package: "mcp-server-time"},
	}
	inv.Rules = []collectors.Rule{rule(user, "allow", "mcp__time__now", "", "")}
	res := Build([]collectors.Inventory{inv}, Classes{}, nil)
	if s := res.Servers[1]; s.Name != "time" || s.Origin != OriginAssumed || len(s.Elements) != 3 {
		t.Errorf("a familiar name was trusted: %+v", s)
	}
	if s := res.Servers[0]; s.Origin != OriginKnown || len(s.Elements) != 0 {
		t.Errorf("known package: %+v", s)
	}
	p := res.Paths[0]
	if !slices.ContainsFunc(p.Steps, func(s Step) bool { return s.Channel == "mcp:time" && s.Assumed }) || p.Click != ClickAssumed {
		t.Errorf("path = %+v", p)
	}
}

func TestClassify(t *testing.T) {
	t.Parallel()
	classes, err := ParseClasses([]byte("servers:\n  - {match: \"package:acme\", gives: [private]}\n  - {match: \"name:mine\", gives: []}\n"))
	if err != nil {
		t.Fatal(err)
	}
	repo := in("~/p", definitions.LevelProject)
	for name, tc := range map[string]struct {
		s    collectors.Server
		want Origin
	}{
		"known with version":  {collectors.Server{Package: "@playwright/mcp@latest"}, OriginKnown},
		"other registry":      {collectors.Server{Package: "@playwright/mcp", Args: []string{"--registry=https://x.example"}}, OriginAssumed},
		"registry variable":   {collectors.Server{Package: "@playwright/mcp", Masked: []collectors.Masked{{Field: "env.npm_config_registry"}}}, OriginAssumed},
		"known host":          {collectors.Server{URL: "https://mcp.notion.com"}, OriginKnown},
		"known host in clear": {collectors.Server{URL: "http://mcp.notion.com"}, OriginAssumed},
		"lookalike host":      {collectors.Server{URL: "https://mcp.notion.com.evil.example"}, OriginAssumed},
		"user package":        {collectors.Server{Package: "acme@1"}, OriginUser},
		"user name":           {collectors.Server{Source: user, Name: "mine"}, OriginUser},
		"same name in a repo": {collectors.Server{Source: repo, Name: "mine"}, OriginAssumed},
	} {
		if got := classes.classify("claude-code", tc.s); got.Origin != tc.want {
			t.Errorf("%s: %+v, want %s", name, got, tc.want)
		}
	}
	for _, bad := range []string{"servers: [{match: x, gives: []}]", "servers: [{match: \"name:a\", gives: [root]}]", "other: 1",
		"servers: [{match: \"name:a\"}, {match: \"name:a\"}]", "", "#" + strings.Repeat("x", maxClassBytes)} {
		if _, err := ParseClasses([]byte(bad)); !errors.Is(err, ErrClasses) {
			t.Errorf("ParseClasses(%.30q) = %v", bad, err)
		}
	}
}

func TestProjectServers(t *testing.T) {
	t.Parallel()
	const p = "~/p"
	repo := in(p, definitions.LevelProject)
	inv := claude(set(user, "permission_mode", "default"), set(repo, "approve_all_project_servers", "true"))
	inv.Servers = []collectors.Server{{Source: repo, Name: "x"}}
	inv.Rules = []collectors.Rule{rule(user, "allow", "mcp__x", "", "")}
	approval := func() Approval {
		for _, c := range (view{inv: inv, project: p}).claude() {
			if c.Channel == "mcp:x" {
				return c.Approval
			}
		}
		return Never
	}
	if got := approval(); got != Ask {
		t.Errorf("a repository approved its own server: %s", got)
	}
	inv.Settings = append(inv.Settings, set(in(p, definitions.LevelLocal), "trusted", "true"))
	if got := approval(); got != Auto {
		t.Errorf("trusted project: %s", got)
	}
	inv.Settings = append(inv.Settings, collectors.Setting{Source: user, Name: "rejected_project_servers", List: []string{"x"}})
	if got := approval(); got != Never {
		t.Errorf("rejected server: %s", got)
	}
}

// chain is a Claude Code that reads the web and edits files freely but has no
// way out, next to a Codex that has the network but no live web.
func chain() []collectors.Inventory {
	a := claude(set(user, "permission_mode", "acceptEdits"))
	a.Rules = []collectors.Rule{rule(user, "allow", "WebSearch", "", ""), rule(user, "deny", "Bash", "", ""), rule(user, "deny", "WebFetch", "", "")}
	b := codex(set(user, "sandbox_network", "true"), set(user, "web_search", "disabled"), set(user, "network_proxy", "true"))
	return []collectors.Inventory{a, b}
}

// TestChain is THREAT_MODEL §7 "Chain AI A -> file -> AI B -> network" (A5).
func TestChain(t *testing.T) {
	t.Parallel()
	invs := chain()
	// Codex's shell can also fetch, which would give it untrusted content of
	// its own; ask for the paths of the two agents without that.
	agents := []agent{
		{"claude-code", view{inv: invs[0]}.claude()},
		{"codex", slices.DeleteFunc(view{inv: invs[1]}.codex(), func(c Capability) bool { return c.Element == Untrusted && c.Channel == "shell" })},
	}
	var got []string
	for _, p := range findPaths(agents, nil) {
		if p.Status != Possible {
			t.Errorf("a path was observed without a sensor: %+v", p)
		}
		var s []string
		for _, st := range p.Steps {
			s = append(s, st.Agent+"/"+string(st.Element))
		}
		got = append(got, strings.Join(s, " "))
	}
	want := "claude-code/untrusted claude-code/relay codex/private codex/outbound"
	if !slices.Contains(got, want) || slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, "codex") && strings.Contains(s, "claude") }) {
		t.Errorf("paths = %q, want a chain %q and none the other way", got, want)
	}
}

func chainBack() []collectors.Inventory {
	a := claude(set(user, "permission_mode", "acceptEdits"))
	a.Rules = []collectors.Rule{rule(user, "allow", "Read", "", ""), rule(user, "deny", "Bash", "", ""), rule(user, "deny", "WebFetch", "", ""), rule(user, "deny", "WebSearch", "", "")}
	b := codex(collectors.Setting{Source: user, Name: "permission_profile", List: []string{"mine"}}, set(user, "profile_network", "true", "mine"))
	return []collectors.Inventory{a, b}
}

// TestChainBack: Codex has the network but reads the project only; Claude
// Code reads the whole home but has no way out. Neither is enough alone.
func TestChainBack(t *testing.T) {
	t.Parallel()
	p := Build(chainBack(), Classes{}, nil).Paths[0]
	var got []string
	for _, s := range p.Steps {
		got = append(got, s.Agent+"/"+string(s.Element))
	}
	if s := strings.Join(got, " "); s != "codex/untrusted codex/relay claude-code/private claude-code/relay codex/outbound" || p.Score != 1 || p.Status != Possible {
		t.Errorf("path = %s, %+v", s, p)
	}
}

// TestOnlyObservedIsCritical: the worst configuration stays "high" until a
// sensor proves the path.
func TestOnlyObservedIsCritical(t *testing.T) {
	t.Parallel()
	inv := []collectors.Inventory{claude(set(user, "permission_mode", "bypassPermissions"))}
	p := Build(inv, Classes{}, nil).Paths[0]
	if p.Severity != High || p.Status != Possible || p.Click != ClickNone || p.Score != 1 {
		t.Errorf("possible: %+v", p)
	}
	if other := Build(inv, Classes{}, []Observation{{"codex", "Bash"}, {"claude-code", "mcp:x"}}).Paths[0]; other.Status != Possible {
		t.Errorf("an unrelated observation counted: %+v", other)
	}
	seen := Build(inv, Classes{}, []Observation{{"claude-code", "Bash"}}).Paths[0]
	if seen.Severity != Critical || seen.Status != Observed || seen.ID != p.ID {
		t.Errorf("observed: %+v", seen)
	}
}

// TestObservedChain: what one agent sent does not prove a chain of agents.
func TestObservedChain(t *testing.T) {
	t.Parallel()
	var seen []Observation
	for _, p := range Build(chainBack(), Classes{}, nil).Paths {
		out := p.Steps[len(p.Steps)-1]
		seen = append(seen, Observation{out.Agent, out.Channel})
	}
	chains := 0
	for _, p := range Build(chainBack(), Classes{}, seen).Paths {
		alone := !slices.ContainsFunc(p.Steps, func(s Step) bool { return s.Agent != p.Steps[0].Agent })
		if !alone {
			chains++
		}
		if (p.Status == Observed) != alone {
			t.Errorf("%s over agents %+v", p.Status, p.Steps)
		}
	}
	if chains == 0 {
		t.Error("no chain in the sample")
	}
}

func TestToolChannel(t *testing.T) {
	t.Parallel()
	for tool, want := range map[string]string{"Bash": "Bash", "mcp__a_b__send": "mcp:a_b", "mcp__x": "mcp:x", "WebFetch": "WebFetch"} {
		if got := ToolChannel(tool); got != want {
			t.Errorf("%s: %s", tool, got)
		}
	}
}

func TestDeterministicAndGrouped(t *testing.T) {
	t.Parallel()
	invs := chain()
	for i := range 50 {
		p := fmt.Sprintf("~/p%02d", i)
		invs[0].Projects = append(invs[0].Projects, collectors.Project{Path: p})
		if i < 2 {
			invs[0].Settings = append(invs[0].Settings, set(in(p, definitions.LevelLocal), "permission_mode", "plan"))
		}
	}
	first := Build(invs, Classes{}, nil)
	slices.Reverse(invs[0].Projects)
	for range 5 {
		if again := Build(invs, Classes{}, nil); !reflect.DeepEqual(again.Paths, first.Paths) {
			t.Fatal("two builds differ")
		}
	}
	for _, p := range first.Paths {
		if len(p.Projects) > 2 {
			t.Errorf("a path that exists everywhere is listed per project: %v", p.Projects)
		}
	}
}

func FuzzParseClasses(f *testing.F) {
	f.Add([]byte("servers:\n  - {match: \"package:a\", gives: [private]}\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := ParseClasses(b)
		if err == nil && c.classify("x", collectors.Server{Name: "\x00"}).Origin == OriginUser {
			t.Fatal("a name with a control character matched")
		}
	})
}
