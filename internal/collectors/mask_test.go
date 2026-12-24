package collectors

import (
	"slices"
	"strings"
	"testing"

	"github.com/EleuchAhmed/leurre/internal/definitions"
)

func TestArgs(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ prog, in, want, pkg string }{
		{"npx", "-y @example/mcp@1.2.3 /srv /home/u/docs", "-y @example/mcp@1.2.3 /srv ~/docs", "@example/mcp@1.2.3"},
		{"npx", "--package tool-mcp tool hunter2", "--package tool-mcp *** ***", "tool-mcp"},
		{"npx", "--registry-token hunter2 pkg", "--registry-token *** pkg", "pkg"},
		{"uv", "tool run some-mcp", "tool run some-mcp", "some-mcp"},
		{"./npx", "-y @example/mcp", "-y ***", ""},
		{"node", "server.js hunter2 ./x.js", "*** *** ./x.js", ""},
		{"srv", "--password=hunter2 --verbose=true --dir=/tmp", "--password=*** --verbose=true --dir=/tmp", ""},
		{"srv", "--token /looks/like/a/path -phunter2", "--token *** ***", ""},
		{"srv", "--api-key ${API_KEY} $HOME", "--api-key ${API_KEY} $HOME", ""},
		{"srv", "https://u:hunter2@h.example.com/x", "https://h.example.com", ""},
		{"srv", "postgres://u:hun/ter2@h.example.com/x", "***", ""},
		{"srv", "postgres://hunter2@/x?q", "***", ""},
	} {
		got, pkg, _ := args(tc.prog, strings.Fields(tc.in), "/home/u")
		if s := strings.Join(got, " "); s != tc.want || pkg != tc.pkg {
			t.Errorf("args(%s, %s) = %q, %q; want %q, %q", tc.prog, tc.in, s, pkg, tc.want, tc.pkg)
		}
	}
}

func TestParseRule(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]Rule{
		"Bash":                                {Tool: "Bash", Whole: true},
		"Bash(*)":                             {Tool: "Bash", Whole: true},
		"Bash(npm run:*)":                     {Tool: "Bash", Target: "npm", Sub: "run", Wildcard: true},
		"Bash(/usr/bin/git push)":             {Tool: "Bash", Target: "git", Sub: "push"},
		"Bash(git *)":                         {Tool: "Bash", Target: "git", Wildcard: true},
		"Bash(git hunter2 *)":                 {Tool: "Bash", Target: "git", Wildcard: true},
		`Bash("my tool" x)`:                   {Tool: "Bash", Target: masked},
		"Bash(KEY=hunter2 ./run)":             {Tool: "Bash", Target: masked},
		"Bash(KEY='a hunter2 b' ./run)":       {Tool: "Bash", Target: masked},
		"Read(~/.ssh/**)":                     {Tool: "Read", Target: "~/.ssh/**", Wildcard: true},
		"Read(//home/u/.aws/**)":              {Tool: "Read", Target: "~/.aws/**", Wildcard: true},
		"WebFetch(domain:Example.com)":        {Tool: "WebFetch", Target: "example.com"},
		"WebFetch(https://x.example/hunter2)": {Tool: "WebFetch", Target: masked},
		"mcp__github__*":                      {Tool: "mcp__github__*", Whole: true},
		"Agent(hunter2)":                      {Tool: "Agent", Target: masked},
		"Bash(git":                            {Tool: masked},
		"hunter 2":                            {Tool: masked},
		"":                                    {Tool: masked},
	} {
		if got := parseRule(in, "/home/u"); got != want {
			t.Errorf("parseRule(%q) = %+v, want %+v", in, got, want)
		}
	}
}

func TestLooksSecret(t *testing.T) {
	t.Parallel()
	for _, s := range []string{
		"ghp_0123456789abcdefghijABCDEFGHIJ012345", // leurre:fake-secret
		"prefix-AKIAIOSFODNN7EXAMPLE",              // leurre:fake-secret
		"d41d8cd98f00b204e9800998ecf8427e",         // leurre:fake-secret
		"Zk3vQx9LmNp2RtYw8BcD",                     // leurre:fake-secret
		"sk-ant-short",
	} {
		if !looksSecret(s) {
			t.Errorf("looksSecret(%q) = false", s)
		}
	}
	for _, s := range []string{
		"@modelcontextprotocol/server-filesystem", "claude-context7-mcp-server", "task-runner", "desk-tool",
		"leurre", "my_long_internal_project_name", "GITHUB_PERSONAL_ACCESS_TOKEN", "mcp__github__create_pull_request",
	} {
		if looksSecret(s) {
			t.Errorf("looksSecret(%q) = true", s)
		}
	}
}

func fuzzSeeds(f *testing.F) {
	for _, s := range []string{
		`{"mcpServers": {"a": {"command": "npx", "args": ["-y", "p", "@@"], "env": {"K": "@@"}, "url": "https://@@@h/@@?@@"}}}`,
		`{"permissions": {"allow": ["Bash(@@ x)", "Bash(X=@@ y)", "Read(/a/@@)", "@@"], "defaultMode": "@@", "additionalDirectories": ["/@@"]}}`,
		`{"hooks": {"Stop": [{"matcher": "@@", "hooks": [{"type": "@@", "command": "@@"}]}]}, "env": {"A": "@@"}}`,
		`{"projects": {"/p/@@": {"mcpServers": {"@@": {"url": "@@"}}, "enabledMcpjsonServers": ["@@"]}}}`,
		`{"sandbox": {"network": {"allowedDomains": ["@@.example.com"]}}, "enabledMcpjsonServers": "@@", "apiKeyHelper": "@@"}`,
		"approval_policy = \"@@\"\n[mcp_servers.x]\nargs = [\"@@\"]\nbearer_token_env_var = \"@@\"\n",
		"[projects.\"/x/@@\"]\ntrust_level = \"@@\"\n[permissions.a.filesystem.\"@@\"]\n\"@@\" = \"read\"\n",
		"[shell_environment_policy.set]\nA = \"@@\"\n[[hooks.Stop]]\n[[hooks.Stop.hooks]]\ncommand = \"@@\"\n",
	} {
		f.Add([]byte(s))
	}
}

// token looks like a generated credential. "@@" in an input is replaced by
// it, so the fuzzer can put a secret anywhere in a document.
const token = "ghp_Zk3vQx9LmNp2RtYw8BcDfGhJ4k5L6m7N8p9Q" // leurre:fake-secret

// FuzzCollect parses a document as every file of a definition: no panic, no
// secret in the output, bounded output.
func FuzzCollect(f *testing.F) {
	fuzzSeeds(f)
	defs := []definitions.Definition{definition(f, "claude-code"), definition(f, "codex")}
	f.Fuzz(func(t *testing.T, data []byte) {
		data = []byte(strings.ReplaceAll(string(data), "@@", token))
		for _, def := range defs {
			for _, file := range def.Files {
				doc, err := decode(file.Format, data)
				if err != nil {
					continue
				}
				c := &collector{def: def, env: testEnv("/home/u"), home: "/home/u", known: map[string]bool{}}
				x := &extractor{collector: c, path: "/home/u/f", left: maxFacts}
				for _, find := range file.Find {
					x.find(find, doc)
				}
				for i := range c.inv.Servers {
					checkProject(t, &c.inv.Servers[i].Source)
				}
				for i := range c.inv.Rules {
					checkProject(t, &c.inv.Rules[i].Source)
				}
				for i := range c.inv.Settings {
					checkProject(t, &c.inv.Settings[i].Source)
				}
				// Any 12 characters of the token would match a trap value (D5).
				if out := toJSON(t, c.inv); slices.ContainsFunc(windows(token), func(w string) bool { return strings.Contains(out, w) }) {
					t.Fatalf("%s/%s: secret in the output:\n%s", def.ID, file.ID, out)
				}
			}
		}
	})
}

// checkProject: a project directory is a location, so it is kept whole, but
// only when it is an absolute path. It is then left out of the secret check.
func checkProject(t *testing.T, s *Source) {
	t.Helper()
	if s.Project != "" && s.Project != masked && s.Project[0] != '/' && s.Project[0] != '~' {
		t.Fatalf("project %q is not a path", s.Project)
	}
	s.Project = ""
}

func windows(s string) []string {
	var out []string
	for i := 0; i+12 <= len(s); i++ {
		out = append(out, s[i:i+12])
	}
	return out
}
