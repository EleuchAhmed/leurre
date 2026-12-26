package explain

import (
	"strings"
	"testing"

	"github.com/EleuchAhmed/leurre/internal/graph"
	"github.com/EleuchAhmed/leurre/internal/store"
)

func step(agent string, e graph.Element, channel, detail string) graph.Step {
	return graph.Step{Agent: agent, Capability: graph.Capability{Element: e, Channel: channel, Detail: detail}}
}

func TestPath(t *testing.T) {
	t.Parallel()
	name := func(id string) string { return strings.ToUpper(id) }
	single := func(out, detail string) []graph.Step {
		return []graph.Step{step("a", graph.Untrusted, "WebFetch", ""), step("a", graph.Private, "Read", ""), step("a", graph.Outbound, out, detail)}
	}
	for title, c := range map[string]struct {
		path  graph.Path
		want  []string
		never []string
	}{
		"single": {
			graph.Path{Click: graph.ClickNone, Status: graph.Possible, Steps: single("mcp:mail", "")},
			[]string{"controls a web page", "to A", "files outside the project", "by the MCP server mail", "No step asks you", "remove the MCP server mail"},
			[]string{"OBSERVED", "shared files", "approve"},
		},
		"observed": {
			graph.Path{Click: graph.ClickNeeded, Status: graph.Observed, Steps: single("Bash", "allowed: curl")},
			[]string{"OBSERVED: A already tried", "refused", "not known", "approve at least one", "rules for curl"}, nil,
		},
		"chain": {
			graph.Path{Click: graph.ClickAssumed, Status: graph.Possible, Steps: []graph.Step{
				step("a", graph.Untrusted, "project files", ""), step("a", graph.Relay, "file edits", ""),
				step("b", graph.Private, "shell", ""), step("b", graph.Outbound, "image in a response", ""),
			}},
			[]string{"to A, which passes them on", "B can then send", "a shell command", "an image", "marked assumed", "limit what the agent can read"}, []string{"OBSERVED"},
		},
		"classifier": {
			graph.Path{Click: graph.ClickReviewed, Steps: single("WebFetch", "")}, []string{"classifier model decides", "domains you need"}, nil,
		},
		// Data, never a template.
		"hostile name": {
			graph.Path{Click: graph.ClickNone, Steps: single("mcp:{{.Private}}", "")}, []string{"{{.Private}}"}, nil,
		},
	} {
		t.Run(title, func(t *testing.T) {
			t.Parallel()
			e, err := Path(c.path, name)
			if err != nil {
				t.Fatal(err)
			}
			all := e.Why + "\n" + e.Cut
			for _, w := range c.want {
				if !strings.Contains(all, w) {
					t.Errorf("no %q in:\n%s", w, all)
				}
			}
			for _, w := range append(c.never, "<no value>", "  ") {
				if strings.Contains(all, w) {
					t.Errorf("%q in:\n%s", w, all)
				}
			}
		})
	}
	if _, err := Path(graph.Path{}, name); err == nil {
		t.Error("a path without steps was explained")
	}
}

func TestEvent(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for _, k := range store.Kinds {
		seen[Event(k)] = true
	}
	if len(seen) != len(store.Kinds) || seen[Event("other")] {
		t.Error("a kind has no explanation of its own")
	}
}
