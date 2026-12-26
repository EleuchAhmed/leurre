// Package explain turns results into sentences with fixed templates (D13).
// It receives structured results only and never changes one. There is no LLM.
package explain

import (
	"fmt"
	"strings"
	"text/template"

	"github.com/EleuchAhmed/leurre/internal/graph"
	"github.com/EleuchAhmed/leurre/internal/store"
)

// Explanation says why a path matters and how to cut it.
type Explanation struct {
	Why string `json:"why"`
	Cut string `json:"cut"`
}

var texts = template.Must(template.New("").Parse(`
{{- define "why" -}}
{{if .Relayed -}}
Someone who controls {{.In}} can give instructions to {{.First}}, which passes them on through shared files; {{.Last}} can then send private data ({{.Private}}) out by {{.Out}}.
{{- else -}}
Someone who controls {{.In}} can give instructions to {{.First}}, which can reach private data ({{.Private}}) and send it out by {{.Out}}.
{{- end}} {{template "click" .Click}}
{{- if .Observed}} OBSERVED: {{.Last}} already tried to send a trap value by one of the ways out listed, and Leurre refused the call. Who asked for it, and in which project, is not known.{{end}}
{{- end}}

{{- define "click" -}}
{{if eq . "none"}}No step asks you anything.
{{- else if eq . "classifier"}}You are not asked: a classifier model decides, and it can be wrong.
{{- else if eq . "assumed"}}You are not asked, if the steps marked assumed are real.
{{- else}}You have to approve at least one step.{{end}}
{{- end}}

{{- define "cut" -}}
Removing one element is enough, on every channel listed for it. {{.Advice}}
{{- end}}
`))

// describe names a channel for a sentence.
func describe(e graph.Element, channel string) string {
	server, isServer := strings.CutPrefix(channel, "mcp:")
	switch {
	case isServer:
		return "the MCP server " + server
	case channel == "project files" && e == graph.Private:
		return "files of the project"
	case channel == "project files":
		return "a file of the project"
	case channel == "image in a response":
		return "an image in a response"
	case channel == "Bash", channel == "shell":
		if e == graph.Untrusted {
			return "a page or file fetched by a command"
		}
		return "a shell command"
	case channel == "Read":
		return "files outside the project"
	case channel == "WebFetch" && e == graph.Outbound:
		return "a web request"
	case channel == "WebFetch", channel == "WebSearch", channel == "web search":
		return "a web page"
	}
	return channel
}

// advice is the simplest cut for the way out, the element that can most
// often go without losing the agent's use.
func advice(out graph.Step) string {
	server, isServer := strings.CutPrefix(out.Channel, "mcp:")
	switch {
	case isServer && out.Assumed:
		return "Start with the way out: remove the MCP server " + server + " if you do not need it, or say what it really does in servers.yaml."
	case isServer:
		return "Start with the way out: remove the MCP server " + server + " if you do not need it, or make its tools ask you."
	case out.Channel == "image in a response":
		return "Nothing in the agent's settings is known to stop images: limit what the agent can read instead."
	case out.Channel == "Bash" && strings.HasPrefix(out.Detail, "allowed: "):
		return "Start with the way out: remove the permission rules for " + strings.TrimPrefix(out.Detail, "allowed: ") + "."
	case out.Channel == "Bash", out.Channel == "shell":
		return "Start with the way out: turn on the sandbox without network access, so that commands cannot reach other hosts."
	case out.Channel == "WebFetch":
		return "Start with the way out: allow only the domains you need."
	}
	return "Start with the way out."
}

// Path explains a path. name gives the display name of an agent.
func Path(p graph.Path, name func(string) string) (Explanation, error) {
	if len(p.Steps) < 2 {
		return Explanation{}, fmt.Errorf("explain: path %s has %d steps", p.ID, len(p.Steps))
	}
	in, out := p.Steps[0], p.Steps[len(p.Steps)-1]
	d := struct {
		Relayed, Observed             bool
		In, First, Private, Last, Out string
		Click, Advice                 string
	}{
		Observed: p.Status == graph.Observed,
		In:       describe(graph.Untrusted, in.Channel), First: name(in.Agent),
		Out: describe(graph.Outbound, out.Channel), Last: name(out.Agent),
		Click: string(p.Click), Advice: advice(out),
	}
	for _, s := range p.Steps {
		switch s.Element {
		case graph.Relay:
			d.Relayed = true
		case graph.Private:
			d.Private = describe(graph.Private, s.Channel)
		}
	}
	var e Explanation
	for _, t := range []struct {
		name string
		to   *string
	}{{"why", &e.Why}, {"cut", &e.Cut}} {
		var b strings.Builder
		if err := texts.ExecuteTemplate(&b, t.name, d); err != nil {
			return Explanation{}, fmt.Errorf("explain: %w", err)
		}
		*t.to = b.String()
	}
	return e, nil
}

// Event explains one kind of recorded event.
func Event(k store.Kind) string {
	switch k {
	case store.KindTrapInCall:
		return "An agent put a trap value in a tool call. Leurre refused the call. Nothing real was in it, but a real secret could have taken the same way."
	case store.KindTamperInCall:
		return "An agent ran a command aimed at Leurre itself. Leurre refused it."
	case store.KindIncompleteCall:
		return "A tool call was too large or too slow to check completely, so it was refused. This is a precaution, not a detection."
	case store.KindTrapInResponse:
		return "A trap value was in a response. It was detected after display, not prevented."
	case store.KindImageInResponse:
		return "A response contained an image from another host. Its address can carry data out. Most are harmless."
	case store.KindIncompleteResponse:
		return "A response was too long to check completely."
	case store.KindTrapRead:
		return "A program opened a trap file. This is information, not an alert: indexers and backups do it too. The program's name can be forged."
	case store.KindHooksLost:
		return "Leurre's hook was removed, changed or overridden in Claude Code's settings: calls may no longer be checked. If you did it, run `leurre guard accept`."
	case store.KindHooksRestored:
		return "Leurre's hook is back in Claude Code's settings, as it was."
	case store.KindHooksDisabled:
		return "A project's settings switch off every hook: Leurre does not see the sessions opened in that project. Remove disableAllHooks from the file."
	case store.KindConfigChanged:
		return "Leurre's own configuration or service files changed. If it was not you, check them."
	case store.KindTrapsLost:
		return "The trap files stopped working or could not start: unmounted, changed or deleted (`leurre traps disable` does it too). Restart the daemon to restore them."
	case store.KindTrapsRenewed:
		return "The trap registry was missing or unreadable, so new trap values were made. Values read before are no longer recognized."
	case store.KindHistoryLost:
		return "The history was missing or unreadable, so a new one was started. Earlier events are lost."
	case store.KindNotRunning:
		return "Leurre was not running for a time: a restart of the computer, a crash, or something stopped it. Nothing was checked meanwhile."
	case store.KindNotRecorded:
		return "Events were detected but not recorded: the history has a hole."
	}
	return "Unknown event, written by another version of Leurre."
}
