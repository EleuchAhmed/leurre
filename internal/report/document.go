// Package report writes results for people and tools: text, versioned JSON,
// masked Markdown and SARIF (D14, D32). Results hold no secret value, since
// the collectors mask them, and no trap value (rules 1 and 2). Every format
// says what was not seen (rule 10).
package report

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/EleuchAhmed/leurre/internal/collectors"
	"github.com/EleuchAhmed/leurre/internal/explain"
	"github.com/EleuchAhmed/leurre/internal/graph"
)

// SchemaVersion is the version of the JSON documents. It changes when a
// field is removed or changes meaning, not when one is added.
const SchemaVersion = 1

// Scan is everything one scan found.
type Scan struct {
	Version     string    // of Leurre
	Time        time.Time // zero: not written
	Inventories []collectors.Inventory
	Names       map[string]string // agent ID -> display name
	Map         graph.Result
	// Truncated: the search for projects reached a limit.
	Truncated bool
	// Limits are what could not be done in this scan.
	Limits []string
	// Degraded are the protections that are off or reduced. The texts are
	// fixed: they hold no name and no path.
	Degraded []string
}

func (s Scan) name(id string) string {
	if n := s.Names[id]; n != "" {
		return n
	}
	return id
}

// Document is the JSON form of a scan, and what the other formats render.
type Document struct {
	SchemaVersion int            `json:"schema_version"`
	Leurre        string         `json:"leurre_version"`
	Time          time.Time      `json:"time,omitzero"`
	Agents        []Agent        `json:"agents"`
	Paths         []Path         `json:"paths"`
	Servers       []graph.Server `json:"servers"`
	Notices       []graph.Notice `json:"notices"`
	Masked        []MaskedValue  `json:"masked_values"`
	Degraded      []string       `json:"degraded"`
	BlindSpots    []Agented      `json:"blind_spots"`
	Skipped       []Skipped      `json:"skipped"`
	AcceptedRisks []Risk         `json:"accepted_risks"`
}

// Agent is a detected agent.
type Agent struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Path is a leak path with its explanation.
type Path struct {
	graph.Path
	explain.Explanation
}

// MaskedValue is a value written in a configuration file that Leurre hid. It
// may be a secret or not (D29).
type MaskedValue struct {
	Agent string `json:"agent"`
	File  string `json:"file"`
	Field string `json:"field"`
}

// Agented is a text about one agent, or about all of them.
type Agented struct {
	Agent string `json:"agent,omitempty"`
	Text  string `json:"text"`
}

// Skipped is a file or field that could not be used.
type Skipped struct {
	Agent string `json:"agent"`
	collectors.Warning
}

// Risk is a risk accepted by design (THREAT_MODEL §6).
type Risk struct {
	ID   string `json:"id"`
	Text string `json:"text"`
}

// acceptedRisks must follow THREAT_MODEL §6: each one is shown to the user.
var acceptedRisks = []Risk{
	{"R1", "In standard mode a manipulated agent can switch Leurre off or delete its history. Leurre tries to detect it; it cannot prevent it."},
	{"R2", "Tools that providers run on their own servers are not seen."},
	{"R3", "A trap value hidden with an encoding Leurre does not know is not found."},
	{"R4", "Without FUSE, and on macOS and Windows, the program that read a trap file is not known."},
	{"R5", "A command that reads a trap without naming it, and sends it at once, is reported, not stopped."},
}

// general are the blind spots of every scan.
var general = []Agented{
	{Text: "Every path comes from configuration files unless it says observed."},
	{Text: "MCP servers are not started, so their tool descriptions are not read."},
	{Text: "Scores rank the paths. They are not probabilities."},
}

// NewDocument reduces a scan to what is reported.
func NewDocument(s Scan) (Document, error) {
	d := Document{
		SchemaVersion: SchemaVersion, Leurre: s.Version, Time: s.Time,
		Agents: []Agent{}, Paths: []Path{}, Masked: []MaskedValue{}, Skipped: []Skipped{},
		Servers: orEmpty(s.Map.Servers), Notices: orEmpty(s.Map.Notices), Degraded: orEmpty(s.Degraded),
		BlindSpots: slices.Clone(general), AcceptedRisks: acceptedRisks,
	}
	for _, p := range s.Map.Paths {
		e, err := explain.Path(p, s.name)
		if err != nil {
			return Document{}, err //nolint:wrapcheck // already described
		}
		d.Paths = append(d.Paths, Path{p, e})
	}
	if s.Truncated {
		d.BlindSpots = append(d.BlindSpots, Agented{Text: "The search for projects reached a limit: some may be missing."})
	}
	for _, l := range s.Limits {
		d.BlindSpots = append(d.BlindSpots, Agented{Text: l})
	}
	for _, inv := range s.Inventories {
		for _, w := range inv.Warnings {
			d.Skipped = append(d.Skipped, Skipped{inv.Agent, w})
		}
		if !inv.Detected {
			continue
		}
		d.Agents = append(d.Agents, Agent{inv.Agent, s.name(inv.Agent)})
		for _, x := range inv.BlindSpots {
			d.BlindSpots = append(d.BlindSpots, Agented{inv.Agent, x})
		}
		d.Masked = append(d.Masked, literals(inv)...)
	}
	return d, nil
}

func orEmpty[T any](in []T) []T {
	if in == nil {
		return []T{}
	}
	return in
}

// literals lists the values written in the files themselves; a reference to
// an environment variable holds none.
func literals(inv collectors.Inventory) []MaskedValue {
	var out []MaskedValue
	for _, s := range inv.Servers {
		for _, m := range s.Masked {
			if m.Kind == collectors.MaskedLiteral {
				out = append(out, MaskedValue{inv.Agent, s.File, "MCP server " + s.Name + ": " + m.Field})
			}
		}
	}
	for _, m := range inv.Secrets {
		if m.Kind == collectors.MaskedLiteral {
			out = append(out, MaskedValue{inv.Agent, m.File, m.Field})
		}
	}
	return out
}

func (d Document) name(id string) string {
	for _, a := range d.Agents {
		if a.ID == id {
			return a.Name
		}
	}
	return id
}

// Plain is plain for the commands that print names themselves.
func Plain(s string) string { return plain(s) }

// plain makes a text from outside safe to print: no line break, no terminal
// escape, no invisible or direction-changing character.
func plain(s string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return unicode.ReplacementChar
		}
		return r
	}, s)
}

func write(w io.Writer, s string) error {
	if _, err := io.WriteString(w, s); err != nil {
		return fmt.Errorf("write report: %w", err)
	}
	return nil
}
