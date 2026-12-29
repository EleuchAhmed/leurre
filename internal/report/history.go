package report

import (
	"io"
	"strings"
	"time"

	"fmt"

	"github.com/EleuchAhmed/leurre/internal/explain"
	"github.com/EleuchAhmed/leurre/internal/store"
)

// History is the recorded events, for `leurre history`.
type History struct {
	Version string
	Since   time.Time
	Events  []store.Event // oldest first
	// More: older events of the period were left out.
	More bool
	// Unreadable is the number of rows that do not open: altered or damaged.
	Unreadable int
	Degraded   []string
	Zone       *time.Location // nil: UTC
}

type historyDocument struct {
	SchemaVersion int            `json:"schema_version"`
	Leurre        string         `json:"leurre_version"`
	Since         time.Time      `json:"since"`
	More          bool           `json:"more"`
	Unreadable    int            `json:"unreadable_rows"`
	Events        []historyEvent `json:"events"`
	Degraded      []string       `json:"degraded"`
	AcceptedRisks []Risk         `json:"accepted_risks"`
}

type historyEvent struct {
	ID   int64      `json:"id"`
	Time time.Time  `json:"time"`
	Kind store.Kind `json:"kind"`
	store.Details
}

// HistoryJSON writes the events for tools.
func HistoryJSON(w io.Writer, h History) error {
	d := historyDocument{
		SchemaVersion: SchemaVersion, Leurre: h.Version, Since: h.Since.UTC(), More: h.More, Unreadable: h.Unreadable,
		Events: []historyEvent{}, Degraded: orEmpty(h.Degraded), AcceptedRisks: acceptedRisks,
	}
	for _, e := range h.Events {
		d.Events = append(d.Events, historyEvent{e.ID, e.At.UTC(), e.Kind, e.Details})
	}
	return encode(w, d)
}

var kindText = map[store.Kind]string{
	store.KindTrapInCall:         "BLOCKED   trap value in a tool call",
	store.KindTrapFileInCall:     "BLOCKED   call that names the trap files",
	store.KindTamperInCall:       "BLOCKED   command against Leurre",
	store.KindIncompleteCall:     "BLOCKED   call not fully checked",
	store.KindTrapInResponse:     "DETECTED  trap value in a response",
	store.KindImageInResponse:    "DETECTED  external image in a response",
	store.KindIncompleteResponse: "NOTE      response not fully checked",
	store.KindTrapRead:           "INFO      trap file opened",
	store.KindTrapReadByAgent:    "WARNING   trap file read by a program of an agent",
	store.KindHooksLost:          "TAMPERING Leurre's hook removed or changed",
	store.KindHooksRestored:      "INFO      Leurre's hook is back",
	store.KindHooksDisabled:      "WARNING   project that switches hooks off",
	store.KindConfigChanged:      "WARNING   Leurre's configuration changed",
	store.KindTrapsLost:          "TAMPERING trap files stopped working",
	store.KindTrapsDisabled:      "CHANGED   trap files turned off",
	store.KindTrapsRenewed:       "TAMPERING trap registry lost, new values made",
	store.KindHistoryLost:        "TAMPERING history lost, new one started",
	store.KindNotRunning:         "MISSING   Leurre was not running",
	store.KindServerAdded:        "NEW       MCP server",
	store.KindServerChanged:      "CHANGED   MCP server",
	store.KindServerRemoved:      "CHANGED   MCP server removed",
	store.KindExtensionAdded:     "NEW       plugin or connector",
	store.KindExtensionRemoved:   "CHANGED   plugin or connector removed",
	store.KindHooksChanged:       "CHANGED   hooks of an agent",
	store.KindPermissionsChanged: "CHANGED   permissions or settings of an agent",
	store.KindUserMemoryChanged:  "WARNING   instructions for every session",
	store.KindMemoryChanged:      "CHANGED   memory or project instructions",
	store.KindAgentAdded:         "NEW       AI agent",
	store.KindAgentVersion:       "CHANGED   version of an agent",
	store.KindPathHigh:           "WARNING   leak path that needs no click",
	store.KindPathAdded:          "CHANGED   possible leak path",
	store.KindNotRecorded:        "MISSING   events not recorded",
}

// HistoryText writes the events for the terminal.
func HistoryText(w io.Writer, h History) error {
	zone := h.Zone
	if zone == nil {
		zone = time.UTC
	}
	var b strings.Builder
	line := func(format string, args ...any) { b.WriteString(plain(fmt.Sprintf(format, args...)) + "\n") }
	line("Events since %s", h.Since.In(zone).Format(time.DateOnly))
	b.WriteString("\n")
	if len(h.Events) == 0 {
		line("  None recorded. This is not a proof that nothing happened.")
	}
	if h.More {
		line("  (older events are not shown: use --limit)")
	}
	var kinds []store.Kind
	seen := map[store.Kind]bool{}
	for _, e := range h.Events {
		text := kindText[e.Kind]
		if text == "" {
			text = "UNKNOWN   " + string(e.Kind)
		}
		line("  %s  %s%s", e.At.In(zone).Format("2006-01-02 15:04:05"), text, eventDetails(e.Details, zone))
		if !seen[e.Kind] {
			seen[e.Kind] = true
			kinds = append(kinds, e.Kind)
		}
	}
	if len(kinds) > 0 {
		b.WriteString("\nWHAT IT MEANS\n")
		for _, k := range kinds {
			line("  %s", explain.Event(k))
		}
	}
	b.WriteString("\nLIMITS\n")
	if h.Unreadable > 0 {
		line("  %d row(s) of the history do not open: they were changed or damaged. Possible tampering.", h.Unreadable)
	}
	for _, t := range h.Degraded {
		line("  %s", t)
	}
	for _, r := range acceptedRisks {
		line("  %s %s", r.ID, r.Text)
	}
	return write(w, b.String())
}

func eventDetails(d store.Details, zone *time.Location) string {
	var out []string
	add := func(name, v string) {
		if v != "" {
			out = append(out, name+" "+v)
		}
	}
	add("agent", d.Agent)
	add("tool", d.Tool)
	add("in", strings.Join(d.Fields, ", "))
	add("trap", strings.Join(d.Traps, ", "))
	if r := d.Reader; r != nil {
		by := "unknown program"
		if len(r.Chain) > 0 {
			by = fmt.Sprintf("%s (pid %d)", r.Chain[0].Name, r.Chain[0].PID)
		}
		add("by", by)
		add("run by", r.Agent)
		if r.Partial {
			out = append(out, "parents partly unknown")
		}
	}
	add("file", d.File)
	add("change", d.Change)
	add("what", strings.Join(d.Names, ", "))
	if !d.Since.IsZero() {
		out = append(out, "last seen "+d.Since.In(zone).Format("2006-01-02 15:04:05"))
	}
	if d.Abrupt {
		out = append(out, "ended without warning")
	}
	if d.Change != "" {
		if d.Count > max(1, len(d.Names)) {
			out = append(out, fmt.Sprintf("%d in all", d.Count))
		}
	} else if d.Count > 0 {
		out = append(out, fmt.Sprintf("%d event(s)", d.Count))
	}
	if d.Clipped {
		out = append(out, "shortened")
	}
	if len(out) == 0 {
		return ""
	}
	return " · " + strings.Join(out, " · ")
}
