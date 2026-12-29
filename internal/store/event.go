package store

import (
	"errors"
	"slices"
	"time"
)

// Kind says what happened.
type Kind string

// Event kinds. "_in_call" kinds are tool calls that were refused;
// "_in_response" kinds were detected after display, not prevented (D20).
const (
	KindTrapInCall         Kind = "trap_in_call"
	KindTrapFileInCall     Kind = "trap_file_in_call" // the call names the trap files (D37)
	KindTamperInCall       Kind = "tamper_in_call"
	KindIncompleteCall     Kind = "incomplete_call"
	KindTrapInResponse     Kind = "trap_in_response"
	KindImageInResponse    Kind = "image_in_response"
	KindIncompleteResponse Kind = "incomplete_response"
	KindTrapRead           Kind = "trap_read"          // information, not an alert (L6)
	KindTrapReadByAgent    Kind = "trap_read_by_agent" // by a program that an agent started (D37)
	// Guard (Block 6): signs that Leurre was changed, stopped or cut off.
	KindHooksLost     Kind = "hooks_lost"     // Leurre's hook removed, changed or overridden
	KindHooksRestored Kind = "hooks_restored" // it is back
	KindHooksDisabled Kind = "hooks_disabled" // a project switches every hook off (L19)
	KindConfigChanged Kind = "config_changed" // Leurre's configuration or units
	KindTrapsLost     Kind = "traps_lost"     // trap files unmounted or changed
	KindTrapsDisabled Kind = "traps_disabled" // turned off with `leurre traps disable`
	KindTrapsRenewed  Kind = "traps_renewed"  // the registry was lost: new values (L21)
	KindHistoryLost   Kind = "history_lost"   // the store was missing or unreadable
	KindNotRunning    Kind = "not_running"    // the daemon was not running
	// Drift (Block 6): the agents changed.
	KindServerAdded        Kind = "server_added"
	KindServerChanged      Kind = "server_changed"
	KindServerRemoved      Kind = "server_removed"
	KindExtensionAdded     Kind = "extension_added"
	KindExtensionRemoved   Kind = "extension_removed"
	KindHooksChanged       Kind = "hooks_changed"
	KindPermissionsChanged Kind = "permissions_changed"
	KindUserMemoryChanged  Kind = "user_memory_changed"
	KindMemoryChanged      Kind = "memory_changed"
	KindAgentAdded         Kind = "agent_added"
	KindAgentVersion       Kind = "agent_version"
	KindPathHigh           Kind = "path_high"
	KindPathAdded          Kind = "path_added"
	// KindNotRecorded counts events that could not be written: the history
	// has a hole, and says so (rule 10).
	KindNotRecorded Kind = "not_recorded"
)

// Kinds lists every kind.
var Kinds = []Kind{
	KindTrapInCall, KindTrapFileInCall, KindTamperInCall, KindIncompleteCall, KindTrapInResponse,
	KindImageInResponse, KindIncompleteResponse, KindTrapRead, KindTrapReadByAgent, KindHooksLost,
	KindHooksRestored, KindHooksDisabled, KindConfigChanged, KindTrapsLost,
	KindTrapsDisabled, KindTrapsRenewed, KindHistoryLost, KindNotRunning,
	KindServerAdded, KindServerChanged, KindServerRemoved, KindExtensionAdded, KindExtensionRemoved, KindHooksChanged, KindPermissionsChanged, KindUserMemoryChanged, KindMemoryChanged, KindAgentAdded, KindAgentVersion, KindPathHigh, KindPathAdded, KindNotRecorded,
}

func (k Kind) known() bool { return slices.Contains(Kinds, k) }

// Event is one line of the history.
type Event struct {
	ID      int64 // set by the store
	At      time.Time
	Kind    Kind
	Details Details
}

// Details is the encrypted part of an event. It has no field for a secret, a
// trap value, or the content of a call, a response or a command line
// (rules 1 and 2): only names, trap IDs and counts.
type Details struct {
	Agent  string   `json:"agent,omitempty"`
	Hook   string   `json:"hook,omitempty"` // hook event name
	Tool   string   `json:"tool,omitempty"`
	Traps  []string `json:"traps,omitempty"`  // trap IDs
	Fields []string `json:"fields,omitempty"` // JSON paths, never values
	Reader *Reader  `json:"reader,omitempty"`
	// Count is a number of events (KindNotRecorded) or of changes (drift).
	Count  int      `json:"count,omitempty"`
	Change string   `json:"change,omitempty"` // drift: what happened
	Names  []string `json:"names,omitempty"`  // drift: to what
	File   string   `json:"file,omitempty"`   // the file that was changed
	// Since is when the daemon was last seen running, and Abrupt that it did
	// not stop normally (KindNotRunning).
	Since  time.Time `json:"since,omitzero"`
	Abrupt bool      `json:"abrupt,omitempty"`
	// Clipped: lists or texts were longer than the store keeps.
	Clipped bool `json:"clipped,omitempty"`
}

// Reader is the program that read a trap file. Arguments are left out: they
// can hold a real secret.
type Reader struct {
	Class   string    `json:"class"`
	Agent   string    `json:"agent,omitempty"`
	Chain   []Process `json:"chain,omitempty"` // from the reader up to the agent
	Partial bool      `json:"partial,omitempty"`
}

// Process is one program of the chain.
type Process struct {
	PID  int    `json:"pid"`
	Name string `json:"name"`
	Exe  string `json:"exe,omitempty"`
}

// Bounds of one event: a hostile process can send long names and lists.
const (
	maxList = 64
	maxText = 256
)

// bounded returns a copy that fits the limits, sharing nothing it changes.
func (d Details) bounded() Details {
	text := func(s string) string {
		if len(s) > maxText {
			d.Clipped = true
			return s[:maxText]
		}
		return s
	}
	list := func(in []string) []string {
		if len(in) > maxList {
			d.Clipped = true
			in = in[:maxList]
		}
		out := make([]string, len(in))
		for i, s := range in {
			out[i] = text(s)
		}
		return out
	}
	d.Agent, d.Hook, d.Tool, d.File = text(d.Agent), text(d.Hook), text(d.Tool), text(d.File)
	d.Change = text(d.Change)
	if len(d.Names) > 0 {
		d.Names = list(d.Names)
	}
	d.Traps, d.Fields = list(d.Traps), list(d.Fields)
	if d.Reader != nil {
		r := *d.Reader
		r.Class, r.Agent = text(r.Class), text(r.Agent)
		if len(r.Chain) > maxList {
			d.Clipped = true
			r.Chain = r.Chain[:maxList]
		}
		chain := make([]Process, len(r.Chain))
		for i, p := range r.Chain {
			chain[i] = Process{PID: p.PID, Name: text(p.Name), Exe: text(p.Exe)}
		}
		r.Chain = chain
		d.Reader = &r
	}
	return d
}

var errKind = errors.New("unknown event kind")
