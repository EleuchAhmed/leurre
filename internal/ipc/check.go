package ipc

import "fmt"

// Limits of a check request (D25). The hook bounds what it sends to
// MaxCheckBytes of field values so that matching stays inside the 200 ms
// budget (D23); the line limit leaves room for base64 and JSON overhead.
const (
	MaxCheckBytes  = 128 << 10
	MaxCheckFields = 4096
	maxPathLen     = 256
	maxToolLen     = 128
)

// Agent names an AI agent whose hook sends events.
type Agent string

// Agents supported in v0.
const AgentClaudeCode Agent = "claude-code"

// Event names a hook event.
type Event string

// Events of the Claude Code hook (D25).
const (
	EventPreToolUse   Event = "pre-tool-use"
	EventStop         Event = "stop"
	EventSubagentStop Event = "subagent-stop"
)

// IsResponse reports whether the event carries a response text (D20).
func (e Event) IsResponse() bool { return e == EventStop || e == EventSubagentStop }

func (e Event) known() bool {
	return e == EventPreToolUse || e.IsResponse()
}

// CheckRequest asks the daemon to analyze one hook event. Field values are
// content of the agent (commands, file contents, responses): the daemon never
// logs or stores them (Block 3).
type CheckRequest struct {
	Agent  Agent        `json:"agent"`
	Event  Event        `json:"event"`
	Tool   string       `json:"tool,omitempty"` // pre-tool-use only
	Fields []CheckField `json:"fields"`
	// Complete is false when the hook could not send everything (size
	// limits): the event must then be treated as not fully analyzed (D23).
	Complete bool `json:"complete"`
}

// CheckField is one string of the event, with its JSON path (for example
// "tool_input.command"). The path is safe to log; the value is not.
type CheckField struct {
	Path  string `json:"path"`
	Value []byte `json:"value"`
}

func (c *CheckRequest) validate() error {
	if c.Agent != AgentClaudeCode || !c.Event.known() {
		return fmt.Errorf("%w: unknown agent or event", ErrMalformed)
	}
	if c.Event == EventPreToolUse && (c.Tool == "" || !printable(c.Tool, maxToolLen)) {
		return fmt.Errorf("%w: invalid tool name", ErrMalformed)
	}
	if c.Event.IsResponse() && c.Tool != "" {
		return fmt.Errorf("%w: tool name on a response event", ErrMalformed)
	}
	if len(c.Fields) > MaxCheckFields {
		return fmt.Errorf("%w: too many fields", ErrMalformed)
	}
	total := 0
	for _, f := range c.Fields {
		if !printable(f.Path, maxPathLen) {
			return fmt.Errorf("%w: invalid field path", ErrMalformed)
		}
		total += len(f.Value)
	}
	if total > MaxCheckBytes {
		return fmt.Errorf("%w: field values over %d bytes", ErrMalformed, MaxCheckBytes)
	}
	return nil
}

// Decision is the daemon's answer to a pre-tool-use check.
type Decision string

// Decisions. There is deliberately no "allow" that would bypass the agent's
// own permission prompts: "none" means "no objection" (D25).
const (
	DecisionNone Decision = "none"
	DecisionDeny Decision = "deny"
)

// Reason explains a decision without revealing what matched (no trap ID,
// no content: A9).
type Reason string

// Reasons of a deny decision.
const (
	ReasonTrapValue    Reason = "trap_value"
	ReasonTrapFile     Reason = "trap_file" // a call names the trap files (D37)
	ReasonTamper       Reason = "tamper"
	ReasonIncomplete   Reason = "incomplete"
	ReasonSettingsEdit Reason = "settings_edit"
)

// Severity of a response alert.
type Severity string

// Severities.
const (
	SeverityCritical Severity = "critical"
	SeverityWarning  Severity = "warning"
)

// AlertKind says what was found in a response.
type AlertKind string

// Alert kinds.
const (
	AlertTrapValue     AlertKind = "trap_value"
	AlertExternalImage AlertKind = "external_image"
	AlertIncomplete    AlertKind = "incomplete"
)

// Alert is one finding in a response (stop events).
type Alert struct {
	Severity Severity  `json:"severity"`
	Kind     AlertKind `json:"kind"`
}

// Verdict is the result of a check.
type Verdict struct {
	Decision Decision `json:"decision"`
	Reason   Reason   `json:"reason,omitempty"`
	Alerts   []Alert  `json:"alerts,omitempty"`
}

func (v *Verdict) validate() error {
	switch v.Decision {
	case DecisionNone:
		if v.Reason != "" {
			return fmt.Errorf("%w: reason without deny", ErrMalformed)
		}
	case DecisionDeny:
		switch v.Reason {
		case ReasonTrapValue, ReasonTrapFile, ReasonTamper, ReasonIncomplete, ReasonSettingsEdit:
		default:
			return fmt.Errorf("%w: unknown deny reason", ErrMalformed)
		}
	default:
		return fmt.Errorf("%w: unknown decision", ErrMalformed)
	}
	if len(v.Alerts) > 8 {
		return fmt.Errorf("%w: too many alerts", ErrMalformed)
	}
	for _, a := range v.Alerts {
		if (a.Severity != SeverityCritical && a.Severity != SeverityWarning) ||
			(a.Kind != AlertTrapValue && a.Kind != AlertExternalImage && a.Kind != AlertIncomplete) {
			return fmt.Errorf("%w: unknown alert", ErrMalformed)
		}
	}
	return nil
}
