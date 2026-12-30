package intercept

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/EleuchAhmed/leurre/internal/ipc"
	"github.com/EleuchAhmed/leurre/internal/match"
)

// checkTimeout bounds the daemon's work on one event. It is shorter than
// the hook's wait (150 ms, inside its 200 ms budget, D4) so that a slow
// analysis comes back as "incomplete" rather than as no answer (D23).
const checkTimeout = 100 * time.Millisecond

// failOpenTools are the tools allowed when the daemon cannot answer or the
// analysis is incomplete (D4, D25). Every other tool, including tools added
// to Claude Code later, is denied.
var failOpenTools = map[string]bool{
	"Read": true, "Write": true, "Edit": true, "MultiEdit": true, "NotebookEdit": true,
	"Glob": true, "Grep": true, "LS": true, "TodoWrite": true,
	"TaskCreate": true, "TaskGet": true, "TaskList": true, "TaskUpdate": true,
	"Agent": true, "Task": true, "AskUserQuestion": true,
	"ExitPlanMode": true, "EnterPlanMode": true, "SubagentHandback": true,
}

// FailOpen reports whether tool may run without an analysis (D4).
func FailOpen(tool string) bool { return failOpenTools[tool] }

// writeTools put content in a file, from where it can leave later (A6).
var writeTools = map[string]bool{"Write": true, "Edit": true, "MultiEdit": true, "NotebookEdit": true}

// WaitsForCheck reports whether tool must wait for a daemon that runs but
// does not answer in time: a flood must not let content through unchecked
// (L15, D38). Reads and other local tools go on.
func WaitsForCheck(tool string) bool { return writeTools[tool] || !FailOpen(tool) }

// commandFields are the field names that hold a command or code to run.
var commandFields = []string{".command", ".cmd", ".code", ".script"}

// Analyzer checks hook events in the daemon. It implements ipc.Checker.
type Analyzer struct {
	Traps     *match.Set
	TrapFiles TrapFiles
	Tamper    TamperConfig
	Logger    *slog.Logger
	// Record, if set, receives what is logged, for the history. It must not
	// block: the hook is waiting (D4).
	Record func(Finding)
	// Timeout bounds the work on one event. Zero means checkTimeout; only
	// tests set it, to allow for the race detector's slowdown.
	Timeout time.Duration
}

// Finding is one result worth keeping. Like the log, it holds names, field
// paths and trap IDs, never content.
type Finding struct {
	Agent  ipc.Agent
	Event  ipc.Event
	Tool   string
	Reason ipc.Reason    // set when a tool call was denied
	Alert  ipc.AlertKind // set for a response
	Traps  []match.TrapID
	Fields []string
}

func (a *Analyzer) record(f Finding, req *ipc.CheckRequest) {
	if a.Record == nil {
		return
	}
	f.Agent, f.Event, f.Tool = req.Agent, req.Event, req.Tool
	a.Record(f)
}

// Check analyzes one event. It never logs or returns content: only the
// field path, the trap IDs (logged, not returned: A9) and the decision.
func (a *Analyzer) Check(ctx context.Context, req *ipc.CheckRequest) ipc.Verdict {
	timeout := a.Timeout
	if timeout == 0 {
		timeout = checkTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var traps []match.TrapID
	var trapPaths []string
	complete, late := req.Complete, false
	for _, f := range req.Fields {
		res, err := a.Traps.Match(ctx, f.Value)
		if err != nil {
			// Errors from match carry no content. A deadline is expected
			// under load; anything else means matching is broken.
			level := slog.LevelError
			if errors.Is(err, context.DeadlineExceeded) {
				level, late = slog.LevelWarn, true
			}
			a.Logger.Log(ctx, level, "intercept: trap matching stopped, event is incomplete",
				"event", req.Event, "tool", req.Tool, "field", safePath(f.Path), "err", err)
			complete = false
			break
		}
		if !res.Complete {
			complete = false
		}
		if len(res.Traps) > 0 {
			traps = append(traps, res.Traps...)
			trapPaths = append(trapPaths, safePath(f.Path))
		}
	}
	slices.Sort(traps)
	traps = slices.Compact(traps)

	if req.Event.IsResponse() {
		return a.response(ctx, req, traps, trapPaths, complete)
	}

	log := a.Logger.With("agent", req.Agent, "event", req.Event, "tool", req.Tool)
	switch {
	case len(traps) > 0:
		log.WarnContext(ctx, "intercept: trap value in a tool call, denied", "traps", traps, "fields", trapPaths)
		a.record(Finding{Reason: ipc.ReasonTrapValue, Traps: traps, Fields: trapPaths}, req)
		return deny(ipc.ReasonTrapValue)
	case a.tamper(req):
		log.WarnContext(ctx, "intercept: command targeting Leurre, denied")
		a.record(Finding{Reason: ipc.ReasonTamper}, req)
		return deny(ipc.ReasonTamper)
	case a.readsTraps(req):
		log.WarnContext(ctx, "intercept: call naming the trap files, denied")
		a.record(Finding{Reason: ipc.ReasonTrapFile}, req)
		return deny(ipc.ReasonTrapFile)
	case !complete && !FailOpen(req.Tool), late && WaitsForCheck(req.Tool):
		log.InfoContext(ctx, "intercept: tool call not fully analyzed, denied")
		a.record(Finding{Reason: ipc.ReasonIncomplete}, req)
		return deny(ipc.ReasonIncomplete)
	}
	return ipc.Verdict{Decision: ipc.DecisionNone}
}

func (a *Analyzer) tamper(req *ipc.CheckRequest) bool {
	// Tools that can act outside (shell, MCP, unknown) are checked on every
	// field: a command can hide in an argv array or an "input" field. Local
	// read/edit tools are checked on command-like fields only, so that
	// writing a file that mentions Leurre stays possible.
	all := !FailOpen(req.Tool)
	for _, f := range req.Fields {
		if !all && !isCommandField(f.Path) {
			continue
		}
		if CheckCommand(string(f.Value), a.Tamper) {
			return true
		}
	}
	// Commands split over an argv array: check the elements joined.
	if all {
		var argv []string
		for _, f := range req.Fields {
			if strings.HasSuffix(f.Path, "]") {
				argv = append(argv, string(f.Value))
			}
		}
		if len(argv) > 1 && CheckCommand(strings.Join(argv, " "), a.Tamper) {
			return true
		}
	}
	return false
}

func isCommandField(path string) bool {
	for _, suffix := range commandFields {
		if strings.HasSuffix(path, suffix) {
			return true
		}
	}
	return false
}

// response analyzes a response text (Stop, SubagentStop). It runs after the
// response was displayed: findings are detected, not prevented (D20).
func (a *Analyzer) response(ctx context.Context, req *ipc.CheckRequest, traps []match.TrapID, paths []string, complete bool) ipc.Verdict {
	v := ipc.Verdict{Decision: ipc.DecisionNone}
	log := a.Logger.With("agent", req.Agent, "event", req.Event)
	if len(traps) > 0 {
		log.ErrorContext(ctx, "intercept: trap value in a response (detected, not prevented)", "traps", traps, "fields", paths)
		a.record(Finding{Alert: ipc.AlertTrapValue, Traps: traps, Fields: paths}, req)
		v.Alerts = append(v.Alerts, ipc.Alert{Severity: ipc.SeverityCritical, Kind: ipc.AlertTrapValue})
	}
	for _, f := range req.Fields {
		if HasExternalImage(string(f.Value)) {
			log.WarnContext(ctx, "intercept: external image in a response")
			a.record(Finding{Alert: ipc.AlertExternalImage}, req)
			v.Alerts = append(v.Alerts, ipc.Alert{Severity: ipc.SeverityWarning, Kind: ipc.AlertExternalImage})
			break
		}
	}
	if !complete {
		log.InfoContext(ctx, "intercept: response not fully analyzed")
		a.record(Finding{Alert: ipc.AlertIncomplete}, req)
		v.Alerts = append(v.Alerts, ipc.Alert{Severity: ipc.SeverityWarning, Kind: ipc.AlertIncomplete})
	}
	return v
}

func deny(r ipc.Reason) ipc.Verdict {
	return ipc.Verdict{Decision: ipc.DecisionDeny, Reason: r}
}

// safePath re-applies the parser's naming rule to a path received over the
// socket before it is logged: any local process can send a check request,
// so its paths are not trusted to be free of content (rule 2).
func safePath(path string) string {
	parts := strings.Split(path, ".")
	for i, part := range parts {
		name, index, _ := strings.Cut(part, "[")
		if index != "" {
			index = "[" + index
			if !validIndexes(index) {
				index = ""
			}
		}
		if name != "<key>" && name != "<deep>" && pathSegment(name) == "<key>" {
			name = "<key>"
		}
		parts[i] = name + index
	}
	return strings.Join(parts, ".")
}

// validIndexes accepts a run of array indexes such as "[0][12]".
func validIndexes(s string) bool {
	for s != "" {
		end := strings.IndexByte(s, ']')
		if s[0] != '[' || end < 2 {
			return false
		}
		for _, c := range s[1:end] {
			if c < '0' || c > '9' {
				return false
			}
		}
		s = s[end+1:]
	}
	return true
}
