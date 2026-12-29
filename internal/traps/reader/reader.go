// Package reader identifies the process that reads a trap file and walks up
// to the AI agent that started it (D6). It reads /proc only, while the FUSE
// request is held, so the reader is still alive.
//
// Names are claims, not proof: a process of the same user can rename itself
// or copy another program's command line.
package reader

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	maxDepth   = 64       // parents followed
	maxProc    = 16 << 10 // bytes read from one /proc file
	maxArgs    = 4        // leading arguments kept, enough to name a script
	maxText    = 256      // bytes kept of a name, path or argument
	maxLookups = 8        // concurrent lookups; more are answered "unknown"

	// DefaultTimeout bounds how long a read is held for identification.
	DefaultTimeout = 250 * time.Millisecond
)

// Agent is a known AI agent.
type Agent string

// Agents (v0).
const (
	AgentNone       Agent = ""
	AgentClaudeCode Agent = "claude-code"
	AgentCodex      Agent = "codex"
)

// Class sorts readers for display. Reading a trap is information, not an
// alert (L6), except for StartedByAgent.
type Class string

// Classes.
const (
	ClassUnknown Class = "unknown" // the reader could not be identified
	ClassAgent   Class = "agent"   // an AI agent is the reader or an ancestor
	ClassBenign  Class = "benign"  // a known indexer, backup, antivirus or search tool, no agent above
	ClassOther   Class = "other"
)

// Process is one process of the chain. Args can hold a real secret passed on
// a command line, so it is never formatted or serialized (rule 1).
type Process struct {
	PID   int
	Name  string // comm
	Exe   string // empty if not readable (another user's process)
	Args  []string
	Start uint64 // clock ticks since boot, tells a reused PID apart
}

// Format implements fmt.Formatter for every verb, without the arguments.
func (p Process) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprintf(f, "process %d (%q)", p.PID, p.Name)
}

// MarshalJSON refuses, so that arguments never reach a JSON log or report.
func (p Process) MarshalJSON() ([]byte, error) {
	return nil, errors.New("process details cannot be serialized")
}

// Reader is who read a trap.
type Reader struct {
	Class Class
	Agent Agent
	// Chain goes from the reader up to the agent, or up to the last process
	// that could be read when there is no agent.
	Chain []Process
	// Partial: the chain stopped early (dead or reused parent, depth).
	Partial bool
}

// StartedByAgent reports whether the reader is a program that an agent
// started, such as a shell command: it can send what it reads at once, and
// no tool call then holds the value (A1, D37). The agent's own reads do not
// count, nor do searches, which often cross a whole directory tree (L6).
func (r Reader) StartedByAgent() bool {
	return r.Agent != AgentNone && len(r.Chain) > 1 &&
		(!isBenign(r.Chain[0]) || !slices.Contains(searches, path.Base(r.Chain[0].Exe)))
}

// LogValue implements slog.LogValuer: names and PIDs, no arguments.
func (r Reader) LogValue() slog.Value {
	attrs := []slog.Attr{slog.String("class", string(r.Class))}
	if r.Agent != AgentNone {
		attrs = append(attrs, slog.String("agent", string(r.Agent)))
	}
	if len(r.Chain) > 0 {
		attrs = append(attrs, slog.Int("pid", r.Chain[0].PID), slog.String("name", r.Chain[0].Name))
	}
	if r.Partial {
		attrs = append(attrs, slog.Bool("partial", true))
	}
	return slog.GroupValue(attrs...)
}

// Identifier looks readers up. The zero value is not usable: see New.
type Identifier struct {
	proc    string
	timeout time.Duration
	slots   chan struct{}
}

// New returns an Identifier on /proc.
func New() *Identifier { return newAt("/proc", DefaultTimeout) }

func newAt(proc string, timeout time.Duration) *Identifier {
	return &Identifier{proc: proc, timeout: timeout, slots: make(chan struct{}, maxLookups)}
}

// Identify resolves the thread tid given by FUSE. It always answers within
// the timeout: a stuck or flooded lookup gives ClassUnknown, so a reader is
// never blocked for long (L13).
func (id *Identifier) Identify(ctx context.Context, tid uint32) Reader {
	unknown := Reader{Class: ClassUnknown}
	if tid == 0 { // reader in another PID namespace (sandbox, container)
		return unknown
	}
	select {
	case id.slots <- struct{}{}:
	default:
		return unknown
	}
	// Canceled here, never by the lookup: an answer and the end of ctx would
	// then be ready together, and select could drop the answer.
	ctx, cancel := context.WithTimeout(ctx, id.timeout)
	defer cancel()
	done := make(chan Reader, 1)
	go func() {
		defer func() { <-id.slots }()
		done <- id.lookup(ctx, int(tid))
	}()
	select {
	case r := <-done:
		return r
	case <-ctx.Done():
		return unknown
	}
}

func (id *Identifier) lookup(ctx context.Context, tid int) Reader {
	st, err := id.status(tid)
	if err != nil {
		return Reader{Class: ClassUnknown}
	}
	var r Reader
	pid := st.tgid
	for {
		if ctx.Err() != nil || len(r.Chain) == maxDepth {
			r.Partial = true
			break
		}
		p, ppid, err := id.process(pid)
		if err != nil {
			r.Partial = true
			break
		}
		// A parent is older than its child. A younger one reuses the PID.
		if n := len(r.Chain); n > 0 && p.Start > r.Chain[n-1].Start {
			r.Partial = true
			break
		}
		r.Chain = append(r.Chain, p)
		if r.Agent = agentOf(p); r.Agent != AgentNone || ppid == 0 {
			break
		}
		pid = ppid
	}
	r.Class = classify(r)
	return r
}

func classify(r Reader) Class {
	switch {
	case len(r.Chain) == 0:
		return ClassUnknown
	case r.Agent != AgentNone:
		return ClassAgent
	case isBenign(r.Chain[0]) && !r.Partial: // an unseen parent could be an agent
		return ClassBenign
	}
	return ClassOther
}

// process reads one process and its parent's PID.
func (id *Identifier) process(pid int) (Process, int, error) {
	st, err := id.status(pid)
	if err != nil {
		return Process{}, 0, err
	}
	b, err := id.read(pid, "stat")
	if err != nil {
		return Process{}, 0, err
	}
	start, err := parseStart(b)
	if err != nil {
		return Process{}, 0, err
	}
	p := Process{PID: pid, Name: st.name, Start: start}
	// The executable and arguments are not readable for every process.
	if exe, err := os.Readlink(filepath.Join(id.proc, strconv.Itoa(pid), "exe")); err == nil {
		p.Exe = clip(strings.TrimSuffix(exe, " (deleted)"))
	}
	if b, err := id.read(pid, "cmdline"); err == nil {
		p.Args = parseArgs(b)
	}
	return p, st.ppid, nil
}

func (id *Identifier) status(pid int) (status, error) {
	b, err := id.read(pid, "status")
	if err != nil {
		return status{}, err
	}
	return parseStatus(b)
}

func (id *Identifier) read(pid int, name string) ([]byte, error) {
	f, err := os.Open(filepath.Join(id.proc, strconv.Itoa(pid), name)) //nolint:gosec // fixed names under /proc
	if err != nil {
		return nil, fmt.Errorf("read process: %w", err)
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxProc))
	if err != nil {
		return nil, fmt.Errorf("read process: %w", err)
	}
	return b, nil
}

var errProc = errors.New("malformed /proc entry")

type status struct {
	name       string
	tgid, ppid int
}

// parseStatus reads /proc/<pid>/status. The kernel escapes newlines in Name.
func parseStatus(b []byte) (status, error) {
	s := status{tgid: -1, ppid: -1}
	for line := range strings.Lines(string(b)) {
		k, v, _ := strings.Cut(strings.TrimSuffix(line, "\n"), ":")
		v = strings.TrimSpace(v)
		var err error
		switch k {
		case "Name":
			s.name = clip(v)
		case "Tgid":
			s.tgid, err = strconv.Atoi(v)
		case "PPid":
			s.ppid, err = strconv.Atoi(v)
		}
		if err != nil {
			return status{}, errProc
		}
	}
	if s.tgid <= 0 || s.ppid < 0 {
		return status{}, errProc
	}
	return s, nil
}

// parseStart returns field 22 of /proc/<pid>/stat. The name in field 2 can
// hold spaces and parentheses, so fields are counted after the last ")".
func parseStart(b []byte) (uint64, error) {
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0, errProc
	}
	f := strings.Fields(s[i+1:])
	if len(f) < 20 {
		return 0, errProc
	}
	n, err := strconv.ParseUint(f[19], 10, 64)
	if err != nil {
		return 0, errProc
	}
	return n, nil
}

func parseArgs(b []byte) []string {
	var out []string
	for a := range strings.SplitSeq(string(b), "\x00") {
		if a == "" || len(out) == maxArgs {
			break
		}
		out = append(out, clip(a))
	}
	return out
}

func clip(s string) string {
	if len(s) > maxText {
		s = s[:maxText]
	}
	return strings.ToValidUTF8(s, "?")
}

// agentOf recognizes an agent by its install path, its name, or the script
// an interpreter runs. The native Claude Code executable is named after its
// version (.../claude/versions/2.1.355), so the base name is not enough.
func agentOf(p Process) Agent {
	for _, a := range []struct {
		agent Agent
		name  string
		paths []string
	}{
		{AgentClaudeCode, "claude", []string{"/claude/versions/", "/@anthropic-ai/claude-code/"}},
		{AgentCodex, "codex", []string{"/@openai/codex/"}},
	} {
		candidates := []string{p.Exe}
		if len(p.Args) > 0 {
			candidates = append(candidates, p.Args[0])
		}
		if len(p.Args) > 1 && slices.Contains([]string{"node", "nodejs", "bun"}, path.Base(p.Exe)) {
			candidates = append(candidates, p.Args[1])
		}
		if p.Name == a.name {
			return a.agent
		}
		for _, c := range candidates {
			if path.Base(c) == a.name {
				return a.agent
			}
			for _, sub := range a.paths {
				if strings.Contains(c, sub) {
					return a.agent
				}
			}
		}
	}
	return AgentNone
}

// benign lists programs that read every file as their normal job (L6):
// indexers, backup tools, antivirus, and searches typed by the user.
var benign = append([]string{
	"tracker-miner-fs-3", "tracker-extract-3", "localsearch-3", "localsearch-extractor-3",
	"baloo_file", "baloo_file_extractor", "updatedb", "updatedb.plocate", "updatedb.mlocate",
	"restic", "borg", "rsync", "duplicity", "deja-dup", "timeshift", "tar",
	"clamscan", "clamdscan", "clamd",
}, searches...)

var searches = []string{"grep", "rg", "ugrep", "ag", "ack"}

// isBenign requires a system path: a program of the user's own directories
// can take any name.
func isBenign(p Process) bool {
	return (strings.HasPrefix(p.Exe, "/usr/") || strings.HasPrefix(p.Exe, "/bin/")) &&
		!strings.HasPrefix(p.Exe, "/usr/local/") && slices.Contains(benign, path.Base(p.Exe))
}
