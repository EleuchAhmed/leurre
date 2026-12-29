package reader

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type fake struct {
	pid, tgid, ppid int
	name, exe       string
	args            []string
	start           uint64
}

func fakeProc(t *testing.T, ps ...fake) *Identifier {
	t.Helper()
	root := t.TempDir()
	for _, p := range ps {
		d := filepath.Join(root, strconv.Itoa(p.pid))
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if p.tgid == 0 {
			p.tgid = p.pid
		}
		files := map[string]string{
			"status":  fmt.Sprintf("Name:\t%s\nUmask:\t0022\nTgid:\t%d\nPid:\t%d\nPPid:\t%d\n", p.name, p.tgid, p.pid, p.ppid),
			"stat":    fmt.Sprintf("%d (%s) S %d %s%d 0 0\n", p.pid, p.name, p.ppid, strings.Repeat("0 ", 17), p.start),
			"cmdline": strings.Join(p.args, "\x00") + "\x00",
		}
		for n, c := range files {
			if err := os.WriteFile(filepath.Join(d, n), []byte(c), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if p.exe != "" {
			if err := os.Symlink(p.exe, filepath.Join(d, "exe")); err != nil {
				t.Fatal(err)
			}
		}
	}
	return newAt(root, 5*time.Second)
}

var (
	initP  = fake{pid: 1, name: "systemd", start: 1}
	shell  = fake{pid: 10, ppid: 1, name: "bash", exe: "/usr/bin/bash", args: []string{"-bash"}, start: 10}
	claude = fake{pid: 20, ppid: 10, name: "claude", exe: "/home/u/.local/share/claude/versions/2.1.355", args: []string{"claude"}, start: 20}
)

func child(parent, start int, exe string, args ...string) fake {
	return fake{pid: 30, ppid: parent, name: filepath.Base(exe), exe: exe, args: args, start: uint64(start)}
}

func TestIdentify(t *testing.T) {
	t.Parallel()
	renamed := claude
	renamed.name = "worker"
	node := fake{pid: 20, ppid: 10, name: "node", exe: "/usr/bin/node", args: []string{"node", "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js"}, start: 20}
	codex := fake{pid: 20, ppid: 10, name: "codex", exe: "/usr/local/bin/codex", start: 20}
	tests := []struct {
		name    string
		procs   []fake
		tid     uint32
		class   Class
		agent   Agent
		pids    []int
		partial bool
	}{
		{"cat under claude", []fake{initP, shell, claude, child(20, 30, "/usr/bin/cat", "cat", "x")}, 30, ClassAgent, AgentClaudeCode, []int{30, 20}, false},
		{"version-named executable", []fake{initP, shell, renamed, child(20, 30, "/usr/bin/cat")}, 30, ClassAgent, AgentClaudeCode, []int{30, 20}, false},
		{"claude run by node", []fake{initP, shell, node, child(20, 30, "/usr/bin/cat")}, 30, ClassAgent, AgentClaudeCode, []int{30, 20}, false},
		{"codex", []fake{initP, shell, codex, child(20, 30, "/usr/bin/cat")}, 30, ClassAgent, AgentCodex, []int{30, 20}, false},
		{"agent itself, from a thread", []fake{initP, shell, claude, {pid: 25, tgid: 20, ppid: 10, name: "pool", start: 25}}, 25, ClassAgent, AgentClaudeCode, []int{20}, false},
		{"grep by the user", []fake{initP, shell, child(10, 30, "/usr/bin/grep", "grep", "-r", "x")}, 30, ClassBenign, AgentNone, []int{30, 10, 1}, false},
		{"grep under claude is not benign", []fake{initP, shell, claude, child(20, 30, "/usr/bin/grep")}, 30, ClassAgent, AgentClaudeCode, []int{30, 20}, false},
		{"fake restic in home", []fake{initP, shell, child(10, 30, "/home/u/bin/restic")}, 30, ClassOther, AgentNone, []int{30, 10, 1}, false},
		{"cat by the user", []fake{initP, shell, child(10, 30, "/usr/bin/cat")}, 30, ClassOther, AgentNone, []int{30, 10, 1}, false},
		{"dead parent", []fake{initP, child(20, 30, "/usr/bin/grep")}, 30, ClassOther, AgentNone, []int{30}, true},
		{"reused parent PID", []fake{initP, {pid: 20, ppid: 1, name: "claude", start: 99}, child(20, 30, "/usr/bin/cat")}, 30, ClassOther, AgentNone, []int{30}, true},
		{"parent loop", []fake{{pid: 20, ppid: 30, name: "a", start: 5}, {pid: 30, ppid: 20, name: "b", start: 5}}, 30, ClassOther, AgentNone, nil, true},
		{"other namespace", []fake{initP}, 0, ClassUnknown, AgentNone, []int{}, false},
		{"reader gone", []fake{initP}, 30, ClassUnknown, AgentNone, []int{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := fakeProc(t, tt.procs...).Identify(t.Context(), tt.tid)
			pids := []int{}
			for _, p := range r.Chain {
				pids = append(pids, p.PID)
			}
			if tt.pids == nil { // only the depth limit matters
				if len(pids) != maxDepth {
					t.Errorf("chain of %d, want %d", len(pids), maxDepth)
				}
				tt.pids = pids
			}
			if r.Class != tt.class || r.Agent != tt.agent || r.Partial != tt.partial || !slices.Equal(pids, tt.pids) {
				t.Errorf("got class %s agent %q chain %v partial %v, want %s %q %v %v",
					r.Class, r.Agent, pids, r.Partial, tt.class, tt.agent, tt.pids, tt.partial)
			}
		})
	}
}

// TestIdentifySelf reads the real /proc, from a thread that is not the main
// one, as FUSE reports it.
func TestIdentifySelf(t *testing.T) {
	t.Parallel()
	tid := make(chan int)
	hold := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		tid <- unix.Gettid()
		<-hold
	}()
	r := New().Identify(t.Context(), uint32(<-tid))
	close(hold)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Chain) < 2 || r.Chain[0].PID != os.Getpid() || r.Chain[1].PID != os.Getppid() || r.Chain[0].Exe != clip(exe) {
		t.Errorf("chain %v, want this process and its parent", r.Chain)
	}
}

// TestIdentifyNeverDropsAnAnswer: a finished lookup is never reported as
// unknown because its own timer ended at the same moment.
func TestIdentifyNeverDropsAnAnswer(t *testing.T) {
	t.Parallel()
	id := fakeProc(t, initP, shell, claude)
	for i := range 3000 {
		if r := id.Identify(t.Context(), 20); r.Agent != AgentClaudeCode {
			t.Fatalf("lookup %d: class %s", i, r.Class)
		}
	}
}

// TestIdentifyBounded: a lookup that never ends must not hold the reader,
// and must not consume more than its slots.
func TestIdentifyBounded(t *testing.T) {
	t.Parallel()
	id := fakeProc(t)
	id.timeout = 50 * time.Millisecond
	d := filepath.Join(id.proc, "30")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(d, "status")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip(err)
	}
	begin := time.Now()
	for range maxLookups + 5 {
		if r := id.Identify(t.Context(), 30); r.Class != ClassUnknown {
			t.Fatalf("class %s", r.Class)
		}
	}
	if d := time.Since(begin); d > 3*time.Second {
		t.Errorf("took %v", d)
	}
	// Release the blocked goroutines.
	w, err := os.OpenFile(fifo, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)
	_ = w.Close()
}

// TestArgsNeverPrinted: a secret on a command line stays in memory (rule 1).
func TestArgsNeverPrinted(t *testing.T) {
	t.Parallel()
	const secret = "hunter2-password"
	r := Reader{Class: ClassOther, Chain: []Process{{PID: 3, Name: "curl", Args: []string{"curl", secret}}}}
	var out bytes.Buffer
	for _, v := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x"} {
		fmt.Fprintf(&out, v+v+v, r, r.Chain, r.Chain[0])
	}
	slog.New(slog.NewTextHandler(&out, nil)).Info("m", "r", r, "p", r.Chain[0], "c", r.Chain)
	slog.New(slog.NewJSONHandler(&out, nil)).Info("m", "r", r, "p", r.Chain[0], "c", r.Chain)
	if _, err := json.Marshal(r); err == nil {
		t.Error("reader was serialized")
	}
	if strings.Contains(out.String(), secret) || strings.Contains(out.String(), fmt.Sprintf("%x", secret)) {
		t.Error("an argument was printed")
	}
}

func FuzzParseProc(f *testing.F) {
	f.Add([]byte("Name:\ta\nTgid:\t1\nPPid:\t0\n"))
	f.Add([]byte("1 (a) b) S 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 7 0"))
	f.Add([]byte("node\x00/x/cli.js\x00"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if s, err := parseStatus(b); err == nil && (s.tgid <= 0 || s.ppid < 0 || len(s.name) > 3*maxText) {
			t.Errorf("bad status accepted: %+v", s)
		}
		_, _ = parseStart(b)
		if a := parseArgs(b); len(a) > maxArgs {
			t.Error("too many arguments")
		}
	})
}

func TestStartedByAgent(t *testing.T) {
	t.Parallel()
	claude := Process{Name: "claude", Exe: "/home/u/.local/share/claude/versions/2.1.358"}
	for name, tt := range map[string]struct {
		r    Reader
		want bool
	}{
		"the agent itself":   {Reader{Agent: AgentClaudeCode, Chain: []Process{claude}}, false},
		"a shell command":    {Reader{Agent: AgentClaudeCode, Chain: []Process{{Exe: "/usr/bin/cat"}, {Exe: "/usr/bin/bash"}, claude}}, true},
		"without a shell":    {Reader{Agent: AgentClaudeCode, Chain: []Process{{Exe: "/usr/bin/curl"}, claude}}, true},
		"a search":           {Reader{Agent: AgentClaudeCode, Chain: []Process{{Exe: "/usr/bin/grep"}, claude}}, false},
		"a false search":     {Reader{Agent: AgentClaudeCode, Chain: []Process{{Exe: "/home/u/grep"}, claude}}, true},
		"a copy to a server": {Reader{Agent: AgentClaudeCode, Chain: []Process{{Exe: "/usr/bin/rsync"}, claude}}, true},
		"no agent":           {Reader{Chain: []Process{{Exe: "/usr/bin/cat"}, {Exe: "/usr/bin/bash"}}}, false},
		"unknown":            {Reader{}, false},
	} {
		if got := tt.r.StartedByAgent(); got != tt.want {
			t.Errorf("%s: %v, want %v", name, got, tt.want)
		}
	}
}
