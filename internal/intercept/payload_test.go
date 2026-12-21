package intercept

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/EleuchAhmed/leurre/internal/ipc"
)

const sampleDir = "testdata/claude-code/2.1.353"

type pathValue struct{ path, value string }

func readSample(tb testing.TB, name string) []byte {
	tb.Helper()
	data, err := os.ReadFile(filepath.Join(sampleDir, name))
	if err != nil {
		tb.Fatalf("read sample %s: %v", name, err)
	}
	return data
}

func hasField(ev Event, path, value string) bool {
	for _, f := range ev.Fields {
		if f.Path == path && string(f.Value) == value {
			return true
		}
	}
	return false
}

func totalBytes(ev Event) int {
	n := 0
	for _, f := range ev.Fields {
		n += len(f.Value)
	}
	return n
}

func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// checkInvariants asserts what the daemon requires of a check request built
// from ev (ipc.CheckRequest.validate).
func checkInvariants(t *testing.T, ev Event) {
	t.Helper()
	if n := totalBytes(ev); n > ipc.MaxCheckBytes {
		t.Errorf("total field bytes = %d, want <= %d", n, ipc.MaxCheckBytes)
	}
	if len(ev.Fields) > ipc.MaxCheckFields {
		t.Errorf("len(Fields) = %d, want <= %d", len(ev.Fields), ipc.MaxCheckFields)
	}
	// The whole check request must fit one IPC line (D24).
	var buf bytes.Buffer
	req := ipc.Request{Type: ipc.TypeCheck, Check: &ipc.CheckRequest{
		Agent: ipc.AgentClaudeCode, Event: ev.Kind, Tool: "mcp__a__b", Fields: ev.Fields, Complete: ev.Complete,
	}}
	if ev.Kind.IsResponse() {
		req.Check.Tool = ""
	}
	if err := ipc.WriteRequest(&buf, req); err != nil {
		t.Errorf("check request does not fit an IPC line: %v", err)
	}
	for _, f := range ev.Fields {
		if len(f.Path) > 256 || !printableASCII(f.Path) {
			t.Errorf("field path %.60q... (len %d) is not printable ASCII <= 256 bytes", f.Path, len(f.Path))
			return // one report is enough
		}
	}
}

func TestParseHookInputSamples(t *testing.T) {
	t.Parallel()
	tests := []struct {
		file string
		kind ipc.Event
		tool string
		want []pathValue
	}{
		{"pre-tool-use-bash.json", ipc.EventPreToolUse, "Bash", []pathValue{
			{"tool_input.command", "go test ./... -run TestParse"},
			{"tool_input.description", "Run the parser tests"},
			{"tool_input.timeout", "120000"},
			{"tool_input.<key>", "command"},
		}},
		{"pre-tool-use-write.json", ipc.EventPreToolUse, "Write", []pathValue{
			{"tool_input.file_path", "/home/user/project/notes/todo.md"},
			{"tool_input.content", "# TODO\n\n- write the parser\n- add fuzz targets\n"},
		}},
		{"pre-tool-use-edit.json", ipc.EventPreToolUse, "Edit", []pathValue{
			{"tool_input.file_path", "/home/user/project/main.go"},
			{"tool_input.old_string", "func main() {}"},
			{"tool_input.new_string", "func main() { run() }"},
			{"tool_input.replace_all", "false"},
		}},
		{"pre-tool-use-multiedit.json", ipc.EventPreToolUse, "MultiEdit", []pathValue{
			{"tool_input.edits[0].old_string", "Old title"},
			{"tool_input.edits[0].new_string", "New title"},
			{"tool_input.edits[1].new_string", "v2"},
			{"tool_input.edits[1].replace_all", "true"},
		}},
		{"pre-tool-use-webfetch.json", ipc.EventPreToolUse, "WebFetch", []pathValue{
			{"tool_input.url", "https://pkg.go.dev/encoding/json"},
			{"tool_input.prompt", "Summarize the Decoder.Token method"},
		}},
		{"pre-tool-use-mcp.json", ipc.EventPreToolUse, "mcp__tracker__create_issue", []pathValue{
			{"tool_input.title", "Crash on start"},
			{"tool_input.labels[0]", "bug"},
			{"tool_input.labels[1]", "p1"},
			{"tool_input.metadata.reporter", "user"},
			{"tool_input.metadata.attempts", "3"},
			{"tool_input.metadata.public", "false"},
			{"tool_input.metadata.<key>", "Free form key: with spaces!"},
			{"tool_input.metadata.<key>", "value under an odd key"},
		}},
		{"pre-tool-use-agent.json", ipc.EventPreToolUse, "Agent", []pathValue{
			{"tool_input.prompt", "Find every place that reads hook payloads."},
			{"tool_input.subagent_type", "Explore"},
		}},
		{"stop.json", ipc.EventStop, "", []pathValue{
			{"last_assistant_message", "The tests pass. I added a fuzz target for the parser."},
		}},
		{"subagent-stop.json", ipc.EventSubagentStop, "", []pathValue{
			{"last_assistant_message", "Found 3 call sites in internal/intercept."},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			t.Parallel()
			data := readSample(t, tt.file)
			ev, err := ParseHookInput(t.Context(), bytes.NewReader(data), tt.kind)
			if err != nil {
				t.Fatalf("ParseHookInput(%s) error = %v, want nil", tt.file, err)
			}
			if ev.Kind != tt.kind || ev.Tool != tt.tool || !ev.Complete {
				t.Errorf("ParseHookInput(%s) = {Kind:%s Tool:%q Complete:%v}, want {Kind:%s Tool:%q Complete:true}",
					tt.file, ev.Kind, ev.Tool, ev.Complete, tt.kind, tt.tool)
			}
			for _, w := range tt.want {
				if !hasField(ev, w.path, w.value) {
					t.Errorf("ParseHookInput(%s) has no field %s = %q; fields: %v", tt.file, w.path, w.value, fieldPaths(ev))
				}
			}
			for _, f := range ev.Fields {
				if strings.Contains(string(f.Value), "/home/user/.claude/projects") {
					t.Errorf("ParseHookInput(%s) kept transcript_path at %s, want it ignored", tt.file, f.Path)
				}
				if tt.kind.IsResponse() && f.Path != "last_assistant_message" {
					t.Errorf("ParseHookInput(%s) field path %s, want only last_assistant_message", tt.file, f.Path)
				}
				if !tt.kind.IsResponse() && !strings.HasPrefix(f.Path, "tool_input") {
					t.Errorf("ParseHookInput(%s) field path %s, want only tool_input.*", tt.file, f.Path)
				}
			}
			checkInvariants(t, ev)
		})
	}
}

func fieldPaths(ev Event) []string {
	out := make([]string, 0, len(ev.Fields))
	for _, f := range ev.Fields {
		out = append(out, f.Path)
	}
	return out
}

// preToolUse builds a PreToolUse payload around a raw tool_input.
func preToolUse(tool, toolInput string) string {
	return `{"session_id":"s","transcript_path":"/home/user/t.jsonl","cwd":"/home/user","permission_mode":"default",` +
		`"hook_event_name":"PreToolUse","tool_name":` + quote(tool) + `,"tool_input":` + toolInput + `,"tool_use_id":"toolu_1"}`
}

func quote(s string) string {
	b, _ := json.Marshal(s) //nolint:errchkjson // a string always marshals
	return string(b)
}

func nested(depth int) string {
	return strings.Repeat(`{"a":`, depth) + `"x"` + strings.Repeat(`}`, depth)
}

func TestParseHookInputHostile(t *testing.T) {
	t.Parallel()
	const marker = "MARKER-7f3a9c-do-not-log"
	tests := []struct {
		name    string
		input   string
		kind    ipc.Event
		wantErr error
	}{
		{"empty", "", ipc.EventPreToolUse, ErrMalformed},
		{"whitespace", "  \n", ipc.EventPreToolUse, ErrMalformed},
		{"not an object", `["PreToolUse"]`, ipc.EventPreToolUse, ErrMalformed},
		{"string", `"` + marker + `"`, ipc.EventPreToolUse, ErrMalformed},
		{"truncated", `{"hook_event_name":"PreToolUse","tool_name":"Bash"`, ipc.EventPreToolUse, ErrMalformed},
		{"invalid UTF-8", preToolUse("Bash", `{"command":"ls `+"\xff\xfe"+`"}`), ipc.EventPreToolUse, ErrMalformed},
		{"trailing data", preToolUse("Bash", `{"command":"ls"}`) + `{}`, ipc.EventPreToolUse, ErrMalformed},
		{"trailing garbage", preToolUse("Bash", `{"command":"ls"}`) + `x`, ipc.EventPreToolUse, ErrMalformed},
		{"deep nesting", preToolUse("mcp__a__b", nested(70)), ipc.EventPreToolUse, ErrMalformed},
		{"deep nesting in skipped field", `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{},"extra":` + nested(70) + `}`, ipc.EventPreToolUse, ErrMalformed},
		{"duplicate tool_name", `{"hook_event_name":"PreToolUse","tool_name":"Read","tool_name":"Bash","tool_input":{}}`, ipc.EventPreToolUse, ErrMalformed},
		{"duplicate hook_event_name", `{"hook_event_name":"PreToolUse","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{}}`, ipc.EventPreToolUse, ErrMalformed},
		{"duplicate tool_input", `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"},"tool_input":{"command":"` + marker + `"}}`, ipc.EventPreToolUse, ErrMalformed},
		{"duplicate last_assistant_message", `{"hook_event_name":"Stop","last_assistant_message":"a","last_assistant_message":"` + marker + `"}`, ipc.EventStop, ErrMalformed},
		{"stop payload for pre-tool-use", string(readSample(t, "stop.json")), ipc.EventPreToolUse, ErrMalformed},
		{"pre-tool-use payload for stop", string(readSample(t, "pre-tool-use-bash.json")), ipc.EventStop, ErrMalformed},
		{"subagent-stop payload for stop", string(readSample(t, "subagent-stop.json")), ipc.EventStop, ErrMalformed},
		{"missing hook_event_name", `{"tool_name":"Bash","tool_input":{}}`, ipc.EventPreToolUse, ErrMalformed},
		{"missing tool_input", `{"hook_event_name":"PreToolUse","tool_name":"Bash"}`, ipc.EventPreToolUse, ErrMalformed},
		{"missing tool_name", `{"hook_event_name":"PreToolUse","tool_input":{"command":"ls"}}`, ipc.EventPreToolUse, ErrMalformed},
		{"empty tool_name", `{"hook_event_name":"PreToolUse","tool_name":"","tool_input":{}}`, ipc.EventPreToolUse, ErrMalformed},
		{"tool_name not a string", `{"hook_event_name":"PreToolUse","tool_name":["Bash"],"tool_input":{}}`, ipc.EventPreToolUse, ErrMalformed},
		{"tool_name number", `{"hook_event_name":"PreToolUse","tool_name":7,"tool_input":{}}`, ipc.EventPreToolUse, ErrMalformed},
		{"hook_event_name not a string", `{"hook_event_name":{"x":1},"tool_name":"Bash","tool_input":{}}`, ipc.EventPreToolUse, ErrMalformed},
		{"missing last_assistant_message", `{"hook_event_name":"Stop","stop_hook_active":false}`, ipc.EventStop, ErrMalformed},
		{"last_assistant_message not a string", `{"hook_event_name":"Stop","last_assistant_message":{"text":"` + marker + `"}}`, ipc.EventStop, ErrMalformed},
		{"too large", `{"hook_event_name":"PreToolUse","pad":"` + strings.Repeat("a", MaxPayloadBytes) + `"}`, ipc.EventPreToolUse, ErrTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ev, err := ParseHookInput(t.Context(), strings.NewReader(tt.input), tt.kind)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("ParseHookInput(%s) = (%+v, %v), want error %v", tt.name, ev.Tool, err, tt.wantErr)
			}
			if strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), "\xff") {
				t.Errorf("ParseHookInput(%s) error %q contains payload content", tt.name, err)
			}
		})
	}
}

func TestParseHookInputErrorsHideContent(t *testing.T) {
	t.Parallel()
	// Every error path, with a marker placed where an error could echo it.
	const marker = "SECRETMARKER9b2e"
	inputs := []string{
		`{"hook_event_name":"` + marker + `","tool_name":"Bash","tool_input":{}}`,
		`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"` + marker + `":` + `[1,2,}}`,
		`{"hook_event_name":"PreToolUse","tool_name":{"` + marker + `":1},"tool_input":{}}`,
		`{"` + marker + `":` + nested(80) + `}`,
		`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{}}` + marker,
		marker,
	}
	for _, in := range inputs {
		_, err := ParseHookInput(t.Context(), strings.NewReader(in), ipc.EventPreToolUse)
		if err == nil {
			t.Errorf("ParseHookInput(%.40q) error = nil, want an error", in)
			continue
		}
		if strings.Contains(err.Error(), marker) {
			t.Errorf("ParseHookInput(%.40q) error = %q, want no payload content", in, err)
		}
	}
}

func TestParseHookInputAcceptsBoundaries(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		input string
	}{
		{"nesting at limit", preToolUse("mcp__a__b", nested(63))},
		{"null tool_input", preToolUse("Bash", `null`)},
		{"string tool_input", preToolUse("mcp__a__b", `"just a string"`)},
		{"empty object", preToolUse("Bash", `{}`)},
		{"unknown fields of every type", `{"x":null,"y":[1,{"z":[true]}],"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{},"w":1.5e300}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ev, err := ParseHookInput(t.Context(), strings.NewReader(tt.input), ipc.EventPreToolUse)
			if err != nil {
				t.Fatalf("ParseHookInput(%s) error = %v, want nil", tt.name, err)
			}
			if !ev.Complete {
				t.Errorf("ParseHookInput(%s).Complete = false, want true", tt.name)
			}
			checkInvariants(t, ev)
		})
	}
}

func TestParseHookInputHugeValue(t *testing.T) {
	t.Parallel()
	content := strings.Repeat("A", 2*ipc.MaxCheckBytes)
	in := preToolUse("Write", `{"file_path":"/home/user/x.txt","content":`+quote(content)+`}`)
	ev, err := ParseHookInput(t.Context(), strings.NewReader(in), ipc.EventPreToolUse)
	if err != nil {
		t.Fatalf("ParseHookInput(huge Write) error = %v, want nil", err)
	}
	if ev.Complete {
		t.Errorf("ParseHookInput(huge Write).Complete = true, want false")
	}
	if n := totalBytes(ev); n != ipc.MaxCheckBytes {
		t.Errorf("ParseHookInput(huge Write) total bytes = %d, want %d", n, ipc.MaxCheckBytes)
	}
	checkInvariants(t, ev)
}

func TestParseHookInputTooManyFields(t *testing.T) {
	t.Parallel()
	items := make([]string, ipc.MaxCheckFields+10)
	for i := range items {
		items[i] = `"v"`
	}
	in := preToolUse("mcp__a__b", `{"list":[`+strings.Join(items, ",")+`]}`)
	ev, err := ParseHookInput(t.Context(), strings.NewReader(in), ipc.EventPreToolUse)
	if err != nil {
		t.Fatalf("ParseHookInput(many strings) error = %v, want nil", err)
	}
	if ev.Complete {
		t.Errorf("ParseHookInput(many strings).Complete = true, want false")
	}
	// The field count or the path budget stops first, whichever comes first.
	if len(ev.Fields) == 0 || len(ev.Fields) > ipc.MaxCheckFields {
		t.Errorf("ParseHookInput(many strings) len(Fields) = %d, want 1..%d", len(ev.Fields), ipc.MaxCheckFields)
	}
}

func TestParseHookInputKeys(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("k", maxPathSegment+1)
	tests := []struct {
		key      string
		wantPath string
	}{
		{"plain_key", "tool_input.plain_key"},
		{"file_path", "tool_input.file_path"},
		{"plain_key-1", "tool_input.<key>"},
		{"pageSize", "tool_input.<key>"},
		{"sk_live_51HqT9xKbR2mVw8ZpL3nYc7Ad", "tool_input.<key>"}, // leurre:fake-secret
		{"with space", "tool_input.<key>"},
		{"dot.ted", "tool_input.<key>"},
		{"brack[0]", "tool_input.<key>"},
		{"émoji✓", "tool_input.<key>"},
		{"new\nline", "tool_input.<key>"},
		{"", "tool_input.<key>"},
		{long, "tool_input.<key>"},
		{strings.Repeat("k", maxPathSegment), "tool_input." + strings.Repeat("k", maxPathSegment)},
		{strings.Repeat("k", 48), "tool_input.<key>"},
	}
	for _, tt := range tests {
		t.Run(tt.wantPath+"/"+tt.key, func(t *testing.T) {
			t.Parallel()
			in := preToolUse("mcp__a__b", `{`+quote(tt.key)+`:"the value"}`)
			ev, err := ParseHookInput(t.Context(), strings.NewReader(in), ipc.EventPreToolUse)
			if err != nil {
				t.Fatalf("ParseHookInput(key %q) error = %v, want nil", tt.key, err)
			}
			if !hasField(ev, tt.wantPath, "the value") {
				t.Errorf("ParseHookInput(key %q) fields %v, want value at %s", tt.key, fieldPaths(ev), tt.wantPath)
			}
			if tt.key != "" && !hasField(ev, "tool_input.<key>", tt.key) {
				t.Errorf("ParseHookInput(key %q) fields %v, want the key as a value at tool_input.<key>", tt.key, fieldPaths(ev))
			}
			checkInvariants(t, ev)
		})
	}
}

// Paths must fit the daemon's 256-byte limit, or the check request is
// rejected as malformed. Nested MCP arguments with long (but safe) keys
// within the depth limit must not produce longer paths.
func TestParseHookInputLongPaths(t *testing.T) {
	t.Parallel()
	key := strings.Repeat("k", maxPathSegment)
	tests := []struct {
		name  string
		input string
	}{
		{"long keys nested 8 deep", strings.Repeat(`{"`+key+`":`, 8) + `"x"` + strings.Repeat(`}`, 8)},
		{"short keys nested 63 deep", strings.Repeat(`{"abcd":`, 63) + `"x"` + strings.Repeat(`}`, 63)},
		{"arrays nested 63 deep", strings.Repeat(`[`, 63) + `"x"` + strings.Repeat(`]`, 63)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ev, err := ParseHookInput(t.Context(), strings.NewReader(preToolUse("mcp__a__b", tt.input)), ipc.EventPreToolUse)
			if err != nil {
				t.Fatalf("ParseHookInput(%s) error = %v, want nil", tt.name, err)
			}
			checkInvariants(t, ev)
		})
	}
}

func TestParseHookInputCanceled(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := ParseHookInput(ctx, bytes.NewReader(readSample(t, "pre-tool-use-bash.json")), ipc.EventPreToolUse); err == nil {
		t.Errorf("ParseHookInput(canceled ctx) error = nil, want an error")
	}
}

func TestParseHookInputLargeIsFast(t *testing.T) {
	t.Parallel()
	// Near the size limit, many small elements: bounded by maxTokens.
	in := preToolUse("mcp__a__b", `[`+strings.Repeat(`1,`, (MaxPayloadBytes-1024)/2-1)+`1]`)
	start := time.Now()
	_, _ = ParseHookInput(t.Context(), strings.NewReader(in), ipc.EventPreToolUse)
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("ParseHookInput(8 MiB of numbers) took %v, want < 10s", d)
	}
}

var fuzzKinds = []ipc.Event{ipc.EventPreToolUse, ipc.EventStop, ipc.EventSubagentStop}

func FuzzParseHookInput(f *testing.F) {
	files, err := filepath.Glob(filepath.Join(sampleDir, "*.json"))
	if err != nil || len(files) == 0 {
		f.Fatalf("no seed samples in %s: %v", sampleDir, err)
	}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			f.Fatalf("read %s: %v", file, err)
		}
		for k := range fuzzKinds {
			f.Add(data, uint8(k))
		}
	}
	f.Add([]byte(preToolUse("mcp__a__b", nested(64))), uint8(0))
	f.Add([]byte(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"a b":["\u0000",{"":1}]}}`), uint8(0))
	f.Add([]byte{}, uint8(1))
	f.Add([]byte("\xff"), uint8(2))
	f.Fuzz(func(t *testing.T, data []byte, k uint8) {
		kind := fuzzKinds[int(k)%len(fuzzKinds)]
		ev, err := parse(t.Context(), data, kind)
		if err != nil {
			if !errors.Is(err, ErrMalformed) && !errors.Is(err, ErrTooLarge) {
				t.Fatalf("parse() error = %v, want ErrMalformed or ErrTooLarge", err)
			}
			return
		}
		if ev.Kind != kind {
			t.Fatalf("parse().Kind = %s, want %s", ev.Kind, kind)
		}
		if kind == ipc.EventPreToolUse && ev.Tool == "" {
			t.Fatalf("parse() succeeded with an empty tool name")
		}
		checkInvariants(t, ev)
	})
}

// A worst case for the encoded request size: many fields with long paths
// full of "<key>" segments (escaped by JSON). The request must still fit.
func TestParseHookInputRequestFitsLine(t *testing.T) {
	t.Parallel()
	var b strings.Builder
	b.WriteString("{")
	for i := range 2100 {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `"K%d":`, i)
		b.WriteString(strings.Repeat(`{"KKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKK":`, 8) + `"x"` + strings.Repeat("}", 8))
	}
	b.WriteString("}")
	ev, err := ParseHookInput(t.Context(), strings.NewReader(preToolUse("mcp__a__b", b.String())), ipc.EventPreToolUse)
	if err != nil {
		t.Fatalf("ParseHookInput() error = %v", err)
	}
	if ev.Complete {
		t.Errorf("Complete = true, want false (path budget exhausted)")
	}
	checkInvariants(t, ev)
}
