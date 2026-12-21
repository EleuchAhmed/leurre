// Package intercept analyzes agent hook events: it parses the hook payloads
// (hostile input, rule 6), decides what to inspect, checks tool calls and
// responses for trap values, tampering with Leurre and external images, and
// applies the fail behavior of D4 (D20, D25).
package intercept

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/EleuchAhmed/leurre/internal/ipc"
)

// Limits of a hook payload (D25).
const (
	// MaxPayloadBytes bounds what the hook reads from stdin. A Write of a
	// large file can be big; beyond this the payload cannot be parsed.
	MaxPayloadBytes = 8 << 20
	maxDepth        = 64
	maxTokens       = 1 << 20
	maxPathSegment  = 32
	// maxFieldPath keeps every path within the daemon's 256-byte limit.
	maxFieldPath = 240
)

// Parse errors. Their messages never contain payload content.
var (
	ErrTooLarge  = errors.New("hook payload exceeds size limit")
	ErrMalformed = errors.New("malformed hook payload")
)

// Event is a parsed hook payload, reduced to what Leurre inspects.
type Event struct {
	Kind ipc.Event
	Tool string // pre-tool-use only
	// Fields are the strings to inspect, with their JSON path: every string
	// and object key of tool_input, or last_assistant_message.
	Fields []ipc.CheckField
	// Complete is false when Fields were cut at ipc.MaxCheckBytes.
	Complete bool
	// FilePath is tool_input.file_path, kept whole outside the byte budget
	// so that the settings check cannot be dodged by padding (L12). With
	// duplicate keys the last one wins, as in the agent's JSON parsing.
	FilePath    string
	HasFilePath bool
}

// maxFilePath bounds FilePath (PATH_MAX); a longer one is kept cut and
// HasFilePath stays true, so callers treat it as unknown.
const maxFilePath = 4096

// maxPathBytes bounds the encoded size of all field paths (see parser).
const maxPathBytes = 160 << 10

// ParseHookInput reads one Claude Code hook payload of the given kind from r.
// Unknown top-level fields are ignored (Claude Code adds fields over time),
// but the fields Leurre relies on must appear once, with the right type.
// transcript_path is never followed (D20).
func ParseHookInput(ctx context.Context, r io.Reader, kind ipc.Event) (Event, error) {
	data, err := ReadPayload(ctx, r)
	if err != nil {
		return Event{}, err
	}
	return parse(ctx, data, kind)
}

// ReadPayload reads at most MaxPayloadBytes+1 from r and gives up when ctx
// ends, so a stdin that stays open cannot hold the hook past its budget.
// The reading goroutine is left behind in that case: the hook process exits
// right after.
func ReadPayload(ctx context.Context, r io.Reader) ([]byte, error) {
	type result struct {
		data []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		data, err := io.ReadAll(io.LimitReader(r, MaxPayloadBytes+1))
		done <- result{data, err}
	}()
	var data []byte
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("read hook payload: %w", ctx.Err())
	case res := <-done:
		if res.err != nil {
			return nil, fmt.Errorf("read hook payload: %w", res.err)
		}
		data = res.data
	}
	if len(data) > MaxPayloadBytes {
		return nil, ErrTooLarge
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("parse hook payload: %w", err)
	}
	return data, nil
}

func parse(ctx context.Context, data []byte, kind ipc.Event) (Event, error) {
	if !utf8.Valid(data) {
		return Event{}, fmt.Errorf("%w: invalid UTF-8", ErrMalformed)
	}
	p := &parser{ctx: ctx, dec: json.NewDecoder(bytes.NewReader(data)), budget: ipc.MaxCheckBytes, pathBudget: maxPathBytes}
	p.dec.UseNumber()
	ev := Event{Kind: kind, Complete: true}
	if tok, err := p.token(); err != nil || tok != json.Delim('{') {
		return Event{}, fmt.Errorf("%w: not a JSON object", ErrMalformed)
	}
	seen := map[string]bool{}
	var hookEvent string
	for p.dec.More() {
		tok, err := p.token()
		if err != nil {
			return Event{}, err
		}
		key, _ := tok.(string)
		switch key {
		case "hook_event_name", "tool_name", "tool_input", "last_assistant_message":
			if seen[key] {
				return Event{}, fmt.Errorf("%w: duplicate field %s", ErrMalformed, key)
			}
			seen[key] = true
		}
		switch {
		case key == "hook_event_name":
			if hookEvent, err = p.str(); err != nil {
				return Event{}, err
			}
		case key == "tool_name" && kind == ipc.EventPreToolUse:
			if ev.Tool, err = p.str(); err != nil {
				return Event{}, err
			}
		case key == "tool_input" && kind == ipc.EventPreToolUse:
			if err := p.collect("tool_input", 1); err != nil {
				return Event{}, err
			}
		case key == "last_assistant_message" && kind.IsResponse():
			s, err := p.str()
			if err != nil {
				return Event{}, err
			}
			p.add("last_assistant_message", s)
		default:
			if err := p.skip(1); err != nil {
				return Event{}, err
			}
		}
	}
	if _, err := p.token(); err != nil { // closing '}'
		return Event{}, err
	}
	if _, err := p.dec.Token(); !errors.Is(err, io.EOF) {
		return Event{}, fmt.Errorf("%w: trailing data", ErrMalformed)
	}
	if want := claudeEventName(kind); hookEvent != want {
		return Event{}, fmt.Errorf("%w: hook_event_name is not %s", ErrMalformed, want)
	}
	if kind == ipc.EventPreToolUse && (ev.Tool == "" || !seen["tool_input"]) {
		return Event{}, fmt.Errorf("%w: tool_name or tool_input missing", ErrMalformed)
	}
	if kind.IsResponse() && !seen["last_assistant_message"] {
		return Event{}, fmt.Errorf("%w: last_assistant_message missing", ErrMalformed)
	}
	ev.Fields = p.fields
	ev.Complete = !p.truncated
	ev.FilePath, ev.HasFilePath = p.filePath, p.hasFilePath
	return ev, nil
}

// claudeEventName is the hook_event_name Claude Code sends for kind.
func claudeEventName(kind ipc.Event) string {
	switch kind {
	case ipc.EventPreToolUse:
		return "PreToolUse"
	case ipc.EventStop:
		return "Stop"
	case ipc.EventSubagentStop:
		return "SubagentStop"
	default:
		return ""
	}
}

type parser struct {
	dec    *json.Decoder
	tokens int
	budget int // bytes of field values still accepted
	// pathBudget bounds the encoded size of paths and per-field overhead,
	// so that a full request always fits ipc.MaxLineBytes: 128 KiB of
	// values (171 KiB in base64) plus 160 KiB here stays far below 512 KiB.
	pathBudget int
	ctx        context.Context //nolint:containedctx // lives for one parse call
	truncated  bool
	fields     []ipc.CheckField

	filePath    string
	hasFilePath bool
}

func (p *parser) token() (json.Token, error) {
	if p.tokens++; p.tokens > maxTokens {
		return nil, fmt.Errorf("%w: too many elements", ErrMalformed)
	}
	if p.tokens%4096 == 0 {
		if err := p.ctx.Err(); err != nil {
			return nil, fmt.Errorf("parse hook payload: %w", err)
		}
	}
	tok, err := p.dec.Token()
	if err != nil {
		return nil, fmt.Errorf("%w: invalid JSON", ErrMalformed)
	}
	return tok, nil
}

func (p *parser) str() (string, error) {
	tok, err := p.token()
	if err != nil {
		return "", err
	}
	s, ok := tok.(string)
	if !ok {
		return "", fmt.Errorf("%w: string expected", ErrMalformed)
	}
	return s, nil
}

// add keeps a string to inspect, within the byte budget.
func (p *parser) add(path, value string) {
	if value == "" {
		return
	}
	// Encoded cost of the path: JSON escapes < and > as \u003c, \u003e;
	// 32 bytes cover the field's keys and punctuation.
	cost := len(path) + 5*strings.Count(path, "<") + 5*strings.Count(path, ">") + 32
	if len(p.fields) >= ipc.MaxCheckFields || p.budget <= 0 || cost > p.pathBudget {
		p.truncated = true
		return
	}
	if len(value) > p.budget {
		value = value[:p.budget]
		p.truncated = true
	}
	p.budget -= len(value)
	p.pathBudget -= cost
	p.fields = append(p.fields, ipc.CheckField{Path: path, Value: []byte(value)})
}

// collect walks one value and keeps every string and object key in it.
func (p *parser) collect(path string, depth int) error {
	if depth > maxDepth {
		return fmt.Errorf("%w: nested too deeply", ErrMalformed)
	}
	tok, err := p.token()
	if err != nil {
		return err
	}
	switch t := tok.(type) {
	case string:
		if path == "tool_input.file_path" {
			p.filePath, p.hasFilePath = t, true
			if len(t) > maxFilePath {
				p.filePath = t[:maxFilePath]
			}
		}
		p.add(path, t)
	case json.Number:
		p.add(path, t.String())
	case bool:
		p.add(path, strconv.FormatBool(t))
	case json.Delim:
		switch t {
		case '{':
			for p.dec.More() {
				key, err := p.str()
				if err != nil {
					return err
				}
				// A key can carry data too (MCP arguments are free-form).
				p.add(childPath(path, ".<key>"), key)
				if err := p.collect(childPath(path, "."+pathSegment(key)), depth+1); err != nil {
					return err
				}
			}
		case '[':
			for i := 0; p.dec.More(); i++ {
				if err := p.collect(childPath(path, "["+strconv.Itoa(i)+"]"), depth+1); err != nil {
					return err
				}
			}
		}
		if _, err := p.token(); err != nil { // closing delimiter
			return err
		}
	}
	return nil
}

// skip reads one value without keeping it, with the same bounds.
func (p *parser) skip(depth int) error {
	if depth > maxDepth {
		return fmt.Errorf("%w: nested too deeply", ErrMalformed)
	}
	tok, err := p.token()
	if err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	for p.dec.More() {
		if d == '{' {
			if _, err := p.str(); err != nil {
				return err
			}
		}
		if err := p.skip(depth + 1); err != nil {
			return err
		}
	}
	_, err = p.token()
	return err
}

// childPath appends seg to path, or marks the path as deep once it would
// pass maxFieldPath (the path must fit the daemon's limit; the value is
// still inspected).
func childPath(path, seg string) string {
	if len(path)+len(seg) <= maxFieldPath {
		return path + seg
	}
	if strings.HasSuffix(path, ".<deep>") {
		return path
	}
	return path + ".<deep>"
}

// pathSegment returns key if it looks like a field name, else "<key>". Paths
// are logged, so they must never carry content: only short names made of
// lowercase letters and underscores are kept. Trap values always contain a
// digit or a capital letter (M4), so they never look like a field name. The
// key itself is always inspected as a value.
func pathSegment(key string) string {
	ok := key != "" && len(key) <= maxPathSegment
	for i := 0; ok && i < len(key); i++ {
		c := key[i]
		ok = c == '_' || (c >= 'a' && c <= 'z')
	}
	if ok {
		return key
	}
	return "<key>"
}

// HookEventName returns the top-level hook_event_name of a payload, or ""
// if it cannot be read. Used only to pick the shape of an error answer.
func HookEventName(data []byte) string {
	var doc struct {
		HookEventName string `json:"hook_event_name"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return ""
	}
	return doc.HookEventName
}
