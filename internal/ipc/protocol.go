// Package ipc implements the communication between the Leurre daemon and its
// clients (the agent hook, `leurre status`): a Unix socket in
// $XDG_RUNTIME_DIR/leurre/, peer verification with SO_PEERCRED, and a
// line-delimited, versioned JSON protocol (D3, D24). There is no TCP and no
// HTTP anywhere (rule 3).
package ipc

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
	"unicode/utf8"
)

// Version is the only protocol version this build speaks.
const Version = 1

// MaxLineBytes bounds one protocol line, newline included. The hook bounds
// the payload it sends well below this (M3).
const MaxLineBytes = 512 << 10

// maxIDLen bounds the client-chosen request identifier.
const maxIDLen = 64

// RequestType names an operation of the protocol.
type RequestType string

// Request types known to this protocol version.
const (
	TypePing   RequestType = "ping"
	TypeStatus RequestType = "status"
	TypeCheck  RequestType = "check" // D25: analyze a hook event
)

// knownCode reports whether c is one of the codes of this protocol version.
func knownCode(c ErrorCode) bool {
	switch c {
	case CodeMalformed, CodeLineTooLong, CodeUnsupportedVersion, CodeUnknownType,
		CodePeerRejected, CodeBusy, CodeInternal:
		return true
	default:
		return false
	}
}

func (t RequestType) known() bool {
	switch t {
	case TypePing, TypeStatus, TypeCheck:
		return true
	default:
		return false
	}
}

// Request is one client request line.
type Request struct {
	V    int         `json:"v"`
	ID   string      `json:"id,omitempty"`
	Type RequestType `json:"type"`
	// Check is set for TypeCheck requests only.
	Check *CheckRequest `json:"check,omitempty"`
}

// Response is one daemon response line.
type Response struct {
	V       int      `json:"v"`
	ID      string   `json:"id,omitempty"`
	OK      bool     `json:"ok"`
	Status  *Status  `json:"status,omitempty"`
	Verdict *Verdict `json:"verdict,omitempty"`
	Error   *Error   `json:"error,omitempty"`
}

// Status describes the running daemon. It holds nothing sensitive.
type Status struct {
	Protocol      int       `json:"protocol"`
	Version       string    `json:"version"`
	PID           int       `json:"pid"`
	StartedAt     time.Time `json:"started_at"`
	UptimeSeconds int64     `json:"uptime_s"`
	PeerMode      PeerMode  `json:"peer_mode"`
	// KeyStorage is where the master key lives: "keyring", "file" (a
	// warning, D26), or "" when no key is loaded. Traps is the number of trap values registered.
	KeyStorage string `json:"key_storage"`
	Traps      int    `json:"traps"`
	// TrapFiles is how the trap files are served, "" from a daemon that has
	// none configured.
	TrapFiles TrapFiles `json:"trap_files,omitempty"`
	// History is whether events are recorded, "" from a daemon without a store.
	History History `json:"history,omitempty"`
	// Guard is nil from a daemon without one.
	Guard *GuardStatus `json:"guard,omitempty"`
}

// GuardStatus is the state of the anti-tampering (D33).
type GuardStatus struct {
	Hooks HookState `json:"hooks"` // "" before the first check
	// DisabledIn counts the project files that switch hooks off (L19).
	DisabledIn int `json:"disabled_in"`
	// LastHook is the last call of the hook since the daemon started: the
	// only proof that it really runs. Zero: none.
	LastHook time.Time `json:"last_hook,omitzero"`
	// LastDrift is the last comparison of the agents' configuration (D34).
	LastDrift time.Time `json:"last_drift,omitzero"`
	// Notify: alerts can be shown on the desktop.
	Notify bool `json:"notify"`
	// Relay: this daemon has no desktop session (hardened mode). It counts
	// its alerts in Alerts, and `leurre watch` shows them.
	Relay  bool         `json:"relay,omitempty"`
	Alerts []AlertCount `json:"alerts,omitempty"`
}

// AlertCount is how often an alert was raised since the daemon started.
type AlertCount struct {
	Kind string `json:"kind"` // of the recorded event
	N    int    `json:"n"`
}

const maxAlertKinds = 64

// HookState is the state of Leurre's hook in Claude Code's settings.
type HookState string

// Hook states.
const (
	HooksOff     HookState = "off"     // never seen
	HooksOn      HookState = "on"      // on every event
	HooksPartial HookState = "partial" // not on every event
	HooksLost    HookState = "lost"    // removed, changed or overridden
)

func (g *GuardStatus) valid() bool {
	if g == nil {
		return true
	}
	if len(g.Alerts) > maxAlertKinds {
		return false
	}
	for _, a := range g.Alerts {
		if a.Kind == "" || !validID(a.Kind) || a.N < 0 {
			return false
		}
	}
	switch g.Hooks {
	case "", HooksOff, HooksOn, HooksPartial, HooksLost:
		return g.DisabledIn >= 0
	}
	return false
}

// History is the state of the event store (D31).
type History string

// History states.
const (
	HistoryOn     History = "on"
	HistoryFailed History = "failed" // events are detected but not recorded
)

func (h History) valid() bool { return h == "" || h == HistoryOn || h == HistoryFailed }

// TrapFiles is the state of the trap files (D28).
type TrapFiles string

// Trap file states.
const (
	TrapFilesOff      TrapFiles = "off"      // not enabled by the user
	TrapFilesFuse     TrapFiles = "fuse"     // readers are identified
	TrapFilesDegraded TrapFiles = "degraded" // reads seen, reader unknown
	TrapFilesLost     TrapFiles = "lost"     // stopped working: possible tampering
	TrapFilesFailed   TrapFiles = "failed"   // could not start
)

func (s TrapFiles) valid() bool {
	switch s {
	case "", TrapFilesOff, TrapFilesFuse, TrapFilesDegraded, TrapFilesLost, TrapFilesFailed:
		return true
	}
	return false
}

// PeerMode says which client UIDs the daemon accepts.
type PeerMode string

// Peer modes.
const (
	PeerSameUID   PeerMode = "same-uid"
	PeerAllowList PeerMode = "allow-list"
)

// ErrorCode is a stable, machine-readable error identifier.
type ErrorCode string

// Error codes sent by the daemon.
const (
	CodeMalformed          ErrorCode = "malformed"
	CodeLineTooLong        ErrorCode = "line_too_long"
	CodeUnsupportedVersion ErrorCode = "unsupported_version"
	CodeUnknownType        ErrorCode = "unknown_type"
	CodePeerRejected       ErrorCode = "peer_rejected"
	CodeBusy               ErrorCode = "busy"
	CodeInternal           ErrorCode = "internal"
)

// Error is the error part of a response. Msg never echoes request content.
type Error struct {
	Code ErrorCode `json:"code"`
	Msg  string    `json:"msg,omitempty"`
}

// Protocol errors. Their messages never contain the offending input.
var (
	ErrMalformed          = errors.New("malformed message")
	ErrLineTooLong        = errors.New("line too long")
	ErrUnsupportedVersion = errors.New("unsupported protocol version")
	ErrUnknownType        = errors.New("unknown request type")
)

// CodeOf maps an error to the code sent on the wire.
func CodeOf(err error) ErrorCode {
	switch {
	case errors.Is(err, ErrLineTooLong):
		return CodeLineTooLong
	case errors.Is(err, ErrUnsupportedVersion):
		return CodeUnsupportedVersion
	case errors.Is(err, ErrUnknownType):
		return CodeUnknownType
	case errors.Is(err, ErrMalformed):
		return CodeMalformed
	default:
		return CodeInternal
	}
}

// ErrorResponse builds the response for a failed request.
func ErrorResponse(id string, code ErrorCode, msg string) Response {
	return Response{V: Version, ID: id, Error: &Error{Code: code, Msg: msg}}
}

// ReadLine reads one '\n'-terminated line of at most MaxLineBytes, newline
// included, and returns it without the newline. It returns io.EOF at a clean
// end of stream, io.ErrUnexpectedEOF for a final line without a newline, and
// ErrLineTooLong as soon as the limit is passed, without reading further.
func ReadLine(r *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if len(line)+len(chunk) > MaxLineBytes {
			return nil, ErrLineTooLong
		}
		line = append(line, chunk...)
		switch {
		case err == nil:
			return line[:len(line)-1], nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF):
			if len(line) == 0 {
				return nil, io.EOF
			}
			return nil, io.ErrUnexpectedEOF
		default:
			return nil, fmt.Errorf("read line: %w", err)
		}
	}
}

// DecodeRequest parses one request line (without its newline). It rejects
// anything but a single JSON object, unknown fields, unknown versions and
// unknown types, each with a distinct error.
func DecodeRequest(line []byte) (Request, error) {
	if err := checkVersion(line); err != nil {
		return Request{}, err
	}
	if err := checkKeys(line, requestSchema); err != nil {
		return Request{}, err
	}
	var req Request
	if err := decodeStrict(line, &req); err != nil {
		return Request{}, err
	}
	if !validID(req.ID) {
		return Request{}, fmt.Errorf("%w: invalid id", ErrMalformed)
	}
	if !req.Type.known() {
		return Request{}, ErrUnknownType
	}
	if (req.Type == TypeCheck) != (req.Check != nil) {
		return Request{}, fmt.Errorf("%w: check payload and type disagree", ErrMalformed)
	}
	if req.Check != nil {
		if err := req.Check.validate(); err != nil {
			return Request{}, err
		}
	}
	return req, nil
}

// DecodeResponse parses one response line (without its newline), with the
// same strictness as DecodeRequest.
func DecodeResponse(line []byte) (Response, error) {
	if err := checkVersion(line); err != nil {
		return Response{}, err
	}
	if err := checkKeys(line, responseSchema); err != nil {
		return Response{}, err
	}
	var resp Response
	if err := decodeStrict(line, &resp); err != nil {
		return Response{}, err
	}
	if !validID(resp.ID) {
		return Response{}, fmt.Errorf("%w: invalid id", ErrMalformed)
	}
	if resp.OK == (resp.Error != nil) {
		return Response{}, fmt.Errorf("%w: ok and error disagree", ErrMalformed)
	}
	// Everything a client may print must be plain, known text (no terminal
	// escape sequences from a fake daemon, L16).
	if resp.Error != nil && (!knownCode(resp.Error.Code) || !printable(resp.Error.Msg, 200)) {
		return Response{}, fmt.Errorf("%w: invalid error", ErrMalformed)
	}
	if st := resp.Status; st != nil {
		if st.Version == "" || !validID(st.Version) || (st.PeerMode != PeerSameUID && st.PeerMode != PeerAllowList) ||
			(st.KeyStorage != "" && st.KeyStorage != "keyring" && st.KeyStorage != "file") || st.Traps < 0 || !st.TrapFiles.valid() || !st.History.valid() || !st.Guard.valid() {
			return Response{}, fmt.Errorf("%w: invalid status", ErrMalformed)
		}
	}
	if resp.Verdict != nil {
		if err := resp.Verdict.validate(); err != nil {
			return Response{}, err
		}
	}
	return resp, nil
}

// checkVersion reads only the version field, so that a message from another
// protocol version is reported as such rather than as malformed.
func checkVersion(line []byte) error {
	trimmed := bytes.TrimLeft(line, " \t\r")
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return fmt.Errorf("%w: not a JSON object", ErrMalformed)
	}
	var probe struct {
		V *int `json:"v"`
	}
	if err := json.Unmarshal(line, &probe); err != nil {
		return fmt.Errorf("%w: invalid JSON", ErrMalformed)
	}
	if probe.V == nil || *probe.V != Version {
		return ErrUnsupportedVersion
	}
	return nil
}

func decodeStrict(line []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: unexpected field or type", ErrMalformed)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: trailing data", ErrMalformed)
	}
	return nil
}

// schema lists the exact field names of a JSON object; a non-nil value is
// the schema of a nested object, or of each object of a nested array.
type schema map[string]schema

var (
	requestSchema = schema{
		"v": nil, "id": nil, "type": nil,
		"check": {
			"agent": nil, "event": nil, "tool": nil, "complete": nil,
			"fields": {"path": nil, "value": nil},
		},
	}
	responseSchema = schema{
		"v": nil, "id": nil, "ok": nil,
		"status": {"protocol": nil, "version": nil, "pid": nil, "started_at": nil, "uptime_s": nil, "peer_mode": nil, "key_storage": nil, "traps": nil, "trap_files": nil, "history": nil,
			"guard": {"hooks": nil, "disabled_in": nil, "last_hook": nil, "last_drift": nil, "notify": nil, "relay": nil, "alerts": {"kind": nil, "n": nil}}},
		"verdict": {"decision": nil, "reason": nil, "alerts": {"severity": nil, "kind": nil}},
		"error":   {"code": nil, "msg": nil},
	}
)

// checkKeys closes the gaps of encoding/json: it rejects invalid UTF-8,
// field names that differ from the schema only by case, and duplicate
// fields, so every reader of a message sees the same values.
func checkKeys(line []byte, sch schema) error {
	if !utf8.Valid(line) {
		return fmt.Errorf("%w: invalid UTF-8", ErrMalformed)
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return fmt.Errorf("%w: not a JSON object", ErrMalformed)
	}
	return checkObject(dec, sch)
}

// checkObject checks the fields of an object whose '{' was just read.
func checkObject(dec *json.Decoder, sch schema) error {
	seen := make(map[string]bool, len(sch))
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%w: invalid JSON", ErrMalformed)
		}
		key, ok := tok.(string)
		sub, known := sch[key]
		if !ok || !known {
			return fmt.Errorf("%w: unexpected field", ErrMalformed)
		}
		if seen[key] {
			return fmt.Errorf("%w: duplicate field", ErrMalformed)
		}
		seen[key] = true
		if err := checkValue(dec, sub); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil { // the closing '}'
		return fmt.Errorf("%w: invalid JSON", ErrMalformed)
	}
	return nil
}

// checkValue reads one value. Nested objects are checked against sub; other
// structured values are skipped here and rejected by the typed decoding.
func checkValue(dec *json.Decoder, sub schema) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("%w: invalid JSON", ErrMalformed)
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	if d == '{' && sub != nil {
		return checkObject(dec, sub)
	}
	if d == '[' && sub != nil {
		for dec.More() {
			tok, err := dec.Token()
			if err != nil || tok != json.Delim('{') {
				return fmt.Errorf("%w: array of objects expected", ErrMalformed)
			}
			if err := checkObject(dec, sub); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil { // the closing ']'
			return fmt.Errorf("%w: invalid JSON", ErrMalformed)
		}
		return nil
	}
	for depth := 1; depth > 0; { // skip a structure the typed decoding rejects
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("%w: invalid JSON", ErrMalformed)
		}
		switch tok {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
	}
	return nil
}

// printable accepts at most n bytes of printable ASCII, spaces included.
func printable(s string, n int) bool {
	if len(s) > n {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// validID accepts short identifiers of visible ASCII characters only.
func validID(id string) bool {
	if len(id) > maxIDLen {
		return false
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x21 || id[i] > 0x7e {
			return false
		}
	}
	return true
}

// writeLine encodes v as one JSON line on w.
func writeLine(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("encode message: %w", err)
	}
	if len(b)+1 > MaxLineBytes {
		return ErrLineTooLong
	}
	b = append(b, '\n')
	if _, err := w.Write(b); err != nil {
		return fmt.Errorf("write message: %w", err)
	}
	return nil
}

// WriteRequest writes req as one line on w.
func WriteRequest(w io.Writer, req Request) error { return writeLine(w, req) }

// WriteResponse writes resp as one line on w.
func WriteResponse(w io.Writer, resp Response) error { return writeLine(w, resp) }
