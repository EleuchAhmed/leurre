// Package mounter mounts Leurre's decoy directories on behalf of the
// sandboxed daemon (D27). The daemon's systemd hardening disables the setuid
// bit of fusermount3, so a separate small process runs it and passes the FUSE
// connection back over a Unix socket (SCM_RIGHTS), keeping no copy: when the
// daemon dies, the kernel aborts the connection and releases readers (L13).
package mounter

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const (
	protocolVersion = 1
	// maxLine bounds one request or response line: a path plus framing.
	maxLine = 8 << 10
)

type op string

const (
	opMount   op = "mount"
	opUnmount op = "unmount"
	opCreate  op = "create"
	opRemove  op = "remove"
)

func (o op) known() bool { return o == opMount || o == opUnmount || o == opCreate || o == opRemove }

// Code is a refusal reason. It never carries a path (A9).
type Code string

// Refusal codes.
const (
	CodeMalformed      Code = "malformed"
	CodeNotAllowed     Code = "not_allowed"     // not a usable decoy directory
	CodeAlreadyMounted Code = "already_mounted" // unmount first
	CodeNotMounted     Code = "not_mounted"
	CodeFailed         Code = "failed" // see the helper's log
)

func (c Code) known() bool {
	switch c {
	case CodeMalformed, CodeNotAllowed, CodeAlreadyMounted, CodeNotMounted, CodeFailed:
		return true
	}
	return false
}

// RefusedError is a refusal by the helper.
type RefusedError struct{ Code Code }

func (e *RefusedError) Error() string { return "mount helper refused: " + string(e.Code) }

var errMalformed = errors.New("malformed mount helper message")

type request struct {
	V   int    `json:"v"`
	Op  op     `json:"op"`
	Dir string `json:"dir"`
}

type response struct {
	V     int  `json:"v"`
	OK    bool `json:"ok"`
	Error Code `json:"error,omitempty"`
}

func decodeRequest(line []byte) (request, error) {
	var r request
	if err := decodeStrict(line, &r); err != nil {
		return request{}, err
	}
	if r.V != protocolVersion || !r.Op.known() || r.Dir == "" {
		return request{}, errMalformed
	}
	return r, nil
}

func decodeResponse(line []byte) (response, error) {
	var r response
	if err := decodeStrict(line, &r); err != nil {
		return response{}, err
	}
	if r.V != protocolVersion || r.OK != (r.Error == "") || (!r.OK && !r.Error.known()) {
		return response{}, errMalformed
	}
	return r, nil
}

// decodeStrict accepts exactly one JSON object without unknown fields. The
// decoder's error is dropped: it could quote the content.
func decodeStrict(line []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errMalformed
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errMalformed
	}
	return nil
}

func encode(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("encode: %w", err)
	}
	return append(b, '\n'), nil
}
