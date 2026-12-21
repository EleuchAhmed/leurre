package ipc

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestDecodeRequest(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		line    string
		want    Request
		wantErr error
	}{
		{name: "ping", line: `{"v":1,"type":"ping"}`, want: Request{V: 1, Type: TypePing}},
		{name: "status with id", line: `{"v":1,"id":"a-1","type":"status"}`, want: Request{V: 1, ID: "a-1", Type: TypeStatus}},
		{name: "surrounding whitespace", line: " \t{\"v\":1,\"type\":\"ping\"}\r", want: Request{V: 1, Type: TypePing}},
		{name: "empty line", line: ``, wantErr: ErrMalformed},
		{name: "garbage", line: `hello`, wantErr: ErrMalformed},
		{name: "array", line: `[1]`, wantErr: ErrMalformed},
		{name: "null", line: `null`, wantErr: ErrMalformed},
		{name: "truncated", line: `{"v":1,"type":"pi`, wantErr: ErrMalformed},
		{name: "trailing object", line: `{"v":1,"type":"ping"}{"v":1,"type":"ping"}`, wantErr: ErrMalformed},
		{name: "trailing garbage", line: `{"v":1,"type":"ping"} x`, wantErr: ErrMalformed},
		{name: "unknown field", line: `{"v":1,"type":"ping","extra":true}`, wantErr: ErrMalformed},
		{name: "wrong field type", line: `{"v":1,"type":5}`, wantErr: ErrMalformed},
		{name: "missing version", line: `{"type":"ping"}`, wantErr: ErrUnsupportedVersion},
		{name: "version 0", line: `{"v":0,"type":"ping"}`, wantErr: ErrUnsupportedVersion},
		{name: "version 2", line: `{"v":2,"type":"ping","future":1}`, wantErr: ErrUnsupportedVersion},
		{name: "version as string", line: `{"v":"1","type":"ping"}`, wantErr: ErrMalformed},
		{name: "unknown type", line: `{"v":1,"type":"exec"}`, wantErr: ErrUnknownType},
		{name: "missing type", line: `{"v":1}`, wantErr: ErrUnknownType},
		{name: "id too long", line: `{"v":1,"id":"` + strings.Repeat("a", maxIDLen+1) + `","type":"ping"}`, wantErr: ErrMalformed},
		{name: "id max length", line: `{"v":1,"id":"` + strings.Repeat("a", maxIDLen) + `","type":"ping"}`, want: Request{V: 1, ID: strings.Repeat("a", maxIDLen), Type: TypePing}},
		{name: "id with space", line: `{"v":1,"id":"a b","type":"ping"}`, wantErr: ErrMalformed},
		{name: "id with control", line: `{"v":1,"id":"a\u0007","type":"ping"}`, wantErr: ErrMalformed},
		{name: "field name case", line: `{"v":1,"TYPE":"ping"}`, wantErr: ErrMalformed},
		{name: "version field case", line: `{"V":1,"type":"ping"}`, wantErr: ErrMalformed},
		{name: "duplicate field", line: `{"v":1,"type":"status","type":"ping"}`, wantErr: ErrMalformed},
		{name: "duplicate version", line: `{"v":1,"v":1,"type":"ping"}`, wantErr: ErrMalformed},
		{name: "invalid utf-8", line: "{\"v\":1,\"id\":\"\xff\",\"type\":\"ping\"}", wantErr: ErrMalformed},
		{name: "nested object in leaf", line: `{"v":1,"type":{"a":[1,{"b":2}]}}`, wantErr: ErrMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := DecodeRequest([]byte(tt.line))
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("DecodeRequest error = %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("DecodeRequest unexpected error: %v", err)
			}
			if got != tt.want {
				t.Fatalf("DecodeRequest = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestDecodeErrorsDoNotEchoInput(t *testing.T) {
	t.Parallel()
	const marker = "ZZleurreMarkerZZ"
	lines := []string{
		marker,
		`{"v":1,"type":"` + marker + `"}`,
		`{"v":1,"` + marker + `":1,"type":"ping"}`,
		`{"v":1,"id":"` + strings.Repeat(marker, 10) + `","type":"ping"}`,
		`{"v":1,"type":"ping"}` + marker,
	}
	for _, l := range lines {
		_, err := DecodeRequest([]byte(l))
		if err == nil {
			t.Fatalf("DecodeRequest(%q) succeeded", l)
		}
		if strings.Contains(err.Error(), marker) {
			t.Fatalf("error %q echoes the input", err)
		}
	}
}

func TestDecodeResponse(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		line    string
		wantErr error
	}{
		{name: "ok", line: `{"v":1,"ok":true}`},
		{name: "ok with status", line: `{"v":1,"id":"x","ok":true,"status":{"protocol":1,"version":"dev","pid":3,"started_at":"2026-12-21T10:00:00Z","uptime_s":4,"peer_mode":"same-uid"}}`},
		{name: "error", line: `{"v":1,"ok":false,"error":{"code":"busy"}}`},
		{name: "ok without error but not ok", line: `{"v":1,"ok":false}`, wantErr: ErrMalformed},
		{name: "ok and error", line: `{"v":1,"ok":true,"error":{"code":"busy"}}`, wantErr: ErrMalformed},
		{name: "unknown field", line: `{"v":1,"ok":true,"x":1}`, wantErr: ErrMalformed},
		{name: "version 2", line: `{"v":2,"ok":true}`, wantErr: ErrUnsupportedVersion},
		{name: "unknown error code", line: `{"v":1,"ok":false,"error":{"code":"nope"}}`, wantErr: ErrMalformed},
		{name: "escape in error msg", line: `{"v":1,"ok":false,"error":{"code":"busy","msg":"\u001b[2J"}}`, wantErr: ErrMalformed},
		{name: "escape in version", line: `{"v":1,"ok":true,"status":{"protocol":1,"version":"\u001b]0;x","pid":3,"started_at":"2026-12-21T10:00:00Z","uptime_s":4,"peer_mode":"same-uid"}}`, wantErr: ErrMalformed},
		{name: "unknown peer mode", line: `{"v":1,"ok":true,"status":{"protocol":1,"version":"dev","pid":3,"started_at":"2026-12-21T10:00:00Z","uptime_s":4,"peer_mode":"all"}}`, wantErr: ErrMalformed},
		{name: "nested field case", line: `{"v":1,"ok":false,"error":{"CODE":"busy"}}`, wantErr: ErrMalformed},
		{name: "nested duplicate", line: `{"v":1,"ok":false,"error":{"code":"busy","code":"internal"}}`, wantErr: ErrMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := DecodeResponse([]byte(tt.line))
			if tt.wantErr == nil && err != nil {
				t.Fatalf("DecodeResponse unexpected error: %v", err)
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Fatalf("DecodeResponse error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestReadLine(t *testing.T) {
	t.Parallel()
	exact := strings.Repeat("a", MaxLineBytes-1) + "\n"
	tests := []struct {
		name    string
		input   string
		want    []string
		wantErr error
	}{
		{name: "two lines", input: "a\nbc\n", want: []string{"a", "bc"}, wantErr: io.EOF},
		{name: "empty stream", input: "", wantErr: io.EOF},
		{name: "no final newline", input: "a\nbc", want: []string{"a"}, wantErr: io.ErrUnexpectedEOF},
		{name: "exactly the limit", input: exact, want: []string{exact[:len(exact)-1]}, wantErr: io.EOF},
		{name: "one byte over", input: strings.Repeat("a", MaxLineBytes) + "\n", wantErr: ErrLineTooLong},
		{name: "huge without newline", input: strings.Repeat("a", 3*MaxLineBytes), wantErr: ErrLineTooLong},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := bufio.NewReader(strings.NewReader(tt.input))
			var got []string
			var err error
			for {
				var line []byte
				line, err = ReadLine(r)
				if err != nil {
					break
				}
				got = append(got, string(line))
			}
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("final error = %v, want %v", err, tt.wantErr)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("got %d lines, want %d", len(got), len(tt.want))
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Fatalf("line %d differs", i)
				}
			}
		})
	}
}

func TestWriteThenDecode(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	req := Request{V: Version, ID: "id-7", Type: TypeStatus}
	if err := WriteRequest(&buf, req); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(buf.Bytes(), []byte("\n")) || bytes.Count(buf.Bytes(), []byte("\n")) != 1 {
		t.Fatalf("WriteRequest did not write exactly one line: %q", buf.String())
	}
	line, err := ReadLine(bufio.NewReader(&buf))
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeRequest(line)
	if err != nil || got != req {
		t.Fatalf("round trip = %+v, %v; want %+v", got, err, req)
	}
}

func TestCodeOf(t *testing.T) {
	t.Parallel()
	tests := map[error]ErrorCode{
		ErrMalformed:                      CodeMalformed,
		ErrLineTooLong:                    CodeLineTooLong,
		ErrUnsupportedVersion:             CodeUnsupportedVersion,
		ErrUnknownType:                    CodeUnknownType,
		errors.New("other"):               CodeInternal,
		errors.Join(io.EOF, ErrMalformed): CodeMalformed,
	}
	for err, want := range tests {
		if got := CodeOf(err); got != want {
			t.Errorf("CodeOf(%v) = %q, want %q", err, got, want)
		}
	}
}

func FuzzDecodeRequest(f *testing.F) {
	seeds := []string{
		`{"v":1,"type":"ping"}`,
		`{"v":1,"id":"a","type":"status"}`,
		`{"v":2}`,
		`{"v":1,"type":"ping"}{}`,
		`{"v":1,"type":"ping","v":2}`,
		`{"V":1,"TYPE":"ping"}`,
		`[`,
		"",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, line []byte) {
		if len(line) > MaxLineBytes {
			return
		}
		req, err := DecodeRequest(line)
		if err != nil {
			if CodeOf(err) == CodeInternal {
				t.Fatalf("decode error without a protocol code: %v", err)
			}
			return
		}
		if req.V != Version || !req.Type.known() || !validID(req.ID) {
			t.Fatalf("accepted an invalid request: %+v", req)
		}
		var buf bytes.Buffer
		if err := WriteRequest(&buf, req); err != nil {
			t.Fatalf("re-encode: %v", err)
		}
		again, err := DecodeRequest(bytes.TrimSuffix(buf.Bytes(), []byte("\n")))
		if err != nil || again != req {
			t.Fatalf("round trip = %+v, %v; want %+v", again, err, req)
		}
	})
}

func FuzzDecodeResponse(f *testing.F) {
	seeds := []string{
		`{"v":1,"ok":true}`,
		`{"v":1,"id":"x","ok":true,"status":{"protocol":1,"version":"dev","pid":3,"started_at":"2026-12-21T10:00:00Z","uptime_s":4,"peer_mode":"same-uid"}}`,
		`{"v":1,"ok":false,"error":{"code":"busy","msg":"too many connections"}}`,
		`{"v":1,"ok":false,"error":{"code":"busy","code":"x"}}`,
		`{"v":1,"ok":true,"status":null}`,
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, line []byte) {
		if len(line) > MaxLineBytes {
			return
		}
		resp, err := DecodeResponse(line)
		if err != nil {
			if CodeOf(err) == CodeInternal {
				t.Fatalf("decode error without a protocol code: %v", err)
			}
			return
		}
		if resp.V != Version || resp.OK == (resp.Error != nil) || !validID(resp.ID) {
			t.Fatalf("accepted an invalid response: %+v", resp)
		}
		var buf bytes.Buffer
		if err := WriteResponse(&buf, resp); err != nil {
			t.Fatalf("re-encode: %v", err)
		}
		if _, err := DecodeResponse(bytes.TrimSuffix(buf.Bytes(), []byte("\n"))); err != nil {
			t.Fatalf("re-decode of an accepted response failed: %v", err)
		}
	})
}
