package ipc

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"syscall"
)

var callSeq atomic.Uint64

// Client errors.
var (
	// ErrNoDeadline: an unbounded call could outlive the agent's own hook
	// timeout, which fails open (D4).
	ErrNoDeadline = errors.New("ipc call without a deadline")
	// ErrWrongServer: the process behind the socket does not run as the
	// expected user (L16).
	ErrWrongServer = errors.New("daemon socket served by an unexpected user")
)

// RemoteError is a refusal answered by the daemon (busy, peer_rejected,
// internal...). Callers branch on Code with errors.As.
type RemoteError struct {
	Code ErrorCode
}

func (e *RemoteError) Error() string {
	return fmt.Sprintf("daemon refused the request: %q", string(e.Code))
}

// Call is CallAs with the caller's own UID as the expected daemon user
// (standard mode).
func Call(ctx context.Context, socketPath string, req Request) (Response, error) {
	return CallAs(ctx, socketPath, ownUID(), req)
}

// CallAs sends one request and reads one response: one dial, one request,
// one response, bounded by ctx's deadline (the hook budget in M3), which is
// required. Before sending, it checks that the socket directory and the
// server process (SO_PEERCRED) belong to serverUID.
//
// err is nil if and only if the daemon answered ok. A refusal is a
// *RemoteError; a missing or dead daemon is ErrDaemonNotRunning; every other
// failure is an error the hook must treat as "no answer" (D4).
func CallAs(ctx context.Context, socketPath string, serverUID uint32, req Request) (Response, error) {
	if _, ok := ctx.Deadline(); !ok {
		return Response{}, ErrNoDeadline
	}
	if req.V == 0 {
		req.V = Version
	}
	if req.ID == "" {
		req.ID = "c" + strconv.FormatUint(callSeq.Add(1), 10)
	}
	conn, err := DialAs(ctx, socketPath, serverUID)
	if err != nil {
		return Response{}, err
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	// A connection-level rejection (peer, busy) can be written and the
	// connection closed before our request is sent: read the answer even if
	// the write failed, and report the write error only if there is none.
	werr := WriteRequest(conn, req)
	if errors.Is(werr, ErrLineTooLong) {
		return Response{}, werr // nothing was sent: no answer will come
	}
	line, err := ReadLine(bufio.NewReader(conn))
	if err != nil {
		if werr != nil {
			return Response{}, ctxErr(ctx, werr)
		}
		return Response{}, ctxErr(ctx, fmt.Errorf("read response: %w", err))
	}
	resp, err := DecodeResponse(line)
	if err != nil {
		return Response{}, fmt.Errorf("decode response: %w", err)
	}
	// Only connection-level rejections (peer, busy) may carry no ID.
	if resp.ID != req.ID && (resp.ID != "" || resp.OK) {
		return Response{}, fmt.Errorf("%w: response id mismatch", ErrMalformed)
	}
	if !resp.OK {
		return resp, &RemoteError{Code: resp.Error.Code}
	}
	return resp, nil
}

// Dial is DialAs with the caller's own UID.
func Dial(ctx context.Context, socketPath string) (*net.UnixConn, error) {
	return DialAs(ctx, socketPath, ownUID())
}

// DialAs connects to a Leurre socket after checking that its directory and
// the process behind it (SO_PEERCRED) belong to serverUID. The connection
// carries ctx's deadline, which is required. The caller closes it.
func DialAs(ctx context.Context, socketPath string, serverUID uint32) (_ *net.UnixConn, err error) {
	dl, ok := ctx.Deadline()
	if !ok {
		return nil, ErrNoDeadline
	}
	if err := checkDir(filepath.Dir(socketPath), serverUID); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrDaemonNotRunning
		}
		return nil, err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socketPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
			return nil, ErrDaemonNotRunning
		}
		return nil, ctxErr(ctx, fmt.Errorf("dial daemon: %w", err))
	}
	defer func() {
		if err != nil {
			_ = conn.Close()
		}
	}()
	if err := conn.SetDeadline(dl); err != nil {
		return nil, ctxErr(ctx, fmt.Errorf("set deadline: %w", err))
	}
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return nil, fmt.Errorf("dial daemon: not a Unix connection")
	}
	cred, err := SOPeerCred(uc)
	if err != nil {
		return nil, err
	}
	if cred.UID != serverUID {
		return nil, fmt.Errorf("%w: uid %d, want %d", ErrWrongServer, cred.UID, serverUID)
	}
	return uc, nil
}

// ctxErr prefers the context's error when it caused the failure.
func ctxErr(ctx context.Context, err error) error {
	if cerr := ctx.Err(); cerr != nil {
		return fmt.Errorf("%w: %w", cerr, err)
	}
	// The socket deadline (set from ctx) can fire just before ctx's timer.
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return fmt.Errorf("%w: %w", context.DeadlineExceeded, err)
	}
	return err
}
