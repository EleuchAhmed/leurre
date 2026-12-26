package ipc

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"syscall"
	"time"
)

// Server limits (D24).
const (
	DefaultMaxConns       = 32
	DefaultReadTimeout    = 2 * time.Second
	DefaultRequestsPerCon = 16
	writeTimeout          = time.Second
	busyWait              = 50 * time.Millisecond
	busyLogEvery          = 10 * time.Second
	// DefaultConnLifetime bounds a whole connection, whatever it sends, so a
	// client cannot keep a slot by trickling valid requests (L15).
	DefaultConnLifetime = 10 * time.Second
	maxAcceptBackoff    = time.Second
)

// ErrNoHandler is returned by Serve when the server has no Handler.
var ErrNoHandler = errors.New("ipc server without a handler")

// Handler answers decoded requests. It must return quickly; V and ID of the
// response are filled in by the server.
type Handler interface {
	Handle(ctx context.Context, req Request) Response
}

// Server holds the settings of a protocol server. Serve does not modify it.
type Server struct {
	Handler  Handler
	Policy   PeerPolicy
	PeerCred PeerCredFunc // nil: SOPeerCred
	Logger   *slog.Logger // nil: discard

	MaxConns       int           // 0: DefaultMaxConns
	ReadTimeout    time.Duration // 0: DefaultReadTimeout
	RequestsPerCon int           // 0: DefaultRequestsPerCon
	ConnLifetime   time.Duration // 0: DefaultConnLifetime
}

// serving is the state of one Serve call.
type serving struct {
	Server
	busyMu    sync.Mutex
	busyCount int
	busyLast  time.Time
}

// Serve accepts connections until ctx is canceled, then stops accepting,
// closes every open connection and waits for their goroutines. It returns nil
// after a cancellation.
//
// For an *ipc.Listener, Serve stops only the accepting socket: the instance
// lock and the socket file stay in place until the caller closes the Listener
// after Serve returns, so no second daemon can start while connections drain.
func (s *Server) Serve(ctx context.Context, l net.Listener) error {
	if s.Handler == nil {
		return ErrNoHandler
	}
	sv := &serving{Server: *s}
	sv.setDefaults()

	accepting := l
	if il, ok := l.(*Listener); ok {
		accepting = il.UnixListener
	}
	stop := context.AfterFunc(ctx, func() { _ = accepting.Close() })
	defer stop()

	sem := make(chan struct{}, sv.MaxConns)
	// Connections waiting for a slot do so in their own goroutine, so the
	// accept loop never stalls; their number is bounded too.
	waiting := make(chan struct{}, sv.MaxConns)
	var wg sync.WaitGroup
	defer wg.Wait()
	var backoff time.Duration
	for {
		conn, err := accepting.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			// Out of file descriptors is transient: back off instead of
			// exiting, as net/http does.
			if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) {
				backoff = min(max(2*backoff, 5*time.Millisecond), maxAcceptBackoff)
				sv.Logger.WarnContext(ctx, "ipc: accept failed, retrying", "err", err, "backoff", backoff)
				select {
				case <-time.After(backoff):
					continue
				case <-ctx.Done():
					return nil
				}
			}
			return fmt.Errorf("accept: %w", err)
		}
		backoff = 0
		select {
		case sem <- struct{}{}:
			wg.Go(func() {
				defer func() { <-sem }()
				sv.serveConn(ctx, conn)
			})
			continue
		default:
		}
		select {
		case waiting <- struct{}{}:
			wg.Go(func() {
				ok := acquire(ctx, sem)
				<-waiting
				if !ok {
					sv.logBusy(ctx)
					sv.reject(conn, CodeBusy, "too many connections")
					return
				}
				defer func() { <-sem }()
				sv.serveConn(ctx, conn)
			})
		default:
			sv.logBusy(ctx)
			sv.reject(conn, CodeBusy, "too many connections")
		}
	}
}

// acquire waits up to busyWait for a connection slot, so that a burst of
// short hook calls is absorbed while slots are being released.
func acquire(ctx context.Context, sem chan struct{}) bool {
	t := time.NewTimer(busyWait)
	defer t.Stop()
	select {
	case sem <- struct{}{}:
		return true
	case <-t.C:
		return false
	case <-ctx.Done():
		return false
	}
}

// ServeConn serves one connection that did not come through a listener: the
// daemon's test of itself in hardened mode, where it cannot open the socket of
// the user.
func (s *Server) ServeConn(ctx context.Context, conn *net.UnixConn) {
	sv := &serving{Server: *s}
	sv.setDefaults()
	sv.serveConn(ctx, conn)
}

func (sv *serving) setDefaults() {
	if sv.PeerCred == nil {
		sv.PeerCred = SOPeerCred
	}
	if sv.Logger == nil {
		sv.Logger = slog.New(slog.DiscardHandler)
	}
	if sv.MaxConns <= 0 {
		sv.MaxConns = DefaultMaxConns
	}
	if sv.ReadTimeout <= 0 {
		sv.ReadTimeout = DefaultReadTimeout
	}
	if sv.RequestsPerCon <= 0 {
		sv.RequestsPerCon = DefaultRequestsPerCon
	}
	if sv.ConnLifetime <= 0 {
		sv.ConnLifetime = DefaultConnLifetime
	}
}

// logBusy logs refused connections at most once per busyLogEvery, with the
// number refused since the last line (L15: a flood must be visible).
func (sv *serving) logBusy(ctx context.Context) {
	sv.busyMu.Lock()
	defer sv.busyMu.Unlock()
	sv.busyCount++
	if now := time.Now(); now.Sub(sv.busyLast) >= busyLogEvery {
		sv.Logger.WarnContext(ctx, "ipc: connections refused, all slots busy", "refused", sv.busyCount, "slots", sv.MaxConns)
		sv.busyCount, sv.busyLast = 0, now
	}
}

// reject answers one error line and closes the connection.
func (sv *serving) reject(conn net.Conn, code ErrorCode, msg string) {
	_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	_ = WriteResponse(conn, ErrorResponse("", code, msg))
	_ = conn.Close()
}

func (sv *serving) serveConn(ctx context.Context, conn net.Conn) {
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	defer func() { _ = conn.Close() }()

	uc, ok := conn.(*net.UnixConn)
	if !ok {
		sv.Logger.WarnContext(ctx, "ipc: non-unix connection refused")
		return
	}
	cred, err := sv.PeerCred(uc)
	if err != nil {
		sv.Logger.WarnContext(ctx, "ipc: cannot read peer credentials", "err", err)
		sv.reject(conn, CodePeerRejected, "peer not verified")
		return
	}
	if !sv.Policy.Allows(cred.UID) {
		sv.Logger.WarnContext(ctx, "ipc: peer rejected", "uid", cred.UID, "pid", cred.PID)
		sv.reject(conn, CodePeerRejected, "peer not allowed")
		return
	}

	end := time.Now().Add(sv.ConnLifetime)
	r := bufio.NewReaderSize(conn, 4096)
	for range sv.RequestsPerCon {
		_ = conn.SetReadDeadline(earliest(time.Now().Add(sv.ReadTimeout), end))
		line, err := ReadLine(r)
		if err != nil {
			switch {
			case errors.Is(err, ErrLineTooLong):
				sv.reject(conn, CodeLineTooLong, "line too long")
			case errors.Is(err, io.EOF), ctx.Err() != nil:
			default:
				sv.Logger.DebugContext(ctx, "ipc: connection ended", "pid", cred.PID, "err", err)
			}
			return
		}
		var resp Response
		req, err := DecodeRequest(line)
		if err != nil {
			resp = ErrorResponse("", CodeOf(err), err.Error())
		} else {
			resp = sv.handle(ctx, req, cred)
		}
		_ = conn.SetWriteDeadline(earliest(time.Now().Add(writeTimeout), end))
		if err := WriteResponse(conn, resp); err != nil {
			if isHangup(err) {
				sv.Logger.DebugContext(ctx, "ipc: client went away", "pid", cred.PID, "err", err)
			} else {
				sv.Logger.WarnContext(ctx, "ipc: cannot send response", "type", req.Type, "pid", cred.PID, "err", err)
			}
			return
		}
	}
}

// handle runs the handler, turning a panic or an invalid response into an
// internal error. Logs name the request type and the peer PID, never the
// request content.
func (sv *serving) handle(ctx context.Context, req Request, cred PeerCred) (resp Response) {
	defer func() {
		if r := recover(); r != nil {
			sv.Logger.ErrorContext(ctx, "ipc: handler panicked", "type", req.Type, "pid", cred.PID)
			resp = ErrorResponse(req.ID, CodeInternal, "internal error")
		}
	}()
	resp = sv.Handler.Handle(ctx, req)
	if resp.OK == (resp.Error != nil) {
		sv.Logger.ErrorContext(ctx, "ipc: handler returned an invalid response", "type", req.Type)
		resp = ErrorResponse(req.ID, CodeInternal, "internal error")
	}
	resp.V, resp.ID = Version, req.ID
	return resp
}

func earliest(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// isHangup reports errors caused by the client closing its side.
func isHangup(err error) bool {
	return errors.Is(err, net.ErrClosed) || errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, io.EOF)
}
