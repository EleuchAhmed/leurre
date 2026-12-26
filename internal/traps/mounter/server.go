package mounter

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"github.com/EleuchAhmed/leurre/internal/ipc"
)

const (
	ioTimeout     = 2 * time.Second
	acceptBackoff = 100 * time.Millisecond
)

// Server answers mount and unmount requests of this user's processes, one
// connection and one request at a time: the daemon is its only real client.
type Server struct {
	Home     string
	Logger   *slog.Logger
	PeerCred ipc.PeerCredFunc // nil: ipc.SOPeerCred
	// Allow are other users to accept: the daemon's in hardened mode.
	Allow []uint32
}

// Serve runs until ctx is canceled. The caller closes l.
func (s *Server) Serve(ctx context.Context, l *ipc.Listener) error {
	stop := context.AfterFunc(ctx, func() { _ = l.UnixListener.Close() })
	defer stop()
	for {
		conn, err := l.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, unix.EMFILE) || errors.Is(err, unix.ENFILE) {
				select {
				case <-time.After(acceptBackoff):
					continue
				case <-ctx.Done():
					return nil
				}
			}
			return fmt.Errorf("accept: %w", err)
		}
		s.serveConn(ctx, conn)
	}
}

func (s *Server) serveConn(ctx context.Context, conn *net.UnixConn) {
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	peerCred := s.PeerCred
	if peerCred == nil {
		peerCred = ipc.SOPeerCred
	}
	cred, err := peerCred(conn)
	if err != nil || !ipc.NewPeerPolicy(s.Allow...).Allows(cred.UID) {
		s.Logger.WarnContext(ctx, "mount-helper: peer rejected", "uid", cred.UID, "pid", cred.PID, "err", err)
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(ioTimeout))
	line, err := readLine(conn)
	if err != nil {
		return
	}
	file, err := s.handle(ctx, line)
	if file != nil {
		// Never keep a copy: the connection must die with the daemon.
		defer func() { _ = file.Close() }()
	}
	resp := response{V: protocolVersion, OK: err == nil}
	if err != nil {
		resp.Error = CodeFailed
		var refused *RefusedError
		if errors.As(err, &refused) {
			resp.Error = refused.Code
		}
		s.Logger.WarnContext(ctx, "mount-helper: request failed", "pid", cred.PID, "err", err)
	}
	b, err := encode(resp)
	if err != nil {
		s.Logger.ErrorContext(ctx, "mount-helper: cannot answer", "err", err)
		return
	}
	var oob []byte
	if file != nil {
		oob = unix.UnixRights(int(file.Fd())) //nolint:gosec // a file descriptor fits in an int
	}
	_ = conn.SetWriteDeadline(time.Now().Add(ioTimeout))
	if _, _, err := conn.WriteMsgUnix(b, oob, nil); err != nil {
		s.Logger.WarnContext(ctx, "mount-helper: cannot send the answer", "pid", cred.PID, "err", err)
	}
}

func (s *Server) handle(ctx context.Context, line []byte) (*os.File, error) {
	req, err := decodeRequest(line)
	if err != nil {
		return nil, &RefusedError{CodeMalformed}
	}
	switch req.Op {
	case opUnmount:
		return nil, Unmount(ctx, s.Home, req.Dir)
	case opCreate:
		return nil, Create(ctx, s.Home, req.Dir)
	case opRemove:
		return nil, Remove(ctx, s.Home, req.Dir)
	case opMount:
	}
	return Mount(ctx, s.Home, req.Dir)
}

// readLine reads one bounded line, without its newline.
func readLine(r io.Reader) ([]byte, error) {
	line, err := ipc.ReadLine(bufio.NewReader(io.LimitReader(r, maxLine)))
	if err != nil {
		return nil, fmt.Errorf("mount helper message: %w", err)
	}
	return line, nil
}
