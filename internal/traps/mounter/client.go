package mounter

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"

	"github.com/EleuchAhmed/leurre/internal/ipc"
)

// RequestMount asks the helper behind socket to mount dir and returns the
// FUSE connection, which the caller owns. ctx needs a deadline.
func RequestMount(ctx context.Context, socket, dir string) (*os.File, error) {
	return call(ctx, socket, request{V: protocolVersion, Op: opMount, Dir: dir})
}

// RequestUnmount asks the helper behind socket to detach the mount on dir.
func RequestUnmount(ctx context.Context, socket, dir string) error {
	_, err := call(ctx, socket, request{V: protocolVersion, Op: opUnmount, Dir: dir})
	return err
}

func call(ctx context.Context, socket string, req request) (_ *os.File, err error) {
	conn, err := ipc.Dial(ctx, socket)
	if err != nil {
		return nil, fmt.Errorf("mount helper: %w", err)
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	b, err := encode(req)
	if err != nil {
		return nil, err
	}
	if len(b) > maxLine {
		return nil, fmt.Errorf("mount helper: %w: path too long", errMalformed)
	}
	if _, err := conn.Write(b); err != nil {
		return nil, fmt.Errorf("mount helper: %w", err)
	}

	// The descriptor comes with the first bytes of the answer. Go sets
	// close-on-exec on received descriptors.
	buf, oob := make([]byte, maxLine), make([]byte, unix.CmsgSpace(4*4))
	n, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
	var file *os.File
	var ferr error
	if oobn > 0 {
		file, ferr = fuseFile(oob[:oobn])
	}
	defer func() {
		if err != nil && file != nil {
			_ = file.Close()
		}
	}()
	if err != nil {
		return nil, fmt.Errorf("mount helper: %w", err)
	}
	if ferr != nil {
		return nil, fmt.Errorf("mount helper: %w", ferr)
	}
	line, err := readLine(io.MultiReader(bytes.NewReader(buf[:n]), conn))
	if err != nil {
		return nil, err
	}
	resp, err := decodeResponse(line)
	switch {
	case err != nil:
		return nil, fmt.Errorf("mount helper: %w", err)
	case !resp.OK:
		return nil, &RefusedError{resp.Error}
	case (file != nil) != (req.Op == opMount):
		return nil, fmt.Errorf("mount helper: %w", errors.Join(errMalformed, errors.New("unexpected descriptor count")))
	}
	return file, nil
}
