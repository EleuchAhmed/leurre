package mounter

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/EleuchAhmed/leurre/internal/traps"
)

const (
	// fsName is the source shown by mount(8). It must not name Leurre (A9).
	fsName = "backup"
	// MaxRead is the largest read the kernel sends. The FUSE server must use
	// the same value as its MaxWrite.
	MaxRead = 128 << 10

	fusermountTimeout = 5 * time.Second
	maxStderr         = 512
)

// fusermountPaths are fixed: the helper never searches PATH.
var fusermountPaths = []string{"/usr/bin/fusermount3", "/bin/fusermount3"}

// ErrNoFuse means FUSE cannot be used on this machine (degraded mode, D6).
var ErrNoFuse = errors.New("FUSE is not available")

// Mount mounts a FUSE file system on dir, a decoy directory under home, and
// returns its connection. It needs a process without no_new_privs.
func Mount(ctx context.Context, home, dir string) (*os.File, error) {
	if !traps.IsDecoyDir(home, dir) {
		return nil, &RefusedError{CodeNotAllowed}
	}
	// Before any access to dir: a live or dead mount could block or fail.
	m, err := isMounted(ctx, dir)
	switch {
	case err != nil:
		return nil, err
	case m.ours:
		return nil, &RefusedError{CodeAlreadyMounted}
	case m.other:
		return nil, &RefusedError{CodeNotAllowed}
	}
	if err := checkTarget(home, dir); err != nil {
		return nil, err
	}

	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("socketpair: %w", err)
	}
	defer func() { _ = unix.Close(fds[0]) }()
	remote := os.NewFile(uintptr(fds[1]), "fusermount") //nolint:gosec // a valid file descriptor
	defer func() { _ = remote.Close() }()

	opts := fmt.Sprintf("ro,nosuid,nodev,noexec,fsname=%s,max_read=%d", fsName, MaxRead)
	if err := fusermount(ctx, dir, remote, "-o", opts, "--", dir); err != nil {
		return nil, err
	}
	// fusermount3 has exited, so its message is already queued.
	oob := make([]byte, unix.CmsgSpace(4*4))
	_, oobn, _, _, err := unix.Recvmsg(fds[0], make([]byte, 16), oob, unix.MSG_CMSG_CLOEXEC|unix.MSG_DONTWAIT)
	if err != nil {
		return nil, fmt.Errorf("receive FUSE connection: %w", err)
	}
	return fuseFile(oob[:oobn])
}

// Unmount detaches Leurre's mount from dir. It works on a dead mount.
func Unmount(ctx context.Context, home, dir string) error {
	if !traps.IsDecoyDir(home, dir) {
		return &RefusedError{CodeNotAllowed}
	}
	m, err := isMounted(ctx, dir)
	if err != nil {
		return err
	}
	if !m.ours {
		return &RefusedError{CodeNotMounted}
	}
	return fusermount(ctx, dir, nil, "-u", "-z", "--", dir)
}

// Abort cuts the FUSE connection of Leurre's mount on dir: every blocked
// reader gets an error at once (L13). It needs no privilege and works from
// the sandboxed daemon. The mount itself stays until Unmount.
func Abort(ctx context.Context, home, dir string) error {
	if !traps.IsDecoyDir(home, dir) {
		return &RefusedError{CodeNotAllowed}
	}
	m, err := isMounted(ctx, dir)
	if err != nil {
		return err
	}
	n, err := strconv.ParseUint(m.conn, 10, 32)
	if !m.ours || err != nil {
		return &RefusedError{CodeNotMounted}
	}
	f, err := os.OpenFile(fmt.Sprintf("/sys/fs/fuse/connections/%d/abort", n), os.O_WRONLY, 0)
	if err != nil {
		return fmt.Errorf("abort FUSE connection: %w", err)
	}
	_, err = f.WriteString("1")
	if err := errors.Join(err, f.Close()); err != nil {
		return fmt.Errorf("abort FUSE connection: %w", err)
	}
	return nil
}

// Create makes the decoy directory dir, if nothing is there.
func Create(ctx context.Context, home, dir string) error {
	if err := checkUnmounted(ctx, home, dir); err != nil {
		return err
	}
	if traps.CheckPlacementDir(home, dir) != nil {
		return &RefusedError{CodeNotAllowed}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return errors.New("the decoy directory cannot be created")
	}
	return checkTarget(home, dir)
}

// Remove deletes the decoy directory dir if it is empty.
func Remove(ctx context.Context, home, dir string) error {
	if err := checkUnmounted(ctx, home, dir); err != nil {
		return err
	}
	if err := unix.Rmdir(dir); err != nil && !errors.Is(err, unix.ENOENT) {
		return &RefusedError{CodeNotAllowed} // the user's files
	}
	return nil
}

func checkUnmounted(ctx context.Context, home, dir string) error {
	if !traps.IsDecoyDir(home, dir) {
		return &RefusedError{CodeNotAllowed}
	}
	m, err := isMounted(ctx, dir)
	if err != nil {
		return err
	}
	if m.ours || m.other {
		return &RefusedError{CodeAlreadyMounted}
	}
	return nil
}

// checkTarget requires an existing, empty, real directory of this user,
// outside any git repository: mounting must never hide real files.
func checkTarget(home, dir string) error {
	if traps.CheckPlacementDir(home, dir) != nil {
		return &RefusedError{CodeNotAllowed}
	}
	d, err := os.OpenFile(dir, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0) //nolint:gosec // dir is one of the fixed decoy directories (IsDecoyDir), symlinks refused
	if err != nil {
		return &RefusedError{CodeNotAllowed}
	}
	defer func() { _ = d.Close() }()
	fi, err := d.Stat()
	if err != nil {
		return &RefusedError{CodeNotAllowed}
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int64(st.Uid) != int64(os.Getuid()) {
		return &RefusedError{CodeNotAllowed}
	}
	if _, err := d.Readdirnames(1); !errors.Is(err, io.EOF) {
		return &RefusedError{CodeNotAllowed}
	}
	return nil
}

func fusermount(ctx context.Context, dir string, comm *os.File, args ...string) error {
	bin := ""
	for _, p := range fusermountPaths {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			bin = p
			break
		}
	}
	if bin == "" {
		return fmt.Errorf("%w: fusermount3 not found", ErrNoFuse)
	}
	if _, err := os.Stat("/dev/fuse"); err != nil {
		return fmt.Errorf("%w: no /dev/fuse", ErrNoFuse)
	}
	ctx, cancel := context.WithTimeout(ctx, fusermountTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // fixed binary; dir is a checked decoy directory after "--"
	cmd.Env = []string{"LC_ALL=C"}
	if comm != nil {
		cmd.ExtraFiles = []*os.File{comm} // descriptor 3
		cmd.Env = append(cmd.Env, "_FUSE_COMMFD=3")
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		// The message names the directory, which must not reach a log (A9).
		msg := strings.TrimSpace(strings.ReplaceAll(stderr.String(), dir, "<dir>"))
		return fmt.Errorf("fusermount3: %w: %.*q", err, maxStderr, msg)
	}
	return nil
}

// fuseFile extracts the single FUSE descriptor from control data and closes
// anything else.
func fuseFile(oob []byte) (*os.File, error) {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, fmt.Errorf("parse control message: %w", err)
	}
	var fds []int
	for i := range msgs {
		got, err := unix.ParseUnixRights(&msgs[i])
		if err == nil {
			fds = append(fds, got...)
		}
	}
	if len(fds) == 1 && isFuse(fds[0]) {
		return os.NewFile(uintptr(fds[0]), "/dev/fuse"), nil //nolint:gosec // a valid file descriptor
	}
	for _, fd := range fds {
		_ = unix.Close(fd)
	}
	return nil, fmt.Errorf("%w: expected one FUSE connection, got %d descriptors", errMalformed, len(fds))
}

// isFuse reports whether fd is the /dev/fuse character device (10, 229).
func isFuse(fd int) bool {
	var st unix.Stat_t
	return unix.Fstat(fd, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFCHR &&
		unix.Major(uint64(st.Rdev)) == 10 && unix.Minor(uint64(st.Rdev)) == 229 //nolint:unconvert // width differs per architecture
}
