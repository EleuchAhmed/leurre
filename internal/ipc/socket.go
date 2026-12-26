package ipc

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/EleuchAhmed/leurre/internal/system"
)

const (
	dirName    = "leurre"
	socketName = "leurre.sock"
	lockName   = "daemon.lock"

	mountSocketName = "mount.sock"
	mountLockName   = "mount.lock"

	// maxSocketPath is the longest path a Linux sockaddr_un can hold
	// (sun_path is 108 bytes including the terminating NUL).
	maxSocketPath = 107
)

// Errors about the socket location and the daemon instance.
var (
	ErrNoRuntimeDir     = errors.New("XDG_RUNTIME_DIR is not set or not absolute")
	ErrPathTooLong      = errors.New("socket path too long for a Unix socket")
	ErrUnsafeDir        = errors.New("unsafe socket directory")
	ErrNotSocket        = errors.New("socket path exists and is not a socket")
	ErrAlreadyRunning   = errors.New("another leurre daemon is already running")
	ErrDaemonNotRunning = errors.New("leurre daemon is not running")
)

// Paths are the files of the daemon's runtime directory.
type Paths struct {
	Dir    string
	Socket string
	Lock   string
	// System: the directory belongs to root and systemd made the socket
	// (hardened mode, D36).
	System bool
}

// ResolvePaths returns the runtime paths under $XDG_RUNTIME_DIR/leurre. There
// is deliberately no fallback (e.g. /tmp): a guessable shared location could
// be pre-created by another user (D24).
func ResolvePaths(getenv func(string) string) (Paths, error) {
	base := getenv("XDG_RUNTIME_DIR")
	if base == "" || !filepath.IsAbs(base) {
		return Paths{}, ErrNoRuntimeDir
	}
	dir := filepath.Join(filepath.Clean(base), dirName)
	p := Paths{
		Dir:    dir,
		Socket: filepath.Join(dir, socketName),
		Lock:   filepath.Join(dir, lockName),
	}
	_, p.System = system.From(getenv)
	if len(p.Socket) > maxSocketPath {
		return Paths{}, fmt.Errorf("%w: %d bytes, limit %d", ErrPathTooLong, len(p.Socket), maxSocketPath)
	}
	return p, nil
}

// ResolveMountPaths returns the runtime paths of the mount helper (D27). It
// shares the daemon's directory, with its own socket and lock.
func ResolveMountPaths(getenv func(string) string) (Paths, error) {
	p, err := ResolvePaths(getenv)
	if err != nil {
		return Paths{}, err
	}
	// Same length as the daemon's paths or shorter: already checked.
	p.Socket = filepath.Join(p.Dir, mountSocketName)
	p.Lock = filepath.Join(p.Dir, mountLockName)
	return p, nil
}

// prepareDir creates the runtime directory with mode 0700, or checks that an
// existing one is safe (see checkDir). The parent ($XDG_RUNTIME_DIR) must not
// let another user rename or replace it.
func prepareDir(dir string) error {
	if err := checkParent(filepath.Dir(dir)); err != nil {
		return err
	}
	err := os.Mkdir(dir, 0o700)
	if err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("create runtime directory: %w", err)
	}
	return checkDir(dir, ownUID())
}

// checkDir requires a real directory (not a symlink) owned by uid with mode
// exactly 0700. The client runs it too, before trusting the socket inside.
func checkDir(dir string, uid uint32) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("check runtime directory: %w", err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%w: %s is not a directory", ErrUnsafeDir, dir)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%w: cannot read owner of %s", ErrUnsafeDir, dir)
	}
	if st.Uid != uid {
		return fmt.Errorf("%w: %s is owned by uid %d, want %d", ErrUnsafeDir, dir, st.Uid, uid)
	}
	if fi.Mode().Perm() != 0o700 {
		return fmt.Errorf("%w: %s has mode %04o, want 0700", ErrUnsafeDir, dir, fi.Mode().Perm())
	}
	return nil
}

// checkParent requires the parent to be owned by us or root, and not
// writable by others unless it is sticky (like /tmp).
func checkParent(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("check %s: %w", dir, err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.IsDir() {
		return fmt.Errorf("%w: %s is not a usable directory", ErrUnsafeDir, dir)
	}
	if st.Uid != ownUID() && st.Uid != 0 {
		return fmt.Errorf("%w: %s is owned by uid %d", ErrUnsafeDir, dir, st.Uid)
	}
	if fi.Mode().Perm()&0o022 != 0 && fi.Mode()&fs.ModeSticky == 0 {
		return fmt.Errorf("%w: %s is writable by other users", ErrUnsafeDir, dir)
	}
	return nil
}

// checkSystemDir requires a real directory that only root can change.
func checkSystemDir(dir string, root uint32) error {
	var st unix.Stat_t
	if err := unix.Lstat(dir, &st); err != nil {
		return fmt.Errorf("check runtime directory: %w", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != root || st.Mode&0o022 != 0 {
		return fmt.Errorf("%w: %s must be a directory that only root can write", ErrUnsafeDir, dir)
	}
	return nil
}

func ownUID() uint32 { return uint32(os.Getuid()) } //nolint:gosec // a uid fits in uint32

// Listener is the daemon's socket listener. It holds the single-instance
// lock until Close.
type Listener struct {
	*net.UnixListener
	lock  *os.File
	paths Paths
	ino   uint64 // inode of the socket file we bound
	dev   uint64

	closeOnce sync.Once
	closeErr  error
}

// Listen prepares the runtime directory, takes the single-instance lock,
// replaces a stale socket and listens with mode 0600.
func Listen(ctx context.Context, paths Paths) (*Listener, error) {
	if err := prepareDir(paths.Dir); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(paths.Lock, os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file: %w", err)
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil { //nolint:gosec // a file descriptor fits in an int
		_ = lock.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrAlreadyRunning
		}
		return nil, fmt.Errorf("lock %s: %w", paths.Lock, err)
	}
	l, err := listenSocket(ctx, paths.Socket)
	if err != nil {
		_ = lock.Close()
		return nil, err
	}
	fi, err := os.Lstat(paths.Socket)
	if err != nil {
		_ = l.Close()
		_ = lock.Close()
		return nil, fmt.Errorf("check socket: %w", err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		_ = l.Close()
		_ = lock.Close()
		return nil, fmt.Errorf("check socket: no inode information")
	}
	return &Listener{UnixListener: l, lock: lock, paths: paths, ino: st.Ino, dev: st.Dev}, nil
}

// ErrNotActivated: in hardened mode, systemd makes the socket.
var ErrNotActivated = errors.New("in hardened mode, this command is started by systemd only")

// firstActivated is the first descriptor that systemd passes.
const firstActivated = 3

// ListenActivated returns the socket that systemd made for this service. The
// daemon cannot make it itself: it belongs to another user (D36).
func ListenActivated(getenv func(string) string, paths Paths) (*Listener, error) {
	if getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) || getenv("LISTEN_FDS") != "1" {
		return nil, ErrNotActivated
	}
	return listenerFrom(os.NewFile(firstActivated, "socket"), paths, 0)
}

// listenerFrom takes over f, which must be the socket at the expected path.
func listenerFrom(f *os.File, paths Paths, root uint32) (*Listener, error) {
	defer func() { _ = f.Close() }() // FileListener keeps a copy
	if err := checkSystemDir(paths.Dir, root); err != nil {
		return nil, err
	}
	nl, err := net.FileListener(f)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNotActivated, err)
	}
	l, ok := nl.(*net.UnixListener)
	if !ok || l.Addr().String() != paths.Socket {
		_ = nl.Close()
		return nil, fmt.Errorf("%w: not the expected socket", ErrNotActivated)
	}
	var st unix.Stat_t
	if err := unix.Lstat(paths.Socket, &st); err != nil {
		_ = l.Close()
		return nil, fmt.Errorf("check socket: %w", err)
	}
	return &Listener{UnixListener: l, paths: paths, ino: st.Ino, dev: st.Dev}, nil //nolint:unconvert // width differs per architecture
}

// ErrSocketReplaced means the file at the socket path is no longer the socket
// this daemon bound: another process removed or replaced it (L16).
var ErrSocketReplaced = errors.New("socket path no longer points to this daemon")

// CheckSocket verifies that the socket path still holds the socket this
// listener bound. The watchdog runs it on every tick.
func (l *Listener) CheckSocket() error {
	fi, err := os.Lstat(l.paths.Socket)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrSocketReplaced, err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Ino != l.ino || st.Dev != l.dev {
		return ErrSocketReplaced
	}
	return nil
}

// listenSocket must be called with the instance lock held: any socket left
// at path then belongs to a dead daemon.
func listenSocket(ctx context.Context, path string) (*net.UnixListener, error) {
	fi, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("check socket path: %w", err)
	case fi.Mode().Type() != fs.ModeSocket:
		return nil, fmt.Errorf("%w: %s", ErrNotSocket, path)
	default:
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("remove stale socket: %w", err)
		}
	}
	var lc net.ListenConfig
	nl, err := lc.Listen(ctx, "unix", path)
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", path, err)
	}
	l, ok := nl.(*net.UnixListener)
	if !ok {
		_ = nl.Close()
		return nil, fmt.Errorf("listen on %s: not a Unix listener", path)
	}
	// The directory is 0700, so the default mode is never reachable by
	// another user before this chmod.
	if err := os.Chmod(path, 0o600); err != nil {
		_ = l.Close()
		return nil, fmt.Errorf("chmod socket: %w", err)
	}
	return l, nil
}

// Paths returns the paths the listener uses.
func (l *Listener) Paths() Paths { return l.paths }

// Close stops listening, removes the socket and releases the lock. It is
// safe to call more than once. Server.Serve closes only the accepting socket,
// so the lock is held until this call.
func (l *Listener) Close() error {
	l.closeOnce.Do(func() {
		var errs []error
		// Serve may already have closed the accepting socket.
		if err := l.UnixListener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, fmt.Errorf("close socket: %w", err))
		}
		if l.lock == nil { // systemd runs one daemon
			l.closeErr = errors.Join(errs...)
			return
		}
		if err := l.lock.Close(); err != nil {
			errs = append(errs, fmt.Errorf("release lock: %w", err))
		}
		l.closeErr = errors.Join(errs...)
	})
	return l.closeErr
}
