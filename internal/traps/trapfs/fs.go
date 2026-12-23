// Package trapfs serves the trap files: over FUSE, which tells who reads
// them, or as regular files watched with inotify when FUSE is missing (D6).
package trapfs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"

	"github.com/EleuchAhmed/leurre/internal/match"
	"github.com/EleuchAhmed/leurre/internal/traps"
	"github.com/EleuchAhmed/leurre/internal/traps/mounter"
	"github.com/EleuchAhmed/leurre/internal/traps/reader"
)

// Event is one process opening a trap file for reading (over FUSE), or one
// read (degraded mode). It is information, not an
// alert: backups and indexers read traps too (L6).
type Event struct {
	Trap   match.TrapID
	Kind   traps.Kind
	Time   time.Time
	Reader reader.Reader
}

type identifyFunc func(ctx context.Context, tid uint32) reader.Reader

// decoyDir is the root of the mount.
type decoyDir struct {
	fs.Inode
	key      []byte
	traps    []traps.Trap
	identify identifyFunc
	sink     func(Event)
	mtime    time.Time
	uid, gid uint32
}

var (
	_ fs.NodeOnAdder   = (*decoyDir)(nil)
	_ fs.NodeGetattrer = (*decoyDir)(nil)
	_ fs.NodeGetattrer = (*decoyFile)(nil)
	_ fs.NodeOpener    = (*decoyFile)(nil)
	_ fs.FileReader    = (*handle)(nil)
)

func newDir(key []byte, ts []traps.Trap, identify identifyFunc, sink func(Event)) (*decoyDir, error) {
	d := &decoyDir{
		key: key, traps: ts, identify: identify, sink: sink,
		uid: uint32(os.Getuid()), gid: uint32(os.Getgid()), //nolint:gosec // IDs fit in uint32
	}
	for _, t := range ts {
		c, err := traps.Render(key, t)
		if err != nil {
			return nil, fmt.Errorf("render trap: %w", err)
		}
		if c.ModTime.After(d.mtime) {
			d.mtime = c.ModTime
		}
	}
	return d, nil
}

func (d *decoyDir) OnAdd(ctx context.Context) {
	for _, t := range d.traps {
		c, err := traps.Render(d.key, t)
		if err != nil {
			continue // cannot happen: rendered in newDir
		}
		f := &decoyFile{dir: d, trap: t, size: uint64(len(c.Data)), mtime: c.ModTime}
		d.AddChild(filepath.Base(t.Placement), d.NewPersistentInode(ctx, f, fs.StableAttr{}), false)
	}
}

func (d *decoyDir) Getattr(_ context.Context, _ fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	out.Mode, out.Nlink, out.Size = 0o700, 2, 4096
	out.Uid, out.Gid = d.uid, d.gid
	out.SetTimes(&d.mtime, &d.mtime, &d.mtime)
	return 0
}

type decoyFile struct {
	fs.Inode
	dir   *decoyDir
	trap  traps.Trap
	size  uint64
	mtime time.Time
}

func (f *decoyFile) Getattr(_ context.Context, _ fs.FileHandle, out *fuse.AttrOut) syscall.Errno {
	out.Mode, out.Nlink, out.Size = 0o600, 1, f.size
	out.Blocks, out.Blksize = 8, 4096
	out.Uid, out.Gid = f.dir.uid, f.dir.gid
	out.SetTimes(&f.mtime, &f.mtime, &f.mtime)
	return 0
}

// Open holds the request until the opener is identified (bounded, see
// reader.Identify) and reports it. Opens are what is reported, because the
// daemon sees every one of them: splice(2) and mmap(2) go through the page
// cache even with direct I/O, so a second reader of a file that is already
// open can get the content without any Read reaching the daemon (D28).
func (f *decoyFile) Open(ctx context.Context, flags uint32) (fs.FileHandle, uint32, syscall.Errno) {
	if flags&(syscall.O_WRONLY|syscall.O_RDWR) != 0 {
		return nil, 0, syscall.EROFS
	}
	h := &handle{file: f}
	h.observe(ctx)
	return h, fuse.FOPEN_DIRECT_IO, 0
}

// handle is one open file.
type handle struct {
	file *decoyFile
	mu   sync.Mutex
	tid  uint32 // last thread seen
	pid  int    // its process, 0 if unknown
	seen bool
}

// observe reports the calling process, once in a row: the opener, then any
// other process that reads through a descriptor it was given.
func (h *handle) observe(ctx context.Context) {
	var tid uint32
	if c, ok := fuse.FromContext(ctx); ok {
		tid = c.Pid
	}
	h.mu.Lock()
	known := h.seen && h.tid == tid
	h.mu.Unlock()
	if known {
		return
	}
	r := h.file.dir.identify(ctx, tid)
	pid := 0
	if len(r.Chain) > 0 {
		pid = r.Chain[0].PID
	}
	h.mu.Lock()
	report := !h.seen || pid == 0 || pid != h.pid
	h.seen, h.tid, h.pid = true, tid, pid
	h.mu.Unlock()
	if report {
		t := h.file.trap
		h.file.dir.sink(Event{Trap: t.ID, Kind: t.Kind, Time: time.Now(), Reader: r})
	}
}

// Read serves the content.
func (h *handle) Read(ctx context.Context, dest []byte, off int64) (fuse.ReadResult, syscall.Errno) {
	h.observe(ctx)
	d, t := h.file.dir, h.file.trap
	c, err := traps.Render(d.key, t)
	if err != nil {
		return nil, syscall.EIO
	}
	if off < 0 || off >= int64(len(c.Data)) {
		return fuse.ReadResultData(nil), 0
	}
	return fuse.ReadResultData(dest[:copy(dest, c.Data[off:])]), 0
}

// serve runs the file system on an inherited FUSE connection. The returned
// channel is closed when the connection ends.
func serve(conn *os.File, dir *decoyDir) (<-chan struct{}, error) {
	// go-fuse owns and closes the descriptor it is given.
	fd, err := syscall.Dup(int(conn.Fd())) //nolint:gosec // a file descriptor fits in an int
	if err := errors.Join(err, conn.Close()); err != nil {
		return nil, fmt.Errorf("FUSE connection: %w", err)
	}
	syscall.CloseOnExec(fd)
	quiet := log.New(io.Discard, "", 0) // go-fuse messages can name files (A9)
	timeout := time.Minute
	srv, err := fuse.NewServer(
		fs.NewNodeFS(dir, &fs.Options{EntryTimeout: &timeout, AttrTimeout: &timeout, NegativeTimeout: &timeout, Logger: quiet}),
		fmt.Sprintf("/dev/fd/%d", fd),
		&fuse.MountOptions{MaxWrite: mounter.MaxRead, DisableXAttrs: true, Logger: quiet})
	if err != nil {
		return nil, fmt.Errorf("serve FUSE: %w", err)
	}
	done := make(chan struct{})
	go func() { defer close(done); srv.Serve() }()
	return done, nil
}
