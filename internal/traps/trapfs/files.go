package trapfs

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/EleuchAhmed/leurre/internal/traps"
	"github.com/EleuchAhmed/leurre/internal/traps/reader"
)

// Degraded mode (D6): the trap files are regular files and inotify reports
// reads without saying who made them.

const (
	watchMask = unix.IN_ACCESS | unix.IN_MODIFY | unix.IN_ATTRIB | unix.IN_DELETE | unix.IN_MOVED_FROM |
		unix.IN_DELETE_SELF | unix.IN_MOVE_SELF | unix.IN_ONLYDIR | unix.IN_DONT_FOLLOW
	changeMask = unix.IN_MODIFY | unix.IN_ATTRIB | unix.IN_DELETE | unix.IN_MOVED_FROM
	goneMask   = unix.IN_DELETE_SELF | unix.IN_MOVE_SELF | unix.IN_IGNORED
	// sameRead groups the events of one read of a file.
	sameRead = time.Second
)

// writeFiles creates the missing trap files. A different file already there
// is the user's: it is never overwritten.
func writeFiles(key []byte, ts []traps.Trap) error {
	for _, t := range ts {
		c, err := traps.Render(key, t)
		if err != nil {
			return fmt.Errorf("render trap: %w", err)
		}
		f, err := os.OpenFile(t.Placement, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o600)
		if errors.Is(err, fs.ErrExist) && isOurs(t.Placement, c.Data) {
			continue
		}
		if err != nil {
			return pathless("create trap file", err)
		}
		_, err = f.Write(c.Data)
		if err := errors.Join(err, f.Close(), os.Chtimes(t.Placement, c.ModTime, c.ModTime)); err != nil {
			return pathless("write trap file", err)
		}
	}
	return nil
}

// removeFiles deletes the trap files of the degraded mode, and only those:
// a file whose content is not exactly the trap's is left alone.
func removeFiles(key []byte, ts []traps.Trap) error {
	var errs []error
	for _, t := range ts {
		c, err := traps.Render(key, t)
		if err != nil {
			return fmt.Errorf("render trap: %w", err)
		}
		if isOurs(t.Placement, c.Data) {
			if err := os.Remove(t.Placement); err != nil {
				errs = append(errs, pathless("remove trap file", err))
			}
		}
	}
	return errors.Join(errs...)
}

func isOurs(path string, want []byte) bool {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0) //nolint:gosec // a trap placement
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() != int64(len(want)) {
		return false
	}
	got, err := io.ReadAll(io.LimitReader(f, int64(len(want))+1))
	return err == nil && bytes.Equal(got, want)
}

// pathless drops the path from an error: logs must not say where traps are.
func pathless(what string, err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	return fmt.Errorf("%s: %w", what, err)
}

// watcher reports reads and changes of the regular trap files.
type watcher struct {
	f    *os.File
	done chan struct{}
}

func watch(dir string, ts []traps.Trap, sink func(Event), changed func(what string)) (*watcher, error) {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, fmt.Errorf("inotify: %w", err)
	}
	if _, err := unix.InotifyAddWatch(fd, dir, watchMask); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("inotify: %w", err)
	}
	byName := map[string]traps.Trap{}
	for _, t := range ts {
		byName[filepath.Base(t.Placement)] = t
	}
	w := &watcher{f: os.NewFile(uintptr(fd), "inotify"), done: make(chan struct{})} //nolint:gosec // a valid file descriptor
	go func() {
		defer close(w.done)
		last := map[string]time.Time{}
		buf := make([]byte, 64<<10)
		for {
			n, err := w.f.Read(buf)
			if err != nil {
				return // closed by stop
			}
			for _, ev := range parseEvents(buf[:n]) {
				t, known := byName[ev.name]
				switch {
				case ev.mask&goneMask != 0:
					changed("the trap directory was removed or moved")
					return
				case known && ev.mask&changeMask != 0:
					changed("a trap file was changed or deleted")
				case known && ev.mask&unix.IN_ACCESS != 0:
					now := time.Now()
					if now.Sub(last[ev.name]) >= sameRead {
						sink(Event{Trap: t.ID, Kind: t.Kind, Time: now, Reader: reader.Reader{Class: reader.ClassUnknown}})
					}
					last[ev.name] = now
				}
			}
		}
	}()
	return w, nil
}

func (w *watcher) stop() {
	_ = w.f.Close()
	<-w.done
}

type inotifyEvent struct {
	mask uint32
	name string
}

// parseEvents splits an inotify(7) buffer: wd, mask, cookie, len, name.
func parseEvents(b []byte) []inotifyEvent {
	var out []inotifyEvent
	for len(b) >= unix.SizeofInotifyEvent {
		n := uint64(binary.NativeEndian.Uint32(b[12:]))
		end := unix.SizeofInotifyEvent + n
		if end > uint64(len(b)) {
			break
		}
		out = append(out, inotifyEvent{
			mask: binary.NativeEndian.Uint32(b[4:]),
			name: strings.TrimRight(string(b[unix.SizeofInotifyEvent:end]), "\x00"),
		})
		b = b[end:]
	}
	return out
}
