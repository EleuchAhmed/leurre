package guard

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	dirMask = unix.IN_CREATE | unix.IN_CLOSE_WRITE | unix.IN_MOVED_TO | unix.IN_MOVED_FROM | unix.IN_DELETE |
		unix.IN_DELETE_SELF | unix.IN_MOVE_SELF | unix.IN_ONLYDIR | unix.IN_DONT_FOLLOW
	maxWatched = 2000
)

// watcher says that something changed in one of the directories, not what:
// the check reads the files again anyway.
type watcher struct {
	f       *os.File
	fd      int
	known   map[int]bool // watch descriptors
	changed chan struct{}
	done    chan struct{}
}

func newWatcher() (*watcher, error) {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, fmt.Errorf("inotify: %w", err)
	}
	w := &watcher{f: os.NewFile(uintptr(fd), "inotify"), fd: fd, known: map[int]bool{}, changed: make(chan struct{}, 1), done: make(chan struct{})} //nolint:gosec // a valid file descriptor
	go func() {
		defer close(w.done)
		buf := make([]byte, 64<<10)
		for {
			n, err := w.f.Read(buf)
			if err != nil {
				return // closed
			}
			if !relevant(buf[:n]) {
				continue
			}
			select {
			case w.changed <- struct{}{}:
			default: // already pending
			}
		}
	}()
	return w, nil
}

// relevant reports whether a buffer of inotify(7) events (wd, mask, cookie,
// len, name) holds a change that matters. Claude Code writes its session
// files all the time in a watched directory.
func relevant(b []byte) bool {
	for len(b) >= unix.SizeofInotifyEvent {
		mask := binary.NativeEndian.Uint32(b[4:])
		end := unix.SizeofInotifyEvent + uint64(binary.NativeEndian.Uint32(b[12:]))
		if end > uint64(len(b)) {
			return true
		}
		name := strings.TrimRight(string(b[unix.SizeofInotifyEvent:end]), "\x00")
		if mask&(unix.IN_ISDIR|unix.IN_DELETE_SELF|unix.IN_MOVE_SELF|unix.IN_Q_OVERFLOW) != 0 ||
			slices.Contains([]string{".json", ".service", ".conf", ".yaml"}, filepath.Ext(name)) {
			return true
		}
		b = b[end:]
	}
	return false
}

// sync adds the directories. Adding one twice changes nothing, and one that
// was deleted and made again gets a new watch. added: at least one is new.
func (w *watcher) sync(dirs []string) (added bool) {
	for _, d := range dirs[:min(len(dirs), maxWatched)] {
		wd, err := unix.InotifyAddWatch(w.fd, d, dirMask)
		if err != nil {
			continue // the check every minute covers it
		}
		if !w.known[wd] { // numbers are never reused
			w.known[wd] = true
			added = true
		}
	}
	return added
}

func (w *watcher) close() {
	_ = w.f.Close()
	<-w.done
}
