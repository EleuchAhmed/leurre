package trapfs

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/EleuchAhmed/leurre/internal/ipc"
	"github.com/EleuchAhmed/leurre/internal/traps"
	"github.com/EleuchAhmed/leurre/internal/traps/mounter"
	"github.com/EleuchAhmed/leurre/internal/traps/reader"
)

const (
	mountTimeout = 8 * time.Second
	drainTimeout = 2 * time.Second
	// maxEventsPerSec bounds the log lines a process reading traps in a loop
	// can cause.
	maxEventsPerSec = 20
)

// Config describes the traps to serve.
type Config struct {
	Home     string
	Helper   ipc.Paths // the mount helper's
	Key      []byte    // trap-value subkey
	Registry traps.Registry
	Logger   *slog.Logger
	NoFuse   bool // tests: force the degraded mode
	// UID and GID own the trap files that readers see. With Helper.System
	// the daemon is another user; otherwise they are its own.
	UID, GID uint32
	// Record, if set, receives each read that is logged, and Missed the
	// number of reads over the log's limit. Neither may block: the reader
	// is waiting.
	Record func(Event)
	Missed func(int)
	// Lost, if set, is called once when the trap files stop working. It must
	// not block.
	Lost func()
	// TurnedOff, if set, tells whether the user has turned the trap files
	// off since Start; Disabled is then called instead of Lost.
	TurnedOff func() bool
	Disabled  func()
}

// Service serves the trap files until Stop.
type Service struct {
	cfg     Config
	dir     string
	served  <-chan struct{} // FUSE: closed when the connection ends
	watcher *watcher        // degraded mode

	mu       sync.Mutex
	state    ipc.TrapFiles
	stopping bool

	limMu      sync.Mutex
	second     int64
	inSecond   int
	suppressed int
}

// Start serves the trap files over FUSE, or in degraded mode. The decoy
// directory must exist: `leurre traps enable` creates it after the user's
// confirmation (rule 4).
func Start(ctx context.Context, cfg Config) (*Service, error) {
	dir, err := cfg.Registry.Dir()
	if err != nil {
		return nil, fmt.Errorf("trap files: %w", err)
	}
	if !traps.IsDecoyDir(cfg.Home, dir) {
		return nil, errors.New("trap files: the registered directory is not a decoy directory of this home")
	}
	s := &Service{cfg: cfg, dir: dir}
	ctx, cancel := context.WithTimeout(ctx, mountTimeout)
	defer cancel()

	ferr := s.startFuse(ctx)
	if ferr == nil {
		return s, nil
	}
	if cfg.Helper.System {
		// The daemon cannot write regular files in the user's home (D36).
		return nil, fmt.Errorf("trap files need FUSE in hardened mode: %w", ferr)
	}
	cfg.Logger.WarnContext(ctx, "traps: FUSE cannot be used, falling back to degraded mode: reads are seen, but not who reads", "err", ferr)
	if err := s.startFiles(ctx); err != nil {
		return nil, fmt.Errorf("trap files: %w", err)
	}
	return s, nil
}

func (s *Service) startFuse(ctx context.Context) error {
	if s.cfg.NoFuse {
		return mounter.ErrNoFuse
	}
	// Left by a daemon that died: a mount first, since the files under it
	// cannot be reached, then the files of a degraded run.
	mounted, err := mounter.IsMounted(ctx, s.dir)
	if err != nil {
		return err //nolint:wrapcheck // already described
	}
	if mounted {
		if err := s.unmount(ctx); err != nil {
			return fmt.Errorf("remove the previous mount: %w", err)
		}
	}
	if err := removeFiles(s.cfg.Key, s.cfg.Registry.Traps); err != nil {
		return err
	}
	dir, err := newDir(s.cfg.Key, s.cfg.Registry.Traps, reader.New().Identify, s.report)
	if err != nil {
		return err
	}
	if s.cfg.Helper.System {
		dir.uid, dir.gid = s.cfg.UID, s.cfg.GID
	}
	conn, err := mounter.RequestMount(ctx, s.cfg.Helper, s.dir)
	if errors.Is(err, ipc.ErrDaemonNotRunning) && !s.cfg.Helper.System {
		// No helper: works when the daemon is not sandboxed (D27).
		conn, err = mounter.Mount(ctx, s.cfg.Home, s.dir)
	}
	if err != nil {
		return err //nolint:wrapcheck // already described
	}
	if s.served, err = serve(conn, dir); err != nil {
		return errors.Join(err, s.unmount(ctx))
	}
	s.state = ipc.TrapFilesFuse
	go func() {
		<-s.served
		s.lost("the trap directory was unmounted or its connection cut")
	}()
	return nil
}

func (s *Service) startFiles(ctx context.Context) error {
	if mounted, err := mounter.IsMounted(ctx, s.dir); err != nil || mounted {
		return errors.Join(errors.New("a previous mount cannot be removed"), err)
	}
	if fi, err := os.Lstat(s.dir); err != nil || !fi.IsDir() {
		return errors.New("the decoy directory is missing (run `leurre traps enable`)")
	}
	if err := traps.CheckPlacementDir(s.cfg.Home, s.dir); err != nil {
		return errors.New("the decoy directory is not usable (symlink or git repository)")
	}
	if err := writeFiles(s.cfg.Key, s.cfg.Registry.Traps); err != nil {
		return errors.Join(err, removeFiles(s.cfg.Key, s.cfg.Registry.Traps))
	}
	// Watched only now: our own writes are not events.
	w, err := watch(s.dir, s.cfg.Registry.Traps, s.report, s.lost)
	if err != nil {
		return errors.Join(err, removeFiles(s.cfg.Key, s.cfg.Registry.Traps))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.watcher = w
	if s.state == "" { // not lost already
		s.state = ipc.TrapFilesDegraded
	}
	return nil
}

// State reports how the traps are served now.
func (s *Service) State(ctx context.Context) ipc.TrapFiles {
	s.mu.Lock()
	st := s.state
	s.mu.Unlock()
	if st == ipc.TrapFilesFuse {
		// A lazy unmount keeps the connection open while a process uses it.
		if mounted, err := mounter.IsMounted(ctx, s.dir); err == nil && !mounted {
			s.lost("the trap directory was unmounted")
			s.mu.Lock()
			defer s.mu.Unlock()
			return s.state
		}
	}
	return st
}

// lost records that the traps no longer work: a sign of tampering (D6),
// unless the user has just turned them off.
func (s *Service) lost(what string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping || s.state == ipc.TrapFilesLost || s.state == ipc.TrapFilesOff {
		return
	}
	if s.cfg.TurnedOff != nil && s.cfg.TurnedOff() {
		s.state = ipc.TrapFilesOff
		s.cfg.Logger.Info("traps: trap files turned off with `leurre traps disable`")
		if s.cfg.Disabled != nil {
			s.cfg.Disabled()
		}
		return
	}
	s.state = ipc.TrapFilesLost
	s.cfg.Logger.Warn("traps: trap files no longer work, possible tampering; restart the daemon to restore them", "reason", what)
	if s.cfg.Lost != nil {
		s.cfg.Lost()
	}
}

// report logs one read: trap ID, kind and reader, no path and no content.
func (s *Service) report(e Event) {
	s.limMu.Lock()
	defer s.limMu.Unlock()
	if now := e.Time.Unix(); now != s.second {
		if s.suppressed > 0 {
			s.cfg.Logger.Warn("traps: too many trap reads, some were not logged", "suppressed", s.suppressed)
		}
		s.second, s.inSecond, s.suppressed = now, 0, 0
	}
	if s.inSecond++; s.inSecond > maxEventsPerSec {
		s.suppressed++
		if s.cfg.Missed != nil {
			s.cfg.Missed(1)
		}
		return
	}
	s.cfg.Logger.Info("traps: trap file read", "trap", e.Trap, "kind", e.Kind, "reader", e.Reader)
	if s.cfg.Record != nil {
		s.cfg.Record(e)
	}
}

// Stop removes the mount or the regular files. The decoy directory stays.
func (s *Service) Stop(ctx context.Context) error {
	s.mu.Lock()
	s.stopping = true
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, mountTimeout)
	defer cancel()
	if s.watcher != nil {
		s.watcher.stop()
		return removeFiles(s.cfg.Key, s.cfg.Registry.Traps)
	}
	mounted, err := mounter.IsMounted(ctx, s.dir)
	if err != nil {
		return err //nolint:wrapcheck // already described
	}
	if !mounted {
		return nil
	}
	err = s.unmount(ctx)
	if err == nil {
		select {
		case <-s.served:
			return nil
		case <-time.After(drainTimeout):
			// Detached, but a process still has it open. The connection ends
			// with this process.
			return nil
		}
	}
	// Release readers even if the mount cannot be removed.
	return errors.Join(err, mounter.Abort(ctx, s.cfg.Home, s.dir))
}

func (s *Service) unmount(ctx context.Context) error {
	return Unmount(ctx, s.cfg.Home, s.cfg.Helper, s.dir)
}

// Unmount detaches the trap directory through the helper, or directly when
// there is no helper. It does nothing if it is not mounted.
func Unmount(ctx context.Context, home string, helper ipc.Paths, dir string) error {
	ctx, cancel := context.WithTimeout(ctx, mountTimeout)
	defer cancel()
	err := mounter.RequestUnmount(ctx, helper, dir)
	if errors.Is(err, ipc.ErrDaemonNotRunning) && !helper.System {
		err = mounter.Unmount(ctx, home, dir)
	}
	var refused *mounter.RefusedError
	if errors.As(err, &refused) && refused.Code == mounter.CodeNotMounted {
		return nil
	}
	return err //nolint:wrapcheck // already described
}

// Remove deletes what a stopped or killed daemon may have left, then the
// decoy directory if it is empty. Files that are not Leurre's stay, and so
// does the directory (removed is then false).
func Remove(ctx context.Context, cfg Config) (removed bool, err error) {
	dir, err := cfg.Registry.Dir()
	if err != nil {
		return false, fmt.Errorf("trap files: %w", err)
	}
	if !traps.IsDecoyDir(cfg.Home, dir) {
		return false, errors.New("trap files: not a decoy directory of this home")
	}
	if err := Unmount(ctx, cfg.Home, cfg.Helper, dir); err != nil {
		return false, err
	}
	if err := removeFiles(cfg.Key, cfg.Registry.Traps); err != nil {
		return false, err
	}
	if cfg.Helper.System {
		ctx, cancel := context.WithTimeout(ctx, mountTimeout)
		defer cancel()
		var refused *mounter.RefusedError
		if err := mounter.RequestRemove(ctx, cfg.Helper, dir); errors.As(err, &refused) {
			return false, nil
		} else if err != nil {
			return false, err //nolint:wrapcheck // already described
		}
		return true, nil
	}
	if err := os.Remove(filepath.Clean(dir)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, nil // not empty: the user's files
	}
	return true, nil
}
