package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/EleuchAhmed/leurre/internal/guard"
	"github.com/EleuchAhmed/leurre/internal/intercept"
	"github.com/EleuchAhmed/leurre/internal/ipc"
	"github.com/EleuchAhmed/leurre/internal/keys"
	"github.com/EleuchAhmed/leurre/internal/match"
	"github.com/EleuchAhmed/leurre/internal/store"
	"github.com/EleuchAhmed/leurre/internal/traps"
	"github.com/EleuchAhmed/leurre/internal/traps/trapfs"
)

// statusTimeout bounds `leurre status`; it is not on the hook path.
const statusTimeout = 2 * time.Second

const maxRetentionDays = 3650

func newDaemonCmd(getenv func(string) string) *cobra.Command {
	var allow []uint
	var retentionDays uint
	cmd := &cobra.Command{
		Use:   "daemon",
		Short: "Run the Leurre user daemon",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			uids, err := toUIDs(allow)
			if err != nil {
				return err
			}
			if retentionDays < 1 || retentionDays > maxRetentionDays {
				return fmt.Errorf("--retention-days %d: must be between 1 and %d", retentionDays, maxRetentionDays)
			}
			return runDaemon(cmd.Context(), daemonConfig{
				getenv: getenv, allow: uids, logOut: cmd.ErrOrStderr(),
				retention: time.Duration(retentionDays) * 24 * time.Hour, //nolint:gosec // bounded above
			})
		},
	}
	cmd.Flags().UintSliceVar(&allow, "allow-uid", nil,
		"also accept clients with this UID (hardened mode, the daemon runs as another user); repeatable")
	cmd.Flags().UintVar(&retentionDays, "retention-days", uint(store.DefaultRetention/(24*time.Hour)), "delete recorded events after this many days")
	return cmd
}

func toUIDs(in []uint) ([]uint32, error) {
	out := make([]uint32, 0, len(in))
	for _, u := range in {
		if u > math.MaxUint32 {
			return nil, fmt.Errorf("--allow-uid %d: not a valid UID", u)
		}
		out = append(out, uint32(u))
	}
	return out, nil
}

// daemonConfig holds what runDaemon needs. Tests either inject traps and
// a fingerprint key directly, or a fake keyring (D26 path).
type daemonConfig struct {
	getenv  func(string) string
	allow   []uint32
	logOut  io.Writer
	traps   []match.Trap    // with keys: skip the master key and registry
	keys    match.KeySource // with traps
	keyring keys.Keyring    // nil: the system keyring

	retention time.Duration // of recorded events; 0: the default
}

// systemKeyring is the keyring the daemon uses. Tests replace it in
// TestMain so that they never touch the user's real keyring.
var systemKeyring keys.Keyring = keys.OSKeyring{}

// loadedTraps is what the daemon needs to detect and serve traps.
type loadedTraps struct {
	keys    match.KeySource
	values  []match.Trap
	storage keys.Storage
	files   *trapfs.Config // nil when a test injected the traps

	storeKey []byte // nil when a test injected the traps: no history
	dataDir  string
	created  bool // the trap registry is new
}

// loadTraps returns the fingerprint key source, the trap values, the key
// storage and the trap files to serve: from the master key and the trap registry (D26), unless a
// test injected them.
func loadTraps(ctx context.Context, cfg daemonConfig, logger *slog.Logger) (loadedTraps, error) {
	if cfg.keys != nil {
		return loadedTraps{keys: cfg.keys, values: cfg.traps, storage: keys.StorageKeyring}, nil
	}
	dataDir := keys.DataDir(cfg.getenv)
	home := cfg.getenv("HOME")
	if dataDir == "" || !filepath.IsAbs(home) {
		return loadedTraps{}, errors.New("daemon: HOME (or XDG_DATA_HOME) must be an absolute path")
	}
	kr := cfg.keyring
	if kr == nil {
		kr = systemKeyring
	}
	master, err := keys.Load(ctx, kr, dataDir)
	if err != nil {
		return loadedTraps{}, fmt.Errorf("daemon: master key: %w", err)
	}
	if master.Storage() == keys.StorageFile {
		logger.WarnContext(ctx, "daemon: no usable system keyring; the master key is in a 0600 file in Leurre's data directory, readable by any process of this user (D26)")
	}
	setup, err := traps.Ensure(ctx, master, dataDir, home, logger)
	if err != nil {
		return loadedTraps{}, fmt.Errorf("daemon: traps: %w", err)
	}
	if setup.Created {
		logger.InfoContext(ctx, "daemon: created new trap values", "traps", len(setup.Registry.Traps))
	}
	storeKey, err := master.Subkey(keys.LabelStore)
	if err != nil {
		return loadedTraps{}, fmt.Errorf("daemon: %w", err)
	}
	mount, err := ipc.ResolveMountPaths(cfg.getenv)
	if err != nil {
		return loadedTraps{}, fmt.Errorf("daemon: %w", err)
	}
	return loadedTraps{
		keys:    keys.KeySource{Master: master, Label: keys.LabelFingerprint},
		values:  setup.Match,
		storage: master.Storage(),

		storeKey: storeKey,
		dataDir:  dataDir,
		created:  setup.Created,

		files: &trapfs.Config{
			Home: filepath.Clean(home), Socket: mount.Socket, Key: setup.ValueKey, Registry: setup.Registry, Logger: logger,
		},
	}, nil
}

// protectedPaths lists Leurre's own files for the anti-tampering checks.
// Entries that cannot be resolved are skipped and returned in skipped, so
// that the daemon says which protections are missing.
func protectedPaths(getenv func(string) string, paths ipc.Paths) (out, skipped []string) {
	out = []string{paths.Dir}
	if home := getenv("HOME"); filepath.IsAbs(home) {
		for _, p := range []string{".config/leurre", ".local/share/leurre", ".local/state/leurre", ".config/systemd/user/leurre.service", ".config/systemd/user/leurre-mount.service", ".config/systemd/user/leurre-watch.service"} {
			out = append(out, filepath.Join(home, p))
		}
	} else {
		skipped = append(skipped, "Leurre's files under HOME (HOME is not an absolute path)")
	}
	exe, err := os.Executable()
	switch {
	case err != nil:
		skipped = append(skipped, "the leurre binary (its path is unknown)")
	case filepath.Base(exe) != "leurre":
		// A renamed binary or a test binary: a name like "go" or "main"
		// would make every command naming it look like tampering.
		skipped = append(skipped, "the leurre binary (it is not named leurre)")
	default:
		out = append(out, exe)
	}
	return out, skipped
}

// countIDs counts distinct trap IDs (an AWS trap has two values).
func countIDs(ts []match.Trap) int {
	seen := map[match.TrapID]bool{}
	for _, t := range ts {
		seen[t.ID] = true
	}
	return len(seen)
}

// runDaemon serves the socket until ctx is canceled (SIGINT/SIGTERM).
func runDaemon(ctx context.Context, cfg daemonConfig) error {
	getenv, allow := cfg.getenv, cfg.allow
	logger := slog.New(slog.NewTextHandler(cfg.logOut, nil))
	paths, err := ipc.ResolvePaths(getenv)
	if err != nil {
		return fmt.Errorf("daemon: %w", err)
	}
	l, err := ipc.Listen(ctx, paths)
	if err != nil {
		return fmt.Errorf("daemon: %w", err)
	}
	// Closed last, after Serve has drained: the instance lock is held until
	// every connection is done.
	defer func() {
		if err := l.Close(); err != nil {
			logger.WarnContext(ctx, "daemon: closing the socket failed", "err", err)
		}
	}()

	// Keys and traps come after Listen: the instance lock is held, so two
	// daemons never create a key or a registry at the same time, and a
	// daemon that cannot run creates neither.
	loaded, err := loadTraps(ctx, cfg, logger)
	if err != nil {
		return err
	}
	set, err := match.NewSet(ctx, loaded.keys, loaded.values)
	if err != nil {
		return fmt.Errorf("daemon: load traps: %w", err)
	}
	trapCount := countIDs(loaded.values)

	policy := ipc.NewPeerPolicy(allow...)
	if len(allow) > 0 {
		logger.WarnContext(ctx, "daemon: --allow-uid is accepted, but other users cannot reach this socket yet (hardened-mode socket location is still open, DECISIONS.md)")
	}
	protected, skipped := protectedPaths(getenv, paths)
	for _, what := range skipped {
		logger.WarnContext(ctx, "daemon: anti-tampering does not cover "+what)
	}
	// Stopped after the traps and the server, which feed it.
	notifier := guard.NewNotifier(getenv, logger)
	hist := startHistory(ctx, loaded, cfg.retention, notifier.Alert, logger)
	defer hist.stop()
	if loaded.files != nil {
		loaded.files.Record, loaded.files.Missed, loaded.files.Lost = hist.trapRead, hist.missed, hist.trapsLost
	}
	trapState, stopTraps := startTrapFiles(ctx, loaded.files)
	defer stopTraps()
	checker := &timedChecker{Checker: &intercept.Analyzer{
		Traps:  set,
		Tamper: intercept.TamperConfig{DaemonPID: os.Getpid(), Home: getenv("HOME"), RuntimeDir: paths.Dir, Protected: protected},
		Logger: logger,
		Record: hist.finding,
	}}
	watch, err := newWatchers(getenv, loaded, hist, logger)
	if err != nil {
		logger.ErrorContext(ctx, "daemon: changes to Leurre's hook and to the agents are not watched", "err", err)
	}
	guardState := func() *ipc.GuardStatus {
		if watch == nil {
			return nil
		}
		s := watch.guard.Status()
		s.LastDrift = watch.drift.LastLook()
		s.LastHook, s.Notify = checker.lastCall(), notifier.Available()
		return &s
	}
	srv := &ipc.Server{
		Handler: &ipc.BaseHandler{
			Version:    version,
			PID:        os.Getpid(),
			StartedAt:  time.Now(),
			PeerMode:   policy.Mode(),
			KeyStorage: string(loaded.storage),
			Traps:      trapCount,
			TrapFiles:  trapState,
			History:    hist.state,
			Guard:      guardState,
			Checker:    checker,
		},
		Policy: policy,
		Logger: logger,
	}

	serveCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	served := make(chan error, 1)
	go func() { served <- srv.Serve(serveCtx, l) }()

	wg.Go(func() {
		notifier.Probe(serveCtx, getenv)
		notifier.Run(serveCtx)
	})
	if watch != nil {
		wg.Go(func() { watch.guard.Run(serveCtx) })
		wg.Go(func() { watch.drift.Run(serveCtx) })
	}

	switch iv, ok, err := ipc.WatchdogInterval(getenv); {
	case err != nil:
		logger.ErrorContext(ctx, "daemon: watchdog disabled, systemd will restart the daemon", "err", err)
	case ok:
		wg.Go(func() { ipc.RunWatchdog(serveCtx, getenv, iv, selfCheck(l, paths.Socket), logger) })
	}
	if err := ipc.Notify(ctx, getenv, "READY=1"); err != nil {
		logger.WarnContext(ctx, "daemon: readiness notification failed", "err", err)
	}
	logger.InfoContext(ctx, "daemon: listening", "socket", paths.Socket, "peer_mode", policy.Mode())

	serveErr, finished := awaitStop(ctx, served)
	if err := ipc.Notify(context.WithoutCancel(ctx), getenv, "STOPPING=1"); err != nil {
		logger.WarnContext(ctx, "daemon: stopping notification failed", "err", err)
	}
	cancel()
	if !finished {
		serveErr = <-served
	}
	wg.Wait()
	logger.InfoContext(ctx, "daemon: stopped")
	if serveErr != nil {
		return fmt.Errorf("daemon: %w", serveErr)
	}
	return nil
}

// awaitStop waits for the stop signal or the end of the server. Serve also
// ends when ctx is canceled, so both can be ready together: finished tells
// whether its only result was received, and must not be waited for again.
func awaitStop(ctx context.Context, served <-chan error) (err error, finished bool) {
	select {
	case <-ctx.Done():
		return nil, false
	case err := <-served:
		return err, true
	}
}

// selfCheck is the watchdog's health test (D24, L16): the socket path must
// still be the socket this daemon bound, and a status request through it must
// be answered by this very process.
func selfCheck(l *ipc.Listener, socket string) func(context.Context) error {
	pid := os.Getpid()
	return func(ctx context.Context) error {
		if err := l.CheckSocket(); err != nil {
			return err
		}
		resp, err := ipc.Call(ctx, socket, ipc.Request{Type: ipc.TypeStatus})
		if err != nil {
			return err
		}
		if resp.Status == nil || resp.Status.PID != pid {
			return ipc.ErrSocketReplaced
		}
		return nil
	}
}

func newStatusCmd(getenv func(string) string) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show daemon, hooks and traps status",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runStatus(cmd.Context(), getenv, cmd.OutOrStdout())
		},
	}
}

// refusalHints gives the next step for each refusal code.
var refusalHints = map[ipc.ErrorCode]string{
	ipc.CodeBusy:               "the daemon is serving too many connections; retry, and check which process holds them",
	ipc.CodePeerRejected:       "the daemon does not accept this user",
	ipc.CodeUnsupportedVersion: "the daemon speaks another protocol version; restart it with `systemctl --user restart leurre`",
	ipc.CodeInternal:           "internal daemon error; see its logs (`journalctl --user -u leurre`)",
}

func runStatus(ctx context.Context, getenv func(string) string, out io.Writer) error {
	paths, err := ipc.ResolvePaths(getenv)
	if err != nil {
		return fmt.Errorf("status: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, statusTimeout)
	defer cancel()
	resp, err := ipc.Call(ctx, paths.Socket, ipc.Request{Type: ipc.TypeStatus})
	var re *ipc.RemoteError
	switch {
	case errors.Is(err, ipc.ErrDaemonNotRunning):
		return fmt.Errorf("status: %w (start it with `systemctl --user start leurre` or `leurre daemon`)", err)
	case errors.Is(err, ipc.ErrUnsupportedVersion):
		return fmt.Errorf("status: %w: restart the daemon with `systemctl --user restart leurre`", err)
	case errors.As(err, &re):
		hint, ok := refusalHints[re.Code]
		if !ok {
			hint = "unexpected refusal"
		}
		return fmt.Errorf("status: %w: %s", err, hint)
	case err != nil:
		return fmt.Errorf("status: %w", err)
	case resp.Status == nil:
		return fmt.Errorf("status: %w: no status in the answer", ipc.ErrMalformed)
	}
	// DecodeResponse has already restricted these fields to plain text.
	s := resp.Status
	_, err = fmt.Fprintf(out,
		"daemon:   running\nversion:  %s\nprotocol: %d\npid:      %d\nstarted:  %s\nuptime:   %s\npeers:    %s\nsocket:   %s\ntraps:    %d\nfiles:    %s\nhistory:  %s\nhook:     %s\ndrift:    %s\nalerts:   %s\nkey:      %s\n",
		s.Version, s.Protocol, s.PID, s.StartedAt.Format(time.RFC3339),
		time.Duration(s.UptimeSeconds)*time.Second, s.PeerMode, paths.Socket, s.Traps, trapFilesText(s.TrapFiles), historyText(s.History), hooksText(s.Guard, time.Now()), driftText(s.Guard, time.Now()), alertsText(s.Guard), keyStorageText(s.KeyStorage))
	if err != nil {
		return fmt.Errorf("status: %w", err)
	}
	return nil
}

func keyStorageText(storage string) string {
	if storage == string(keys.StorageFile) {
		return "file (WARNING: no system keyring; any process of this user can read the master key and tell traps from real secrets)"
	}
	return storage
}
