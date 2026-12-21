package main

import (
	"context"
	"crypto/rand"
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

	"github.com/EleuchAhmed/leurre/internal/intercept"
	"github.com/EleuchAhmed/leurre/internal/ipc"
	"github.com/EleuchAhmed/leurre/internal/match"
)

// statusTimeout bounds `leurre status`; it is not on the hook path.
const statusTimeout = 2 * time.Second

func newDaemonCmd(getenv func(string) string) *cobra.Command {
	var allow []uint
	cmd := &cobra.Command{
		Use:   "daemon",
		Short: "Run the Leurre user daemon",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			uids, err := toUIDs(allow)
			if err != nil {
				return err
			}
			return runDaemon(cmd.Context(), daemonConfig{getenv: getenv, allow: uids, logOut: cmd.ErrOrStderr()})
		},
	}
	cmd.Flags().UintSliceVar(&allow, "allow-uid", nil,
		"also accept clients with this UID (hardened mode, the daemon runs as another user); repeatable")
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

// daemonConfig holds what runDaemon needs. traps and keys are injected by
// tests; until M4 creates trap values, the daemon runs with no trap and an
// in-memory random key (D25).
type daemonConfig struct {
	getenv func(string) string
	allow  []uint32
	logOut io.Writer
	traps  []match.Trap
	keys   match.KeySource
}

// randomKey is an HMAC key that lives in memory only.
type randomKey struct{}

func (randomKey) Key(context.Context) ([]byte, error) {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, fmt.Errorf("random key: %w", err)
	}
	return k, nil
}

// protectedPaths lists Leurre's own files for the anti-tampering checks.
// Entries that cannot be resolved are skipped and returned in skipped, so
// that the daemon says which protections are missing.
func protectedPaths(getenv func(string) string, paths ipc.Paths) (out, skipped []string) {
	out = []string{paths.Dir}
	if home := getenv("HOME"); filepath.IsAbs(home) {
		for _, p := range []string{".config/leurre", ".local/share/leurre", ".local/state/leurre", ".config/systemd/user/leurre.service"} {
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

// runDaemon serves the socket until ctx is canceled (SIGINT/SIGTERM).
func runDaemon(ctx context.Context, cfg daemonConfig) error {
	getenv, allow := cfg.getenv, cfg.allow
	logger := slog.New(slog.NewTextHandler(cfg.logOut, nil))
	keys := cfg.keys
	if keys == nil {
		keys = randomKey{}
	}
	set, err := match.NewSet(ctx, keys, cfg.traps)
	if err != nil {
		return fmt.Errorf("daemon: load traps: %w", err)
	}
	if len(cfg.traps) == 0 {
		logger.WarnContext(ctx, "daemon: no trap values yet (created by a later milestone); tool calls are checked for tampering only")
	}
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

	policy := ipc.NewPeerPolicy(allow...)
	if len(allow) > 0 {
		logger.WarnContext(ctx, "daemon: --allow-uid is accepted, but other users cannot reach this socket yet (hardened-mode socket location is still open, DECISIONS.md)")
	}
	protected, skipped := protectedPaths(getenv, paths)
	for _, what := range skipped {
		logger.WarnContext(ctx, "daemon: anti-tampering does not cover "+what)
	}
	srv := &ipc.Server{
		Handler: &ipc.BaseHandler{
			Version:   version,
			PID:       os.Getpid(),
			StartedAt: time.Now(),
			PeerMode:  policy.Mode(),
			Checker: &intercept.Analyzer{
				Traps:  set,
				Tamper: intercept.TamperConfig{DaemonPID: os.Getpid(), Home: getenv("HOME"), RuntimeDir: paths.Dir, Protected: protected},
				Logger: logger,
			},
		},
		Policy: policy,
		Logger: logger,
	}

	serveCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	served := make(chan error, 1)
	go func() { served <- srv.Serve(serveCtx, l) }()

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

	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-served:
	}
	if err := ipc.Notify(context.WithoutCancel(ctx), getenv, "STOPPING=1"); err != nil {
		logger.WarnContext(ctx, "daemon: stopping notification failed", "err", err)
	}
	cancel()
	if serveErr == nil {
		serveErr = <-served
	}
	wg.Wait()
	logger.InfoContext(ctx, "daemon: stopped")
	if serveErr != nil {
		return fmt.Errorf("daemon: %w", serveErr)
	}
	return nil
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
		"daemon:   running\nversion:  %s\nprotocol: %d\npid:      %d\nstarted:  %s\nuptime:   %s\npeers:    %s\nsocket:   %s\n",
		s.Version, s.Protocol, s.PID, s.StartedAt.Format(time.RFC3339),
		time.Duration(s.UptimeSeconds)*time.Second, s.PeerMode, paths.Socket)
	if err != nil {
		return fmt.Errorf("status: %w", err)
	}
	return nil
}
