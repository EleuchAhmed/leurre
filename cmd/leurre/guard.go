package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/spf13/cobra"

	"github.com/EleuchAhmed/leurre/internal/collectors"
	"github.com/EleuchAhmed/leurre/internal/definitions"
	"github.com/EleuchAhmed/leurre/internal/guard"
	"github.com/EleuchAhmed/leurre/internal/ipc"
	"github.com/EleuchAhmed/leurre/internal/keys"
	"github.com/EleuchAhmed/leurre/internal/store"
	"github.com/EleuchAhmed/leurre/internal/traps"
	"github.com/EleuchAhmed/leurre/internal/traps/mounter"
)

const (
	heartbeatEvery  = 5 * time.Second
	heartbeatMisses = 3
)

// units are Leurre's systemd user units.
var units = []string{"leurre.service", "leurre-mount.service", "leurre-watch.service"}

// newGuard returns the guard of this daemon, or nil when the home directory
// is unknown.
func newGuard(getenv func(string) string, l loadedTraps, h *history, logger *slog.Logger) (*guard.Guard, error) {
	home := getenv("HOME")
	if !filepath.IsAbs(home) {
		return nil, errors.New("HOME is not an absolute path")
	}
	home = filepath.Clean(home)
	defs, err := definitions.Load()
	if err != nil {
		return nil, fmt.Errorf("definitions: %w", err)
	}
	cfg := guard.Config{Report: h.event, Logger: logger, States: &guard.Memory{}}
	if h.store != nil {
		cfg.States = h.store
	}
	for _, d := range defs {
		if d.ID == string(ipc.AgentClaudeCode) {
			cfg.Def = d
		}
	}
	if cfg.Def.ID == "" {
		return nil, errors.New("no definition of Claude Code")
	}
	walker := traps.Exclusion{}
	if l.files != nil {
		walker = traps.NewExclusion(l.files.Registry)
		for _, t := range l.files.Registry.Traps {
			cfg.TrapIDs = append(cfg.TrapIDs, string(t.ID))
		}
	}
	cfg.Env = func(ctx context.Context) (collectors.Env, error) {
		mounts, err := mounter.FuseMounts(ctx)
		if err != nil {
			return collectors.Env{}, fmt.Errorf("mounts: %w", err)
		}
		return collectors.Env{Home: home, OS: operatingSystem(), Getenv: getenv, SystemRoot: "", Walker: walker, FuseMounts: mounts}, nil
	}
	cfg.Files = []string{filepath.Join(keys.ConfigDir(getenv), classesFile)}
	for _, u := range units {
		p := filepath.Join(home, ".config", "systemd", "user", u)
		cfg.Files = append(cfg.Files, p)
		cfg.Dirs = append(cfg.Dirs, p+".d")
	}
	return guard.New(cfg), nil
}

// timedChecker remembers when the hook last called.
type timedChecker struct {
	ipc.Checker
	last atomic.Int64
}

func (c *timedChecker) Check(ctx context.Context, req *ipc.CheckRequest) ipc.Verdict {
	c.last.Store(time.Now().UnixNano())
	return c.Checker.Check(ctx, req)
}

func (c *timedChecker) lastCall() time.Time {
	if n := c.last.Load(); n != 0 {
		return time.Unix(0, n).UTC()
	}
	return time.Time{}
}

func hooksText(g *ipc.GuardStatus, now time.Time) string {
	if g == nil {
		return "not watched, see the daemon's log"
	}
	var out string
	switch g.Hooks {
	case ipc.HooksOn:
		out = "on in the settings"
	case ipc.HooksPartial:
		out = "PARTIAL: not on every event or tool, see `leurre scan`"
	case ipc.HooksLost:
		out = "LOST: removed, changed or overridden, possible tampering (if you did it: `leurre guard accept`)"
	case ipc.HooksOff:
		out = "off: Leurre's hook is not in Claude Code's settings"
	default:
		return "checking"
	}
	switch {
	case !g.LastHook.IsZero():
		out += fmt.Sprintf("; last call %s ago", max(now.Sub(g.LastHook), 0).Round(time.Second))
	case g.Hooks == ipc.HooksOn:
		out += "; NO CALL seen since the daemon started (normal if Claude Code was not used)"
	}
	if g.DisabledIn > 0 {
		out += fmt.Sprintf("; switched off by %d project file(s), see `leurre history`", g.DisabledIn)
	}
	return out
}

func alertsText(g *ipc.GuardStatus) string {
	if g != nil && g.Notify {
		return "shown on the desktop"
	}
	return "NOT shown on the desktop (no notification service): look at `leurre history`"
}

func newWatchCmd(getenv func(string) string) *cobra.Command {
	return &cobra.Command{
		Use:    "watch",
		Short:  "Alert when the daemon stops answering (run by systemd)",
		Args:   cobra.NoArgs,
		Hidden: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runWatch(cmd.Context(), getenv, cmd.ErrOrStderr())
		},
	}
}

func runWatch(ctx context.Context, getenv func(string) string, logOut io.Writer) error {
	logger := slog.New(slog.NewTextHandler(logOut, nil))
	paths, err := ipc.ResolvePaths(getenv)
	if err != nil {
		return fmt.Errorf("watch: %w", err)
	}
	n := guard.NewNotifier(getenv, logger)
	done := make(chan struct{})
	go func() {
		defer close(done)
		n.Probe(ctx, getenv)
		n.Run(ctx)
	}()
	if err := ipc.Notify(ctx, getenv, "READY=1"); err != nil {
		logger.WarnContext(ctx, "watch: readiness notification failed", "err", err)
	}
	(&guard.Heartbeat{
		Alive: func(ctx context.Context) error {
			resp, err := ipc.Call(ctx, paths.Socket, ipc.Request{Type: ipc.TypeStatus})
			if err == nil && resp.Status == nil {
				err = ipc.ErrMalformed
			}
			return err
		},
		Notifier: n, Logger: logger, Every: heartbeatEvery, Misses: heartbeatMisses,
	}).Run(ctx)
	<-done
	return nil
}

func newGuardCmd(getenv func(string) string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "guard",
		Short: "Manage the alerts about changes to Leurre itself",
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "accept",
		Short: "Accept the present hooks and configuration as normal, after confirmation",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := acceptGuard(cmd.Context(), getenv, cmd.InOrStdin(), cmd.OutOrStdout()); err != nil {
				return fmt.Errorf("guard accept: %w", err)
			}
			return nil
		},
	})
	return cmd
}

// acceptGuard forgets what the guard expects: the next check starts again
// from what it finds. It writes only in Leurre's own store.
func acceptGuard(ctx context.Context, getenv func(string) string, in io.Reader, out io.Writer) error {
	dataDir := keys.DataDir(getenv)
	if dataDir == "" {
		return errors.New("HOME (or XDG_DATA_HOME) must be an absolute path")
	}
	if _, err := os.Lstat(filepath.Join(dataDir, store.FileName)); errors.Is(err, fs.ErrNotExist) {
		_, err := fmt.Fprintln(out, "Nothing to accept: the daemon has not run yet.")
		return err //nolint:wrapcheck // output error
	}
	if _, err := fmt.Fprint(out, "Leurre will take Claude Code's present hooks and its own present configuration as normal.\n"+
		"If Leurre's hook was removed, it stays removed and no longer raises an alert.\n"+
		"Do this only if you made the change yourself.\n\nType yes to accept: "); err != nil {
		return fmt.Errorf("output: %w", err)
	}
	if err := confirm(in); err != nil {
		return err
	}
	master, err := keys.Load(ctx, systemKeyring, dataDir)
	if err != nil {
		return fmt.Errorf("master key: %w", err)
	}
	key, err := master.Subkey(keys.LabelStore)
	if err != nil {
		return fmt.Errorf("master key: %w", err)
	}
	s, err := store.Open(ctx, dataDir, key)
	if err != nil {
		return err //nolint:wrapcheck // already described
	}
	if err := errors.Join(s.DeleteState(ctx, guard.BaselineName), s.Close()); err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, "Accepted. `leurre status` shows it within a minute.")
	return err //nolint:wrapcheck // output error
}

// confirm reads the user's answer; anything but "yes" is an error.
func confirm(in io.Reader) error {
	answer, err := bufio.NewReader(io.LimitReader(in, 64)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("read the answer: %w", err)
	}
	if strings.TrimSpace(answer) != "yes" {
		return errors.New("not confirmed, nothing was changed")
	}
	return nil
}
