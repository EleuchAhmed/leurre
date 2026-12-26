package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
	"github.com/EleuchAhmed/leurre/internal/drift"
	"github.com/EleuchAhmed/leurre/internal/graph"
	"github.com/EleuchAhmed/leurre/internal/guard"
	"github.com/EleuchAhmed/leurre/internal/ipc"
	"github.com/EleuchAhmed/leurre/internal/keys"
	"github.com/EleuchAhmed/leurre/internal/store"
	"github.com/EleuchAhmed/leurre/internal/system"
	"github.com/EleuchAhmed/leurre/internal/traps"
	"github.com/EleuchAhmed/leurre/internal/traps/mounter"
)

const (
	heartbeatEvery  = 5 * time.Second
	heartbeatMisses = 3
)

// units are Leurre's systemd user units.
var units = []string{"leurre.service", "leurre-mount.service", "leurre-watch.service"}

// newWatchers returns the guard and the drift watcher of this daemon, or nil when the home directory
// is unknown.
func newWatchers(getenv func(string) string, l loadedTraps, h *history, logger *slog.Logger) (*watchers, error) {
	home := getenv("HOME")
	if !filepath.IsAbs(home) {
		return nil, errors.New("HOME is not an absolute path")
	}
	home = filepath.Clean(home)
	defs, err := definitions.Load()
	if err != nil {
		return nil, fmt.Errorf("definitions: %w", err)
	}
	finder := &collectors.Finder{Defs: defs}
	cfg := guard.Config{Report: h.event, Logger: logger, States: &guard.Memory{}, Projects: finder.Projects}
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
	sys, hardened := system.From(getenv)
	cfg.Env = func(ctx context.Context) (collectors.Env, error) {
		mounts, err := mounter.FuseMounts(ctx)
		if err != nil {
			return collectors.Env{}, fmt.Errorf("mounts: %w", err)
		}
		env := collectors.Env{Home: home, OS: operatingSystem(), Getenv: getenv, SystemRoot: "", Walker: walker, FuseMounts: mounts}
		if hardened {
			env.For = &sys.UID
		}
		return env, nil
	}
	cfg.Files = []string{filepath.Join(keys.ConfigDir(getenv), classesFile)}
	own := systemFiles("")
	if !hardened {
		own = nil
		for _, u := range units {
			own = append(own, filepath.Join(home, ".config", "systemd", "user", u))
		}
	}
	for _, p := range own {
		cfg.Files = append(cfg.Files, p)
		cfg.Dirs = append(cfg.Dirs, p+".d")
	}
	look := &looker{defs: defs, env: cfg.Env, finder: finder, classes: filepath.Join(keys.ConfigDir(getenv), classesFile), rules: rulesID(defs)}
	return &watchers{
		guard: guard.New(cfg),
		drift: &drift.Watcher{Look: look.look, States: cfg.States, Report: h.event, Logger: logger},
	}, nil
}

// watchers are what the daemon runs to notice changes.
type watchers struct {
	guard *guard.Guard
	drift *drift.Watcher
}

// looker takes the snapshots of the drift watcher.
type looker struct {
	defs    []definitions.Definition
	env     func(context.Context) (collectors.Env, error)
	finder  *collectors.Finder
	classes string // file
	rules   string

	good graph.Classes // the last ones that could be read
}

// rulesID changes when Leurre reads or judges differently.
func rulesID(defs []definitions.Definition) string {
	b, _ := json.Marshal(defs) // plain data
	sum := sha256.Sum256(append(b, version...))
	return hex.EncodeToString(sum[:8])
}

func (l *looker) look(ctx context.Context) (drift.Snapshot, error) {
	env, err := l.env(ctx)
	if err != nil {
		return drift.Snapshot{}, err
	}
	env.Fingerprints = true
	projects, err := l.finder.Projects(ctx, env)
	if err != nil {
		return drift.Snapshot{}, err //nolint:wrapcheck // already described
	}
	var agents []drift.Agent
	var invs []collectors.Inventory
	for _, d := range l.defs {
		inv, err := collectors.Collect(ctx, d, env, projects)
		if err != nil {
			return drift.Snapshot{}, err //nolint:wrapcheck // already described
		}
		invs = append(invs, inv)
		agents = append(agents, drift.Agent{Inventory: inv, Version: collectors.Version(ctx, d, env)})
	}
	// A broken file is reported by `leurre scan`; here it must not make every
	// path look new.
	if c, err := loadClasses(l.classes); err == nil {
		l.good = c
	}
	return drift.Take(l.rules, agents, graph.Build(invs, l.good, nil).Paths), nil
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

func driftText(g *ipc.GuardStatus, now time.Time) string {
	if g == nil || g.LastDrift.IsZero() {
		return "agents not compared yet"
	}
	return fmt.Sprintf("agents compared %s ago", max(now.Sub(g.LastDrift), 0).Round(time.Second))
}

func alertsText(g *ipc.GuardStatus) string {
	if g != nil && g.Relay {
		return "sent to `leurre watch`, which shows them on the desktop if your session can"
	}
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
	session := getenv
	if paths.System { // the bus is still in the session's directory
		session = func(k string) string {
			if k == "XDG_RUNTIME_DIR" {
				k = system.SessionRuntimeDir
			}
			return getenv(k)
		}
	}
	n := guard.NewNotifier(session, logger)
	follow := &guard.Follower{Notifier: n}
	done := make(chan struct{})
	go func() {
		defer close(done)
		n.Probe(ctx, session)
		n.Run(ctx)
	}()
	if err := ipc.Notify(ctx, getenv, "READY=1"); err != nil {
		logger.WarnContext(ctx, "watch: readiness notification failed", "err", err)
	}
	(&guard.Heartbeat{
		Alive: func(ctx context.Context) error {
			resp, err := paths.Call(ctx, ipc.Request{Type: ipc.TypeStatus})
			if err == nil && resp.Status == nil {
				err = ipc.ErrMalformed
			}
			follow.Update(resp.Status)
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
	if _, err := os.Lstat(filepath.Join(dataDir, store.FileName)); errors.Is(err, fs.ErrNotExist) { //nolint:gosec // the directory comes from the caller's own environment, or is fixed (D36)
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
	if err := forgetBaseline(ctx, getenv, dataDir); err != nil {
		return err
	}
	_, err := fmt.Fprintln(out, "Accepted. `leurre status` shows it within a minute.")
	return err //nolint:wrapcheck // output error
}

// forgetBaseline makes the guard start again from what it finds. The store
// must exist.
func forgetBaseline(ctx context.Context, getenv func(string) string, dataDir string) error {
	master, err := keys.Load(ctx, keyringFor(getenv), dataDir)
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
	return errors.Join(s.DeleteState(ctx, guard.BaselineName), s.Close())
}

var errNotConfirmed = errors.New("not confirmed, nothing was changed")

// confirm reads the user's answer; anything but "yes" is an error.
func confirm(in io.Reader) error {
	// One byte at a time: the next question reads the next line.
	var answer []byte
	for b := make([]byte, 1); len(answer) < 64; {
		n, err := in.Read(b)
		if n > 0 {
			answer = append(answer, b[0])
		}
		if n > 0 && b[0] == '\n' || errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read the answer: %w", err)
		}
	}
	if strings.TrimSpace(string(answer)) != "yes" {
		return errNotConfirmed
	}
	return nil
}
