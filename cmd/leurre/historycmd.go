package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/EleuchAhmed/leurre/internal/collectors"
	"github.com/EleuchAhmed/leurre/internal/graph"
	"github.com/EleuchAhmed/leurre/internal/ipc"
	"github.com/EleuchAhmed/leurre/internal/keys"
	"github.com/EleuchAhmed/leurre/internal/report"
	"github.com/EleuchAhmed/leurre/internal/store"
	"github.com/EleuchAhmed/leurre/internal/system"
)

const maxHistoryLimit = 100_000

func newHistoryCmd(getenv func(string) string) *cobra.Command {
	var format string
	var days, limit uint
	cmd := &cobra.Command{
		Use:   "history",
		Short: "Show what the daemon blocked and detected",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			write := report.HistoryText
			switch format {
			case "text":
			case "json":
				write = report.HistoryJSON
			default:
				return fmt.Errorf("history: unknown format %q (text or json)", format)
			}
			if days < 1 || days > maxRetentionDays || limit < 1 || limit > maxHistoryLimit {
				return fmt.Errorf("history: --days must be between 1 and %d, --limit between 1 and %d", maxRetentionDays, maxHistoryLimit)
			}
			since := time.Now().Add(-time.Duration(days) * 24 * time.Hour) //nolint:gosec // bounded above
			h, err := readEvents(cmd.Context(), getenv, since, int(limit)) //nolint:gosec // bounded above
			if err != nil {
				return fmt.Errorf("history: %w", err)
			}
			h.Zone = time.Local
			h.Degraded = daemonState(cmd.Context(), getenv)
			if err := write(cmd.OutOrStdout(), h); err != nil {
				return fmt.Errorf("history: %w", err)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&format, "format", "text", "text or json")
	cmd.Flags().UintVar(&days, "days", 30, "how far back to look")
	cmd.Flags().UintVar(&limit, "limit", 200, "how many events to show at most, the most recent ones")
	return cmd
}

// readEvents reads the history beside the daemon. Without one, it is empty
// and nothing is created.
func readEvents(ctx context.Context, getenv func(string) string, since time.Time, limit int) (report.History, error) {
	h := report.History{Version: version, Since: since}
	dataDir := keys.DataDir(getenv)
	if dataDir == "" {
		return h, errors.New("HOME (or XDG_DATA_HOME) must be an absolute path")
	}
	if _, err := os.Lstat(filepath.Join(dataDir, store.FileName)); errors.Is(err, fs.ErrNotExist) { //nolint:gosec // the directory comes from the caller's own environment, or is fixed (D36)
		return h, nil
	}
	master, err := keys.Load(ctx, keyringFor(getenv), dataDir)
	if err != nil {
		return h, fmt.Errorf("master key: %w", err)
	}
	key, err := master.Subkey(keys.LabelStore)
	if err != nil {
		return h, fmt.Errorf("master key: %w", err)
	}
	s, err := store.OpenReader(ctx, dataDir, key)
	if err != nil {
		return h, err //nolint:wrapcheck // already described
	}
	defer func() { _ = s.Close() }()
	// One more than shown, to know whether there are others.
	events, bad, err := s.Events(ctx, since, limit+1)
	if err != nil {
		return h, err //nolint:wrapcheck // already described
	}
	h.Events, h.Unreadable = events, len(bad)
	if n := len(h.Events); n > limit {
		h.Events, h.More = h.Events[n-limit:], true
	}
	return h, nil
}

// observations are the channels by which an agent tried to send a trap
// value: the only proof that makes a path "observed".
func observations(ctx context.Context, getenv func(string) string) (seen []graph.Observation, problem string) {
	h, err := readEvents(ctx, getenv, time.Time{}, maxHistoryLimit)
	if _, hardened := system.From(getenv); err != nil && hardened {
		return nil, "Only root can read the history in hardened mode: observed paths are shown as possible. Use `sudo leurre scan` to see them."
	}
	if err != nil {
		return nil, "The history could not be read: paths that were observed are shown as possible."
	}
	for _, e := range h.Events {
		if e.Kind != store.KindTrapInCall {
			continue
		}
		o := graph.Observation{Agent: e.Details.Agent, Channel: graph.ToolChannel(e.Details.Tool)}
		if !slices.Contains(seen, o) {
			seen = append(seen, o)
		}
	}
	if h.Unreadable > 0 {
		problem = "Some rows of the history do not open: they were changed or damaged. Possible tampering."
	}
	return seen, problem
}

// daemonState lists what is off or reduced in the running daemon.
func daemonState(ctx context.Context, getenv func(string) string) []string {
	const down = "The daemon does not answer: nothing is checked, trapped or recorded now."
	paths, err := ipc.ResolvePaths(getenv)
	if err != nil {
		return []string{down}
	}
	ctx, cancel := context.WithTimeout(ctx, statusTimeout)
	defer cancel()
	resp, err := paths.Call(ctx, ipc.Request{Type: ipc.TypeStatus})
	if err != nil || resp.Status == nil {
		return []string{down}
	}
	var out []string
	if resp.Status.KeyStorage == string(keys.StorageFile) && !paths.System {
		out = append(out, "No system keyring: any program of this user can read the master key, hence the history, and tell traps from real secrets.")
	}
	switch resp.Status.TrapFiles {
	case ipc.TrapFilesFuse:
	case ipc.TrapFilesDegraded:
		out = append(out, "Trap files are in degraded mode: reads are seen, but not who reads.")
	case ipc.TrapFilesLost:
		out = append(out, "Trap files stopped working: possible tampering. Restart the daemon.")
	case ipc.TrapFilesFailed:
		out = append(out, "Trap files could not start: see the daemon's log.")
	default:
		out = append(out, "Trap files are off: turn them on with `leurre traps enable`.")
	}
	if resp.Status.History != ipc.HistoryOn {
		out = append(out, "Events are detected but not recorded: see the daemon's log.")
	}
	switch g := resp.Status.Guard; {
	case g == nil:
		out = append(out, "Changes to Leurre's own hook are not watched: see the daemon's log.")
	case g.Hooks == ipc.HooksLost:
		out = append(out, "Leurre's hook was removed, changed or overridden in Claude Code's settings: possible tampering.")
	}
	if g := resp.Status.Guard; g != nil && !g.Notify && !g.Relay {
		out = append(out, "Alerts cannot be shown on the desktop: look at `leurre history`.")
	}
	return out
}

// degraded adds to daemonState the agents whose calls are not checked.
func degraded(ctx context.Context, getenv func(string) string, invs []collectors.Inventory) []string {
	out := daemonState(ctx, getenv)
	for _, inv := range invs {
		if !inv.Detected {
			continue
		}
		switch inv.Agent {
		case "claude-code":
			for _, event := range []string{"PreToolUse", "Stop"} {
				if !slices.ContainsFunc(inv.Hooks, func(h collectors.Hook) bool {
					return h.Event == event && h.Project == "" && strings.TrimSuffix(h.Target, ".exe") == "leurre"
				}) {
					out = append(out, "Claude Code: Leurre's "+event+" hook is not in the user or managed settings"+map[string]string{
						"PreToolUse": ", so tool calls are not checked.",
						"Stop":       ", so responses are not checked.",
					}[event])
				}
			}
		case "codex":
			out = append(out, "Codex: Leurre has no hook for it yet, so its calls and responses are not checked.")
		}
	}
	return out
}
