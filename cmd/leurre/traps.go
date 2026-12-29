package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/EleuchAhmed/leurre/internal/ipc"
	"github.com/EleuchAhmed/leurre/internal/keys"
	"github.com/EleuchAhmed/leurre/internal/store"
	"github.com/EleuchAhmed/leurre/internal/traps"
	"github.com/EleuchAhmed/leurre/internal/traps/mounter"
	"github.com/EleuchAhmed/leurre/internal/traps/trapfs"
)

func restartHint(getenv func(string) string) string {
	return "Restart the daemon to apply: " + serviceCmd(getenv, "restart") + "\n"
}

func newTrapsCmd(getenv func(string) string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "traps",
		Short: "Turn the trap files on or off",
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	cmd.AddCommand(
		&cobra.Command{
			Use:   "enable",
			Short: "Create the decoy directory, after confirmation",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				return enableTraps(cmd.Context(), getenv, cmd.InOrStdin(), cmd.OutOrStdout(), cmd.ErrOrStderr())
			},
		},
		&cobra.Command{
			Use:   "disable",
			Short: "Remove the decoy directory and stop serving trap files",
			Args:  cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				return disableTraps(cmd.Context(), getenv, cmd.OutOrStdout(), cmd.ErrOrStderr())
			},
		},
	)
	return cmd
}

// installation is the trap registry opened by the user's own command.
type installation struct {
	cfg     trapfs.Config
	dir     string
	dataDir string
	regKey  []byte
}

func openInstallation(ctx context.Context, getenv func(string) string, logOut io.Writer) (*installation, error) {
	dataDir, home := keys.DataDir(getenv), getenv("HOME")
	if dataDir == "" || !filepath.IsAbs(home) {
		return nil, errors.New("HOME (or XDG_DATA_HOME) must be an absolute path")
	}
	paths, err := ipc.ResolveMountPaths(getenv)
	if err != nil {
		return nil, fmt.Errorf("mount helper: %w", err)
	}
	master, err := keys.Load(ctx, keyringFor(getenv), dataDir)
	if err != nil {
		return nil, fmt.Errorf("master key: %w", err)
	}
	logger := slog.New(slog.NewTextHandler(logOut, nil))
	setup, err := traps.Ensure(ctx, master, dataDir, home, logger)
	if err != nil {
		return nil, fmt.Errorf("traps: %w", err)
	}
	regKey, err := master.Subkey(keys.LabelRegistry)
	if err != nil {
		return nil, fmt.Errorf("traps: %w", err)
	}
	if setup.Created {
		if err := createHistory(ctx, master, dataDir); err != nil {
			return nil, err
		}
	}
	dir, err := setup.Registry.Dir()
	if err != nil {
		return nil, fmt.Errorf("traps: %w", err)
	}
	return &installation{
		cfg: trapfs.Config{Home: filepath.Clean(home), Helper: paths, Key: setup.ValueKey, Registry: setup.Registry, Logger: logger},
		dir: dir, dataDir: dataDir, regKey: regKey,
	}, nil
}

// createHistory makes the store together with the registry: the daemon takes
// a registry without a store for a lost history.
func createHistory(ctx context.Context, master *keys.Master, dataDir string) error {
	if _, err := os.Lstat(filepath.Join(dataDir, store.FileName)); !errors.Is(err, fs.ErrNotExist) { //nolint:gosec // the directory comes from the caller's own environment, or is fixed (D36)
		return nil // the daemon judges a store that is there
	}
	key, err := master.Subkey(keys.LabelStore)
	if err != nil {
		return fmt.Errorf("history: %w", err)
	}
	s, err := store.Open(ctx, dataDir, key)
	if err != nil {
		return fmt.Errorf("history: %w", err)
	}
	if err := s.Close(); err != nil {
		return fmt.Errorf("history: %w", err)
	}
	return nil
}

func (in *installation) save(ctx context.Context) error {
	if err := traps.SaveRegistry(ctx, in.dataDir, in.regKey, in.cfg.Registry); err != nil {
		return fmt.Errorf("traps: %w", err)
	}
	return nil
}

func (in *installation) createDir(ctx context.Context) error {
	if in.cfg.Helper.System {
		ctx, cancel := context.WithTimeout(ctx, statusTimeout)
		defer cancel()
		return mounter.RequestCreate(ctx, in.cfg.Helper, in.dir) //nolint:wrapcheck // already described
	}
	return os.MkdirAll(in.dir, 0o700) //nolint:wrapcheck,gosec // the caller adds the command; a planned decoy directory
}

func (in *installation) removeDir(ctx context.Context) error {
	if in.cfg.Helper.System {
		ctx, cancel := context.WithTimeout(ctx, statusTimeout)
		defer cancel()
		return mounter.RequestRemove(ctx, in.cfg.Helper, in.dir) //nolint:wrapcheck // already described
	}
	return os.Remove(in.dir) //nolint:wrapcheck,gosec // the caller adds the command; a planned decoy directory
}

func enableTraps(ctx context.Context, getenv func(string) string, in io.Reader, out, logOut io.Writer) error {
	inst, err := openInstallation(ctx, getenv, logOut)
	if err != nil {
		return fmt.Errorf("traps enable: %w", err)
	}
	mounted, err := mounter.IsMounted(ctx, inst.dir)
	if err != nil {
		return fmt.Errorf("traps enable: %w", err)
	}
	reg := &inst.cfg.Registry
	if !mounted {
		_, statErr := os.Lstat(inst.dir)
		present := statErr == nil
		if reg.Files && present {
			mounted = true // degraded mode, or the daemon is stopped
		} else if present || traps.CheckPlacementDir(inst.cfg.Home, inst.dir) != nil {
			// Taken by the user since it was planned: choose another place.
			if err := reg.Replan(ctx, inst.cfg.Home); err != nil {
				return fmt.Errorf("traps enable: %w", err)
			}
			if inst.dir, err = reg.Dir(); err != nil {
				return fmt.Errorf("traps enable: %w", err)
			}
		}
	}
	if reg.Files && mounted {
		_, err := fmt.Fprintf(out, "Trap files are already enabled. If `leurre status` does not show them: %s", restartHint(getenv))
		return err //nolint:wrapcheck // output error
	}

	if _, err := fmt.Fprintf(out, "Leurre will create this directory in your home:\n\n  %s\n\n"+
		"It will hold %d decoy files that look like API keys and tokens. They are fake and give access to nothing.\n"+
		"Leurre records which program reads them. Do not tell an AI agent that this directory is a trap.\n"+
		"Undo at any time with `leurre traps disable`.\n\nType yes to create it: ", inst.dir, len(reg.Traps)); err != nil {
		return fmt.Errorf("traps enable: %w", err)
	}
	if err := confirm(in); err != nil {
		return fmt.Errorf("traps enable: %w", err)
	}
	if err := inst.createDir(ctx); err != nil {
		return fmt.Errorf("traps enable: %w", err)
	}
	reg.Files = true
	if err := inst.save(ctx); err != nil {
		return errors.Join(fmt.Errorf("traps enable: %w", err), inst.removeDir(ctx))
	}
	_, err = fmt.Fprint(out, "Trap files enabled. "+restartHint(getenv))
	return err //nolint:wrapcheck // output error
}

func disableTraps(ctx context.Context, getenv func(string) string, out, logOut io.Writer) error {
	inst, err := openInstallation(ctx, getenv, logOut)
	if err != nil {
		return fmt.Errorf("traps disable: %w", err)
	}
	if !inst.cfg.Registry.Files {
		_, err := fmt.Fprintln(out, "Trap files are not enabled.")
		return err //nolint:wrapcheck // output error
	}
	// First, so that a daemon restarting now does not serve them again.
	inst.cfg.Registry.Files = false
	if err := inst.save(ctx); err != nil {
		return fmt.Errorf("traps disable: %w", err)
	}
	removed, err := trapfs.Remove(ctx, inst.cfg)
	if err != nil {
		return fmt.Errorf("traps disable: turned off, but the decoy directory could not be cleaned up: %w", err)
	}
	msg := "Trap files disabled and the decoy directory removed. "
	if !removed {
		msg = "Trap files disabled. The directory was kept because it holds files that are not Leurre's:\n  " + inst.dir + "\n"
	}
	_, err = fmt.Fprint(out, msg+restartHint(getenv))
	return err //nolint:wrapcheck // output error
}

// startTrapFiles serves the trap files if the user enabled them. A failure
// never stops the daemon: trap values and hooks still work.
func startTrapFiles(ctx context.Context, cfg *trapfs.Config) (state func(context.Context) ipc.TrapFiles, stop func()) {
	constant := func(s ipc.TrapFiles) func(context.Context) ipc.TrapFiles {
		return func(context.Context) ipc.TrapFiles { return s }
	}
	if cfg == nil || !cfg.Registry.Files {
		return constant(ipc.TrapFilesOff), func() {}
	}
	s, err := trapfs.Start(ctx, *cfg)
	if err != nil {
		cfg.Logger.ErrorContext(ctx, "daemon: trap files cannot be served", "err", err)
		if cfg.Lost != nil {
			cfg.Lost()
		}
		return constant(ipc.TrapFilesFailed), func() {}
	}
	return s.State, func() {
		if err := s.Stop(context.WithoutCancel(ctx)); err != nil {
			cfg.Logger.WarnContext(ctx, "daemon: trap files not cleaned up", "err", err)
		}
	}
}

func trapFilesText(s ipc.TrapFiles) string {
	switch s {
	case ipc.TrapFilesOff:
		return "off (turn on with `leurre traps enable`)"
	case ipc.TrapFilesFuse:
		return "on, readers identified"
	case ipc.TrapFilesDegraded:
		return "DEGRADED: reads are seen, but not who reads (FUSE not available, see the daemon's log)"
	case ipc.TrapFilesLost:
		return "LOST: they stopped working, possible tampering; restart the daemon"
	case ipc.TrapFilesFailed:
		return "FAILED to start, see the daemon's log"
	}
	return "unknown"
}
