package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/EleuchAhmed/leurre/internal/ipc"
	"github.com/EleuchAhmed/leurre/internal/system"
	"github.com/EleuchAhmed/leurre/internal/traps/mounter"
)

func newMountHelperCmd(getenv func(string) string) *cobra.Command {
	return &cobra.Command{
		Use:    "mount-helper",
		Short:  "Mount trap directories for the sandboxed daemon (run by systemd)",
		Args:   cobra.NoArgs,
		Hidden: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runMountHelper(cmd.Context(), getenv, cmd.ErrOrStderr())
		},
	}
}

func runMountHelper(ctx context.Context, getenv func(string) string, logOut io.Writer) (err error) {
	logger := slog.New(slog.NewTextHandler(logOut, nil))
	home := getenv("HOME")
	if !filepath.IsAbs(home) {
		return errors.New("mount-helper: HOME must be an absolute path")
	}
	paths, err := ipc.ResolveMountPaths(getenv)
	if err != nil {
		return fmt.Errorf("mount-helper: %w", err)
	}
	var l *ipc.Listener
	var allow []uint32
	if paths.System {
		uid, _, err := system.DaemonID()
		if err != nil {
			return fmt.Errorf("mount-helper: %w", err)
		}
		allow = []uint32{uid}
		l, err = ipc.ListenActivated(getenv, paths)
		if err != nil {
			return fmt.Errorf("mount-helper: %w", err)
		}
	} else if l, err = ipc.Listen(ctx, paths); err != nil {
		return fmt.Errorf("mount-helper: %w", err)
	}
	defer func() { err = errors.Join(err, l.Close()) }()
	if err := ipc.Notify(ctx, getenv, "READY=1"); err != nil {
		logger.WarnContext(ctx, "mount-helper: readiness notification failed", "err", err)
	}
	srv := &mounter.Server{Home: home, Logger: logger, Allow: allow}
	if err := srv.Serve(ctx, l); err != nil {
		return fmt.Errorf("mount-helper: %w", err)
	}
	return nil
}
