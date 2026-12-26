package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/EleuchAhmed/leurre/internal/keys"
	"github.com/EleuchAhmed/leurre/internal/system"
)

var (
	// asDaemon are the commands that `sudo leurre` runs as the daemon's user:
	// they read content that an agent can write, and the daemon's own files.
	asDaemon = []string{"history", "guard", "traps", "scan", "verify"}
	// rootOnly are those that the user cannot run without sudo.
	rootOnly = []string{"history", "guard", "traps"}
)

// enterMode returns the environment of this process: the system's
// directories in a hardened installation (D36). done is true when the command
// already ran as the daemon's user; err is then its result.
func enterMode(ctx context.Context, args []string) (getenv func(string) string, done bool, err error) {
	name := ""
	if len(args) > 0 {
		name = args[0]
	}
	cfg, err := system.Load(system.ConfigPath, 0)
	uid := uint32(os.Getuid()) //nolint:gosec // a uid fits in uint32
	getenv = cfg.Getenv(os.Getenv, uid)
	if err != nil && name != "hook" && name != "install" && name != "uninstall" {
		return getenv, false, err //nolint:wrapcheck // already described
	}
	if cfg == nil {
		return getenv, false, nil
	}
	switch {
	case uid == 0 && slices.Contains(asDaemon, name):
		return getenv, true, runAsDaemon(ctx, args, os.Stdin, os.Stdout, os.Stderr)
	case uid == cfg.UID && slices.Contains(rootOnly, name):
		return getenv, false, fmt.Errorf("needs root in hardened mode: run `sudo leurre %s`", name)
	}
	return getenv, false, nil
}

// runAsDaemon runs this binary again as the leurre user, with the daemon's
// only privilege: reading files.
func runAsDaemon(ctx context.Context, args []string, in, out, errOut *os.File) error {
	uid, gid, err := system.DaemonID()
	if err != nil {
		return err //nolint:wrapcheck // already described
	}
	cmd := exec.CommandContext(ctx, "/proc/self/exe", args...) //nolint:gosec // this very binary, with the caller's arguments
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C.UTF-8", "TZ=" + os.Getenv("TZ")}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = in, out, errOut
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential:  &syscall.Credential{Uid: uid, Gid: gid},
		AmbientCaps: []uintptr{unix.CAP_DAC_READ_SEARCH},
	}
	return cmd.Run() //nolint:wrapcheck // its exit code is ours
}

func exitCode(err error) int {
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exit) && exit.ExitCode() > 0:
		return exit.ExitCode() // it has printed its error
	}
	fmt.Fprintln(os.Stderr, "leurre:", err)
	return 1
}

// keyringFor is the keyring that holds the master key: none for the system
// user of hardened mode.
func keyringFor(getenv func(string) string) keys.Keyring {
	if _, hardened := system.From(getenv); hardened {
		return nil
	}
	return systemKeyring
}
