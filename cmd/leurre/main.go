// Command leurre is the single Leurre binary (D2). It exposes the daemon,
// the agent hook, the scanner, the drills and the status subcommands.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

// errNotImplemented is returned by subcommands that do not exist yet.
var errNotImplemented = errors.New("not implemented yet")

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	getenv, done, err := enterMode(ctx, os.Args[1:])
	if done {
		stop()
		os.Exit(exitCode(err))
	}
	if err == nil {
		err = runIO(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr, getenv)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "leurre:", err)
		stop()
		os.Exit(1)
	}
}

// run builds the command tree and executes it with the given arguments.
// getenv is injected so tests can use their own runtime directory.
func run(ctx context.Context, args []string, stdout, stderr io.Writer, getenv func(string) string) error {
	return runIO(ctx, args, strings.NewReader(""), stdout, stderr, getenv)
}

// runIO is run with an explicit stdin (the hook reads its event from it).
func runIO(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) error {
	root := newRootCmd(getenv) //nolint:contextcheck // subcommands get ctx from cmd.Context(), set by ExecuteContext below
	root.SetArgs(args)
	root.SetIn(stdin)
	root.SetOut(stdout)
	root.SetErr(stderr)
	if err := root.ExecuteContext(ctx); err != nil {
		return fmt.Errorf("run: %w", err)
	}
	return nil
}

func newRootCmd(getenv func(string) string) *cobra.Command {
	root := &cobra.Command{
		Use:           "leurre",
		Short:         "Measure, trap and block secret leaks by the AI agents on this machine",
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(
		newInstallCmd(getenv),
		newUninstallCmd(getenv),
		newVerifyCmd(getenv),
		newDaemonCmd(getenv),
		newMountHelperCmd(getenv),
		newHookCmd(getenv),
		newScanCmd(getenv),
		stubCmd("drill", "Run a dry-run injection drill (v1)"),
		newStatusCmd(getenv),
		newHistoryCmd(getenv),
		newGuardCmd(getenv),
		newWatchCmd(getenv),
		newTrapsCmd(getenv),
	)
	return root
}

func stubCmd(use, short string) *cobra.Command {
	return &cobra.Command{
		Use:   use,
		Short: short,
		RunE: func(*cobra.Command, []string) error {
			return fmt.Errorf("%s: %w", use, errNotImplemented)
		},
	}
}
