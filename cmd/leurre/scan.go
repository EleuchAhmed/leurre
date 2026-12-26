package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"

	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"

	"github.com/EleuchAhmed/leurre/internal/collectors"
	"github.com/EleuchAhmed/leurre/internal/definitions"
	"github.com/EleuchAhmed/leurre/internal/graph"
	"github.com/EleuchAhmed/leurre/internal/keys"
	"github.com/EleuchAhmed/leurre/internal/report"
	"github.com/EleuchAhmed/leurre/internal/traps"
	"github.com/EleuchAhmed/leurre/internal/traps/mounter"
)

const (
	classesFile     = "servers.yaml" // in Leurre's config directory
	maxClassesBytes = 64 << 10
)

func newScanCmd(getenv func(string) string) *cobra.Command {
	return &cobra.Command{
		Use:   "scan",
		Short: "Map the weighted leak paths of the installed AI agents",
		Long: "Map the weighted leak paths of the installed AI agents. Reads their configuration only:\n" +
			"nothing is changed, started or sent. MCP servers Leurre does not know count as able to do\n" +
			"everything; correct them in servers.yaml in Leurre's config directory:\n\n" +
			"  servers:\n    - {match: \"package:@acme/mcp\", gives: [private]}",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := scan(cmd.Context(), getenv, "")
			if err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			if err := report.Text(cmd.OutOrStdout(), s); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			return nil
		},
	}
}

// scan collects and maps. systemRoot is put before system paths, for tests.
func scan(ctx context.Context, getenv func(string) string, systemRoot string) (report.Scan, error) {
	home := getenv("HOME")
	if !filepath.IsAbs(home) {
		return report.Scan{}, errors.New("HOME must be an absolute path")
	}
	defs, err := definitions.Load()
	if err != nil {
		return report.Scan{}, fmt.Errorf("definitions: %w", err)
	}
	classes, err := loadClasses(filepath.Join(keys.ConfigDir(getenv), classesFile))
	if err != nil {
		return report.Scan{}, err
	}
	s := report.Scan{Names: map[string]string{}}
	env := collectors.Env{Home: home, OS: runtime.GOOS, Getenv: getenv, SystemRoot: systemRoot}
	if env.OS == "darwin" {
		env.OS = "macos"
	}
	var known bool
	if env.Walker, known = trapExclusion(ctx, getenv); !known {
		s.Limits = append(s.Limits, "The trap registry could not be read: this scan may have opened Leurre's own traps.")
	}
	if env.FuseMounts, err = mounter.FuseMounts(ctx); err != nil {
		return report.Scan{}, fmt.Errorf("mounts: %w", err)
	}
	found, err := collectors.Discover(ctx, env, defs)
	if err != nil {
		return report.Scan{}, fmt.Errorf("projects: %w", err)
	}
	s.Truncated = found.Truncated
	for _, d := range defs {
		s.Names[d.ID] = d.Name
		inv, err := collectors.Collect(ctx, d, env, found.Projects)
		if err != nil {
			return report.Scan{}, fmt.Errorf("collect: %w", err)
		}
		s.Inventories = append(s.Inventories, inv)
	}
	// The recorded events are not linked to paths yet (M9): every path
	// stays "possible".
	s.Map = graph.Build(s.Inventories, classes, nil)
	return s, nil
}

// trapExclusion returns the trap directories to stay out of. A scan creates
// neither key nor registry: without a registry there is no trap.
func trapExclusion(ctx context.Context, getenv func(string) string) (traps.Exclusion, bool) {
	dataDir := keys.DataDir(getenv)
	if _, err := os.Lstat(filepath.Join(dataDir, traps.RegistryFile)); err != nil {
		return traps.Exclusion{}, errors.Is(err, fs.ErrNotExist)
	}
	master, err := keys.Load(ctx, systemKeyring, dataDir)
	if err != nil {
		return traps.Exclusion{}, false
	}
	key, err := master.Subkey(keys.LabelRegistry)
	if err != nil {
		return traps.Exclusion{}, false
	}
	reg, _, err := traps.LoadRegistry(ctx, dataDir, key)
	if err != nil {
		return traps.Exclusion{}, false
	}
	return traps.NewExclusion(reg), true
}

// loadClasses reads the user's server classification. A broken file is an
// error: ignoring it would silently undo the user's choices.
func loadClasses(path string) (graph.Classes, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0) //nolint:gosec // fixed name in Leurre's own directory
	if errors.Is(err, fs.ErrNotExist) {
		return graph.Classes{}, nil
	}
	if err != nil {
		return graph.Classes{}, fmt.Errorf("server classification: %w", err)
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return graph.Classes{}, fmt.Errorf("server classification: %s is not a regular file", classesFile)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxClassesBytes+1))
	if err != nil {
		return graph.Classes{}, fmt.Errorf("server classification: %w", err)
	}
	c, err := graph.ParseClasses(data)
	if err != nil {
		return graph.Classes{}, fmt.Errorf("%s: %w", classesFile, err)
	}
	return c, nil
}
