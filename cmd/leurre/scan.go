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
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"

	"github.com/EleuchAhmed/leurre/internal/collectors"
	"github.com/EleuchAhmed/leurre/internal/definitions"
	"github.com/EleuchAhmed/leurre/internal/graph"
	"github.com/EleuchAhmed/leurre/internal/keys"
	"github.com/EleuchAhmed/leurre/internal/report"
	"github.com/EleuchAhmed/leurre/internal/system"
	"github.com/EleuchAhmed/leurre/internal/traps"
	"github.com/EleuchAhmed/leurre/internal/traps/mounter"
)

const (
	classesFile     = "servers.yaml" // in Leurre's config directory
	maxClassesBytes = 64 << 10
)

func newScanCmd(getenv func(string) string) *cobra.Command {
	var format, repo string
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Map the weighted leak paths of the installed AI agents",
		Long: "Map the weighted leak paths of the installed AI agents. Reads their configuration only:\n" +
			"nothing is changed, started or sent. MCP servers Leurre does not know count as able to do\n" +
			"everything; correct them in servers.yaml in Leurre's config directory:\n\n" +
			"  servers:\n    - {match: \"package:@acme/mcp\", gives: [private]}\n\n" +
			"Formats: text; json (names your projects and servers); markdown (names replaced, to share);\n" +
			"sarif (with --repo: what a repository's own files bring, for code scanning).",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			write, ok := scanFormats[format]
			if !ok {
				return fmt.Errorf("scan: unknown format %q (text, json, markdown or sarif)", format)
			}
			if (format == "sarif") != (repo != "") {
				return errors.New("scan: --format sarif and --repo go together")
			}
			var s report.Scan
			var err error
			if repo != "" {
				s, err = scanRepo(cmd.Context(), repo)
			} else {
				s, err = scan(cmd.Context(), getenv, "")
				s.Time = time.Now().UTC().Truncate(time.Second)
			}
			if err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			if err := write(cmd.OutOrStdout(), s); err != nil {
				return fmt.Errorf("scan: %w", err)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&format, "format", "text", "text, json, markdown or sarif")
	cmd.Flags().StringVar(&repo, "repo", "", "check the configuration files of this repository only")
	return cmd
}

var scanFormats = map[string]func(io.Writer, report.Scan) error{
	"text": report.Text, "json": report.JSON, "markdown": report.Markdown, "sarif": report.SARIF,
}

func operatingSystem() string {
	if runtime.GOOS == "darwin" {
		return "macos"
	}
	return runtime.GOOS
}

// scan collects and maps. systemRoot is put before system paths, for tests.
func scan(ctx context.Context, getenv func(string) string, systemRoot string) (report.Scan, error) {
	home := getenv("HOME")
	if !filepath.IsAbs(home) {
		return report.Scan{}, errors.New("HOME must be an absolute path")
	}
	classes, err := loadClasses(filepath.Join(keys.ConfigDir(getenv), classesFile))
	if err != nil {
		return report.Scan{}, err
	}
	env := collectors.Env{Home: home, OS: operatingSystem(), Getenv: getenv, SystemRoot: systemRoot}
	if sys, ok := system.From(getenv); ok { // `sudo leurre scan` runs as the daemon
		env.For = &sys.UID
	}
	var limits []string
	var known bool
	if env.Walker, known = trapExclusion(ctx, getenv); !known {
		limits = append(limits, "The trap registry could not be read: this scan may have opened Leurre's own traps.")
	}
	s, err := collect(ctx, env, nil)
	if err != nil {
		return report.Scan{}, err
	}
	s.Limits = limits
	seen, problem := observations(ctx, getenv)
	if problem != "" {
		s.Degraded = append(s.Degraded, problem)
	}
	s.Map = graph.Build(s.Inventories, classes, seen)
	s.Degraded = append(s.Degraded, degraded(ctx, getenv, s.Inventories)...)
	return s, nil
}

// scanRepo reads only what a repository ships. Nothing of the user counts:
// no home directory, no correction, no history.
func scanRepo(ctx context.Context, dir string) (report.Scan, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return report.Scan{}, fmt.Errorf("repository: %w", err)
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return report.Scan{}, errors.New("repository: not a directory")
	}
	env := collectors.Env{
		Home: dir, OS: operatingSystem(), Getenv: func(string) string { return "" },
		Walker: traps.Exclusion{}, ProjectsOnly: true,
	}
	s, err := collect(ctx, env, []string{dir})
	if err != nil {
		return report.Scan{}, err
	}
	for i := range s.Inventories {
		// The agent is not on this machine, but its files are here.
		s.Inventories[i].Detected = len(s.Inventories[i].Files) > 0
	}
	s.Map = graph.Build(s.Inventories, graph.Classes{}, nil)
	return s, nil
}

// collect reads the configurations under env.Home and those of extra.
func collect(ctx context.Context, env collectors.Env, extra []string) (report.Scan, error) {
	defs, err := definitions.Load()
	if err != nil {
		return report.Scan{}, fmt.Errorf("definitions: %w", err)
	}
	if env.FuseMounts, err = mounter.FuseMounts(ctx); err != nil {
		return report.Scan{}, fmt.Errorf("mounts: %w", err)
	}
	found, err := collectors.Discover(ctx, env, defs)
	if err != nil {
		return report.Scan{}, fmt.Errorf("projects: %w", err)
	}
	s := report.Scan{Version: version, Names: map[string]string{}, Truncated: found.Truncated}
	for _, d := range defs {
		s.Names[d.ID] = d.Name
		inv, err := collectors.Collect(ctx, d, env, append(extra, found.Projects...))
		if err != nil {
			return report.Scan{}, fmt.Errorf("collect: %w", err)
		}
		s.Inventories = append(s.Inventories, inv)
	}
	return s, nil
}

// trapExclusion returns the trap directories to stay out of. A scan creates
// neither key nor registry: without a registry there is no trap.
func trapExclusion(ctx context.Context, getenv func(string) string) (traps.Exclusion, bool) {
	dataDir := keys.DataDir(getenv)
	if _, err := os.Lstat(filepath.Join(dataDir, traps.RegistryFile)); err != nil { //nolint:gosec // the directory comes from the caller's own environment, or is fixed (D36)
		return traps.Exclusion{}, errors.Is(err, fs.ErrNotExist)
	}
	master, err := keys.Load(ctx, keyringFor(getenv), dataDir)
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
