package collectors

import (
	"context"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/EleuchAhmed/leurre/internal/definitions"
)

// Limits of the project search.
const (
	maxSearchDepth = 6
	maxSearchDirs  = 50_000
	maxProjects    = 500
)

// skipDirs hold dependencies or build output: a configuration there is not
// one the user works in.
var skipDirs = []string{"node_modules", "vendor", "__pycache__", "site-packages", "target", "dist", "build"}

// Search is the result of Discover.
type Search struct {
	Projects []string // absolute paths, sorted
	// Truncated means a limit was reached: some projects may be missing.
	Truncated bool
}

// Discover looks under the home directory for directories that hold a
// project configuration of one of the agents. Hidden directories, trap
// directories, FUSE mounts and symbolic links are not entered.
func Discover(ctx context.Context, env Env, defs []definitions.Definition) (Search, error) {
	markers := map[string]bool{}
	for _, d := range defs {
		for _, f := range d.Files {
			if f.Base == definitions.BaseProject {
				first, _, _ := strings.Cut(f.Path, "/")
				markers[first] = true
			}
		}
	}
	g := env.guard()
	home, _, err := g.resolve(ctx, "/", env.Home)
	if err != nil {
		return Search{}, fmt.Errorf("home directory: %w", err)
	}
	var s Search
	found := map[string]bool{}
	dirs := 0
	err = env.Walker.Walk(home, func(p string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil { // unreadable: skip it, keep going
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if p == home {
			return nil
		}
		if g.blocked(p) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		// The home directory itself holds the user's configuration.
		if markers[d.Name()] && filepath.Dir(p) != home {
			found[filepath.Dir(p)] = true
			if len(found) > maxProjects {
				s.Truncated = true
				return fs.SkipAll
			}
		}
		if !d.IsDir() {
			return nil
		}
		if strings.HasPrefix(d.Name(), ".") || slices.Contains(skipDirs, d.Name()) {
			return fs.SkipDir
		}
		if dirs++; dirs > maxSearchDirs {
			s.Truncated = true
			return fs.SkipAll
		}
		if rel, err := filepath.Rel(home, p); err != nil || strings.Count(rel, "/") >= maxSearchDepth {
			s.Truncated = true
			return fs.SkipDir
		}
		return nil
	})
	if err != nil {
		return Search{}, fmt.Errorf("search projects: %w", err)
	}
	for p := range found {
		s.Projects = append(s.Projects, p)
	}
	slices.Sort(s.Projects)
	if len(s.Projects) > maxProjects {
		s.Projects = s.Projects[:maxProjects]
	}
	return s, nil
}

// Finder repeats Discover at most once per hour: it walks the whole home
// directory. It is safe for concurrent use.
type Finder struct {
	Defs []definitions.Definition

	mu    sync.Mutex
	last  time.Time
	found []string
}

const searchEvery = time.Hour

// Projects returns the projects of the last search.
func (f *Finder) Projects(ctx context.Context, env Env) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.last.IsZero() || time.Since(f.last) > searchEvery {
		s, err := Discover(ctx, env, f.Defs)
		if err != nil {
			return nil, err
		}
		f.found, f.last = s.Projects, time.Now()
	}
	return slices.Clone(f.found), nil
}
