// Package guard detects that Leurre was changed or cut off (Block 6, D33):
// its hook removed from Claude Code's settings, a project that switches hooks
// off, its own files changed, the daemon not running. It detects, it does not
// prevent: an agent runs as the same user (R1).
package guard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"maps"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/EleuchAhmed/leurre/internal/collectors"
	"github.com/EleuchAhmed/leurre/internal/definitions"
	"github.com/EleuchAhmed/leurre/internal/intercept"
	"github.com/EleuchAhmed/leurre/internal/ipc"
	"github.com/EleuchAhmed/leurre/internal/store"
)

const (
	// BaselineName and seenName are the guard's values in the store.
	BaselineName = "guard_baseline"
	seenName     = "guard_last_seen"

	checkEvery = time.Minute
	// confirmAfter is how long a loss must last before the alert: editors
	// write a file in several steps.
	confirmAfter = 300 * time.Millisecond
	// quiet is the shortest time between two checks, against a flood of
	// file changes.
	quiet = 2 * time.Second
	// gapAfter is how long the daemon can be away without a line in the
	// history, if it stopped normally.
	gapAfter = 2 * time.Minute

	saveLimit = 2 * time.Second

	maxSettings = 1 << 20
	maxListed   = 1000
)

// States is where the guard keeps what it knows between two runs. It is
// *store.Store, or Memory without one.
type States interface {
	SaveState(ctx context.Context, name string, value []byte) error
	LoadState(ctx context.Context, name string) ([]byte, error)
}

// Memory is a States lost at the end of the process. It is safe for
// concurrent use, like *store.Store.
type Memory struct {
	mu sync.Mutex
	m  map[string][]byte
}

// SaveState implements States.
func (m *Memory) SaveState(_ context.Context, name string, value []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.m == nil {
		m.m = map[string][]byte{}
	}
	m.m[name] = value
	return nil
}

// LoadState implements States.
func (m *Memory) LoadState(_ context.Context, name string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.m[name], nil
}

// Config is what a Guard needs.
type Config struct {
	Def definitions.Definition // Claude Code's
	// Projects gives the directories to look at besides those Claude Code
	// knows.
	Projects func(context.Context, collectors.Env) ([]string, error)
	// Env gives the machine as it is now: mounts change.
	Env func(context.Context) (collectors.Env, error)
	// Files and Dirs are Leurre's own: files, and directories of drop-in
	// files (*.conf).
	Files, Dirs []string
	// TrapIDs are the IDs of the registered traps.
	TrapIDs []string
	States  States
	// Report receives the alerts. It must not block.
	Report func(store.Event)
	Logger *slog.Logger
}

// Guard checks at start, at every change of a watched directory, and every
// minute.
type Guard struct {
	cfg    Config
	broken bool // the States failed: logged once

	mu     sync.Mutex
	status ipc.GuardStatus
}

// New returns a Guard. Nothing is read until Run.
func New(cfg Config) *Guard { return &Guard{cfg: cfg} }

// Status is the result of the last check.
func (g *Guard) Status() ipc.GuardStatus {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.status
}

// baseline is what was seen before, and is therefore expected.
type baseline struct {
	Hooks    []string          `json:"hooks"` // fingerprints
	Lost     bool              `json:"lost"`  // the loss was reported
	Disabled []string          `json:"disabled"`
	Files    map[string]string `json:"files"`
	Traps    string            `json:"traps"`
}

type lastSeen struct {
	At    time.Time `json:"at"`
	Clean bool      `json:"clean"`
}

// Run guards until ctx is canceled.
func (g *Guard) Run(ctx context.Context) {
	g.gap(ctx)
	w, err := newWatcher()
	if err != nil {
		g.cfg.Logger.WarnContext(ctx, "guard: changes are seen within a minute, not at once", "err", err)
	} else {
		defer w.close()
	}
	tick := time.NewTicker(checkEvery)
	defer tick.Stop()
	for {
		dirs := g.check(ctx)
		// A change made after the check and before the watch gives no event:
		// look again once the new watches are in place.
		if w != nil && w.sync(dirs) {
			g.check(ctx)
		}
		g.save(ctx, seenName, lastSeen{At: time.Now().UTC()})
		// What changes during the pause is still queued after it.
		if !sleep(ctx, quiet) {
			break
		}
		var changed <-chan struct{}
		if w != nil {
			changed = w.changed
		}
		select {
		case <-ctx.Done():
		case <-tick.C:
		case <-changed:
		}
		if ctx.Err() != nil {
			break
		}
	}
	// The end is recorded even though ctx is over.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	g.save(ctx, seenName, lastSeen{At: time.Now().UTC(), Clean: true})
}

func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

func (g *Guard) report(kind store.Kind, d store.Details) {
	g.cfg.Logger.Warn("guard: "+string(kind), "file", d.File)
	g.cfg.Report(store.Event{At: time.Now(), Kind: kind, Details: d})
}

// gap reports the time during which the daemon was not running.
func (g *Guard) gap(ctx context.Context) {
	var last lastSeen
	if !g.load(ctx, seenName, &last) {
		return
	}
	if away := time.Since(last.At); !last.Clean || away > gapAfter {
		g.report(store.KindNotRunning, store.Details{Since: last.At, Abrupt: !last.Clean})
	}
}

// load reads a value; false if there is none.
func (g *Guard) load(ctx context.Context, name string, to any) bool {
	b, err := g.cfg.States.LoadState(ctx, name)
	if err == nil && b != nil {
		err = json.Unmarshal(b, to)
	}
	g.health(ctx, err)
	return err == nil && b != nil
}

func (g *Guard) save(ctx context.Context, name string, v any) {
	b, err := json.Marshal(v)
	if err == nil {
		// Also when the daemon is stopping: what was reported must be known
		// at the next start.
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), saveLimit)
		err = g.cfg.States.SaveState(sctx, name, b)
		cancel()
	}
	g.health(ctx, err)
}

func (g *Guard) health(ctx context.Context, err error) {
	if err != nil && !g.broken && ctx.Err() == nil {
		g.cfg.Logger.ErrorContext(ctx, "guard: what is expected cannot be kept; a change made while the daemon is stopped may be missed", "err", err)
	}
	if ctx.Err() == nil {
		g.broken = err != nil
	}
}

// seen is one look at the machine.
type seen struct {
	active   []intercept.HookEntry // Leurre's hooks that Claude Code runs
	disabled []string              // project files that switch hooks off
	files    map[string]string
	dirs     []string // to watch
}

// check compares the machine with the baseline and returns the directories
// to watch.
func (g *Guard) check(ctx context.Context) []string {
	now, err := g.look(ctx)
	if err != nil {
		if ctx.Err() == nil {
			g.cfg.Logger.WarnContext(ctx, "guard: check failed", "err", err)
		}
		return nil
	}
	var base baseline
	known := g.load(ctx, BaselineName, &base)
	if len(missing(base.Hooks, now.active)) > 0 && !base.Lost {
		if !sleep(ctx, confirmAfter) {
			return nil
		}
		if now, err = g.look(ctx); err != nil {
			return nil
		}
	}

	switch lost := missing(base.Hooks, now.active); {
	case len(lost) > 0 && !base.Lost:
		base.Lost = true
		g.report(store.KindHooksLost, store.Details{Agent: g.cfg.Def.ID})
	case len(lost) == 0:
		if base.Lost {
			base.Lost = false
			g.report(store.KindHooksRestored, store.Details{Agent: g.cfg.Def.ID})
		}
		for _, e := range now.active { // entries added since
			if !slices.Contains(base.Hooks, e.Fingerprint) {
				base.Hooks = append(base.Hooks, e.Fingerprint)
			}
		}
	}

	for _, f := range now.disabled {
		if !slices.Contains(base.Disabled, f) {
			g.report(store.KindHooksDisabled, store.Details{Agent: g.cfg.Def.ID, File: f})
		}
	}
	base.Disabled = now.disabled

	if known {
		for _, f := range changedFiles(base.Files, now.files) {
			g.report(store.KindConfigChanged, store.Details{File: f})
		}
	}
	base.Files = now.files

	ids := slices.Sorted(slices.Values(g.cfg.TrapIDs))
	sum := sha256.Sum256([]byte(jsonText(ids)))
	fingerprint := hex.EncodeToString(sum[:])
	if base.Traps != "" && base.Traps != fingerprint {
		g.report(store.KindTrapsRenewed, store.Details{})
	}
	base.Traps = fingerprint

	g.save(ctx, BaselineName, base)
	g.mu.Lock()
	g.status.Hooks = hookState(base, now.active)
	g.status.DisabledIn = len(now.disabled)
	g.mu.Unlock()
	return now.dirs
}

func jsonText(v []string) string {
	b, _ := json.Marshal(v) // strings always encode
	return string(b)
}

// requiredEvents are the events Leurre's hook must be on (D25).
var requiredEvents = []string{"PreToolUse", "Stop", "SubagentStop"}

func hookState(base baseline, active []intercept.HookEntry) ipc.HookState {
	switch {
	case base.Lost:
		return ipc.HooksLost
	case len(active) == 0:
		return ipc.HooksOff
	}
	for _, event := range requiredEvents {
		if !slices.ContainsFunc(active, func(e intercept.HookEntry) bool { return e.Event == event && (e.AllTools || event != "PreToolUse") }) {
			return ipc.HooksPartial
		}
	}
	return ipc.HooksOn
}

func missing(expected []string, active []intercept.HookEntry) []string {
	var out []string
	for _, fp := range expected {
		if !slices.ContainsFunc(active, func(e intercept.HookEntry) bool { return e.Fingerprint == fp }) {
			out = append(out, fp)
		}
	}
	return out
}

func changedFiles(before, after map[string]string) []string {
	all := maps.Clone(before)
	if all == nil {
		all = map[string]string{}
	}
	maps.Copy(all, after)
	var out []string
	for _, f := range slices.Sorted(maps.Keys(all)) {
		if before[f] != after[f] {
			out = append(out, f)
		}
	}
	return out
}

// look reads the settings that can carry or cut Leurre's hooks, and Leurre's
// own files.
func (g *Guard) look(ctx context.Context) (seen, error) {
	env, err := g.cfg.Env(ctx)
	if err != nil {
		return seen{}, err
	}
	projects, err := g.cfg.Projects(ctx, env)
	if err != nil {
		return seen{}, err
	}
	acc := env.Access()
	s := seen{files: map[string]string{}}

	// User and managed settings: the files where Leurre's hook can be.
	config := filepath.Join(env.Home, g.cfg.Def.ConfigDir.Default)
	if dir := env.Getenv(g.cfg.Def.ConfigDir.Env); filepath.IsAbs(dir) {
		config = filepath.Clean(dir)
	}
	user := filepath.Join(config, "settings.json")
	var managed []string
	for _, f := range g.cfg.Def.Files {
		p, ok := f.System[env.OS]
		if f.Base != definitions.BaseSystem || !ok || f.Use != "settings" {
			continue
		}
		p = filepath.Join(env.SystemRoot, p)
		if f.Each == "" {
			managed = append(managed, p)
			continue
		}
		s.dirs = append(s.dirs, p)
		names, err := acc.List(ctx, p, f.Each)
		if err != nil {
			continue // none, usually
		}
		for _, n := range names {
			managed = append(managed, filepath.Join(p, n))
		}
	}
	var managedHooks, userHooks intercept.SettingsHooks
	for _, f := range managed {
		h := g.hooks(ctx, acc, f)
		managedHooks.Entries = append(managedHooks.Entries, h.Entries...)
		managedHooks.DisablesAll = managedHooks.DisablesAll || h.DisablesAll
		managedHooks.ManagedOnly = managedHooks.ManagedOnly || h.ManagedOnly
	}
	userHooks = g.hooks(ctx, acc, user)
	if !managedHooks.DisablesAll {
		s.active = managedHooks.Entries
		if !managedHooks.ManagedOnly && !userHooks.DisablesAll {
			s.active = append(s.active, userHooks.Entries...)
		}
	}

	// Projects that switch hooks off.
	inv, err := collectors.Collect(ctx, g.cfg.Def, env, projects)
	if err != nil {
		return seen{}, err //nolint:wrapcheck // already described
	}
	for _, x := range inv.Settings {
		if x.Name == "disable_all_hooks" && x.Value == "true" && x.Project != "" && !slices.Contains(s.disabled, x.File) && len(s.disabled) < maxListed {
			s.disabled = append(s.disabled, x.File)
		}
	}
	slices.Sort(s.disabled)

	// Leurre's own files.
	own := slices.Clone(g.cfg.Files)
	for _, d := range g.cfg.Dirs {
		s.dirs = append(s.dirs, d)
		names, _ := acc.List(ctx, d, ".conf")
		for _, n := range names {
			own = append(own, filepath.Join(d, n))
		}
	}
	for _, f := range own {
		b, err := acc.ReadFile(ctx, f, maxSettings)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			s.files[f] = "unreadable"
			continue
		}
		sum := sha256.Sum256(b)
		s.files[f] = hex.EncodeToString(sum[:])
	}

	for _, f := range append(append(managed, user), g.cfg.Files...) {
		s.dirs = append(s.dirs, filepath.Dir(f))
		if real, err := acc.Resolve(ctx, f); err == nil {
			s.dirs = append(s.dirs, filepath.Dir(real)) // a link into a dotfiles directory
		}
	}
	for _, p := range inv.Projects {
		if rest, ok := cutHome(p.Path); ok {
			s.dirs = append(s.dirs, filepath.Join(env.Home, rest, ".claude"))
		} else {
			s.dirs = append(s.dirs, filepath.Join(p.Path, ".claude"))
		}
	}
	s.dirs = g.existing(ctx, acc, s.dirs)
	return s, ctx.Err() //nolint:wrapcheck // the caller only checks it
}

func cutHome(p string) (string, bool) {
	if p == "~" {
		return "", true
	}
	if len(p) > 1 && p[:2] == "~/" {
		return p[2:], true
	}
	return "", false
}

// existing resolves the directories, so that none is watched through a trap.
func (g *Guard) existing(ctx context.Context, acc collectors.Access, dirs []string) []string {
	var out []string
	for _, d := range dirs {
		if real, err := acc.Resolve(ctx, d); err == nil {
			out = append(out, real)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// hooks reads one settings file. A file that is missing, broken or unsafe
// gives no hook, as for Claude Code.
func (g *Guard) hooks(ctx context.Context, acc collectors.Access, path string) intercept.SettingsHooks {
	b, err := acc.ReadFile(ctx, path, maxSettings)
	if err != nil {
		return intercept.SettingsHooks{}
	}
	h, err := intercept.ReadHooks(b)
	if err != nil {
		return intercept.SettingsHooks{}
	}
	return h
}
