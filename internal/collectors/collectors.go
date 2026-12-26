// Package collectors reads the configuration of AI agents, as described by
// their definitions, and reduces it to facts: MCP servers, permission rules,
// hooks, sandbox settings, projects. What it reads is hostile (rule 6): sizes
// are bounded, symbolic links stay in scope, nothing is executed, and values
// that could be secrets are masked before they leave the parser (rule 1).
package collectors

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"golang.org/x/sys/unix"

	"github.com/EleuchAhmed/leurre/internal/definitions"
)

// maxFacts bounds what one file can add to an inventory.
const maxFacts = 10_000

// Walker walks directories without entering Leurre's traps (rule 7). It is
// traps.Exclusion in the daemon.
type Walker interface {
	Contains(path string) bool
	Walk(root string, fn fs.WalkDirFunc) error
}

// Env is the machine being read.
type Env struct {
	Home   string // absolute
	OS     string // "linux" or "macos"
	Getenv func(string) string
	Walker Walker
	// FuseMounts are the FUSE mount points: a dead or hostile file system
	// there could block the reader. One that holds the home directory is
	// ignored (an encrypted home).
	FuseMounts []string
	// SystemRoot is put before system paths, for tests.
	SystemRoot string
	// ProjectsOnly reads the given projects and none of the user's or the
	// system's files, to check a repository. Home is then its directory.
	ProjectsOnly bool
	// Fingerprints reads memory and rules files to set FileFact.Sum.
	Fingerprints bool
	// For, if set, is the user whose files these are. The hardened daemon can
	// read every file: it must not read, through a link that an agent made,
	// what this user could not (D36).
	For *uint32
}

func (e Env) guard() guard {
	home := filepath.Clean(e.Home)
	mounts := slices.DeleteFunc(slices.Clone(e.FuseMounts), func(m string) bool { return within(m, home) })
	return guard{walker: e.Walker, mounts: mounts, user: e.For}
}

// Inventory is what one agent's configuration says. It holds no secret
// value. Paths under the home directory start with "~".
type Inventory struct {
	Agent    string `json:"agent"`
	Detected bool   `json:"detected"` // the agent has files of its own here
	// Files were found; missing files are not listed.
	Files    []FileFact    `json:"files"`
	Projects []Project     `json:"projects,omitempty"`
	Servers  []Server      `json:"servers,omitempty"`
	Rules    []Rule        `json:"rules,omitempty"`
	Hooks    []Hook        `json:"hooks,omitempty"`
	Settings []Setting     `json:"settings,omitempty"`
	Secrets  []SecretField `json:"secrets,omitempty"`
	Warnings []Warning     `json:"warnings,omitempty"`
	// BlindSpots are what the definition cannot see (rule 10).
	BlindSpots []string `json:"blind_spots"`
}

// Source says where a fact comes from.
type Source struct {
	File    string            `json:"file"`
	Level   definitions.Level `json:"level"`
	Project string            `json:"project,omitempty"`
}

// FileFact is a file that exists.
type FileFact struct {
	Source
	ID    string `json:"id"`
	Holds string `json:"holds,omitempty"`
	Read  bool   `json:"read"` // false: only its presence is known
	// Sum is the SHA-256 of a memory or rules file, "unreadable" if it could
	// not be read. The content is never kept (A7).
	Sum string `json:"-"`
}

// Project is a directory the agent works in.
type Project struct {
	Path string `json:"path"`
	// Known: listed by the agent itself, not only found on disk.
	Known bool `json:"known"`
}

// MaskedKind says where a masked value really is.
type MaskedKind string

// Kinds of masked values.
const (
	MaskedLiteral   MaskedKind = "literal"   // written in the file
	MaskedReference MaskedKind = "reference" // name of an environment variable
)

// Masked is a value that was dropped. It may be a secret or not: only its
// place is known.
type Masked struct {
	Field string     `json:"field"`
	Kind  MaskedKind `json:"kind"`
}

// SecretField is a masked value outside an MCP server.
type SecretField struct {
	Source
	Masked
}

// Server is an MCP server entry.
type Server struct {
	Source
	Name      string   `json:"name"`
	Transport string   `json:"transport"` // stdio, http, sse, ws or other
	Command   string   `json:"command,omitempty"`
	Package   string   `json:"package,omitempty"` // run by npx, uvx...
	Args      []string `json:"args,omitempty"`
	URL       string   `json:"url,omitempty"` // scheme and host only
	Helper    bool     `json:"helper,omitempty"`
	Masked    []Masked `json:"masked,omitempty"`
}

// Rule is a permission rule in Claude Code's syntax: Tool or Tool(target).
type Rule struct {
	Source
	Effect string `json:"effect"`
	Tool   string `json:"tool"`
	// Whole: the rule covers every use of the tool.
	Whole bool `json:"whole,omitempty"`
	// Target is the program, path or domain; the rest of a command is
	// dropped, since saved commands often hold tokens.
	Target string `json:"target,omitempty"`
	// Sub is the subcommand of a well-known program, such as git push.
	Sub      string `json:"sub,omitempty"`
	Wildcard bool   `json:"wildcard,omitempty"`
}

// Hook is a hook handler.
type Hook struct {
	Source
	Event   string `json:"event"`
	Matcher string `json:"matcher,omitempty"`
	Type    string `json:"type"`
	Target  string `json:"target,omitempty"` // program or host
}

// Setting is a setting named by the definition.
type Setting struct {
	Source
	Name  string   `json:"name"`
	Keys  []string `json:"keys,omitempty"` // names matched by "*", such as the server
	Value string   `json:"value,omitempty"`
	List  []string `json:"list,omitempty"`
}

// Warning is something that could not be read or used.
type Warning struct {
	File   string `json:"file"`
	Field  string `json:"field,omitempty"`
	Reason string `json:"reason"`
}

// Collect reads the configuration of one agent. projects are directories to
// read in addition to those the agent lists itself. A file that is missing,
// broken or hostile is never an error; only a canceled context or an unusable
// home directory is.
func Collect(ctx context.Context, def definitions.Definition, env Env, projects []string) (Inventory, error) {
	c := &collector{def: def, env: env, guard: env.guard(), inv: Inventory{Agent: def.ID, Files: []FileFact{}, BlindSpots: def.BlindSpots}}
	c.known = map[string]bool{}
	c.seen = map[string]bool{}

	home, _, err := c.guard.resolve(ctx, "/", env.Home)
	if err != nil {
		return Inventory{}, fmt.Errorf("home directory: %w", err)
	}
	c.home = home
	c.config, c.fromEnv = filepath.Join(home, def.ConfigDir.Default), false
	if dir := env.Getenv(def.ConfigDir.Env); dir != "" {
		if filepath.IsAbs(dir) {
			c.config, c.fromEnv = filepath.Clean(dir), true
		} else {
			c.inv.Warnings = append(c.inv.Warnings, Warning{File: def.ConfigDir.Env, Reason: "relative_directory_ignored"})
		}
	}

	for _, f := range def.Files {
		if f.Base != definitions.BaseProject && !env.ProjectsOnly {
			c.file(ctx, f, "")
		}
	}
	c.inv.Detected = slices.ContainsFunc(c.inv.Files, func(f FileFact) bool { return f.Project == "" })

	all := slices.Clone(projects)
	for p := range c.known {
		all = append(all, p)
	}
	slices.Sort(all)
	all = slices.Compact(all)
	if len(all) > 2*maxProjects {
		all = all[:2*maxProjects]
		c.warn("", "", "too_many_projects")
	}
	for _, p := range all {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p {
			c.inv.Warnings = append(c.inv.Warnings, Warning{File: c.projectPath(p), Reason: "bad_project_path"})
			continue
		}
		_, fi, err := c.guard.resolve(ctx, "/", p)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue // the agent remembers deleted projects
		case err != nil:
			c.warn(p, "", reason(err))
			continue
		case !fi.IsDir():
			continue
		}
		c.inv.Projects = append(c.inv.Projects, Project{Path: c.display(p), Known: c.known[p]})
		for _, f := range def.Files {
			if f.Base == definitions.BaseProject {
				c.file(ctx, f, p)
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return Inventory{}, fmt.Errorf("collect %s: %w", def.ID, err)
	}
	return c.inv, nil
}

type collector struct {
	def     definitions.Definition
	env     Env
	guard   guard
	home    string
	config  string
	fromEnv bool // config comes from the environment
	known   map[string]bool
	seen    map[string]bool // files already read
	inv     Inventory
}

// file reads one File of the definition, or each file of its directory.
func (c *collector) file(ctx context.Context, f definitions.File, project string) {
	base, rel := "", filepath.FromSlash(f.Path)
	where := f.Base
	if c.fromEnv && f.BaseWhenEnv != "" {
		where = f.BaseWhenEnv
	}
	switch where {
	case definitions.BaseSystem:
		p, ok := f.System[c.env.OS]
		if !ok {
			return
		}
		p = filepath.Join(c.env.SystemRoot, filepath.FromSlash(p))
		base, rel = filepath.Dir(p), filepath.Base(p)
	case definitions.BaseHome:
		base = c.home
	case definitions.BaseConfig:
		base = c.config
	case definitions.BaseProject:
		base = project
	}
	// Links may lead anywhere in the user's home for the user's own files
	// (dotfiles), but a project's files must stay in the project.
	root := base
	if where != definitions.BaseProject && within(c.home, base) {
		root = c.home
	}
	root, _, err := c.guard.resolve(ctx, "/", root)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			c.warn(base, "", reason(err))
		}
		return
	}
	full := filepath.Join(base, rel)
	if f.Each == "" {
		c.one(ctx, f, root, full, project)
		return
	}
	dirs := []string{full}
	// Cut in the definition's path: a real directory can be named "*".
	if before, after, ok := strings.Cut(rel, definitions.Any); ok && where != definitions.BaseSystem {
		parent := filepath.Join(base, before)
		dirs = nil
		for _, n := range c.list(ctx, root, parent, "") {
			dirs = append(dirs, filepath.Join(parent, n, after))
		}
	}
	for _, dir := range dirs {
		for _, n := range c.list(ctx, root, dir, f.Each) {
			c.one(ctx, f, root, filepath.Join(dir, n), project)
		}
	}
}

func (c *collector) list(ctx context.Context, root, dir, suffix string) []string {
	names, err := c.guard.list(ctx, root, dir, suffix)
	// With "*", files stand next to the directories.
	if err != nil && !missing(err) && (suffix == "" || !errors.Is(err, errNotRegular)) {
		c.warn(dir, "", reason(err))
	}
	return names
}

// missing: the file is not there, or a parent is not a directory.
func missing(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ENOTDIR)
}

func (c *collector) one(ctx context.Context, f definitions.File, root, full, project string) {
	if ctx.Err() != nil || c.seen[full] {
		return // the home directory can also be a project
	}
	src := Source{File: c.display(full), Level: f.Level}
	if project != "" {
		src.Project = c.display(project)
	}
	fact := FileFact{Source: src, ID: f.ID, Holds: f.Holds}
	if f.Format == definitions.FormatOpaque {
		if _, _, err := c.guard.resolve(ctx, root, full); err != nil {
			if !missing(err) {
				c.warn(full, "", reason(err))
			}
			return
		}
		if c.env.Fingerprints && (f.Holds == "memory" || f.Holds == "rules") {
			fact.Sum = "unreadable"
			if data, err := c.guard.readFile(ctx, root, full, maxJSONBytes); err == nil {
				sum := sha256.Sum256(data)
				fact.Sum = hex.EncodeToString(sum[:])
			}
		}
		c.seen[full] = true
		c.inv.Files = append(c.inv.Files, fact)
		return
	}
	limit := int64(maxJSONBytes)
	if f.Format == definitions.FormatTOML {
		limit = maxTOMLBytes
	}
	data, err := c.guard.readFile(ctx, root, full, limit)
	if err != nil && missing(err) {
		return
	}
	c.seen[full] = true
	var doc map[string]any
	if err == nil {
		doc, err = decode(f.Format, data)
	}
	fact.Read = err == nil
	c.inv.Files = append(c.inv.Files, fact)
	if err != nil {
		c.warn(full, "", reason(err))
		return
	}
	x := &extractor{collector: c, src: src, path: full, left: maxFacts}
	for _, find := range f.Find {
		x.find(find, doc)
	}
	if x.left <= 0 {
		c.warn(full, "", "too_many_facts")
	}
}

func (c *collector) warn(path, field, why string) {
	c.inv.Warnings = append(c.inv.Warnings, Warning{File: c.display(path), Field: field, Reason: why})
}

// display shortens the home directory and neutralizes control characters: a
// directory name can carry terminal escapes.
func (c *collector) display(p string) string {
	if c.home != "/" && within(c.home, p) {
		p = "~" + strings.TrimPrefix(p, c.home)
	} else if r := c.env.SystemRoot; r != "" {
		p = strings.TrimPrefix(p, r)
	}
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return unicode.ReplacementChar
		}
		return r
	}, p)
}

// reason turns an error into a fixed code: error texts can quote content.
func reason(err error) string {
	for _, r := range []struct {
		err  error
		code string
	}{
		{errNotRegular, "not_regular"},
		{errOutside, "link_outside"},
		{errLoop, "link_loop"},
		{errExcluded, "excluded"},
		{errTooLarge, "too_large"},
		{errTooManyDirs, "too_many_files"},
		{errMalformed, "malformed"},
		{errTooDeep, "too_deep"},
		{errTooMany, "too_many_elements"},
		{fs.ErrPermission, "permission"},
	} {
		if errors.Is(err, r.err) {
			return r.code
		}
	}
	return "unreadable"
}
