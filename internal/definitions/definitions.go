// Package definitions loads the YAML definitions of AI agents: where their
// configuration lives and what to extract from it. A definition is data:
// no expressions, no templates, no code (D10, D29).
package definitions

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v4"

	embedded "github.com/EleuchAhmed/leurre/definitions"
)

// Limits of a definition file. Definitions come from contributors: they are
// reviewed, but still parsed as untrusted input.
const (
	maxBytes  = 64 << 10
	maxDepth  = 16
	maxKeyLen = 8 // segments of an `at` path

	// schemaVersion is the only accepted value of `schema`.
	schemaVersion = 1
)

// ErrInvalid means a definition does not follow the schema.
var ErrInvalid = errors.New("invalid AI definition")

// Definition describes one AI agent.
type Definition struct {
	Schema     int               `yaml:"schema"`
	ID         string            `yaml:"id"`
	Name       string            `yaml:"name"`
	Verified   Verified          `yaml:"verified"`
	Process    Process           `yaml:"process"`
	ConfigDir  ConfigDir         `yaml:"config_dir"`
	Server     ServerFields      `yaml:"mcp_server"`
	Groups     map[string][]Find `yaml:"groups"`
	Files      []File            `yaml:"files"`
	BlindSpots []string          `yaml:"blind_spots"`
}

// Verified says which agent version the definition was checked against.
type Verified struct {
	Version string   `yaml:"version"`
	Date    string   `yaml:"date"`
	Sources []string `yaml:"sources"`
}

// Process holds what identifies a running agent.
type Process struct {
	Names []string `yaml:"names"`
	Paths []string `yaml:"paths"` // parts of the executable's path
}

// ConfigDir is the agent's own directory: Default under the home directory,
// unless the environment variable Env gives another one.
type ConfigDir struct {
	Env     string `yaml:"env"`
	Default string `yaml:"default"`
}

// ServerFields names the keys of an MCP server entry.
type ServerFields struct {
	Transport string   `yaml:"transport"`
	Command   string   `yaml:"command"`
	Args      string   `yaml:"args"`
	Env       string   `yaml:"env"`
	EnvNames  []string `yaml:"env_names"` // keys that hold names of environment variables
	URL       string   `yaml:"url"`
	Headers   string   `yaml:"headers"`
	Helper    string   `yaml:"helper"` // command that prints credentials
}

// Level is who a file applies to.
type Level string

// Levels.
const (
	LevelManaged Level = "managed" // enforced by an administrator
	LevelSystem  Level = "system"  // defaults for every user of the machine
	LevelUser    Level = "user"
	LevelProfile Level = "profile" // only when chosen on the command line
	LevelProject Level = "project" // shared, comes with the repository
	LevelLocal   Level = "local"   // this user, in one project
)

// Base is the directory a file path starts from.
type Base string

// Bases.
const (
	BaseSystem  Base = "system"
	BaseHome    Base = "home"
	BaseConfig  Base = "config"
	BaseProject Base = "project"
)

// Format is how a file is parsed.
type Format string

// Formats. An opaque file is never parsed: only its presence counts, and for
// memory and rules a fingerprint (D34).
const (
	FormatJSON   Format = "json"
	FormatTOML   Format = "toml"
	FormatOpaque Format = "opaque"
)

// File is one configuration file, or a directory of them.
type File struct {
	ID          string            `yaml:"id"`
	Level       Level             `yaml:"level"`
	Base        Base              `yaml:"base"`
	BaseWhenEnv Base              `yaml:"base_when_env"` // base used when ConfigDir.Env is set
	Path        string            `yaml:"path"`          // with Each, one component can be "*"
	System      map[string]string `yaml:"system"`        // OS -> absolute path, for BaseSystem
	Each        string            `yaml:"each"`          // Path is a directory: take its files with this suffix
	Format      Format            `yaml:"format"`
	Holds       string            `yaml:"holds"` // opaque files: what is inside
	Use         string            `yaml:"use"`   // name of a group added to Find
	Find        []Find            `yaml:"find"`
}

// Kind is what a Find extracts.
type Kind string

// Kinds.
const (
	KindServers  Kind = "mcp_servers"
	KindRules    Kind = "rules"
	KindHooks    Kind = "hooks"
	KindProjects Kind = "projects" // the keys are project directories
	KindSecrets  Kind = "secrets"  // the value, or each value of a table, is masked
	KindSetting  Kind = "setting"
)

// Type is the type of a setting. Every type limits what can be kept of the
// value, so an unexpected value is never copied out (rule 1).
type Type string

// Types.
const (
	TypeBool    Type = "bool"
	TypeEnum    Type = "enum"    // one of Values, anything else is "other"
	TypePresent Type = "present" // only whether it is set
	TypePaths   Type = "paths"
	TypeDomains Type = "domains"
	TypeNames   Type = "names"
)

// Any matches every key at one level of a Find path.
const Any = "*"

// Find extracts one kind of fact from a file.
type Find struct {
	Kind       Kind     `yaml:"kind"`
	At         []string `yaml:"at"`
	Name       string   `yaml:"name"`
	Type       Type     `yaml:"type"`
	Values     []string `yaml:"values"`
	Effect     string   `yaml:"effect"`      // rules: allow, ask or deny
	Level      Level    `yaml:"level"`       // overrides the file's level
	ProjectKey bool     `yaml:"project_key"` // the first "*" matches a project directory
}

// Load returns the definitions shipped with Leurre, sorted by ID.
func Load() ([]Definition, error) { return loadFS(embedded.FS) }

func loadFS(fsys fs.FS) ([]Definition, error) {
	names, err := fs.Glob(fsys, "*.yaml")
	if err != nil {
		return nil, fmt.Errorf("list definitions: %w", err)
	}
	var out []Definition
	for _, name := range names { // sorted by Glob
		data, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, fmt.Errorf("read definition: %w", err)
		}
		d, err := Parse(data)
		if err != nil {
			return nil, fmt.Errorf("definition %s: %w", name, err)
		}
		if d.ID+".yaml" != name {
			return nil, fmt.Errorf("definition %s: %w: id does not match the file name", name, ErrInvalid)
		}
		out = append(out, d)
	}
	return out, nil
}

// Parse reads one definition. Unknown or duplicate fields, anchors and
// aliases are rejected. Groups are expanded into the files that use them.
func Parse(data []byte) (Definition, error) {
	if len(data) > maxBytes {
		return Definition{}, fmt.Errorf("%w: larger than %d bytes", ErrInvalid, maxBytes)
	}
	var root yaml.Node
	if err := yaml.Load(data, &root); err != nil {
		return Definition{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if err := checkNode(&root, 0); err != nil {
		return Definition{}, err
	}
	var d Definition
	if err := yaml.Load(data, &d, yaml.WithKnownFields()); err != nil {
		return Definition{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if err := d.validate(); err != nil {
		return Definition{}, err
	}
	for i := range d.Files {
		f := &d.Files[i]
		f.Find = slices.Concat(d.Groups[f.Use], f.Find)
	}
	return d, nil
}

func checkNode(n *yaml.Node, depth int) error {
	if depth > maxDepth {
		return fmt.Errorf("%w: nested too deeply", ErrInvalid)
	}
	if n.Kind == yaml.AliasNode || n.Anchor != "" {
		return fmt.Errorf("%w: line %d: anchors and aliases are not allowed", ErrInvalid, n.Line)
	}
	for _, c := range n.Content {
		if err := checkNode(c, depth+1); err != nil {
			return err
		}
	}
	return nil
}

var (
	idRE  = regexp.MustCompile(`^[a-z][a-z0-9]*([-_][a-z0-9]+)*$`)
	envRE = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
)

func (d *Definition) validate() error {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{ErrInvalid}, args...)...)
	}
	switch {
	case d.Schema != schemaVersion:
		return bad("schema must be %d", schemaVersion)
	case !idRE.MatchString(d.ID):
		return bad("id %q", d.ID)
	case d.Name == "" || d.Verified.Version == "" || len(d.Verified.Sources) == 0:
		return bad("name, verified.version and verified.sources are required")
	case len(d.Process.Names) == 0:
		return bad("process.names is required")
	case !envRE.MatchString(d.ConfigDir.Env) || !local(d.ConfigDir.Default):
		return bad("config_dir")
	case len(d.Files) == 0:
		return bad("no files")
	case len(d.BlindSpots) == 0:
		return bad("blind_spots is required: no definition sees everything (rule 10)")
	}
	if _, err := time.Parse(time.DateOnly, d.Verified.Date); err != nil {
		return bad("verified.date must be YYYY-MM-DD")
	}
	for name, group := range d.Groups {
		if len(group) == 0 {
			return bad("group %q is empty", name)
		}
		for _, f := range group {
			if msg := f.check(); msg != "" {
				return bad("group %q, %s %v: %s", name, f.Kind, f.At, msg)
			}
		}
	}
	seen := map[string]bool{}
	for _, f := range d.Files {
		if !idRE.MatchString(f.ID) || seen[f.ID] {
			return bad("file id %q is malformed or repeated", f.ID)
		}
		seen[f.ID] = true
		if msg := f.check(); msg != "" {
			return bad("file %s: %s", f.ID, msg)
		}
		if _, ok := d.Groups[f.Use]; f.Use != "" && !ok {
			return bad("file %s: unknown group %q", f.ID, f.Use)
		}
		for _, find := range f.Find {
			if msg := find.check(); msg != "" {
				return bad("file %s, %s %v: %s", f.ID, find.Kind, find.At, msg)
			}
		}
	}
	return nil
}

// local reports whether p is a clean slash path that stays in its base.
func local(p string) bool { return p != "" && path.Clean(p) == p && filepath.IsLocal(p) }

func validLevel(l Level) bool {
	return slices.Contains([]Level{LevelManaged, LevelSystem, LevelUser, LevelProfile, LevelProject, LevelLocal}, l)
}

func (f File) check() string {
	if !validLevel(f.Level) {
		return "unknown level"
	}
	switch f.Base {
	case BaseSystem:
		if f.Path != "" || len(f.System) == 0 {
			return "a system file has a path per OS in `system`"
		}
		for os, p := range f.System {
			if (os != "linux" && os != "macos") || !path.IsAbs(p) || path.Clean(p) != p {
				return "system paths must be absolute, for linux or macos"
			}
		}
	case BaseHome, BaseConfig, BaseProject:
		if len(f.System) != 0 || !local(f.Path) {
			return "path must be relative and stay in its base"
		}
	default:
		return "unknown base"
	}
	if f.BaseWhenEnv != "" && (f.Base != BaseHome || f.BaseWhenEnv != BaseConfig) {
		return "base_when_env can only move a home file to config"
	}
	if n := strings.Count(f.Path, Any); n > 1 || n == 1 && (f.Each == "" || f.Base == BaseProject && strings.HasPrefix(f.Path, Any) || !slices.Contains(strings.Split(f.Path, "/"), Any)) {
		return "`*` can only be one whole component of a path with `each`"
	}
	if f.Path == "." && f.Each == "" {
		return "a directory needs `each`"
	}
	if f.Each != "" && (!strings.HasPrefix(f.Each, ".") || strings.Contains(f.Each, "/")) {
		return "each must be a file suffix"
	}
	switch f.Format {
	case FormatJSON, FormatTOML:
		if f.Holds != "" || (f.Use == "" && len(f.Find) == 0) {
			return "a parsed file needs `use` or `find`, and no `holds`"
		}
	case FormatOpaque:
		if !slices.Contains([]string{"credentials", "memory", "rules"}, f.Holds) || f.Use != "" || len(f.Find) != 0 {
			return "an opaque file only has `holds`: credentials, memory or rules"
		}
	default:
		return "unknown format"
	}
	return ""
}

func (f Find) check() string {
	if len(f.At) == 0 || len(f.At) > maxKeyLen || slices.Contains(f.At, "") {
		return "`at` is empty or too long"
	}
	if f.Level != "" && !validLevel(f.Level) {
		return "unknown level"
	}
	if f.ProjectKey && !slices.Contains(f.At, Any) {
		return "project_key needs a \"*\""
	}
	if (f.Kind == KindRules) != (f.Effect != "") {
		return "effect is for rules, and required there"
	}
	if (f.Kind == KindSetting) != (f.Name != "") || (f.Kind == KindSetting) != (f.Type != "") {
		return "name and type are for settings, and required there"
	}
	if (f.Type == TypeEnum) != (len(f.Values) != 0) {
		return "values is for enum settings, and required there"
	}
	switch f.Kind {
	case KindServers, KindHooks, KindProjects, KindSecrets:
	case KindRules:
		if !slices.Contains([]string{"allow", "ask", "deny"}, f.Effect) {
			return "unknown effect"
		}
	case KindSetting:
		if !idRE.MatchString(f.Name) {
			return "malformed name"
		}
		if !slices.Contains([]Type{TypeBool, TypeEnum, TypePresent, TypePaths, TypeDomains, TypeNames}, f.Type) {
			return "unknown type"
		}
	default:
		return "unknown kind"
	}
	return ""
}
