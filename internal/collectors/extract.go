package collectors

import (
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/EleuchAhmed/leurre/internal/definitions"
)

// extractor turns one parsed file into facts.
type extractor struct {
	*collector
	src  Source
	path string
	left int // facts still accepted from this file
}

// take counts one fact.
func (x *extractor) take() bool {
	x.left--
	return x.left > 0
}

func (x *extractor) wrong(at []string) {
	if x.take() {
		x.warn(x.path, strings.Join(at, "."), "wrong_type")
	}
}

func (x *extractor) find(f definitions.Find, doc map[string]any) {
	for _, m := range lookup(doc, f.At) {
		if x.left <= 0 {
			return
		}
		src := x.src
		if f.Level != "" {
			src.Level = f.Level
		}
		keys := m.keys
		if f.ProjectKey && len(keys) > 0 {
			src.Project = x.projectPath(keys[0])
			keys = keys[1:]
		}
		switch f.Kind {
		case definitions.KindServers:
			x.servers(f, src, m.value)
		case definitions.KindRules:
			x.rules(f, src, m.value)
		case definitions.KindHooks:
			x.hooks(f, src, m.value)
		case definitions.KindProjects:
			x.projects(f, m.value)
		case definitions.KindSecrets:
			x.secrets(f, src, keys, m.value)
		case definitions.KindSetting:
			x.setting(f, src, keys, m.value)
		}
	}
}

// projectPath displays a project directory named by an agent. Something else
// than an absolute path is not a location and could be anything.
func (c *collector) projectPath(p string) string {
	if !filepath.IsAbs(p) {
		return masked
	}
	return c.display(p)
}

func (x *extractor) projects(f definitions.Find, v any) {
	table, ok := v.(map[string]any)
	if !ok {
		x.wrong(f.At)
		return
	}
	for _, p := range sortedKeys(table) {
		if !x.take() || len(x.known) >= maxProjects {
			x.warn(x.path, strings.Join(f.At, "."), "too_many_projects")
			return
		}
		x.known[p] = true
	}
}

func (x *extractor) servers(f definitions.Find, src Source, v any) {
	table, ok := v.(map[string]any)
	if !ok {
		x.wrong(f.At)
		return
	}
	for _, n := range sortedKeys(table) {
		entry, ok := table[n].(map[string]any)
		if !ok {
			x.wrong(append(slices.Clone(f.At), name(n)))
			continue
		}
		if !x.take() {
			return
		}
		x.inv.Servers = append(x.inv.Servers, x.server(src, n, entry))
	}
}

func (x *extractor) server(src Source, n string, e map[string]any) Server {
	k := x.def.Server
	s := Server{Source: src, Name: name(n)}
	mask := func(field string, kind MaskedKind) {
		if x.take() {
			s.Masked = append(s.Masked, Masked{Field: field, Kind: kind})
		}
	}
	str := func(key string) string {
		if key == "" {
			return ""
		}
		v, _ := e[key].(string)
		return v
	}

	command, raw := str(k.Command), str(k.URL)
	switch t := str(k.Transport); {
	case slices.Contains([]string{"stdio", "http", "sse", "ws"}, t):
		s.Transport = t
	case t == "streamable-http":
		s.Transport = "http"
	case t != "":
		s.Transport = "other"
	case command == "" && raw != "":
		s.Transport = "http"
	default:
		s.Transport = "stdio"
	}

	if command != "" {
		s.Command = program(command)
		if s.Command == masked || len(strings.Fields(command)) > 1 {
			mask(k.Command, MaskedLiteral) // a whole command line in one string
		}
	}
	if list, ok := e[k.Args].([]any); ok {
		var in []string
		for _, a := range list {
			text, ok := a.(string)
			if !ok {
				text = masked
			}
			if !x.take() {
				break
			}
			in = append(in, text)
		}
		var dropped []int
		s.Args, s.Package, dropped = args(command, in, x.home) // the raw command: ./npx is not npx
		for _, i := range dropped {
			mask(k.Args+"["+strconv.Itoa(i)+"]", MaskedLiteral)
		}
	}
	if raw != "" {
		var parts []string
		s.URL, parts = endpoint(raw)
		for _, p := range parts {
			mask(strings.TrimSuffix(k.URL+"."+p, "."), MaskedLiteral)
		}
	}
	for _, key := range []string{k.Env, k.Headers} {
		x.maskTable(key, e[key], mask)
	}
	for _, key := range k.EnvNames {
		x.envNames(e[key], mask)
	}
	s.Helper = str(k.Helper) != ""
	return s
}

// maskTable records the keys of a table whose values are masked.
func (x *extractor) maskTable(field string, v any, mask func(string, MaskedKind)) {
	table, ok := v.(map[string]any)
	if !ok {
		return
	}
	for _, n := range sortedKeys(table) {
		text, _ := table[n].(string)
		if text == "" {
			if _, isText := table[n].(string); isText {
				continue
			}
		}
		mask(field+"."+name(n), valueKind(text))
	}
}

// envNames records names of environment variables, given as a string, a list
// of strings or {name = ...} tables, or the values of a table.
func (x *extractor) envNames(v any, mask func(string, MaskedKind)) {
	add := func(s string) {
		if !envName.MatchString(s) || looksSecret(s) {
			s = masked // a token pasted in place of the variable's name
		}
		kind := MaskedReference
		if s == masked {
			kind = MaskedLiteral
		}
		mask("env."+s, kind)
	}
	switch t := v.(type) {
	case string:
		add(t)
	case []any:
		for _, i := range t {
			switch i := i.(type) {
			case string:
				add(i)
			case map[string]any:
				if s, ok := i["name"].(string); ok {
					add(s)
				}
			}
		}
	case map[string]any:
		for _, n := range sortedKeys(t) {
			if s, ok := t[n].(string); ok {
				add(s)
			}
		}
	}
}

func (x *extractor) secrets(f definitions.Find, src Source, keys []string, v any) {
	field := fieldOf(f.At, keys)
	mask := func(field string, kind MaskedKind) {
		if x.take() {
			x.inv.Secrets = append(x.inv.Secrets, SecretField{src, Masked{field, kind}})
		}
	}
	switch t := v.(type) {
	case string:
		mask(field, valueKind(t))
	case map[string]any:
		x.maskTable(field, t, mask)
	default:
		x.wrong(f.At)
	}
}

// fieldOf writes a definition path with its "*" replaced by the names found.
func fieldOf(at, keys []string) string {
	out := slices.Clone(at)
	for i, p := range out {
		if p == definitions.Any && len(keys) > 0 {
			out[i], keys = name(keys[0]), keys[1:]
		}
	}
	return strings.Join(out, ".")
}

func (x *extractor) rules(f definitions.Find, src Source, v any) {
	list, ok := v.([]any)
	if !ok {
		x.wrong(f.At)
		return
	}
	for _, i := range list {
		if !x.take() {
			return
		}
		r := Rule{Tool: masked}
		if s, ok := i.(string); ok {
			r = parseRule(s, x.home)
		}
		r.Source, r.Effect = src, f.Effect
		x.inv.Rules = append(x.inv.Rules, r)
	}
}

// parseRule reads a rule such as Bash(git push:*), Read(~/.ssh/**),
// WebFetch(domain:example.com) or mcp__server__tool.
func parseRule(s, home string) Rule {
	tool, spec, scoped := strings.Cut(strings.TrimSpace(s), "(")
	if scoped {
		if !strings.HasSuffix(spec, ")") {
			return Rule{Tool: masked}
		}
		spec = strings.TrimSuffix(spec, ")")
	}
	if len(tool) > maxName || !toolRE.MatchString(tool) || looksSecret(tool) {
		return Rule{Tool: masked}
	}
	r := Rule{Tool: tool}
	if spec = strings.TrimSpace(spec); spec == "" || spec == "*" {
		r.Whole = true
		return r
	}
	r.Wildcard = strings.Contains(spec, "*")
	switch tool {
	case "Bash", "PowerShell":
		spec = strings.TrimSuffix(strings.TrimSuffix(spec, "*"), ":")
		r.Target = program(spec)
		r.Sub = subcommand(r.Target, spec)
	case "Read", "Edit", "Write", "MultiEdit", "NotebookEdit", "Glob", "Grep", "Cd":
		r.Target = maskPath(spec, home)
	case "WebFetch":
		r.Target = masked
		if d, ok := strings.CutPrefix(spec, "domain:"); ok {
			r.Target = domain(d)
		}
	default:
		r.Target = masked
	}
	return r
}

// hooks reads {event: [{matcher, hooks: [{type, command|url}]}]}, the shape
// Claude Code and Codex share. Other keys of the table are not events.
func (x *extractor) hooks(f definitions.Find, src Source, v any) {
	table, ok := v.(map[string]any)
	if !ok {
		x.wrong(f.At)
		return
	}
	for _, event := range sortedKeys(table) {
		groups, _ := table[event].([]any)
		for _, g := range groups {
			group, _ := g.(map[string]any)
			handlers, ok := group["hooks"].([]any)
			if !ok {
				x.wrong(append(slices.Clone(f.At), name(event)))
				continue
			}
			matcher, _ := group["matcher"].(string)
			if matcher != "" && (len(matcher) > maxName*2 || !matcherRE.MatchString(matcher) || looksSecret(matcher)) {
				matcher = masked
			}
			for _, h := range handlers {
				if !x.take() {
					return
				}
				x.inv.Hooks = append(x.inv.Hooks, hook(src, name(event), matcher, h))
			}
		}
	}
}

func hook(src Source, event, matcher string, v any) Hook {
	h := Hook{Source: src, Event: event, Matcher: matcher, Type: "other"}
	entry, _ := v.(map[string]any)
	if t, _ := entry["type"].(string); slices.Contains([]string{"command", "http", "prompt", "agent", "mcp_tool"}, t) {
		h.Type = t
	}
	if c, ok := entry["command"].(string); ok {
		h.Target = program(c)
	} else if u, ok := entry["url"].(string); ok {
		h.Target, _ = endpoint(u)
	}
	return h
}

func (x *extractor) setting(f definitions.Find, src Source, keys []string, v any) {
	s := Setting{Source: src, Name: f.Name}
	for _, k := range keys {
		if pathLike.MatchString(k) {
			k = maskPath(k, x.home)
		} else if domainRE.MatchString(k) {
			k = domain(k)
		} else {
			k = name(k)
		}
		s.Keys = append(s.Keys, k)
	}
	_, isTable := v.(map[string]any)
	switch f.Type {
	case definitions.TypeBool:
		b, ok := v.(bool)
		if !ok {
			if !isTable { // the table form has its own entry
				x.wrong(f.At)
			}
			return
		}
		s.Value = strconv.FormatBool(b)
	case definitions.TypeEnum:
		if isTable && f.At[len(f.At)-1] == definitions.Any {
			return // the next level has its own entry
		}
		s.Value = "other"
		if text, ok := v.(string); ok && slices.Contains(f.Values, text) {
			s.Value = text
		}
	case definitions.TypePresent:
		s.Value = "set"
	default:
		keep := name
		switch f.Type {
		case definitions.TypePaths:
			keep = func(p string) string { return maskPath(p, x.home) }
		case definitions.TypeDomains:
			keep = domain
		}
		list, ok := v.([]any)
		if one, isText := v.(string); isText {
			list, ok = []any{one}, true
		}
		if !ok {
			x.wrong(f.At)
			return
		}
		for _, i := range list {
			if !x.take() {
				break
			}
			text, _ := i.(string)
			s.List = append(s.List, keep(text))
		}
	}
	if x.take() {
		x.inv.Settings = append(x.inv.Settings, s)
	}
}
