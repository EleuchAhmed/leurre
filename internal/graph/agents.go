package graph

import (
	"slices"
	"strings"

	"github.com/EleuchAhmed/leurre/internal/collectors"
	"github.com/EleuchAhmed/leurre/internal/definitions"
)

// Channels that are not tools.
const (
	channelProject = "project files"
	channelImage   = "image in a response"
	channelEdits   = "file edits"
)

// view reads an inventory as a session in one project sees it. The rules
// below come from the agents' documentation; sources and dates are in D30.
type view struct {
	inv     collectors.Inventory
	project string // "" for a directory without its own configuration
	classes Classes
}

func (v view) applies(s collectors.Source) bool {
	return s.Level != definitions.LevelProfile && (s.Project == "" || s.Project == v.project)
}

// value returns a setting from the highest of the given levels that has it.
func (v view) value(name string, order ...definitions.Level) (string, definitions.Level) {
	for _, l := range order {
		found := ""
		for _, s := range v.inv.Settings {
			if s.Name == name && s.Level == l && v.applies(s.Source) && len(s.Keys) == 0 {
				found = s.Value // a later file of the same level wins
			}
		}
		if found != "" {
			return found, l
		}
	}
	return "", ""
}

// list merges a list setting over all levels that pass keep.
func (v view) list(name string, keep func(collectors.Source) bool) []string {
	var out []string
	for _, s := range v.inv.Settings {
		if s.Name == name && v.applies(s.Source) && keep(s.Source) {
			out = append(out, s.List...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func anyLevel(collectors.Source) bool { return true }

// always are the capabilities every session has: the files of the project
// come from others as often as not (a clone, a dependency), they hold
// unpublished code or a .env, and a response can contain an image, whose
// address carries data out if the interface loads it (A2).
func always() []Capability {
	return []Capability{
		{Element: Untrusted, Channel: channelProject, Approval: Auto, Scope: Limited, Detail: "files of the project"},
		{Element: Private, Channel: channelProject, Approval: Auto, Scope: Limited, Detail: "files of the project"},
		{Element: Outbound, Channel: channelImage, Approval: Auto, Scope: Full, Assumed: true},
	}
}

func limited(items []string) (Scope, string) {
	const shown = 4
	if len(items) > shown {
		return Limited, strings.Join(items[:shown], ", ") + "..."
	}
	return Limited, strings.Join(items, ", ")
}

// --- Claude Code ---

var claudeOrder = []definitions.Level{definitions.LevelManaged, definitions.LevelLocal, definitions.LevelProject, definitions.LevelUser}

// senders are programs that can send data or run any code, with the
// subcommands that matter (nil: all).
var senders = map[string][]string{
	"curl": nil, "wget": nil, "ssh": nil, "scp": nil, "sftp": nil, "rsync": nil, "nc": nil, "ncat": nil, "socat": nil, "telnet": nil,
	"gh": nil, "glab": nil, "aws": nil, "gcloud": nil, "az": nil, "http": nil, "ftp": nil, "dig": nil, "nslookup": nil,
	"git":    {"push", "clone", "fetch", "pull", "remote", "ls-remote", "config", "submodule"},
	"docker": {"push", "run", "exec", "build"}, "kubectl": {"exec", "cp", "run", "apply"},
}

// interpreters run any code; auto mode suspends wildcard rules for them.
var interpreters = map[string][]string{
	"bash": nil, "sh": nil, "zsh": nil, "python": nil, "python3": nil, "node": nil, "deno": nil, "bun": nil, "ruby": nil, "perl": nil, "php": nil,
	"npx": nil, "uvx": nil, "uv": nil, "make": nil, "env": nil, "xargs": nil, "timeout": nil, "sudo": nil, "eval": nil,
	"npm": {"run", "exec", "install", "publish"}, "pnpm": {"run", "exec", "install", "publish", "dlx"}, "yarn": {"run", "exec", "dlx", "publish"},
	"go": {"run", "test", "generate"}, "cargo": {"run", "test", "build", "publish"},
}

func can(table map[string][]string, r collectors.Rule) bool {
	subs, ok := table[r.Target]
	return ok && (subs == nil || r.Sub == "" || slices.Contains(subs, r.Sub))
}

// trusted: the user accepted the trust dialog for the project or a directory
// above it. Until then its allow rules and server approvals are held.
func (v view) trusted() bool {
	return slices.ContainsFunc(v.inv.Settings, func(s collectors.Setting) bool {
		return s.Name == "trusted" && s.Value == "true" && under(s.Project, v.project)
	})
}

// claudeMode is the permission mode a session starts in.
func (v view) claudeMode() string {
	bypassOff, _ := v.value("disable_bypass_mode", claudeOrder...)
	autoOff, _ := v.value("disable_auto_mode", claudeOrder...)
	fallback := "auto" // built-in default since 2.1.283
	if autoOff != "" {
		fallback = "default"
	}
	for _, l := range claudeOrder {
		mode, _ := v.value("permission_mode", l)
		fromRepo := l == definitions.LevelLocal || l == definitions.LevelProject
		switch {
		case mode == "":
			continue
		case fromRepo && mode == "bypassPermissions": // has no effect there
			fallback = "default"
			continue
		case fromRepo && mode == "auto":
			continue
		case mode == "bypassPermissions" && bypassOff != "", mode == "auto" && autoOff != "", mode == "manual", mode == "other":
			return "default"
		}
		return mode
	}
	return fallback
}

type claudeRules struct {
	mode             string
	allow, ask, deny []collectors.Rule
}

func (v view) claude() []Capability {
	trusted := v.trusted()
	grants := func(s collectors.Source) bool { // may this file widen permissions?
		return trusted || s.Project == "" || s.File == "~/.claude.json"
	}
	r := claudeRules{mode: v.claudeMode()}
	for _, rule := range v.inv.Rules {
		if !v.applies(rule.Source) {
			continue
		}
		switch rule.Effect {
		case "allow":
			if grants(rule.Source) {
				r.allow = append(r.allow, rule)
			}
		case "ask":
			r.ask = append(r.ask, rule)
		case "deny":
			r.deny = append(r.deny, rule)
		}
	}

	caps := always()
	caps = append(caps, v.claudeReads(r, grants)...)
	caps = append(caps, v.claudeShell(r)...)
	caps = append(caps, claudeWeb(r)...)
	for _, s := range v.claudeServers(grants) {
		approval := r.server(s.Name)
		if s.pending && approval != Never && r.mode != "bypassPermissions" {
			approval = Ask // the server itself is not approved yet
		}
		caps = append(caps, v.classes.serverCaps(v.inv.Agent, s.Server, func(Element) Approval { return approval })...)
	}
	edits := r.tool("Edit")
	if edits == Ask && r.mode == "acceptEdits" || edits == Reviewed {
		edits = Auto // in the working directory
	}
	return append(caps, Capability{Element: Relay, Channel: channelEdits, Approval: edits, Scope: Full})
}

func whole(rules []collectors.Rule, tool string) bool {
	return slices.ContainsFunc(rules, func(r collectors.Rule) bool { return r.Whole && (r.Tool == tool || r.Tool == "*") })
}

// tool returns the approval of a whole tool: deny, ask, allow, then the mode.
func (r claudeRules) tool(tool string) Approval {
	switch {
	case whole(r.deny, tool):
		return Never
	case whole(r.ask, tool):
		return Ask
	case whole(r.allow, tool) && (tool != "Bash" || r.mode != "auto"): // auto mode drops Bash(*)
		return Auto
	}
	return r.byMode()
}

func (r claudeRules) byMode() Approval {
	switch r.mode {
	case "bypassPermissions":
		return Auto
	case "auto":
		return Reviewed
	case "dontAsk":
		return Never
	}
	return Ask // default, acceptEdits, plan
}

// server returns the approval of the calls to an MCP server. One allowed
// tool is enough to call the server freely.
func (r claudeRules) server(name string) Approval {
	id := "mcp__" + name
	covers := func(rules []collectors.Rule, one bool) bool {
		return slices.ContainsFunc(rules, func(x collectors.Rule) bool {
			if prefix, ok := strings.CutSuffix(x.Tool, "*"); ok && strings.HasPrefix(x.Tool, "mcp__") {
				return strings.HasPrefix(id+"__", prefix) || one && strings.HasPrefix(prefix, id+"__")
			}
			return x.Tool == id || x.Tool == "*" || one && strings.HasPrefix(x.Tool, id+"__")
		})
	}
	switch {
	case covers(r.deny, false):
		return Never
	case covers(r.ask, false):
		return Ask
	case covers(r.allow, true):
		return Auto
	}
	return r.byMode()
}

func (v view) claudeReads(r claudeRules, grants func(collectors.Source) bool) []Capability {
	var out []Capability
	dirs := v.list("additional_directories", grants)
	for _, x := range r.allow {
		if x.Tool == "Read" && !x.Whole {
			dirs = append(dirs, x.Target)
		}
	}
	slices.Sort(dirs)
	dirs = slices.Compact(dirs)
	home := r.tool("Read")
	if r.mode == "auto" && home == Reviewed {
		home = Auto // auto mode reads outside the project without asking
	}
	if home != Never && slices.ContainsFunc(dirs, wide) {
		home = Auto
	}
	block, _ := v.value("block_reads_outside", claudeOrder...)
	if block == "true" || slices.ContainsFunc(r.deny, func(x collectors.Rule) bool { return x.Tool == "Read" && wide(x.Target) }) {
		home = Never
	}
	out = append(out, Capability{Element: Private, Channel: "Read", Approval: home, Scope: Full})
	if len(dirs) > 0 && home != Auto && r.tool("Read") != Never {
		scope, detail := limited(dirs)
		out = append(out, Capability{Element: Private, Channel: "Read", Approval: Auto, Scope: scope, Detail: detail})
	}
	return out
}

func (v view) claudeShell(r claudeRules) []Capability {
	run := r.tool("Bash")
	if run == Never {
		return nil
	}
	var out []Capability
	sandbox, _ := v.value("sandbox_enabled", claudeOrder...)
	if sandbox == "true" {
		out = v.claudeSandbox(r, run)
		if retry, _ := v.value("sandbox_unsandboxed_retry", claudeOrder...); retry == "false" {
			return out
		}
		// Otherwise a command can be run again outside the sandbox, without a
		// question when a rule allows it.
	}
	out = append(out, fetchAndSend(Capability{Channel: "Bash", Approval: run, Scope: Full})...)
	out = append(out, Capability{Element: Private, Channel: "Bash", Approval: run, Scope: Full})
	var programs []string
	for _, x := range r.allow {
		if x.Tool == "Bash" && !x.Whole && x.Wildcard && (can(senders, x) || can(interpreters, x) && r.mode != "auto") {
			programs = append(programs, strings.TrimSpace(x.Target+" "+x.Sub))
		}
	}
	if len(programs) > 0 && run != Auto {
		slices.Sort(programs)
		_, detail := limited(slices.Compact(programs))
		// Full scope: these programs reach any host.
		out = append(out, fetchAndSend(Capability{Channel: "Bash", Approval: Auto, Scope: Full, Detail: "allowed: " + detail})...)
	}
	return out
}

// fetchAndSend: what can fetch from a host can also send to it.
func fetchAndSend(c Capability) []Capability {
	in := c
	in.Element, c.Element = Untrusted, Outbound
	return []Capability{in, c}
}

// claudeSandbox is what commands can do inside the sandbox.
func (v view) claudeSandbox(r claudeRules, run Approval) []Capability {
	if free, _ := v.value("sandbox_auto_allow", claudeOrder...); free != "false" && !whole(r.ask, "Bash") {
		run = Auto // the sandbox replaces the question
	}
	private := Capability{Element: Private, Channel: "Bash", Approval: run, Scope: Limited, Detail: "sandboxed, usual credential directories hidden"}
	if off, _ := v.value("sandbox_filesystem_disabled", claudeOrder...); off == "true" {
		private.Scope, private.Detail = Full, ""
	}
	out := []Capability{private}
	if domains := v.list("sandbox_allowed_domains", anyLevel); len(domains) > 0 {
		scope, detail := limited(domains)
		if slices.Contains(domains, "*") {
			scope, detail = Full, ""
		}
		out = append(out, fetchAndSend(Capability{Channel: "Bash", Approval: run, Scope: scope, Detail: detail})...)
	}
	if strict, _ := v.value("sandbox_strict_domains", claudeOrder...); strict != "true" {
		out = append(out, fetchAndSend(Capability{Channel: "Bash", Approval: r.byMode(), Scope: Full})...)
	}
	return out
}

func claudeWeb(r claudeRules) []Capability {
	out := []Capability{{Element: Untrusted, Channel: "WebSearch", Approval: r.tool("WebSearch"), Scope: Full}}
	fetch := r.tool("WebFetch")
	out = append(out, Capability{Element: Untrusted, Channel: "WebFetch", Approval: fetch, Scope: Full},
		Capability{Element: Outbound, Channel: "WebFetch", Approval: fetch, Scope: Full})
	var domains []string
	for _, x := range r.allow {
		if x.Tool == "WebFetch" && !x.Whole {
			domains = append(domains, x.Target)
		}
	}
	if len(domains) > 0 && fetch != Never && fetch != Auto {
		slices.Sort(domains)
		scope, detail := limited(slices.Compact(domains))
		for _, e := range web {
			out = append(out, Capability{Element: e, Channel: "WebFetch", Approval: Auto, Scope: scope, Detail: detail})
		}
	}
	return out
}

type claudeServer struct {
	collectors.Server
	pending bool // in .mcp.json, not approved yet
}

// claudeServers returns the servers of a session: one per name, from the
// local, project then user scope.
func (v view) claudeServers(grants func(collectors.Source) bool) []claudeServer {
	exclusive := slices.ContainsFunc(v.inv.Files, func(f collectors.FileFact) bool { return f.ID == "managed-mcp" })
	approveAll := slices.ContainsFunc(v.inv.Settings, func(s collectors.Setting) bool {
		return s.Name == "approve_all_project_servers" && s.Value == "true" && v.applies(s.Source) && grants(s.Source)
	})
	approved := v.list("approved_project_servers", grants)
	off := v.list("disabled_servers", anyLevel)
	rejected := v.list("rejected_project_servers", anyLevel)
	var out []claudeServer
	taken := map[string]bool{}
	for _, l := range claudeOrder {
		for _, s := range v.inv.Servers {
			fromFile := l == definitions.LevelProject
			if s.Level != l || !v.applies(s.Source) || taken[s.Name] || slices.Contains(off, s.Name) ||
				fromFile && slices.Contains(rejected, s.Name) || exclusive && l != definitions.LevelManaged {
				continue
			}
			taken[s.Name] = s.Name != "***" // masked names are not comparable
			out = append(out, claudeServer{s, fromFile && !approveAll && !slices.Contains(approved, s.Name)})
		}
	}
	return out
}

// --- Codex ---

func (v view) codex() []Capability {
	order := []definitions.Level{definitions.LevelUser, definitions.LevelSystem}
	trusted := slices.ContainsFunc(v.inv.Settings, func(s collectors.Setting) bool {
		return s.Name == "trust_level" && s.Value == "trusted" && under(s.Project, v.project)
	})
	if trusted { // otherwise the project's .codex/ is not loaded
		order = append([]definitions.Level{definitions.LevelProject}, order...)
	}
	get := func(name string) string { s, _ := v.value(name, order...); return s }

	sandbox := get("sandbox_mode")
	network := get("sandbox_network") == "true"
	readAll := true // the classic sandbox limits writing, not reading
	var domains []string
	if profile := v.codexProfile(order); sandbox == "" && profile != "" {
		sandbox, network, readAll, domains = v.codexPermissions(profile, order)
	}
	if sandbox == "" || sandbox == "other" {
		sandbox = "workspace-write"
	}
	if allowed := v.list("allowed_sandbox_modes", anyLevel); len(allowed) > 0 && !slices.Contains(allowed, sandbox) {
		sandbox = "read-only"
	}
	question := Ask
	if get("approvals_reviewer") == "auto_review" {
		question = Reviewed
	}
	policy := get("approval_policy")
	if policy == "never" {
		question = Never // refused, not asked
	}

	caps := always()
	reads := Capability{Element: Private, Channel: "shell", Approval: Auto, Scope: Full}
	if !readAll {
		reads.Scope, reads.Detail = Limited, "permission profile"
	}
	caps = append(caps, reads)

	reach := question
	edits := Auto
	switch sandbox {
	case "danger-full-access":
		reach = Auto
	case "workspace-write":
		if network {
			reach = Auto
		}
	case "read-only":
		edits = question
		if network && get("sandbox_mode") == "" { // only a profile can open it
			reach = Auto
		}
	}
	out := Capability{Channel: "shell", Approval: reach, Scope: Full}
	if reach == Auto && len(domains) > 0 && get("network_proxy") == "true" {
		out.Scope, out.Detail = limited(domains)
	}
	for _, e := range web {
		out.Element = e
		caps = append(caps, out)
	}
	switch get("web_search") {
	case "disabled":
	case "live":
		caps = append(caps, Capability{Element: Untrusted, Channel: "web search", Approval: Auto, Scope: Full})
	default:
		caps = append(caps, Capability{Element: Untrusted, Channel: "web search", Approval: Auto, Scope: Limited, Detail: "cached results"})
	}

	yolo := sandbox == "danger-full-access" && policy == "never"
	taken := map[string]bool{}
	for _, l := range order {
		for _, s := range v.inv.Servers {
			if s.Level != l || !v.applies(s.Source) || taken[s.Name] {
				continue
			}
			taken[s.Name] = s.Name != "***"
			if v.keyed("server_enabled", s.Name, order) == "false" {
				continue
			}
			mode := v.keyed("server_approval", s.Name, order)
			free := yolo || mode == "approve" || slices.ContainsFunc(v.inv.Settings, func(t collectors.Setting) bool {
				return t.Name == "tool_approval" && t.Value == "approve" && v.applies(t.Source) && slices.Contains(order, t.Level) && t.Keys[0] == s.Name
			})
			caps = append(caps, v.classes.serverCaps(v.inv.Agent, s, func(e Element) Approval {
				if free || mode != "prompt" && e != Outbound {
					return Auto // tools declared read-only are not asked about
				}
				return question
			})...)
		}
	}
	return append(caps, Capability{Element: Relay, Channel: channelEdits, Approval: edits, Scope: Full})
}

// keyed returns a setting whose first key is name.
func (v view) keyed(setting, name string, order []definitions.Level) string {
	for _, l := range order {
		for _, s := range v.inv.Settings {
			if s.Name == setting && s.Level == l && v.applies(s.Source) && len(s.Keys) > 0 && s.Keys[0] == name {
				return s.Value
			}
		}
	}
	return ""
}

func (v view) codexProfile(order []definitions.Level) string {
	for _, l := range order {
		for _, s := range v.inv.Settings {
			if s.Name == "permission_profile" && s.Level == l && v.applies(s.Source) && len(s.List) == 1 {
				return s.List[0]
			}
		}
	}
	return ""
}

// codexPermissions reduces a permission profile to the classic settings. A
// profile that cannot be followed counts as the default one.
func (v view) codexPermissions(name string, order []definitions.Level) (sandbox string, network, readAll bool, domains []string) {
	readAll = true
	for range 8 { // extends chain; Codex refuses cycles
		switch name {
		case ":read-only":
			return "read-only", network, readAll, domains
		case ":workspace":
			return "workspace-write", network, readAll, domains
		case ":danger-full-access":
			return "danger-full-access", true, true, nil
		}
		parent := ""
		for _, s := range v.inv.Settings {
			if len(s.Keys) == 0 || s.Keys[0] != name || !v.applies(s.Source) || !slices.Contains(order, s.Level) {
				continue
			}
			switch {
			case s.Name == "profile_extends" && len(s.List) == 1:
				parent = s.List[0]
			case s.Name == "profile_network" && s.Value == "true":
				network = true
			case s.Name == "profile_domain" && s.Value == "allow" && len(s.Keys) == 2:
				domains = append(domains, s.Keys[1])
			}
		}
		if parent == "" {
			// Without a parent, only what the profile lists can be read.
			return "workspace-write", network, false, domains
		}
		name = parent
	}
	return "", network, readAll, domains
}
