// Package drift tells what changed in the agents of this machine between two
// looks: MCP servers, plugins, connectors, hooks, permissions, versions,
// memory files, and the leak paths that follow (Block 6, A7, D34). It
// compares facts; it never keeps the content of a file.
package drift

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/EleuchAhmed/leurre/internal/collectors"
	"github.com/EleuchAhmed/leurre/internal/definitions"
	"github.com/EleuchAhmed/leurre/internal/graph"
	"github.com/EleuchAhmed/leurre/internal/store"
)

// maxFacts bounds what is kept per agent. The user's own files come first.
const maxFacts = 50_000

// Agent is what one look found of an agent.
type Agent struct {
	Inventory collectors.Inventory
	Version   string // "" when unknown
}

// fact is one thing that can appear, change or disappear.
type fact struct {
	Type string `json:"t"`
	File string `json:"f"`
	Name string `json:"n"`
	Sum  string `json:"s,omitempty"` // changes when the thing changes
}

// Types of facts.
const (
	typeServer     = "server"
	typeExtension  = "extension"
	typeHook       = "hook"
	typePermission = "permission"
	typeUserMemory = "user_memory"
	typeMemory     = "memory"
)

type agentState struct {
	Version string          `json:"version"`
	Facts   map[string]fact `json:"facts"`
}

// Snapshot is what the next look is compared with.
type Snapshot struct {
	// Rules identifies the definitions used: with others, a difference may
	// come from Leurre and not from the machine.
	Rules  string                    `json:"rules"`
	Agents map[string]agentState     `json:"agents"` // detected agents only
	Paths  map[string]graph.Severity `json:"paths"`

	unread  map[string][]string   // agent -> files that exist but could not be used
	details map[string]graph.Path // for the texts
	// Truncated: too many facts, some are not compared.
	Truncated bool `json:"-"`
}

func digest(v any) string {
	b, _ := json.Marshal(v) // plain structs of strings always encode
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

// Take reduces a look to a Snapshot. paths must be built without
// observations: they are about what is possible.
func Take(rules string, agents []Agent, paths []graph.Path) Snapshot {
	s := Snapshot{Rules: rules, Agents: map[string]agentState{}, Paths: map[string]graph.Severity{}, unread: map[string][]string{}, details: map[string]graph.Path{}}
	for _, a := range agents {
		if !a.Inventory.Detected {
			continue
		}
		st := agentState{Version: a.Version, Facts: map[string]fact{}}
		add := func(f fact, project string) {
			if len(st.Facts) >= maxFacts {
				s.Truncated = true
				return
			}
			st.Facts[digest([]string{f.Type, f.File, project, f.Name})] = f
		}
		inv := a.Inventory
		// What reaches every project before what a project says.
		for _, f := range inv.Files {
			switch {
			case f.Holds == "memory" && (f.Level == definitions.LevelUser || f.Level == definitions.LevelManaged):
				add(fact{typeUserMemory, f.File, "", f.Sum}, f.Project)
			case f.Holds == "memory":
				add(fact{typeMemory, f.File, "", f.Sum}, f.Project)
			case f.Holds == "rules":
				add(fact{typePermission, f.File, "", f.Sum}, f.Project)
			case f.Holds == "" && !f.Read:
				s.unread[inv.Agent] = append(s.unread[inv.Agent], f.File)
			}
		}
		for _, x := range inv.Servers {
			add(fact{typeServer, x.File, x.Name, digest(x)}, x.Project)
		}
		for _, x := range inv.Hooks {
			if strings.TrimSuffix(x.Target, ".exe") == "leurre" {
				continue // the guard's (D33)
			}
			name := x.Event + " → " + cmp.Or(x.Target, x.Type)
			if x.Matcher != "" {
				name = x.Event + "(" + x.Matcher + ") → " + cmp.Or(x.Target, x.Type)
			}
			add(fact{typeHook, x.File, name, ""}, x.Project)
		}
		for _, x := range inv.Settings {
			switch x.Name {
			case "enabled_plugins":
				if x.Value == "true" {
					add(fact{typeExtension, x.File, "plugin " + strings.Join(x.Keys, " "), ""}, x.Project)
				}
			case "connectors_seen":
				for _, n := range x.List {
					add(fact{typeExtension, x.File, "connector " + n, ""}, x.Project)
				}
			default:
				name := strings.Join(append([]string{x.Name}, x.Keys...), " ")
				add(fact{typePermission, x.File, name, digest([]any{x.Value, x.List})}, x.Project)
			}
		}
		for _, x := range inv.Rules {
			add(fact{typePermission, x.File, ruleName(x), ""}, x.Project)
		}
		s.Agents[inv.Agent] = st
	}
	for _, p := range paths {
		if old, ok := s.Paths[p.ID]; !ok || rank[p.Severity] > rank[old] {
			s.Paths[p.ID] = p.Severity
			s.details[p.ID] = p
		}
	}
	return s
}

func ruleName(r collectors.Rule) string {
	inside := strings.TrimSpace(r.Target + " " + r.Sub)
	if r.Wildcard {
		inside += " *"
	}
	if r.Whole || inside == "" {
		return r.Effect + " " + r.Tool
	}
	return r.Effect + " " + r.Tool + "(" + inside + ")"
}

var rank = map[graph.Severity]int{graph.Low: 1, graph.Medium: 2, graph.High: 3, graph.Critical: 4}

// Change is one line for the user: things of one type in one file that
// changed the same way.
type Change struct {
	Kind store.Kind
	store.Details
}

// kinds are the events of each type: added, changed, removed.
var kinds = map[string][3]store.Kind{
	typeServer:     {store.KindServerAdded, store.KindServerChanged, store.KindServerRemoved},
	typeExtension:  {store.KindExtensionAdded, store.KindExtensionAdded, store.KindExtensionRemoved},
	typeHook:       {store.KindHooksChanged, store.KindHooksChanged, store.KindHooksChanged},
	typePermission: {store.KindPermissionsChanged, store.KindPermissionsChanged, store.KindPermissionsChanged},
	typeUserMemory: {store.KindUserMemoryChanged, store.KindUserMemoryChanged, store.KindUserMemoryChanged},
	typeMemory:     {store.KindMemoryChanged, store.KindMemoryChanged, store.KindMemoryChanged},
}

var changes = [3]string{"added", "changed", "removed"}

// Compare lists what changed from old to now, in a fixed order. It also
// completes now: what an unreadable file said before is kept, so that a file
// being written, or broken on purpose, does not make everything in it look
// new once it can be read again.
func Compare(old Snapshot, now *Snapshot) []Change {
	groups := map[string]*Change{}
	note := func(how int, agent string, f fact) {
		key := strings.Join([]string{string(kinds[f.Type][how]), agent, f.File, changes[how]}, "\x00")
		c, ok := groups[key]
		if !ok {
			c = &Change{Kind: kinds[f.Type][how], Details: store.Details{Agent: agent, File: f.File, Change: changes[how]}}
			groups[key] = c
		}
		c.Count++
		if f.Name != "" {
			c.Names = append(c.Names, f.Name)
		}
	}
	var out []Change
	unreadable := false
	for _, id := range slices.Sorted(maps.Keys(now.Agents)) {
		a := now.Agents[id]
		before, known := old.Agents[id]
		if !known {
			out = append(out, Change{store.KindAgentAdded, store.Details{Agent: id, Change: a.Version}})
			continue
		}
		switch {
		case a.Version == "":
			a.Version = before.Version
			now.Agents[id] = a
		case before.Version != "" && a.Version != before.Version:
			out = append(out, Change{store.KindAgentVersion, store.Details{Agent: id, Change: before.Version + " → " + a.Version}})
		}
		for key, f := range before.Facts {
			if _, ok := a.Facts[key]; ok {
				continue
			}
			if slices.Contains(now.unread[id], f.File) {
				a.Facts[key] = f
				unreadable = true
				continue
			}
			note(2, id, f)
		}
		for key, f := range a.Facts {
			b, ok := before.Facts[key]
			switch {
			case !ok:
				note(0, id, f)
			case b.Sum != f.Sum:
				note(1, id, f)
			}
		}
	}
	for _, key := range slices.Sorted(maps.Keys(groups)) {
		c := *groups[key]
		slices.Sort(c.Names)
		out = append(out, c)
	}
	for _, id := range slices.Sorted(maps.Keys(now.details)) {
		p := now.details[id]
		if before, ok := old.Paths[id]; ok && rank[p.Severity] <= rank[before] {
			continue
		}
		kind := store.KindPathAdded
		if p.Severity == graph.High {
			kind = store.KindPathHigh
		}
		c := Change{kind, store.Details{Agent: p.Steps[0].Agent, Change: string(p.Severity), Count: 1}}
		for _, s := range p.Steps {
			c.Names = append(c.Names, s.Agent+": "+string(s.Element)+" by "+s.Channel)
		}
		out = append(out, c)
	}
	if unreadable {
		for id, sev := range old.Paths {
			if rank[sev] > rank[now.Paths[id]] {
				now.Paths[id] = sev
			}
		}
	}
	return out
}
