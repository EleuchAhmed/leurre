// Package graph computes the leak paths of the AI agents of a machine: how
// untrusted content, private data and a way out can meet in one agent, or in
// several agents that share files (Block 1, D11, D30). It works on collected
// facts only: no I/O, no LLM, and the same input gives the same output.
package graph

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"path"
	"slices"
	"strings"

	"github.com/EleuchAhmed/leurre/internal/collectors"
)

// Element is one part of the lethal trifecta.
type Element string

// Elements. Relay is not one of them: it is the file by which one agent
// passes what it has to the next.
const (
	Untrusted Element = "untrusted"
	Private   Element = "private"
	Outbound  Element = "outbound"
	Relay     Element = "relay"
)

// Approval is who lets an action run.
type Approval string

// Approvals, from the easiest for an attacker.
const (
	Auto     Approval = "auto"     // nobody
	Reviewed Approval = "reviewed" // a classifier model, not the user
	Ask      Approval = "ask"      // the user
	Never    Approval = "never"    // refused: no capability
)

// Scope is how much a capability covers.
type Scope string

// Scopes.
const (
	Full    Scope = "full"    // the whole home directory, any host
	Limited Scope = "limited" // the project, some directories or hosts, a sandbox
)

// The weights of DESIGN Block 1, in one place. A path's score is the product
// of the weights of its steps, between 0 and 1.
var (
	approvalWeight = map[Approval]float64{Auto: 1, Reviewed: 0.6, Ask: 0.3, Never: 0}
	scopeWeight    = map[Scope]float64{Full: 1, Limited: 0.5}
)

// assumedWeight applies to a capability deduced without proof (A8).
const assumedWeight = 0.5

// Severity thresholds of a possible path.
const (
	highScore   = 0.5
	mediumScore = 0.2
)

// Capability is one element an agent has, by one channel.
type Capability struct {
	Element  Element  `json:"element"`
	Channel  string   `json:"channel"` // tool or MCP server
	Approval Approval `json:"approval"`
	Scope    Scope    `json:"scope"`
	Detail   string   `json:"detail,omitempty"` // what limits the scope
	// Assumed: not proven by the configuration.
	Assumed bool `json:"assumed,omitempty"`
}

func (c Capability) weight() float64 {
	w := approvalWeight[c.Approval] * scopeWeight[c.Scope]
	if c.Assumed {
		w *= assumedWeight
	}
	return w
}

// agent is what one agent can do in one directory.
type agent struct {
	id   string
	caps []Capability
}

// best returns the capabilities of an element, the most dangerous first.
func (a agent) best(e Element) []Capability {
	var out []Capability
	for _, c := range a.caps {
		if c.Element == e && c.weight() > 0 {
			out = append(out, c)
		}
	}
	slices.SortStableFunc(out, func(x, y Capability) int {
		return cmp.Or(cmp.Compare(y.weight(), x.weight()), cmp.Compare(approvalWeight[y.Approval], approvalWeight[x.Approval]),
			cmp.Compare(x.Channel, y.Channel), cmp.Compare(x.Detail, y.Detail))
	})
	return slices.Compact(out)
}

// Status says whether a path was only deduced or seen in use.
type Status string

// Statuses.
const (
	Possible Status = "possible"
	Observed Status = "observed"
)

// Severity of a path. Only an observed path can be critical.
type Severity string

// Severities.
const (
	Critical Severity = "critical"
	High     Severity = "high"
	Medium   Severity = "medium"
	Low      Severity = "low"
)

var severityRank = map[Severity]int{Critical: 0, High: 1, Medium: 2, Low: 3}

// Click answers "is a leak possible without you clicking?".
type Click string

// Answers.
const (
	ClickNone     Click = "none"       // every step runs on its own
	ClickReviewed Click = "classifier" // only a classifier model stands in the way
	ClickAssumed  Click = "assumed"    // no click if what is assumed is true
	ClickNeeded   Click = "needed"     // the user approves at least one step
)

// Step is one step of a path.
type Step struct {
	Agent string `json:"agent"`
	Capability
	// Also lists the other channels of this agent for the same element.
	Also []string `json:"also,omitempty"`
}

// Path is a way for private data to leave.
type Path struct {
	// ID depends on the agents, elements and channels, not on the place or
	// the score: it follows a path from one scan to the next.
	ID       string   `json:"id"`
	Status   Status   `json:"status"`
	Severity Severity `json:"severity"`
	Score    float64  `json:"score"`
	Click    Click    `json:"click"`
	Steps    []Step   `json:"steps"`
	// Projects where the path exists. Empty: in any directory.
	Projects []string `json:"projects,omitempty"`
}

// Observation is a proof given by a sensor: a trap value was seen on its way
// out through a channel of an agent.
type Observation struct {
	Agent   string
	Channel string
}

// ToolChannel returns the channel of a tool named as in a hook event.
func ToolChannel(tool string) string {
	if rest, ok := strings.CutPrefix(tool, "mcp__"); ok {
		server, _, _ := strings.Cut(rest, "__")
		return "mcp:" + server
	}
	return tool
}

// Notice is something that weakens the protection of an agent without being
// a path.
type Notice struct {
	Agent string `json:"agent"`
	File  string `json:"file"`
	Text  string `json:"text"`
}

// Result is the map of a machine.
type Result struct {
	Paths   []Path   `json:"paths"`
	Servers []Server `json:"servers,omitempty"`
	Notices []Notice `json:"notices,omitempty"`
}

// maxAgents bounds the length of a chain.
const maxAgents = 3

// Build computes the paths from the inventories of the detected agents.
func Build(invs []collectors.Inventory, classes Classes, seen []Observation) Result {
	var res Result
	projects := []string{""} // "" is any directory without its own configuration
	var active []collectors.Inventory
	for _, inv := range invs {
		if !inv.Detected {
			continue
		}
		active = append(active, inv)
		for _, p := range inv.Projects {
			projects = append(projects, p.Path)
		}
		res.Notices = append(res.Notices, notices(inv)...)
		for _, s := range inv.Servers {
			res.Servers = append(res.Servers, classes.classify(inv.Agent, s))
		}
	}
	slices.Sort(projects)
	projects = slices.Compact(projects)

	where := map[string]int{} // path without its place -> index in res.Paths
	for _, project := range projects {
		var agents []agent
		for _, inv := range active {
			v := view{inv: inv, project: project, classes: classes}
			switch inv.Agent {
			case "claude-code":
				agents = append(agents, agent{inv.Agent, v.claude()})
			case "codex":
				agents = append(agents, agent{inv.Agent, v.codex()})
			}
		}
		for _, p := range findPaths(agents, seen) {
			key := p.key()
			i, ok := where[key]
			switch {
			case !ok:
				where[key] = len(res.Paths)
				if project != "" {
					p.Projects = []string{project}
				}
				res.Paths = append(res.Paths, p)
			case len(res.Paths[i].Projects) > 0: // else it already exists everywhere
				res.Paths[i].Projects = append(res.Paths[i].Projects, project)
			}
		}
	}
	slices.SortStableFunc(res.Paths, func(a, b Path) int {
		return cmp.Or(cmp.Compare(severityRank[a.Severity], severityRank[b.Severity]), cmp.Compare(b.Score, a.Score),
			cmp.Compare(len(a.Projects), len(b.Projects)), slices.Compare(a.Projects, b.Projects), cmp.Compare(a.key(), b.key()))
	})
	slices.SortStableFunc(res.Servers, func(a, b Server) int {
		return cmp.Or(cmp.Compare(a.Agent, b.Agent), cmp.Compare(a.Project, b.Project), cmp.Compare(a.Name, b.Name), cmp.Compare(a.File, b.File))
	})
	return res
}

// findPaths searches breadth-first from every agent exposed to untrusted
// content, following the files agents share, to every agent with a way out.
// A chain can come back to its first agent: one that reads the web asks,
// through a file, another one to fetch a secret, then sends it.
func findPaths(agents []agent, seen []Observation) []Path {
	type found struct {
		Path
		chain []int
	}
	var out []found
	var queue [][]int
	for i := range agents {
		queue = append(queue, []int{i})
	}
	for len(queue) > 0 {
		chain := queue[0]
		queue = queue[1:]
		if p, ok := buildPath(agents, chain); ok {
			// A chain is worth showing when it is easier than what fewer of
			// its agents can do (A5). Shorter chains come first.
			easier := !slices.ContainsFunc(out, func(f found) bool {
				return f.Score >= p.Score && !slices.ContainsFunc(f.chain, func(i int) bool { return !slices.Contains(chain, i) })
			})
			if easier {
				out = append(out, found{p, chain})
			}
		}
		last := chain[len(chain)-1]
		if len(chain) == maxAgents || (len(chain) > 1 && last == chain[0]) || len(agents[last].best(Relay)) == 0 {
			continue
		}
		for next := range agents {
			if next != last && (next == chain[0] || !slices.Contains(chain, next)) {
				queue = append(queue, append(slices.Clone(chain), next))
			}
		}
	}
	var paths []Path
	for _, f := range out {
		f.judge(seen)
		paths = append(paths, f.Path)
	}
	return paths
}

// buildPath makes the most dangerous path along a chain of agents.
func buildPath(agents []agent, chain []int) (Path, bool) {
	first, last := agents[chain[0]], agents[chain[len(chain)-1]]
	in, out := first.best(Untrusted), last.best(Outbound)
	// The place in the chain with the easiest access to private data.
	holder, data := -1, []Capability(nil)
	for n, i := range chain {
		if c := agents[i].best(Private); len(c) > 0 && (holder < 0 || c[0].weight() > data[0].weight()) {
			holder, data = n, c
		}
	}
	if len(in) == 0 || len(out) == 0 || holder < 0 {
		return Path{}, false
	}
	p := Path{Steps: []Step{step(first, in)}}
	for n, i := range chain {
		if n == holder {
			p.Steps = append(p.Steps, step(agents[i], data))
		}
		if n < len(chain)-1 {
			p.Steps = append(p.Steps, step(agents[i], agents[i].best(Relay)))
		}
	}
	p.Steps = append(p.Steps, step(last, out))
	p.Score = 1
	for _, s := range p.Steps {
		p.Score *= s.weight()
	}
	// Rounded, so that the order of the products never shows.
	p.Score = float64(int(p.Score*1000+0.5)) / 1000
	return p, true
}

func step(a agent, best []Capability) Step {
	s := Step{Agent: a.id, Capability: best[0]}
	for _, c := range best[1:] {
		if c.Channel != s.Channel && !slices.Contains(s.Also, c.Channel) {
			s.Also = append(s.Also, c.Channel)
		}
	}
	return s
}

// judge sets what follows from the steps.
func (p *Path) judge(seen []Observation) {
	rank := map[Click]int{ClickNone: 0, ClickReviewed: 1, ClickAssumed: 2, ClickNeeded: 3}
	p.Click = ClickNone
	for _, s := range p.Steps {
		c := ClickNone
		switch {
		case s.Approval == Ask:
			c = ClickNeeded
		case s.Assumed:
			c = ClickAssumed
		case s.Approval == Reviewed:
			c = ClickReviewed
		}
		if rank[c] > rank[p.Click] {
			p.Click = c
		}
	}
	p.Status = Possible
	switch {
	case p.Click == ClickNone && p.Score >= highScore:
		p.Severity = High
	case p.Click != ClickNeeded && p.Score >= mediumScore:
		p.Severity = Medium
	default:
		p.Severity = Low
	}
	// One agent only: what one agent sent does not prove that another one
	// passed it on.
	out := p.Steps[len(p.Steps)-1]
	alone := !slices.ContainsFunc(p.Steps, func(s Step) bool { return s.Agent != out.Agent })
	if alone && slices.ContainsFunc(seen, func(o Observation) bool {
		return o.Agent == out.Agent && (o.Channel == out.Channel || slices.Contains(out.Also, o.Channel))
	}) {
		p.Status, p.Severity = Observed, Critical
	}
	var id []string
	for _, s := range p.Steps {
		id = append(id, s.Agent, string(s.Element), s.Channel)
	}
	sum := sha256.Sum256([]byte(strings.Join(id, "\x00")))
	p.ID = hex.EncodeToString(sum[:6])
}

// key identifies a path without its place. The other channels do not count:
// the same path in two projects is shown once, and every MCP server is listed
// with its file.
func (p Path) key() string {
	var b strings.Builder
	b.WriteString(string(p.Status))
	for _, s := range p.Steps {
		b.WriteString("\x00" + strings.Join([]string{s.Agent, string(s.Element), s.Channel, string(s.Approval), string(s.Scope), s.Detail}, "\x01"))
		if s.Assumed {
			b.WriteString("\x01assumed")
		}
	}
	return b.String()
}

// notices reports settings that switch protections off, even in a project
// that was never opened (L19).
func notices(inv collectors.Inventory) []Notice {
	var out []Notice
	for _, s := range inv.Settings {
		if s.Name == "disable_all_hooks" && s.Value == "true" {
			out = append(out, Notice{inv.Agent, s.File, "switches off every hook, including Leurre's, in the sessions it applies to"})
		}
	}
	return out
}

// under reports whether p is dir or below it.
func under(dir, p string) bool {
	return dir != "" && (p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/"))
}

// wide reports whether a path or pattern covers the whole home directory.
func wide(p string) bool {
	p = strings.TrimSuffix(strings.TrimSuffix(p, "**"), "*")
	switch path.Clean("/" + p) {
	case "/", "/~", "/home":
		return true
	}
	return false
}
