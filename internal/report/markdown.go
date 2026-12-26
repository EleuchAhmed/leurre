package report

import (
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/EleuchAhmed/leurre/internal/graph"
)

// Markdown writes a scan to be shared. Everything a person or a repository
// chose is replaced: projects, MCP servers, directories, domains and unusual
// file names, since they can name a user, a client or a host. Path IDs are
// left out: they are hashes that a guessed server name would confirm.
func Markdown(w io.Writer, s Scan) error {
	s.Map.Paths, s.Map.Servers = slices.Clone(s.Map.Paths), slices.Clone(s.Map.Servers)
	m := newMasker(s)
	for i := range s.Map.Paths { // before the explanations, which name servers
		s.Map.Paths[i] = m.path(s.Map.Paths[i])
	}
	d, err := NewDocument(s)
	if err != nil {
		return err
	}

	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	line("# Leurre report\n")
	line("Names of projects, MCP servers, directories and domains are replaced. This report holds no secret and no trap value.\n")
	var found []string
	for _, a := range d.Agents {
		found = append(found, a.Name)
	}
	if len(found) == 0 {
		line("No supported AI agent detected.")
	} else {
		line("**Agents:** %s", md(strings.Join(found, ", ")))
	}

	line("\n## Leak paths\n")
	if len(d.Paths) == 0 {
		line("None found. This is not a proof that none exists: see the blind spots.")
	}
	for i, p := range d.Paths {
		line("### %d. %s, %s\n", i+1, strings.ToUpper(string(p.Severity)), p.Status)
		line("%s Score %.2f. Where: %s.\n", md(p.Why), p.Score, md(places(p.Projects)))
		line("| Step | Agent | Channel | Approval |\n|---|---|---|---|")
		for _, st := range p.Steps {
			line("| %s | %s | %s | %s |", elementText[st.Element], md(d.name(st.Agent)), md(strings.Join(append([]string{st.Channel}, st.Also...), ", ")), md(describe(st)))
		}
		line("\n%s\n", md(p.Cut))
	}

	if len(d.Notices) > 0 {
		line("## Warnings\n")
		for _, n := range d.Notices {
			line("- %s %s", md(m.file(n.File)), md(n.Text))
		}
		line("")
	}
	if len(d.Servers) > 0 {
		line("## MCP servers\n\n| Server | Agent | File | Gives | Classification |\n|---|---|---|---|---|")
		for _, v := range d.Servers {
			line("| %s | %s | %s | %s | %s |", md(m.server(v.Name)), md(d.name(v.Agent)), md(m.file(v.File)), elements(v.Elements), md(originText(v.Origin)))
		}
		line("")
	}
	if len(d.Masked) > 0 {
		line("## Values written in configuration files\n\n%d value(s) were hidden because they may be secrets. Not all of them are.\n", len(d.Masked))
	}
	if len(d.Degraded) > 0 {
		line("## Protection reduced\n")
		for _, t := range d.Degraded {
			line("- %s", md(t))
		}
		line("")
	}
	line("## Not seen\n")
	for _, x := range d.BlindSpots {
		if x.Agent != "" {
			line("- %s: %s", md(d.name(x.Agent)), md(x.Text))
			continue
		}
		line("- %s", md(x.Text))
	}
	for _, x := range d.Skipped {
		line("- %s: skipped %s (%s)", md(s.name(x.Agent)), md(m.file(x.File)), md(x.Reason))
	}
	line("\n## Accepted risks\n")
	for _, r := range d.AcceptedRisks {
		line("- **%s** %s", r.ID, md(r.Text))
	}
	return write(w, b.String())
}

// masker gives each name a number, in the order of the scan.
type masker struct{ projects, servers map[string]string }

func newMasker(s Scan) masker {
	m := masker{map[string]string{}, map[string]string{}}
	add := func(to map[string]string, name, kind string) {
		if _, ok := to[name]; !ok && name != "" {
			to[name] = fmt.Sprintf("%s-%d", kind, len(to)+1)
		}
	}
	for _, inv := range s.Inventories {
		for _, p := range inv.Projects {
			add(m.projects, p.Path, "project")
		}
	}
	for _, p := range s.Map.Paths {
		for _, x := range p.Projects {
			add(m.projects, x, "project")
		}
		for _, st := range p.Steps {
			for _, c := range append([]string{st.Channel}, st.Also...) {
				if name, ok := strings.CutPrefix(c, "mcp:"); ok {
					add(m.servers, name, "server")
				}
			}
		}
	}
	for _, v := range s.Map.Servers {
		add(m.servers, v.Name, "server")
	}
	return m
}

func (m masker) server(name string) string {
	if n := m.servers[name]; n != "" {
		return n
	}
	return "a server"
}

func (m masker) channel(c string) string {
	if name, ok := strings.CutPrefix(c, "mcp:"); ok {
		return "mcp:" + m.server(name)
	}
	return c // a tool of the agent
}

// usualFiles are names fixed by the agents. Any other is the user's choice.
var usualFiles = regexp.MustCompile(`^(\.claude\.json|\.mcp\.json|settings(\.local)?\.json|managed-(settings|mcp)\.json|config\.toml|hooks\.json|requirements\.toml|CLAUDE(\.local)?\.md|AGENTS\.md)$`)

// file keeps the name of a usual file and the project it is in.
func (m masker) file(f string) string {
	name := path.Base(f)
	if !usualFiles.MatchString(name) {
		name = "another file"
	}
	project := ""
	for p := range m.projects { // the deepest one
		if len(p) > len(project) && strings.HasPrefix(f, strings.TrimSuffix(p, "/")+"/") {
			project = p
		}
	}
	if project == "" || path.Dir(f) == "~" {
		return name
	}
	return name + " in " + m.projects[project]
}

// usualDetails are texts of the graph package. Others list directories or
// domains.
var usualDetails = []string{"", "files of the project", "cached results", "permission profile", "sandboxed, usual credential directories hidden"}

func (m masker) path(p graph.Path) graph.Path {
	p.ID = ""
	p.Projects = slices.Clone(p.Projects)
	for i, x := range p.Projects {
		p.Projects[i] = m.projects[x]
	}
	p.Steps = slices.Clone(p.Steps)
	for i := range p.Steps {
		s := &p.Steps[i]
		s.Channel = m.channel(s.Channel)
		s.Also = slices.Clone(s.Also)
		for j, c := range s.Also {
			s.Also[j] = m.channel(c)
		}
		// The allowed programs come from a fixed list (graph.senders).
		if !slices.Contains(usualDetails, s.Detail) && !strings.HasPrefix(s.Detail, "allowed: ") {
			s.Detail = "limited to some directories or hosts"
		}
	}
	return p
}

var mdEscaper = strings.NewReplacer(`\`, `\\`, "`", "\\`", "*", `\*`, "_", `\_`, "[", `\[`, "]", `\]`, "<", "&lt;", ">", "&gt;", "&", "&amp;", "|", `\|`, "#", `\#`, "!", `\!`, "~", `\~`)

// md escapes a text: a name must not become a link, an image that calls home
// when the report is opened, or HTML.
func md(s string) string { return mdEscaper.Replace(plain(s)) }
