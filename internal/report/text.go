package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/EleuchAhmed/leurre/internal/graph"
)

var clickText = map[graph.Click]string{
	graph.ClickNone:     "no click needed",
	graph.ClickReviewed: "no click needed, a classifier model decides",
	graph.ClickAssumed:  "no click needed if the assumed steps are real",
	graph.ClickNeeded:   "needs your approval",
}

var elementText = map[graph.Element]string{
	graph.Untrusted: "untrusted content",
	graph.Private:   "private data",
	graph.Outbound:  "way out",
	graph.Relay:     "shared files",
}

var approvalText = map[graph.Approval]string{
	graph.Auto:     "runs on its own",
	graph.Reviewed: "classifier decides",
	graph.Ask:      "asks you",
}

// maxProjects is how many project names a path lists.
const maxProjects = 5

// maxMasked is how many masked values the text lists.
const maxMasked = 10

// Text writes a scan for the terminal.
func Text(w io.Writer, s Scan) error {
	d, err := NewDocument(s)
	if err != nil {
		return err
	}
	var b strings.Builder
	line := func(format string, args ...any) {
		b.WriteString(plain(fmt.Sprintf(format, args...)) + "\n")
	}
	title := func(t string) { b.WriteString("\n" + t + "\n") }

	var found []string
	for _, a := range d.Agents {
		found = append(found, a.Name)
	}
	if len(found) == 0 {
		line("No supported AI agent detected (Claude Code, Codex).")
	} else {
		line("%d agent(s) detected: %s", len(found), strings.Join(found, ", "))
	}

	title("LEAK PATHS")
	if len(d.Paths) == 0 {
		line("  None found. This is not a proof that none exists: see the blind spots.")
	}
	for _, p := range d.Paths {
		b.WriteString("\n")
		line("  %s · %s · %s · score %.2f · %s", strings.ToUpper(string(p.Severity)), p.Status, clickText[p.Click], p.Score, p.ID)
		line("    where: %s", places(p.Projects))
		for _, st := range p.Steps {
			line("    %-18s %s: %s (%s)", elementText[st.Element], d.name(st.Agent), st.Channel, describe(st))
			if len(st.Also) > 0 {
				line("    %-18s also: %s", "", strings.Join(st.Also, ", "))
			}
		}
		line("    why: %s", p.Why)
		line("    cut: %s", p.Cut)
	}

	if len(d.Notices) > 0 {
		title("WARNINGS")
		for _, n := range d.Notices {
			line("  %s %s", n.File, n.Text)
		}
	}
	if len(d.Servers) > 0 {
		title("MCP SERVERS")
		for _, v := range d.Servers {
			line("  %s (%s, %s): %s, %s", v.Name, d.name(v.Agent), v.File, elements(v.Elements), originText(v.Origin))
		}
	}
	if len(d.Masked) > 0 {
		title("VALUES WRITTEN IN CONFIGURATION FILES")
		line("  Hidden here because they may be secrets. Not all of them are.")
		for _, m := range d.Masked[:min(len(d.Masked), maxMasked)] {
			line("  %s: %s", m.File, m.Field)
		}
		if n := len(d.Masked) - maxMasked; n > 0 {
			line("  and %d more (see --format json)", n)
		}
	}
	if len(d.Degraded) > 0 {
		title("PROTECTION REDUCED")
		for _, t := range d.Degraded {
			line("  %s", t)
		}
	}

	title("NOT SEEN")
	for _, x := range d.BlindSpots {
		if x.Agent != "" {
			line("  %s: %s", d.name(x.Agent), x.Text)
			continue
		}
		line("  %s", x.Text)
	}
	for _, x := range d.Skipped {
		line("  %s: skipped %s (%s)", s.name(x.Agent), strings.TrimSpace(x.File+" "+x.Field), x.Reason)
	}

	title("ACCEPTED RISKS")
	for _, r := range d.AcceptedRisks {
		line("  %s %s", r.ID, r.Text)
	}
	return write(w, b.String())
}

func places(projects []string) string {
	switch {
	case len(projects) == 0:
		return "any directory"
	case len(projects) > maxProjects:
		return fmt.Sprintf("%s and %d more", strings.Join(projects[:maxProjects], ", "), len(projects)-maxProjects)
	}
	return strings.Join(projects, ", ")
}

func describe(s graph.Step) string {
	out := approvalText[s.Approval]
	if s.Detail != "" {
		out += "; " + s.Detail
	}
	if s.Assumed {
		out += "; assumed"
	}
	return out
}

func elements(list []graph.Element) string {
	if len(list) == 0 {
		return "none of the three"
	}
	var out []string
	for _, e := range list {
		out = append(out, elementText[e])
	}
	return strings.Join(out, " + ")
}

func originText(o graph.Origin) string {
	switch o {
	case graph.OriginKnown:
		return "known server"
	case graph.OriginUser:
		return "set by you"
	}
	return "ASSUMED: unknown server, correct it in servers.yaml"
}
