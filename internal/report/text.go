// Package report writes scan results for people. Results hold no secret
// value: the collectors mask them (rule 1).
package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/EleuchAhmed/leurre/internal/collectors"
	"github.com/EleuchAhmed/leurre/internal/graph"
)

// Scan is everything one scan found.
type Scan struct {
	Inventories []collectors.Inventory
	Names       map[string]string // agent ID -> display name
	Map         graph.Result
	// Truncated: the search for projects reached a limit.
	Truncated bool
	// Limits are what could not be done in this scan.
	Limits []string
}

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

// Text writes a scan for the terminal.
func Text(w io.Writer, s Scan) error {
	var b strings.Builder
	var found []string
	for _, inv := range s.Inventories {
		if inv.Detected {
			found = append(found, s.name(inv.Agent))
		}
	}
	if len(found) == 0 {
		b.WriteString("No supported AI agent detected (Claude Code, Codex).\n")
	} else {
		fmt.Fprintf(&b, "%d agent(s) detected: %s\n", len(found), strings.Join(found, ", "))
	}

	b.WriteString("\nLEAK PATHS\n")
	if len(s.Map.Paths) == 0 {
		b.WriteString("  None found. This is not a proof that none exists: see the blind spots.\n")
	}
	for _, p := range s.Map.Paths {
		fmt.Fprintf(&b, "\n  %s · %s · %s · score %.2f · %s\n", strings.ToUpper(string(p.Severity)), p.Status, clickText[p.Click], p.Score, p.ID)
		fmt.Fprintf(&b, "    where: %s\n", places(p.Projects))
		for _, st := range p.Steps {
			fmt.Fprintf(&b, "    %-18s %s: %s (%s)\n", elementText[st.Element], s.name(st.Agent), st.Channel, describe(st))
			if len(st.Also) > 0 {
				fmt.Fprintf(&b, "    %-18s also: %s\n", "", strings.Join(st.Also, ", "))
			}
		}
	}

	if len(s.Map.Notices) > 0 {
		b.WriteString("\nWARNINGS\n")
		for _, n := range s.Map.Notices {
			fmt.Fprintf(&b, "  %s %s\n", n.File, n.Text)
		}
	}
	if len(s.Map.Servers) > 0 {
		b.WriteString("\nMCP SERVERS\n")
		for _, v := range s.Map.Servers {
			fmt.Fprintf(&b, "  %s (%s, %s): %s, %s\n", v.Name, s.name(v.Agent), v.File, elements(v.Elements), originText(v.Origin))
		}
	}

	b.WriteString("\nNOT SEEN\n")
	b.WriteString("  Every path comes from configuration files unless it says observed.\n")
	b.WriteString("  MCP servers are not started, so their tool descriptions are not read.\n")
	if s.Truncated {
		b.WriteString("  The search for projects reached a limit: some may be missing.\n")
	}
	for _, l := range s.Limits {
		fmt.Fprintf(&b, "  %s\n", l)
	}
	for _, inv := range s.Inventories {
		for _, x := range inv.Warnings {
			fmt.Fprintf(&b, "  %s: skipped %s (%s)\n", s.name(inv.Agent), strings.TrimSpace(x.File+" "+x.Field), x.Reason)
		}
		if inv.Detected {
			for _, x := range inv.BlindSpots {
				fmt.Fprintf(&b, "  %s: %s\n", s.name(inv.Agent), x)
			}
		}
	}
	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("write report: %w", err)
	}
	return nil
}

func (s Scan) name(id string) string {
	if n := s.Names[id]; n != "" {
		return n
	}
	return id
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
