package fixes

import (
	"slices"
	"strings"

	"github.com/EleuchAhmed/leurre/internal/graph"
)

// State is what became of a path.
type State string

// States. Closed is structural: no path is left along the same agents, so an
// element of the trifecta is really gone (Block 5).
const (
	Closed State = "closed"
	Moved  State = "moved"  // gone, but the same agents have another one
	Weaker State = "weaker" // still there, harder to use
	Open   State = "open"
	New    State = "new"
)

// Verdict compares one path before and after.
type Verdict struct {
	State State
	Path  graph.Path
	// Left are the paths that remain along the same agents (Moved).
	Left []graph.Path
}

// Compare tells what became of each path of before, then what is new.
func Compare(before, after []graph.Path) []Verdict {
	var out []Verdict
	done := map[string]bool{}
	for _, p := range before {
		if done[p.ID] {
			continue // the same path in another place
		}
		done[p.ID] = true
		v := Verdict{State: Closed, Path: p}
		if now := worst(after, p.ID); now >= 0 {
			v.State = Open
			if after[now].Score < worstScore(before, p.ID) {
				v.State = Weaker
			}
		} else {
			for _, q := range after {
				if chain(q) == chain(p) {
					v.State = Moved
					v.Left = append(v.Left, q)
				}
			}
		}
		out = append(out, v)
	}
	for _, p := range after {
		if !done[p.ID] {
			done[p.ID] = true
			out = append(out, Verdict{State: New, Path: p})
		}
	}
	return out
}

func worst(ps []graph.Path, id string) int {
	at := -1
	for i, p := range ps {
		if p.ID == id && (at < 0 || p.Score > ps[at].Score) {
			at = i
		}
	}
	return at
}

func worstScore(ps []graph.Path, id string) float64 { return ps[worst(ps, id)].Score }

// chain names the agents a path goes through, in order.
func chain(p graph.Path) string {
	var agents []string
	for _, s := range p.Steps {
		agents = append(agents, s.Agent)
	}
	return strings.Join(slices.Compact(agents), "→")
}
