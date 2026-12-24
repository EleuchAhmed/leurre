package reader

import (
	"testing"

	"github.com/EleuchAhmed/leurre/internal/definitions"
)

// TestAgentsMatchDefinitions keeps the agents recognized here and the process
// signatures of the definitions (D10) in step.
func TestAgentsMatchDefinitions(t *testing.T) {
	t.Parallel()
	defs, err := definitions.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range defs {
		for _, n := range d.Process.Names {
			if got := agentOf(Process{Name: n}); string(got) != d.ID {
				t.Errorf("%s: name %q recognized as %q", d.ID, n, got)
			}
		}
		for _, p := range d.Process.Paths {
			if got := agentOf(Process{Exe: "/opt" + p + "x"}); string(got) != d.ID {
				t.Errorf("%s: path %q recognized as %q", d.ID, p, got)
			}
		}
	}
}
