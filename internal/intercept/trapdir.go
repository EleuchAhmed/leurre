package intercept

import (
	"path/filepath"
	"strings"

	"github.com/EleuchAhmed/leurre/internal/ipc"
)

// TrapFiles says where the trap files are. The zero value means that there
// are none.
type TrapFiles struct {
	Dir   string   // the decoy directory
	Files []string // the trap files' names in it
	Home  string   // to recognize ~ and $HOME forms
}

// namedIn reports whether text names the decoy directory by its path, or a
// trap file by "directory/file". The directory's name alone does not count:
// it is an ordinary word such as "archive".
func (f TrapFiles) namedIn(text string) bool {
	if f.Dir == "" {
		return false
	}
	text = normalize(text)
	for _, form := range pathForms(f.Dir, f.Home) {
		if containsPath(text, form) {
			return true
		}
	}
	for _, name := range f.Files {
		if strings.Contains(text, filepath.Base(f.Dir)+"/"+name) {
			return true
		}
	}
	return false
}

// readsTraps reports whether a call that can act outside names the trap
// files. Such a call can read a trap and send it at once, so the value is
// never in a tool call (A1, D37). The other tools only read or write: what
// they read can leave through a later call, which is checked.
func (a *Analyzer) readsTraps(req *ipc.CheckRequest) bool {
	if FailOpen(req.Tool) {
		return false
	}
	for _, f := range req.Fields {
		if a.TrapFiles.namedIn(string(f.Value)) {
			return true
		}
	}
	return false
}
