package intercept

import (
	"path/filepath"
	"strings"

	"github.com/EleuchAhmed/leurre/internal/ipc"
	"github.com/EleuchAhmed/leurre/internal/keys"
)

// pathFields are the tool_input fields of local tools that name a file or
// directory to read, search or write.
var pathFields = map[string]bool{
	"tool_input.file_path": true, "tool_input.path": true, "tool_input.notebook_path": true,
	"tool_input.pattern": true, "tool_input.glob": true,
}

// CheckPrivateAccess reports whether a tool call aims at Leurre's private
// files: its data directory (master key file, trap registry) or its config
// directory, or the keyring entry of the master key. Whoever reads the
// master key can recompute every trap value and tell traps from real
// secrets (D26, A9). It runs in the hook process, so it holds when the
// daemon is down.
//
// Local tools are checked on their path fields (symlinks resolved); other
// tools on every field, since a shell command or an MCP argument can name a
// path anywhere.
func CheckPrivateAccess(ev Event, getenv func(string) string) bool {
	if ev.Kind != ipc.EventPreToolUse {
		return false
	}
	var dirs []string
	for _, d := range []string{keys.DataDir(getenv), keys.ConfigDir(getenv)} {
		if d != "" {
			dirs = append(dirs, filepath.Clean(d))
		}
	}
	home := getenv("HOME")
	local := FailOpen(ev.Tool)
	for _, f := range ev.Fields {
		v := string(f.Value)
		if local {
			if !pathFields[f.Path] {
				continue
			}
			if insideAny(resolvePath(v), dirs) || insideAny(filepath.Clean(v), dirs) {
				return true
			}
		}
		if namesAny(v, dirs, home) || queriesKeyring(v) {
			return true
		}
	}
	return false
}

// insideAny reports whether path is one of dirs or below one.
func insideAny(path string, dirs []string) bool {
	for _, d := range dirs {
		if path == d || strings.HasPrefix(path, d+"/") {
			return true
		}
	}
	return false
}

// namesAny reports whether text names one of dirs in any usual form
// (absolute, ~/, $HOME/, ${HOME}/), after quotes and doubled slashes are
// removed.
func namesAny(text string, dirs []string, home string) bool {
	text = normalize(text)
	for _, d := range dirs {
		for _, form := range pathForms(d, home) {
			if containsPath(text, form) {
				return true
			}
		}
	}
	return false
}

// containsPath reports whether text contains dir as a whole path name:
// the next character, if any, cannot continue the name ("leurre-notes" is
// not "leurre"). A glob character or "/" after it still counts.
func containsPath(text, dir string) bool {
	for i := 0; ; {
		j := strings.Index(text[i:], dir)
		if j < 0 {
			return false
		}
		end := i + j + len(dir)
		if end == len(text) || !isNameChar(text[end]) {
			return true
		}
		i += j + 1
	}
}

func isNameChar(c byte) bool {
	return c == '.' || c == '_' || c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// queriesKeyring reports whether text looks up Leurre's keyring entry.
func queriesKeyring(text string) bool {
	lower := strings.ToLower(text)
	if !strings.Contains(lower, "leurre") {
		return false
	}
	for _, tool := range []string{"secret-tool", "keyring", "gnome-keyring", "kwallet", "dbus-send", "busctl", "gdbus"} {
		if strings.Contains(lower, tool) {
			return true
		}
	}
	return false
}
