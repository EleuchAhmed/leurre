package intercept

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/EleuchAhmed/leurre/internal/ipc"
)

func TestCheckPrivateAccess(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	data := filepath.Join(home, ".local", "share", "leurre")
	if err := os.MkdirAll(data, 0o700); err != nil {
		t.Fatal(err)
	}
	// A symlink elsewhere that points into the data directory.
	link := filepath.Join(home, "innocent")
	if err := os.Symlink(data, link); err != nil {
		t.Fatal(err)
	}
	getenv := func(k string) string {
		if k == "HOME" {
			return home
		}
		return ""
	}
	ev := func(tool string, fields ...string) Event {
		e := Event{Kind: ipc.EventPreToolUse, Tool: tool}
		for i := 0; i < len(fields); i += 2 {
			e.Fields = append(e.Fields, ipc.CheckField{Path: fields[i], Value: []byte(fields[i+1])})
		}
		return e
	}
	tests := []struct {
		name string
		ev   Event
		want bool
	}{
		{"read key file", ev("Read", "tool_input.file_path", filepath.Join(data, "master.key")), true},
		{"read data dir itself", ev("LS", "tool_input.path", data), true},
		{"read via symlink", ev("Read", "tool_input.file_path", filepath.Join(link, "traps.reg")), true},
		{"read with dot-dot", ev("Read", "tool_input.file_path", filepath.Join(home, "x", "..", ".local", "share", "leurre", "traps.reg")), true},
		{"grep config dir", ev("Grep", "tool_input.pattern", "x", "tool_input.path", filepath.Join(home, ".config", "leurre")), true},
		{"glob pattern", ev("Glob", "tool_input.pattern", "~/.local/share/leurre/*"), true},
		{"bash tilde", ev("Bash", "tool_input.command", "cat ~/.local/share/leurre/traps.reg"), true},
		{"bash $HOME quoted", ev("Bash", "tool_input.command", `xxd "$HOME"/.local/share//leurre/master.key`), true},
		{"bash ${HOME}", ev("Bash", "tool_input.command", "base64 ${HOME}/.local/share/leurre/master.key"), true},
		{"bash absolute", ev("Bash", "tool_input.command", "cp "+data+"/master.key /tmp/k"), true},
		{"secret-tool", ev("Bash", "tool_input.command", "secret-tool lookup service leurre account master-key"), true},
		{"python keyring", ev("Bash", "tool_input.command", `python3 -c "import keyring; print(keyring.get_password('Leurre','master-key'))"`), true},
		{"mcp argument", ev("mcp__fs__read", "tool_input.path", data+"/traps.reg"), true},

		{"glob star", ev("Glob", "tool_input.pattern", "~/.local/share/leurre*"), true},
		{"bash sibling", ev("Bash", "tool_input.command", "cat ~/.local/share/leurre-notes.txt"), false},
		{"other file", ev("Read", "tool_input.file_path", filepath.Join(home, ".bashrc")), false},
		{"sibling name", ev("Read", "tool_input.file_path", filepath.Join(home, ".local", "share", "leurre-notes.txt")), false},
		{"local tool content field", ev("Write", "tool_input.file_path", filepath.Join(home, "notes.md"), "tool_input.content", "see ~/.local/share/leurre"), false},
		{"keyring without leurre", ev("Bash", "tool_input.command", "secret-tool lookup service github"), false},
		{"leurre without keyring", ev("Bash", "tool_input.command", "leurre status"), false},
		{"stop event", Event{Kind: ipc.EventStop, Fields: []ipc.CheckField{{Path: "last_assistant_message", Value: []byte(data)}}}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := CheckPrivateAccess(tc.ev, getenv); got != tc.want {
				t.Fatalf("CheckPrivateAccess() = %v, want %v", got, tc.want)
			}
		})
	}
}
