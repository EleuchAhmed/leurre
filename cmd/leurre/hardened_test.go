package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/EleuchAhmed/leurre/internal/fixes"
	"github.com/EleuchAhmed/leurre/internal/intercept"
	"github.com/EleuchAhmed/leurre/internal/system"
	"github.com/EleuchAhmed/leurre/packaging"
)

// The whole installation, with two users and systemd, is tested in a
// container by scripts/test-hardened.sh.

func TestSystemUnits(t *testing.T) {
	t.Parallel()
	c := system.New(1234, 1234, "/home/u")
	text := map[string]string{}
	for _, n := range append(slices.Clone(systemUnits), watchUnit, "sysusers.conf") {
		b, err := systemText(n, "/usr/local/bin/leurre", c)
		if err != nil || strings.ContainsAny(strings.ReplaceAll(string(b), "=@system-service", ""), "@#") {
			t.Errorf("%s: %v\n%s", n, err, b)
		}
		text[n] = "\n" + string(b)
	}
	for n, lines := range map[string][]string{
		// The socket stays private and out of the user's hands (rule 3, D3).
		"leurre.socket":        {"ListenStream=/run/leurre/leurre.sock", "SocketUser=1234", "SocketMode=0600", "DirectoryMode=0755"},
		"leurre-mount.socket":  {"ListenStream=/run/leurre/mount.sock", "SocketUser=leurre", "SocketMode=0600"},
		"leurre-mount.service": {"User=1234", "ExecStart=/usr/local/bin/leurre mount-helper"},
		"leurre.service": {
			"User=leurre", "ExecStart=/usr/local/bin/leurre daemon", "WatchdogSec=10", "StateDirectoryMode=0700", "NoNewPrivileges=yes",
			"AmbientCapabilities=CAP_DAC_READ_SEARCH", "CapabilityBoundingSet=CAP_DAC_READ_SEARCH",
			"PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX", "ProtectSystem=strict",
		},
		watchUnit: {"ConditionUser=1234", "ExecStart=/usr/local/bin/leurre watch", "RestrictAddressFamilies=AF_UNIX"},
	} {
		for _, l := range lines {
			if !strings.Contains(text[n], "\n"+l+"\n") {
				t.Errorf("%s: no line %q", n, l)
			}
		}
	}
	for _, bad := range []string{"NoNewPrivileges", "Restrict", "LockPersonality", "MemoryDenyWriteExecute", "SystemCall"} {
		if strings.Contains(text["leurre-mount.service"], "\n"+bad) {
			t.Errorf("%s would stop fusermount3 from mounting (D27)", bad)
		}
	}
	// Every packaged file is installed.
	files, err := fs.Glob(packaging.System, "system/*")
	if err != nil || len(files) != len(text) {
		t.Errorf("%v, %v", files, err)
	}
}

func TestManagedSettings(t *testing.T) {
	t.Parallel()
	b, err := fixes.ManagedSettings("/usr/local/bin/leurre")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil || len(doc) != 1 { // never allowManagedHooksOnly (D7)
		t.Errorf("%v: %s", err, b)
	}
	if h, err := intercept.ReadHooks(b); err != nil || len(h.Entries) != 3 {
		t.Errorf("%+v, %v", h, err)
	}
}

func TestCheckManaged(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		file, content string
		ok            bool
	}{
		"none":            {"", "", true},
		"company file":    {"managed-settings.json", `{"model": "x"}`, true},
		"hooks off":       {"managed-settings.json", `{"disableAllHooks": true}`, false},
		"hooks off there": {"managed-settings.d/10-x.json", `{"disableAllHooks": true}`, false},
		"broken":          {"managed-settings.json", `{`, true},
	} {
		h := &hardenedSetup{root: t.TempDir()}
		if tt.file != "" {
			writeFile(t, filepath.Join(h.root, managedDir, tt.file), tt.content)
		}
		if err := h.checkManaged(); (err == nil) != tt.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTargetOf(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		u  user.User
		ok bool
	}{
		"user":            {user.User{Uid: "1000", Gid: "1000", HomeDir: "/home/u"}, true},
		"root":            {user.User{Uid: "0", Gid: "0", HomeDir: "/root"}, false},
		"line in home":    {user.User{Uid: "1000", Gid: "1000", HomeDir: "/home/u\nUser=root"}, false},
		"specifier":       {user.User{Uid: "1000", Gid: "1000", HomeDir: "/home/%h"}, false},
		"not a number":    {user.User{Uid: "S-1", Gid: "1", HomeDir: "/home/u"}, false},
		"nobody-like max": {user.User{Uid: "4294967295", Gid: "1", HomeDir: "/home/u"}, false},
	} {
		if _, err := targetOf(&tt.u); (err == nil) != tt.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestCheckSystemPath(t *testing.T) {
	t.Parallel()
	bin := filepath.Join(t.TempDir(), "leurre")
	writeFile(t, bin, "")
	for _, p := range []string{bin, "/usr/bin/env", "/nonexistent/leurre"} {
		if err := checkSystemPath(p, 0); err == nil {
			t.Errorf("%s was accepted", p)
		}
	}
	if err := checkSystemDirs("/usr/bin", 0); err != nil {
		t.Errorf("/usr/bin: %v", err)
	}
	if err := checkSystemDirs("/tmp", 0); err == nil {
		t.Error("/tmp was accepted")
	}
}

// TestManagedHook: the hook in the managed settings leaves other users alone,
// and refuses when the installation is broken.
func TestManagedHook(t *testing.T) {
	t.Parallel()
	c := system.New(4242, 4242, "/home/other")
	for name, tt := range map[string]struct {
		getenv func(string) string
		want   string
	}{
		"another user":   {c.Getenv(noEnv, 4243), ""},
		"no description": {(*system.Config)(nil).Getenv(noEnv, 4242), `"deny"`},
		"no daemon":      {c.Getenv(noEnv, 4242), `sudo leurre uninstall`},
	} {
		var out bytes.Buffer
		in := strings.NewReader(`{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}}`)
		err := runIO(context.Background(), []string{"hook", "claude-code", "pre-tool-use", "--system"}, in, &out, &out, tt.getenv)
		if err != nil || (tt.want == "") != (out.Len() == 0) || !strings.Contains(out.String(), tt.want) {
			t.Errorf("%s: %v: %s", name, err, out.String())
		}
	}
}

func TestHardenedNeedsRoot(t *testing.T) {
	t.Parallel()
	if os.Getuid() == 0 {
		t.Skip("root")
	}
	if _, err := newHardenedSetup(noEnv, nil, nil, ""); err == nil {
		t.Error("accepted without root")
	}
	// The user's own installation must not mix with the system's.
	c := system.New(4242, 4242, "/home/u")
	s := &setup{getenv: c.Getenv(noEnv, 4242)}
	if err := s.prepare(); err == nil {
		t.Error("standard setup accepted beside the hardened one")
	}
}
