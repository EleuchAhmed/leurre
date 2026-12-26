package system

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func own() uint32 { return uint32(os.Getuid()) } //nolint:gosec // a uid fits in uint32

func TestLoad(t *testing.T) {
	t.Parallel()
	good, err := New(1000, 1000, "/home/u").Encode()
	if err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		content string
		owner   uint32
		change  func(path string) error
		ok      bool
	}{
		"good":           {string(good), own(), nil, true},
		"other owner":    {string(good), own() + 1, nil, false},
		"group writes":   {string(good), own(), func(p string) error { return os.Chmod(p, 0o664) }, false},               //nolint:gosec // the point
		"open directory": {string(good), own(), func(p string) error { return os.Chmod(filepath.Dir(p), 0o777) }, false}, //nolint:gosec // the point
		"link": {string(good), own(), func(p string) error {
			return errors.Join(os.Rename(p, p+"2"), os.Symlink(p+"2", p))
		}, false},
		"fifo":          {string(good), own(), func(p string) error { return errors.Join(os.Remove(p), unix.Mkfifo(p, 0o600)) }, false},
		"root":          {`{"version": 1, "uid": 0, "gid": 0, "home": "/root"}`, own(), nil, false},
		"relative home": {`{"version": 1, "uid": 1, "gid": 1, "home": "u"}`, own(), nil, false},
		"other version": {`{"version": 2, "uid": 1, "gid": 1, "home": "/u"}`, own(), nil, false},
		"unknown field": {`{"version": 1, "uid": 1, "gid": 1, "home": "/u", "x": 1}`, own(), nil, false},
		"too large":     {string(good) + strings.Repeat(" ", maxConfig), own(), nil, false},
		"empty":         {"", own(), nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := filepath.Join(t.TempDir(), "system.json")
			if err := os.Chmod(filepath.Dir(p), 0o755); err != nil { //nolint:gosec // as /etc/leurre
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(tt.content), 0o644); err != nil { //nolint:gosec // as in /etc
				t.Fatal(err)
			}
			if tt.change != nil {
				if err := tt.change(p); err != nil {
					t.Fatal(err)
				}
			}
			c, err := Load(p, tt.owner)
			if tt.ok != (err == nil && c != nil) || !tt.ok && !errors.Is(err, ErrConfig) {
				t.Errorf("%v, %v", c, err)
			}
		})
	}
	if c, err := Load(filepath.Join(t.TempDir(), "none"), own()); c != nil || err != nil {
		t.Errorf("no file: %v, %v", c, err)
	}
}

// TestGetenv: a variable can never turn hardened mode on, and another user
// keeps their own directories.
func TestGetenv(t *testing.T) {
	t.Parallel()
	hostile := func(k string) string {
		return map[string]string{envVar: "1:1:/evil", "HOME": "/home/x", "XDG_RUNTIME_DIR": "/run/user/7", "XDG_DATA_HOME": "/evil"}[k]
	}
	if _, ok := From((*Config)(nil).Getenv(hostile, 1000)); ok {
		t.Error("the environment turned hardened mode on")
	}
	c := New(1000, 100, "/home/u")
	for uid, home := range map[uint32]string{1000: "/home/x", 0: "/home/u"} {
		env := c.Getenv(hostile, uid)
		if got, ok := From(env); !ok || got != c || Uncovered(env) {
			t.Errorf("uid %d: %v, %v", uid, got, ok)
		}
		if env("HOME") != home || env("XDG_RUNTIME_DIR") != "/run" || env("XDG_DATA_HOME") != "/var/lib" || env("XDG_CONFIG_HOME") != "/etc" || env(SessionRuntimeDir) != "/run/user/7" {
			t.Errorf("uid %d: wrong directories", uid)
		}
	}
	env := c.Getenv(hostile, 4242)
	if _, ok := From(env); ok || !Uncovered(env) || env("XDG_DATA_HOME") != "/evil" {
		t.Error("another user is covered")
	}
}
