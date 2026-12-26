package main

import (
	"bufio"
	"os"
	"strings"
	"testing"
)

// readUnit parses a unit file into "section.key" -> value.
func readUnit(t *testing.T, name string) map[string]string {
	t.Helper()
	f, err := os.Open("../../packaging/systemd/" + name)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	got := map[string]string{} // "section.key" -> value
	section := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case strings.HasPrefix(line, "["):
			section = strings.Trim(line, "[]")
		default:
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				t.Fatalf("malformed line %q", line)
			}
			if _, dup := got[section+"."+k]; dup {
				t.Fatalf("duplicate key %s.%s", section, k)
			}
			got[section+"."+k] = v
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return got
}

// TestMountUnit: the helper must keep the setuid bit of fusermount3 working,
// so none of the options that imply no_new_privs may appear (D27).
func TestMountUnit(t *testing.T) {
	t.Parallel()
	got := readUnit(t, "leurre-mount.service")
	for k, v := range map[string]string{
		"Service.Type":      "notify",
		"Service.ExecStart": "/usr/bin/leurre mount-helper",
		"Service.Restart":   "always",
		"Service.UMask":     "0077",
	} {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	for k := range got {
		for _, bad := range []string{"NoNewPrivileges", "Restrict", "LockPersonality", "MemoryDenyWriteExecute", "SystemCall"} {
			if strings.HasPrefix(k, "Service."+bad) {
				t.Errorf("%s would stop fusermount3 from mounting", k)
			}
		}
	}
}

// TestWatchUnit: the heartbeat must outlive the daemon, so nothing may tie it
// to the daemon's unit, and it has no network (rule 5).
func TestWatchUnit(t *testing.T) {
	t.Parallel()
	got := readUnit(t, "leurre-watch.service")
	for k, v := range map[string]string{
		"Service.Type":                    "notify",
		"Service.ExecStart":               "/usr/bin/leurre watch",
		"Service.Restart":                 "always",
		"Service.RestrictAddressFamilies": "AF_UNIX",
		"Service.NoNewPrivileges":         "yes",
	} {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	for _, k := range []string{"Unit.Requires", "Unit.BindsTo", "Unit.PartOf"} {
		if v, ok := got[k]; ok {
			t.Errorf("%s=%s stops the heartbeat with the daemon", k, v)
		}
	}
}

// TestSystemdUnit pins the settings D3 and D24 rely on.
func TestSystemdUnit(t *testing.T) {
	t.Parallel()
	got := readUnit(t, "leurre.service")
	want := map[string]string{
		"Service.Type":                    "notify",
		"Service.ExecStart":               "/usr/bin/leurre daemon",
		"Service.Restart":                 "always",
		"Service.WatchdogSec":             "10",
		"Service.UMask":                   "0077",
		"Service.NoNewPrivileges":         "yes",
		"Service.RestrictAddressFamilies": "AF_UNIX",
		"Unit.Wants":                      "leurre-mount.service leurre-watch.service",
		"Unit.After":                      "leurre-mount.service",
		"Install.WantedBy":                "default.target",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
}
