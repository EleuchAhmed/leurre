package main

import (
	"bufio"
	"os"
	"strings"
	"testing"
)

// TestSystemdUnit pins the settings D3 and D24 rely on.
func TestSystemdUnit(t *testing.T) {
	t.Parallel()
	f, err := os.Open("../../packaging/systemd/leurre.service")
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

	want := map[string]string{
		"Service.Type":                    "notify",
		"Service.ExecStart":               "/usr/bin/leurre daemon",
		"Service.Restart":                 "always",
		"Service.WatchdogSec":             "10",
		"Service.UMask":                   "0077",
		"Service.NoNewPrivileges":         "yes",
		"Service.RestrictAddressFamilies": "AF_UNIX",
		"Install.WantedBy":                "default.target",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
}
