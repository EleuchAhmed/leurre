package definitions

import (
	"errors"
	"strings"
	"testing"
	"testing/fstest"
)

func TestLoadShipped(t *testing.T) {
	t.Parallel()
	defs, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, d := range defs {
		ids = append(ids, d.ID)
	}
	if got := strings.Join(ids, " "); got != "claude-code codex" {
		t.Fatalf("definitions = %q", got)
	}
}

const minimal = `schema: 1
id: demo
name: Demo
verified: {version: "1", date: "2026-12-24", sources: [https://example.com]}
process: {names: [demo]}
config_dir: {env: DEMO_HOME, default: .demo}
groups:
  g:
    - {kind: hooks, at: [hooks]}
files:
  - {id: main, level: user, base: config, path: a.json, format: json, use: g}
blind_spots: [everything else]
`

func TestParse(t *testing.T) {
	t.Parallel()
	d, err := Parse([]byte(minimal))
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Files[0].Find) != 1 || d.Files[0].Find[0].Kind != KindHooks {
		t.Fatalf("group not expanded: %+v", d.Files[0])
	}

	for name, tc := range map[string][2]string{
		"unknown field":         {"name: Demo", "name: Demo\nscript: rm"},
		"unknown nested field":  {"kind: hooks,", "kind: hooks, when: x,"},
		"duplicate field":       {"name: Demo", "name: Demo\nname: Other"},
		"other schema":          {"schema: 1", "schema: 2"},
		"path escapes its base": {"path: a.json", "path: ../a.json"},
		"absolute path":         {"path: a.json", "path: /etc/passwd"},
		"unknown base":          {"base: config", "base: root"},
		"unknown level":         {"level: user", "level: boss"},
		"unknown format":        {"format: json", "format: xml"},
		"unknown kind":          {"kind: hooks", "kind: exec"},
		"star without each":     {"path: ", "path: a/*/"},
		"unknown group":         {"use: g", "use: h"},
		"empty at":              {"at: [hooks]", "at: []"},
		"rules without effect":  {"kind: hooks", "kind: rules"},
		"setting without type":  {"kind: hooks", "kind: setting, name: x"},
		"enum without values":   {"kind: hooks", "kind: setting, name: x, type: enum"},
		"opaque with find":      {"format: json", "format: opaque, holds: memory"},
		"no blind spots":        {"[everything else]", "[]"},
		"bad date":              {"2026-12-24", "yesterday"},
		"anchor":                {"name: Demo", "name: &a Demo"},
		"alias":                 {"id: demo\nname: Demo", "id: &a demo\nname: *a"},
		"two documents":         {"schema: 1", "---\nschema: 1\n---\nschema: 1"},
		"wrong type":            {"files:", "files: 3\nx:"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			in := strings.Replace(minimal, tc[0], tc[1], 1)
			if in == minimal {
				t.Fatal("the case changes nothing")
			}
			if _, err := Parse([]byte(in)); !errors.Is(err, ErrInvalid) {
				t.Fatalf("err = %v, want ErrInvalid", err)
			}
		})
	}
	for name, in := range map[string]string{
		"empty":     "",
		"too large": minimal + "#" + strings.Repeat("x", maxBytes),
		"too deep":  "name: " + strings.Repeat("[", 40) + strings.Repeat("]", 40),
	} {
		if _, err := Parse([]byte(in)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", name, err)
		}
	}
}

func TestLoadNameMismatch(t *testing.T) {
	t.Parallel()
	_, err := loadFS(fstest.MapFS{"other.yaml": {Data: []byte(minimal)}})
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("err = %v, want ErrInvalid", err)
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(minimal))
	f.Add([]byte("a: &a [*a]"))
	f.Add([]byte("a: [[[[{b: {c: d}}]]]]"))
	f.Fuzz(func(t *testing.T, data []byte) {
		d, err := Parse(data)
		if err != nil {
			return
		}
		for _, file := range d.Files {
			if file.Base != BaseSystem && !local(file.Path) {
				t.Fatalf("path %q leaves its base", file.Path)
			}
		}
	})
}
