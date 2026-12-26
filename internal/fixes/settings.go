// Package fixes changes files outside Leurre's own directory, for the user
// (Block 5, rule 4, D35): it prepares a change, shows it, and writes it only
// after a "yes", with a backup and an undo.
package fixes

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/tailscale/hujson"

	"github.com/EleuchAhmed/leurre/internal/intercept"
)

// ErrSettings: the settings file is not one that can be changed safely.
var ErrSettings = errors.New("the settings file cannot be changed safely")

// ErrDisabled: a hook added there would not run.
var ErrDisabled = errors.New("disableAllHooks is on in this file: remove it first")

// hookEvents are the events of Leurre's hook and their argument (D25).
var hookEvents = [][2]string{{"PreToolUse", "pre-tool-use"}, {"Stop", "stop"}, {"SubagentStop", "subagent-stop"}}

// Group is an entry of an event in Claude Code's settings.
type Group struct {
	Matcher string `json:"matcher,omitempty"`
	Hooks   []Hook `json:"hooks"`
}

// Hook runs a program without a shell.
type Hook struct {
	Type      string   `json:"type"`
	Command   string   `json:"command"`
	Args      []string `json:"args"`
	Timeout   int      `json:"timeout"` // seconds
	OnFailure string   `json:"onFailure"`
}

// HookGroup is Leurre's entry for one event.
func HookGroup(exe, event, arg string) Group {
	g := Group{Hooks: []Hook{{Type: "command", Command: exe, Args: []string{"hook", "claude-code", arg}, Timeout: 5, OnFailure: "block"}}}
	if event == "PreToolUse" {
		g.Matcher = "*"
	}
	return g
}

// ManagedSettings is Leurre's own managed settings file (hardened mode, D36).
func ManagedSettings(exe string) ([]byte, error) {
	events := map[string][]Group{}
	for _, e := range hookEvents {
		g := HookGroup(exe, e[0], e[1])
		g.Hooks[0].Args = append(g.Hooks[0].Args, "--system")
		events[e[0]] = []Group{g}
	}
	b, err := json.MarshalIndent(map[string]any{"hooks": events}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode hooks: %w", err)
	}
	return append(b, '\n'), nil
}

// parse accepts what Claude Code does: standard JSON, an object. A name used
// twice is refused: which one counts would be a guess.
func parse(data []byte) (hujson.Value, *hujson.Object, error) {
	// Also checks the shape of the hooks section and the size.
	if _, err := intercept.ReadHooks(data); err != nil {
		return hujson.Value{}, nil, fmt.Errorf("%w: %w", ErrSettings, err)
	}
	v, err := hujson.Parse(bytes.Clone(data))
	if err != nil { // the text can quote content
		return hujson.Value{}, nil, fmt.Errorf("%w: not valid JSON", ErrSettings)
	}
	root, ok := v.Value.(*hujson.Object)
	if !ok || !v.IsStandard() {
		return hujson.Value{}, nil, fmt.Errorf("%w: not a JSON object", ErrSettings)
	}
	for _, o := range []*hujson.Object{root, object(member(root, "hooks"))} {
		if o == nil {
			continue
		}
		seen := map[string]bool{}
		for _, m := range o.Members {
			n := name(m)
			if seen[n] {
				return hujson.Value{}, nil, fmt.Errorf("%w: a name is used twice", ErrSettings)
			}
			seen[n] = true
		}
	}
	return v, root, nil
}

func name(m hujson.ObjectMember) string {
	l, _ := m.Name.Value.(hujson.Literal)
	return l.String()
}

func member(o *hujson.Object, n string) *hujson.Value {
	for i := range o.Members {
		if name(o.Members[i]) == n {
			return &o.Members[i].Value
		}
	}
	return nil
}

func object(v *hujson.Value) *hujson.Object {
	if v == nil {
		return nil
	}
	o, _ := v.Value.(*hujson.Object)
	return o
}

// AddHooks puts Leurre's hook on every event, in place of older entries of
// Leurre. The rest of the text stays as it is.
func AddHooks(data []byte, exe string) ([]byte, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		data = []byte("{}\n")
	}
	if now, err := intercept.ReadHooks(data); err == nil && now.DisablesAll {
		return nil, ErrDisabled
	}
	if want, err := HasHooks(data, exe); err == nil && want {
		return data, nil
	}
	data, err := RemoveHooks(data)
	if err != nil {
		return nil, err
	}
	v, root, err := parse(data)
	if err != nil {
		return nil, err
	}
	unit := indentOf(root)
	hooks := object(member(root, "hooks"))
	if hooks == nil {
		if member(root, "hooks") != nil { // null
			root.Members = slices.DeleteFunc(root.Members, func(m hujson.ObjectMember) bool { return name(m) == "hooks" })
		}
		hooks = &hujson.Object{}
		addMember(root, "hooks", hooks, unit, 1)
	}
	for _, e := range hookEvents {
		list := member(hooks, e[0])
		if list == nil {
			addMember(hooks, e[0], &hujson.Array{}, unit, 2)
			list = member(hooks, e[0])
		}
		arr, ok := list.Value.(*hujson.Array)
		if !ok {
			return nil, fmt.Errorf("%w: unexpected hooks section", ErrSettings)
		}
		group, err := literal(HookGroup(exe, e[0], e[1]), unit, 3)
		if err != nil {
			return nil, err
		}
		if len(arr.Elements) == 0 {
			arr.AfterExtra = newline(unit, 2)
		}
		arr.Elements = append(arr.Elements, hujson.Value{BeforeExtra: newline(unit, 3), Value: group.Value})
	}
	out := v.Pack()
	if ok, err := HasHooks(out, exe); err != nil || !ok {
		return nil, fmt.Errorf("%w: the result is not what was expected", ErrSettings)
	}
	return out, nil
}

// HasHooks reports whether Leurre's present entries are exactly the ones
// AddHooks writes for exe.
func HasHooks(data []byte, exe string) (bool, error) {
	have, err := intercept.ReadHooks(data)
	if err != nil {
		return false, fmt.Errorf("%w: %w", ErrSettings, err)
	}
	events := map[string][]Group{}
	for _, e := range hookEvents {
		events[e[0]] = []Group{HookGroup(exe, e[0], e[1])}
	}
	b, err := json.Marshal(map[string]any{"hooks": events})
	if err != nil {
		return false, fmt.Errorf("encode hooks: %w", err)
	}
	want, err := intercept.ReadHooks(b)
	if err != nil {
		return false, fmt.Errorf("encode hooks: %w", err)
	}
	return slices.Equal(have.Entries, want.Entries), nil
}

// RemoveHooks takes out Leurre's entries, and the lists they leave empty.
func RemoveHooks(data []byte) ([]byte, error) {
	v, root, err := parse(data)
	if err != nil {
		return nil, err
	}
	hooks := object(member(root, "hooks"))
	if hooks == nil {
		return data, nil
	}
	removed := false
	for i := range hooks.Members {
		groups, ok := hooks.Members[i].Value.Value.(*hujson.Array)
		if !ok {
			continue
		}
		cut := len(groups.Elements)
		dropElements(groups, func(g *hujson.Value) bool {
			o := object(g)
			if o == nil {
				return false
			}
			list, _ := member(o, "hooks").Value.(*hujson.Array)
			if list == nil {
				return false
			}
			before := len(list.Elements)
			dropElements(list, isLeurre)
			removed = removed || len(list.Elements) != before
			return before > 0 && len(list.Elements) == 0
		})
		if cut > 0 && len(groups.Elements) == 0 {
			hooks.Members[i].Value.Value = nil // dropped below
		}
	}
	if !removed {
		return data, nil
	}
	dropMembers(hooks, func(m hujson.ObjectMember) bool { return m.Value.Value == nil })
	if len(hooks.Members) == 0 {
		dropMembers(root, func(m hujson.ObjectMember) bool { return name(m) == "hooks" })
	}
	out := v.Pack()
	if left, err := intercept.ReadHooks(out); err != nil || !left.DisablesAll && len(left.Entries) > 0 {
		return nil, fmt.Errorf("%w: the result is not what was expected", ErrSettings)
	}
	return out, nil
}

func isLeurre(v *hujson.Value) bool {
	var h map[string]any
	return json.Unmarshal(v.Pack(), &h) == nil && intercept.IsLeurreEntry(h)
}

// dropElements removes elements. In hujson, the last one must have a nil
// AfterExtra, or a comma is written after it.
func dropElements(a *hujson.Array, drop func(*hujson.Value) bool) {
	kept := a.Elements[:0:0]
	for i := range a.Elements {
		if !drop(&a.Elements[i]) {
			kept = append(kept, a.Elements[i])
		}
	}
	if a.Elements = kept; len(kept) > 0 {
		kept[len(kept)-1].AfterExtra = nil
	}
}

func dropMembers(o *hujson.Object, drop func(hujson.ObjectMember) bool) {
	kept := o.Members[:0:0]
	for _, m := range o.Members {
		if !drop(m) {
			kept = append(kept, m)
		}
	}
	if o.Members = kept; len(kept) > 0 {
		kept[len(kept)-1].Value.AfterExtra = nil
	}
}

// indentOf returns the indentation of the file, "" when it is on one line.
func indentOf(root *hujson.Object) string {
	if len(root.Members) == 0 {
		return "  "
	}
	_, unit, ok := strings.Cut(string(root.Members[0].Name.BeforeExtra), "\n")
	if !ok {
		return ""
	}
	if unit = unit[strings.LastIndexByte(unit, '\n')+1:]; strings.Trim(unit, " \t") != "" || len(unit) > 8 {
		return "  "
	}
	return unit
}

func newline(unit string, depth int) hujson.Extra {
	if unit == "" {
		return nil
	}
	return hujson.Extra("\n" + strings.Repeat(unit, depth))
}

func literal(v any, unit string, depth int) (hujson.Value, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if unit != "" {
		enc.SetIndent(strings.Repeat(unit, depth), unit)
	}
	if err := enc.Encode(v); err != nil {
		return hujson.Value{}, fmt.Errorf("encode hook: %w", err)
	}
	out, err := hujson.Parse(b.Bytes())
	if err != nil {
		return hujson.Value{}, fmt.Errorf("encode hook: %w", err)
	}
	return out, nil
}

func addMember(o *hujson.Object, n string, v hujson.ValueTrimmed, unit string, depth int) {
	m := hujson.ObjectMember{
		Name:  hujson.Value{BeforeExtra: newline(unit, depth), Value: hujson.String(n)},
		Value: hujson.Value{Value: v},
	}
	if unit != "" {
		m.Value.BeforeExtra = hujson.Extra(" ")
	}
	if len(o.Members) == 0 {
		o.AfterExtra = newline(unit, depth-1)
	}
	o.Members = append(o.Members, m)
}
