package intercept

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/EleuchAhmed/leurre/internal/ipc"
)

// maxSettingsBytes bounds a Claude Code settings file read by the hook.
const maxSettingsBytes = 1 << 20

// ErrNotRegular means a settings path is not a regular file (FIFO, device...).
var ErrNotRegular = errors.New("not a regular file")

// IsSettingsFile reports whether path is a Claude Code settings file whose
// hooks Claude Code loads (and hot-reloads, L12).
func IsSettingsFile(path string, getenv func(string) string) bool {
	path = filepath.Clean(path)
	base, dir := filepath.Base(path), filepath.Dir(path)
	switch {
	case base == "settings.json" || base == "settings.local.json":
		if filepath.Base(dir) == ".claude" {
			return true
		}
		if cfg := getenv("CLAUDE_CONFIG_DIR"); cfg != "" && filepath.IsAbs(cfg) && filepath.Clean(cfg) == dir {
			return true
		}
	case base == "managed-settings.json":
		return true
	case filepath.Base(dir) == "managed-settings.d" && strings.HasSuffix(base, ".json"):
		return true
	}
	return false
}

// leurreEntries returns the Leurre hook entries a settings document runs,
// each as a canonical fingerprint (event, matcher and the whole hook object:
// command, args, timeout, onFailure...) with its count. Keys are matched
// exactly, as Claude Code does (encoding/json into a struct would accept
// "HOOKS"). A document that disables all hooks has no entry. An invalid
// document, or a hooks section of the wrong shape, is an error: Claude Code
// would not load its hooks.
func leurreEntries(data []byte) (map[string]int, error) {
	if len(data) > maxSettingsBytes {
		return nil, ErrTooLarge
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil || doc == nil {
		return nil, fmt.Errorf("%w: settings are not a valid JSON object", ErrMalformed)
	}
	if b, ok := doc["disableAllHooks"].(bool); ok && b {
		return map[string]int{}, nil
	}
	bad := fmt.Errorf("%w: hooks section has an unexpected shape", ErrMalformed)
	out := map[string]int{}
	raw, ok := doc["hooks"]
	if !ok || raw == nil {
		return out, nil
	}
	events, ok := raw.(map[string]any)
	if !ok {
		return nil, bad
	}
	for event, v := range events {
		matches, ok := v.([]any)
		if !ok {
			return nil, bad
		}
		for _, mv := range matches {
			m, ok := mv.(map[string]any)
			if !ok {
				return nil, bad
			}
			hooks, ok := m["hooks"].([]any)
			if !ok {
				return nil, bad
			}
			for _, hv := range hooks {
				h, ok := hv.(map[string]any)
				if !ok {
					return nil, bad
				}
				if !IsLeurreEntry(h) {
					continue
				}
				fp, err := json.Marshal([]any{event, m["matcher"], h}) // map keys sorted: canonical
				if err != nil {
					return nil, bad
				}
				out[string(fp)]++
			}
		}
	}
	return out, nil
}

// IsLeurreEntry reports whether a hook object runs `leurre hook ...`.
func IsLeurreEntry(h map[string]any) bool {
	if t, _ := h["type"].(string); t != "command" {
		return false
	}
	command, _ := h["command"].(string)
	var args []string
	if list, ok := h["args"].([]any); ok {
		for _, a := range list {
			s, _ := a.(string)
			args = append(args, s)
		}
	}
	return isLeurreHook(command, args)
}

// CountLeurreHooks returns the number of Leurre hook commands a settings
// document runs. A document that disables all hooks counts as zero. An
// invalid document is an error: Claude Code would not load its hooks.
func CountLeurreHooks(data []byte) (int, error) {
	entries, err := leurreEntries(data)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, c := range entries {
		n += c
	}
	return n, nil
}

// HookEntry is a Leurre hook in a settings file.
type HookEntry struct {
	Event string // as Claude Code names it, for example PreToolUse
	// Fingerprint is the SHA-256 of the event, the matcher and the whole hook
	// object: any change gives another one.
	Fingerprint string
	AllTools    bool // the matcher covers every tool
}

// SettingsHooks is what a settings file means for Leurre's hooks.
type SettingsHooks struct {
	Entries     []HookEntry
	DisablesAll bool // disableAllHooks
	ManagedOnly bool // allowManagedHooksOnly (managed settings only)
}

// ReadHooks reads the hooks of a settings document. An invalid document is an
// error: Claude Code would not load its hooks.
func ReadHooks(data []byte) (SettingsHooks, error) {
	entries, err := leurreEntries(data)
	if err != nil {
		return SettingsHooks{}, err
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return SettingsHooks{}, fmt.Errorf("%w: settings are not a valid JSON object", ErrMalformed)
	}
	out := SettingsHooks{DisablesAll: disablesAllHooks(data)}
	out.ManagedOnly, _ = doc["allowManagedHooksOnly"].(bool)
	for fp := range entries {
		var parts []any
		if err := json.Unmarshal([]byte(fp), &parts); err != nil || len(parts) != 3 {
			return SettingsHooks{}, fmt.Errorf("%w: hook entry", ErrMalformed)
		}
		event, _ := parts[0].(string)
		matcher, isText := parts[1].(string)
		sum := sha256.Sum256([]byte(fp))
		out.Entries = append(out.Entries, HookEntry{
			Event: event, Fingerprint: hex.EncodeToString(sum[:]),
			AllTools: parts[1] == nil || isText && (matcher == "" || matcher == "*"),
		})
	}
	slices.SortFunc(out.Entries, func(a, b HookEntry) int { return strings.Compare(a.Fingerprint, b.Fingerprint) })
	return out, nil
}

// keepsEntries reports whether every Leurre entry of before is still in
// after, unchanged: replacing the command, matcher, event, args or
// onFailure of an entry counts as removing it.
func keepsEntries(before, after map[string]int) bool {
	for fp, n := range before {
		if after[fp] < n {
			return false
		}
	}
	return true
}

// isLeurreHook recognizes `leurre hook ...`, in shell form ("command" holds
// the whole line) or exec form ("command" is the binary, "args" the rest).
func isLeurreHook(command string, args []string) bool {
	tokens := append(strings.Fields(command), args...)
	for i := 0; i+1 < len(tokens); i++ {
		if filepath.Base(strings.Trim(tokens[i], `"'`)) == "leurre" && strings.Trim(tokens[i+1], `"'`) == "hook" {
			return true
		}
	}
	return false
}

// readSettings reads a settings file without blocking on a FIFO and without
// reading more than the limit. A missing file is empty.
func readSettings(path string) ([]byte, error) {
	// The path is the settings file the agent is about to edit: reading it is
	// the point. Non-blocking, so a FIFO cannot hang the hook.
	// Stat first, so that a device is never opened (opening some has side
	// effects), then check the opened file is the one that was checked.
	pre, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("stat settings: %w", err)
	}
	if !pre.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0) //nolint:gosec // see above
	if err != nil {
		return nil, fmt.Errorf("open settings: %w", err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat settings: %w", err)
	}
	if !fi.Mode().IsRegular() || !os.SameFile(pre, fi) {
		return nil, ErrNotRegular
	}
	data, err := io.ReadAll(io.LimitReader(f, maxSettingsBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read settings: %w", err)
	}
	if len(data) > maxSettingsBytes {
		return nil, ErrTooLarge
	}
	return data, nil
}

// fieldValue returns the value at an exact path of ev. With duplicate keys
// the last one wins, as in the agent's own JSON parsing.
func fieldValue(ev Event, path string) (string, bool) {
	for i := len(ev.Fields) - 1; i >= 0; i-- {
		if ev.Fields[i].Path == path {
			return string(ev.Fields[i].Value), true
		}
	}
	return "", false
}

// resolvePath follows symlinks in path, or in its directory when the file
// does not exist yet: a write through a symlink lands on the target.
func resolvePath(path string) string {
	if r, err := filepath.EvalSymlinks(path); err == nil {
		return r
	}
	if r, err := filepath.EvalSymlinks(filepath.Dir(path)); err == nil {
		return filepath.Join(r, filepath.Base(path))
	}
	return path
}

// CheckSettingsEdit reports whether a Write, Edit or MultiEdit of a Claude
// Code settings file would stop Leurre's hook from running (L12, D25). It
// runs in the hook process, so it holds even when the daemon is down. Edits
// that keep the hook are allowed.
func CheckSettingsEdit(ctx context.Context, ev Event, getenv func(string) string) (deny bool) {
	if ev.Kind != ipc.EventPreToolUse {
		return false
	}
	switch ev.Tool {
	case "Write", "Edit", "MultiEdit":
	default:
		return false
	}
	if !ev.HasFilePath {
		// A Write/Edit always names its file; without one, refuse only when
		// the payload was cut and could have hidden it.
		return !ev.Complete
	}
	if len(ev.FilePath) >= maxFilePath {
		return true // cut path: cannot tell which file is edited
	}
	path := ev.FilePath
	// Check the path as given and as resolved: a symlinked directory or
	// file must not hide a settings file (L12).
	if resolved := resolvePath(path); IsSettingsFile(resolved, getenv) {
		path = resolved
	} else if !IsSettingsFile(path, getenv) {
		return false
	}
	if !ev.Complete || ctx.Err() != nil {
		return true // cannot verify the new content
	}
	current, err := readSettings(path)
	if err != nil {
		return true
	}
	before, err := leurreEntries(current)
	if err != nil {
		before = nil // missing or invalid today: the hook does not run from it
	}
	after, ok := editedContent(ev, string(current))
	if !ok {
		return len(before) > 0 // the edit cannot apply; Claude Code fails it too
	}
	// disableAllHooks in any user, project or local settings file switches
	// off the hooks of the others (D25), so it is refused everywhere.
	if disablesAllHooks([]byte(after)) {
		return true
	}
	kept, err := leurreEntries([]byte(after))
	if err != nil {
		return len(before) > 0
	}
	return !keepsEntries(before, kept)
}

// disablesAllHooks reports whether data sets disableAllHooks (exact key) to
// true.
func disablesAllHooks(data []byte) bool {
	var doc map[string]any
	if json.Unmarshal(data, &doc) != nil {
		return false
	}
	b, ok := doc["disableAllHooks"].(bool)
	return ok && b
}

// editedContent applies the tool's edit to current, as Claude Code would.
func editedContent(ev Event, current string) (string, bool) {
	switch ev.Tool {
	case "Write":
		return fieldValue(ev, "tool_input.content")
	case "Edit":
		return applyEdit(ev, current, "tool_input")
	default: // MultiEdit
		out := current
		for i := 0; ; i++ {
			prefix := fmt.Sprintf("tool_input.edits[%d]", i)
			if _, ok := fieldValue(ev, prefix+".old_string"); !ok {
				return out, i > 0
			}
			var ok bool
			if out, ok = applyEdit(ev, out, prefix); !ok {
				return "", false
			}
		}
	}
}

func applyEdit(ev Event, current, prefix string) (string, bool) {
	oldS, ok := fieldValue(ev, prefix+".old_string")
	if !ok || oldS == "" {
		return "", false
	}
	newS, _ := fieldValue(ev, prefix+".new_string")
	n := 1
	if all, _ := fieldValue(ev, prefix+".replace_all"); all == "true" {
		n = -1
	}
	// Claude Code refuses an Edit whose old_string is missing, or found
	// more than once without replace_all. Its matching may be looser than
	// bytes (quote styles): an edit we cannot reproduce exactly counts as
	// not checkable.
	switch c := strings.Count(current, oldS); {
	case c == 0, c > 1 && n == 1:
		return "", false
	}
	return strings.Replace(current, oldS, newS, n), true
}
