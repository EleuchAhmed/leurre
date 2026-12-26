package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"

	"github.com/EleuchAhmed/leurre/internal/fixes"
	"github.com/EleuchAhmed/leurre/internal/graph"
	"github.com/EleuchAhmed/leurre/internal/ipc"
	"github.com/EleuchAhmed/leurre/internal/keys"
	"github.com/EleuchAhmed/leurre/internal/report"
	"github.com/EleuchAhmed/leurre/internal/store"
	"github.com/EleuchAhmed/leurre/internal/system"
	"github.com/EleuchAhmed/leurre/packaging"
)

const (
	systemctlPath  = "/usr/bin/systemctl"
	systemctlLimit = 30 * time.Second
	daemonWait     = 10 * time.Second
	packagedExe    = "/usr/bin/leurre" // in the unit files
	maxReport      = 16 << 20
)

// setup installs and removes Leurre in the user's account (D7, D35). Every
// write is shown first and needs a "yes".
type setup struct {
	getenv func(string) string
	in     io.Reader
	out    io.Writer
	exe    string
	// Replaced in tests.
	systemctl func(ctx context.Context, args ...string) error
	tryHook   func(ctx context.Context) error
	checkExe  func(exe string) error

	home, dataDir, settings string
	journal                 *fixes.Journal
}

func newInstallCmd(getenv func(string) string) *cobra.Command {
	var dry, hardened bool
	var user string
	cmd := &cobra.Command{
		Use:   "install",
		Short: "Install the daemon and the Claude Code hook, after confirmation",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if user != "" && !hardened {
				return errors.New("install: --user goes with --hardened")
			}
			var err error
			if hardened {
				var h *hardenedSetup
				if h, err = newHardenedSetup(getenv, cmd.InOrStdin(), cmd.OutOrStdout(), user); err == nil {
					err = h.install(cmd.Context(), dry)
				}
			} else {
				var s *setup
				if s, err = newSetup(getenv, cmd.InOrStdin(), cmd.OutOrStdout()); err == nil {
					err = s.install(cmd.Context(), dry)
				}
			}
			if err != nil {
				return fmt.Errorf("install: %w", err)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&dry, "dry-run", false, "show the changes and stop")
	cmd.Flags().BoolVar(&hardened, "hardened", false, "run the daemon as a system user, so that an agent cannot stop it or remove the hook (needs sudo)")
	cmd.Flags().StringVar(&user, "user", "", "with --hardened: the user to protect (default: the one who called sudo)")
	return cmd
}

func newUninstallCmd(getenv func(string) string) *cobra.Command {
	return &cobra.Command{
		Use:   "uninstall",
		Short: "Remove the Claude Code hook and the daemon, after confirmation",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var err error
			if os.Getuid() == 0 {
				var h *hardenedSetup
				if h, err = newHardenedSetup(getenv, cmd.InOrStdin(), cmd.OutOrStdout(), ""); err == nil {
					err = h.uninstall(cmd.Context())
				}
			} else {
				var s *setup
				if s, err = newSetup(getenv, cmd.InOrStdin(), cmd.OutOrStdout()); err == nil {
					err = s.uninstall(cmd.Context())
				}
			}
			if err != nil {
				return fmt.Errorf("uninstall: %w", err)
			}
			return nil
		},
	}
}

func newSetup(getenv func(string) string, in io.Reader, out io.Writer) (*setup, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("path of the leurre binary: %w", err)
	}
	s := &setup{getenv: getenv, in: in, out: out, exe: exe, systemctl: systemctl, checkExe: checkExe}
	s.tryHook = s.runInstalledHook
	return s, s.prepare()
}

func (s *setup) prepare() error {
	s.home, s.dataDir = filepath.Clean(s.getenv("HOME")), keys.DataDir(s.getenv)
	if !filepath.IsAbs(s.home) || s.dataDir == "" {
		return errors.New("HOME must be an absolute path")
	}
	if os.Getuid() == 0 {
		return errors.New("run this as yourself, not as root")
	}
	if _, hardened := system.From(s.getenv); hardened {
		return errors.New("already installed in hardened mode: use `sudo leurre install --hardened` or `sudo leurre uninstall`")
	}
	config := filepath.Join(s.home, ".claude")
	if dir := s.getenv("CLAUDE_CONFIG_DIR"); filepath.IsAbs(dir) {
		config = filepath.Clean(dir)
	}
	s.settings = filepath.Join(config, "settings.json")
	var err error
	s.journal, err = fixes.OpenJournal(s.dataDir)
	return err //nolint:wrapcheck // already described
}

// systemctl acts on the user's own services only.
func systemctl(ctx context.Context, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, systemctlLimit)
	defer cancel()
	out, err := exec.CommandContext(ctx, systemctlPath, append([]string{"--user"}, args...)...).CombinedOutput() //nolint:gosec // fixed program and arguments
	if err != nil {
		return fmt.Errorf("systemctl --user %s: %w: %s", strings.Join(args, " "), err, plainLine(out))
	}
	return nil
}

// plainLine keeps one printable line of a program's output.
func plainLine(b []byte) string {
	line, _, _ := strings.Cut(strings.TrimSpace(string(b)), "\n")
	return strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return -1
		}
		return r
	}, line[:min(len(line), 300)])
}

var exeRE = regexp.MustCompile(`^/[A-Za-z0-9/_.+@-]+$`)

// checkExe refuses a binary that will not stay there, or that others can
// replace: Claude Code and systemd will run this path from now on.
func checkExe(exe string) error {
	const where = "; put it in ~/.local/bin or /usr/local/bin and run that one"
	var st unix.Stat_t
	if err := unix.Lstat(exe, &st); err != nil {
		return fmt.Errorf("the leurre binary: %w", err)
	}
	switch {
	case filepath.Base(exe) != "leurre":
		return errors.New("the binary must be named leurre" + where)
	case !exeRE.MatchString(exe):
		return errors.New("the path of the binary has characters that systemd would interpret" + where)
	case strings.HasPrefix(exe, "/tmp/") || strings.HasPrefix(exe, "/var/tmp/") || strings.HasPrefix(exe, "/run/") || strings.HasPrefix(exe, "/dev/"):
		return errors.New("the binary is in a temporary directory" + where)
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		return errors.New("the binary is not a regular file" + where)
	case int(st.Uid) != os.Getuid() && st.Uid != 0:
		return errors.New("the binary belongs to another user" + where)
	case st.Mode&0o022 != 0:
		return errors.New("other users can write to the binary" + where)
	}
	return nil
}

// unitVars move Leurre's or Claude Code's directories. The daemon does not
// get the environment of the user's shell.
var unitVars = []string{"CLAUDE_CONFIG_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME"}

// unitText is a packaged unit for exe, without the comments.
func unitText(name, exe string, getenv func(string) string) ([]byte, error) {
	b, err := fs.ReadFile(packaging.Units, "systemd/"+name)
	if err != nil {
		return nil, fmt.Errorf("unit: %w", err)
	}
	var out strings.Builder
	for l := range strings.Lines(string(b)) {
		if !strings.HasPrefix(l, "#") && (l != "\n" || out.Len() > 0) {
			out.WriteString(strings.Replace(l, "ExecStart="+packagedExe+" ", "ExecStart="+exe+" ", 1))
		}
		if l != "[Service]\n" {
			continue
		}
		for _, k := range unitVars {
			v := getenv(k)
			if !filepath.IsAbs(v) {
				continue // unset, or ignored by Leurre too
			}
			if !exeRE.MatchString(v) {
				return nil, fmt.Errorf("%s has characters that systemd would interpret", k)
			}
			out.WriteString("Environment=" + k + "=" + v + "\n")
		}
	}
	return []byte(out.String()), nil
}

func (s *setup) say(format string, args ...any) error {
	if _, err := fmt.Fprintf(s.out, format, args...); err != nil {
		return fmt.Errorf("output: %w", err)
	}
	return nil
}

// ask shows a question. no is true when the user refused.
func (s *setup) ask(question string) (no bool, err error) {
	if err := s.say("%s Type yes to continue: ", question); err != nil {
		return false, err
	}
	err = confirm(s.in)
	if errors.Is(err, errNotConfirmed) {
		return true, s.say("\n")
	}
	return false, errors.Join(err, s.say("\n"))
}

func (s *setup) unitPath(name string) string {
	return filepath.Join(s.home, ".config", "systemd", "user", name)
}

func (s *setup) install(ctx context.Context, dry bool) error {
	exe, err := filepath.EvalSymlinks(s.exe)
	if err != nil {
		return fmt.Errorf("the leurre binary: %w", err)
	}
	s.exe = exe
	if err := s.checkExe(s.exe); err != nil {
		return err
	}
	var changes []fixes.Change
	for _, name := range units {
		text, err := unitText(name, s.exe, s.getenv)
		if err != nil {
			return err
		}
		c, err := fixes.Plan(ctx, s.unitPath(name), func([]byte) ([]byte, error) { return text, nil })
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if c.Needed() {
			changes = append(changes, c)
		}
	}
	// Prepared before anything is written: a settings file that cannot be
	// changed must stop the installation, not half of it.
	hook, err := s.planHook(ctx)
	if err != nil {
		return err
	}

	if err := s.say("STEP 1 OF 2 · Leurre's services, for your user only\n\n"); err != nil {
		return err
	}
	for _, c := range changes {
		if err := s.say("%s\n%s\n", s.short(c.Path), c.Preview(c.After)); err != nil {
			return err
		}
	}
	if len(changes) == 0 {
		if err := s.say("The service files are already in place.\n\n"); err != nil {
			return err
		}
	}
	if dry {
		if err := s.showHook(hook); err != nil {
			return err
		}
		return s.say("Nothing was changed (--dry-run).\n")
	}
	no, err := s.ask("Write these files, then start the services now and at each login?")
	switch {
	case err != nil:
		return err
	case no:
		if err := s.say("Services skipped.\n\n"); err != nil {
			return err
		}
	default:
		for _, c := range changes {
			if err := s.journal.Apply(ctx, c); err != nil {
				return fmt.Errorf("%s: %w", s.short(c.Path), err)
			}
		}
		for _, args := range [][]string{{"daemon-reload"}, append([]string{"enable"}, units...), append([]string{"restart"}, units...)} {
			if err := s.systemctl(ctx, args...); err != nil {
				return fmt.Errorf("%w (the hook was not installed; undo with `leurre uninstall`)", err)
			}
		}
	}
	// The hook blocks tools when nobody answers it (D25).
	if err := s.waitDaemon(ctx); err != nil {
		return fmt.Errorf("the hook was not installed, because it would block Claude Code's tools: %w", err)
	}

	if err := s.showHook(hook); err != nil {
		return err
	}
	if hook.Needed() {
		no, err := s.ask("Write this file? A backup is kept.")
		if err != nil {
			return err
		}
		if no {
			return errors.New("the hook was not confirmed: the daemon runs, but Claude Code's calls are not checked")
		}
		if err := s.journal.Apply(ctx, hook); err != nil {
			return fmt.Errorf("%s: %w", s.short(hook.Path), err)
		}
		// The user has just agreed to these entries.
		if err := s.forget(ctx); err != nil {
			return err
		}
	}
	if err := s.tryHook(ctx); err != nil {
		return fmt.Errorf("the hook is installed but does not work, and Claude Code may block its tools (undo with `leurre uninstall`): %w", err)
	}
	return s.say("Installed. The daemon answers and the hook works; open Claude Code sessions use it too.\n" +
		"Next: `leurre traps enable` places the trap files, `leurre scan` shows the leak paths.\n" +
		"Undo at any time with `leurre uninstall`.\n")
}

func (s *setup) short(p string) string {
	if rest, ok := strings.CutPrefix(p, s.home+"/"); ok {
		return "~/" + rest
	}
	return p
}

func (s *setup) planHook(ctx context.Context) (fixes.Change, error) {
	c, err := fixes.Plan(ctx, s.settings, func(b []byte) ([]byte, error) { return fixes.AddHooks(b, s.exe) })
	if err != nil {
		return c, fmt.Errorf("%s: %w", s.short(s.settings), err)
	}
	return c, nil
}

func (s *setup) showHook(c fixes.Change) error {
	if err := s.say("STEP 2 OF 2 · Claude Code's hook\n\n"); err != nil {
		return err
	}
	if !c.Needed() {
		return s.say("The hook is already in %s.\n\n", s.short(c.Path))
	}
	ours, err := s.hookLines()
	if err != nil {
		return err
	}
	return s.say("Before each tool call and at the end of each response, Claude Code will run:\n  %s hook claude-code …\n"+
		"If Leurre does not answer, commands and web calls are refused until it does.\n\n%s\n%s\n", s.exe, s.short(c.Path), c.Preview(ours))
}

// hookLines is every line that belongs to Leurre in a settings file.
func (s *setup) hookLines() ([]byte, error) {
	b, err := fixes.AddHooks(nil, s.exe)
	if err != nil {
		return nil, err //nolint:wrapcheck // already described
	}
	return b, nil
}

func (s *setup) status(ctx context.Context) (*ipc.Status, error) {
	paths, err := ipc.ResolvePaths(s.getenv)
	if err != nil {
		return nil, err //nolint:wrapcheck // already described
	}
	ctx, cancel := context.WithTimeout(ctx, statusTimeout)
	defer cancel()
	resp, err := paths.Call(ctx, ipc.Request{Type: ipc.TypeStatus})
	if err != nil {
		return nil, err //nolint:wrapcheck // already described
	}
	if resp.Status == nil {
		return nil, ipc.ErrMalformed
	}
	return resp.Status, nil
}

func (s *setup) waitDaemon(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, daemonWait)
	defer cancel()
	for {
		_, err := s.status(ctx)
		if err == nil || !errors.Is(err, ipc.ErrDaemonNotRunning) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func (s *setup) forget(ctx context.Context) error {
	if _, err := os.Lstat(filepath.Join(s.dataDir, store.FileName)); err != nil { //nolint:gosec // the directory comes from the caller's own environment, or is fixed (D36)
		return nil // no store, no baseline
	}
	if err := forgetBaseline(ctx, s.getenv, s.dataDir); err != nil {
		return fmt.Errorf("the change is done, but it will raise an alert (`leurre guard accept`): %w", err)
	}
	return nil
}

// harmlessCall is an event that Leurre has no objection to.
const harmlessCall = `{"hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": {"file_path": "/nonexistent"}}`

// runInstalledHook sends a harmless read to the installed binary, as Claude
// Code would: no objection is an empty answer.
func (s *setup) runInstalledHook(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.exe, "hook", "claude-code", "pre-tool-use") //nolint:gosec // our own binary, checked by checkExe
	cmd.Stdin = strings.NewReader(harmlessCall)
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("run the hook: %w", err)
	}
	if len(out) > 0 {
		return fmt.Errorf("the hook answered: %s", plainLine(out))
	}
	return nil
}

func (s *setup) uninstall(ctx context.Context) error {
	if st, err := s.status(ctx); err == nil && st.TrapFiles != ipc.TrapFilesOff {
		return errors.New("trap files are on: run `leurre traps disable` first, so that no decoy stays behind")
	}
	hook, err := s.journal.Undo(ctx, s.settings, fixes.RemoveHooks)
	if err != nil {
		return fmt.Errorf("%s: %w", s.short(s.settings), err)
	}
	if hook.Needed() {
		ours, err := s.hookLines()
		if err != nil {
			return err
		}
		if err := s.say("STEP 1 OF 2 · Claude Code's hook\n\n%s\n%s\n", s.short(hook.Path), hook.Preview(ours)); err != nil {
			return err
		}
		no, err := s.ask("Remove these lines? Claude Code's calls will no longer be checked.")
		if err != nil {
			return err
		}
		if no { // without the daemon, the hook would block tools
			return errNotConfirmed
		}
		if err := s.journal.Undone(ctx, hook); err != nil {
			return fmt.Errorf("%s: %w", s.short(hook.Path), err)
		}
	} else if err := s.say("STEP 1 OF 2 · Leurre's hook is not in %s.\n\n", s.short(s.settings)); err != nil {
		return err
	}

	var changes []fixes.Change
	for _, name := range units {
		c, err := s.journal.Undo(ctx, s.unitPath(name), func([]byte) ([]byte, error) { return nil, nil })
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if c.Needed() {
			changes = append(changes, c)
		}
	}
	if len(changes) == 0 {
		return errors.Join(s.forget(ctx), s.say("STEP 2 OF 2 · Leurre's service files are not installed.\n\n"+
			"Your history and keys stay in %s: delete that directory to erase them.\n", s.short(s.dataDir)))
	}
	if err := s.say("STEP 2 OF 2 · Leurre's services\n\nStop them and delete:\n"); err != nil {
		return err
	}
	for _, c := range changes {
		what := ""
		if c.After != nil {
			what = " (your former file is put back)"
		}
		if err := s.say("  %s%s\n", s.short(c.Path), what); err != nil {
			return err
		}
	}
	no, err := s.ask("Continue?")
	if err != nil {
		return err
	}
	if no {
		return errors.Join(s.forget(ctx), s.say("The services were kept.\n"))
	}
	if err := s.systemctl(ctx, append([]string{"disable", "--now"}, units...)...); err != nil {
		return err
	}
	for _, c := range changes {
		if err := s.journal.Undone(ctx, c); err != nil {
			return fmt.Errorf("%s: %w", s.short(c.Path), err)
		}
	}
	if err := errors.Join(s.systemctl(ctx, "daemon-reload"), s.forget(ctx)); err != nil {
		return err
	}
	return s.say("Uninstalled. Your history and keys stay in %s: delete that directory to erase them.\n", s.short(s.dataDir))
}

func newVerifyCmd(getenv func(string) string) *cobra.Command {
	return &cobra.Command{
		Use:   "verify <scan.json>",
		Short: "Check which leak paths of an earlier `leurre scan --format json` are closed",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := verify(cmd.Context(), getenv, "", args[0], cmd.OutOrStdout()); err != nil {
				return fmt.Errorf("verify: %w", err)
			}
			return nil
		},
	}
}

func verify(ctx context.Context, getenv func(string) string, systemRoot, file string, out io.Writer) error {
	before, err := readReport(file)
	if err != nil {
		return err
	}
	now, err := scan(ctx, getenv, systemRoot)
	if err != nil {
		return err
	}
	var b strings.Builder
	counts := map[fixes.State]int{}
	for _, v := range fixes.Compare(before, now.Map.Paths) {
		counts[v.State]++
		fmt.Fprintf(&b, "%-7s %s · %s\n", strings.ToUpper(string(v.State)), report.Plain(v.Path.ID), stepsText(v.Path))
		for _, p := range v.Left {
			fmt.Fprintf(&b, "        still possible: %s · %s\n", p.ID, stepsText(p))
		}
	}
	fmt.Fprintf(&b, "\n%d closed, %d moved to another channel, %d weaker, %d open, %d new\n",
		counts[fixes.Closed], counts[fixes.Moved], counts[fixes.Weaker], counts[fixes.Open], counts[fixes.New])
	b.WriteString("Closed means that the configuration no longer gives these agents all three elements. It is deduced from files, with the blind spots listed by `leurre scan`.\n")
	unread := 0
	for _, inv := range now.Inventories {
		unread += len(inv.Warnings)
	}
	if unread > 0 {
		fmt.Fprintf(&b, "NOT PROVEN: %d file(s) or value(s) could not be read (see `leurre scan`). A path can look closed because of that.\n", unread)
	}
	if _, err := io.WriteString(out, b.String()); err != nil {
		return fmt.Errorf("output: %w", err)
	}
	return nil
}

func stepsText(p graph.Path) string {
	var out []string
	for _, s := range p.Steps {
		out = append(out, string(s.Element)+" by "+s.Channel)
	}
	return report.Plain(strings.Join(out, ", "))
}

func readRegular(file string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(file, os.O_RDONLY|unix.O_NONBLOCK, 0) //nolint:gosec // named by the user, or a fixed system path
	if err != nil {
		return nil, err //nolint:wrapcheck // the caller adds the context
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = errors.New("too large")
	}
	return data, err //nolint:wrapcheck // the caller adds the context
}

// readReport reads the paths of a JSON report. It only comes back as text,
// but anyone may have written it.
func readReport(file string) ([]graph.Path, error) {
	data, err := readRegular(file, maxReport)
	if err != nil {
		return nil, fmt.Errorf("read the report: %w", err)
	}
	var doc struct {
		SchemaVersion int          `json:"schema_version"`
		Paths         []graph.Path `json:"paths"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return nil, errors.New("not a report of `leurre scan --format json`")
	}
	if doc.SchemaVersion != report.SchemaVersion {
		return nil, fmt.Errorf("schema version %d is not supported, want %d", doc.SchemaVersion, report.SchemaVersion)
	}
	if slices.ContainsFunc(doc.Paths, func(p graph.Path) bool { return p.ID == "" || len(p.Steps) == 0 }) {
		return nil, errors.New("not a report of `leurre scan --format json`")
	}
	return doc.Paths, nil
}
