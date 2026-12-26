package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/EleuchAhmed/leurre/internal/fixes"
	"github.com/EleuchAhmed/leurre/internal/intercept"
	"github.com/EleuchAhmed/leurre/internal/ipc"
	"github.com/EleuchAhmed/leurre/internal/system"
	"github.com/EleuchAhmed/leurre/packaging"
)

// Files of a hardened installation (D36).
const (
	systemUnitDir = "/etc/systemd/system"
	userUnitDir   = "/etc/systemd/user"
	sysusersFile  = "/etc/sysusers.d/leurre.conf"
	managedDir    = "/etc/claude-code"
	managedFile   = managedDir + "/managed-settings.d/50-leurre.json"

	sysusersPath = "/usr/bin/systemd-sysusers"
	commandLimit = 30 * time.Second
	watchUnit    = "leurre-watch.service"
)

var systemUnits = []string{"leurre.socket", "leurre-mount.socket", "leurre-mount.service", "leurre.service"}

// systemFiles are the files of Leurre that root writes, besides the managed
// settings.
func systemFiles(root string) []string {
	out := []string{filepath.Join(root, system.ConfigPath)}
	for _, u := range systemUnits {
		out = append(out, filepath.Join(root, systemUnitDir, u))
	}
	return append(out, filepath.Join(root, userUnitDir, watchUnit))
}

// hardenedSetup installs Leurre for one user, as root (D7, D36). It writes in
// /etc only.
type hardenedSetup struct {
	setup
	// Replaced in tests.
	root      string // before every path
	rootUID   uint32
	run       func(ctx context.Context, name string, args ...string) error
	daemonCmd func(ctx context.Context, input string, args ...string) error
	target    system.Config
	name      string // of the user
}

func newHardenedSetup(getenv func(string) string, in io.Reader, out io.Writer, name string) (*hardenedSetup, error) {
	if os.Getuid() != 0 {
		return nil, errors.New("hardened mode writes in /etc: run this with sudo")
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("path of the leurre binary: %w", err)
	}
	unix.Umask(0o022) // Claude Code must be able to read the new directories
	h := &hardenedSetup{
		setup: setup{getenv: getenv, in: in, out: out, exe: exe},
		run:   runCommand,
	}
	h.checkExe = func(p string) error { return checkSystemPath(p, h.rootUID) }
	h.tryHook, h.daemonCmd = h.runHookAsUser, h.runDaemonCommand
	installed, _ := system.From(getenv)
	if name == "" {
		name = os.Getenv("SUDO_USER")
	}
	switch {
	case name != "" && name != "root":
		u, err := user.Lookup(name)
		if err != nil {
			return nil, fmt.Errorf("the user to protect: %w", err)
		}
		if h.target, err = targetOf(u); err != nil {
			return nil, err
		}
		h.name = u.Username
	case installed.UID != 0:
		h.target, h.name = installed, strconv.Itoa(int(installed.UID))
	default:
		return nil, errors.New("which user should be protected? Use --user <name>")
	}
	return h, h.prepare()
}

func targetOf(u *user.User) (system.Config, error) {
	uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
	if err := errors.Join(err1, err2); err != nil || uid == 0 || uid == math.MaxUint32 {
		return system.Config{}, errors.New("the user to protect must be a normal user, not root")
	}
	if !exeRE.MatchString(u.HomeDir) {
		return system.Config{}, errors.New("the home directory has characters that systemd would interpret")
	}
	return system.New(uint32(uid), uint32(gid), filepath.Clean(u.HomeDir)), nil
}

func (h *hardenedSetup) prepare() error {
	h.home = "/" // paths are shown in full
	h.dataDir = filepath.Join(h.root, filepath.Dir(system.ConfigPath))
	h.settings = filepath.Join(h.root, managedFile)
	var err error
	h.journal, err = fixes.OpenJournal(h.dataDir)
	return err //nolint:wrapcheck // already described
}

// checkSystemPath requires a file that only root can replace: neither it nor
// a directory above it is writable by others, and every user can reach it.
func checkSystemPath(p string, root uint32) error {
	const how = "; install it with `sudo install -o root -g root -m 755 leurre /usr/local/bin/leurre` and run that one"
	if filepath.Base(p) != "leurre" || !exeRE.MatchString(p) {
		return errors.New("the binary must be named leurre, on a plain path" + how)
	}
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		return fmt.Errorf("the leurre binary: %w", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != root || st.Mode&0o022 != 0 || st.Mode&0o005 != 0o005 {
		return errors.New("the binary must belong to root and be writable by root only" + how)
	}
	return checkSystemDirs(filepath.Dir(p), root)
}

// checkSystemDirs checks the existing directories from dir up to "/".
func checkSystemDirs(dir string, root uint32) error {
	for d := dir; ; d = filepath.Dir(d) {
		var st unix.Stat_t
		err := unix.Lstat(d, &st)
		switch {
		case errors.Is(err, unix.ENOENT):
		case err != nil:
			return fmt.Errorf("%s: %w", d, err)
		case st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != root || st.Mode&0o022 != 0:
			return fmt.Errorf("%s must be a directory that only root can write", d)
		case st.Mode&0o001 == 0:
			return fmt.Errorf("%s must be open to every user (mode 755)", d)
		}
		if d == "/" {
			return nil
		}
	}
}

func runCommand(ctx context.Context, name string, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, commandLimit)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // fixed programs and arguments
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%s %s: %w: %s", filepath.Base(name), strings.Join(args, " "), err, plainLine(out))
	}
	return nil
}

// systemText is a packaged file with its placeholders filled in, without the
// comments.
func systemText(name, exe string, c system.Config) ([]byte, error) {
	b, err := fs.ReadFile(packaging.System, "system/"+name)
	if err != nil {
		return nil, fmt.Errorf("packaged file: %w", err)
	}
	fill := strings.NewReplacer("@UID@", strconv.FormatUint(uint64(c.UID), 10), "@HOME@", c.Home, "@EXE@", exe)
	var out strings.Builder
	for l := range strings.Lines(string(b)) {
		if !strings.HasPrefix(l, "#") && (l != "\n" || out.Len() > 0) {
			out.WriteString(fill.Replace(l))
		}
	}
	return []byte(out.String()), nil
}

// plan prepares every file but the managed settings. The description comes
// first, because the daemon needs it.
func (h *hardenedSetup) plan(ctx context.Context) ([]fixes.Change, error) {
	desc, err := h.target.Encode()
	if err != nil {
		return nil, err //nolint:wrapcheck // already described
	}
	type file struct {
		path string
		text []byte
	}
	files := []file{{system.ConfigPath, desc}}
	add := func(path, name string) error {
		text, err := systemText(name, h.exe, h.target)
		files = append(files, file{path, text})
		return err
	}
	errs := []error{add(sysusersFile, "sysusers.conf")}
	for _, u := range systemUnits {
		errs = append(errs, add(filepath.Join(systemUnitDir, u), u))
	}
	errs = append(errs, add(filepath.Join(userUnitDir, watchUnit), watchUnit))
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	var out []fixes.Change
	for _, f := range files {
		c, err := h.planFile(ctx, filepath.Join(h.root, f.path), f.text)
		if err != nil {
			return nil, err
		}
		if c.Needed() {
			out = append(out, c)
		}
	}
	return out, nil
}

func (h *hardenedSetup) planFile(ctx context.Context, path string, text []byte) (fixes.Change, error) {
	if err := checkSystemDirs(filepath.Dir(path), h.rootUID); err != nil {
		return fixes.Change{}, err
	}
	c, err := fixes.PlanShared(ctx, path, func([]byte) ([]byte, error) { return text, nil })
	if err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// checkManaged refuses to install a hook that another managed file switches
// off: no other settings file can do it (verified, D36).
func (h *hardenedSetup) checkManaged() error {
	dir := filepath.Join(h.root, managedDir)
	files := []string{filepath.Join(dir, "managed-settings.json")}
	more, err := filepath.Glob(filepath.Join(dir, "managed-settings.d", "*.json"))
	if err != nil {
		return fmt.Errorf("managed settings: %w", err)
	}
	for _, f := range append(files, more...) {
		b, err := readRegular(f, maxReport)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("managed settings: %w", err)
		}
		if s, err := intercept.ReadHooks(b); err == nil && s.DisablesAll {
			return fmt.Errorf("%s has disableAllHooks: Leurre's hook would never run", f)
		}
	}
	return nil
}

func (h *hardenedSetup) install(ctx context.Context, dry bool) error {
	exe, err := filepath.EvalSymlinks(h.exe)
	if err != nil {
		return fmt.Errorf("the leurre binary: %w", err)
	}
	h.exe = exe
	if err := h.checkExe(h.exe); err != nil {
		return err
	}
	if old, ok := system.From(h.getenv); ok && old.UID != h.target.UID {
		return fmt.Errorf("already installed for user %d: run `sudo leurre uninstall` first", old.UID)
	}
	for _, u := range units {
		if _, err := os.Lstat(filepath.Join(h.root, h.target.Home, ".config", "systemd", "user", u)); err == nil {
			return fmt.Errorf("the standard mode is installed for %s: run `leurre uninstall` as that user first", h.name)
		}
	}
	if err := h.checkManaged(); err != nil {
		return err
	}
	changes, err := h.plan(ctx)
	if err != nil {
		return err
	}
	settings, err := fixes.ManagedSettings(h.exe)
	if err != nil {
		return err //nolint:wrapcheck // already described
	}
	hook, err := h.planFile(ctx, h.settings, settings)
	if err != nil {
		return err
	}

	if err := h.say("Hardened mode for user %s. An AI agent of this user can then neither stop Leurre, nor read its key, nor remove its hook.\n\n"+
		"The daemon runs as a new system user, %s. It can READ every file of this machine, to watch the agents' configuration.\n"+
		"It has no network access and writes only in /var/lib/leurre. Nothing of Leurre keeps running as root.\n\n"+
		"STEP 1 OF 2 · The services\n\n", h.name, system.User); err != nil {
		return err
	}
	for _, c := range changes {
		if err := h.say("%s\n%s\n", c.Path, c.Preview(c.After)); err != nil {
			return err
		}
	}
	if len(changes) == 0 {
		if err := h.say("The files are already in place.\n\n"); err != nil {
			return err
		}
	}
	showHook := func() error {
		if err := h.say("STEP 2 OF 2 · Claude Code's hook, in the managed settings of this machine\n\n"); err != nil {
			return err
		}
		if !hook.Needed() {
			return h.say("The hook is already in %s.\n\n", hook.Path)
		}
		return h.say("Before each tool call and at the end of each response, Claude Code will run Leurre. Users cannot remove it.\n"+
			"If Leurre does not answer, commands and web calls are refused until it does. Other users of this machine are not affected.\n\n%s\n%s\n", hook.Path, hook.Preview(hook.After))
	}
	if dry {
		return errors.Join(showHook(), h.say("Nothing was changed (--dry-run).\n"))
	}
	no, err := h.ask(fmt.Sprintf("Write these files, create the system user %s, and start the services now and at each boot?", system.User))
	if err != nil {
		return err
	}
	if no {
		return errNotConfirmed
	}
	if err := h.start(ctx, changes); err != nil {
		return fmt.Errorf("%w (the hook was not installed; undo with `sudo leurre uninstall`)", err)
	}

	if err := showHook(); err != nil {
		return err
	}
	if hook.Needed() {
		no, err := h.ask("Write this file?")
		if err != nil {
			return err
		}
		if no {
			return errors.New("the hook was not confirmed: the daemon runs, but Claude Code's calls are not checked")
		}
		if err := h.journal.Apply(ctx, hook); err != nil {
			return fmt.Errorf("%s: %w", hook.Path, err)
		}
	}
	if len(changes) > 0 || hook.Needed() {
		// Root has just agreed to these files.
		if err := h.accept(ctx); err != nil {
			return err
		}
	}
	if err := h.tryHook(ctx); err != nil {
		return fmt.Errorf("the hook is installed but does not work, and Claude Code may block its tools (undo with `sudo leurre uninstall`): %w", err)
	}
	return h.say("Installed. The daemon answers and the hook works; open Claude Code sessions use it too.\n" +
		"Alerts are shown on the desktop from the next login.\n" +
		"Next: `sudo leurre traps enable` places the trap files, `sudo leurre scan` shows the leak paths.\n" +
		"Undo at any time with `sudo leurre uninstall`.\n")
}

func (h *hardenedSetup) start(ctx context.Context, changes []fixes.Change) error {
	// Made here, open to every user: the journal would make it private.
	if err := os.MkdirAll(h.dataDir, 0o755); err != nil { //nolint:gosec // the hook of the user reads system.json
		return fmt.Errorf("create directory: %w", err)
	}
	for _, c := range changes {
		if err := h.journal.Apply(ctx, c); err != nil {
			return fmt.Errorf("%s: %w", c.Path, err)
		}
	}
	services := []string{"leurre.service", "leurre-mount.service"}
	sockets := []string{"leurre.socket", "leurre-mount.socket"}
	for _, args := range [][]string{
		{sysusersPath, sysusersFile},
		{systemctlPath, "daemon-reload"},
		append([]string{systemctlPath, "stop"}, append(services, sockets...)...), // a socket cannot restart under its service
		append([]string{systemctlPath, "enable"}, append([]string{"leurre.service"}, sockets...)...),
		append([]string{systemctlPath, "start"}, append(sockets, "leurre.service")...),
		{systemctlPath, "--global", "enable", watchUnit},
	} {
		if err := h.run(ctx, args[0], args[1:]...); err != nil {
			return err
		}
	}
	h.getenv = h.target.Getenv(h.getenv, 0)
	return h.waitDaemon(ctx)
}

func (h *hardenedSetup) accept(ctx context.Context) error {
	if err := h.daemonCmd(ctx, "yes\n", "guard", "accept"); err != nil {
		return fmt.Errorf("the change is done, but it will raise an alert (`sudo leurre guard accept`): %w", err)
	}
	return nil
}

// runDaemonCommand runs a Leurre command as the daemon's user.
func (h *hardenedSetup) runDaemonCommand(ctx context.Context, input string, args ...string) error {
	r, w, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("pipe: %w", err)
	}
	defer func() { _ = r.Close() }()
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		return errors.Join(err, w.Close())
	}
	defer func() { _ = null.Close() }()
	_, err = w.WriteString(input) // smaller than a pipe holds
	if err := errors.Join(err, w.Close()); err != nil {
		return fmt.Errorf("pipe: %w", err)
	}
	return runAsDaemon(ctx, args, r, null, os.Stderr)
}

// runHookAsUser calls the hook as Claude Code will, as the protected user.
func (h *hardenedSetup) runHookAsUser(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	as := &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: h.target.UID, Gid: h.target.GID}}
	see := exec.CommandContext(ctx, "/usr/bin/cat", h.settings) //nolint:gosec // our own file
	see.SysProcAttr = as
	if err := see.Run(); err != nil {
		return fmt.Errorf("%s cannot read %s: %w", h.name, h.settings, err)
	}
	cmd := exec.CommandContext(ctx, h.exe, "hook", "claude-code", "pre-tool-use", "--system") //nolint:gosec // our own binary, checked by checkSystemPath
	cmd.SysProcAttr, cmd.Dir = as, "/"
	cmd.Env = []string{"HOME=" + h.target.Home, "PATH=/usr/bin:/bin"}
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

func (h *hardenedSetup) uninstall(ctx context.Context) error {
	if _, ok := system.From(h.getenv); ok {
		if st, err := h.status(ctx); err == nil && st.TrapFiles != ipc.TrapFilesOff {
			return errors.New("trap files are on: run `sudo leurre traps disable`, then `sudo systemctl restart leurre`, so that no decoy stays behind")
		}
	}
	remove := func([]byte) ([]byte, error) { return nil, nil }
	hook, err := h.journal.Undo(ctx, h.settings, remove)
	if err != nil {
		return fmt.Errorf("%s: %w", h.settings, err)
	}
	var changes []fixes.Change
	paths := append(systemFiles(h.root)[1:], filepath.Join(h.root, sysusersFile), filepath.Join(h.root, system.ConfigPath)) // the description last
	for _, p := range paths {
		c, err := h.journal.Undo(ctx, p, remove)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		if c.Needed() {
			changes = append(changes, c)
		}
	}
	if !hook.Needed() && len(changes) == 0 {
		return h.say("Hardened mode is not installed.\n")
	}
	if err := h.say("This stops Leurre's services and removes:\n"); err != nil {
		return err
	}
	for _, c := range append([]fixes.Change{hook}, changes...) {
		if !c.Needed() {
			continue
		}
		what := ""
		if c.After != nil {
			what = " (the former file is put back)"
		}
		if err := h.say("  %s%s\n", c.Path, what); err != nil {
			return err
		}
	}
	no, err := h.ask("Claude Code's calls will no longer be checked. Continue?")
	if err != nil {
		return err
	}
	if no {
		return errNotConfirmed
	}
	// The hook first: without a daemon, it would block tools.
	if hook.Needed() {
		if err := h.journal.Undone(ctx, hook); err != nil {
			return fmt.Errorf("%s: %w", hook.Path, err)
		}
	}
	if len(changes) > 0 {
		if _, ok := system.From(h.getenv); ok {
			if err := h.accept(ctx); err != nil {
				return err
			}
		}
		stop := [][]string{
			{systemctlPath, "--global", "disable", watchUnit},
			append([]string{systemctlPath, "disable", "--now"}, systemUnits...),
		}
		for _, args := range stop {
			if err := h.run(ctx, args[0], args[1:]...); err != nil {
				return err
			}
		}
		for _, c := range changes {
			if err := h.journal.Undone(ctx, c); err != nil {
				return fmt.Errorf("%s: %w", c.Path, err)
			}
		}
		if err := h.run(ctx, systemctlPath, "daemon-reload"); err != nil {
			return err
		}
	}
	h.journal.Clean()
	return h.say("Uninstalled. The history and keys stay in /var/lib/leurre, with the system user %s. To erase them:\n"+
		"  sudo rm -r /var/lib/leurre && sudo userdel %s\n", system.User, system.User)
}
