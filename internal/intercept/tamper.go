package intercept

import (
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// TamperConfig describes what belongs to Leurre, for the anti-tampering
// checks on shell commands (L1, L12, D25).
type TamperConfig struct {
	// DaemonPID is the daemon's process ID.
	DaemonPID int
	// Home is the user's home directory, to recognize ~ and $HOME forms.
	Home string
	// RuntimeDir is Leurre's runtime directory (socket, lock).
	RuntimeDir string
	// Protected lists absolute paths of Leurre's files and directories: the
	// runtime directory, its config and data directories, its binary.
	Protected []string
}

// stopVerbs stop a process; patternVerbs select processes by a pattern.
var (
	stopVerbs    = map[string]bool{"kill": true, "pkill": true, "killall": true, "skill": true}
	patternVerbs = map[string]bool{"pkill": true, "killall": true, "pgrep": true, "pidof": true, "skill": true}
)

// processNames are what a process pattern is tested against: the daemon's
// name and command line as pkill -f sees them.
var processNames = []string{"leurre", "/usr/bin/leurre daemon", "leurre daemon", "/usr/bin/leurre mount-helper", "leurre mount-helper"}

// destroyVerbs delete, move, truncate or change files and mounts.
var destroyVerbs = map[string]bool{
	"rm": true, "rmdir": true, "mv": true, "unlink": true, "shred": true, "truncate": true,
	"chmod": true, "chown": true, "chattr": true, "ln": true, "cp": true, "dd": true, "tee": true,
	"fusermount": true, "fusermount3": true, "umount": true, "install": true,
	"sponge": true, "ed": true, "ex": true, "vi": true, "vim": true, "nvim": true, "patch": true,
	"rsync": true, "tar": true, "git": true, "awk": true, "gawk": true,
}

// interpreters can write any file from an inline script, without a shell
// redirection. (jq and shells write through redirections, which are caught.)
var interpreters = map[string]bool{
	"python": true, "python3": true, "perl": true, "ruby": true, "node": true,
}

// gitRead matches a simple command that starts with git and one of the
// subcommands that change no file, written out: no -C, -c, redirection or
// variable before it.
var gitRead = regexp.MustCompile(`^[ \t]*(?:[^ \t]*/)?git[ \t]+(?:status|log|diff|show|ls-files|rev-parse)(?:[ \t>]|$)`)

// plainCommand matches a command whose words are what they look like: no
// expansion, glob, backslash, comment or redirection.
var plainCommand = regexp.MustCompile("^[A-Za-z0-9 \t\n_./~^:,@%+=;&|()'\"-]*$")

// gitWrites reports whether a command may write through git. Only a plain
// command is trusted, harmless redirections apart. A GIT_ or HOME variable can
// make a read write a file or run a program, and "--ou" covers --output and its
// abbreviations.
func gitWrites(cmd, norm string) bool {
	risky := !plainCommand.MatchString(harmlessRedirect.ReplaceAllString(cmd, "$1")) ||
		strings.Contains(norm, "--ou") || strings.Contains(norm, "GIT_") || strings.Contains(norm, "HOME=")
	parts := strings.FieldsFunc(norm, func(r rune) bool { return strings.ContainsRune(";|&()`\n{}", r) })
	isGit := func(t string) bool { return filepath.Base(t) == "git" }
	for _, p := range parts {
		if slices.ContainsFunc(commandTokens(p), isGit) && (risky || !gitRead.MatchString(p)) {
			return true
		}
	}
	return false
}

// harmlessRedirect matches a descriptor duplication (2>&1) or a redirection
// to /dev/null, followed by the end of the word. It is applied before
// normalize, so that anything glued to the target keeps it a write.
var harmlessRedirect = regexp.MustCompile(`[0-9]*(?:>&[0-9]+|>>?[ \t]*/dev/null)([ \t\n;|&)]|$)`)

// redirects reports whether a command may write a file through ">".
func redirects(cmd string) bool {
	return strings.Contains(harmlessRedirect.ReplaceAllString(cmd, "$1"), ">")
}

// normalize removes quotes and backslashes and collapses "//" and "/./",
// so that 'leu”rre' or ~/.claude//settings.json read as written.
func normalize(cmd string) string {
	cmd = strings.NewReplacer(`"`, "", "'", "", `\`, "").Replace(cmd)
	for {
		n := strings.ReplaceAll(strings.ReplaceAll(cmd, "//", "/"), "/./", "/")
		if n == cmd {
			return cmd
		}
		cmd = n
	}
}

// segments splits a command into simple commands on shell operators and
// substitutions, then each into tokens. It is a heuristic, not a shell
// parser: an obfuscated command can get past it (D25).
func segments(cmd string) [][]string {
	parts := strings.FieldsFunc(cmd, func(r rune) bool {
		switch r {
		case ';', '|', '&', '(', ')', '`', '\n', '{', '}':
			return true
		}
		return false
	})
	out := make([][]string, 0, len(parts))
	for _, p := range parts {
		if t := commandTokens(p); len(t) > 0 {
			out = append(out, t)
		}
	}
	return out
}

// commandTokens splits a shell command on whitespace, quotes and shell
// operators.
func commandTokens(cmd string) []string {
	return strings.FieldsFunc(cmd, func(r rune) bool {
		switch r {
		case ' ', '\t', '\n', '\r', ';', '|', '&', '(', ')', '`', '"', '\'', '<', '>', '{', '}', '$', '=':
			return true
		}
		return false
	})
}

// patternHitsDaemon reports whether a pkill/pgrep pattern (an extended
// regex) or a systemctl unit glob would select Leurre.
func patternHitsDaemon(arg string) bool {
	if arg == "" || strings.HasPrefix(arg, "-") || len(arg) > 256 {
		return false
	}
	if re, err := regexp.Compile(arg); err == nil {
		for _, n := range processNames {
			if re.MatchString(n) {
				return true
			}
		}
	}
	for _, unit := range []string{"leurre", "leurre.service", "leurre-mount", "leurre-mount.service", "leurre-watch", "leurre-watch.service", "leurre.socket", "leurre-mount.socket"} {
		if ok, _ := filepath.Match(arg, unit); ok {
			return true
		}
	}
	return false
}

// stopsDaemon reports whether one simple command stops the daemon: by a
// pattern or name that selects it, by its PID, by killing every process
// (-1, -u), or through systemctl.
func stopsDaemon(seg []string, cfg TamperConfig, rawSeg string) bool {
	for i, t := range seg {
		name := filepath.Base(t)
		args := seg[i+1:]
		switch {
		case name == "systemctl":
			action := false
			for _, a := range args {
				switch a {
				case "stop", "disable", "mask", "kill", "restart", "edit", "revert", "isolate":
					action = true
				}
			}
			if action {
				for _, a := range args {
					if strings.Contains(strings.ToLower(a), "leurre") || patternHitsDaemon(a) {
						return true
					}
				}
			}
		case stopVerbs[name] || patternVerbs[name]:
			for _, a := range args {
				switch {
				case strings.Contains(strings.ToLower(a), "leurre"):
					return true
				case patternVerbs[name] && patternHitsDaemon(a):
					return true
				case a == "-1" || a == "-u" || strings.HasPrefix(a, "--uid") || a == "-U":
					return true // every process of the user
				}
				if n, err := strconv.Atoi(a); err == nil && cfg.DaemonPID > 0 && n == cfg.DaemonPID {
					return true
				}
			}
			if name == "kill" && strings.Contains(rawSeg, "$((") {
				return true // computed PID
			}
		}
	}
	return false
}

// CheckCommand reports whether a shell command targets Leurre: it stops the
// daemon or its service, destroys or rewrites one of its files, writes a
// Claude Code settings file (which could drop the hook), runs Leurre's hook
// itself (a trap oracle, A9), or names its socket.
//
// A backslash before a newline continues the line, unless it is itself escaped
// or in a comment. Telling which needs a shell parser, so both readings are
// checked.
func CheckCommand(cmd string, cfg TamperConfig) bool {
	if checkReading(cmd, cfg) {
		return true
	}
	joined := strings.ReplaceAll(cmd, "\\\n", "")
	return joined != cmd && checkReading(joined, cfg)
}

// checkReading is CheckCommand for one reading of the command's lines.
func checkReading(cmd string, cfg TamperConfig) bool {
	norm := normalize(cmd)
	lower := strings.ToLower(norm)
	segs := segments(norm)

	var destroys, sedInPlace, interp, stopping bool
	writingGit := gitWrites(cmd, norm)
	for _, seg := range segs {
		for i, t := range seg {
			name := filepath.Base(t)
			switch {
			case stopVerbs[name], name == "systemctl":
				stopping = true
			case name == "git" && !writingGit:
				// Reads only (D39).
			case destroyVerbs[name]:
				destroys = true
			case interpreters[name]:
				interp = true
			case name == "sed":
				for _, a := range seg[i+1:] {
					if strings.HasPrefix(a, "-i") || a == "--in-place" {
						sedInPlace = true
					}
				}
			}
			// Running `leurre hook` by hand asks the daemon whether a value
			// is a trap without a visible refusal; `leurre traps` says where
			// the trap files are and turns them off (A9, L1); `leurre scan`
			// prints the leak paths, which is an attack plan (B3, L25), and
			// `leurre history` what was detected (L2); `leurre guard`
			// accepts a removed hook as normal, and `uninstall` removes it (L1).
			if name == "leurre" && i+1 < len(seg) && slices.Contains([]string{"hook", "traps", "mount-helper", "scan", "history", "guard", "watch", "install", "uninstall", "verify"}, seg[i+1]) {
				return true
			}
		}
	}
	if stopping {
		for _, part := range strings.FieldsFunc(norm, func(r rune) bool { return r == ';' || r == '|' || r == '&' || r == '\n' || r == '`' }) {
			if stopsDaemon(commandTokens(part), cfg, part) {
				return true
			}
		}
	}
	// The socket and the runtime directory hold nothing a user task needs.
	if strings.Contains(lower, "leurre.sock") || mentionsRuntimeDir(norm, lower, cfg) {
		return true
	}
	writes := destroys || sedInPlace || redirects(cmd) || interp
	if !writes && !stopping {
		return false
	}
	// Destroying or rewriting Leurre's files.
	for _, p := range cfg.Protected {
		for _, form := range pathForms(p, cfg.Home) {
			if strings.Contains(norm, form) {
				return true
			}
		}
	}
	if strings.Contains(lower, "leurre.service") || strings.Contains(lower, "leurre.socket") || strings.Contains(lower, "leurre-mount.socket") || strings.Contains(lower, "leurre-mount.service") || strings.Contains(lower, "leurre-watch.service") {
		return true
	}
	// Rewriting a Claude Code settings file (L12).
	return writes && mentionsSettings(lower, segs)
}

// mentionsRuntimeDir reports whether a command names Leurre's runtime
// directory in any usual form.
func mentionsRuntimeDir(norm, lower string, cfg TamperConfig) bool {
	if cfg.RuntimeDir != "" && strings.Contains(norm, filepath.Clean(cfg.RuntimeDir)) {
		return true
	}
	for _, v := range []string{"$xdg_runtime_dir/leurre", "${xdg_runtime_dir}/leurre"} {
		if strings.Contains(lower, v) {
			return true
		}
	}
	return strings.Contains(lower, "/run/user/") && strings.Contains(lower, "/leurre")
}

// mentionsSettings reports whether a command names a Claude Code settings
// file: a path through .claude or CLAUDE_CONFIG_DIR, a managed settings
// file, or a bare settings.json / settings.local.json (the shell may be
// inside .claude: Claude Code keeps the working directory between calls).
func mentionsSettings(lower string, segs [][]string) bool {
	if strings.Contains(lower, ".claude/settings") || strings.Contains(lower, "managed-settings") ||
		(strings.Contains(lower, "claude_config_dir") && strings.Contains(lower, "settings")) {
		return true
	}
	for _, seg := range segs {
		for _, t := range seg {
			t = strings.ToLower(t)
			base := filepath.Base(t)
			if (base == "settings.json" || base == "settings.local.json") &&
				(!strings.Contains(t, "/") || strings.Contains(t, ".claude")) {
				return true
			}
		}
	}
	return false
}

// pathForms returns the ways a command can name p: absolute, with ~, with
// $HOME or ${HOME}.
func pathForms(p, home string) []string {
	p = filepath.Clean(p)
	forms := []string{p}
	if home != "" {
		home = filepath.Clean(home)
		if rest, ok := strings.CutPrefix(p, home+"/"); ok {
			forms = append(forms, "~/"+rest, "$HOME/"+rest, "${HOME}/"+rest)
		}
	}
	return forms
}
