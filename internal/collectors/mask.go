package collectors

import (
	"path"
	"regexp"
	"strings"
	"unicode"
)

// masked replaces what could be a secret. Masking works the other way round
// from secret detection: a value is dropped unless its position and its shape
// say it is safe to keep (rule 1).
const masked = "***"

const (
	maxName = 128
	maxPath = 1024
)

var (
	secretPrefix = regexp.MustCompile(`(?i)(^|[^a-z0-9])(sk-|sk_|pk_|rk_|gh[pousr]_|github_pat_|glpat-|xox[a-z]-|xapp-|akia|asia[0-9a-z]{8}|aiza|ya29\.|eyj[a-z0-9]|npm_|hf_|dop_v1_|shpat_|pypi-|bearer |basic )`)
	secretRun    = regexp.MustCompile(`[A-Za-z0-9_+/=-]{20,}`)

	reference  = regexp.MustCompile(`^\$(\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)$`)
	refHeader  = regexp.MustCompile(`^((?i:bearer|basic|token) )?\$\{[A-Za-z_][A-Za-z0-9_]*\}$`)
	envName    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	longFlag   = regexp.MustCompile(`^--[a-z][a-z0-9-]{0,40}$`) // not -psecret
	secretFlag = regexp.MustCompile(`(?i)^-.*(token|key|secret|pass|pwd|auth|cred|header|bearer|cookie)`)
	shortFlag  = regexp.MustCompile(`^-[A-Za-z0-9]$`)
	pkgSpec    = regexp.MustCompile(`^(@[a-z0-9][a-z0-9._-]*/)?[A-Za-z0-9][A-Za-z0-9._-]*(@[a-z0-9][a-z0-9._-]*)?$`)
	programRE  = regexp.MustCompile(`^[A-Za-z0-9_./+~${}@-]+$`)
	domainRE   = regexp.MustCompile(`^(\*|(\*\.)?[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*|\[[0-9a-fA-F:]+\])(:[0-9]{1,5}|:\*)?$`)
	pathLike   = regexp.MustCompile(`^(/|~|\.\.?(/|$)|\$\{?HOME\b)`)
	urlLike    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)
	matcherRE  = regexp.MustCompile(`^[A-Za-z0-9_|*. ()^$-]*$`)
	toolRE     = regexp.MustCompile(`^[A-Za-z*][A-Za-z0-9_*.:-]*$`)
)

// looksSecret is the second line of defense, for names, paths and hosts that
// are kept: known token prefixes, and long runs that mix letters and digits
// as generated values do.
func looksSecret(s string) bool {
	if secretPrefix.MatchString(s) {
		return true
	}
	for _, run := range secretRun.FindAllString(s, -1) {
		var upper, lower, digit int
		for _, c := range run {
			switch {
			case unicode.IsDigit(c):
				digit++
			case unicode.IsUpper(c):
				upper++
			case unicode.IsLower(c):
				lower++
			}
		}
		if (upper > 0 && lower > 0 && digit > 0) || digit*5 >= len(run) {
			return true
		}
	}
	return false
}

// name keeps a short printable name (server, tool, variable, header).
func name(s string) string {
	if s == "" || len(s) > maxName || !printable(s) || looksSecret(s) {
		return masked
	}
	return s
}

func printable(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
}

// maskPath keeps a file path or pattern, without the components that look
// like a secret. home is shortened to "~".
func maskPath(s, home string) string {
	if s == "" || len(s) > maxPath || !printable(s) || urlLike.MatchString(s) {
		return masked
	}
	if home != "" && home != "/" {
		// A rule of Claude Code writes an absolute path as //path.
		if clean := strings.TrimPrefix(s, "/"); strings.HasPrefix(s, "//") && within(home, clean) {
			s = clean
		}
		if within(home, s) {
			s = "~" + strings.TrimPrefix(s, home)
		}
	}
	parts := strings.Split(s, "/")
	for i, p := range parts {
		if looksSecret(p) || strings.ContainsAny(p, "=?&") {
			parts[i] = masked
		}
	}
	return strings.Join(parts, "/")
}

// domain keeps a host name or a wildcard pattern.
func domain(s string) string {
	if len(s) > maxName*2 || !domainRE.MatchString(s) || looksSecret(s) {
		return masked
	}
	return strings.ToLower(s)
}

// endpoint reduces a URL to scheme://host[:port]. secrets names the parts
// that were dropped and can hold credentials.
func endpoint(s string) (kept string, secrets []string) {
	if reference.MatchString(s) {
		return s, nil
	}
	if !urlLike.MatchString(s) {
		return masked, []string{""}
	}
	scheme, rest, _ := strings.Cut(s, "://")
	authority, tail := rest, ""
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		authority, tail = rest[:i], rest[i:]
	}
	at := strings.LastIndex(authority, "@")
	if at < 0 && strings.Contains(tail, "@") {
		// user:pa/ss@host: part of the password is in the authority.
		return masked, []string{""}
	}
	if at >= 0 {
		secrets = append(secrets, "userinfo")
	}
	p, fragment, hasFragment := strings.Cut(tail, "#")
	p, query, hasQuery := strings.Cut(p, "?")
	if looksSecret(p) {
		secrets = append(secrets, "path")
	}
	if hasQuery && query != "" {
		secrets = append(secrets, "query")
	}
	if hasFragment && fragment != "" {
		secrets = append(secrets, "fragment")
	}
	host := domain(authority[at+1:])
	if host == masked {
		return masked, append(secrets, "host")
	}
	return strings.ToLower(scheme) + "://" + host, secrets
}

// program returns the base name of the program a command line runs.
func program(command string) string {
	fields := strings.Fields(command)
	if len(fields) == 0 {
		return masked
	}
	p := fields[0]
	if q := p[0]; q == '"' || q == '\'' {
		if len(p) < 3 || p[len(p)-1] != q {
			return masked
		}
		p = p[1 : len(p)-1]
	}
	if len(p) > maxPath || !programRE.MatchString(p) || looksSecret(path.Base(p)) {
		return masked
	}
	return path.Base(p)
}

// subPrograms take a subcommand as first argument, which tells a harmless
// command from one that sends data.
var subPrograms = map[string]bool{"git": true, "gh": true, "glab": true, "npm": true, "pnpm": true, "yarn": true, "docker": true, "kubectl": true, "cargo": true, "go": true}

var subRE = regexp.MustCompile(`^[a-z]+(-[a-z]+)*$`)

// subcommand returns the word after a program of subPrograms.
func subcommand(prog, command string) string {
	fields := strings.Fields(command)
	if !subPrograms[prog] || len(fields) < 2 {
		return ""
	}
	if s := strings.TrimSuffix(fields[1], ":"); len(s) <= 16 && subRE.MatchString(s) {
		return s
	}
	return ""
}

// Programs that download and run a package, and their flags without value.
var (
	runners = map[string]bool{"npx": true, "uvx": true, "bunx": true, "pnpx": true, "pipx": true, "npm": true, "pnpm": true, "yarn": true, "bun": true, "uv": true, "deno": true}
	subCmds = map[string]bool{"dlx": true, "exec": true, "x": true, "run": true, "tool": true}
	noValue = map[string]bool{"-y": true, "--yes": true, "-q": true, "--quiet": true, "--": true, "--isolated": true}
	pkgFlag = map[string]bool{"-p": true, "--package": true, "--from": true}
)

// args masks the arguments of an MCP server: flags, paths, hosts, variable
// references and the package of a known runner are kept, everything else can
// be a secret. dropped lists the positions that were masked.
func args(prog string, in []string, home string) (out []string, pkg string, dropped []int) {
	wantPkg := runners[prog]
	prev := ""
	for i, a := range in {
		var kept string
		flag, value, hasValue := strings.Cut(a, "=")
		isFlag := (longFlag.MatchString(flag) || shortFlag.MatchString(flag)) && !looksSecret(flag)
		free := prev == "" || !strings.HasPrefix(prev, "-") || noValue[prev]
		switch {
		case a == "--":
			kept = a
		case secretFlag.MatchString(prev) && !strings.Contains(prev, "=") && !reference.MatchString(a):
			kept = masked // whatever it looks like
		case isFlag && hasValue && secretFlag.MatchString(flag) && !reference.MatchString(value):
			kept = flag + "=" + masked
		case isFlag && hasValue:
			kept = flag + "=" + shaped(value, home)
		case isFlag:
			kept = a
		case wantPkg && free && subCmds[a]:
			kept = a
		case wantPkg && (free || pkgFlag[prev]) && len(a) <= maxName && pkgSpec.MatchString(a) && !looksSecret(a):
			kept, pkg, wantPkg = a, a, false
		default:
			kept = shaped(a, home)
		}
		if strings.Contains(kept, masked) {
			dropped = append(dropped, i)
		} else if urlLike.MatchString(a) {
			if _, s := endpoint(a); len(s) > 0 {
				dropped = append(dropped, i)
			}
		}
		out = append(out, kept)
		prev = a
	}
	return out, pkg, dropped
}

// shaped keeps a value whose shape says what it is.
func shaped(s, home string) string {
	switch {
	case s == "":
		return ""
	case reference.MatchString(s), s == "true", s == "false":
		return s
	case urlLike.MatchString(s):
		kept, _ := endpoint(s)
		return kept
	case pathLike.MatchString(s):
		return maskPath(s, home)
	default:
		return masked
	}
}

// valueKind says whether a masked value is written in the file or taken from
// the environment. ${VAR:-default} can hold a literal default.
func valueKind(s string) MaskedKind {
	if refHeader.MatchString(s) {
		return MaskedReference
	}
	return MaskedLiteral
}
