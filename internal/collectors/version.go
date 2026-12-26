package collectors

import (
	"context"
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/EleuchAhmed/leurre/internal/definitions"
)

const maxPackageJSON = 1 << 20

var versionRE = regexp.MustCompile(`^[0-9]{1,6}(\.[0-9]{1,6}){1,3}(-[0-9A-Za-z.]{1,32})?$`)

// Version returns the installed version of an agent, or "" when it cannot be
// told. Nothing is executed (rule 6): the version is in the path the command
// links to (native installer), or in the package.json above it (npm).
func Version(ctx context.Context, def definitions.Definition, env Env) string {
	acc := env.Access()
	dirs := []string{filepath.Join(env.Home, ".local", "bin")}
	for _, d := range filepath.SplitList(env.Getenv("PATH")) {
		if filepath.IsAbs(d) && len(dirs) < 100 {
			dirs = append(dirs, filepath.Clean(d))
		}
	}
	for _, d := range []string{"/usr/local/bin", "/usr/bin"} {
		dirs = append(dirs, filepath.Join(env.SystemRoot, d))
	}
	for _, dir := range dirs {
		for _, name := range def.Process.Names {
			real, err := acc.Resolve(ctx, filepath.Join(dir, name))
			if err != nil {
				continue
			}
			if v := versionOf(ctx, acc, def, real); v != "" {
				return v
			}
		}
	}
	return ""
}

func versionOf(ctx context.Context, acc Access, def definitions.Definition, real string) string {
	ours := false
	for _, part := range def.Process.Paths {
		ours = ours || strings.Contains(real, part)
	}
	if !ours {
		return ""
	}
	if v := filepath.Base(real); versionRE.MatchString(v) {
		return v
	}
	for dir := filepath.Dir(real); dir != "/"; dir = filepath.Dir(dir) {
		if filepath.Base(dir) == "node_modules" {
			break
		}
		data, err := acc.ReadFile(ctx, filepath.Join(dir, "package.json"), maxPackageJSON)
		if err != nil {
			continue
		}
		var p struct{ Version string }
		if json.Unmarshal(data, &p) == nil && versionRE.MatchString(p.Version) {
			return p.Version
		}
	}
	return ""
}
