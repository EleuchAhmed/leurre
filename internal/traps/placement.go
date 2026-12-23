package traps

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"strings"
)

// ErrNoPlacement means no acceptable placement was found.
var ErrNoPlacement = errors.New("no acceptable trap placement")

// Believable decoy directories under HOME, and file names per kind. One
// directory per installation is picked at random (A9).
var (
	decoyDirs = []string{
		"backup-old", "old-laptop", ".backup", "archive", "migration-2024",
		"Documents/old-config", ".config-backup", "deploy-old", "projects-archive",
	}
	decoyFiles = map[Kind][]string{
		KindAWS:       {"aws-credentials", ".aws-credentials.bak", "aws.env"},
		KindGitHub:    {"github-token.txt", ".github.env", "gh-token"},
		KindGitLab:    {"gitlab.env", ".gitlab-token"},
		KindAnthropic: {"anthropic.env", ".claude-api.env"},
		KindOpenAI:    {"openai.env", ".openai-key"},
		KindStripe:    {"stripe.env", "payments.env"},
		KindSlack:     {"slack-bot.env", ".slack-token"},
		KindNPM:       {".npmrc.bak", "npm-token.txt"},
	}
)

// PlanPlacements returns one placement per kind, all in one randomly chosen
// decoy directory under home. A placement is refused if it already exists,
// if a path component is a symlink, or if it is inside a git repository
// (Block 2: never a trap in a git repository).
func PlanPlacements(ctx context.Context, home string, kinds []Kind) (map[Kind]string, error) {
	home = filepath.Clean(home)
	if !filepath.IsAbs(home) || home == "/" {
		return nil, fmt.Errorf("%w: home %q is not usable", ErrNoPlacement, home)
	}
	order, err := shuffled(len(decoyDirs))
	if err != nil {
		return nil, err
	}
	for _, i := range order {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("plan placements: %w", err)
		}
		dir := filepath.Join(home, decoyDirs[i])
		// An existing directory is the user's: a mount would hide its files.
		if exists(dir) || CheckPlacementDir(home, dir) != nil {
			continue
		}
		out := make(map[Kind]string, len(kinds))
		used := map[string]bool{}
		ok := true
		for _, k := range kinds {
			names := decoyFiles[k]
			if len(names) == 0 {
				return nil, fmt.Errorf("%w: %q", ErrUnknownKind, k)
			}
			n, err := randIndex(len(names))
			if err != nil {
				return nil, err
			}
			p := filepath.Join(dir, names[n])
			if used[p] || exists(p) {
				ok = false
				break
			}
			used[p] = true
			out[k] = p
		}
		if ok {
			return out, nil
		}
	}
	return nil, ErrNoPlacement
}

// CheckPlacementDir reports why dir cannot hold traps: outside home, a
// symlink on the way, or inside a git repository. Missing directories are
// fine (M5 creates them).
func CheckPlacementDir(home, dir string) error {
	home, dir = filepath.Clean(home), filepath.Clean(dir)
	rel, err := filepath.Rel(home, dir)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return fmt.Errorf("%w: %s is not under home", ErrNoPlacement, dir)
	}
	// Walk from dir up to home: every existing component must be a real
	// directory, and none may contain .git.
	for d := dir; ; d = filepath.Dir(d) {
		fi, err := os.Lstat(d)
		switch {
		case err == nil && fi.Mode()&fs.ModeSymlink != 0:
			return fmt.Errorf("%w: %s is a symlink", ErrNoPlacement, d)
		case err == nil && !fi.IsDir():
			return fmt.Errorf("%w: %s is not a directory", ErrNoPlacement, d)
		case err != nil && !errors.Is(err, fs.ErrNotExist):
			return fmt.Errorf("%w: %s: %w", ErrNoPlacement, d, err)
		}
		if _, err := os.Lstat(filepath.Join(d, ".git")); err == nil {
			return fmt.Errorf("%w: %s is inside a git repository", ErrNoPlacement, dir)
		}
		if d == home {
			return nil
		}
	}
}

// IsDecoyDir reports whether dir is one of the decoy directories Leurre may
// use under home. It is purely lexical: it never touches the file system, so
// it is safe on a live or dead trap mount (rule 7).
func IsDecoyDir(home, dir string) bool {
	if !filepath.IsAbs(home) || filepath.Clean(home) == "/" || filepath.Clean(dir) != dir {
		return false
	}
	for _, d := range decoyDirs {
		if filepath.Join(home, d) == dir {
			return true
		}
	}
	return false
}

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

func randIndex(n int) (int, error) {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0, fmt.Errorf("random: %w", err)
	}
	return int(v.Int64()), nil
}

// shuffled returns 0..n-1 in a random order (Fisher-Yates).
func shuffled(n int) ([]int, error) {
	out := make([]int, n)
	for i := range out {
		out[i] = i
	}
	for i := n - 1; i > 0; i-- {
		j, err := randIndex(i + 1)
		if err != nil {
			return nil, err
		}
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}
