package mounter

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
)

// mountState is what is mounted on a directory.
type mountState struct {
	ours, other bool
	conn        string // ours: the FUSE connection number
}

// IsMounted reports whether one of our FUSE mounts is on dir, dead or alive.
func IsMounted(ctx context.Context, dir string) (bool, error) {
	m, err := isMounted(ctx, dir)
	return m.ours, err
}

// isMounted reads the kernel's mount table instead of dir itself, which
// could block (rule 7).
func isMounted(ctx context.Context, dir string) (mountState, error) {
	if err := ctx.Err(); err != nil {
		return mountState{}, fmt.Errorf("read mount table: %w", err)
	}
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return mountState{}, fmt.Errorf("read mount table: %w", err)
	}
	defer func() { _ = f.Close() }()
	return findMount(f, dir)
}

// maxMounts bounds the list returned by FuseMounts.
const maxMounts = 10_000

// FuseMounts returns every FUSE mount point of this process's namespace, ours
// or not. A reader of the user's files stays out of them: a dead or hostile
// file system can block it (rule 7).
func FuseMounts(ctx context.Context) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("read mount table: %w", err)
	}
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, fmt.Errorf("read mount table: %w", err)
	}
	defer func() { _ = f.Close() }()
	return listFuse(f)
}

func listFuse(r io.Reader) ([]string, error) {
	var out []string
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		head, tail, ok := strings.Cut(sc.Text(), " - ")
		h, t := strings.Fields(head), strings.Fields(tail)
		if !ok || len(h) < 6 || len(t) < 1 || (t[0] != "fuse" && t[0] != "fuseblk" && !strings.HasPrefix(t[0], "fuse.")) {
			continue
		}
		if len(out) == maxMounts {
			return nil, fmt.Errorf("read mount table: more than %d FUSE mounts", maxMounts)
		}
		out = append(out, unescape.Replace(h[4]))
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read mount table: %w", err)
	}
	return out, nil
}

// findMount looks for dir in a mountinfo table (proc_pid_mountinfo(5)):
//
//	36 35 98:0 /root /mount/point opts [optional...] - fstype source superopts
//
// The last matching line is the topmost mount.
func findMount(r io.Reader, dir string) (mountState, error) {
	var m mountState
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		head, tail, ok := strings.Cut(sc.Text(), " - ")
		if !ok {
			continue
		}
		h, t := strings.Fields(head), strings.Fields(tail)
		if len(h) < 6 || len(t) < 2 || unescape.Replace(h[4]) != dir {
			continue
		}
		ours := (t[0] == "fuse" || strings.HasPrefix(t[0], "fuse.")) && t[1] == fsName
		m = mountState{ours: ours, other: !ours}
		if major, minor, ok := strings.Cut(h[2], ":"); ours && ok && major == "0" {
			m.conn = minor
		}
	}
	if err := sc.Err(); err != nil {
		return mountState{}, fmt.Errorf("read mount table: %w", err)
	}
	return m, nil
}

// unescape undoes the kernel's octal escapes.
var unescape = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
