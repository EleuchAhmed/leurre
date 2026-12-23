package mounter

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
)

// isMounted reports whether one of our FUSE mounts is on dir. It reads the
// kernel's mount table instead of dir itself, which could block (rule 7).
func isMounted(ctx context.Context, dir string) (ours, other bool, err error) {
	if err := ctx.Err(); err != nil {
		return false, false, fmt.Errorf("read mount table: %w", err)
	}
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return false, false, fmt.Errorf("read mount table: %w", err)
	}
	defer func() { _ = f.Close() }()
	return findMount(f, dir)
}

// findMount looks for dir in a mountinfo table (proc_pid_mountinfo(5)):
//
//	36 35 98:0 /root /mount/point opts [optional...] - fstype source superopts
//
// The last matching line is the topmost mount.
func findMount(r io.Reader, dir string) (ours, other bool, err error) {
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
		ours = (t[0] == "fuse" || strings.HasPrefix(t[0], "fuse.")) && t[1] == fsName
		other = !ours
	}
	if err := sc.Err(); err != nil {
		return false, false, fmt.Errorf("read mount table: %w", err)
	}
	return ours, other, nil
}

// unescape undoes the kernel's octal escapes.
var unescape = strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
