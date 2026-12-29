package main

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/EleuchAhmed/leurre/internal/ipc"
	"github.com/EleuchAhmed/leurre/internal/store"
	"github.com/EleuchAhmed/leurre/internal/traps/trapfs"
)

// leurreProc is a real leurre process.
type leurreProc struct {
	cmd *exec.Cmd
	log *bufio.Scanner
}

// spawn runs this test binary as leurre and waits for ready in its log.
func spawn(t *testing.T, getenv func(string) string, ready string, args ...string) *leurreProc {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), exe, args...)
	cmd.Env = []string{"LEURRE_TEST_MAIN=1", "PATH=/usr/bin:/bin", "HOME=" + getenv("HOME"), "XDG_RUNTIME_DIR=" + getenv("XDG_RUNTIME_DIR")}
	if d := getenv("XDG_DATA_HOME"); d != "" {
		cmd.Env = append(cmd.Env, "XDG_DATA_HOME="+d)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	p := &leurreProc{cmd: cmd, log: bufio.NewScanner(stderr)}
	t.Cleanup(p.kill)
	if ready != "" {
		p.waitLog(t, ready)
	}
	return p
}

func (p *leurreProc) waitLog(t *testing.T, want string) string {
	t.Helper()
	stop := time.AfterFunc(15*time.Second, p.kill)
	defer stop.Stop()
	var seen strings.Builder
	for p.log.Scan() {
		seen.WriteString(p.log.Text() + "\n")
		if strings.Contains(p.log.Text(), want) {
			return p.log.Text()
		}
	}
	t.Fatalf("no %q in the log:\n%s", want, seen.String())
	return ""
}

// stop ends the process as systemd does.
func (p *leurreProc) stop(t *testing.T) {
	t.Helper()
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	p.waitLog(t, "daemon: stopped")
	_ = p.cmd.Wait()
}

func (p *leurreProc) kill() {
	_ = p.cmd.Process.Kill()
	_ = p.cmd.Wait()
}

func command(t *testing.T, getenv func(string) string, stdin string, args ...string) (string, error) {
	t.Helper()
	var out, errOut bytes.Buffer
	err := runIO(t.Context(), args, strings.NewReader(stdin), &out, &errOut, getenv)
	return out.String(), err
}

func cat(t *testing.T, path string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "cat", path).CombinedOutput()
	if ctx.Err() != nil {
		t.Fatal("cat blocked")
	}
	return string(out), err
}

func wantStatus(t *testing.T, getenv func(string) string, want string) {
	t.Helper()
	if out, err := command(t, getenv, "", "status"); err != nil || !strings.Contains(out, "files:    "+want) {
		t.Errorf("status: %v, want files %q\n%s", err, want, out)
	}
}

// TestTrapFilesEndToEnd uses real processes: enable, helper, daemon, read,
// daemon killed and frozen, restart, disable.
func TestTrapFilesEndToEnd(t *testing.T) {
	t.Parallel()
	for _, p := range []string{"/dev/fuse", "/usr/bin/fusermount3"} {
		if _, err := os.Stat(p); err != nil {
			t.Skipf("no %s", p)
		}
	}
	getenv, _ := runtimeEnv(t)

	// Rule 4: nothing is created without an explicit yes.
	for _, answer := range []string{"", "\n", "y\n", "no\n"} {
		if _, err := command(t, getenv, answer, "traps", "enable"); err == nil {
			t.Errorf("enabled with answer %q", answer)
		}
	}
	values, reg := derivedValues(t, getenv)
	dir, file := filepath.Dir(reg[0].Placement), reg[0].Placement
	if _, err := os.Lstat(dir); err == nil {
		t.Fatal("directory created without confirmation")
	}
	// The planned place is taken meanwhile: another one is chosen.
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	taken := dir
	if out, err := command(t, getenv, "yes\n", "traps", "enable"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	_, reg = derivedValues(t, getenv)
	dir, file = filepath.Dir(reg[0].Placement), reg[0].Placement
	if dir == taken {
		t.Fatal("the user's directory was reused")
	}
	t.Cleanup(func() {
		_ = trapfs.Unmount(context.Background(), getenv("HOME"), ipc.Paths{Socket: "/nonexistent/s"}, dir)
	})

	spawn(t, getenv, "", "mount-helper")
	sock := filepath.Join(getenv("XDG_RUNTIME_DIR"), "leurre", "mount.sock")
	for i := 0; ; i++ {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		if i == 200 {
			t.Fatal("no mount helper")
		}
		time.Sleep(20 * time.Millisecond)
	}
	d := spawn(t, getenv, "daemon: listening", "daemon")
	wantStatus(t, getenv, "on, readers identified")
	if n := countKind(t, getenv, store.KindHistoryLost); n != 0 {
		t.Error("traps enabled before the first start of the daemon: reported as a lost history")
	}

	checkRead := func(d *leurreProc) {
		t.Helper()
		got, err := cat(t, file)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for v := range values {
			if strings.Contains(got, v) {
				n++
			}
		}
		if n == 0 {
			t.Error("the trap file holds no known trap value")
		}
		line := d.waitLog(t, "trap file read")
		if !strings.Contains(line, "reader.name=cat") || !strings.Contains(line, string(reg[0].ID)) || strings.Contains(line, filepath.Base(dir)) {
			t.Errorf("event %q", line)
		}
		assertNoValues(t, "daemon log", []byte(line), values)
	}
	checkRead(d)

	// L13, daemon killed: an error, not a freeze; the next start recovers.
	d.kill()
	if out, err := cat(t, file); err == nil || !strings.Contains(out, "not connected") {
		t.Errorf("after kill: %q %v", out, err)
	}
	d = spawn(t, getenv, "daemon: listening", "daemon")
	checkRead(d)

	// L13, daemon frozen: the reader waits, and is released when the
	// watchdog kills the daemon.
	if err := d.cmd.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	blocked := exec.CommandContext(t.Context(), "cat", file)
	if err := blocked.Start(); err != nil {
		t.Fatal(err)
	}
	released := make(chan error, 1)
	go func() { released <- blocked.Wait() }()
	select {
	case err := <-released:
		t.Errorf("read finished with a frozen daemon: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	d.kill()
	select {
	case err := <-released:
		if err == nil {
			t.Error("read succeeded without a daemon")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reader still blocked after the daemon's death")
	}

	// Unmounting without `leurre traps disable` is tampering.
	d = spawn(t, getenv, "daemon: listening", "daemon")
	if err := trapfs.Unmount(t.Context(), getenv("HOME"), ipc.Paths{Socket: "/nonexistent/s"}, dir); err != nil {
		t.Fatal(err)
	}
	d.waitLog(t, "possible tampering")
	wantStatus(t, getenv, "LOST")
	d.stop(t)
	if l, o := countKind(t, getenv, store.KindTrapsLost), countKind(t, getenv, store.KindTrapsDisabled); l != 1 || o != 0 {
		t.Errorf("after an unmount: %d losses, %d turned off", l, o)
	}

	// Clean stop.
	d = spawn(t, getenv, "daemon: listening", "daemon")
	d.stop(t)
	if ents, err := os.ReadDir(dir); err != nil || len(ents) != 0 {
		t.Errorf("after a clean stop: %v %v", ents, err)
	}

	// Disable removes everything, and the running daemon does not take it
	// for tampering.
	d = spawn(t, getenv, "daemon: listening", "daemon")
	if out, err := command(t, getenv, "", "traps", "disable"); err != nil || !strings.Contains(out, "removed") {
		t.Errorf("disable: %v %s", err, out)
	}
	if _, err := os.Lstat(dir); err == nil {
		t.Error("decoy directory left after disable")
	}
	d.waitLog(t, "trap files turned off")
	wantStatus(t, getenv, "off")
	d.stop(t)
	if l, o := countKind(t, getenv, store.KindTrapsLost), countKind(t, getenv, store.KindTrapsDisabled); l != 1 || o != 1 {
		t.Errorf("after disable: %d losses, %d turned off, want 1 (the unmount) and 1", l, o)
	}
	spawn(t, getenv, "daemon: listening", "daemon")
	wantStatus(t, getenv, "off")
}
