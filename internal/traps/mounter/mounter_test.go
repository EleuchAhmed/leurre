package mounter

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"

	"github.com/EleuchAhmed/leurre/internal/ipc"
)

const (
	helperEnv  = "LEURRE_MOUNTER_TEST_DIR"
	decoyName  = "backup-old"
	fileText   = "decoy content"
	testBudget = 20 * time.Second
)

// TestMain lets the test binary play the daemon under systemd hardening.
func TestMain(m *testing.M) {
	if dir := os.Getenv(helperEnv); dir != "" {
		if err := playDaemon(dir); err != nil {
			fmt.Println("error:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// playDaemon proves it is sandboxed, gets the mount from the helper and
// serves one file until stdin closes. It then exits without unmounting, as a
// crashed daemon would.
func playDaemon(dir string) error {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return err
	}
	if !strings.Contains(string(status), "NoNewPrivs:\t1") {
		return errors.New("not sandboxed: NoNewPrivs is off")
	}
	ctx, cancel := context.WithTimeout(context.Background(), testBudget)
	defer cancel()
	home := filepath.Dir(dir)
	if f, err := Mount(ctx, home, dir); err == nil {
		_ = f.Close()
		return errors.New("direct mount works under the hardened unit: D27 is no longer needed")
	}
	paths, err := ipc.ResolveMountPaths(os.Getenv)
	if err != nil {
		return err
	}
	conn, err := RequestMount(ctx, paths, dir)
	if err != nil {
		return err
	}
	if _, err := serveFile(conn); err != nil {
		return err
	}
	fmt.Println("ready")
	_, _ = io.Copy(io.Discard, os.Stdin)
	return nil
}

type decoyRoot struct{ fs.Inode }

func (r *decoyRoot) OnAdd(ctx context.Context) {
	f := &fs.MemRegularFile{Data: []byte(fileText), Attr: fuse.Attr{Mode: 0o600}}
	r.AddChild("note.txt", r.NewPersistentInode(ctx, f, fs.StableAttr{}), false)
}

// serveFile serves the decoy tree on an inherited connection.
func serveFile(conn *os.File) (*fuse.Server, error) {
	// go-fuse owns the descriptor it is given: hand it a duplicate.
	fd, err := syscall.Dup(int(conn.Fd()))
	if err != nil {
		return nil, err
	}
	_ = conn.Close()
	srv, err := fuse.NewServer(fs.NewNodeFS(&decoyRoot{}, &fs.Options{}), fmt.Sprintf("/dev/fd/%d", fd),
		&fuse.MountOptions{MaxWrite: MaxRead})
	if err != nil {
		return nil, err
	}
	go srv.Serve()
	return srv, nil
}

func needFuse(t *testing.T) {
	t.Helper()
	if _, err := os.Stat("/dev/fuse"); err != nil {
		t.Skip("no /dev/fuse")
	}
	if _, err := os.Stat(fusermountPaths[0]); err != nil {
		t.Skip("no fusermount3")
	}
}

type env struct {
	home, runtime, dir string
	helper             ipc.Paths
	log                *syncBuffer
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// startHelper runs a Server in this process with a temporary home.
func startHelper(t *testing.T, cred ipc.PeerCredFunc) env {
	t.Helper()
	base, err := os.MkdirTemp("", "lm") // short: socket paths are limited
	if err != nil {
		t.Fatal(err)
	}
	e := env{home: filepath.Join(base, "h"), runtime: filepath.Join(base, "r"), log: &syncBuffer{}}
	e.dir = filepath.Join(e.home, decoyName)
	t.Cleanup(func() {
		// Never walk into a mount: remove only once it is gone.
		if ours, err := IsMounted(context.Background(), e.dir); err != nil || ours {
			if err := Unmount(context.Background(), e.home, e.dir); err != nil {
				t.Errorf("cleanup: %v", err)
				return
			}
		}
		_ = os.RemoveAll(base)
	})
	for _, d := range []string{e.dir, e.runtime} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	paths, err := ipc.ResolveMountPaths(func(string) string { return e.runtime })
	if err != nil {
		t.Fatal(err)
	}
	e.helper = paths
	ctx, cancel := context.WithCancel(context.Background())
	l, err := ipc.Listen(ctx, paths)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	srv := &Server{Home: e.home, Logger: slog.New(slog.NewTextHandler(e.log, nil)), PeerCred: cred}
	go func() { done <- srv.Serve(ctx, l) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
		_ = l.Close()
	})
	return e
}

func testCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testBudget)
	t.Cleanup(cancel)
	return ctx
}

// catFile reads through a child process: this process must not block on a
// file system it may serve itself (rule 7).
func catFile(ctx context.Context, path string) (string, error) {
	out, err := exec.CommandContext(ctx, "cat", path).CombinedOutput()
	return string(out), err
}

func wantCode(t *testing.T, err error, want Code) {
	t.Helper()
	var r *RefusedError
	if !errors.As(err, &r) || r.Code != want {
		t.Fatalf("err = %v, want refusal %q", err, want)
	}
}

func TestMountServeUnmount(t *testing.T) {
	needFuse(t)
	t.Parallel()
	e, ctx := startHelper(t, nil), testCtx(t)
	conn, err := RequestMount(ctx, e.helper, e.dir)
	if err != nil {
		t.Fatalf("%v\n%s", err, e.log)
	}
	srv, err := serveFile(conn)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := catFile(ctx, filepath.Join(e.dir, "note.txt")); err != nil || got != fileText {
		t.Fatalf("cat = %q, %v", got, err)
	}
	_, err = RequestMount(ctx, e.helper, e.dir)
	wantCode(t, err, CodeAlreadyMounted)
	if err := RequestUnmount(ctx, e.helper, e.dir); err != nil {
		t.Fatal(err)
	}
	srv.Wait() // the unmount ends the server
	wantCode(t, RequestUnmount(ctx, e.helper, e.dir), CodeNotMounted)
	if strings.Contains(e.log.String(), decoyName) {
		t.Errorf("the log names the decoy directory:\n%s", e.log)
	}
}

// TestHardenedDaemon runs a daemon under the real hardening options of
// leurre.service: it cannot mount by itself, but serves a trap through the
// helper. Its death releases the mount, which the helper then cleans up.
func TestHardenedDaemon(t *testing.T) {
	needFuse(t)
	t.Parallel()
	if err := exec.CommandContext(testCtx(t), "systemd-run", "--user", "--wait", "-q", "true").Run(); err != nil {
		t.Skipf("no systemd user manager: %v", err)
	}
	e, ctx := startHelper(t, nil), testCtx(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"--user", "--pipe", "--wait", "-q", "-E", helperEnv + "=" + e.dir, "-E", "XDG_RUNTIME_DIR=" + e.runtime}
	for _, o := range hardening(t) {
		args = append(args, "-p", o)
	}
	cmd := exec.CommandContext(ctx, "systemd-run", append(args, exe)...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = e.log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, _ := bufio.NewReader(stdout).ReadString('\n')
	if line != "ready\n" {
		_ = stdin.Close()
		_ = cmd.Wait()
		t.Fatalf("sandboxed daemon: %q\n%s", line, e.log)
	}
	file := filepath.Join(e.dir, "note.txt")
	got, err := catFile(ctx, file)
	if err != nil || got != fileText {
		t.Errorf("cat = %q, %v", got, err)
	}
	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("sandboxed daemon: %v", err)
	}
	// The helper kept no copy of the connection, so it is dead now.
	if got, err := catFile(ctx, file); err == nil || !strings.Contains(got, "not connected") {
		t.Errorf("after the daemon's death: cat = %q, %v; want a dead mount", got, err)
	}
	if err := RequestUnmount(ctx, e.helper, e.dir); err != nil {
		t.Errorf("clean up dead mount: %v", err)
	}
}

// hardening returns the sandbox options of the shipped daemon unit.
func hardening(t *testing.T) []string {
	t.Helper()
	b, err := os.ReadFile("../../../packaging/systemd/leurre.service")
	if err != nil {
		t.Fatal(err)
	}
	_, tail, ok := strings.Cut(string(b), "# Hardening.")
	if !ok {
		t.Fatal("no hardening section in leurre.service")
	}
	var out []string
	for line := range strings.Lines(tail) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			break
		}
		if strings.Contains(line, "=") && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	if len(out) < 7 {
		t.Fatalf("only %d hardening options found: %q", len(out), out)
	}
	return out
}

// TestMountRefused needs no FUSE: every request is refused before mounting.
func TestMountRefused(t *testing.T) {
	t.Parallel()
	mkdir := func(p string) error { return os.MkdirAll(p, 0o700) }
	tests := []struct {
		name  string
		setup func(e env) error
		dir   func(e env) string
	}{
		{"not a decoy name", func(e env) error { return mkdir(filepath.Join(e.home, "Documents")) },
			func(e env) string { return filepath.Join(e.home, "Documents") }},
		{"home itself", nil, func(e env) string { return e.home }},
		{"outside home", nil, func(env) string { return "/tmp/" + decoyName }},
		{"dot-dot", nil, func(e env) string { return e.home + "/x/../" + decoyName }},
		{"relative", nil, func(env) string { return decoyName }},
		{"option-like", nil, func(env) string { return "-oallow_other" }},
		{"missing", nil, func(e env) string { return filepath.Join(e.home, "archive") }},
		{"not empty", func(e env) error { return os.WriteFile(filepath.Join(e.dir, "real"), nil, 0o600) }, nil},
		{"symlink", func(e env) error {
			return errors.Join(os.Remove(e.dir), mkdir(filepath.Join(e.home, "real")), os.Symlink("real", e.dir))
		}, nil},
		{"git repository", func(e env) error { return mkdir(filepath.Join(e.home, ".git")) }, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e, ctx := startHelper(t, nil), testCtx(t)
			if tt.setup != nil {
				if err := tt.setup(e); err != nil {
					t.Fatal(err)
				}
			}
			dir := e.dir
			if tt.dir != nil {
				dir = tt.dir(e)
			}
			_, err := RequestMount(ctx, e.helper, dir)
			wantCode(t, err, CodeNotAllowed)
		})
	}
}

func TestOtherUserRejected(t *testing.T) {
	t.Parallel()
	e := startHelper(t, func(*net.UnixConn) (ipc.PeerCred, error) {
		return ipc.PeerCred{UID: uint32(os.Getuid()) + 1, PID: 1}, nil
	})
	if _, err := RequestMount(testCtx(t), e.helper, e.dir); err == nil {
		t.Fatal("another user's request was accepted")
	}
	if !strings.Contains(e.log.String(), "peer rejected") {
		t.Errorf("rejection not logged:\n%s", e.log)
	}
}

// TestBadClients checks that hostile clients do not stop the helper.
func TestBadClients(t *testing.T) {
	t.Parallel()
	e, ctx := startHelper(t, nil), testCtx(t)
	for _, msg := range []string{"", "\n", "{}\n", strings.Repeat("a", 2*maxLine), `{"v":1,"op":"exec","dir":"/"}` + "\n"} {
		c, err := e.helper.Dial(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = c.Write([]byte(msg))
		_ = c.Close()
	}
	wantCode(t, RequestUnmount(ctx, e.helper, e.dir), CodeNotMounted)
}

func TestFindMount(t *testing.T) {
	t.Parallel()
	const (
		root  = "22 1 8:1 / / rw shared:1 - ext4 /dev/sda1 rw\n"
		ours  = "90 22 0:50 / /h/backup-old ro,nosuid - fuse backup ro,user_id=1000\n"
		alien = "91 22 0:51 / /h/backup-old rw shared:3 master:1 - fuse.sshfs host: rw\n"
		tmpfs = "92 22 0:52 / /h/backup-old rw - tmpfs backup rw\n"
		space = "93 22 0:53 / /h/my\\040dir rw - fuse backup rw\n"
	)
	tests := []struct {
		name, table, dir string
		ours, other      bool
	}{
		{"none", root, "/h/backup-old", false, false},
		{"ours", root + ours, "/h/backup-old", true, false},
		{"other fuse", root + alien, "/h/backup-old", false, true},
		{"other type, same source", tmpfs, "/h/backup-old", false, true},
		{"topmost wins", ours + alien, "/h/backup-old", false, true},
		{"escaped", space, "/h/my dir", true, false},
		{"garbage", "x\n - \n1 2 3 - fuse backup\n", "/h/backup-old", false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			m, err := findMount(strings.NewReader(tt.table), tt.dir)
			if err != nil || m.ours != tt.ours || m.other != tt.other || m.ours != (m.conn != "") {
				t.Errorf("got %+v %v, want %v %v", m, err, tt.ours, tt.other)
			}
		})
	}
}

func TestListFuse(t *testing.T) {
	t.Parallel()
	table := `36 35 98:0 / / rw - ext4 /dev/sda rw
40 36 0:50 / /home/u/my\040sshfs rw shared:1 - fuse.sshfs host: rw
41 36 0:51 / /mnt/ntfs rw - fuseblk /dev/sdb rw
42 36 0:52 / /sys/fs/fuse/connections rw - fusectl none rw
broken line
`
	got, err := listFuse(strings.NewReader(table))
	if err != nil || strings.Join(got, "|") != "/home/u/my sshfs|/mnt/ntfs" {
		t.Errorf("listFuse = %q, %v", got, err)
	}
	if _, err := FuseMounts(t.Context()); err != nil {
		t.Error(err)
	}
}

func FuzzFindMount(f *testing.F) {
	f.Add("90 22 0:50 / /h ro - fuse backup ro\n", "/h")
	f.Add(" - \n", "")
	f.Fuzz(func(t *testing.T, table, dir string) {
		if m, _ := findMount(strings.NewReader(table), dir); m.ours && m.other {
			t.Error("a mount cannot be both ours and another's")
		}
	})
}

func FuzzDecodeMessages(f *testing.F) {
	f.Add([]byte(`{"v":1,"op":"mount","dir":"/h/backup-old"}`))
	f.Add([]byte(`{"v":1,"ok":false,"error":"failed"}`))
	f.Add([]byte(`{"v":1,"ok":true}{}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if r, err := decodeRequest(b); err == nil {
			again, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			if r2, err := decodeRequest(again); err != nil || r2 != r {
				t.Errorf("round trip: %+v, %v", r2, err)
			}
		}
		if r, err := decodeResponse(b); err == nil && !r.OK && !r.Error.known() {
			t.Errorf("unknown code accepted: %q", r.Error)
		}
	})
}

// TestCreateRemove: the helper makes and deletes decoy directories only, and
// never the user's files (hardened mode, D36).
func TestCreateRemove(t *testing.T) {
	e := startHelper(t, nil)
	ctx := testCtx(t)
	if err := RequestRemove(ctx, e.helper, e.dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(e.dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("still there: %v", err)
	}
	if err := RequestCreate(ctx, e.helper, e.dir); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(e.dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("%v, %v", fi, err)
	}
	mine := filepath.Join(e.dir, "mine")
	if err := os.WriteFile(mine, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	wantCode(t, RequestRemove(ctx, e.helper, e.dir), CodeNotAllowed)
	wantCode(t, RequestCreate(ctx, e.helper, e.dir), CodeNotAllowed)
	other := filepath.Join(e.home, "documents")
	wantCode(t, RequestCreate(ctx, e.helper, other), CodeNotAllowed)
	wantCode(t, RequestRemove(ctx, e.helper, other), CodeNotAllowed)
	if err := errors.Join(os.Remove(mine), os.Remove(e.dir), os.Symlink(e.runtime, e.dir)); err != nil {
		t.Fatal(err)
	}
	wantCode(t, RequestCreate(ctx, e.helper, e.dir), CodeNotAllowed)
	if err := os.Remove(e.dir); err != nil {
		t.Fatal(err)
	}
}
