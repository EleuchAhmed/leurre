package ipc

import (
	"bufio"
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// shortDir returns a temporary runtime directory with a short path:
// t.TempDir() paths can exceed the 107-byte sun_path limit.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "lr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func envWith(runtimeDir string) func(string) string {
	return func(k string) string {
		if k == "XDG_RUNTIME_DIR" {
			return runtimeDir
		}
		return ""
	}
}

func testPaths(t *testing.T) Paths {
	t.Helper()
	p, err := ResolvePaths(envWith(shortDir(t)))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// startServer listens on p and serves s until the test ends. It returns a
// function that stops the server and waits for Serve to return.
func startServer(t *testing.T, p Paths, s *Server) (stop func()) {
	t.Helper()
	l, err := Listen(t.Context(), p)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	if s.Handler == nil {
		s.Handler = &BaseHandler{Version: "test", PID: os.Getpid(), StartedAt: time.Now(), PeerMode: PeerSameUID}
	}
	if s.Policy.allowed == nil {
		s.Policy = NewPeerPolicy()
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, l) }()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("Serve: %v", err)
			}
			if err := l.Close(); err != nil {
				t.Errorf("Close: %v", err)
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

func dial(t *testing.T, path string) (net.Conn, error) {
	t.Helper()
	var d net.Dialer
	return d.DialContext(t.Context(), "unix", path)
}

func callCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestResolvePaths(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		env     string
		want    string
		wantErr error
	}{
		{name: "standard", env: "/run/user/1000", want: "/run/user/1000/leurre/leurre.sock"},
		{name: "trailing slash", env: "/run/user/1000/", want: "/run/user/1000/leurre/leurre.sock"},
		{name: "unset", env: "", wantErr: ErrNoRuntimeDir},
		{name: "relative", env: "run/user", wantErr: ErrNoRuntimeDir},
		{name: "too long", env: "/" + strings.Repeat("d", 100), wantErr: ErrPathTooLong},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p, err := ResolvePaths(envWith(tt.env))
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("ResolvePaths error = %v, want %v", err, tt.wantErr)
			}
			if err == nil && p.Socket != tt.want {
				t.Fatalf("Socket = %q, want %q", p.Socket, tt.want)
			}
		})
	}
}

func TestListenModes(t *testing.T) {
	t.Parallel()
	p := testPaths(t)
	startServer(t, p, &Server{})
	for path, want := range map[string]os.FileMode{p.Dir: 0o700, p.Socket: 0o600, p.Lock: 0o600} {
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode().Perm(); got != want {
			t.Errorf("%s mode = %04o, want %04o", filepath.Base(path), got, want)
		}
	}
	fi, _ := os.Lstat(p.Socket)
	if fi.Mode().Type() != fs.ModeSocket {
		t.Fatalf("socket path is %v, want a socket", fi.Mode().Type())
	}
}

func TestListenRefusesUnsafeDir(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		setup func(t *testing.T, p Paths)
	}{
		{name: "group readable", setup: func(t *testing.T, p Paths) {
			if err := os.Mkdir(p.Dir, 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(p.Dir, 0o750); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "symlink", setup: func(t *testing.T, p Paths) {
			target := filepath.Join(filepath.Dir(p.Dir), "elsewhere")
			if err := os.Mkdir(target, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, p.Dir); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "regular file", setup: func(t *testing.T, p Paths) {
			if err := os.WriteFile(p.Dir, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := testPaths(t)
			tt.setup(t, p)
			l, err := Listen(t.Context(), p)
			if err == nil {
				_ = l.Close()
			}
			if !errors.Is(err, ErrUnsafeDir) {
				t.Fatalf("Listen error = %v, want %v", err, ErrUnsafeDir)
			}
		})
	}
}

func TestListenSingleInstance(t *testing.T) {
	t.Parallel()
	p := testPaths(t)
	startServer(t, p, &Server{})
	l, err := Listen(t.Context(), p)
	if err == nil {
		_ = l.Close()
	}
	if !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("second Listen error = %v, want %v", err, ErrAlreadyRunning)
	}
	// The running daemon is unaffected.
	if _, err := Call(callCtx(t), p.Socket, Request{Type: TypePing}); err != nil {
		t.Fatalf("ping after refused second instance: %v", err)
	}
}

func TestListenReplacesStaleSocket(t *testing.T) {
	t.Parallel()
	p := testPaths(t)
	if err := os.Mkdir(p.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// A socket left behind by a crashed daemon: bound, then not unlinked.
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: p.Socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	_ = stale.Close()

	if _, err := Call(callCtx(t), p.Socket, Request{Type: TypePing}); !errors.Is(err, ErrDaemonNotRunning) {
		t.Fatalf("call to stale socket error = %v, want %v", err, ErrDaemonNotRunning)
	}
	startServer(t, p, &Server{})
	if _, err := Call(callCtx(t), p.Socket, Request{Type: TypePing}); err != nil {
		t.Fatalf("ping after replacing stale socket: %v", err)
	}
}

func TestListenRefusesNonSocket(t *testing.T) {
	t.Parallel()
	p := testPaths(t)
	if err := os.Mkdir(p.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.Socket, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := Listen(t.Context(), p)
	if err == nil {
		_ = l.Close()
	}
	if !errors.Is(err, ErrNotSocket) {
		t.Fatalf("Listen error = %v, want %v", err, ErrNotSocket)
	}
	if b, _ := os.ReadFile(p.Socket); string(b) != "x" {
		t.Fatal("Listen modified a non-socket file")
	}
}

func TestCallNoDaemon(t *testing.T) {
	t.Parallel()
	p := testPaths(t)
	if _, err := Call(callCtx(t), p.Socket, Request{Type: TypePing}); !errors.Is(err, ErrDaemonNotRunning) {
		t.Fatalf("Call error = %v, want %v", err, ErrDaemonNotRunning)
	}
}

func TestStatus(t *testing.T) {
	t.Parallel()
	p := testPaths(t)
	started := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	h := &BaseHandler{Version: "v-test", PID: 42, StartedAt: started, PeerMode: PeerSameUID,
		Now: func() time.Time { return started.Add(90 * time.Second) }}
	startServer(t, p, &Server{Handler: h})
	resp, err := Call(callCtx(t), p.Socket, Request{ID: "s1", Type: TypeStatus})
	if err != nil {
		t.Fatal(err)
	}
	want := Status{Protocol: 1, Version: "v-test", PID: 42, StartedAt: started, UptimeSeconds: 90, PeerMode: PeerSameUID}
	if !resp.OK || resp.ID != "s1" || resp.Status == nil || *resp.Status != want {
		t.Fatalf("status = %+v (status %+v), want %+v", resp, resp.Status, want)
	}
}

func TestPeerVerification(t *testing.T) {
	t.Parallel()
	own := uint32(os.Getuid()) //nolint:gosec // test
	other := own + 1000
	tests := []struct {
		name     string
		policy   PeerPolicy
		peerUID  uint32
		credErr  error
		wantOK   bool
		wantMode PeerMode
	}{
		{name: "same uid", policy: NewPeerPolicy(), peerUID: own, wantOK: true, wantMode: PeerSameUID},
		{name: "other uid rejected", policy: NewPeerPolicy(), peerUID: other},
		{name: "allow-listed uid", policy: NewPeerPolicy(other), peerUID: other, wantOK: true, wantMode: PeerAllowList},
		{name: "own uid still allowed with allow-list", policy: NewPeerPolicy(other), peerUID: own, wantOK: true, wantMode: PeerAllowList},
		{name: "credential error rejected", policy: NewPeerPolicy(), credErr: errors.New("boom")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if tt.policy.Mode() != tt.wantMode && tt.wantMode != "" {
				t.Fatalf("Mode = %q, want %q", tt.policy.Mode(), tt.wantMode)
			}
			var handled atomic.Int32
			h := handlerFunc(func(context.Context, Request) Response { handled.Add(1); return Response{OK: true} })
			p := testPaths(t)
			startServer(t, p, &Server{
				Handler: h,
				Policy:  tt.policy,
				PeerCred: func(*net.UnixConn) (PeerCred, error) {
					return PeerCred{UID: tt.peerUID, PID: 1}, tt.credErr
				},
			})
			_, err := Call(callCtx(t), p.Socket, Request{Type: TypePing})
			if tt.wantOK && err != nil {
				t.Fatalf("Call: %v", err)
			}
			if !tt.wantOK {
				if code := remoteCode(err); code != CodePeerRejected {
					t.Fatalf("Call error = %v, want code %q", err, CodePeerRejected)
				}
				if handled.Load() != 0 {
					t.Fatal("handler ran for a rejected peer")
				}
			}
		})
	}
}

func TestRealPeerCred(t *testing.T) {
	t.Parallel()
	p := testPaths(t)
	got := make(chan PeerCred, 1)
	startServer(t, p, &Server{PeerCred: func(c *net.UnixConn) (PeerCred, error) {
		cred, err := SOPeerCred(c)
		got <- cred
		return cred, err
	}})
	if _, err := Call(callCtx(t), p.Socket, Request{Type: TypePing}); err != nil {
		t.Fatal(err)
	}
	cred := <-got
	if int(cred.UID) != os.Getuid() || int(cred.PID) != os.Getpid() {
		t.Fatalf("SO_PEERCRED = %+v, want uid %d pid %d", cred, os.Getuid(), os.Getpid())
	}
}

// remoteCode returns the daemon's refusal code carried by err, or "".
func remoteCode(err error) ErrorCode {
	var re *RemoteError
	if errors.As(err, &re) {
		return re.Code
	}
	return ""
}

type handlerFunc func(context.Context, Request) Response

func (f handlerFunc) Handle(ctx context.Context, r Request) Response { return f(ctx, r) }

// rawExchange writes raw bytes and returns the decoded response lines read
// until the server closes the connection.
func rawExchange(t *testing.T, socket string, payload []byte) []Response {
	t.Helper()
	conn, err := dial(t, socket)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	go func() { _, _ = conn.Write(payload) }()
	r := bufio.NewReader(conn)
	var out []Response
	for {
		line, err := ReadLine(r)
		if err != nil {
			return out
		}
		resp, err := DecodeResponse(line)
		if err != nil {
			t.Fatalf("server sent an invalid response: %v", err)
		}
		out = append(out, resp)
	}
}

func TestServerBadInput(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		payload string
		want    []ErrorCode // "" = OK
	}{
		{name: "garbage then ping", payload: "garbage\n{\"v\":1,\"type\":\"ping\"}\n", want: []ErrorCode{CodeMalformed, ""}},
		{name: "unknown version", payload: "{\"v\":9,\"type\":\"ping\"}\n", want: []ErrorCode{CodeUnsupportedVersion}},
		{name: "unknown field", payload: "{\"v\":1,\"type\":\"ping\",\"x\":1}\n", want: []ErrorCode{CodeMalformed}},
		{name: "unknown type", payload: "{\"v\":1,\"type\":\"nope\"}\n", want: []ErrorCode{CodeUnknownType}},
		{name: "oversized line", payload: strings.Repeat("a", MaxLineBytes+10) + "\n{\"v\":1,\"type\":\"ping\"}\n", want: []ErrorCode{CodeLineTooLong}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := testPaths(t)
			// Long enough to read an oversized line under the race detector.
			startServer(t, p, &Server{ReadTimeout: 3 * time.Second})
			got := rawExchange(t, p.Socket, []byte(tt.payload))
			if len(got) != len(tt.want) {
				t.Fatalf("got %d responses %+v, want %d", len(got), got, len(tt.want))
			}
			for i, w := range tt.want {
				switch {
				case w == "" && !got[i].OK:
					t.Errorf("response %d = %+v, want OK", i, got[i])
				case w != "" && (got[i].Error == nil || got[i].Error.Code != w):
					t.Errorf("response %d = %+v, want code %q", i, got[i], w)
				}
			}
		})
	}
}

func TestServerRequestsPerConnection(t *testing.T) {
	t.Parallel()
	p := testPaths(t)
	startServer(t, p, &Server{RequestsPerCon: 3})
	got := rawExchange(t, p.Socket, []byte(strings.Repeat("{\"v\":1,\"type\":\"ping\"}\n", 10)))
	if len(got) != 3 {
		t.Fatalf("got %d responses, want 3", len(got))
	}
}

func TestServerSlowClientTimesOut(t *testing.T) {
	t.Parallel()
	p := testPaths(t)
	startServer(t, p, &Server{ReadTimeout: 100 * time.Millisecond})
	conn, err := dial(t, p.Socket)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte(`{"v":1,`)); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("server answered a partial line")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("server held a slow connection for %v", d)
	}
}

func TestServerConnectionCap(t *testing.T) {
	t.Parallel()
	p := testPaths(t)
	startServer(t, p, &Server{MaxConns: 2, ReadTimeout: 5 * time.Second})
	// Two idle connections fill the server.
	for range 2 {
		c, err := dial(t, p.Socket)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
	}
	// The accept loop sees connections in order; retry until both are counted.
	deadline := time.Now().Add(2 * time.Second)
	for {
		_, err := Call(callCtx(t), p.Socket, Request{Type: TypePing})
		if remoteCode(err) == CodeBusy {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		if time.Now().After(deadline) {
			t.Fatal("third connection was served")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestServerConcurrentClients: every call gets its own answer. There is a slot
// for every call: a server frees a slot a moment after the client has its
// answer, so with fewer, a loaded machine rightly answers busy.
func TestServerConcurrentClients(t *testing.T) {
	t.Parallel()
	const clients, calls = 64, 5
	p := testPaths(t)
	startServer(t, p, &Server{MaxConns: clients * calls})
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	var failures atomic.Int32
	for range clients {
		wg.Go(func() {
			for range calls {
				if _, err := Call(ctx, p.Socket, Request{Type: TypeStatus}); err != nil {
					t.Logf("call: %v", err)
					failures.Add(1)
				}
			}
		})
	}
	wg.Wait()
	if n := failures.Load(); n != 0 {
		t.Fatalf("%d concurrent calls failed", n)
	}
}

// TestAcquire: a connection over the limit waits for a slot, but not for long.
func TestAcquire(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		freed time.Duration
		want  bool
	}{
		{"freed in time", busyWait - time.Millisecond, true},
		{"freed too late", busyWait + time.Millisecond, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) { // a fake clock
				sem := make(chan struct{}, 1)
				sem <- struct{}{}
				time.AfterFunc(tt.freed, func() { <-sem })
				if got := acquire(t.Context(), sem); got != tt.want {
					t.Errorf("acquire = %v, want %v", got, tt.want)
				}
				time.Sleep(2 * busyWait)
			})
		})
	}
}

func TestServeShutdown(t *testing.T) {
	t.Parallel()
	p := testPaths(t)
	stop := startServer(t, p, &Server{ReadTimeout: time.Minute})
	// An idle connection must not delay shutdown.
	c, err := dial(t, p.Socket)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if _, err := Call(callCtx(t), p.Socket, Request{Type: TypePing}); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return after cancel")
	}
	if _, err := os.Lstat(p.Socket); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("socket still present after shutdown: %v", err)
	}
	// The lock is released: a new daemon can start.
	l, err := Listen(t.Context(), p)
	if err != nil {
		t.Fatalf("Listen after shutdown: %v", err)
	}
	_ = l.Close()
}

func TestCallHonorsDeadline(t *testing.T) {
	t.Parallel()
	p := testPaths(t)
	slow := handlerFunc(func(ctx context.Context, _ Request) Response {
		select {
		case <-ctx.Done():
		case <-time.After(3 * time.Second):
		}
		return Response{OK: true}
	})
	startServer(t, p, &Server{Handler: slow})
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := Call(ctx, p.Socket, Request{Type: TypePing})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Call error = %v, want deadline exceeded", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("Call took %v despite a 100 ms deadline", d)
	}
}

// TestCallLatency keeps the round trip far inside the 200 ms hook budget
// (D4). It checks the median, so one GC pause under -race does not fail it;
// BenchmarkCallStatus gives the real number (D24).
func TestCallLatency(t *testing.T) {
	t.Parallel()
	p := testPaths(t)
	startServer(t, p, &Server{})
	durations := make([]time.Duration, 0, 51)
	for range 51 {
		start := time.Now()
		if _, err := Call(callCtx(t), p.Socket, Request{Type: TypeStatus}); err != nil {
			t.Fatal(err)
		}
		durations = append(durations, time.Since(start))
	}
	slices.Sort(durations)
	if median := durations[len(durations)/2]; median > 20*time.Millisecond {
		t.Fatalf("median status round trip %v, want < 20 ms (budget 200 ms)", median)
	}
}

func BenchmarkCallStatus(b *testing.B) {
	dir, err := os.MkdirTemp("", "lr")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = os.RemoveAll(dir) })
	p, err := ResolvePaths(envWith(dir))
	if err != nil {
		b.Fatal(err)
	}
	l, err := Listen(b.Context(), p)
	if err != nil {
		b.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{Handler: &BaseHandler{Version: "bench", StartedAt: time.Now()}, Policy: NewPeerPolicy()}
	done := make(chan struct{})
	go func() { _ = s.Serve(ctx, l); close(done) }()
	b.Cleanup(func() { cancel(); <-done; _ = l.Close() })
	for b.Loop() {
		ctx, cancel := context.WithTimeout(b.Context(), time.Second)
		_, err := Call(ctx, p.Socket, Request{Type: TypeStatus})
		cancel()
		if err != nil {
			b.Fatal(err)
		}
	}
}

func TestServeKeepsLockUntilClose(t *testing.T) {
	t.Parallel()
	p := testPaths(t)
	l, err := Listen(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := (&Server{Handler: &BaseHandler{}, Policy: NewPeerPolicy()}).Serve(ctx, l); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	// Serve has returned but the Listener is not closed: still one instance.
	if l2, err := Listen(t.Context(), p); !errors.Is(err, ErrAlreadyRunning) {
		if err == nil {
			_ = l2.Close()
		}
		t.Fatalf("Listen after Serve, before Close = %v, want %v", err, ErrAlreadyRunning)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestServeWithoutHandler(t *testing.T) {
	t.Parallel()
	if err := (&Server{}).Serve(t.Context(), nil); !errors.Is(err, ErrNoHandler) {
		t.Fatalf("Serve without handler = %v, want %v", err, ErrNoHandler)
	}
}

func TestServerHandlerFailures(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		h    Handler
	}{
		{name: "panic", h: handlerFunc(func(context.Context, Request) Response { panic("boom") })},
		{name: "neither ok nor error", h: handlerFunc(func(context.Context, Request) Response { return Response{} })},
		{name: "ok and error", h: handlerFunc(func(context.Context, Request) Response {
			return Response{OK: true, Error: &Error{Code: CodeBusy}}
		})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := testPaths(t)
			startServer(t, p, &Server{Handler: tt.h})
			for range 2 { // the daemon survives and keeps answering
				_, err := Call(callCtx(t), p.Socket, Request{Type: TypePing})
				if code := remoteCode(err); code != CodeInternal {
					t.Fatalf("Call error = %v, want code %q", err, CodeInternal)
				}
			}
		})
	}
}

func TestServerConnectionLifetime(t *testing.T) {
	t.Parallel()
	p := testPaths(t)
	startServer(t, p, &Server{ReadTimeout: time.Second, ConnLifetime: 300 * time.Millisecond})
	conn, err := dial(t, p.Socket)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	r := bufio.NewReader(conn)
	start := time.Now()
	// A client trickling valid pings is still cut off at the lifetime.
	for time.Since(start) < 3*time.Second {
		if _, err := conn.Write([]byte("{\"v\":1,\"type\":\"ping\"}\n")); err != nil {
			break
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := ReadLine(r); err != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("connection lived %v, want about 300 ms", d)
	}
}

func TestCallRequiresDeadline(t *testing.T) {
	t.Parallel()
	if _, err := Call(t.Context(), "/nonexistent/leurre.sock", Request{Type: TypePing}); !errors.Is(err, ErrNoDeadline) {
		t.Fatalf("Call without deadline = %v, want %v", err, ErrNoDeadline)
	}
}

func TestCallChecksServer(t *testing.T) {
	t.Parallel()
	p := testPaths(t)
	startServer(t, p, &Server{})
	// The daemon runs as us: expecting another user must fail closed.
	_, err := CallAs(callCtx(t), p.Socket, ownUID()+1000, Request{Type: TypePing})
	if !errors.Is(err, ErrUnsafeDir) && !errors.Is(err, ErrWrongServer) {
		t.Fatalf("CallAs(other uid) = %v, want %v or %v", err, ErrUnsafeDir, ErrWrongServer)
	}
	// A loosened socket directory is not trusted.
	if err := os.Chmod(p.Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Call(callCtx(t), p.Socket, Request{Type: TypePing}); !errors.Is(err, ErrUnsafeDir) {
		t.Fatalf("Call with a 0755 directory = %v, want %v", err, ErrUnsafeDir)
	}
	if err := os.Chmod(p.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestCheckSocketDetectsReplacement(t *testing.T) {
	t.Parallel()
	p := testPaths(t)
	l, err := Listen(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	if err := l.CheckSocket(); err != nil {
		t.Fatalf("CheckSocket on a fresh listener: %v", err)
	}
	// An impostor removes the socket and binds its own at the same path.
	if err := os.Remove(p.Socket); err != nil {
		t.Fatal(err)
	}
	fake, err := net.ListenUnix("unix", &net.UnixAddr{Name: p.Socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fake.Close() }()
	if err := l.CheckSocket(); !errors.Is(err, ErrSocketReplaced) {
		t.Fatalf("CheckSocket after replacement = %v, want %v", err, ErrSocketReplaced)
	}
}

func TestListenRefusesWritableParent(t *testing.T) {
	t.Parallel()
	base := shortDir(t)
	if err := os.Chmod(base, 0o777); err != nil { //nolint:gosec // the test needs a world-writable directory
		t.Fatal(err)
	}
	p, err := ResolvePaths(envWith(base))
	if err != nil {
		t.Fatal(err)
	}
	l, err := Listen(t.Context(), p)
	if err == nil {
		_ = l.Close()
	}
	if !errors.Is(err, ErrUnsafeDir) {
		t.Fatalf("Listen under a world-writable parent = %v, want %v", err, ErrUnsafeDir)
	}
}

// TestActivatedSocket: the daemon takes only the socket that systemd made at
// the expected path, in a directory that others cannot change (D36).
func TestActivatedSocket(t *testing.T) {
	t.Parallel()
	dir := shortDir(t)
	p := Paths{Dir: dir, Socket: filepath.Join(dir, socketName), System: true}
	file := func(path string) *os.File {
		t.Helper()
		l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		f, err := l.File()
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	if _, err := listenerFrom(file(filepath.Join(dir, "other")), p, ownUID()); !errors.Is(err, ErrNotActivated) {
		t.Errorf("other socket: %v", err)
	}
	if _, err := listenerFrom(file(p.Socket), p, ownUID()+1); !errors.Is(err, ErrUnsafeDir) {
		t.Errorf("directory of someone else: %v", err)
	}
	if err := os.Remove(p.Socket); err != nil {
		t.Fatal(err)
	}
	l, err := listenerFrom(file(p.Socket), p, ownUID())
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(l.CheckSocket(), l.Close()); err != nil {
		t.Error(err)
	}
	if _, err := os.Lstat(p.Socket); err != nil {
		t.Errorf("the daemon deleted systemd's socket: %v", err)
	}
	if _, err := ListenActivated(func(string) string { return "" }, p); !errors.Is(err, ErrNotActivated) {
		t.Errorf("started by hand: %v", err)
	}
	// A client refuses a server that is not root's.
	if _, err := p.Dial(testDeadline(t)); err == nil {
		t.Error("a socket in a directory of this user was accepted")
	}
}

func testDeadline(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestCallConn(t *testing.T) {
	t.Parallel()
	client, server, err := Pair()
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{Handler: &BaseHandler{Version: "dev", PID: 7, PeerMode: PeerAllowList}, Policy: NewPeerPolicy(ownUID() + 1)}
	ctx := testDeadline(t)
	go srv.ServeConn(ctx, server)
	resp, err := CallConn(ctx, client, Request{Type: TypeStatus})
	if err != nil || resp.Status == nil || resp.Status.PID != 7 {
		t.Fatalf("%+v, %v", resp, err)
	}
}
