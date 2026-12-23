package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EleuchAhmed/leurre/internal/ipc"
)

func noEnv(string) string { return "" }

// runtimeEnv returns a getenv with XDG_RUNTIME_DIR set to a short temporary
// directory (sun_path is limited to 107 bytes).
func runtimeEnv(t *testing.T) (func(string) string, string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "lr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return func(k string) string {
		switch k {
		case "XDG_RUNTIME_DIR", "HOME": // HOME: traps and key file in the temporary dir
			return dir
		}
		return ""
	}, dir
}

// withSystemd adds a fake systemd notification socket to getenv and returns
// the channel of the states the daemon sends to it.
func withSystemd(t *testing.T, getenv func(string) string, extra map[string]string) (func(string) string, <-chan string) {
	t.Helper()
	addr := filepath.Join(getenv("XDG_RUNTIME_DIR"), "notify")
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: addr, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	ch := make(chan string, 256)
	go func() {
		defer close(ch)
		buf := make([]byte, 256)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			select {
			case ch <- string(buf[:n]):
			default: // the test stopped reading
			}
		}
	}()
	return func(k string) string {
		if k == "NOTIFY_SOCKET" {
			return addr
		}
		if v, ok := extra[k]; ok {
			return v
		}
		return getenv(k)
	}, ch
}

// waitFor reads states until want arrives.
func waitFor(t *testing.T, ch <-chan string, want string) {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case got, ok := <-ch:
			if !ok {
				t.Fatalf("notification socket closed before %q", want)
			}
			if got == want {
				return
			}
		case <-timeout:
			t.Fatalf("no %q notification", want)
		}
	}
}

// syncBuffer is a bytes.Buffer safe for the daemon's logger and the test.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// startDaemon runs `leurre daemon args...` until the returned stop is called
// and waits for its READY=1 notification; stop returns the daemon's error.
func startDaemon(t *testing.T, getenv func(string) string, args ...string) (stop func() error, logs *syncBuffer, states <-chan string) {
	t.Helper()
	getenv, states = withSystemd(t, getenv, nil)
	ctx, cancel := context.WithCancel(context.Background())
	logs = &syncBuffer{}
	done := make(chan error, 1)
	go func() { done <- run(ctx, append([]string{"daemon"}, args...), io.Discard, logs, getenv) }()
	var once sync.Once
	var err error
	stop = func() error {
		once.Do(func() { cancel(); err = <-done })
		return err
	}
	t.Cleanup(func() { _ = stop() })
	waitFor(t, states, "READY=1")
	return stop, logs, states
}

func TestDaemonAndStatus(t *testing.T) {
	t.Parallel()
	getenv, dir := runtimeEnv(t)
	stop, logs, states := startDaemon(t, getenv)

	var out bytes.Buffer
	if err := run(t.Context(), []string{"status"}, &out, io.Discard, getenv); err != nil {
		t.Fatalf("status: %v", err)
	}
	for _, want := range []string{"daemon:   running", "protocol: 1", "pid:      " + strconv.Itoa(os.Getpid()), "peers:    same-uid", filepath.Join(dir, "leurre", "leurre.sock")} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("status output %q lacks %q", out.String(), want)
		}
	}

	// A second daemon refuses to start and leaves the first one running.
	err := run(t.Context(), []string{"daemon"}, io.Discard, io.Discard, getenv)
	if !errors.Is(err, ipc.ErrAlreadyRunning) {
		t.Fatalf("second daemon error = %v, want %v", err, ipc.ErrAlreadyRunning)
	}
	if err := run(t.Context(), []string{"status"}, io.Discard, io.Discard, getenv); err != nil {
		t.Fatalf("status after refused second daemon: %v", err)
	}

	if err := stop(); err != nil {
		t.Fatalf("daemon returned %v on shutdown", err)
	}
	waitFor(t, states, "STOPPING=1")
	if _, err := os.Lstat(filepath.Join(dir, "leurre", "leurre.sock")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("socket left after shutdown: %v", err)
	}
	err = run(t.Context(), []string{"status"}, io.Discard, io.Discard, getenv)
	if !errors.Is(err, ipc.ErrDaemonNotRunning) {
		t.Fatalf("status after shutdown error = %v, want %v", err, ipc.ErrDaemonNotRunning)
	}
	if !strings.Contains(err.Error(), "leurre daemon") {
		t.Errorf("status error %q does not say how to start the daemon", err)
	}
	if !strings.Contains(logs.String(), "daemon: stopped") {
		t.Errorf("daemon logs lack the stop line: %s", logs.String())
	}
}

func TestDaemonAllowUID(t *testing.T) {
	t.Parallel()
	getenv, _ := runtimeEnv(t)
	startDaemon(t, getenv, "--allow-uid", strconv.Itoa(os.Getuid()+1000))
	var out bytes.Buffer
	if err := run(t.Context(), []string{"status"}, &out, io.Discard, getenv); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "peers:    allow-list") {
		t.Fatalf("status output %q, want allow-list peer mode", out.String())
	}
}

func TestDaemonAndStatusErrors(t *testing.T) {
	t.Parallel()
	getenv, _ := runtimeEnv(t)
	tests := []struct {
		name    string
		args    []string
		getenv  func(string) string
		wantErr error
		wantMsg string
	}{
		{name: "daemon without runtime dir", args: []string{"daemon"}, getenv: noEnv, wantErr: ipc.ErrNoRuntimeDir},
		{name: "status without runtime dir", args: []string{"status"}, getenv: noEnv, wantErr: ipc.ErrNoRuntimeDir},
		{name: "status without daemon", args: []string{"status"}, getenv: getenv, wantErr: ipc.ErrDaemonNotRunning},
		{name: "allow-uid not a number", args: []string{"daemon", "--allow-uid", "abc"}, getenv: getenv, wantMsg: "allow-uid"},
		{name: "allow-uid too large", args: []string{"daemon", "--allow-uid", "5000000000"}, getenv: getenv, wantMsg: "not a valid UID"},
		{name: "daemon extra args", args: []string{"daemon", "x"}, getenv: getenv, wantMsg: "unknown command"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := run(t.Context(), tt.args, io.Discard, io.Discard, tt.getenv)
			if err == nil {
				t.Fatal("run succeeded, want an error")
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Fatalf("error = %v, want %v", err, tt.wantErr)
			}
			if tt.wantMsg != "" && !strings.Contains(err.Error(), tt.wantMsg) {
				t.Fatalf("error = %q, want it to contain %q", err, tt.wantMsg)
			}
		})
	}
}

func TestDaemonWatchdog(t *testing.T) {
	t.Parallel()
	getenv, dir := runtimeEnv(t)
	getenv, states := withSystemd(t, getenv, map[string]string{"WATCHDOG_USEC": "100000"})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	logs := &syncBuffer{}
	go func() { done <- run(ctx, []string{"daemon"}, io.Discard, logs, getenv) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("daemon: %v", err)
		}
	}()
	waitFor(t, states, "READY=1")
	waitFor(t, states, "WATCHDOG=1")

	// An impostor replaces the socket: the watchdog must stop pinging so
	// systemd restarts the daemon (L16).
	sock := filepath.Join(dir, "leurre", "leurre.sock")
	if err := os.Remove(sock); err != nil {
		t.Fatal(err)
	}
	fake, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fake.Close() }()
	time.Sleep(60 * time.Millisecond) // let an in-flight tick finish
	for len(states) > 0 {
		<-states
	}
	select {
	case got := <-states:
		t.Fatalf("daemon kept notifying %q after its socket was replaced", got)
	case <-time.After(400 * time.Millisecond):
	}
	if !strings.Contains(logs.String(), "self-check failed") {
		t.Errorf("daemon did not log the failed self-check: %s", logs.String())
	}
}

func TestDaemonBadWatchdogIsLogged(t *testing.T) {
	t.Parallel()
	getenv, _ := runtimeEnv(t)
	getenv, states := withSystemd(t, getenv, map[string]string{"WATCHDOG_USEC": "garbage"})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	logs := &syncBuffer{}
	go func() { done <- run(ctx, []string{"daemon"}, io.Discard, logs, getenv) }()
	waitFor(t, states, "READY=1")
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "watchdog disabled") {
		t.Fatalf("bad WATCHDOG_USEC not logged: %s", logs.String())
	}
}

// TestAwaitStop: when the server ends without error as the stop signal
// arrives, its result is reported as received; waiting for a second one
// would hang the daemon at shutdown.
func TestAwaitStop(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	received := 0
	for range 200 { // select picks at random when both are ready
		served := make(chan error, 1)
		served <- nil
		err, finished := awaitStop(ctx, served)
		if err != nil || finished != (len(served) == 0) {
			t.Fatalf("err %v, finished %v, %d results left", err, finished, len(served))
		}
		if finished {
			received++
		}
	}
	if received == 0 || received == 200 {
		t.Errorf("only one outcome was exercised (%d/200)", received)
	}
}
