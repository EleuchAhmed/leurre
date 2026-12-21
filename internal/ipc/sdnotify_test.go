package ipc

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// fakeSystemd listens on a datagram socket and returns its address and the
// channel of received states.
func fakeSystemd(t *testing.T) (string, <-chan string) {
	t.Helper()
	addr := filepath.Join(shortDir(t), "notify")
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: addr, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	ch := make(chan string, 64)
	go func() {
		buf := make([]byte, 256)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				close(ch)
				return
			}
			ch <- string(buf[:n])
		}
	}()
	return addr, ch
}

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestNotify(t *testing.T) {
	t.Parallel()
	addr, ch := fakeSystemd(t)
	if err := Notify(t.Context(), env(map[string]string{"NOTIFY_SOCKET": addr}), "READY=1"); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-ch:
		if got != "READY=1" {
			t.Fatalf("got %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no notification received")
	}
}

func TestNotifyOutsideSystemd(t *testing.T) {
	t.Parallel()
	if err := Notify(t.Context(), env(nil), "READY=1"); err != nil {
		t.Fatalf("Notify without NOTIFY_SOCKET = %v, want nil", err)
	}
	if err := Notify(t.Context(), env(map[string]string{"NOTIFY_SOCKET": "relative"}), "READY=1"); err == nil {
		t.Fatal("Notify accepted a relative address")
	}
}

func TestWatchdogInterval(t *testing.T) {
	t.Parallel()
	pid := strconv.Itoa(os.Getpid())
	tests := []struct {
		name    string
		env     map[string]string
		want    time.Duration
		wantOK  bool
		wantErr bool
	}{
		{name: "unset", env: nil},
		{name: "enabled", env: map[string]string{"WATCHDOG_USEC": "10000000"}, want: 10 * time.Second, wantOK: true},
		{name: "our pid", env: map[string]string{"WATCHDOG_USEC": "2000", "WATCHDOG_PID": pid}, want: 2 * time.Millisecond, wantOK: true},
		{name: "other pid", env: map[string]string{"WATCHDOG_USEC": "2000", "WATCHDOG_PID": "1"}},
		{name: "zero", env: map[string]string{"WATCHDOG_USEC": "0"}, wantErr: true},
		{name: "garbage", env: map[string]string{"WATCHDOG_USEC": "-5"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok, err := WatchdogInterval(env(tt.env))
			if got != tt.want || ok != tt.wantOK || (err != nil) != tt.wantErr {
				t.Fatalf("WatchdogInterval = %v, %v, %v; want %v, %v, err %v", got, ok, err, tt.want, tt.wantOK, tt.wantErr)
			}
		})
	}
}

func TestRunWatchdogPingsOnlyWhenHealthy(t *testing.T) {
	t.Parallel()
	addr, ch := fakeSystemd(t)
	var healthy atomic.Bool
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		RunWatchdog(ctx, env(map[string]string{"NOTIFY_SOCKET": addr}), 40*time.Millisecond,
			func(context.Context) error {
				if healthy.Load() {
					return nil
				}
				return errors.New("socket not answering")
			}, slog.New(slog.DiscardHandler))
		close(done)
	}()

	select {
	case got := <-ch:
		t.Fatalf("watchdog pinged while unhealthy: %q", got)
	case <-time.After(200 * time.Millisecond):
	}
	healthy.Store(true)
	select {
	case got := <-ch:
		if got != "WATCHDOG=1" {
			t.Fatalf("got %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("watchdog never pinged while healthy")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("RunWatchdog did not stop on cancel")
	}
}
