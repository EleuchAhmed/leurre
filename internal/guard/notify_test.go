package guard

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/EleuchAhmed/leurre/internal/store"
)

func env(kv map[string]string) func(string) string { return func(k string) string { return kv[k] } }

func TestBusAddress(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ bus, runtime, want string }{
		{"unix:path=/run/user/1/bus", "", "/run/user/1/bus"},
		{"unix:path=/run/a%20b,guid=1", "", "/run/a b"},
		{"unix:abstract=/tmp/x,guid=1", "", "@/tmp/x"},
		{"tcp:host=evil.example,port=1;unix:path=/b", "", "/b"},
		{"", "/run/user/1", "/run/user/1/bus"},
		// Never the network, never a program that starts a bus (rule 5).
		{"tcp:host=evil.example,port=1", "/run/user/1", ""},
		{"autolaunch:", "/run/user/1", ""},
		{"unixexec:path=/bin/sh", "/run/user/1", ""},
		{"unix:path=relative", "", ""},
		{"", "", ""},
	} {
		got, err := busAddress(env(map[string]string{"DBUS_SESSION_BUS_ADDRESS": tt.bus, "XDG_RUNTIME_DIR": tt.runtime}))
		if got != tt.want || (err != nil) != (tt.want == "") {
			t.Errorf("%q, %q: %q, %v", tt.bus, tt.runtime, got, err)
		}
	}
}

type fakeDesktop struct{ got chan string }

func (f fakeDesktop) GetCapabilities() ([]string, *dbus.Error) { return []string{"body"}, nil }

func (f fakeDesktop) Notify(_ string, _ uint32, _, _, body string, _ []string, _ map[string]dbus.Variant, _ int32) (uint32, *dbus.Error) {
	f.got <- body
	return 1, nil
}

// TestDesktop shows a notification through a private bus, never the user's.
func TestDesktop(t *testing.T) {
	t.Parallel()
	bin, err := exec.LookPath("dbus-daemon")
	if err != nil {
		t.Skip("no dbus-daemon")
	}
	sock := filepath.Join(t.TempDir(), "bus")
	addr := "unix:path=" + sock
	cmd := exec.CommandContext(t.Context(), bin, "--session", "--nofork", "--nopidfile", "--address="+addr)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	var conn *dbus.Conn
	for range 100 {
		if conn, err = dbus.Connect(addr); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	getenv := env(map[string]string{"DBUS_SESSION_BUS_ADDRESS": addr})
	logs := slog.New(slog.DiscardHandler)
	n := NewNotifier(getenv, logs)
	n.Probe(t.Context(), getenv)
	if n.Available() {
		t.Error("available without a service")
	}

	f := fakeDesktop{got: make(chan string, 1)}
	if err := conn.Export(f, "/org/freedesktop/Notifications", "org.freedesktop.Notifications"); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.RequestName("org.freedesktop.Notifications", 0); err != nil {
		t.Fatal(err)
	}
	if n.Probe(t.Context(), getenv); !n.Available() {
		t.Error("not available")
	}
	go n.Run(t.Context())
	n.Alert(store.KindHooksLost)
	select {
	case body := <-f.got:
		if body != alerts[store.KindHooksLost] {
			t.Errorf("body %q", body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no notification")
	}
}

// TestSilentBus: a bus that accepts and never answers does not hold the
// notifier.
func TestSilentBus(t *testing.T) {
	t.Parallel()
	sock := filepath.Join(t.TempDir(), "bus")
	var lc net.ListenConfig
	l, err := lc.Listen(t.Context(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	start := time.Now()
	err = sendDesktop(t.Context(), env(map[string]string{"DBUS_SESSION_BUS_ADDRESS": "unix:path=" + sock}), "x")
	if !errors.Is(err, ErrNoDesktop) || time.Since(start) > notifyTimeout+2*time.Second {
		t.Errorf("%v after %v", err, time.Since(start))
	}
}

// TestAlertFlood: one notification per kind and minute, no notification for
// the rest, and a full queue never blocks.
func TestAlertFlood(t *testing.T) {
	t.Parallel()
	n := NewNotifier(env(nil), slog.New(slog.DiscardHandler))
	now := time.Now()
	n.now = func() time.Time { return now }
	for range 1000 {
		n.Alert(store.KindTamperInCall)
		n.Alert(store.KindIncompleteCall)
	}
	if len(n.queue) != 1 {
		t.Errorf("%d queued", len(n.queue))
	}
	now = now.Add(sameKind)
	n.Alert(store.KindTamperInCall)
	if len(n.queue) != 2 {
		t.Errorf("%d queued after a minute", len(n.queue))
	}
	for range 100 {
		n.Show("x")
	}
	for kind, text := range alerts {
		if strings.ContainsAny(text, "<>&") {
			t.Errorf("%s: markup in the text", kind)
		}
	}
}

// TestHeartbeat: one alert when the daemon stops, one when it is back,
// nothing for a restart (L1).
func TestHeartbeat(t *testing.T) {
	t.Parallel()
	n := NewNotifier(env(nil), slog.New(slog.DiscardHandler))
	answers := []bool{true, false, false, true, false, false, false, false, false, true, true}
	ctx, cancel := context.WithCancel(t.Context())
	i := 0
	h := &Heartbeat{
		Alive: func(context.Context) error {
			if i++; i >= len(answers) {
				cancel()
			}
			if !answers[min(i, len(answers))-1] {
				return errors.New("down")
			}
			return nil
		},
		Notifier: n, Logger: slog.New(slog.DiscardHandler), Every: time.Millisecond, Misses: 3,
	}
	h.Run(ctx)
	if len(n.queue) != 2 || <-n.queue != textStopped || <-n.queue != textBack {
		t.Error("wrong alerts")
	}
}
