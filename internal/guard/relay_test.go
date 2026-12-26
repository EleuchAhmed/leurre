package guard

import (
	"log/slog"
	"testing"
	"time"

	"github.com/EleuchAhmed/leurre/internal/ipc"
	"github.com/EleuchAhmed/leurre/internal/store"
)

// TestRelay: the watcher in the session shows each new alert, not the old
// ones, and starts again with the daemon.
func TestRelay(t *testing.T) {
	t.Parallel()
	n := NewNotifier(func(string) string { return "" }, slog.New(slog.DiscardHandler))
	now := time.Now()
	n.now = func() time.Time { now = now.Add(time.Hour); return now }
	f := &Follower{Notifier: n}
	r := &Relay{}
	started := time.Now()
	status := func() *ipc.Status {
		return &ipc.Status{StartedAt: started, Guard: &ipc.GuardStatus{Relay: true, Alerts: r.Counts()}}
	}
	step := func(what string, want int) {
		t.Helper()
		f.Update(status())
		if got := len(n.queue); got != want {
			t.Errorf("%s: %d shown, want %d", what, got, want)
		}
		for len(n.queue) > 0 {
			<-n.queue
		}
	}
	r.Alert(store.KindTrapInCall)
	step("old", 0)
	step("nothing new", 0)
	r.Alert(store.KindTrapInCall)
	r.Alert(store.KindHooksLost)
	r.Alert(store.KindTrapRead) // not worth an alert
	step("two kinds", 2)
	started, r = started.Add(time.Minute), &Relay{}
	r.Alert(store.KindTrapInCall)
	step("restarted daemon", 1)
	f.Update(nil)
	f.Update(&ipc.Status{StartedAt: started, Guard: &ipc.GuardStatus{Relay: true, Alerts: []ipc.AlertCount{{Kind: "made-up", N: 3}}}})
	if len(n.queue) != 0 {
		t.Error("an unknown kind was shown")
	}
}
