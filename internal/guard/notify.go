package guard

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/EleuchAhmed/leurre/internal/store"
)

const (
	notifyTimeout = 3 * time.Second
	// sameKind: an agent that repeats a refused call must not flood the
	// desktop (L6). The history has every event.
	sameKind = time.Minute
	seeMore  = " See `leurre history`."
)

// alerts are the events worth interrupting the user. The texts are fixed: a
// notification is visible to anyone near the screen, and names from outside
// could carry markup.
var alerts = map[store.Kind]string{
	store.KindTrapInCall:        "An AI agent tried to use a trap value. Leurre blocked the call." + seeMore,
	store.KindTrapInResponse:    "A trap value was in an AI agent's response. It was detected, not prevented." + seeMore,
	store.KindTrapFileInCall:    "An AI agent tried to use Leurre's trap files. Leurre blocked the call." + seeMore,
	store.KindTrapReadByAgent:   "A program started by an AI agent read a trap file. It was not blocked." + seeMore,
	store.KindTamperInCall:      "An AI agent ran a command against Leurre. Leurre blocked it." + seeMore,
	store.KindHooksLost:         "Leurre's hook was removed or changed in Claude Code's settings. Calls may not be checked." + seeMore,
	store.KindHooksDisabled:     "A project switches off every Claude Code hook, including Leurre's." + seeMore,
	store.KindConfigChanged:     "Leurre's configuration changed. If it was not you, check it." + seeMore,
	store.KindTrapsLost:         "Leurre's trap files stopped working. Possible tampering." + seeMore,
	store.KindTrapsDisabled:     "Leurre's trap files were turned off. If it was not you, turn them on again." + seeMore,
	store.KindTrapsRenewed:      "Leurre's trap registry was lost. Possible tampering." + seeMore,
	store.KindServerAdded:       "A new MCP server was added to an AI agent. Check that you did it." + seeMore,
	store.KindServerChanged:     "An MCP server of an AI agent changed. Check that you did it." + seeMore,
	store.KindExtensionAdded:    "A new plugin or connector was added to an AI agent. Check that you did it." + seeMore,
	store.KindHooksChanged:      "The hooks of an AI agent changed. Check that you did it." + seeMore,
	store.KindUserMemoryChanged: "The instructions an AI agent reads in every session changed. Read them if you did not do it." + seeMore,
	store.KindPathHigh:          "An AI agent can now leak private data without you clicking. See `leurre scan`.",
	store.KindHistoryLost:       "Leurre's history was lost. Possible tampering." + seeMore,
}

// ErrNoDesktop: there is no session bus or no notification service (server,
// WSL).
var ErrNoDesktop = errors.New("no desktop notification service")

// Notifier shows desktop notifications in the background (D15).
type Notifier struct {
	mu     sync.Mutex // last
	send   func(ctx context.Context, text string) error
	logger *slog.Logger
	queue  chan string
	last   map[store.Kind]time.Time
	now    func() time.Time
	failed atomic.Bool
}

// NewNotifier uses the session bus named by the environment.
func NewNotifier(getenv func(string) string, logger *slog.Logger) *Notifier {
	return &Notifier{
		send:   func(ctx context.Context, text string) error { return sendDesktop(ctx, getenv, text) },
		logger: logger, queue: make(chan string, 16), last: map[store.Kind]time.Time{}, now: time.Now,
	}
}

// Available reports whether the last attempt worked, or whether the service
// answered at start.
func (n *Notifier) Available() bool { return !n.failed.Load() }

// Run sends the queued notifications until ctx is canceled.
func (n *Notifier) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case text := <-n.queue:
			n.result(ctx, n.send(ctx, text))
		}
	}
}

// Probe checks, without showing anything, that notifications can be shown.
func (n *Notifier) Probe(ctx context.Context, getenv func(string) string) {
	n.result(ctx, withDesktop(ctx, getenv, func(ctx context.Context, o dbus.BusObject) error {
		return o.CallWithContext(ctx, "org.freedesktop.Notifications.GetCapabilities", 0).Err
	}))
}

func (n *Notifier) result(ctx context.Context, err error) {
	if ctx.Err() != nil {
		return
	}
	if was := n.failed.Swap(err != nil); err != nil && !was {
		n.logger.WarnContext(ctx, "notify: alerts cannot be shown on the desktop; see `leurre status` and `leurre history`", "err", err)
	}
}

// Alert shows the notification of an event, if it is worth one. It never
// blocks.
func (n *Notifier) Alert(kind store.Kind) {
	text, ok := alerts[kind]
	if !ok {
		return
	}
	n.mu.Lock()
	now := n.now()
	repeated := now.Sub(n.last[kind]) < sameKind
	if !repeated {
		n.last[kind] = now
	}
	n.mu.Unlock()
	if !repeated {
		n.Show(text)
	}
}

// Show queues a text and never blocks.
func (n *Notifier) Show(text string) {
	select {
	case n.queue <- text:
	default:
	}
}

func sendDesktop(ctx context.Context, getenv func(string) string, text string) error {
	return withDesktop(ctx, getenv, func(ctx context.Context, o dbus.BusObject) error {
		const critical = byte(2)
		return o.CallWithContext(ctx, "org.freedesktop.Notifications.Notify", 0,
			"Leurre", uint32(0), "security-high", "Leurre", text, []string{},
			map[string]dbus.Variant{"urgency": dbus.MakeVariant(critical)}, int32(-1)).Err
	})
}

func withDesktop(ctx context.Context, getenv func(string) string, f func(context.Context, dbus.BusObject) error) error {
	ctx, cancel := context.WithTimeout(ctx, notifyTimeout)
	defer cancel()
	addr, err := busAddress(getenv)
	if err != nil {
		return err
	}
	// Dialed here, not by the library: it also accepts TCP addresses and can
	// start a bus (rule 5).
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", addr)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNoDesktop, err)
	}
	uc, ok := c.(*net.UnixConn)
	if !ok {
		_ = c.Close()
		return ErrNoDesktop
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = uc.SetDeadline(deadline) // a bus that never answers
	}
	conn, err := dbus.ConnectUnix(uc)
	if err != nil {
		_ = uc.Close()
		return fmt.Errorf("%w: %w", ErrNoDesktop, err)
	}
	defer func() { _ = conn.Close() }()
	if err := f(ctx, conn.Object("org.freedesktop.Notifications", "/org/freedesktop/Notifications")); err != nil {
		return fmt.Errorf("%w: %w", ErrNoDesktop, err)
	}
	return nil
}

// busAddress returns the socket of the session bus: only Unix sockets.
func busAddress(getenv func(string) string) (string, error) {
	for addr := range strings.SplitSeq(getenv("DBUS_SESSION_BUS_ADDRESS"), ";") {
		rest, ok := strings.CutPrefix(addr, "unix:")
		if !ok {
			continue
		}
		for kv := range strings.SplitSeq(rest, ",") {
			k, v, _ := strings.Cut(kv, "=")
			v, err := url.PathUnescape(v)
			if err != nil {
				continue
			}
			switch {
			case k == "path" && filepath.IsAbs(v):
				return v, nil
			case k == "abstract" && v != "":
				return "@" + v, nil
			}
		}
	}
	if dir := getenv("XDG_RUNTIME_DIR"); getenv("DBUS_SESSION_BUS_ADDRESS") == "" && filepath.IsAbs(dir) {
		return filepath.Join(dir, "bus"), nil
	}
	return "", ErrNoDesktop
}
