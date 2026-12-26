package guard

import (
	"context"
	"log/slog"
	"time"
)

// Texts of the heartbeat.
const (
	textStopped = "Leurre does not answer any more: AI agents are not watched. If you did not stop it, run `leurre status`."
	textBack    = "Leurre is running again."
)

// Heartbeat watches the daemon from another process (L1): something that is
// killed cannot say so. alive asks the daemon for its status.
type Heartbeat struct {
	Alive    func(context.Context) error
	Notifier *Notifier
	Logger   *slog.Logger
	Every    time.Duration
	// Misses in a row before the alert: systemd restarts a crashed daemon
	// within a second or two.
	Misses int
}

// Run watches until ctx is canceled.
func (h *Heartbeat) Run(ctx context.Context) {
	tick := time.NewTicker(h.Every)
	defer tick.Stop()
	missed, down := 0, false
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		cctx, cancel := context.WithTimeout(ctx, h.Every)
		err := h.Alive(cctx)
		cancel()
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			if missed++; missed >= h.Misses && !down {
				down = true
				h.Logger.ErrorContext(ctx, "watch: the daemon does not answer", "err", err)
				h.Notifier.Show(textStopped)
			}
		default:
			missed = 0
			if down {
				down = false
				h.Logger.InfoContext(ctx, "watch: the daemon answers again")
				h.Notifier.Show(textBack)
			}
		}
	}
}
