package drift

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/EleuchAhmed/leurre/internal/guard"
	"github.com/EleuchAhmed/leurre/internal/store"
)

const (
	stateName = "drift_snapshot"
	lookEvery = time.Minute
	// settle is how long to wait before believing a change: files are
	// written in several steps.
	settle    = 500 * time.Millisecond
	saveLimit = 2 * time.Second
)

// Watcher compares the machine with the last snapshot every minute.
type Watcher struct {
	Look   func(context.Context) (Snapshot, error)
	States guard.States
	Report func(store.Event) // must not block
	Logger *slog.Logger

	last   *Snapshot
	loaded bool
	failed bool // logged once
	at     atomic.Int64
}

// LastLook is the time of the last comparison, zero before the first.
func (w *Watcher) LastLook() time.Time {
	if n := w.at.Load(); n != 0 {
		return time.Unix(0, n).UTC()
	}
	return time.Time{}
}

// Run watches until ctx is canceled.
func (w *Watcher) Run(ctx context.Context) {
	tick := time.NewTicker(lookEvery)
	defer tick.Stop()
	for {
		w.log(ctx, w.compare(ctx))
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (w *Watcher) log(ctx context.Context, err error) {
	if ctx.Err() != nil {
		return
	}
	if err != nil && !w.failed {
		w.Logger.ErrorContext(ctx, "drift: changes in the agents' configuration may be missed", "err", err)
	}
	w.failed = err != nil
}

func (w *Watcher) compare(ctx context.Context) error {
	if !w.loaded {
		w.loaded = true
		b, err := w.States.LoadState(ctx, stateName)
		var s Snapshot
		if err == nil && b != nil {
			if err = json.Unmarshal(b, &s); err == nil {
				w.last = &s
			}
		}
		w.log(ctx, err)
	}
	now, err := w.Look(ctx)
	if err != nil {
		return err
	}
	if w.last != nil && w.last.Rules != now.Rules {
		w.Logger.InfoContext(ctx, "drift: Leurre was updated; comparisons start again from the present configuration")
		w.last = nil
	}
	if w.last != nil {
		found := Compare(*w.last, &now)
		if len(found) > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err() //nolint:wrapcheck // the caller only checks it
			case <-time.After(settle):
			}
			if now, err = w.Look(ctx); err != nil {
				return err
			}
			found = Compare(*w.last, &now)
		}
		for _, c := range found {
			w.Report(store.Event{At: time.Now(), Kind: c.Kind, Details: c.Details})
		}
		if len(found) > 0 {
			w.Logger.WarnContext(ctx, "drift: the agents' configuration changed, see `leurre history`", "changes", len(found))
		}
	}
	first := w.last == nil
	changed := first || digest(*w.last) != digest(now)
	w.last = &now
	defer func() { w.at.Store(time.Now().UnixNano()) }()
	if now.Truncated {
		w.Logger.WarnContext(ctx, "drift: too many facts, some are not compared")
	}
	if !changed {
		return nil
	}
	b, err := json.Marshal(now)
	if err != nil {
		return err //nolint:wrapcheck // plain data
	}
	// A stop must not cut this: the changes were reported, and those made
	// while the daemon is stopped are compared with this snapshot.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), saveLimit)
	defer cancel()
	return w.States.SaveState(ctx, stateName, b) //nolint:wrapcheck // already described
}
