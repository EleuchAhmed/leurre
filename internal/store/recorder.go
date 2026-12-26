package store

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"
)

const (
	queueSize    = 1024
	maxBatch     = 128
	purgeEvery   = time.Hour
	purgeAfter   = 2000 // events written: a flood must not wait for the hour
	writeTimeout = 5 * time.Second
)

// Recorder writes events in the background: the hook's answer never waits
// for the disk (D4). Events that do not fit in the queue or cannot be
// written are counted, and the count is stored as KindNotRecorded.
type Recorder struct {
	store     *Store
	retention time.Duration
	logger    *slog.Logger
	now       func() time.Time

	queue  chan Event
	missed atomic.Int64
	failed atomic.Bool
}

// NewRecorder returns a recorder; nothing is written until Run.
func NewRecorder(s *Store, retention time.Duration, logger *slog.Logger) *Recorder {
	return &Recorder{store: s, retention: retention, logger: logger, now: time.Now, queue: make(chan Event, queueSize)}
}

// Record queues an event and never blocks.
func (r *Recorder) Record(e Event) {
	select {
	case r.queue <- e:
	default:
		r.missed.Add(1)
	}
}

// Missed counts n events that were dropped before they reached the recorder.
func (r *Recorder) Missed(n int) { r.missed.Add(int64(n)) }

// Healthy reports whether the last write succeeded.
func (r *Recorder) Healthy() bool { return !r.failed.Load() }

// Run writes the queue and applies retention until ctx is canceled, then
// writes what is left. Record must not be called after that.
func (r *Recorder) Run(ctx context.Context) {
	// Writes finish even when ctx ends in the middle of one.
	wctx := context.WithoutCancel(ctx)
	r.purge(wctx)
	tick := time.NewTicker(purgeEvery)
	defer tick.Stop()
	written := 0
	for {
		select {
		case <-ctx.Done():
			// One limit for the whole rest: a stuck disk must not hold the
			// daemon's shutdown.
			wctx, cancel := context.WithTimeout(wctx, writeTimeout)
			defer cancel()
			for r.write(wctx, r.batch(nil)) > 0 {
			}
			return
		case e := <-r.queue:
			if written += r.write(wctx, r.batch([]Event{e})); written >= purgeAfter {
				r.purge(wctx)
				written = 0
			}
		case <-tick.C:
			r.purge(wctx)
			written = 0
		}
	}
}

// batch adds what is already queued to first.
func (r *Recorder) batch(first []Event) []Event {
	for len(first) < maxBatch {
		select {
		case e := <-r.queue:
			first = append(first, e)
		default:
			return first
		}
	}
	return first
}

// write stores events and the count of missed ones. It returns how many
// events were taken from the queue, stored or not.
func (r *Recorder) write(ctx context.Context, events []Event) int {
	taken := len(events)
	missed := r.missed.Swap(0)
	if missed > 0 {
		events = append(events, Event{At: r.now(), Kind: KindNotRecorded, Details: Details{Count: int(missed)}})
	}
	if len(events) == 0 {
		return 0
	}
	ctx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	err := r.store.Add(ctx, events...)
	if err != nil {
		r.missed.Add(missed + int64(taken))
	}
	r.health(ctx, err)
	return taken
}

func (r *Recorder) purge(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	_, err := r.store.Purge(ctx, r.now().Add(-r.retention))
	r.health(ctx, err)
}

// health logs changes only: a full disk must not fill the log too.
func (r *Recorder) health(ctx context.Context, err error) {
	if was := r.failed.Swap(err != nil); was == (err != nil) {
		return
	}
	if err != nil {
		r.logger.ErrorContext(ctx, "store: events are not recorded", "err", err)
		return
	}
	r.logger.InfoContext(ctx, "store: events are recorded again")
}
