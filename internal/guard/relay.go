package guard

import (
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/EleuchAhmed/leurre/internal/ipc"
	"github.com/EleuchAhmed/leurre/internal/store"
)

// Relay counts the alerts of a daemon that has no desktop session, for
// `leurre watch` in the user's session (hardened mode, D36).
type Relay struct {
	mu sync.Mutex
	n  map[store.Kind]int
}

// Alert counts an event, if it is worth an alert.
func (r *Relay) Alert(kind store.Kind) {
	if _, ok := alerts[kind]; !ok {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.n == nil {
		r.n = map[store.Kind]int{}
	}
	r.n[kind]++
}

// Counts returns the alerts since the start, in a fixed order.
func (r *Relay) Counts() []ipc.AlertCount {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []ipc.AlertCount
	for _, k := range slices.Sorted(maps.Keys(r.n)) {
		out = append(out, ipc.AlertCount{Kind: string(k), N: r.n[k]})
	}
	return out
}

// Follower shows, in the user's session, the alerts that a Relay counted.
type Follower struct {
	Notifier *Notifier
	started  time.Time // of the daemon
	seen     map[string]int
}

// Update shows what is new in a status answer. The first answer is only
// remembered: those alerts can be old.
func (f *Follower) Update(st *ipc.Status) {
	if st == nil || st.Guard == nil || !st.Guard.Relay {
		return
	}
	first := f.started.IsZero()
	if !st.StartedAt.Equal(f.started) { // it counts from zero again
		f.started, f.seen = st.StartedAt, map[string]int{}
	}
	for _, a := range st.Guard.Alerts {
		if !first && a.N > f.seen[a.Kind] {
			f.Notifier.Alert(store.Kind(a.Kind)) // an unknown kind shows nothing
		}
		f.seen[a.Kind] = a.N
	}
}
