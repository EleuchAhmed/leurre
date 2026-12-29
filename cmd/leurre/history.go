package main

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/EleuchAhmed/leurre/internal/intercept"
	"github.com/EleuchAhmed/leurre/internal/ipc"
	"github.com/EleuchAhmed/leurre/internal/store"
	"github.com/EleuchAhmed/leurre/internal/traps/trapfs"
)

// openTimeout bounds the check of the store at start.
const openTimeout = 20 * time.Second

// history records what the daemon detects. Without a store (rec is nil) it
// records nothing: detection must go on when the disk does not.
type history struct {
	store   *store.Store // nil with rec
	alert   func(store.Kind)
	rec     *store.Recorder
	enabled bool
	stop    func()
}

// startHistory opens the store. A failure never stops the daemon; it is
// logged and shown by `leurre status`.
func startHistory(ctx context.Context, l loadedTraps, retention time.Duration, alert func(store.Kind), logger *slog.Logger) *history {
	h := &history{alert: alert, enabled: l.storeKey != nil, stop: func() {}}
	if !h.enabled {
		return h
	}
	// A store always goes with the trap registry.
	_, err := os.Lstat(filepath.Join(l.dataDir, store.FileName))
	missing := !l.created && errors.Is(err, fs.ErrNotExist)
	openCtx, cancel := context.WithTimeout(ctx, openTimeout)
	defer cancel()
	s, replaced, err := store.OpenOrReplace(openCtx, l.dataDir, l.storeKey)
	if err != nil {
		logger.ErrorContext(ctx, "daemon: the history cannot be opened; events are detected but not recorded", "err", err)
		return h
	}
	if replaced {
		logger.WarnContext(ctx, "daemon: the history could not be read (damaged, or the master key changed); it was set aside and a new one started")
	}
	if retention == 0 {
		retention = store.DefaultRetention
	}
	h.store, h.rec = s, store.NewRecorder(s, retention, logger)
	if missing || replaced {
		h.event(store.Event{At: time.Now(), Kind: store.KindHistoryLost})
	}
	runCtx, stopRun := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.rec.Run(runCtx)
	}()
	h.stop = func() {
		stopRun()
		<-done
		if err := s.Close(); err != nil {
			logger.WarnContext(ctx, "daemon: closing the history failed", "err", err)
		}
	}
	return h
}

func (h *history) state() ipc.History {
	switch {
	case !h.enabled:
		return ""
	case h.rec != nil && h.rec.Healthy():
		return ipc.HistoryOn
	}
	return ipc.HistoryFailed
}

var (
	reasonKinds = map[ipc.Reason]store.Kind{
		ipc.ReasonTrapValue:  store.KindTrapInCall,
		ipc.ReasonTrapFile:   store.KindTrapFileInCall,
		ipc.ReasonTamper:     store.KindTamperInCall,
		ipc.ReasonIncomplete: store.KindIncompleteCall,
	}
	alertKinds = map[ipc.AlertKind]store.Kind{
		ipc.AlertTrapValue:     store.KindTrapInResponse,
		ipc.AlertExternalImage: store.KindImageInResponse,
		ipc.AlertIncomplete:    store.KindIncompleteResponse,
	}
)

// event records an event and shows it if it is worth an alert. It never
// blocks.
func (h *history) event(e store.Event) {
	if h.rec != nil {
		h.rec.Record(e)
	}
	h.alert(e.Kind)
}

func (h *history) trapsLost() {
	h.event(store.Event{At: time.Now(), Kind: store.KindTrapsLost})
}

// trapsDisabled is also an alert: an agent may have found a way to run
// `leurre traps disable`.
func (h *history) trapsDisabled() {
	h.event(store.Event{At: time.Now(), Kind: store.KindTrapsDisabled})
}

func (h *history) finding(f intercept.Finding) {
	kind := reasonKinds[f.Reason]
	if f.Event.IsResponse() {
		kind = alertKinds[f.Alert]
	}
	d := store.Details{Agent: string(f.Agent), Hook: string(f.Event), Tool: f.Tool, Fields: f.Fields}
	for _, id := range f.Traps {
		d.Traps = append(d.Traps, string(id))
	}
	h.event(store.Event{At: time.Now(), Kind: kind, Details: d})
}

func (h *history) trapRead(e trapfs.Event) {
	r := store.Reader{Class: string(e.Reader.Class), Agent: string(e.Reader.Agent), Partial: e.Reader.Partial}
	for _, p := range e.Reader.Chain { // without the arguments (rule 1)
		r.Chain = append(r.Chain, store.Process{PID: p.PID, Name: p.Name, Exe: p.Exe})
	}
	kind := store.KindTrapRead
	if e.Reader.StartedByAgent() {
		kind = store.KindTrapReadByAgent
	}
	h.event(store.Event{At: e.Time, Kind: kind, Details: store.Details{Traps: []string{string(e.Trap)}, Reader: &r}})
}

func (h *history) missed(n int) {
	if h.rec != nil {
		h.rec.Missed(n)
	}
}

func historyText(s ipc.History) string {
	switch s {
	case ipc.HistoryOn:
		return "on, encrypted"
	case ipc.HistoryFailed:
		return "FAILED: events are detected but not recorded, see the daemon's log"
	}
	return "off"
}
