package ipc

import (
	"context"
	"time"
)

// Checker analyzes hook events (implemented by internal/intercept).
type Checker interface {
	Check(ctx context.Context, req *CheckRequest) Verdict
}

// BaseHandler answers ping, status and, when Checker is set, check.
type BaseHandler struct {
	Version   string
	PID       int
	StartedAt time.Time
	PeerMode  PeerMode
	Now       func() time.Time // nil: time.Now
	Checker   Checker          // nil: check requests are refused
	// KeyStorage and Traps are reported by status (D26).
	KeyStorage string
	Traps      int
	TrapFiles  func(context.Context) TrapFiles // nil: not reported
	History    func() History                  // nil: not reported
	Guard      func() *GuardStatus             // nil: not reported
}

// Handle implements Handler.
func (h *BaseHandler) Handle(ctx context.Context, req Request) Response {
	switch req.Type {
	case TypePing:
		return Response{OK: true}
	case TypeStatus:
		now := time.Now
		if h.Now != nil {
			now = h.Now
		}
		var files TrapFiles
		if h.TrapFiles != nil {
			files = h.TrapFiles(ctx)
		}
		var history History
		if h.History != nil {
			history = h.History()
		}
		var guard *GuardStatus
		if h.Guard != nil {
			guard = h.Guard()
		}
		return Response{OK: true, Status: &Status{
			Protocol:      Version,
			Version:       h.Version,
			PID:           h.PID,
			StartedAt:     h.StartedAt.UTC().Truncate(time.Second),
			UptimeSeconds: int64(now().Sub(h.StartedAt) / time.Second),
			PeerMode:      h.PeerMode,
			KeyStorage:    h.KeyStorage,
			Traps:         h.Traps,
			TrapFiles:     files,
			History:       history,
			Guard:         guard,
		}}
	case TypeCheck:
		if h.Checker == nil || req.Check == nil {
			return ErrorResponse(req.ID, CodeUnknownType, ErrUnknownType.Error())
		}
		v := h.Checker.Check(ctx, req.Check)
		return Response{OK: true, Verdict: &v}
	default:
		return ErrorResponse(req.ID, CodeUnknownType, ErrUnknownType.Error())
	}
}
