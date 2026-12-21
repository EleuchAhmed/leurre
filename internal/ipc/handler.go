package ipc

import (
	"context"
	"time"
)

// BaseHandler answers the requests of the M2 protocol: ping and status.
// Later milestones wrap it to add request types.
type BaseHandler struct {
	Version   string
	PID       int
	StartedAt time.Time
	PeerMode  PeerMode
	Now       func() time.Time // nil: time.Now
}

// Handle implements Handler.
func (h *BaseHandler) Handle(_ context.Context, req Request) Response {
	switch req.Type {
	case TypePing:
		return Response{OK: true}
	case TypeStatus:
		now := time.Now
		if h.Now != nil {
			now = h.Now
		}
		return Response{OK: true, Status: &Status{
			Protocol:      Version,
			Version:       h.Version,
			PID:           h.PID,
			StartedAt:     h.StartedAt.UTC().Truncate(time.Second),
			UptimeSeconds: int64(now().Sub(h.StartedAt) / time.Second),
			PeerMode:      h.PeerMode,
		}}
	default:
		return ErrorResponse(req.ID, CodeUnknownType, ErrUnknownType.Error())
	}
}
