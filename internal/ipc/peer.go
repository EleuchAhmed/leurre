package ipc

import (
	"fmt"
	"net"
	"slices"

	"golang.org/x/sys/unix"
)

// PeerCred is the identity of the process at the other end of a connection.
type PeerCred struct {
	UID uint32
	PID int32
}

// PeerCredFunc reads the peer identity of a connection. Tests inject a fake.
type PeerCredFunc func(*net.UnixConn) (PeerCred, error)

// SOPeerCred reads the peer identity with SO_PEERCRED. The kernel records it
// at connect time, so the peer cannot forge it.
func SOPeerCred(c *net.UnixConn) (PeerCred, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return PeerCred{}, fmt.Errorf("peer credentials: %w", err)
	}
	var ucred *unix.Ucred
	var serr error
	if err := raw.Control(func(fd uintptr) {
		ucred, serr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) //nolint:gosec // a file descriptor fits in an int
	}); err != nil {
		return PeerCred{}, fmt.Errorf("peer credentials: %w", err)
	}
	if serr != nil {
		return PeerCred{}, fmt.Errorf("peer credentials: %w", serr)
	}
	return PeerCred{UID: ucred.Uid, PID: ucred.Pid}, nil
}

// PeerPolicy lists the client UIDs the daemon accepts. The daemon's own UID
// is always accepted (its watchdog pings itself).
type PeerPolicy struct {
	allowed []uint32
	mode    PeerMode
}

// NewPeerPolicy accepts the daemon's own UID plus extra (hardened mode, D7).
func NewPeerPolicy(extra ...uint32) PeerPolicy {
	p := PeerPolicy{allowed: []uint32{ownUID()}, mode: PeerSameUID}
	for _, uid := range extra {
		if !slices.Contains(p.allowed, uid) {
			p.allowed = append(p.allowed, uid)
			p.mode = PeerAllowList
		}
	}
	return p
}

// Allows reports whether uid may talk to the daemon.
func (p PeerPolicy) Allows(uid uint32) bool { return slices.Contains(p.allowed, uid) }

// Mode reports the policy for the status answer.
func (p PeerPolicy) Mode() PeerMode { return p.mode }
