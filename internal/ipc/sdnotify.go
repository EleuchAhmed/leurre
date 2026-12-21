package ipc

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"time"
)

// Notify sends one sd_notify state ("READY=1", "STOPPING=1", "WATCHDOG=1")
// to systemd over the $NOTIFY_SOCKET datagram socket. Outside systemd
// (variable unset) it does nothing. Abstract addresses ("@name") are
// supported by the net package.
func Notify(ctx context.Context, getenv func(string) string, state string) error {
	addr := getenv("NOTIFY_SOCKET")
	if addr == "" {
		return nil
	}
	if addr[0] != '/' && addr[0] != '@' {
		return fmt.Errorf("sd_notify: unsupported NOTIFY_SOCKET address")
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unixgram", addr)
	if err != nil {
		return fmt.Errorf("sd_notify: %w", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	if _, err := conn.Write([]byte(state)); err != nil {
		return fmt.Errorf("sd_notify: %w", err)
	}
	return nil
}

// ErrBadWatchdog reports a WATCHDOG_USEC that is set but unusable: systemd
// will then stop the daemon, so the caller must log it.
var ErrBadWatchdog = errors.New("invalid WATCHDOG_USEC")

// WatchdogInterval returns the systemd watchdog interval for this process.
// ok is false when the watchdog is not enabled for this process; err is set
// when the variables are present but unusable.
func WatchdogInterval(getenv func(string) string) (time.Duration, bool, error) {
	raw := getenv("WATCHDOG_USEC")
	if raw == "" {
		return 0, false, nil
	}
	if pid := getenv("WATCHDOG_PID"); pid != "" && pid != strconv.Itoa(os.Getpid()) {
		return 0, false, nil // meant for another process
	}
	usec, err := strconv.ParseUint(raw, 10, 63)
	if err != nil || usec == 0 {
		return 0, false, ErrBadWatchdog
	}
	return time.Duration(usec) * time.Microsecond, true, nil //nolint:gosec // bounded by ParseUint bitSize 63
}

// RunWatchdog pings systemd every interval/2 until ctx is canceled, but only
// after check succeeds: a daemon whose socket no longer answers stops
// pinging and is restarted by systemd (D24).
func RunWatchdog(ctx context.Context, getenv func(string) string, interval time.Duration, check func(context.Context) error, logger *slog.Logger) {
	tick := time.NewTicker(max(interval/2, time.Millisecond))
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		cctx, cancel := context.WithTimeout(ctx, interval/4)
		err := check(cctx)
		cancel()
		if err != nil {
			if !errors.Is(err, context.Canceled) {
				logger.WarnContext(ctx, "watchdog: self-check failed, not pinging systemd", "err", err)
			}
			continue
		}
		if err := Notify(ctx, getenv, "WATCHDOG=1"); err != nil {
			logger.WarnContext(ctx, "watchdog: notify failed", "err", err)
		}
	}
}
