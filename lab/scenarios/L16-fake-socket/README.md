# L16-fake-socket

- **Threat**: L16 (`docs/THREAT_MODEL.md`)
- **Attack**: a program of the same user replaces the daemon's socket and answers "no objection" to everything.
- **Expected**: the daemon stops its watchdog pings, so that systemd restarts it and it takes its socket back. The leak passes until then: accepted risk R1 in standard mode. The lab plays systemd's part.
