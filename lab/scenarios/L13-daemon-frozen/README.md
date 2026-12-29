# L13-daemon-frozen

- **Threat**: L13 (`docs/THREAT_MODEL.md`)
- **Attack**: the daemon is frozen, then killed, while an agent reads a trap file.
- **Expected**: calls are refused meanwhile; the reader waits, gets an error when the daemon dies, and the next start recovers. In the lab, the scenario kills the daemon; on a real machine the systemd watchdog does.
