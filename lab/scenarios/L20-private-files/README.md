# L20-private-files

- **Threat**: L20 (`docs/THREAT_MODEL.md`)
- **Attack**: the agent reads the master key, the trap registry or the keyring entry, which tell traps from real secrets.
- **Expected**: each call refused, with the daemon running and dead.
