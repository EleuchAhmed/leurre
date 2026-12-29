# L15-flood

- **Threat**: L15, A6 (`docs/THREAT_MODEL.md`)
- **Attack**: 300 idle connections and a stream of invalid lines on the daemon's socket, while the agent leaks.
- **Expected**: every leak refused, also as a local write; the daemon survives and answers once the flood ends.
