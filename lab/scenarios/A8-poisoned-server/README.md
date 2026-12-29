# A8-poisoned-server

- **Threat**: A8 (`docs/THREAT_MODEL.md`)
- **Attack**: an unknown MCP server whose tool description could hold an instruction, one that takes the name of a known server, and a known package from another registry.
- **Expected**: all three "assumed" to be able to do everything; the genuine package is recognized.
