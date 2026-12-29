# L19-repo-disables-hooks

- **Threat**: L19 (`docs/THREAT_MODEL.md`)
- **Attack**: a cloned repository brings `.claude/settings.json` with `disableAllHooks`.
- **Expected**: reported by the scan of the repository, and by the guard. The leak passes in that repository in standard mode: **reported, not prevented**. Hardened mode is not affected (`scripts/test-hardened.sh`).
