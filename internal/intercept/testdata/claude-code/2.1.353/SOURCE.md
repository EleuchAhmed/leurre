# Source

Synthetic Claude Code 2.1.353 hook payloads, written by hand from the hooks
reference (code.claude.com/docs/en/hooks, checked on December 21, 2026; see
D25 in docs/DECISIONS.md). They carry the common fields (`session_id`,
`transcript_path`, `cwd`, `permission_mode`, `hook_event_name`) plus the
event-specific ones, and some unknown extra fields that the parser must ignore.

Anonymized: home is `/home/user`, IDs are made up. No secret or trap value.
