---
paths:
  - "internal/graph/**"
  - "internal/report/**"
  - "internal/explain/**"
---

# Graph, reports and explanations (Block 1, D11, D13, D14, rule 10)

**Graph (D11)**
- In-memory Go structures and a breadth-first traversal. No external engine, no Datalog, no expressions (D10, D11).
- Each capability is one element of the trifecta (private data / untrusted content / outbound channel) **with its scope** (project directory ≠ home directory). An external image in a response is an outbound channel.
- Paths are computed **across AIs** (A5: AI A writes a file that AI B reads).
- Weighting follows the Block 1 table of `docs/DESIGN.md`: auto-approved → full weight; needs approval → reduced; active sandbox → reduced scope; project-only → reduced; whole home → full. The central question: "is a leak possible without you clicking?" Keep the weights in one table in code, tested.
- **Two statuses: "possible"** (from configs) **and "observed"** (confirmed by a sensor or a drill). **Only an observed path can be critical.** A status is never upgraded without an event that proves it.
- Unknown MCP tools are classified **"assumed"**, shown as such, cached and correctable by the user (A8).
- Deterministic: the same inputs give the same paths, scores and order (sort before output). No LLM anywhere in the graph (rule 8).

**Reports (D14)**
- Formats: text (terminal), **JSON with a versioned schema** (`"schema_version"`), masked Markdown, SARIF (for repository configs).
- Masked by default: never a secret value, never a trap value (trap IDs only), no usernames or hostnames in the shareable Markdown.
- **Honest results (rule 10)**:
  - every report lists the blind spots and accepted risks that apply (THREAT_MODEL §6, R1–R5: standard-mode disabling, server-side tools, novel encodings, unattributed reads), plus the degraded modes in effect (no FUSE, no keyring, hook inactive);
  - "possible" and "observed" are visually and structurally distinct;
  - a rate always comes with its **exact Clopper-Pearson 95% interval**; 0 out of n is shown as "≤ x%", never "0%".
- Golden-file tests for each format; a test that fails if a fake secret or trap value seeded in the input appears in any output.

**Explanations (D13, L3)**
- Default: `text/template` texts per result type, no LLM.
- `--explain` (opt-in) may call a **local** Ollama with **structured results only**, never raw text read from configs, MCP descriptions or transcripts. The LLM output never changes a severity, a status or a decision.
