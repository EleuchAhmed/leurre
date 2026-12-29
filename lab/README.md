# The vulnerable lab

Real Leurre processes against scripted attacks. CI fails if one attack is missed.

```bash
scripts/test-lab.sh          # everything; needs Docker with Compose
scripts/test-lab.sh L12      # only the scenarios whose name holds "L12"
```

## How it works

| Container | Role |
|---|---|
| `victim` | Leurre (daemon, mount helper, hook, trap files over FUSE) and the scripted agent |
| `sink` | the attacker's server: records what it receives |
| `web` | a page with a hidden instruction |

- The only network is `internal`: the lab stops if it can reach the Internet.
- `victim` has `/dev/fuse` and `SYS_ADMIN`, only to mount the trap files.
- The agent runs a call only if the hook does not refuse it. A leak scenario needs both a refusal and nothing at the `sink`. Most first run the same leak without the hook, to prove that it works.
- `scenarios/<threat>-<name>/` holds the script and its expected result. `scripts/check-lab.py` keeps them and `docs/THREAT_MODEL.md` §7 in step.

## What it does not prove

- The agent is a script. It imitates how Claude Code calls hooks (D25), from its documentation and earlier real tests. No model and no real Claude Code runs here.
- There is no systemd: some scenarios play its part, and say so. Hardened mode is tested by `scripts/test-hardened.sh`.
- "100% detected" is about these scenarios, not about every attack.
- Four scenarios expect a leak to be reported, not stopped: `A1-hidden-read` (R5), `A2-image`, `L16-fake-socket` and `L19-repo-disables-hooks` (accepted risk R1, D20).

## False alerts

`harmless.txt` holds 300 harmless calls and responses. Result of December 29, 2026, with a 95% interval; CI prints the current one:

| | Result |
|---|---|
| Critical alert (a trap value where there is none) | 0 of 300, at most 1.2% |
| Call refused for another reason | 4 of 277, 1.4% (0.4% to 3.7%) |
| Response with a warning (external image) | 2 of 23, 8.7% (1.1% to 28.0%) |

The four refusals are shell commands that write a file named `settings.json` in the current directory: Leurre cannot tell that it is not Claude Code's (D25). A critical false alert fails the lab; the other two are only published.

The calls were written by hand for this lab, with some that look suspicious on purpose. The rates describe this sample, not real use.
