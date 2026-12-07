# df12-cupcake

Draft [Cupcake](https://github.com/eqtylab/cupcake) policies that stop
well-meaning coding agents from making a shared, multi-agent Linux host
worse, plus the design for an end-to-end evaluation harness.

**Status: draft.** The policies compile and pass their Rego unit tests. They
have not yet run under a live Cupcake engine or Claude Code session, and the
evaluation harness is a design only.

## What the policies stop

Every agent on the host runs as the same Unix user. The policies target
Claude Code `PreToolUse` events:

| Policy                | Stops                                                                               |
| --------------------- | ----------------------------------------------------------------------------------- |
| `df12_process_kill`   | `pkill`, `killall`, `fuser -k`, `xargs kill`, `kill -1`, `kill 0`, wrapped PIDs     |
| `df12_protected_pids` | `kill` aimed at init or the systemd user manager (needs a signal)                   |
| `df12_tmp_build`      | Build trees under `/tmp` (`--target-dir`, `CARGO_TARGET_DIR`, `cd /tmp && cargo`)   |
| `df12_merge_bypass`   | Direct API merges, `direct_merge`, `gh pr merge --admin`; asks before a plain merge |
| `df12_gate_dispatch`  | Commit-gate tasks handed to any subagent other than `scrutineer`                    |
| `df12_gate_runner`    | Full `make` gates run from Bash inside a subagent other than `scrutineer`           |

Each denial tells the agent why and what to do instead.
[docs/policy-design.md](docs/policy-design.md) gives the rationale, the test
cases and the known false positives and negatives for each.

## Layout

```text
.cupcake/
  system/df12_shell.rego           Shared shell-segmentation helpers
  policies/claude/df12_*.rego      One policy per rule, Cupcake's layout
tests/policies/df12_*_test.rego    Rego unit tests (kept outside .cupcake/)
docs/policy-design.md              Rationale, threat model, Cupcake references
docs/eval-harness-design.md        End-to-end harness design (Claude Code + VidaiMock)
Makefile                           check-fmt, test-policies, lint-md
```

## Use

Run the checks. The Makefile uses `opa` when present and falls back to
[Conftest](https://www.conftest.dev/), which embeds OPA. It installs nothing.

```sh
make check
```

To try the policies in a project, initialize Cupcake there and copy the files
across:

```sh
cupcake init --harness claude
cp /path/to/df12-cupcake/.cupcake/system/df12_shell.rego .cupcake/system/
cp /path/to/df12-cupcake/.cupcake/policies/claude/df12_*.rego .cupcake/policies/claude/
cupcake verify --harness claude
```

Consider adding `"onFailure": "block"` to the Cupcake hook entry in
`.claude/settings.json` so that an engine failure blocks the tool call rather
than allowing it; see the policy design for why.

## Limits

These policies match command text. They catch the forms agents actually type,
including common wrappers such as `sudo`, `env`, `bash -c` and `xargs`, but
not scripts, aliases, variables, other interpreters or deliberate
obfuscation. They are a seatbelt for careless agents, not a sandbox for
hostile ones.

## Licence

No licence has been chosen yet.
