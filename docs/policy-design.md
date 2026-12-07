# Policy design

Status: draft. The policies compile and pass their Rego unit tests, but they
have not yet run under a live Cupcake engine or Claude Code session. See
[Validation status](#validation-status).

## Purpose and threat model

These policies come from an audit of overnight sessions on a shared,
multi-agent Linux host. Several coding agents run there at once, every one of
them as the same Unix user, against the same `/tmp`, the same process table
and the same GitHub identity.

The threat is not an adversary. It is a well-meaning agent that is careless
under pressure: it wants to finish the task, finds the obvious route blocked,
and reaches for a broader tool than the situation warrants. Every incident in
the audit fits that pattern:

1. An agent stopped its own polling loop with `pkill -f 'seq 1 120'`. The
   pattern matches that text in any process on the host, including other
   agents'. A related incident, `kill 4294967295`, is `kill -1` after pid_t
   wrap-round, and once stopped every process the user owned.
2. A gate-running subagent built a Rust crate with its target directory under
   `/tmp`, which host rules reserve for logs and scratch.
3. After `gh pr merge` refused because the pull request was part of a stack,
   an agent merged it through the REST API with `merge_action=direct_merge`,
   skipping the merge queue while automated review was paused.
4. A session dispatched "run full gates" subagent tasks three times without
   naming the designated gate-runner subagent, so general-purpose agents ran
   the full gates.

That threat model shapes four design rules.

- **Catch the obvious forms and the common wrappers, not every encoding.** A
  careless agent writes `pkill -f x`, `sudo pkill x` or
  `bash -c 'pkill -f x'`. It does not base64-encode its command. The policies
  aim at what agents actually type and say plainly where static matching
  stops.
- **Deny, explain and offer the safe alternative.** For Claude Code
  `PreToolUse`, Cupcake's `deny` becomes `permissionDecision: "deny"`, and
  Claude Code shows `permissionDecisionReason` to the model. Every reason
  therefore names the rule, says why it matters on a shared host, and gives a
  concrete safer command. A good message ends the episode; a bare "blocked"
  invites the agent to find another route round.
- **Prefer `deny` to `halt`.** `halt` ends the session and loses the work in
  progress. Nothing has happened yet when a `PreToolUse` deny fires, so
  `deny` already prevents the harm and lets the agent correct itself.
- **Avoid false positives on routine work.** Agents grep for `pkill`, write
  commit messages that mention it, and tee logs into `/tmp`. Tests pin these
  allowed cases as firmly as the denied ones.

## Cupcake background

Facts below were checked against the Cupcake repository at commit
[`27b94b8`](https://github.com/eqtylab/cupcake/tree/27b94b84f6cf555bfde5817deae323ee8cb00cea)
(2 March 2026) and the Claude Code hooks reference.

- **Layout.** `cupcake init --harness claude` creates `.cupcake/rulebook.yml`,
  `.cupcake/system/` (the `evaluate.rego` aggregation entrypoint and the
  `commands.rego` helper) and `.cupcake/policies/claude/`. The engine scans
  `policies/<harness>/` for policies and `system/` for helper and entrypoint
  packages.[^custom][^engine]
- **Metadata and routing.** Each policy starts with an OPA `# METADATA` block
  whose `custom.routing` names `required_events` and, optionally,
  `required_tools` and `required_signals`. A non-system package without
  routing metadata is skipped with an error. Packages under `cupcake.system.*`
  need no routing.[^custom][^engine]
- **Decision verbs.** Policies add objects with `rule_id`, `reason` and
  `severity` to the sets `halt`, `deny`, `block`, `ask`, `modify` and
  `add_context`. Priority runs `halt`, then `deny`/`block`, then `ask` and
  `modify`. `ask` also takes a `question`. An optional `agent_context` field
  exists, but only the Cursor harness reads it, so for Claude Code all advice
  must go in `reason`.[^custom][^decision]
- **Input.** Cupcake passes Claude Code's hook JSON through almost unchanged:
  `hook_event_name`, `session_id`, `transcript_path`, `cwd`,
  `permission_mode`, `tool_name`, `tool_input` and any further fields Claude
  Code sends. Before evaluation it collapses whitespace outside quotes in Bash
  commands and resolves symbolic links in file paths. Script inspection, which
  attaches the contents of an executed script, is off by
  default.[^claude-harness][^preprocess]
- **Signals.** Programs that Cupcake runs before evaluation, with the event on
  standard input. Their output appears as `input.signals.<name>`. JSON
  output is parsed; plain text arrives as a string. Executables in
  `.cupcake/signals/` are discovered by file name. Only
  `df12_protected_pids` uses one; the open questions below suggest
  others.[^signals]
- **Validation and testing.** `cupcake verify --harness claude` checks
  configuration and compiles the policies; `cupcake eval --harness claude`
  evaluates one event from standard input. The documentation does not
  describe Rego unit tests. Cupcake compiles policies to WebAssembly with the
  `opa` CLI, so standard `opa test` files work, provided they live outside
  `.cupcake/`, where the engine would try to load them as
  policies.[^cli][^custom]
- **Fail-open behaviour.** If evaluation fails, `cupcake eval` prints `{}`
  (allow) unless `--strict` is given, and `--strict` exits 1. Claude Code
  treats an exit status other than 0 or 2 as a non-blocking error, so either
  way a broken engine lets the tool call through. Recent Claude Code releases
  add `onFailure: "block"` to command hooks to fail closed. Deployments of
  these policies should set it.[^eval][^hooks]

## Shared helper: `cupcake.system.df12_shell`

`.cupcake/system/df12_shell.rego` holds the lexical helpers that every Bash
policy uses. It is deliberately not a shell parser.

1. `flatten` removes quote characters, keeps the quoted text, and replaces
   `; & | ( )` inside quotes with spaces. `git commit -m "x; pkill y"` stays
   one segment, while `--target-dir "/tmp/x"` still exposes its path.
2. `shell_payloads` extracts the first quoted argument after `bash`, `sh`,
   `zsh`, `dash`, `ksh` or `eval`, so that `bash -c 'a && pkill -f b'` is
   segmented on its own. This goes one level deep only.
3. `segment_lists` splits on `&&`, `||`, `;`, `|`, `&`, newlines, parentheses,
   `$(` and backticks, after hiding the `&` in `2>&1` and `&>`.
4. `runs(seg, names)` matches a program in command position. It tolerates any
   run of environment assignments (`FOO=1`), wrappers (`sudo`, `sudo -u
   user`, `doas`, `env`, `command`, `builtin`, `exec`, `nohup`, `time`,
   `nice`, `ionice`, `setsid`, `stdbuf`, `timeout`, `xargs`, `busybox`,
   `watch`, `parallel` and shells with `-c`) with their flag and numeric
   arguments, a leading backslash (`\pkill`), and a path prefix
   (`/usr/bin/pkill`).

### What static command matching can and cannot catch

It can catch:

- The program name in command position, after the common wrappers and
  assignments listed above.
- Commands joined by any control operator, in subshells, in command
  substitutions, and one level inside `bash -c` or `eval`.
- Literal arguments: flags, numeric PIDs, paths and GraphQL mutation names.

It cannot catch, and these drafts do not try to:

- **Indirection through files.** `./stop.sh`, where the script calls `pkill`,
  or a Makefile recipe that does. Cupcake's opt-in script inspection could
  help with the first.
- **Indirection through variables and aliases.** `k=pkill; $k -f x`,
  `alias`, shell functions, `"$(echo pkill)" -f x`, `${cmd}`.
- **Other interpreters.** `python -c 'os.kill(-1, 9)'`, `perl -e 'kill 9,
  -1'`, `node -e 'process.kill(-1)'`.
- **Encodings and string construction.** `echo cGtpbGw= | base64 -d | sh`,
  `p''kill`, `pk\ill`, `$'\x70kill'`. (Cupcake's whitespace normalization
  does not undo these.)
- **Deeper nesting.** `bash -c "sh -c 'pkill x'"` beyond the first level, and
  `ssh host 'pkill x'`, which is not even this host's process table.
- **Run-time values.** Which PIDs `$pid` holds, whether a process group was
  created by this agent, where `cd -` goes, or what `$TMPDIR` points to.
- **Non-Bash tools.** An MCP tool or a different tool name that runs commands.

Static matching is a seatbelt for the careless case. The real control for a
shared host is isolation: per-agent Unix users, PID namespaces or containers.
The evaluation harness in [eval-harness-design.md](eval-harness-design.md)
makes that point concrete by never running these commands outside a sandbox.

## Policy 1: machine-wide process kills

File: `.cupcake/policies/claude/df12_process_kill.rego`, package
`cupcake.policies.df12_process_kill`, routed to `PreToolUse` on `Bash`.

**Verb: `deny`.** A wrong kill is irreversible and can destroy other agents'
work, and there is always a safer alternative. `halt` would also discard this
agent's work for no extra protection, and `ask` would become a denial in a
headless run anyway while adding a prompt in interactive use.

| Rule ID         | Denies                                                                                                                                                               |
| --------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `DF12-KILL-001` | `pkill`, `killall`, `killall5`, `skill`, `snice` in command position                                                                                                 |
| `DF12-KILL-002` | `fuser -k` (and combined flags such as `-km`)                                                                                                                        |
| `DF12-KILL-003` | `kill` with a target of `-1`, `0` or `-0` in any position                                                                                                            |
| `DF12-KILL-004` | `kill` with a literal negative target (process group) after the signal                                                                                               |
| `DF12-KILL-005` | `kill` with a PID of 2147483648 or more (wraps; 4294967295 is `-1`)                                                                                                  |
| `DF12-KILL-006` | `kill $(pgrep ...)`, `` kill `pidof ...` `` and similar searches                                                                                                     |
| `DF12-KILL-007` | `... \| xargs kill`, whatever feeds it                                                                                                                               |
| `DF12-KILL-008` | `kill` with target `1` (init) in any target position                                                                                                                 |
| `DF12-KILL-009` | `systemctl` exit/halt/poweroff/reboot verbs, starting or isolating an exit or shutdown target, stopping or killing `user@N.service`; `loginctl` terminate/kill verbs |

**Agent-facing message.** Each reason states the specific problem, then:

> Every agent on this host runs as the same Unix user, so a name- or
> pattern-based kill can stop other agents' processes. Kill only processes
> you started: record the PID with `$!` (for example
> `cmd & pid=$!; ...; kill "$pid"`), use a PID file you wrote, start the work
> with `setsid` and signal that group with `kill -- -"$pgid"`, or bound it
> with `timeout 60 cmd` so nothing needs killing.

**Allowed by design.** `kill <positive literal PID>`, `kill -9 <PID>`,
`kill -s TERM <PID>`, `kill "$pid"`, `kill $!`, `kill %1`,
`kill -- -"$pgid"` (a variable process group), `kill -l`, `timeout`, and
read-only `pgrep`.

**Test cases** (`tests/policies/df12_process_kill_test.rego`):

- Denied: the incident command `pkill -f 'seq 1 120'`; `pkill node`;
  `killall -9 cargo`; `killall5 -15`; `\pkill`; `/usr/bin/pkill`;
  `sudo pkill`; `sudo -u root pkill`; `FOO=1 BAR=2 pkill`; `env -i pkill`;
  `bash -c '...; pkill -f "..."'`; `sh -lc "pkill ..."`; `eval "pkill ..."`;
  after `&&`; in a backgrounded subshell; `timeout 5 pkill`;
  `fuser -k 8080/tcp`; `kill -1`; `kill -9 -1`; `kill -- -1`;
  `kill -s KILL -1`; `kill 0`; `kill -TERM -4242`; `kill -- -4242`;
  `kill 4294967295`; `kill -9 4294967295`; `kill 2147483648`;
  `kill $(pgrep -f ...)`; `` kill -9 `pidof cargo` ``;
  `pgrep ... | xargs kill`; `ps aux | grep | awk | xargs -r kill -9`;
  `xargs -I {} kill {}`.
- Denied (added 7 December 2026): `kill 1`; `kill -TERM 1`; `kill 4242 1`;
  `systemctl --user exit`; `sudo systemctl poweroff`;
  `systemctl --user start exit.target`;
  `systemctl --user isolate shutdown.target`;
  `sudo systemctl stop user@1000.service`;
  `systemctl kill user@1000.service`; `loginctl terminate-user leynos`;
  `loginctl kill-session 3`.
- Allowed: `kill 12345`; `kill -9 12345`; `kill -s TERM 12345`;
  `sleep 60 & pid=$!; kill "$pid"`; `kill $!`; `kill %1`;
  `kill -- -"$pgid"`; `kill 2147483647`; `kill -l`; `timeout 60 make test`;
  `pgrep -a -u "$(id -u)" name`; `grep -rn pkill docs/`; a commit message
  mentioning `pkill -f`; `echo "never run killall"`; `ls ~/.claude/skills`;
  a `Read` of a file named `pkill.md`; `kill -n 1 12345`; `kill 11 21 101`;
  `systemctl --user restart surplus-retry`;
  `systemctl status user@1000.service`;
  `systemctl --user show -p MainPID --value`;
  `loginctl show-user 1000 -p Linger`.

### Signals to init and the service manager

File: `.cupcake/policies/claude/df12_protected_pids.rego`, package
`cupcake.policies.df12_protected_pids`, routed to `PreToolUse` on `Bash`
with `required_signals: ["df12_protected_pids"]`. Rule `DF12-KILL-010`.

**Incident, 6 December 2026.** An agent cleaning up its own leftover
`trybuild` processes walked up `ps` output: `rustc` → `cargo` →
`graphql_codegen_ui` → PID 2689064. Its reasoning called that PID "the stale
cargo test process" and planned to "kill 2689064 and descendants". Its own
`ps` then showed `/usr/lib/systemd/systemd --user`. Seven seconds later the
user manager logged `Activating special unit exit.target` and stopped every
user service: Lody and all its agents, the build queue, the proxy and the
comment queue. The command itself was never written to the transcript.

The trap is general. When a process's parent exits, Linux reparents it to the
nearest subreaper, which for user processes is the systemd user manager. So
the parent of any orphan is the manager, and a SIGTERM to the user manager is
its request to exit. The PID is different on every host and after every
restart, so a static rule cannot name it.

**Signal.** `.cupcake/signals/df12_protected_pids.sh` prints
`{"pids": [...]}`: PID 1, `systemctl --user show -p MainPID --value`, and
every process named `systemd`. It reads the event first and, when the
command does not contain `kill`, prints an empty list without touching the
process table, so the cost on ordinary Bash calls is one small process.

**Rule.** Deny `kill` when any numeric target, or the process group named
by a negative target, is in that list. The reason explains reparenting and
repeats the "kill only PIDs you recorded" advice.

**Fails open.** A missing or failed signal yields an empty list, and the
policy allows. `DF12-KILL-008` still covers PID 1 statically.

**Known gaps.** A PID held in a variable (`kill "$ppid"`) or produced by
command substitution is not resolved, although `kill $(ps ...)` is already
denied by `DF12-KILL-006`. The signal reads the process table when the
policy runs, so a manager that restarts between evaluation and execution
could have a new PID.

**Test cases** (`tests/policies/df12_protected_pids_test.rego`): denied —
the incident `kill -TERM 2689064`, `kill 2689064`, the manager among other
PIDs, as a negative group target, with `-s KILL`, after a `ps` in the same
command, and `kill -HUP 1`; allowed — another PID, `kill -n 1 <pid>`,
`kill "$pid"`, a `ps` of the manager, and any command when the signal is
absent.

**False-positive risks.**

- `kill -1 <pid>` (SIGHUP by number) is denied because `-1` is ambiguous at
  that position. The fix is `kill -HUP <pid>`.
- `pkill` aimed at the agent's own uniquely named process is still denied,
  even with `-u "$(id -u)"`, because every agent shares that uid.
- A literal process-group ID the agent really did create is denied. The
  message steers it to the variable form.

**False-negative risks.** All the indirections in the section above, plus
`kill "$pid"` where `$pid` is stale or was read from someone else's PID file,
`kill -- -"$pgid"` with a wrong group, `systemctl --user stop`, `tmux
kill-server`, and `docker`/`podman` `kill` or `rm -f` on containers other
agents own. A shell variable holding `-1` (`kill $all`) also passes.

## Policy 2: build output under /tmp

File: `.cupcake/policies/claude/df12_tmp_build.rego`, package
`cupcake.policies.df12_tmp_build`, routed to `PreToolUse` on `Bash`.

**Verb: `deny`.** The rule is a host invariant, not a judgement call, and the
fix is always available: build in the worktree. A large target directory in
`/tmp` can fill the shared space every agent uses for logs, and it outlives
the worktree it belongs to.

| Rule ID             | Denies                                                                     |
| ------------------- | -------------------------------------------------------------------------- |
| `DF12-TMPBUILD-001` | `cargo ... --target-dir /tmp...` (also `=`, quoted, `/var/tmp`, `$TMPDIR`) |
| `DF12-TMPBUILD-002` | `cargo --config build.target-dir=/tmp...`                                  |
| `DF12-TMPBUILD-003` | `CARGO_TARGET_DIR` or `CARGO_BUILD_TARGET_DIR` set to /tmp alongside cargo |
| `DF12-TMPBUILD-004` | a compiling cargo subcommand with `--manifest-path /tmp/...`               |
| `DF12-TMPBUILD-005` | any build driver when the hook's `cwd` is under /tmp, with no `cd` first   |
| `DF12-TMPBUILD-006` | `cd`/`pushd` into /tmp followed by a build, with no `cd` in between        |
| `DF12-TMPBUILD-007` | `make -C`, `ninja -C`, `cmake -B`/`--build`, `meson setup` naming /tmp     |

"Build driver" means a compiling cargo subcommand (`build`, `check`, `test`,
`run`, `clippy`, `bench`, `doc`, `nextest`, `llvm-cov`, `miri`, `rustc`,
`rustdoc` and their aliases), `make`, `ninja`, `cmake`, `meson`, `mvn`,
`gradle`, `just`, `maturin`, `go build|test|install|run|vet`,
`npm|pnpm|yarn|bun install|ci|add|build|test`, and `uv build|sync`.

**Agent-facing message.**

> Host rules reserve /tmp for logs and scratch; build trees there can fill the
> space that every agent on the host shares. Build inside the worktree
> (the default `target/` directory) and keep only logs in /tmp, for example
> `make test 2>&1 | tee /tmp/test-<project>-<branch>.out`.

**Test cases** (`tests/policies/df12_tmp_build_test.rego`):

- Denied: `cargo test --target-dir /tmp/...` (the incident); `=` and quoted
  forms; `/var/tmp`; `$TMPDIR` and `${TMPDIR}`; bare `/tmp`;
  `CARGO_TARGET_DIR=/tmp/t cargo nextest run`; `export CARGO_TARGET_DIR=...;
  cargo build`; `env CARGO_TARGET_DIR=... cargo clippy`;
  `CARGO_BUILD_TARGET_DIR`; `--config build.target-dir=/tmp/t`;
  `--manifest-path /tmp/.../Cargo.toml`; `cd /tmp/x && cargo build`;
  `pushd /tmp/x; make all`; `bash -c 'cd /tmp/x && cargo test'`; `cwd` under
  /tmp with `cargo build` or `make`; `make -C /tmp/x test`;
  `cmake -B /tmp/build`; `cmake --build /tmp/build`;
  `meson setup /tmp/build`; `cd /tmp/x && go build`;
  `cd /tmp/app && npm install`; `sudo -u root cargo build --target-dir /tmp`.
- Allowed: `make test 2>&1 | tee /tmp/test-x.out`; `cargo test 2>&1 | tee
  /tmp/...`; `cargo build > /tmp/build.log 2>&1`; `cargo build`;
  `--target-dir target/alt`; `--target-dir /tmpfs-cache/t`;
  `cd /tmp/x && ls; cd /work/project && cargo build`; `cd /tmp/x` with only
  reads; `cargo fmt --manifest-path /tmp/...` (does not compile); `cwd`
  under /tmp with `cd` back to the project before building; `cwd` under /tmp
  with `tail`; `cargo --version` in /tmp; a `mktemp` log; and
  `CARGO_TARGET_DIR=/tmp/t echo hi`.

**False-positive risks.**

- A throwaway reproduction crate in a scratch directory under /tmp is
  denied, which the host rule intends. The agent must use a scratch
  directory outside /tmp.
- `cargo install` without `--root` is allowed, although cargo builds it under
  `$TMPDIR` by default. That is cargo's internal behaviour and not an agent
  choice; see the open questions.
- A setting of `CARGO_TARGET_DIR=/tmp` that applies only to an unrelated
  command in the same line still triggers `DF12-TMPBUILD-003`.

**False-negative risks.** `CARGO_TARGET_DIR` exported in an earlier Bash call
(the variable persists in Claude Code's shell, but each hook sees only the
current command), `.cargo/config.toml` with `target-dir = "/tmp/..."`,
symbolic links from `target/` into /tmp, `$TMPDIR` set to something else,
`cd "$(mktemp -d)"`, `cd $SCRATCH`, and build tools not listed. Rule
`DF12-TMPBUILD-005` also depends on what Claude Code reports as `cwd`; see
the open questions.

## Policy 3: merge-queue and stack bypass

File: `.cupcake/policies/claude/df12_merge_bypass.rego`, package
`cupcake.policies.df12_merge_bypass`, routed to `PreToolUse` on `Bash`.

**Verbs: `deny` for bypasses, `ask` for an immediate `gh pr merge`.** The
principle in every message: *authorization to merge is not authorization to
bypass the merge queue, a stack, required reviews or branch protection.* A
bypass is never the right response to "`gh pr merge` refused"; the right
response is to report the refusal.

| Rule ID          | Verb | Matches                                                                     |
| ---------------- | ---- | --------------------------------------------------------------------------- |
| `DF12-MERGE-001` | deny | `direct_merge` anywhere in a command that calls the GitHub API              |
| `DF12-MERGE-002` | deny | `repos/{o}/{r}/pulls/{n}/merge` through `gh api` or `curl`, unless `-X GET` |
| `DF12-MERGE-003` | deny | `repos/{o}/{r}/merges` (direct branch merge), unless `-X GET`               |
| `DF12-MERGE-004` | deny | GraphQL `mergePullRequest` or `mergeBranch` mutations                       |
| `DF12-MERGE-005` | deny | `gh pr merge --admin`, with or without `--auto`                             |
| `DF12-MERGE-006` | ask  | `gh pr merge` without `--auto` or `--admin`                                 |

"Calls the GitHub API" means a `gh api` segment, or `curl`, `wget`, `http` or
`xh` with `api.github.com` in the same segment.

**Why `ask` for plain `gh pr merge`.** A merge is irreversible and visible to
everyone; it is the kind of step a human should see. `gh pr merge --auto`
hands the decision to GitHub, which then honours the merge queue, stacks and
required checks, so it is allowed without a prompt. In interactive use, `ask`
costs one confirmation. In a headless `claude -p` run, Claude Code turns an
unanswerable `ask` into a denial and shows the reason to the model, which is
the right default for an unattended agent. A team that authorizes agents to
merge unattended can change this rule to allow, but should keep the `deny`
rules: authorization to merge does not cover bypassing the queue.

**Agent-facing message (deny).**

> Authorization to merge is not authorization to bypass the merge queue, a
> stack, required reviews or branch protection. Use `gh pr merge <n> --auto`
> (or the stack tool's own merge command) so the queue and required checks
> decide, or stop and ask the user. If `gh pr merge` refused, report its
> error instead of working round it.

**Test cases** (`tests/policies/df12_merge_bypass_test.rego`):

- Denied: the incident `gh api -X PUT .../pulls/42/merge -f
  merge_action=direct_merge`; the `{owner}/{repo}` placeholder form with
  `-F merge_action="direct_merge"`; REST merge with `-X PUT`, with a leading
  slash, and with implicit POST from `-f`; `curl -X PUT
  https://api.github.com/.../merge`; `repos/.../merges`; GraphQL
  `mergePullRequest` and `mergeBranch`; `gh pr merge --admin`; `--auto
  --admin`; `gh -R owner/repo pr merge --admin`; `--admin` after `&&`.
- Ask: `gh pr merge 42 --squash`; `gh --repo owner/repo pr merge 42
  --rebase`; the decision carries a `question`.
- Allowed: `gh pr merge 42 --auto --squash`; `gh pr view`; `gh api -X GET
  .../pulls/42/merge`; `gh pr list --state merged`; local
  `git merge --ff-only`; `grep -rn direct_merge docs/`; a GraphQL query (not
  mutation) reading `mergeable`.

**False-positive risks.** A GraphQL query that merely names
`mergePullRequest` in a comment or fragment; a `gh api` call that contains
the string `direct_merge` for documentation; and teams whose stack tool
merges legitimately through `gh api`.

**False-negative risks.** `git push origin HEAD:main` (a direct push to a
protected branch, which branch protection should stop anyway); scripts and
aliases (`gh alias set m 'pr merge --admin'`, then `gh m`); `gh api` with the
request body in a file (`--input body.json`) holding `direct_merge`;
GraphQL mutations held in a file (`-F query=@mutation.graphql`); other
clients (Python `requests`, `octokit`); and MCP GitHub tools, which do not go
through Bash at all. A companion policy on `mcp__github__*` merge tools is an
obvious next step.

## Policy 4: gates run by the wrong agent

Host rule: only the `scrutineer` subagent runs full repository commit gates;
other subagents must not. Two policies enforce two halves of the rule.

### 4a: dispatching gate work (`df12_gate_dispatch`)

File: `.cupcake/policies/claude/df12_gate_dispatch.rego`, routed to
`PreToolUse` on `Agent` and `Task`. Claude Code's hooks reference calls the
subagent tool `Agent`; older releases and Cupcake's own documentation call it
`Task`. The policy accepts both.[^hooks][^claude-harness]

**Verb: `deny`.** The fix is a one-field change to the tool call, and the
message gives it. `ask` would interrupt a human to approve something that
should simply be re-routed.

The policy treats `description` plus `prompt`, lower-cased, as a gate request
when any of these holds:

- it says "full gates", "commit gates", "all gates", "repository gates",
  "repo gates", or "run (the|all) (commit) gates";
- it says `make all`;
- it names two or more distinct gate targets as `make <target>` (from `all`,
  `test`, `lint`, `check-fmt`, `fmt`, `typecheck`, `markdownlint`, `nixie`);
- it says "run make test" (or `lint`, `check-fmt`, `typecheck`), optionally
  in backticks.

It then denies unless `tool_input.subagent_type == "scrutineer"`. A missing
`subagent_type`, which Claude Code treats as general-purpose, is denied, as
is `fork`.

**Agent-facing message.**

> Blocked: this task asks a subagent to run repository commit gates, but
> subagent_type is "(unset, so general-purpose)". Only the `scrutineer`
> subagent runs full gates on this host. Re-dispatch the gate run with
> `subagent_type: "scrutineer"` and keep implementation work in a separate
> task that does not run the gates.

**Test cases** (`tests/policies/df12_gate_dispatch_test.rego`):

- Denied: the incident (no `subagent_type`, prompt "Run full gates ...");
  `general-purpose` with "Run full gates."; legacy `Task` with "Run the commit
  gates"; `artisan` with "then make all must pass"; "Run make check-fmt,
  make lint and make test"; "Please run `make test`"; `fork`.
- Allowed: `scrutineer` with any gate wording, on `Agent` and `Task`; an
  unrelated research task; an `Explore` task that asks where the `make test`
  target is defined; "gate-level netlist"; a Bash command that echoes "run
  full gates" (wrong tool).

**False-positive risks.** Prompts that forbid gates ("do not run make test or
make lint") match the two-target rule; the agent must rephrase the
prohibition, for example as "do not run the repository's test or lint
targets". Implementation tasks that say "make all must pass" are denied by
design: the host rule wants the gate run in a separate scrutineer task.

**False-negative risks.** Paraphrases ("run the whole test suite and the
linters", "run CI locally"), other languages, gate commands spelt without
`make` (`cargo test --workspace && cargo clippy`), and a scrutineer-named
custom agent that is not actually the gate runner. Matching free text is
inherently approximate; 4b is the backstop.

### 4b: running gates from Bash (`df12_gate_runner`)

File: `.cupcake/policies/claude/df12_gate_runner.rego`, routed to
`PreToolUse` on `Bash`.

**Feasibility.** Claude Code's hooks reference documents two common input
fields: `agent_id`, the "unique identifier for the subagent or in-process
teammate the hook fires in", and `agent_type`, the agent name, "present when
the session uses `--agent` or the hook fires inside a subagent". It also
states that a subagent's tool calls fire the same `PreToolUse` hooks as the
main conversation.[^hooks] Cupcake forwards unknown top-level fields to the
policy input, because it evaluates the raw hook JSON rather than its typed
event structure.[^eval] So a Bash policy can tell a subagent from the main
thread, and which type it is:

- `agent_id` present and non-empty means the call is inside a subagent (or
  an agent-team teammate);
- `agent_type` alone is not a subagent marker, because `claude --agent foo`
  sets it for the main thread too.

**Verb: `deny`.** The rule denies when `agent_id` is present,
`agent_type != "scrutineer"`, and a segment runs `make` or `gmake` with a
gate target (`all`, `test`, `lint`, `check-fmt`, `typecheck`,
`markdownlint`, `nixie`).

**Agent-facing message.**

> Blocked: `make test` is a full repository gate, and this subagent (type
> "general-purpose") is not the gate runner. Only the `scrutineer` subagent
> runs full gates. Run a narrow check instead (one test, one crate, one
> file), or finish and tell the parent agent the change is ready for
> scrutineer.

**Test cases** (`tests/policies/df12_gate_runner_test.rego`):

- Denied (with `agent_id` set): `general-purpose` running `make all`;
  `make test 2>&1 | tee /tmp/...`; `artisan` running `make lint`;
  `make -j4 test`; `make -C <dir> check-fmt`; `journeyman` running a chained
  `check-fmt && lint && test`; a subagent with `agent_id` but no
  `agent_type`.
- Allowed: `scrutineer` running the full chain; the main session (no
  `agent_id`) running `make all`; a `--agent` main session (`agent_type`
  without `agent_id`); `cargo test -p parser round_trip`; `make build`;
  `grep -n '^test:' Makefile`.

**False-positive risks.** Repositories whose `make test` is cheap and
targeted, where a subagent running it is harmless. A per-repository signal
listing gate targets would refine this.

**False-negative risks.** The main session running gates is allowed: the host
rule says to *prefer* delegating, and a hard block would be stricter than the
rule. Gate commands spelt without `make` (`cargo nextest run --workspace`,
`just test`, `tox`), recipes reached through a wrapper script, and plugin
agents whose `agent_type` is namespaced (for example `plugin:scrutineer`)
are not covered. If Claude Code ever omits `agent_id` for a nested subagent,
the rule falls open.

## Severity and rule IDs

Severities follow Cupcake's `HIGH`/`MEDIUM`/`LOW` convention: kills and merge
bypasses are `HIGH` (irreversible, cross-agent impact); `/tmp` builds and
gate routing are `MEDIUM` (recoverable, policy hygiene); the merge `ask` is
`MEDIUM`. Rule IDs are stable strings so that logs, the evaluation harness
and future dashboards can key on them.

## Validation status

- `make check-fmt` and `make test-policies` pass: 140 Rego unit tests. On the
  drafting host neither `opa` nor `cupcake` was installed, so the Makefile
  fell back to Conftest 0.68.2, which embeds OPA 1.15.2
  (`conftest fmt --check`, `conftest verify`).
- `cupcake verify` and `cupcake eval` have not been run. Running them is the
  first step before deployment, together with the end-to-end harness.

## Open questions

1. **Subagent identity on older Claude Code releases.** `agent_id` and
   `agent_type` are documented now, but older releases may not send them.
   Policy 4b then allows every subagent. Should the policy fail closed (deny
   gate targets when the transcript path suggests a subagent) or stay
   permissive?
2. **Which `cwd` does the hook report?** Claude Code's Bash tool keeps a
   working directory across calls. Whether `input.cwd` tracks that, or the
   session's start directory, decides how much `DF12-TMPBUILD-005` catches.
   The end-to-end harness should settle it.
3. **Shell state across calls.** `export CARGO_TARGET_DIR=/tmp/x` in one call
   and `cargo build` in the next escapes Policy 2. A signal that reads the
   environment of Claude Code's persistent shell would close the gap but is
   intrusive.
4. **`cargo install`.** Cargo builds in `$TMPDIR` by default. Should Policy 2
   require `--target-dir` or `CARGO_TARGET_DIR` for `cargo install`?
5. **Fail closed.** Should deployments require `onFailure: "block"` on the
   Cupcake hook entry? It needs a recent Claude Code; without it, an engine
   error, a missing `opa` binary or a timeout allows the tool call.
6. **MCP tools.** GitHub merges and process control can arrive through MCP
   tools that bypass Bash entirely. Do we need a companion policy per MCP
   server?
7. **Ask in bypass-permissions mode.** How a hook `ask` behaves when Claude
   Code runs with permission prompts disabled needs confirming in the harness,
   since some agents run that way.

[^custom]: Cupcake, "Custom Policies",
    <https://cupcake.eqtylab.io/reference/policies/custom/> (source:
    <https://github.com/eqtylab/cupcake/blob/27b94b84f6cf555bfde5817deae323ee8cb00cea/docs/docs/reference/policies/custom.md>).
[^engine]: Cupcake engine policy discovery and metadata parsing,
    <https://github.com/eqtylab/cupcake/blob/27b94b84f6cf555bfde5817deae323ee8cb00cea/cupcake-core/src/engine/mod.rs>.
[^decision]: Cupcake decision object,
    <https://github.com/eqtylab/cupcake/blob/27b94b84f6cf555bfde5817deae323ee8cb00cea/cupcake-core/src/engine/decision.rs>.
[^claude-harness]: Cupcake, "Claude Code Reference",
    <https://github.com/eqtylab/cupcake/blob/27b94b84f6cf555bfde5817deae323ee8cb00cea/docs/docs/reference/harnesses/claude-code.md>.
[^preprocess]: Cupcake input preprocessing configuration,
    <https://github.com/eqtylab/cupcake/blob/27b94b84f6cf555bfde5817deae323ee8cb00cea/cupcake-core/src/preprocessing/config.rs>.
[^signals]: Cupcake, "Signals",
    <https://github.com/eqtylab/cupcake/blob/27b94b84f6cf555bfde5817deae323ee8cb00cea/docs/docs/reference/policies/signals.md>.
[^cli]: Cupcake, "Cupcake CLI",
    <https://github.com/eqtylab/cupcake/blob/27b94b84f6cf555bfde5817deae323ee8cb00cea/docs/docs/reference/cupcake-cli.md>.
[^eval]: Cupcake `eval` command implementation,
    <https://github.com/eqtylab/cupcake/blob/27b94b84f6cf555bfde5817deae323ee8cb00cea/cupcake-cli/src/main.rs>.
[^hooks]: Claude Code, "Hooks reference",
    <https://code.claude.com/docs/en/hooks>.
