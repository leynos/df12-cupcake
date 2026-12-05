# METADATA
# scope: package
# title: Deny build output under /tmp
# authors: ["df12 Productions"]
# custom:
#   severity: MEDIUM
#   id: DF12-TMPBUILD
#   routing:
#     required_events: ["PreToolUse"]
#     required_tools: ["Bash"]
package cupcake.policies.df12_tmp_build

import rego.v1

import data.cupcake.system.df12_shell as sh

# A path is "temporary" when it is /tmp, /var/tmp or $TMPDIR, or below one.
tmp_path_re := `(?:/tmp|/var/tmp|\$\{?TMPDIR\}?)(?:/|\s|$)`

# Cargo subcommands that compile, and therefore write a target directory.
cargo_build_subcommands := {
	"build", "b", "check", "c", "test", "t", "run", "r", "clippy",
	"bench", "doc", "d", "nextest", "llvm-cov", "miri", "rustc", "rustdoc",
}

advice := concat(" ", [
	"Host rules reserve /tmp for logs and scratch; build trees there can",
	"fill the space that every agent on the host shares.",
	"Build inside the worktree (the default `target/` directory) and keep",
	"only logs in /tmp, for example",
	"`make test 2>&1 | tee /tmp/test-<project>-<branch>.out`.",
])

_command := input.tool_input.command

_deny(rule_id, why) := {
	"rule_id": rule_id,
	"reason": concat(" ", [why, advice]),
	"severity": "MEDIUM",
}

# --- Cargo: explicit target directory under /tmp -----------------------------

deny contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some seg in sh.segments(_command)
	sh.runs(seg, "cargo")
	regex.match(concat("", [`--target-dir(?:=|\s+)`, tmp_path_re]), seg)
	decision := _deny("DF12-TMPBUILD-001", "Blocked: `cargo --target-dir` points under /tmp.")
}

deny contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some seg in sh.segments(_command)
	sh.runs(seg, "cargo")
	regex.match(concat("", [`build\.target-dir\s*=\s*`, tmp_path_re]), seg)
	decision := _deny("DF12-TMPBUILD-002", "Blocked: `cargo --config build.target-dir` points under /tmp.")
}

# CARGO_TARGET_DIR (or CARGO_BUILD_TARGET_DIR) set to /tmp anywhere in the
# same command line as a cargo invocation, whether as a prefix assignment or
# through `export`.
deny contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	flat := sh.flatten(_command)
	regex.match(concat("", [`CARGO_(?:BUILD_)?TARGET_DIR=`, tmp_path_re]), flat)
	some seg in sh.segments(_command)
	sh.runs(seg, "cargo")
	decision := _deny("DF12-TMPBUILD-003", "Blocked: `CARGO_TARGET_DIR` points under /tmp.")
}

# --- Cargo: the manifest itself lives under /tmp ------------------------------

deny contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some seg in sh.segments(_command)
	_cargo_builds(seg)
	regex.match(concat("", [`--manifest-path(?:=|\s+)`, tmp_path_re]), seg)
	decision := _deny("DF12-TMPBUILD-004", "Blocked: `cargo --manifest-path` names a crate under /tmp, so its target/ lands there too.")
}

# --- Any build driver run from a directory under /tmp --------------------------

# The hook's working directory is already under /tmp.
deny contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	regex.match(`^(?:/tmp|/var/tmp)(?:/|$)`, input.cwd)
	some l in sh.segment_lists(_command)
	some seg in l
	_builds(seg)
	not _cd_away_before(l, seg)
	decision := _deny("DF12-TMPBUILD-005", sprintf("Blocked: build started from %s, which is under /tmp.", [input.cwd]))
}

# `cd /tmp/x && cargo build`, `pushd /tmp/x; make`, with no later `cd`
# elsewhere in between.
deny contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some l in sh.segment_lists(_command)
	some i, j
	_is_cd(l[i])
	regex.match(concat("", [`^(?:cd|pushd)\s+`, tmp_path_re]), l[i])
	j > i
	_builds(l[j])
	not _cd_between(l, i, j)
	decision := _deny("DF12-TMPBUILD-006", "Blocked: the command changes into /tmp and then builds there.")
}

# `make -C /tmp/x`, `cmake -B /tmp/build`, `cmake --build /tmp/build`,
# `meson setup /tmp/build`, `ninja -C /tmp/build`.
deny contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some seg in sh.segments(_command)
	sh.runs(seg, `make|gmake|ninja|cmake|meson`)
	regex.match(
		concat("", [`(?:\s-C|\s-B|\s--build|\s--directory(?:=|\s)|\ssetup|\scompile\s+-C)\s*`, tmp_path_re]),
		seg,
	)
	decision := _deny("DF12-TMPBUILD-007", "Blocked: the build directory is under /tmp.")
}

# --- Helpers ---------------------------------------------------------------

_cargo_builds(seg) if {
	sh.runs(seg, "cargo")
	some w in sh.args_after(seg, "cargo")
	not startswith(w, "-")
	not startswith(w, "+")
	w in cargo_build_subcommands
}

_builds(seg) if _cargo_builds(seg)

_builds(seg) if {
	sh.runs(seg, `make|gmake|ninja|cmake|meson|mvn|gradle|gradlew|\./gradlew|just|maturin`)
}

_builds(seg) if {
	sh.runs(seg, "go")
	some w in sh.args_after(seg, "go")
	w in {"build", "test", "install", "run", "vet"}
}

_builds(seg) if {
	sh.runs(seg, `npm|pnpm|yarn|bun`)
	some w in sh.args_after(seg, `npm|pnpm|yarn|bun`)
	w in {"install", "ci", "i", "add", "build", "test"}
}

_builds(seg) if {
	sh.runs(seg, "uv")
	some w in sh.args_after(seg, "uv")
	w in {"build", "sync"}
}

_is_cd(seg) if regex.match(`^(?:cd|pushd|popd)(?:\s|$)`, seg)

_cd_between(l, i, j) if {
	some k
	_is_cd(l[k])
	k > i
	k < j
}

_cd_away_before(l, seg) if {
	some j
	l[j] == seg
	some k
	_is_cd(l[k])
	k < j
}
