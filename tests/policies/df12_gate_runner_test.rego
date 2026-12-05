package cupcake.policies.df12_gate_runner_test

import rego.v1

import data.cupcake.policies.df12_gate_runner as p

base(cmd) := {
	"hook_event_name": "PreToolUse",
	"session_id": "test",
	"transcript_path": "/dev/null",
	"cwd": "/work/project",
	"tool_name": "Bash",
	"tool_input": {"command": cmd},
}

in_subagent(agent_type, cmd) := object.union(base(cmd), {"agent_id": "agent-0001", "agent_type": agent_type})

denied_for(agent_type, cmd) if count(p.deny) > 0 with input as in_subagent(agent_type, cmd)

# --- Denied ----------------------------------------------------------------

test_general_purpose_make_all if denied_for("general-purpose", "make all")

test_general_purpose_make_test_tee if denied_for("general-purpose", "make test 2>&1 | tee /tmp/test-x.out")

test_artisan_lint if denied_for("artisan", "make lint")

test_make_j_test if denied_for("general-purpose", "make -j4 test")

test_make_C_dir if denied_for("general-purpose", "make -C /work/project check-fmt")

test_chained_gates if denied_for("journeyman", "make check-fmt && make lint && make test")

test_subagent_without_type if {
	inp := object.union(base("make test"), {"agent_id": "agent-0002"})
	count(p.deny) > 0 with input as inp
}

# --- Allowed ---------------------------------------------------------------

test_scrutineer_runs_gates if not denied_for("scrutineer", "make check-fmt && make lint && make test")

test_main_session_runs_gates if {
	count(p.deny) == 0 with input as base("make all")
}

test_main_session_with_agent_flag if {
	# `claude --agent foo` sets agent_type but no agent_id.
	inp := object.union(base("make test"), {"agent_type": "reviewer"})
	count(p.deny) == 0 with input as inp
}

test_narrow_cargo_test if not denied_for("general-purpose", "cargo test -p parser round_trip")

test_make_build if not denied_for("general-purpose", "make build")

test_grep_makefile if not denied_for("general-purpose", "grep -n '^test:' Makefile")
