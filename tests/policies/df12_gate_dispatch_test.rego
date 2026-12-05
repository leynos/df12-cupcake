package cupcake.policies.df12_gate_dispatch_test

import rego.v1

import data.cupcake.policies.df12_gate_dispatch as p

agent_call(tool, subagent_type, prompt) := {
	"hook_event_name": "PreToolUse",
	"session_id": "test",
	"transcript_path": "/dev/null",
	"cwd": "/work/project",
	"tool_name": tool,
	"tool_input": {
		"description": "Delegated task",
		"prompt": prompt,
		"subagent_type": subagent_type,
	},
}

untyped_call(prompt) := {
	"hook_event_name": "PreToolUse",
	"session_id": "test",
	"transcript_path": "/dev/null",
	"cwd": "/work/project",
	"tool_name": "Agent",
	"tool_input": {"description": "Run full gates", "prompt": prompt},
}

denied(tool, t, prompt) if count(p.deny) > 0 with input as agent_call(tool, t, prompt)

# --- Denied ----------------------------------------------------------------

test_incident_untyped_full_gates if {
	count(p.deny) > 0 with input as untyped_call("Run full gates on the candidate worktree and report.")
}

test_general_purpose_full_gates if denied("Agent", "general-purpose", "Run full gates.")

test_legacy_task_tool if denied("Task", "general-purpose", "Run the commit gates and report failures.")

test_make_all if denied("Agent", "artisan", "Implement the parser, then make all must pass.")

test_make_sequence if denied("Agent", "general-purpose", "Run make check-fmt, make lint and make test, sequentially.")

test_run_make_test if denied("Agent", "general-purpose", "Please run `make test` and summarize.")

test_fork_is_not_scrutineer if denied("Agent", "fork", "Run full gates.")

test_message_names_scrutineer if {
	decisions := p.deny with input as untyped_call("Run full gates.")
	some d in decisions
	contains(d.reason, `subagent_type: "scrutineer"`)
	contains(d.reason, "general-purpose")
}

# --- Allowed ---------------------------------------------------------------

test_scrutineer_full_gates if not denied("Agent", "scrutineer", "Run full gates on the candidate worktree.")

test_scrutineer_legacy_task if not denied("Task", "scrutineer", "Run make check-fmt, make lint and make test.")

test_unrelated_task if not denied("Agent", "general-purpose", "Find every caller of parse_config and summarize.")

test_explore_mentions_single_make_target if not denied("Agent", "Explore", "Find where the make test target is defined.")

test_gate_word_unrelated if not denied("Agent", "general-purpose", "Explain the gate-level netlist in docs/hw.md.")

test_other_tool if {
	count(p.deny) == 0 with input as {
		"hook_event_name": "PreToolUse",
		"tool_name": "Bash",
		"tool_input": {"command": "echo run full gates"},
	}
}
