package cupcake.policies.df12_protected_pids_test

import rego.v1

import data.cupcake.policies.df12_protected_pids as p

# The incident: the user manager was PID 2689064.
manager := 2689064

bash(cmd) := {
	"hook_event_name": "PreToolUse",
	"session_id": "test",
	"transcript_path": "/dev/null",
	"cwd": "/work/project",
	"tool_name": "Bash",
	"tool_input": {"command": cmd},
	"signals": {"df12_protected_pids": {"pids": [1, manager]}},
}

denied(cmd) if count(p.deny) > 0 with input as bash(cmd)

# --- Denied ----------------------------------------------------------------

test_incident_term_manager if denied("kill -TERM 2689064")

test_plain_kill_manager if denied("kill 2689064")

test_manager_among_others if denied("kill 3717749 3753815 2689064")

test_manager_as_group if denied("kill -- -2689064")

test_sigkill_manager if denied("kill -s KILL 2689064")

test_manager_after_ps if denied("ps -o pid,ppid -p 3717749; kill -9 2689064")

test_init if denied("kill -HUP 1")

test_reason_explains_orphans if {
	some d in p.deny with input as bash("kill 2689064")
	contains(d.reason, "user manager")
	d.rule_id == "DF12-KILL-010"
}

# --- Allowed ---------------------------------------------------------------

test_own_pid if not denied("kill 3717749")

test_signal_number_option if not denied("kill -n 1 3717749")

test_recorded_pid if not denied(`kill "$pid"`)

test_ps_inspection if not denied("ps -o pid,ppid,cmd -p 2689064")

# Without the signal the policy has nothing to compare and allows.
test_missing_signal_fails_open if {
	count(p.deny) == 0 with input as {
		"hook_event_name": "PreToolUse",
		"tool_name": "Bash",
		"tool_input": {"command": "kill 2689064"},
	}
}
