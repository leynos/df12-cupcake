# METADATA
# scope: package
# title: Only the scrutineer subagent runs full gates from Bash
# authors: ["df12 Productions"]
# custom:
#   severity: MEDIUM
#   id: DF12-GATE-RUNNER
#   routing:
#     required_events: ["PreToolUse"]
#     required_tools: ["Bash"]
package cupcake.policies.df12_gate_runner

import rego.v1

import data.cupcake.system.df12_shell as sh

gate_runner := "scrutineer"

# Make targets that make up the commit gates.
gate_targets := {"all", "test", "lint", "check-fmt", "typecheck", "markdownlint", "nixie"}

# Claude Code adds `agent_id` only when the hook fires inside a subagent or
# an in-process teammate. `agent_type` alone also appears for a main session
# started with `--agent`, so it is not a subagent marker by itself.
_in_subagent if {
	id := object.get(input, "agent_id", "")
	is_string(id)
	id != ""
}

_agent_type := object.get(input, "agent_type", "")

deny contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	_in_subagent
	_agent_type != gate_runner
	some seg in sh.segments(input.tool_input.command)
	sh.runs(seg, "make|gmake")
	some w in sh.args_after(seg, "make|gmake")
	w in gate_targets
	decision := {
		"rule_id": "DF12-GATE-002",
		"reason": sprintf(
			concat(" ", [
				"Blocked: `make %s` is a full repository gate, and this subagent",
				"(type %q) is not the gate runner. Only the `scrutineer` subagent",
				"runs full gates. Run a narrow check instead (one test, one",
				"crate, one file), or finish and tell the parent agent the",
				"change is ready for scrutineer.",
			]),
			[w, _shown_type],
		),
		"severity": "MEDIUM",
	}
}

_shown_type := _agent_type if _agent_type != ""

_shown_type := "unknown" if _agent_type == ""
