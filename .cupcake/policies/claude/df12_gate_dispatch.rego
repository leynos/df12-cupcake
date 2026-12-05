# METADATA
# scope: package
# title: Route commit-gate work to the scrutineer subagent
# authors: ["df12 Productions"]
# custom:
#   severity: MEDIUM
#   id: DF12-GATE-DISPATCH
#   routing:
#     required_events: ["PreToolUse"]
#     required_tools: ["Agent", "Task"]
package cupcake.policies.df12_gate_dispatch

import rego.v1

# The only subagent type allowed to run full repository gates.
gate_runner := "scrutineer"

# Make targets that make up the commit gates.
gate_targets := {"all", "test", "lint", "check-fmt", "fmt", "typecheck", "markdownlint", "nixie"}

# Claude Code renamed the subagent tool from Task to Agent; accept both.
subagent_tools := {"Agent", "Task"}

_prompt := lower(object.get(input.tool_input, "prompt", ""))

_description := lower(object.get(input.tool_input, "description", ""))

_text := concat("\n", [_description, _prompt])

_subagent_type := object.get(input.tool_input, "subagent_type", "")

deny contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name in subagent_tools
	_requests_gates
	_subagent_type != gate_runner
	decision := {
		"rule_id": "DF12-GATE-001",
		"reason": sprintf(
			concat(" ", [
				"Blocked: this task asks a subagent to run repository commit gates,",
				"but subagent_type is %q. Only the `scrutineer` subagent runs full",
				"gates on this host. Re-dispatch the gate run with",
				"`subagent_type: \"scrutineer\"` and keep implementation work in a",
				"separate task that does not run the gates.",
			]),
			[_display_type],
		),
		"severity": "MEDIUM",
	}
}

_display_type := _subagent_type if _subagent_type != ""

_display_type := "(unset, so general-purpose)" if _subagent_type == ""

# --- What counts as a request for gates ---------------------------------------

# "full gates", "commit gates", "run the gates", "repository gates".
_requests_gates if {
	regex.match(
		`\b(?:full|commit|all|repository|repo)[ -](?:commit[ -])?gates?\b|\brun\s+(?:the\s+|all\s+)?(?:commit\s+)?gates?\b`,
		_text,
	)
}

# `make all` on its own is the canonical full gate.
_requests_gates if regex.match(`\bmake\s+all\b`, _text)

# Two or more distinct gate targets named as `make <target>`.
_requests_gates if count(_named_targets) >= 2

# An imperative "run make test" (or lint, check-fmt, typecheck).
_requests_gates if {
	regex.match(`\brun\s+\x60?make\s+(?:test|lint|check-fmt|typecheck)\b`, _text)
}

_named_targets contains t if {
	some m in regex.find_all_string_submatch_n(`\bmake\s+([a-z-]+)`, _text, -1)
	t := m[1]
	t in gate_targets
}
