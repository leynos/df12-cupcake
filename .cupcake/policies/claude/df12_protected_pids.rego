# METADATA
# scope: package
# title: Deny signals to init and the systemd user manager
# authors: ["df12 Productions"]
# custom:
#   severity: HIGH
#   id: DF12-KILL-010
#   routing:
#     required_events: ["PreToolUse"]
#     required_tools: ["Bash"]
#     required_signals: ["df12_protected_pids"]
package cupcake.policies.df12_protected_pids

import rego.v1

import data.cupcake.system.df12_shell as sh

advice := concat(" ", [
	"When a process's parent dies, Linux hands it to the systemd user manager,",
	"so a parent PID found by walking up `ps` output is often that manager,",
	"not a leftover process of yours. Sending it SIGTERM shuts down the whole",
	"user session: Lody, the build queue, the proxy and every other agent.",
	"Kill only PIDs you recorded when you started the work (`$!`, a PID file,",
	"or a `setsid` group held in a variable), and leave orphans you cannot",
	"trace to such a PID alone.",
])

# PIDs from the signal, which `.cupcake/signals/df12_protected_pids.sh`
# writes as {"pids": [...]}. A failed or missing signal yields an empty set,
# so this policy fails open; DF12-KILL-008 still covers PID 1.
_protected := {to_number(p) | some p in object.get(input, ["signals", "df12_protected_pids", "pids"], [])}

deny contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some seg in sh.segments(input.tool_input.command)
	sh.runs(seg, "kill")
	args := sh.args_after(seg, "kill")
	some i, t in args
	regex.match(`^-?[0-9]+$`, t)
	not _is_option_value(args, i)
	pid := to_number(trim_prefix(t, "-"))
	pid in _protected
	decision := {
		"rule_id": "DF12-KILL-010",
		"reason": sprintf("Blocked: PID %d is init or a systemd service manager. %s", [pid, advice]),
		"severity": "HIGH",
	}
}

# `-s SIG` and `-n NUM` take the next word as their value.
_is_option_value(args, i) if args[i - 1] in {"-s", "-n"}
