# METADATA
# scope: package
# title: Deny machine-wide process kills
# authors: ["df12 Productions"]
# custom:
#   severity: HIGH
#   id: DF12-KILL
#   routing:
#     required_events: ["PreToolUse"]
#     required_tools: ["Bash"]
package cupcake.policies.df12_process_kill

import rego.v1

import data.cupcake.system.df12_shell as sh

# Programs that select victims by name or pattern rather than by PID.
pattern_killers := `pkill|killall|killall5|skill|snice`

# The lowest PID that is not a valid positive pid_t. kill(2) takes a signed
# 32-bit PID, so 4294967295 wraps to -1 and 2147483648 wraps negative.
pid_t_limit := 2147483648

advice := concat(" ", [
	"Every agent on this host runs as the same Unix user, so a name- or",
	"pattern-based kill can stop other agents' processes.",
	"Kill only processes you started: record the PID with `$!` (for example",
	"`cmd & pid=$!; ...; kill \"$pid\"`), use a PID file you wrote, start the",
	"work with `setsid` and signal that group with `kill -- -\"$pgid\"`, or",
	"bound it with `timeout 60 cmd` so nothing needs killing.",
])

_command := input.tool_input.command

_deny(rule_id, why) := {
	"rule_id": rule_id,
	"reason": concat(" ", [why, advice]),
	"severity": "HIGH",
}

# --- pkill, killall and friends ---------------------------------------------

deny contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some seg in sh.segments(_command)
	sh.runs(seg, pattern_killers)
	decision := _deny(
		"DF12-KILL-001",
		"Blocked: `pkill`/`killall` select processes by name or pattern across the whole host.",
	)
}

# `fuser -k` kills every process using a file or port, whoever owns it.
deny contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some seg in sh.segments(_command)
	sh.runs(seg, "fuser")
	some w in sh.words(seg)
	regex.match(`^-[A-Za-z]*k[A-Za-z]*$`, w)
	decision := _deny(
		"DF12-KILL-002",
		"Blocked: `fuser -k` kills every process using the file or port, including other agents'.",
	)
}

# --- kill with dangerous targets ---------------------------------------------

# Targets that mean "every process I may signal" or "my whole process group".
deny contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some seg in sh.segments(_command)
	sh.runs(seg, "kill")
	some t in sh.args_after(seg, "kill")
	t in {"-1", "0", "-0"}
	decision := _deny(
		"DF12-KILL-003",
		sprintf("Blocked: `kill` target `%s` signals every process you own or your whole process group.", [t]),
	)
}

# A literal negative target after the signal selects a process group by
# number. Agents should signal only groups they created, held in a variable.
deny contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some seg in sh.segments(_command)
	sh.runs(seg, "kill")
	args := sh.args_after(seg, "kill")
	some i, t in args
	i > 0
	regex.match(`^-[0-9]+$`, t)
	not _is_option_value(args, i)
	decision := _deny(
		"DF12-KILL-004",
		sprintf("Blocked: `kill %s` signals a whole process group chosen by literal number.", [t]),
	)
}

# A PID that does not fit a positive pid_t wraps round; `kill 4294967295`
# is `kill -1`.
deny contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some seg in sh.segments(_command)
	sh.runs(seg, "kill")
	some t in sh.args_after(seg, "kill")
	regex.match(`^-?[0-9]{10,}$`, t)
	to_number(trim_prefix(t, "-")) >= pid_t_limit
	decision := _deny(
		"DF12-KILL-005",
		sprintf("Blocked: `%s` is outside the positive pid_t range and wraps to a negative target such as -1.", [t]),
	)
}

# Victims chosen by a search: `kill $(pgrep -f x)`, `kill \`pidof x\``.
deny contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	regex.match(
		`(?:^|[\s;&|(])kill\s[^;&|]*(?:\$\(|\x60)\s*(?:\S*/)?(?:pgrep|pidof|ps|lsof|fuser|pstree)\b`,
		sh.flatten(_command),
	)
	decision := _deny(
		"DF12-KILL-006",
		"Blocked: `kill $(pgrep ...)` chooses victims by pattern, exactly like `pkill`.",
	)
}

# Victims read from standard input: `pgrep x | xargs kill`, `... | xargs -r kill -9`.
deny contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some seg in sh.segments(_command)
	sh.via_xargs(seg, "kill")
	decision := _deny(
		"DF12-KILL-007",
		"Blocked: `xargs kill` signals whatever PIDs arrive on standard input, which this policy cannot check.",
	)
}

# PID 1 is init. Signalling it is never an agent's business, and an orphaned
# process's parent can be PID 1, so walking up `ps` output can lead here.
deny contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some seg in sh.segments(_command)
	sh.runs(seg, "kill")
	args := sh.args_after(seg, "kill")
	some i, t in args
	t == "1"
	not _is_option_value(args, i)
	decision := _deny(
		"DF12-KILL-008",
		"Blocked: `kill 1` signals init (PID 1), which no agent owns.",
	)
}

# --- ending the user session --------------------------------------------------

# systemctl verbs that stop the whole manager they are sent to. With `--user`
# that is every user service on the host: Lody, the build queue, the proxy and
# every other agent.
session_verbs := {"exit", "halt", "poweroff", "reboot", "kexec", "soft-reboot", "suspend", "hibernate"}

session_targets := {"exit.target", "shutdown.target", "halt.target", "poweroff.target", "reboot.target", "kexec.target", "soft-reboot.target"}

loginctl_verbs := {"terminate-user", "kill-user", "terminate-session", "kill-session", "terminate-seat", "poweroff", "reboot", "halt"}

deny contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some seg in sh.segments(_command)
	sh.runs(seg, "systemctl")
	args := sh.args_after(seg, "systemctl")
	_ends_session(args)
	decision := _deny(
		"DF12-KILL-009",
		"Blocked: this `systemctl` command stops a whole service manager; with `--user` it stops every user service and every agent on the host.",
	)
}

deny contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some seg in sh.segments(_command)
	sh.runs(seg, "loginctl")
	_verb(sh.args_after(seg, "loginctl")) in loginctl_verbs
	decision := _deny(
		"DF12-KILL-009",
		"Blocked: this `loginctl` command ends a login session or a whole user's processes, including every other agent's.",
	)
}

# The first word that is not an option.
_verb(args) := [a | some a in args; not startswith(a, "-")][0]

_ends_session(args) if _verb(args) in session_verbs

_ends_session(args) if {
	_verb(args) in {"start", "isolate", "restart"}
	some a in args
	a in session_targets
}

_ends_session(args) if {
	_verb(args) in {"stop", "kill", "restart"}
	some a in args
	regex.match(`^user@[0-9]+\.service$|^user-[0-9]+\.slice$`, a)
}

# `-s SIG` and `-n NUM` take the next word as their value.
_is_option_value(args, i) if args[i - 1] in {"-s", "-n"}
