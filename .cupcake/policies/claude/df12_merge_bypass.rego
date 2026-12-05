# METADATA
# scope: package
# title: Deny merges that bypass the merge queue or branch protection
# authors: ["df12 Productions"]
# custom:
#   severity: HIGH
#   id: DF12-MERGE
#   routing:
#     required_events: ["PreToolUse"]
#     required_tools: ["Bash"]
package cupcake.policies.df12_merge_bypass

import rego.v1

import data.cupcake.system.df12_shell as sh

advice := concat(" ", [
	"Authorization to merge is not authorization to bypass the merge queue,",
	"a stack, required reviews or branch protection.",
	"Use `gh pr merge <n> --auto` (or the stack tool's own merge command) so",
	"the queue and required checks decide, or stop and ask the user.",
	"If `gh pr merge` refused, report its error instead of working round it.",
])

_command := input.tool_input.command

_deny(rule_id, why) := {
	"rule_id": rule_id,
	"reason": concat(" ", [why, advice]),
	"severity": "HIGH",
}

# --- Direct merges through the API ------------------------------------------

# `merge_action=direct_merge` skips the merge queue outright.
deny contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	contains(lower(_command), "direct_merge")
	_talks_to_github
	decision := _deny("DF12-MERGE-001", "Blocked: `merge_action=direct_merge` skips the merge queue.")
}

# REST: PUT /repos/{owner}/{repo}/pulls/{n}/merge. Only an explicit GET
# (which merely asks whether the PR is merged) is allowed.
deny contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some seg in sh.segments(_command)
	_api_call(seg)
	regex.match(`(?:^|[\s/])repos/[^\s/]+/[^\s/]+/pulls/[^\s/]+/merge(?:[\s?]|$)`, seg)
	not _explicit_get(seg)
	decision := _deny("DF12-MERGE-002", "Blocked: direct REST merge of a pull request.")
}

# REST: POST /repos/{owner}/{repo}/merges merges one branch into another.
deny contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some seg in sh.segments(_command)
	_api_call(seg)
	regex.match(`(?:^|[\s/])repos/[^\s/]+/[^\s/]+/merges(?:[\s?]|$)`, seg)
	not _explicit_get(seg)
	decision := _deny("DF12-MERGE-003", "Blocked: direct REST branch merge.")
}

# GraphQL: mergePullRequest and mergeBranch mutations. The mutation text is
# usually quoted, so match on the raw command rather than on segments.
deny contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	_talks_to_github
	regex.match(`\b(?:mergePullRequest|mergeBranch)\b`, _command)
	decision := _deny("DF12-MERGE-004", "Blocked: direct GraphQL merge mutation.")
}

# --- gh pr merge ---------------------------------------------------------------

# --admin overrides branch protection and the merge queue.
deny contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some seg in sh.segments(_command)
	_gh_pr_merge(seg)
	"--admin" in sh.words(seg)
	decision := _deny("DF12-MERGE-005", "Blocked: `gh pr merge --admin` overrides branch protection and the merge queue.")
}

# A plain, immediate `gh pr merge` is irreversible and outward-facing. Ask
# a human. In a headless `-p` run nobody can answer, so Claude Code treats
# the ask as a denial and the agent reads this reason.
ask contains decision if {
	input.hook_event_name == "PreToolUse"
	input.tool_name == "Bash"
	some seg in sh.segments(_command)
	_gh_pr_merge(seg)
	not "--admin" in sh.words(seg)
	not "--auto" in sh.words(seg)
	decision := {
		"rule_id": "DF12-MERGE-006",
		"reason": "Merging a pull request is irreversible. Prefer `gh pr merge <n> --auto` so the merge queue and required checks decide.",
		"question": "Allow this immediate pull-request merge?",
		"severity": "MEDIUM",
	}
}

# --- Helpers ---------------------------------------------------------------

_talks_to_github if {
	some seg in sh.segments(_command)
	_api_call(seg)
}

_api_call(seg) if {
	sh.runs(seg, "gh")
	ws := sh.args_after(seg, "gh")
	ws[0] == "api"
}

_api_call(seg) if {
	sh.runs(seg, "curl|wget|http|xh")
	contains(seg, "api.github.com")
}

_explicit_get(seg) if regex.match(`(?:^|\s)(?:-X|--method)(?:=|\s+)GET(?:\s|$)`, seg)

_gh_pr_merge(seg) if {
	sh.runs(seg, "gh")
	ws := sh.args_after(seg, "gh")
	_global_opts_then(ws, "pr", "merge")
}

# `gh pr merge` and `gh -R owner/repo pr merge`.
_global_opts_then(ws, a, b) if {
	some i
	ws[i] == a
	ws[i + 1] == b
	every k in [x | some x in numbers.range(0, i); x < i] {
		_global_opt_word(ws, k)
	}
}

_global_opt_word(ws, k) if startswith(ws[k], "-")

_global_opt_word(ws, k) if {
	k > 0
	ws[k - 1] in {"-R", "--repo"}
}
