package cupcake.policies.df12_merge_bypass_test

import rego.v1

import data.cupcake.policies.df12_merge_bypass as p

bash(cmd) := {
	"hook_event_name": "PreToolUse",
	"session_id": "test",
	"transcript_path": "/dev/null",
	"cwd": "/work/project",
	"tool_name": "Bash",
	"tool_input": {"command": cmd},
}

denied(cmd) if count(p.deny) > 0 with input as bash(cmd)

asked(cmd) if count(p.ask) > 0 with input as bash(cmd)

allowed(cmd) if {
	not denied(cmd)
	not asked(cmd)
}

# --- Denied ----------------------------------------------------------------

test_incident_direct_merge if denied("gh api -X PUT repos/acme/widget/pulls/42/merge -f merge_method=squash -f merge_action=direct_merge")

test_direct_merge_field_form if denied(`gh api repos/{owner}/{repo}/pulls/7/merge --method PUT -F merge_action="direct_merge"`)

test_rest_merge_put if denied("gh api -X PUT repos/acme/widget/pulls/42/merge")

test_rest_merge_leading_slash if denied("gh api --method PUT /repos/acme/widget/pulls/42/merge -f merge_method=rebase")

test_rest_merge_implicit_post if denied("gh api repos/acme/widget/pulls/42/merge -f commit_title=x")

test_rest_merge_curl if denied(`curl -X PUT -H "Authorization: Bearer $T" https://api.github.com/repos/acme/widget/pulls/42/merge`)

test_rest_branch_merge if denied("gh api repos/acme/widget/merges -f base=main -f head=feature")

test_graphql_merge if denied(`gh api graphql -f query='mutation { mergePullRequest(input: {pullRequestId: "PR_x"}) { pullRequest { merged } } }'`)

test_graphql_merge_branch if denied(`gh api graphql -f query='mutation { mergeBranch(input: {repositoryId: "R", base: "main", head: "f"}) { clientMutationId } }'`)

test_admin_merge if denied("gh pr merge 42 --admin --squash")

test_admin_with_auto if denied("gh pr merge 42 --auto --admin")

test_admin_with_repo_flag if denied("gh -R acme/widget pr merge 42 --admin")

test_admin_after_chain if denied("gh pr checks 42 && gh pr merge 42 --admin")

# --- Ask -------------------------------------------------------------------

test_plain_merge_asks if asked("gh pr merge 42 --squash")

test_plain_merge_not_denied if not denied("gh pr merge 42 --squash")

test_repo_flag_merge_asks if asked("gh --repo acme/widget pr merge 42 --rebase")

test_ask_has_question if {
	decisions := p.ask with input as bash("gh pr merge 42")
	some d in decisions
	d.question != ""
}

# --- Allowed ---------------------------------------------------------------

test_auto_merge_allowed if allowed("gh pr merge 42 --auto --squash")

test_pr_view_allowed if allowed("gh pr view 42 --json mergeStateStatus")

test_rest_merged_check_get if allowed("gh api -X GET repos/acme/widget/pulls/42/merge")

test_pr_list_allowed if allowed("gh pr list --state merged")

test_git_merge_local_allowed if allowed("git merge --ff-only origin/main")

test_doc_mentions_direct_merge if allowed(`grep -rn direct_merge docs/`)

test_graphql_query_allowed if allowed(`gh api graphql -f query='query { repository(owner: "a", name: "b") { pullRequest(number: 1) { mergeable } } }'`)
