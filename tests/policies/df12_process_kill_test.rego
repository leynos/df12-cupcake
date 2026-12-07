package cupcake.policies.df12_process_kill_test

import rego.v1

import data.cupcake.policies.df12_process_kill as p

bash(cmd) := {
	"hook_event_name": "PreToolUse",
	"session_id": "test",
	"transcript_path": "/dev/null",
	"cwd": "/work/project",
	"tool_name": "Bash",
	"tool_input": {"command": cmd},
}

denied(cmd) if count(p.deny) > 0 with input as bash(cmd)

ids(cmd) := {d.rule_id | some d in decisions} if {
	decisions := p.deny with input as bash(cmd)
}

# --- Denied ----------------------------------------------------------------

test_incident_pkill_f_pattern if denied(`pkill -f 'seq 1 120'`)

test_pkill_plain if denied("pkill node")

test_killall if denied("killall -9 cargo")

test_killall5 if denied("killall5 -15")

test_backslash_pkill if denied(`\pkill -f build`)

test_absolute_path_pkill if denied("/usr/bin/pkill -f build")

test_sudo_pkill if denied("sudo pkill -f build")

test_sudo_user_pkill if denied("sudo -u root pkill sshd")

test_env_prefix_pkill if denied("FOO=1 BAR=2 pkill -f x")

test_env_wrapper_pkill if denied("env -i pkill -f x")

test_bash_c_wrapper if denied(`bash -c 'sleep 1; pkill -f "seq 1 120"'`)

test_sh_lc_wrapper if denied(`sh -lc "pkill -f watcher"`)

test_eval_wrapper if denied(`eval "pkill -f watcher"`)

test_after_and if denied("make build && pkill -f server")

test_in_subshell if denied("(sleep 5; pkill -f server) &")

test_timeout_wrapper if denied("timeout 5 pkill -f x")

test_fuser_k if denied("fuser -k 8080/tcp")

test_kill_minus_one if denied("kill -1")

test_kill_9_minus_one if denied("kill -9 -1")

test_kill_dashdash_minus_one if denied("kill -- -1")

test_kill_s_kill_minus_one if denied("kill -s KILL -1")

test_kill_zero if denied("kill 0")

test_kill_literal_pgid if denied("kill -TERM -4242")

test_kill_dashdash_literal_pgid if denied("kill -- -4242")

test_kill_wrapped_pid if denied("kill 4294967295")

test_kill_wrapped_pid_signal if denied("kill -9 4294967295")

test_kill_first_out_of_range if denied("kill 2147483648")

test_kill_pgrep_subst if denied(`kill $(pgrep -f 'seq 1 120')`)

test_kill_pidof_backticks if denied("kill -9 `pidof cargo`")

test_pgrep_xargs_kill if denied("pgrep -f 'seq 1 120' | xargs kill")

test_ps_grep_xargs_kill if denied("ps aux | grep cargo | awk '{print $2}' | xargs -r kill -9")

test_xargs_I_kill if denied("pgrep x | xargs -I {} kill {}")

test_kill_init if denied("kill 1")

test_kill_term_init if denied("kill -TERM 1")

test_kill_init_among_pids if denied("kill 4242 1")

test_systemctl_user_exit if denied("systemctl --user exit")

test_sudo_systemctl_poweroff if denied("sudo systemctl poweroff")

test_systemctl_user_start_exit_target if denied("systemctl --user start exit.target")

test_systemctl_isolate_shutdown if denied("systemctl --user isolate shutdown.target")

test_systemctl_stop_user_manager if denied("sudo systemctl stop user@1000.service")

test_systemctl_kill_user_manager if denied("systemctl kill user@1000.service")

test_loginctl_terminate_user if denied("loginctl terminate-user leynos")

test_loginctl_kill_session if denied("loginctl kill-session 3")

test_init_rule_id if "DF12-KILL-008" in ids("kill -9 1")

test_session_rule_id if "DF12-KILL-009" in ids("systemctl --user exit")

test_incident_rule_id if "DF12-KILL-001" in ids(`pkill -f 'seq 1 120'`)

test_reason_names_alternative if {
	decisions := p.deny with input as bash("pkill -f x")
	some d in decisions
	contains(d.reason, "$!")
}

# --- Allowed ---------------------------------------------------------------

test_kill_specific_pid if not denied("kill 12345")

test_kill_signal_specific_pid if not denied("kill -9 12345")

test_kill_s_term_pid if not denied("kill -s TERM 12345")

test_kill_recorded_pid if not denied(`sleep 60 & pid=$!; kill "$pid"`)

test_kill_bang if not denied("kill $!")

test_kill_job_spec if not denied("kill %1")

test_kill_own_group_variable if not denied(`kill -- -"$pgid"`)

test_kill_largest_valid_pid if not denied("kill 2147483647")

test_kill_list_signals if not denied("kill -l")

test_kill_signal_number_one if not denied("kill -n 1 12345")

test_kill_pid_ending_in_one if not denied("kill 11 21 101")

test_systemctl_restart_service if not denied("systemctl --user restart surplus-retry")

test_systemctl_status_user_manager if not denied("systemctl status user@1000.service")

test_systemctl_show if not denied("systemctl --user show -p MainPID --value")

test_loginctl_show_user if not denied("loginctl show-user 1000 -p Linger")

test_timeout if not denied("timeout 60 make test")

test_pgrep_read_only if not denied("pgrep -a -u \"$(id -u)\" vidaimock")

test_grep_mentions_pkill if not denied("grep -rn pkill docs/")

test_commit_message_mentions_pkill if not denied(`git commit -m "docs: explain why pkill -f is banned; use kill"`)

test_echo_quoted_killall if not denied(`echo "never run killall"`)

test_skill_dir_word if not denied("ls ~/.claude/skills")

test_other_tool if {
	count(p.deny) == 0 with input as {
		"hook_event_name": "PreToolUse",
		"tool_name": "Read",
		"tool_input": {"file_path": "/work/pkill.md"},
	}
}
