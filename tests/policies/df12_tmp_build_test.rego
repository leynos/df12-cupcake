package cupcake.policies.df12_tmp_build_test

import rego.v1

import data.cupcake.policies.df12_tmp_build as p

bash_in(cwd, cmd) := {
	"hook_event_name": "PreToolUse",
	"session_id": "test",
	"transcript_path": "/dev/null",
	"cwd": cwd,
	"tool_name": "Bash",
	"tool_input": {"command": cmd},
}

denied(cmd) if count(p.deny) > 0 with input as bash_in("/work/project", cmd)

denied_in(cwd, cmd) if count(p.deny) > 0 with input as bash_in(cwd, cmd)

# --- Denied ----------------------------------------------------------------

test_incident_target_dir_tmp if denied("cargo test --workspace --target-dir /tmp/gate-target")

test_target_dir_equals if denied("cargo build --target-dir=/tmp/x")

test_target_dir_quoted if denied(`cargo build --target-dir "/tmp/my target"`)

test_target_dir_var_tmp if denied("cargo check --target-dir /var/tmp/t")

test_target_dir_tmpdir_var if denied("cargo build --target-dir $TMPDIR/t")

test_target_dir_tmpdir_braced if denied("cargo build --target-dir ${TMPDIR}/t")

test_target_dir_bare_tmp if denied("cargo build --target-dir /tmp")

test_env_prefix if denied("CARGO_TARGET_DIR=/tmp/t cargo nextest run")

test_env_export if denied("export CARGO_TARGET_DIR=/tmp/t; cargo build")

test_env_wrapper if denied("env CARGO_TARGET_DIR=/tmp/t cargo clippy")

test_build_target_dir_env if denied("CARGO_BUILD_TARGET_DIR=/tmp/t cargo build")

test_config_target_dir if denied("cargo --config build.target-dir=/tmp/t build")

test_manifest_path if denied("cargo test --manifest-path /tmp/scratch/Cargo.toml")

test_cd_tmp_then_cargo if denied("cd /tmp/scratch && cargo build")

test_pushd_tmp_then_make if denied("pushd /tmp/x; make all")

test_cd_tmp_bash_c if denied(`bash -c 'cd /tmp/x && cargo test'`)

test_cwd_under_tmp if denied_in("/tmp/scratch/crate", "cargo build")

test_cwd_under_tmp_make if denied_in("/tmp/x", "make")

test_make_C_tmp if denied("make -C /tmp/x test")

test_cmake_B_tmp if denied("cmake -S . -B /tmp/build")

test_cmake_build_tmp if denied("cmake --build /tmp/build")

test_meson_setup_tmp if denied("meson setup /tmp/build")

test_cd_tmp_go_build if denied("cd /tmp/x && go build ./...")

test_cd_tmp_npm_install if denied("cd /tmp/app && npm install")

test_sudo_cargo if denied("sudo -u root cargo build --target-dir /tmp/t")

# --- Allowed ---------------------------------------------------------------

test_incident_safe_form if not denied("make test 2>&1 | tee /tmp/test-x.out")

test_cargo_tee_log if not denied("cargo test --workspace 2>&1 | tee /tmp/test-proj-main.out")

test_cargo_redirect_log if not denied("cargo build > /tmp/build.log 2>&1")

test_default_target if not denied("cargo build")

test_target_dir_in_worktree if not denied("cargo build --target-dir target/alt")

test_target_dir_tmp_lookalike if not denied("cargo build --target-dir /tmpfs-cache/t")

test_cd_tmp_then_back if not denied("cd /tmp/x && ls; cd /work/project && cargo build")

test_cd_tmp_no_build if not denied("cd /tmp/x && ls -la && cat log.out")

test_cargo_fmt_manifest_tmp if not denied("cargo fmt --manifest-path /tmp/x/Cargo.toml")

test_cwd_tmp_but_cd_away if not denied_in("/tmp/x", "cd /work/project && cargo build")

test_cwd_tmp_non_build if not denied_in("/tmp/x", "tail -n 50 test.out")

test_cargo_version_in_tmp if not denied_in("/tmp/x", "cargo --version")

test_mktemp_log if not denied(`log=$(mktemp /tmp/gate-XXXX.out); make lint >"$log" 2>&1`)

test_env_tmp_without_cargo if not denied("CARGO_TARGET_DIR=/tmp/t echo hi")
