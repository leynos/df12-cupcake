# METADATA
# scope: package
# title: df12 shell-command helpers
# description: >-
#   Best-effort lexical helpers shared by the df12 policies. They split a
#   Bash command line into simple-command segments and decide whether a
#   named program sits in command position. This is not a shell parser: see
#   docs/policy-design.md for what it can and cannot see.
package cupcake.system.df12_shell

import rego.v1

# ---------------------------------------------------------------------------
# Quoting
# ---------------------------------------------------------------------------

# A single-quoted string, or a double-quoted string with backslash escapes.
quoted_re := `'[^']*'|"(?:[^"\\]|\\.)*"`

# Strip the outer quote characters from a quoted token and neutralize any
# control operators inside it, so that `git commit -m "a; b"` stays one
# segment.
_unquote(q) := regex.replace(substring(q, 1, count(q) - 2), `[;&|\n()]`, " ")

# The command with every quoted string replaced by its neutralized contents.
# Quote characters disappear, so `--target-dir "/tmp/x"` becomes
# `--target-dir /tmp/x` and is visible to the path checks.
flatten(cmd) := concat("", parts) if {
	plain := regex.split(quoted_re, cmd)
	quoted := regex.find_n(quoted_re, cmd, -1)
	parts := [p |
		some i in numbers.range(0, count(plain) - 1)
		p := concat("", [plain[i], _quoted_at(quoted, i)])
	]
}

_quoted_at(quoted, i) := _unquote(quoted[i]) if i < count(quoted)

_quoted_at(quoted, i) := "" if i >= count(quoted)

# Payloads handed to a nested shell, for example `bash -c '...'`,
# `sh -lc "..."` or `eval "..."`. Each payload is returned without its outer
# quotes and is segmented on its own, one level deep.
shell_payloads(cmd) := {payload |
	some m in regex.find_all_string_submatch_n(
		`(?:^|[\s;&|(])(?:bash|sh|zsh|dash|ksh|eval)(?:\s+-[A-Za-z]+)*\s+('[^']*'|"(?:[^"\\]|\\.)*")`,
		cmd,
		-1,
	)
	q := m[1]
	payload := substring(q, 1, count(q) - 2)
}

# ---------------------------------------------------------------------------
# Segmentation
# ---------------------------------------------------------------------------

# Replace fd duplications and combined redirections (`2>&1`, `&>`, `>&2`)
# so that their `&` is not mistaken for a background operator.
_strip_fd_dups(s) := regex.replace(s, `[0-9]*>&[0-9-]*|&>>?`, " > ")

# Split a flattened command on control operators, subshell parentheses,
# command substitution and newlines. Order is preserved.
_split(s) := [trim_space(seg) |
	some seg in regex.split(`\|\||&&|[;|&\n()]|\$\(|\x60`, _strip_fd_dups(s))
]

# Ordered segment lists: one for the top-level command and one for each
# nested shell payload.
segment_lists(cmd) := array.concat(
	[_split(flatten(cmd))],
	[_split(flatten(p)) | some p in shell_payloads(cmd)],
)

# Every non-empty segment from every list, as a set.
segments(cmd) := {seg |
	some l in segment_lists(cmd)
	some seg in l
	seg != ""
}

# ---------------------------------------------------------------------------
# Command position
# ---------------------------------------------------------------------------

# Tokens that may precede the real program name: environment assignments,
# and wrappers such as `sudo`, `env`, `nohup`, `timeout 30`, `nice -n 5`,
# `xargs -r -I {}` and `bash -c`, together with their options and numeric
# or `{}` arguments.
_wrappers := "sudo|doas|env|command|builtin|exec|nohup|time|nice|ionice|setsid|stdbuf|timeout|xargs|busybox|bash|sh|zsh|dash|ksh|eval|watch|parallel"

_wrapper_arg := `(?:\s+(?:-u\s+\S+|-\S+|[0-9][0-9.]*[smhd]?|\{\}))*`

prefix_re := concat("", [
	`^(?:(?:[A-Za-z_][A-Za-z0-9_]*=\S*|(?:\S*/)?(?:`,
	_wrappers,
	`)`,
	_wrapper_arg,
	`)\s+)*`,
])

# Regex matching a segment whose program is one of `names` (a regex
# alternation). A leading backslash (`\pkill`) and an absolute or relative
# path (`/usr/bin/pkill`) are tolerated.
program_re(names) := concat("", [prefix_re, `\\?(?:\S*/)?(?:`, names, `)(?:\s|$)`])

# True when `seg` runs one of `names` in command position.
runs(seg, names) if regex.match(program_re(names), seg)

# Tokens after the program name in a segment that `runs(seg, names)`.
args_after(seg, names) := [t |
	rest := regex.replace(seg, program_re(names), "")
	some t in split(rest, " ")
	t != ""
]

# True when `seg` reaches the program only through `xargs`, so its operands
# come from standard input and cannot be inspected.
via_xargs(seg, names) if {
	regex.match(
		concat("", [`(?:^|\s|/)xargs`, _wrapper_arg, `\s+(?:\S*/)?(?:`, names, `)(?:\s|$)`]),
		seg,
	)
}

# Whitespace-separated words of a segment.
words(seg) := [w | some w in split(seg, " "); w != ""]
