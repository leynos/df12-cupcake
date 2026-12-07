#!/usr/bin/env bash
# Cupcake signal: PIDs no agent may signal, as {"pids": [...]}.
#
# PID 1, the systemd user manager, and every process named `systemd`. An
# orphaned process is reparented to the user manager (a subreaper), so an
# agent that walks up `ps` from a leftover build process finds the manager
# as its "stale parent". On 6 December 2026 an agent signalled it, and the
# whole user session stopped.
#
# Cheap when irrelevant: if the Bash command does not mention `kill`, emit
# an empty list without looking at the process table.
set -u
event=$(cat)
case "$event" in
  *kill*) ;;
  *) printf '{"pids":[]}\n'; exit 0 ;;
esac
{
  echo 1
  systemctl --user show -p MainPID --value 2>/dev/null
  pgrep -x systemd 2>/dev/null
} | awk '/^[0-9]+$/ && $1 > 0 && !seen[$1]++ { ids = ids sep $1; sep = "," }
         END { printf "{\"pids\":[%s]}\n", ids }'
