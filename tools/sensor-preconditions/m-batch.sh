#!/usr/bin/env bash
# docs/20 measurement batch M2 + M3, on the owner's host, under ADR-10's amendment. That ADR has
# expired: M3 refuses once the reference trace is sealed, and M2 remains.
# Run as the USER (not with sudo): it asks for sudo once and uses it for exactly
# three things — reading two tracefs format files, and starting aisme-agentd via
# setpriv, which drops back to this user's uid keeping only ambient capabilities.
#
# Predicted before running (docs/20):
#   M2  enter: filename 24, flags 32, mode 40; exit: ret 16 (the program's compiled offsets).
#   M3a with CAP_BPF+CAP_PERFMON only, the sensor may be refused reading tracefs
#       (tracefs is root-only by default); if so M3b adds CAP_DAC_READ_SEARCH.
#   M3  once the daemon runs as this uid: `aisme run -- true` registers (no
#       "unregistered" line), the WAL holds FileOpen records for the session and
#       one declaration (kind=ToolCall).
set -u
# The repository this script lives in, whatever the clone is called or wherever it sits.
REPO="$(git -C "$(dirname "$(readlink -f "$0")")" rev-parse --show-toplevel)" || { echo "not inside the repository" >&2; exit 2; }
W="${TMPDIR:-/tmp}/aisme-m-batch/m3"
OUT="${TMPDIR:-/tmp}/aisme-m-batch/m-batch.out"
mkdir -p "$(dirname "$OUT")"
B="$REPO/target/debug"
exec > >(tee "$OUT") 2>&1

# M3 loads the sensor on this host, and the exception to I-12 that allowed it is
# spent once the reference trace is sealed (docs/20 point 13). An unreadable count
# is not a zero. M2 reads two files and stays available.
SEALED=$(sed -n 's/^entry_count = \([0-9]*\).*/\1/p' "$REPO/tests/fixtures/reference-trace/manifest.toml")
if [ "$SEALED" != 0 ]; then
  echo "M3 will not run: the reference trace is sealed (or its entry_count cannot be read) and ADR-14 is spent; a further host sensor load needs a new ADR (I-12)."
  [ "${SKIP_M2:-0}" != 1 ] && [ "${ONLY_M3B:-0}" != 1 ] || exit 1
fi

sudo -v || { echo "sudo refused; nothing measured"; exit 1; }
echo "kernel: $(uname -r)"

if [ "${SKIP_M2:-0}" != 1 ]; then
echo "=== M2: openat format offsets on this kernel"
for ev in sys_enter_openat sys_exit_openat; do
  F=/sys/kernel/tracing/events/syscalls/$ev/format
  sudo cat "$F" 2>&1 | awk -v ev="$ev" -F'[:;]' '
    /field:/ { decl=$2; off=$4; sub(/.*[ *]/, "", decl); gsub(/[^0-9]/, "", off);
               if (decl=="filename"||decl=="flags"||decl=="mode"||decl=="ret") print "  " ev " " decl " = " off }
    /No such|Permission/ { print "  " ev ": " $0 }'
done
echo "  expected: filename 24, flags 32, mode 40, ret 16"
fi

run_m3 () {  # $1 = label, $2 = capability list
  local label=$1 caps=$2
  echo "=== $label: daemon as uid $(id -u) with ambient $caps"
  rm -rf "$W"; mkdir -p "$W/wal"
  sudo setpriv --reuid="$(id -u)" --regid="$(id -g)" --init-groups \
       --inh-caps="$caps" --ambient-caps="$caps" -- \
       "$B/aisme-agentd" --run "$W/wal" --serve-ipc "$W/a.sock" --sensor > "$W/agentd.log" 2>&1 &
  local D=$!   # wait on this pid only: a bare `wait` also waits for the >(tee) and never returns
  for _ in $(seq 1 100); do [ -S "$W/a.sock" ] && break; sleep 0.1; done
  if [ ! -S "$W/a.sock" ]; then
    echo "  daemon did not start; its words:"; sed 's/^/    /' "$W/agentd.log" | tail -6
    pkill -TERM -f "$W/a.sock" 2>/dev/null; wait "$D" 2>/dev/null
    return 1
  fi
  grep -m3 -E '^(sensor|ipc|degraded)' "$W/agentd.log" | sed 's/^/  /'
  echo "  daemon process: $(ps -o user=,args= -C aisme-agentd | grep -F "$W" | cut -c1-60)"
  grep -E '^Cap(Eff|Amb)' "/proc/$(pgrep -f "$W/a.sock" | tail -1)/status" | sed 's/^/  /'

  AISME_AGENTD_SOCKET="$W/a.sock" "$B/aisme" run --scope "$W" -- true 2>&1 | sed 's/^/  run: /'
  echo '{"tool_name":"Bash","hook_event_name":"PreToolUse","session_id":"m3","tool_use_id":"m3-1"}' \
    | AISME_AGENTD_SOCKET="$W/a.sock" "$B/aisme" declare 2>&1 | sed 's/^/  declare: /'
  sleep 1
  pkill -TERM -f "$W/a.sock"; wait "$D" 2>/dev/null
  "$B/aisme-forensicd" --tail "$W/wal" --once > "$W/wal.txt" 2>&1
  echo "  WAL lines: $(wc -l < "$W/wal.txt"); by kind:"
  grep -oE 'kind=[A-Za-z:0-9x]+' "$W/wal.txt" | sort | uniq -c | sed 's/^/   /'
  echo "  daemon's last lines:"; tail -3 "$W/agentd.log" | sed 's/^/    /'
  return 0
}

if [ "$SEALED" != 0 ]; then echo "=== M3: not run, see above"; exit 0; fi
if [ "${ONLY_M3B:-0}" = 1 ]; then run_m3 "M3b" "+bpf,+perfmon,+dac_read_search"; else run_m3 "M3a" "+bpf,+perfmon" || run_m3 "M3b" "+bpf,+perfmon,+dac_read_search"; fi

echo "=== left running (must be empty):"
pgrep -af aisme-agentd || echo "  nothing"
echo "full output: $OUT"
