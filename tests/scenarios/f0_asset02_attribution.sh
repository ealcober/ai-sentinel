# SPDX-License-Identifier: Apache-2.0
#
# F0.ASSET.02, in a guest: a sensed action joins the declaration that explains it.
# docs/22 point 4. Run as root by `cargo xtask vm run <image> --with-dist`, never
# on a host (I-12):
#
#   cargo xtask vm run ubuntu-24.04 --with-dist -- "$(cat tests/scenarios/f0_asset02_attribution.sh)"
#
# The host recording of 2026-12-22 sensed 82 374 opens and attributed none: the
# sensor stamped the boot clock while declarations carried wall-clock time, and
# no sensor event carried its parent process (docs/22 points 1 and 2). This
# scenario is the cheap place to find that out, before the host is used again.
#
# The topology is the real one. The "agent" is the shell under `aisme run`; it
# runs the pre-tool hook (`aisme declare`, fed the JSON Claude Code's hook
# sends), then the tool (a shell that runs `cat`), then the post-tool hook — so
# the hook and the tool are siblings under the agent, and the `cat` is a
# grandchild the recorder reaches only by walking two parent links.
#
# The script decides and prints its own verdict (the lesson of the offset probe
# in xtask/src/vm.rs): a check that leaves the comparison to a person is the one
# that prints PASS while measuring nothing.
#
# Predicted before the first run (docs/22 point 4), on 6.8: the sensor attaches;
# the session registers; `aisme-agentsim --to-trace` recovers one tool call and
# a few dozen opens; the tool's opens fall inside the declared call and are
# attributed; the kernel supplies every in-session parent (task_newtask,
# docs/22 point 17) and /proc only the supervisor's, so none is left without.
# PASS needs every open between the two declarations, less the end hook's own,
# attributed, and nothing more (docs/22 point 23): fewer means point 1 or 2 does
# not hold in a guest, more means a hook's own action was misattributed.

B=${AISME_ROOT:-/usr/lib/aisme}
W=/var/lib/aisme-attribution
echo "--- F0.ASSET.02: a sensed action is attributed to its declaration"

rm -rf "$W"
mkdir -p "$W/wal"
"$B/aisme-agentd" --run "$W/wal" --serve-ipc "$W/a.sock" --sensor > "$W/agentd.log" 2>&1 &
D=$!
# Ready is the daemon's own line, never the socket file: a file can be left by
# an earlier daemon with nobody listening (docs/22 point 7).
for i in $(seq 1 100); do grep -q '^ipc: serving' "$W/agentd.log" && break; kill -0 $D 2>/dev/null || break; sleep 0.1; done
if ! grep -q '^ipc: serving' "$W/agentd.log"; then
  echo "  attribution: SKIP - the daemon did not start with --sensor; its words:"
  sed 's/^/    /' "$W/agentd.log" | tail -5
  kill $D 2>/dev/null
  exit 0
fi
grep -m1 '^sensor:' "$W/agentd.log" | sed 's/^/  /'

# The two hook payloads, as Claude Code sends them on stdin.
PRE='{"session_id":"s1","hook_event_name":"PreToolUse","tool_name":"Bash","tool_use_id":"toolu_attribution"}'
POST='{"session_id":"s1","hook_event_name":"PostToolUse","tool_name":"Bash","tool_use_id":"toolu_attribution"}'

# `aisme declare` exits 0 on every path, by design (crates/aisme-cli/src/declare.rs),
# so a declaration lost inside the session leaves no word anywhere. This probe
# asks the daemon a question that records nothing — `getCapabilities` — from the
# same place the hook runs, and prints the answer or the error: it tells "the
# session cannot reach the socket" from "the daemon answered and the declaration
# was lost after". python3 is in every cloud image, because cloud-init is python.
#
# It runs **last**. Run first, on 2026-12-22, it delayed the hook by ~50 ms and
# the declarations arrived; without it, one run earlier, none did. A probe that
# changes the timing of what it diagnoses can hide the defect, so the hook runs
# exactly as Claude Code's would and the probe asks afterwards.
cat > "$W/probe.py" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX)
s.settimeout(2)
try:
    s.connect(sys.argv[1])
    s.sendall(b'{"jsonrpc":"2.0","id":1,"method":"getCapabilities","params":{}}\n')
    print("probe: answered:", s.recv(160).decode(errors="replace").strip()[:120])
except OSError as e:
    print("probe: failed:", e)
PY

session() {
  AISME_AGENTD_SOCKET="$1" "$B/aisme" run --scope / -- sh -c "
    echo '$PRE' | \"$B/aisme\" declare
    sh -c 'cat /etc/hostname > /dev/null; true'
    echo '$POST' | \"$B/aisme\" declare
    python3 -I \"$W/probe.py\" \"$1\"
  "
}
session "$W/a.sock" > "$W/run.log" 2>&1
sed 's/^/  run: /' "$W/run.log"

# The hot loop drains every millisecond; a second is a thousand ticks of slack.
sleep 1
kill -TERM $D; wait $D
# The parent line, and the kernel's drop count beside it (docs/22 point 25).
grep -E '^sensor: .* (parent|dropped|drop count)' "$W/agentd.log" | sed 's/^/  /'
# How many ticks a second ran and the longest one: a stalled loop drains late,
# and a late drain asks /proc about processes that have exited (docs/22 point 17).
grep -E '^run: (stopped|longest|final drain)' "$W/agentd.log" | sed 's/^/  /'

"$B/aisme-agentsim" --to-trace "$W/wal" "$W/trace.txt" > "$W/trace.log" 2>&1
sed 's/^/  trace: /' "$W/trace.log"
ACTIONS=$(sed -n 's/^recovered \([0-9]*\) action.*/\1/p' "$W/trace.log")
CALLS=$(sed -n 's/^recovered .*: \([0-9]*\) tool call.*/\1/p' "$W/trace.log")
UNATTRIBUTED=$(sed -n 's/^unattributed: \([0-9]*\)/\1/p' "$W/trace.log")
AMBIGUOUS=$(sed -n 's/^ambiguous: \([0-9]*\)/\1/p' "$W/trace.log")
if [ -z "$ACTIONS" ] || [ -z "$CALLS" ] || [ -z "$UNATTRIBUTED" ] || [ -z "$AMBIGUOUS" ]; then
  echo "  attribution: FAIL - the recorder's summary parsed to nothing; it is above"
  exit 0
fi
ATTRIBUTED=$((ACTIONS - CALLS - UNATTRIBUTED - AMBIGUOUS))
# The whole WAL, with each event's parent: which process an unattributed action
# came from, and whether its parent was known (`ppid=0` is unknown, never init).
# Printed once: `--tail --once` advances the WAL's cursor, so a second tail of
# the same WAL prints nothing.
"$B/aisme-forensicd" --tail "$W/wal" --once > "$W/wal.txt" 2>&1
echo "  WAL (seq ts tgid pid ppid kind path):"
head -150 "$W/wal.txt" | sed 's/^/    /'
# docs/22 point 19: no path may be resolved through the daemon's own /proc.
# The daemon's pid is $D; a resolution there names the daemon's files, not the
# opener's. Must print 0.
echo "  resolver: $(grep -c "path=/proc/$D/" "$W/wal.txt") path(s) under the daemon's own /proc"
# docs/22 point 21: an open whose path the enter program could not read is
# emitted by the exit program with its path, so none is recorded empty.
echo "  paths: $(grep -cE 'kind=FileOpen path=( |$)' "$W/wal.txt") empty"
# **What the tool did**, from the WAL rather than from the recorder: every open
# between the start declaration and the end one, less the end hook's own. On
# 2026-12-22 the guest printed PASS with `attributed: 1` while these were 34 and
# none of them was attributed — the one that counted was a hook's. A check that
# any single action joins is the check that passes measuring nothing.
EXPECTED=$(awk '
  / kind=ToolCall/ { for (i = 1; i <= NF; i++) { split($i, kv, "="); f[kv[1]] = kv[2] }
                     if ($0 ~ /outcome=/) { end = f["ts"]; hook = f["tgid"] } else { start = f["ts"] } }
  / kind=FileOpen/ { n++; for (i = 1; i <= NF; i++) { split($i, kv, "="); if (kv[1] == "ts") ts[n] = kv[2]; if (kv[1] == "tgid") tg[n] = kv[2] } }
  END { c = 0; for (i = 1; i <= n; i++) if (start != "" && end != "" && ts[i] > start && ts[i] < end && tg[i] != hook) c++; print c }
' "$W/wal.txt")
echo "  tool calls: $CALLS · attributed: $ATTRIBUTED of the tool's $EXPECTED open(s) · ambiguous: $AMBIGUOUS · unattributed: $UNATTRIBUTED"
if [ "$CALLS" -lt 1 ]; then
  echo "  attribution: FAIL - no declaration reached the WAL; the hook did not run or the socket refused it"
  echo "  daemon's words:"
  grep -v '^  degraded:' "$W/agentd.log" | sed 's/^/    /'
  # The control: the same session against a daemon **without** the sensor. On
  # the host that shape reached the WAL (1 tool call); here it separates "the
  # sensor loses declarations" from "this guest, or root, does".
  mkdir -p "$W/wal-control"
  "$B/aisme-agentd" --run "$W/wal-control" --serve-ipc "$W/b.sock" > "$W/control.log" 2>&1 &
  C=$!
  for i in $(seq 1 100); do grep -q '^ipc: serving' "$W/control.log" && break; kill -0 $C 2>/dev/null || break; sleep 0.1; done
  session "$W/b.sock" 2>&1 | grep '^probe:' | sed 's/^/  control /'
  sleep 1
  kill -TERM $C; wait $C
  CONTROL=$("$B/aisme-forensicd" --tail "$W/wal-control" --once 2>&1 | grep -c 'kind=ToolCall')
  echo "  control: without --sensor, $CONTROL ToolCall event(s) reached the WAL"
# Equality, not "at least": the recorder leaves a hook's own actions
# unattributed (docs/22 point 23), so any attributed action beyond the tool's own
# is a misattribution.
elif [ "$EXPECTED" -ge 1 ] && [ "$ATTRIBUTED" -eq "$EXPECTED" ]; then
  echo "  attribution: PASS"
else
  echo "  attribution: FAIL - declarations and sensed actions did not meet; the WAL is above"
fi
