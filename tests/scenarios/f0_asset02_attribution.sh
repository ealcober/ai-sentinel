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
# a few dozen opens; `attributed` >= 1, because the tool's opens fall inside the
# declared call; the parent fill leaves few events without a parent. A result of
# `attributed 0` means point 1 or 2 does not hold in a guest.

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
AISME_AGENTD_SOCKET="$W/a.sock" "$B/aisme" run --scope / -- sh -c "
  echo '$PRE' | \"$B/aisme\" declare
  sh -c 'cat /etc/hostname > /dev/null; true'
  echo '$POST' | \"$B/aisme\" declare
" > "$W/run.log" 2>&1
sed 's/^/  run: /' "$W/run.log"

# The hot loop drains every millisecond; a second is a thousand ticks of slack.
sleep 1
kill -TERM $D; wait $D
grep -E '^sensor: .* given their parent' "$W/agentd.log" | sed 's/^/  /'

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
echo "  tool calls: $CALLS · attributed: $ATTRIBUTED · ambiguous: $AMBIGUOUS · unattributed: $UNATTRIBUTED"
if [ "$CALLS" -lt 1 ]; then
  echo "  attribution: FAIL - no declaration reached the WAL; the hook did not run or the socket refused it"
elif [ "$ATTRIBUTED" -ge 1 ]; then
  echo "  attribution: PASS"
else
  echo "  attribution: FAIL - declarations and sensed actions did not meet; WAL head:"
  "$B/aisme-forensicd" --tail "$W/wal" --once 2>&1 | head -8 | sed 's/^/    /'
fi
