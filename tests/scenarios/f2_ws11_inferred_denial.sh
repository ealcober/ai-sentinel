# SPDX-License-Identifier: Apache-2.0
#
# F2.WS.11 half B, in a guest: a denial nobody was notified about is recorded.
# docs/19 points 1-4. Run as root by `cargo xtask vm run <image> --with-dist`,
# never on a host (I-12):
#
#   cargo xtask vm run ubuntu-24.04 --with-dist -- "$(cat tests/scenarios/f2_ws11_inferred_denial.sh)"
#
# The script decides and prints its own verdict, so the reader does not have to:
# a check that leaves the comparison to a person is the one that prints PASS
# while measuring nothing (the lesson of the offset probe in xtask/src/vm.rs).
#
# Predicted before the first run (docs/19 point 4), on 6.8:
#   the sensor attaches; `touch` outside the scope fails with EACCES; the WAL
#   holds exactly one inferred denial for it, errno 13; none for the write
#   inside the scope; none for the open of a missing file (ENOENT is not a
#   denial). On 5.4 the sensor is refused (no ring buffer) and this prints SKIP
#   with the kernel's words.

B=${AISME_ROOT:-/usr/lib/aisme}
W=/var/lib/aisme-ws11
echo "--- F2.WS.11 half B: an inferred denial is recorded"

# The exit record's `ret` offset, read from the kernel that runs the program.
FMT=/sys/kernel/tracing/events/syscalls/sys_exit_openat/format
[ -r "$FMT" ] || mount -t tracefs none /sys/kernel/tracing 2>/dev/null
[ -r "$FMT" ] || { mount -t debugfs none /sys/kernel/debug 2>/dev/null; FMT=/sys/kernel/debug/tracing/events/syscalls/sys_exit_openat/format; }
if [ -r "$FMT" ]; then
  awk -F'[:;]' -v n=0 '
      /field:/ { decl=$2; off=$4; sub(/.*[ *]/, "", decl);
                 if (decl!="ret") next; n++; gsub(/[^0-9]/, "", off);
                 print "  exit_offset ret = " off (off+0==16 ? "  MATCHES" : "  DIFFERS from 16") }
      END { if (n==0) print "  exit_offset: NONE FOUND - the format file parsed to nothing" }
  ' "$FMT"
else
  echo "  exit_offset: format file unreadable (no tracefs and no debugfs)"
fi

rm -rf "$W" /tmp/ws11-outside
mkdir -p "$W/wal" "$W/ws"
"$B/aisme-agentd" --run "$W/wal" --serve-ipc "$W/a.sock" --sensor > "$W/agentd.log" 2>&1 &
D=$!
for i in $(seq 1 100); do [ -S "$W/a.sock" ] && break; kill -0 $D 2>/dev/null || break; sleep 0.1; done
if ! kill -0 $D 2>/dev/null; then
  echo "  ws11: SKIP - the daemon did not start with --sensor; its words:"
  sed 's/^/    /' "$W/agentd.log" | tail -5
  exit 0
fi
grep -m1 '^sensor:' "$W/agentd.log" | sed 's/^/  /'

AISME_AGENTD_SOCKET="$W/a.sock" "$B/aisme" run --scope "$W/ws" -- \
  sh -c "touch /tmp/ws11-outside; touch $W/ws/inside; cat /nonexistent-ws11 2>/dev/null; true" \
  > "$W/run.log" 2>&1
sed 's/^/  run: /' "$W/run.log"

# The hot loop drains every millisecond; a second is a thousand ticks of slack.
sleep 1
kill -TERM $D; wait $D
"$B/aisme-forensicd" --tail "$W/wal" --once > "$W/wal.txt" 2>&1

SEEN=$(grep -c 'path="/tmp/ws11-outside"' "$W/wal.txt")
OUT=$(grep -c 'path="/tmp/ws11-outside" errno=13 outcome=Denied inferred' "$W/wal.txt")
IN=$(grep "path=\"$W/ws/inside\"" "$W/wal.txt" | grep -c inferred)
MISSING=$(grep 'nonexistent-ws11' "$W/wal.txt" | grep -c inferred)
SESSION=$(grep -c 'kind=FileOpen' "$W/wal.txt")
echo "  session FileOpen records: $SESSION"
echo "  records naming the outside path: $SEEN; inferred denials for it: $OUT"
echo "  inferred denials inside the scope: $IN; for the missing file: $MISSING"
if [ "$SESSION" -eq 0 ]; then
  echo "  ws11: FAIL - no session event at all: the cgroup id is not the inode, or the watch did not precede the command"
  # What tells those apart from a sensor that never fed the WAL at all.
  echo "  WAL lines of any kind: $(wc -l < "$W/wal.txt"); agentd.log, last lines:"
  tail -5 "$W/agentd.log" | sed 's/^/    /'
elif [ "$OUT" -eq 1 ] && [ "$IN" -eq 0 ] && [ "$MISSING" -eq 0 ]; then
  echo "  ws11: PASS"
else
  echo "  ws11: FAIL - the WAL, verbatim:"
  sed 's/^/    /' "$W/wal.txt" | grep -E 'ws11|inside|outcome' | head -20
fi
