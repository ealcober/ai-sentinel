#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# docs/24 measurement M8: every route to a path under `aisme run --trap-openat`,
# one session per route, each compared with the answer the subset promises. Runs
# on the host as an ordinary user: trap mode is Landlock and seccomp in user
# space and loads no BPF, as GATE F2's enforcement lines do.
#
#   cargo build --release -p aisme-cli -p aisme-agentd
#   bash tools/sensor-study-batch/m8_trap_host.sh [<directory with the binaries>]
#
# A session that does not finish within its timeout is DID NOT END: a held
# supervisor is a result, and never a missing line.
#
# Exit codes: 0 every route answers as expected; 1 at least one does not; 2 a
# binary or gcc is missing, the daemon did not start, or not in the repository.
set -u
ROOT=$(git rev-parse --show-toplevel 2>/dev/null) || { echo "m8: not inside the repository" >&2; exit 2; }
B=${1:-$ROOT/target/release}
for f in aisme aisme-agentd; do [ -x "$B/$f" ] || { echo "m8: $B/$f is not built" >&2; exit 2; }; done
W=$(mktemp -d); D=
trap '[ -n "$D" ] && kill "$D" 2>/dev/null; rm -rf "$W"' EXIT
gcc -O1 -static -Wall -Wextra -Werror -o "$W/probe" "$ROOT/tools/sensor-study-batch/trap_probe.c" || exit 2

S="$W/scope"; mkdir -p "$W/wal" "$S/dir"
echo x > "$S/esc-uring"; echo x > "$S/file"; ln -s "$S/file" "$S/link"; mkfifo "$S/fifo"
mkdir "$S/named-dir"; for f in link rename exchange exchange.n; do echo x > "$S/esc-$f"; done
"$B/aisme-agentd" --run "$W/wal" --serve-ipc "$W/a.sock" > "$W/agentd.log" 2>&1 & D=$!
for _ in $(seq 50); do grep -q '^ipc: serving' "$W/agentd.log" && break; sleep 0.1; done
grep -q '^ipc: serving' "$W/agentd.log" || { tail -3 "$W/agentd.log" >&2; exit 2; }

BAD=0
# route <mode> <path> <expected res; "fd" is any descriptor> <expected asked>
route() {
  AISME_AGENTD_SOCKET="$W/a.sock" timeout 10 "$B/aisme" run --scope "$S" --trap-openat \
    --escalate "$S/esc-" -- "$W/probe" "$1" "$2" > "$W/out" 2> "$W/err"
  RES=$(sed -n 's/^probe: .* res=//p' "$W/out")
  ASKED=$(sed -n 's/.* ended: .* \([0-9]*\) asked$/\1/p' "$W/err")
  SEEN=$RES; [ "$3" = fd ] && [ "${RES:--1}" -ge 0 ] && SEEN=fd
  if [ -z "$ASKED" ]; then V="DID NOT END"; elif [ "$SEEN" = "$3" ] && [ "$ASKED" = "$4" ]; then V=ok; else V=WRONG; fi
  [ "$V" = ok ] || BAD=1
  printf '  %-9s res=%-4s asked=%-2s expected res=%s asked=%s  %s\n' "$1" "${RES:-none}" "${ASKED:-?}" "$3" "$4" "$V"
}
echo "--- docs/24 M8: the routes to a path under trap mode (kernel $(uname -r | cut -d. -f1,2))"
route creat    "$S/esc-creat"     -13 0   # point 47: O_CREAT, refused by name
route uring    "$S/esc-uring"     -1  0   # point 31: EPERM in the filter
route nofollow "$S/link"          -40 0   # point 49: ELOOP
route dir      "$S/dir"           fd  0   # point 45: reproduced
route dir      "$S/file"          -20 0   # point 45: ENOTDIR
route fifo     "$S/fifo"          -13 0   # point 48: refused, not held
route self     /proc/self/status  1   0   # point 53: the caller's own
route link     "$S/esc-link"      -1  0   # docs/26 point 1: EPERM in the filter
route rename   "$S/esc-rename"    -1  0   # docs/26 point 1
route rename   "$S/named-dir"     -1  0   # docs/26 point 1: a directory too
route exchange "$S/esc-exchange"  -1  0   # docs/26 point 1
route type     unused             -1  0   # docs/28 point 2: EPERM in the filter
route paste    unused             -1  0   # docs/28 point 2
if [ -e "$S/esc-creat" ]; then echo "  creat made its file"; BAD=1; fi
[ $BAD -eq 0 ] && echo "  M8: PASS" || echo "  M8: FAIL"
exit $BAD
