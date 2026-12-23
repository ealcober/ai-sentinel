#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Builds m6_probe.c and embeds it, base64-encoded, between the M6-PROBE markers
# of m6_compat_syscalls.sh. The guest has no compiler, and `vm run` carries one
# command string and the staged AISME binaries, nothing else: so the probe
# travels inside the script, and its sha256 is printed in the guest run, which
# ties a run log to the exact bytes.
#
#   sh tools/sensor-study-batch/build_m6_probe.sh           # build and embed
#   sh tools/sensor-study-batch/build_m6_probe.sh --check   # does the embedded probe match a fresh build?
#
# Exit codes: 0 done or matching; 1 the embedded probe differs from a fresh
# build (run without --check); 2 no compiler, or not inside the repository.
set -eu

ROOT=$(git rev-parse --show-toplevel 2>/dev/null) || { echo "build_m6_probe: not inside the repository" >&2; exit 2; }
DIR="$ROOT/tools/sensor-study-batch"
command -v gcc >/dev/null || { echo "build_m6_probe: gcc is not installed" >&2; exit 2; }
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# No libc and no loader, so the process opens nothing but what it measures.
# -fno-tree-loop-distribute-patterns: gcc otherwise turns the length loop into
# a call to strlen, which does not exist without libc. --build-id=none and -s:
# no bytes that change between identical builds.
gcc -Os -static -nostdlib -ffreestanding -fno-builtin -fno-tree-loop-distribute-patterns \
    -fno-stack-protector -fno-pie -no-pie -fno-asynchronous-unwind-tables -fcf-protection=none \
    -Wall -Wextra -Werror -Wl,--build-id=none -s -o "$TMP/m6-probe" "$DIR/m6_probe.c"
base64 -w 76 "$TMP/m6-probe" > "$TMP/probe.b64"

SCRIPT="$DIR/m6_compat_syscalls.sh"
# Everything up to and including the begin marker, the fresh block, and
# everything from the end marker on.
awk -v block="$TMP/probe.b64" '
  /^# M6-PROBE-BEGIN/ { print; while ((getline line < block) > 0) print line; skip = 1; next }
  /^# M6-PROBE-END/   { skip = 0 }
  !skip               { print }
' "$SCRIPT" > "$TMP/script.new"

if [ "${1:-}" = "--check" ]; then
  if cmp -s "$SCRIPT" "$TMP/script.new"; then
    echo "build_m6_probe: the embedded probe matches m6_probe.c ($(sha256sum "$TMP/m6-probe" | cut -c1-16))"
    exit 0
  fi
  echo "build_m6_probe: the embedded probe differs from a fresh build of m6_probe.c; run without --check" >&2
  exit 1
fi
cat "$TMP/script.new" > "$SCRIPT"
echo "build_m6_probe: embedded $(wc -c < "$TMP/m6-probe") bytes, sha256 $(sha256sum "$TMP/m6-probe" | cut -c1-16)"
