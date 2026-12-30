#!/usr/bin/env bash
# What rec.sh's `start` refuses, checked without recording anything (docs/22 points 37 and 41), and that
# the other script that loads the sensor on a host refuses too (docs/20 point 13).
#
#   bash tools/reference-recording/selftest.sh
#
# No privilege and no BPF (I-12): rec.sh runs against a scratch REC, SETTINGS and HOME, and a fake
# `sudo`, first in PATH, says it was reached and fails. HOME is scratch as well as SETTINGS, so a
# rec.sh that ignored SETTINGS would still not touch the real ~/.claude/settings.json.
# Exit codes: 0 every check passed, 1 one failed or the build did.
set -u
HERE="$(dirname "$(readlink -f "$0")")"
REPO="$(git -C "$HERE" rev-parse --show-toplevel)" || exit 1
cd "$REPO" || exit 1
cargo build -q -p aisme-agentd -p aisme-cli -p aisme-forensicd || exit 1

T=$(mktemp -d)
# Only a daemon whose command line holds this scratch directory is ever stopped.
trap 'pkill -TERM -f "$T/rec/a.sock"; rm -rf "$T"' EXIT
mkdir -p "$T/rec" "$T/home/.claude" "$T/bin"
printf '#!/bin/sh\necho SUDO REACHED\nexit 99\n' > "$T/bin/sudo"
chmod +x "$T/bin/sudo"
export HOME="$T/home" REC="$T/rec" SETTINGS="$T/home/.claude/settings.json" PATH="$T/bin:$PATH"
export BIN="${CARGO_TARGET_DIR:-$REPO/target}/debug"
echo '{}' > "$SETTINGS"

FAILED=0
# check <name> <condition...>: every condition is a shell expression.
check () {
  local name=$1 condition; shift
  for condition in "$@"; do
    if ! eval "$condition"; then
      echo "FAIL $name: $condition"; printf '%s\n' "$OUT" | sed 's/^/     /'; FAILED=1; return
    fi
  done
  echo "ok   $name"
}
says () { printf '%s' "$OUT" | grep -qF -- "$1"; }
unhooked () { [ "$(jq -S . "$SETTINGS")" = "{}" ]; }

OUT=$(SENSOR=1 bash "$HERE/rec.sh" start 2>&1); RC=$?
check "a sealed fixture refuses the sensor before sudo" \
  '[ $RC = 1 ]' 'says ADR-14' '! says "SUDO REACHED"' unhooked

FIRST=$(SENSOR=0 bash "$HERE/rec.sh" start 2>&1); FIRST_RC=$?
OUT=$(SENSOR=0 bash "$HERE/rec.sh" start 2>&1); RC=$?
STOPPED=$(bash "$HERE/rec.sh" stop 2>&1); STOP_RC=$?
[ $FIRST_RC = 0 ] && [ $STOP_RC = 0 ] || OUT="$FIRST"$'\n'"$OUT"$'\n'"$STOPPED"
check "a second start names the live daemon, and stop restores the settings" \
  '[ $FIRST_RC = 0 ]' '[ $RC = 1 ]' 'says "already recording"' '! says "mv "' '[ $STOP_RC = 0 ]' unhooked

touch "$REC/daemon-up"
OUT=$(SENSOR=0 bash "$HERE/rec.sh" start 2>&1); RC=$?
check "a start after a crash points to stop" \
  '[ $RC = 1 ]' 'says "rec.sh stop"' '! says "mv "' unhooked

# The files of M2 are root's, so a run that gets as far as the fake sudo ends there.
OUT=$(ONLY_M3B=1 TMPDIR="$T" bash "$REPO/tools/sensor-preconditions/m-batch.sh" 2>&1); RC=$?
check "the preconditions batch refuses the sensor before sudo" \
  '[ $RC = 1 ]' 'says ADR-14' '! says "SUDO REACHED"'

[ $FAILED = 0 ] && echo "selftest: PASS" || echo "selftest: FAIL"
exit $FAILED
