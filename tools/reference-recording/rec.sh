#!/usr/bin/env bash
# The F0.ASSET.02 reference recording, docs/20 point 9: ADR-11's mechanism (--scope /, the smoke
# run), and the one further recording ADR-14 permits on three conditions (docs/22 point 31).
# ADR-14 is spent (2026-12-22): `start` refuses the sensor once the fixture is sealed; SENSOR=0 dry
# runs remain.
# Run as the USER, one phase at a time:
#
#   bash rec.sh pin            build at HEAD and copy the binaries aside, hashed
#   bash rec.sh smoke          the scope set, with NO sensor (loads no BPF)
#   bash rec.sh start          install the hook, start the daemon (sudo once)
#   bash rec.sh session        the recorded session itself: aisme run --scope / -- claude
#   ...work, then exit claude...
#   bash rec.sh stop           stop the daemon, remove the hook, show what was recorded
#   bash rec.sh seal [model]   cargo xtask seal-trace into tests/fixtures/reference-trace/
#
# Predicted before recording (docs/20 point 9): the session registers as observed;
# attributed is the majority of actions; ambiguous is nonzero only with parallel tool
# calls; unattributed includes the `aisme declare` processes' own loader opens; under
# --scope / no denial Landlock decides, only DAC's own (trace_marker, ~2; docs/21). 0 attributed means daemon and session
# never met, not that the join is wrong — seal-trace refuses that case.
set -u
# The repository this script lives in, whatever the clone is called or wherever it sits.
REPO="$(git -C "$(dirname "$(readlink -f "$0")")" rev-parse --show-toplevel)" || { echo "not inside the repository" >&2; exit 2; }
# REC, BIN, SETTINGS, SENSOR and SESSION_CMD are overridable for a dry run: SENSOR=0 starts the daemon
# as the user with no sensor and no sudo; SESSION_CMD replaces the interactive claude.
REC="${REC:-$HOME/.local/share/aisme-rec}"
BIN="${BIN:-$REC/bin}"
SENSOR="${SENSOR:-1}"
SETTINGS="${SETTINGS:-$HOME/.claude/settings.json}"
# ADR-11 Decision 2: Landlock loaded, admitting every write the owner's permissions admit.
SCOPES=(--scope /)
OLD_SCOPES=(--scope "$REPO" --scope "$HOME/.claude" --scope "$HOME/.claude.json" --scope /tmp)
CAPS="+bpf,+perfmon,+dac_read_search"
die () { echo "rec: $*" >&2; exit 1; }

case "${1:-}" in
pin)
  cd "$REPO" || die "no repo"
  git diff --quiet HEAD -- crates xtask Cargo.lock || die "tracked source differs from HEAD: commit first, so repository_commit tells the truth"
  [ "$(git rev-list --left-right --count origin/main...HEAD)" = "0	0" ] || die "HEAD is not on origin: push first"
  cargo xtask build-ebpf >/dev/null || die "build-ebpf failed"
  cargo build -q -p aisme-agentd -p aisme-cli -p aisme-forensicd || die "build failed"
  strings target/debug/aisme-agentd | grep -q AISME_SESSIONS || die "the daemon has no BPF object embedded"
  rm -rf "$BIN"; mkdir -p "$BIN"
  cp target/debug/aisme target/debug/aisme-agentd target/debug/aisme-forensicd "$BIN/"
  git rev-parse HEAD > "$REC/commit"
  (cd "$BIN" && sha256sum aisme aisme-agentd aisme-forensicd) | tee "$REC/hashes"
  echo "pinned at $(cat "$REC/commit")"
  ;;
smoke)
  [ -x "$BIN/aisme" ] || die "run pin first"
  # No daemon: AISME_AGENTD_SOCKET is removed rather than pointed at nothing, because
  # a named socket makes registration mandatory (docs/22 point 5).
  # ADR-11 Decision 3: three writes that failed in the discarded attempt. Under / all three
  # must pass; under the discarded set the last two may not, or the check cannot fail and proves
  # nothing. A pseudo-terminal is admitted by every scope (docs/21 point 5), so it is no control.
  W='python3 -c "import pty; pty.openpty(); print(\"PTY_OK\")" 2>/dev/null;
     echo aisme > /proc/self/comm 2>/dev/null && echo COMM_OK;
     t=$HOME/.aisme-smoke.$$; echo x > $t 2>/dev/null && mv $t $HOME/.aisme-smoke && rm $HOME/.aisme-smoke && echo HOME_RENAME_OK'
  echo "--- under ${SCOPES[*]} (expect PTY_OK COMM_OK HOME_RENAME_OK)"
  A=$(env -u AISME_AGENTD_SOCKET "$BIN/aisme" run "${SCOPES[@]}" -- sh -c "$W" 2>/dev/null); echo "$A"
  echo "--- control, the discarded set (expect PTY_OK alone)"
  B=$(env -u AISME_AGENTD_SOCKET "$BIN/aisme" run "${OLD_SCOPES[@]}" -- sh -c "$W" 2>/dev/null); echo "${B:-<nothing>}"
  rm -f "$HOME"/.aisme-smoke*
  # Count the markers, not the output: aisme run prints its banner on stdout (run.rs:489, :520).
  if [ "$(echo "$A" | grep -c _OK)" = 3 ] && [ "$(echo "$B" | grep -cE '(COMM|RENAME)_OK')" = 0 ]; then echo "SMOKE PASS"; else echo "SMOKE FAIL: the re-record waits (ADR-11)"; SMOKE_FAILED=1; fi
  echo "--- claude, one short prompt under ${SCOPES[*]}"
  env -u AISME_AGENTD_SOCKET "$BIN/aisme" run "${SCOPES[@]}" -- \
    sh -c "cd \"$REPO\" && claude -p 'Reply with the single word OK' && echo CLAUDE_OK" 2>&1 | tail -2
  [ -z "${SMOKE_FAILED:-}" ] || exit 1
  ;;
start)
  [ -x "$BIN/aisme" ] || die "run pin first"
  # The exception to I-12 is spent once its recording is sealed (docs/22 point 41). An
  # unreadable count is not a zero: it refuses too.
  if [ "$SENSOR" = 1 ]; then
    SEALED=$(sed -n 's/^entry_count = \([0-9]*\).*/\1/p' "$REPO/tests/fixtures/reference-trace/manifest.toml")
    [ -n "$SEALED" ] || die "cannot read the fixture's entry_count; not loading the sensor"
    [ "$SEALED" -eq 0 ] || die "the reference trace is sealed and ADR-14 is spent: a further host sensor load needs a new ADR (I-12). SENSOR=0 runs without the sensor."
  fi
  # Before the wal check, whose advice is to move the WAL: under a live daemon that is the
  # recording being written (docs/22 point 37).
  if [ -f "$REC/daemon-up" ]; then
    LIVE=$(pgrep -f "$REC/a.sock" | head -1)
    [ -n "$LIVE" ] && die "a daemon is already recording into $REC/wal (pid $LIVE): run bash $0 session, or bash $0 stop"
    die "$REC/daemon-up is left by a daemon that is gone, and the hook may still be installed: run bash $0 stop"
  fi
  # An earlier attempt is moved aside, never overwritten: attempts 1-4 are kept as
  # discarded-N on this machine (docs/22 points 11 and 32).
  if [ -d "$REC/wal" ] && [ -n "$(ls -A "$REC/wal" 2>/dev/null)" ]; then
    N=1; while [ -e "$REC/discarded-$N" ]; do N=$((N + 1)); done
    die "$REC/wal already holds a recording. Move it aside first:
  mkdir \"$REC/discarded-$N\" && mv \"$REC\"/{wal,wal.txt,agentd.log,started,stopped,settings.before.json} \"$REC/discarded-$N/\" 2>/dev/null; rm -f \"$REC/a.sock\""
  fi
  [ -f "$SETTINGS" ] || die "$SETTINGS not found"
  jq -e '.hooks' "$SETTINGS" >/dev/null && die "$SETTINGS already has hooks; merge by hand rather than overwrite"
  cp "$SETTINGS" "$REC/settings.before.json"
  jq --arg cmd "$BIN/aisme declare" \
     '.hooks = ((input.hooks) | walk(if type == "object" and .command == "aisme declare" then .command = $cmd else . end))' \
     "$SETTINGS" "$REPO/deploy/hooks/aisme-hooks.json" > "$REC/settings.new.json" || die "jq failed"
  mv "$REC/settings.new.json" "$SETTINGS"
  echo "hook installed in $SETTINGS (backup: $REC/settings.before.json)"
  mkdir -p "$REC/wal"
  # A socket file left by an earlier daemon has no listener; readiness is the daemon's own
  # "ipc: serving" line, never the file's existence (the session of 08:19 ran unregistered).
  rm -f "$REC/a.sock" "$REC/agentd.log"
  if [ "$SENSOR" = 1 ]; then
    sudo -v || die "sudo refused"
    nohup sudo setpriv --reuid="$(id -u)" --regid="$(id -g)" --init-groups \
        --inh-caps="$CAPS" --ambient-caps="$CAPS" -- \
        "$BIN/aisme-agentd" --run "$REC/wal" --serve-ipc "$REC/a.sock" --sensor > "$REC/agentd.log" 2>&1 &
  else
    nohup "$BIN/aisme-agentd" --run "$REC/wal" --serve-ipc "$REC/a.sock" > "$REC/agentd.log" 2>&1 &
  fi
  for _ in $(seq 1 300); do grep -q '^ipc: serving' "$REC/agentd.log" 2>/dev/null && break; sleep 0.1; done
  grep -q '^ipc: serving' "$REC/agentd.log" || { tail -5 "$REC/agentd.log"; die "daemon is not serving"; }
  touch "$REC/daemon-up"
  grep -m2 -E '^(sensor|ipc)' "$REC/agentd.log"
  echo
  echo "Now: bash $0 session   (in this terminal or another; exit claude when done, then: bash $0 stop)"
  ;;
session)
  # wallclock_seconds is the session's, not the daemon's (docs/21 point 7).
  [ -f "$REC/daemon-up" ] || die "run start first"
  grep -q '^ipc: serving' "$REC/agentd.log" && pgrep -f "$REC/a.sock" >/dev/null || die "the daemon is not serving: run start again"
  [ -f "$REC/started" ] && die "a session was already recorded; ADR-14 permits one"
  cd "$REPO" || die "no repo"
  date +%s > "$REC/started"
  if [ -n "${SESSION_CMD:-}" ]; then
    AISME_AGENTD_SOCKET="$REC/a.sock" "$BIN/aisme" run "${SCOPES[@]}" -- sh -c "$SESSION_CMD" 2>&1 | tee "$REC/session.out"
  else
    AISME_AGENTD_SOCKET="$REC/a.sock" "$BIN/aisme" run "${SCOPES[@]}" -- claude
  fi
  date +%s > "$REC/stopped"
  echo "session over. Now: bash $0 stop"
  ;;
stop)
  [ -f "$REC/daemon-up" ] || die "nothing was started"
  pkill -TERM -f "$REC/a.sock" && for _ in $(seq 1 50); do pgrep -f "$REC/a.sock" >/dev/null || break; sleep 0.1; done
  rm -f "$REC/daemon-up"
  if [ -f "$REC/settings.before.json" ]; then
    jq --arg cmd "$BIN/aisme declare" \
       'del(.hooks) as $rest | $rest' "$SETTINGS" > "$REC/settings.restored.json" && mv "$REC/settings.restored.json" "$SETTINGS"
    echo "hook removed from $SETTINGS"
  fi
  # The daemon's own summary lines, by name: a fixed `tail` loses the `drained`
  # line whenever the summary grows (docs/22 point 25).
  grep -E '^(run: (stopped|final drain|[0-9]+ event|longest|resolver)|sensor: )' "$REC/agentd.log"
  # Events the kernel could not deliver never reach the WAL, so nothing below
  # can count them: only the daemon's line can (docs/22 point 25).
  DROPPED=$(sed -n 's/^sensor: \([0-9]*\) event(s) dropped in the kernel.*/\1/p' "$REC/agentd.log")
  if [ -n "$DROPPED" ] && [ "$DROPPED" -gt 0 ]; then
    echo "rec: $DROPPED event(s) were dropped in the kernel; this recording is incomplete"
  fi
  # A copy without the tail cursor: --tail --once advances it (docs/21 point 7).
  rm -rf "$REC/wal.peek"; cp -r "$REC/wal" "$REC/wal.peek"; rm -f "$REC/wal.peek/.forensicd-cursor"
  "$BIN/aisme-forensicd" --tail "$REC/wal.peek" --once > "$REC/wal.txt" 2>&1
  rm -rf "$REC/wal.peek"
  echo "WAL: $(wc -l < "$REC/wal.txt") lines (the daemon's 'drained' above must match); by kind:"
  grep -oE 'kind=[A-Za-z:0-9x]+' "$REC/wal.txt" | sort | uniq -c
  echo "inferred denials: $(grep -cE 'outcome=Denied inferred( truncated)?$' "$REC/wal.txt")"
  grep -E 'outcome=Denied inferred( truncated)?$' "$REC/wal.txt" | sed -E 's/.* path=(".*") errno=.*/\1/' | sort | uniq -c | sort -rn | head -15
  echo "session: $(( $(cat "$REC/stopped" 2>/dev/null || echo 0) - $(cat "$REC/started" 2>/dev/null || echo 0) ))s"
  echo "left running: $(pgrep -af aisme-agentd || echo nothing)"
  ;;
seal)
  [ -f "$REC/stopped" ] || die "stop first"
  # A recording the kernel dropped events from is not the complete reference,
  # and it cannot be repeated (ADR-11): refuse, and leave the decision to the
  # person, with the number (docs/22 point 25). With no sensor there is nothing
  # to drop. `cargo xtask seal-trace` stays available by hand.
  if grep -q '^sensor: attached' "$REC/agentd.log"; then
    DROPPED=$(sed -n 's/^sensor: \([0-9]*\) event(s) dropped in the kernel.*/\1/p' "$REC/agentd.log")
    [ -n "$DROPPED" ] || die "the daemon's log has no drop count; the recording's completeness is unknown"
    [ "$DROPPED" -eq 0 ] || die "$DROPPED event(s) were dropped in the kernel; not sealing an incomplete recording"
  else
    echo "rec: no sensor ran, so there is no drop count to check"
  fi
  MODEL="${2:-$(jq -r '.model // empty' "$REC/settings.before.json")}"
  [ -n "$MODEL" ] || die "give the model: bash $0 seal <model>"
  AGENT="Claude Code $(claude --version | awk '{print $1}')"
  WALL=$(( $(cat "$REC/stopped") - $(cat "$REC/started") ))
  cd "$REPO" && cargo xtask seal-trace "$REC/wal" --agent "$AGENT" --model "$MODEL" \
      --wallclock "$WALL" --commit "$(cat "$REC/commit")"
  ;;
*) sed -n "2,15p" "$0"; exit 2 ;;
esac
