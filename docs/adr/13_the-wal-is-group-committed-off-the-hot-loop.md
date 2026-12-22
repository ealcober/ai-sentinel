# ADR-13 — Group-commit the WAL off the hot loop, and keep the per-tick fsync as an option

**Status**: Accepted · **Date**: 2026-12-22
**Raised by**: the owner, on `docs/22` points 17 and 20 · **Formalizes**: `F1.RT.05`'s "`fsync`
policy configurable"

## Context

`WalSink` fsynced every non-empty batch on the hot loop's own thread, so every tick that carried an
event waited for the disk. Measured with the daemon's `run: longest tick` line:
- **17 429 µs** for a one-event tick on the owner's host (`docs/22` point 17);
- **295 616 µs** on a guest's fresh disk (`docs/22` point 4, run 4);
- against a 1 ms tick budget.

A stalled loop drains late. Before `ADR-12`, a late drain cost attribution, because short-lived
processes were gone by the time `/proc` was asked. It still delays every event behind a disk round
trip, and an 819-event ring can fill behind it.

The plan's row for the WAL, `F1.RT.05`, already asks for an "`fsync` policy configurable". The code
had one fixed policy. A reader of the WAL (`forensicd --tail`, `F2.WS.07`) reads the page cache by
offset, and replay already treats a torn tail as something to re-read, never to skip. So neither
depends on each tick being on the disk.

## Decision

Two policies, chosen by `aisme-agentd --run … --fsync tick|group`:
- **`group`, the default.** The loop writes each batch to the page cache and marks the segment
  dirty. A flusher thread syncs (`sync_data`) whatever was written since its last sync, back to
  back. Syncs therefore coalesce under load and stop when the daemon is idle.
- **`tick`.** Each non-empty batch is fsynced on the loop before the next tick, as before.

Under `group`:
- a failed sync is handed to the next `append`, so the loop stops on it exactly as it did when the
  sync was its own;
- at a roll, the finished segment is synced on the loop, as before, and the flusher moves to the
  new segment;
- on drop, the sink stops the flusher, joins it and calls `sync_all` once more.

## Consequences

**Good.** The disk leaves the loop. On the host, the same scenario measured `run: longest tick`
at **34 µs** with `group` and **15 950 µs** with `--fsync tick`. A clean stop is as durable as
before.

**Costs.**
- A crash loses at most what the flusher had not synced yet: up to about two fsync durations of
  events, where `tick` loses at most one tick. That is the trade, and `tick` stays available for an
  operator who wants the narrower window.
- One more thread, idle when the daemon is.

**Risks.** A sync failure surfaces one `append` later than before, not at the tick that caused it.
The loop still stops on it, so nothing is written past a failure without being reported.

**Reversal cost.** Low. `--fsync tick` is today's behaviour, kept in the code, and making it the
default is a one-line change.

## Follow-up actions

- [x] `cargo test -p aisme-agentd wal::`: the group commit survives a roll and a drop; `tick` has
  no flusher.
- [x] `docs/22` point 4's guest scenario: `run: longest tick 382 µs` (295 616 µs before), 2026-12-22.

## Sources

- `crates/aisme-agentd/src/wal.rs`; `docs/22_plan_atribucion_de_eventos_del_sensor.md`, points 4,
  17 and 20.
