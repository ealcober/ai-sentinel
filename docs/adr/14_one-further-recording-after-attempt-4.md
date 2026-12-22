# ADR-14 — Permit one further recording of the reference trace (attempt 5), on three measured conditions

**Status**: Accepted; **spent** 2026-12-22, attempt 5 is sealed into `tests/fixtures/reference-trace/` · **Date**: 2026-12-22
**Raised by**: the owner, on `docs/22` point 31 · **Supersedes**: ADR-11, for this recording only ·
**Narrows**: `I-12`

## Context

ADR-11, as amended, permitted one final host recording under `--scope /`, and only after the guest
scenario `tests/scenarios/f0_asset02_attribution.sh` printed `attribution: PASS`. Its amendment
also says *"If the final recording fails, the next attempt needs this ADR superseded"*. This is
that supersession.

**Attempt 4**, 2026-12-22, pinned at `eeff1be`, met ADR-11's condition (guest run 6) and still
could not be sealed (`docs/22` point 11):
- **1 375 events dropped in the kernel**, out of 48 850 recorded in 118 s. The longest tick was
  39 254 µs, with a full 512-event batch, and the 819-event ring cannot hold what arrives at the
  measured peak of 225 opens per millisecond (`docs/22` point 30).
- **0 of 48 778 opens attributed.** Claude Code runs every hook through `sh -c`, so each
  `aisme declare`'s parent is a hook shell that no tool process descends from. All 72 declarations
  share one grandparent, `claude` (`docs/22` point 28). The guest scenario had `aisme declare` run
  directly by its agent, so it passed on a topology the host does not have.

Offline, on attempt 4's own WAL, the corrected join attributes about 10 858 opens (`docs/22` point
28). A guest cannot host a real Claude Code session (`docs/10`, step 6), so the recording itself
can only be made on the host.

## Decision

**One** further recording, attempt 5, by ADR-11's mechanism: `tools/reference-recording/`, the
write scope `/`, and the smoke run before any load. It is made **only when all three conditions
hold**, each the answer to a measured failure:

1. **The guest reproduces the host.** Point 29's scenario, with Claude Code's hook topology, a
   background child, the agent's own open and a burst, prints `attribution: PASS` with
   `sensor: 0 event(s) dropped`.
2. **The join is proven on real data before the host is used.** Attempt 4's WAL (`discarded-4`,
   on the owner's machine), re-processed offline with point 28's recorder, attributes within 5 %
   of 10 858.
3. **The recording is complete.** `rec.sh stop` shows `sensor: 0 event(s) dropped in the kernel`
   before `seal`, which `seal` enforces.

Unchanged from ADR-11:
- the tripwire: `platform::probe()` and
  `nothing_measured_means_no_bpf_load_is_attempted_on_the_host` are untouched, and no test, gate or
  hook passes `--sensor`;
- the WALs stay on the owner's machine and are never committed.

**No attempt 6.** A further failure needs a new ADR.

## Consequences

**Good.** The reference trace is recorded once more, after the two causes that voided attempt 4 are
fixed and each is proven on something closer to the host than before: the host's own WAL, and a
guest shaped like the host.

**Costs.** `I-12`'s exception is used a third time, and the record says so.

**Risks.**
- *The exception creeps.* Each use has been for a measured failure, with its cause fixed and
  proven first. The "no attempt 6" rule bounds it.
- *A session under `/` can leave its cgroup* (`docs/22` point 34), and with it the sensor's view.
  Claude Code does not do this. A move would show as a process whose events stop mid-session, and
  point 25's drop count would not see it. The fix is F3's (`F3.OB.11`).

**Reversal cost.** None in code: the ADR permits a procedure and changes nothing that ships.

## Follow-up actions

- [x] Condition 1: point 29's scenario: `attributed: 4010 of the tool's 4010`, `background 62`, `agent 11`, `dropped 0`, `attribution: PASS` (2026-12-22, ubuntu-24.04). Its burst did not stress the ring (`docs/22` point 36); condition 3 is the recording's own check.
- [x] Condition 2: `discarded-4` re-processed offline: **10 858 attributed**, 1 001 ambiguous, 432 harness, 8 135 agent, 0 background (2026-12-22).
- [x] Attempt 5, pinned at `197e589`: `rec.sh stop` shows `sensor: 0 event(s) dropped in the kernel` (condition 3), 65 589 events, 0 without a parent, 252 s. `seal`: `PASS seal-trace: 65554 entries (38 tool calls) · attributed 14774 · ambiguous 7963 · unattributed 42779 · sha256 52bba844…` (2026-12-22, `docs/22` points 11 and 38).
- [x] ADR-14 is marked spent, and `I-12` in `docs/ai/invariants.md` links it.

## Sources

- `docs/22_plan_atribucion_de_eventos_del_sensor.md`, points 11, 25, 28–31 and 34.
- `docs/adr/11_one-re-record-of-the-reference-trace.md`, its Decision and Amendment.
