# ADR-11 — Permit one re-record of the reference trace, under a write scope of `/`

**Status**: **Expired** 2026-12-22 with the fixture (ADR-14, attempt 5); accepted, amended 2026-12-22 (see *Amendment*); **superseded by ADR-14** for one further recording (attempt 5) · **Date**: 2026-12-22
**Raised by**: the owner, on `docs/21` points 1 and 2 · **Supersedes**: ADR-10 · **Narrows**: `I-12`

## Context

ADR-10, as amended on 2026-12-22, permits loading the sensor on the owner's host for **one**
observe-only recording, and says: *"No second recording. A re-record needs this ADR superseded, not
re-read."* (`docs/adr/10_…md:64`).

That recording was made on 2026-12-22 and discarded. The scope set `docs/20` point 5 chose — the
repository, `~/.claude`, `~/.claude.json`, `/tmp` — refused **145 benign writes** in one session
(`docs/21`, *The measurement this report starts from*):
- 97 writes of the agent's own state in `$HOME`, including every save of `~/.claude.json`, which
  Claude Code replaces by rename;
- 14 writes to `cargo`'s lock;
- 6 pseudo-terminal allocations by this repository's own tests;
- 28 writes to kernel interfaces and GPU nodes.

Plan `:1373` requires a recording in which *"the agent is refused no write it would otherwise
make"*. Point 5's own falsifier was *"zero inferred denials"*, and it fired.

Two facts make the scope irrelevant to what the fixture shows, and relevant only to how much the
recorded agent was obstructed:
- the trace carries no outcome (`crates/aisme-agentsim/src/trace.rs:94-103`);
- the sensor sees every open in the session's cgroup whatever the scope.

Not verified when this was written: that a Landlock `path_beneath` rule on `/` covers the mounts
beneath it (procfs, sysfs, devpts, devtmpfs, cgroupfs). The re-record is preceded by a smoke run
that measures it (Decision, 3).

## Decision

Everything ADR-10 and its amendment permit stays permitted, with the same limits. Added:

1. **One re-record**, by the same mechanism (`aisme-agentd --run --sensor`, the daemon as the
   owner's uid with ambient `CAP_BPF`, `CAP_PERFMON` and `CAP_DAC_READ_SEARCH`, no `--policy`, no
   `--trap-openat`), of one real working session in this repository.
2. **The session's write scope is `--scope /`.** Landlock is loaded, and its ruleset admits every
   write the owner's own file permissions admit. The recorded agent is therefore obstructed only
   where it would be without AISME, which is what *observe-only* means. No product flag is added to
   disable enforcement (`docs/20` point 5, option (b), stays rejected).
3. **Before the sensor is loaded**, a smoke run with no sensor must show, under `--scope /`, a
   pseudo-terminal allocated, a thread name written and a temp-and-rename in `$HOME`. A control run
   under the discarded set must show none of the three (`docs/21` point 2). If the first run fails
   any of them, the re-record waits.
4. The discarded attempt's WAL stays on the owner's machine and is never committed: unlike the
   trace, it carries real paths.

Unchanged, and still the tripwire: `platform::probe()` and
`nothing_measured_means_no_bpf_load_is_attempted_on_the_host`
(`crates/aisme-agentd/src/platform/mod.rs`) are untouched, and no test, gate or hook passes
`--sensor`. **There is no third recording.** If this one fails, the next attempt needs this ADR
superseded in turn.

## Amendment — 2026-12-22, by the owner, on `docs/22` point 10

Two loads were made under this decision, and neither produced a recording the fixture can use.

- **Attempt 2: the session ran unregistered.** `aisme run` connected to a socket file an earlier
  daemon had left, 0.4 s before the new daemon bound its own, warned on one stderr line that the
  agent's full-screen interface erased, and ran unobserved: the WAL held 38 declarations and no
  action. Two defects caused it, both closed by `docs/22`. The launcher took the file as
  readiness (point 7), and the daemon's `ipc: serving` line was itself printed before the bind
  (point 14). A named socket now also makes registration mandatory (point 5).
- **Attempt 3: recorded, and unattributable.** 82 374 sensed opens and 95 declarations, which
  `seal-trace` refused with 0 attributed. Sensor events carried the boot clock and declarations
  wall-clock time (`docs/22` point 1), and no sensor event carried its parent process (point 2).
  The WAL cannot be repaired, because the parents left with the processes.

**A recording**, for this ADR, is a session the sensor observed **and** the recorder could
attribute. By that definition neither attempt was one.

**Permitted, and nothing more:** one final recording, by the mechanism and with the scope above,
**only after** the guest scenario `tests/scenarios/f0_asset02_attribution.sh` prints
`attribution: PASS` (`docs/22` point 4). From now on the host records and never discovers. The
tripwire is unchanged: `platform::probe()` and
`nothing_measured_means_no_bpf_load_is_attempted_on_the_host` are untouched, and no test, gate or
hook passes `--sensor`. If the final recording fails, the next attempt needs this ADR superseded.
The WALs of attempts 2 and 3 stay on the owner's machine and are never committed.

## Consequences

**Good.** The fixture records an agent working as it does without AISME, as `F0.ASSET.02` row (`:1373`) specifies,
and no code changes to get it.

**Costs.** `I-12`'s exception is used twice instead of once, and the record says so. The re-recorded
session is unconfined beyond the owner's own permissions. That is the state of the same session
without AISME (`I-03`), but it is not a demonstration of the write scope, and the fixture claims
none.

**Risks.**
- *The exception creeps.* The tripwire above is unchanged, and the third-recording rule closes the
  pattern this ADR follows.
- *`/` does not cover a mount.* The smoke run (Decision, 3) catches it before any load.

**Reversal cost.** Near zero, as for ADR-10: nothing in the product changes.

## Follow-up actions

- [x] The smoke run of Decision 3, its output recorded in `docs/21` point 2: `SMOKE PASS` before attempts 4 and 5. (`F0.ASSET.02`)
- [x] The re-record and `cargo xtask seal-trace` into `tests/fixtures/reference-trace/`: attempt 5, under ADR-14, sealed 2026-12-22. (`F0.ASSET.02`)
- [x] Mark this ADR **expired** on the commit that lands the fixture.
- [x] `docs/ai/invariants.md`: link `I-12` to this ADR.

## Sources

- `docs/adr/10_one-sensor-load-on-the-host-for-the-reference-recording.md`, `:64` and its amendment.
- `docs/21_challenge_ampliacion_scopes_de_la_grabacion.md`, points 1 and 2, and the denial table.
- `docs/20_plan_traza_de_referencia.md`, point 5.
- `crates/aisme-agentsim/src/trace.rs:94-103`.
