# ADR-11 — Permit one re-record of the reference trace, under a write scope of `/`

**Status**: Accepted · **Date**: 2026-12-22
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

Plan `:1370` requires a recording in which *"the agent is refused no write it would otherwise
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

## Consequences

**Good.** The fixture records an agent working as it does without AISME, as plan `:1370` specifies,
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

- [ ] The smoke run of Decision 3, its output recorded in `docs/21` point 2. (`F0.ASSET.02`)
- [ ] The re-record and `cargo xtask seal-trace` into `tests/fixtures/reference-trace/`. (`F0.ASSET.02`)
- [ ] Mark this ADR **expired** on the commit that lands the fixture.
- [ ] `docs/ai/invariants.md`: link `I-12` to this ADR.

## Sources

- `docs/adr/10_one-sensor-load-on-the-host-for-the-reference-recording.md`, `:64` and its amendment.
- `docs/21_challenge_ampliacion_scopes_de_la_grabacion.md`, points 1 and 2, and the denial table.
- `docs/20_plan_traza_de_referencia.md`, point 5.
- `crates/aisme-agentsim/src/trace.rs:94-103`.
