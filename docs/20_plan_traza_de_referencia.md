# Plan — the reference-trace recording (`F0.ASSET.02`), from today's tree

**Written 2026-12-22.** A numbered plan, not yet amplified: each point states what is wrong or owed,
whether it does harm today or only opens a path, which way its error biases, and what would falsify
it. Every claim cites the file and line it was checked against; what could not be checked is in the
register at the end.

## What is already decided, and is not reopened here

| Question | Decided by | Where |
|---|---|---|
| Where the recording is made | **The owner's host, one observe-only session**, as a named and expiring exception to `I-12` | `docs/adr/10_one-sensor-load-on-the-host-for-the-reference-recording.md` |
| What declares the tool calls | `aisme declare` as a pre/post-tool hook, in `~/.claude/settings.json` and nowhere else | `deploy/hooks/aisme-hooks.json`, ADR-10 follow-up 4 |
| How an action is joined to a declaration | Ancestor **or** the declarer's parent; a tie is **reported as ambiguous**, never broken | `docs/16` point 1; `crates/aisme-agentsim/src/record.rs:139`; commit `7425c92` |
| That the join works in the real topology | Measured: 21 of 35 actions attributed, 14 unattributed (the `aisme declare` processes' own loader opens), 0 ambiguous | commit `2766ce2` |
| That the sensor can run inside a session at all | `aisme-agentd --run --sensor`, sessions watched by cgroup id | `F2.WS.11` half B, commit `436cb7e` |

**Done when:** `tests/fixtures/reference-trace/` holds one recording, `manifest.toml` carries
`attributed`, `ambiguous` and `unattributed` with a non-empty `agent`, `model`, `repository_commit`
and `wallclock_seconds`, `cargo xtask verify-docs` recomputes its `sha256` and agrees, and ADR-10 is
marked expired.

---

## Point 1 — The owner accepts a fixture with a stated ambiguous fraction

**Estado:** IMPLEMENTADO

**Decided 2026-12-22 by the owner:** yes. STATE's *Blocked* entry now records it.

**What.** `docs/ai/STATE.md` (*Blocked*, `F0.ASSET.02`) records this as the owner's one open
question. Plan `:1373` already describes the answer as adopted — *"the manifest carries `attributed`,
`ambiguous` and `unattributed` and the correlation gate scores against the first with the other two
stated beside it"* — and the code implements it. **The two documents disagree.**

- **Harm today:** none in code. The documents contradict each other, which costs the next reader.
- **Bias:** if the answer is *no*, the only alternative is to break ties, which `docs/16` point 1
  shows mis-attributes about one turn in seven (`docs/12` M3: 14.4 % of turns are parallel) while
  every total stays right. That is an **optimistic** error inside a ground truth.
- **Falsified by:** a tie-breaking rule that scores at least as well as marking on a trace whose
  true tokens are known — `aisme-agentsim --emit-trace` produces one.

**BLOQUEO:** the owner's yes or no. **Yes** → one surgical edit to STATE. **No** → `F0.ASSET.02` row (`:1373`),
`record.rs` and `docs/16` point 1 all change, and this plan is re-derived.

## Point 2 — What the recording loads is more than ADR-10 authorised

**Estado:** IMPLEMENTADO

**Decided 2026-12-22 by the owner:** amend. Done: ADR-10 *Amendment*. Measured first (M1, `readelf -sW`, no load): the object carries `sys_enter_openat` **and** `sys_exit_openat`, so the falsification criterion below fired.

**What.** ADR-10 authorises *"an observe-only tracepoint on `sys_enter_openat`"*, reached through
`aisme-agentd --load-sensor`. Since `436cb7e` the object also carries `sys_exit_openat` and the
`AISME_INFLIGHT` stash (`crates/aisme-ebpf/src/main.rs:277`), and the recording would go through
`--run --sensor`, a mechanism the ADR does not name. The ADR's own wording is that **a change to the
exception means it has grown** and needs superseding, not re-reading.

- **Harm today:** none. The path is open: recording under today's ADR would load something the
  exception does not cover.
- **Bias:** toward silently widening an exception to `I-12`. That is the direction the ADR's tripwire
  exists to catch.
- **Falsified by:** the object `--run --sensor` loads containing only `sys_enter_openat`. Checked by
  listing its program sections (`readelf -S` on the built object), with no load needed.

**BLOQUEO:** an amendment to ADR-10 naming both programs and `--run --sensor`. It is still observe-only,
so the substance does not change, but the decision is the owner's because the ADR narrows an
invariant. **Recommended:** amend it rather than strip the exit program for the recording, since a
recording without it is not the sensor the product ships.

## Point 3 — The host kernel moved, and the tracepoint offsets were verified on the old one

**Estado:** IMPLEMENTADO

**Measured 2026-12-22 (M2), as predicted:** on 7.2.15, `sys_enter_openat` has `filename = 24`,
`flags = 32` and `mode = 40`, and `sys_exit_openat` has `ret = 16`. The recording may use this kernel.

**What.** ADR-10's follow-up verified `filename`/`flags`/`mode` at **24/32/40** on **7.1.5**. The host
now runs **7.2.15** (`uname -r`). The exit program reads `ret` at **16**
(`crates/aisme-ebpf/src/main.rs:123`), which no host has verified. In ADR-10's own words, *"a wrong
offset does not fault — it yields a pointer that is not the filename, and the recording fills with
nonsense that looks like data."*

- **Harm today:** none. The path is open and the failure would be silent.
- **Bias:** **optimistic.** A fixture of plausible-looking garbage passes its hash check and every
  count. **This is urgent.**
- **Prediction, written before measuring:** both format files report the offsets the program compiles
  in (24/32/40 for enter, 16 for exit). If either differs, **stop**: the offset becomes an `F0.VER`
  row measured on 7.2 and the recording waits.
- **Falsified by:** the two format files themselves, under the same `sudo` as the load.

## Point 4 — A daemon run under `sudo` refuses the sessions and loses the declarations, silently

**Estado:** IMPLEMENTADO

**Measured 2026-12-22 (M3), and resolved by option (a) with no code change.** M3a: as the user with
ambient `CAP_BPF` + `CAP_PERFMON`, the daemon refused to start with `attach syscalls/sys_enter_openat:
tracefs not found`. tracefs is root-only, and aya reports an unreadable tracefs as an absent one. M3b,
adding `CAP_DAC_READ_SEARCH`: `sensor: attached`, `serving … for uid 1000`, `CapEff
000000c000000004` (exactly bits 2, 38 and 39), the session registered with no `unregistered` line,
its cgroup was released, and the WAL held **10 `FileOpen` and 1 `ToolCall`**. The daemon for the
recording is therefore:
`sudo setpriv --reuid=$(id -u) --regid=$(id -g) --init-groups --inh-caps=+bpf,+perfmon,+dac_read_search --ambient-caps=+bpf,+perfmon,+dac_read_search -- aisme-agentd --run <wal> --serve-ipc <sock> --sensor`.
The sensor's attach error now names that cause (`cause_of`), and README, `main.rs:95` and the ADR-10
amendment name the third capability.

**What.** `--sensor` needs root or `CAP_BPF` + `CAP_PERFMON` in the daemon (handoff 05). The daemon
takes its owner from **its own** uid, `Peer::from_current_uid()` (`crates/aisme-agentd/src/main.rs:273`,
`crates/aisme-agentd/src/ipc.rs:46`), which under `sudo` is **0**. `registerSession` is `LocalPeer`
(`crates/aisme-proto/src/rpc.rs:202-207`), satisfied only when the peer's uid equals the owner's
(`ipc.rs:60`). Claude Code has to run as the user, so `aisme run` would be refused. The guest scenario
(`tests/scenarios/f2_ws11_inferred_denial.sh`) runs everything as root, so it **cannot** catch this.

The declaration plane fails more quietly still. `declareToolCall` is `AnyAuthenticated`
(`rpc.rs:195`), but the socket is created by root with the process umask (`ipc.rs:1326`, no
`set_permissions` anywhere in the daemon), and `aisme declare` **exits 0 on every path**
(`deploy/hooks/aisme-hooks.json`, `//10`). An unreachable socket therefore drops every declaration
without a word.

- **Harm today:** none. The path is open.
- **Bias:** **optimistic, and silent.** The likely outcome is a session that runs unregistered (the
  CLI says so and carries on, as the earlier `aisme run: … this session is unregistered` line shows)
  and every action unattributed: a fixture that parses and seals but is worth nothing to the
  correlation gate. **This is urgent.**
- **Options:**
  - **(a) Recommended:** start the daemon **as the user with ambient capabilities**:
    `sudo setpriv --reuid=$(id -u) --regid=$(id -g) --init-groups --inh-caps=+bpf,+perfmon --ambient-caps=+bpf,+perfmon -- ./target/debug/aisme-agentd …`.
    No code changes, least privilege, and it is the shape the target deployment already wants
    (handoff 05, *the privilege split*).
  - **(b)** The daemon learns the owner from `SUDO_UID` or an `--owner-uid` flag. This is code, and a
    trust decision about an environment variable.
- **Falsified by:** under option (a), `aisme run -- true` as the user is answered `observed`, and one
  `aisme declare` lands in the WAL. If the load also needs something (a `memlock` limit, tracefs
  permissions), the measurement names it.

## Point 5 — "Observe-only" is not what `aisme run` does by default

**Estado:** IMPLEMENTADO

**Reopened by its own falsifier:** the first attempt carried 145 inferred denials (`docs/21`). **Decided again 2026-12-22 by the owner:** `--scope /` (ADR-11).

**Decided 2026-12-22 by the owner, first:** option (a), scopes for the agent's own state. Done: `F0.ASSET.02` row (`:1373`)
now says no policy and no trap are loaded and the write scope covers the agent's own state, which is
the README's `--scope` set, which the first attempt showed insufficient (`docs/21`). **Not verified, and it goes to point 9's preconditions:** a
working session *in this repository* also runs `cargo`, which takes a lock under `~/.cargo` even
offline, so the set probably needs `--scope ~/.cargo` as well.

**What.** Plan `:1373` and ADR-10 both say the recording is made *"in observe-only mode before any
enforcement rule is loaded, so recording it perturbs nothing"*. But `aisme run` with no `--scope`
takes the working directory as the scope (`crates/aisme-cli/src/run.rs:102-104`) and applies a
**Landlock** write ruleset unconditionally (`run.rs:519-530`). A Claude Code session writes to
`~/.claude/`, `~/.claude.json` and `/tmp` (`README.md:152`). Under the default it is denied all three,
which is a crippled session, and the denials become inferred `FileOpen` records the fixture would
carry.

- **Harm today:** none. The path is open.
- **Bias:** the fixture would under-represent writes and over-represent denials. That biases the
  workload, not a verdict.
- **Options:**
  - **(a)** Record with scopes covering the agent's state: the repository, `~/.claude`,
    `~/.claude.json`, `/tmp`. Landlock is still loaded, so the specification's sentence becomes
    false and has to be corrected.
  - **(b)** Add a flag that skips the Landlock step. This is code, and a product flag that disables
    enforcement.
- **Falsified by:** a recording made under (a) carrying zero inferred denials.

**BLOQUEO:** the owner's choice. **Recommended: (a)**, with `F0.ASSET.02` row (`:1373`) corrected to *"no policy and
no trap loaded; the write scope covers the agent's own state"*. A flag whose only job is to turn
enforcement off is the kind of switch this product should not ship for a one-off.

## Point 6 — One fixture cannot be both gates' input, as the plan wants

**Estado:** IMPLEMENTADO

**Decided 2026-12-22 by the owner:** the proposal. The real recording is the correlation gate's input; the CPU gate replays `--emit-trace`. Done: `F0.ASSET.02` row (`:1373`) and §2.22 (c) say so.

**What.** Plan `:1373` says *"the CPU gate and the correlation gate get one fixed, hashed input"*, and
§2.22 (plan §2.22) says the CPU gate replays *"a recorded Claude Code trace: 200 tool calls/hour,
4,000 file reads, 600 writes, 40 subprocess executions, 120 HTTPS requests"*. Two measured facts
contradict that:

- a real session on this repository runs about **5 tool calls an hour**, nearly all `Bash`
  (`docs/11` point 2, M4);
- F2's sensor traces `openat` only, so a recording carries **no `exec` and no `https_request`**
  entries at all (handoff 05, *what is deliberately not here*).

- **Harm today:** none. The CPU gate is not yet run against the fixture.
- **Bias:** **optimistic.** A CPU figure certified on a workload about forty times lighter than the
  normative one passes the < 3 % budget for the wrong reason.
- **Falsified by:** the recording's own counts compared with §2.22's.
- **Proposal:** the real recording is the **correlation** gate's input. The CPU gate replays
  `aisme-agentsim --emit-trace`, the normative workload written synthetically, which already exists.
  Both are hashed fixtures.

**BLOQUEO:** the owner's decision, because it changes a sentence of the plan that defines what a CPU
certification is compared against.

## Point 7 — The sealing step the design names does not exist

**Estado:** IMPLEMENTADO

**Done 2026-12-22:** `cargo xtask seal-trace <wal-dir> --agent … --model … --wallclock … [--commit …]`
(`xtask/src/seal.rs`, Annex H row). It recovers the trace with `aisme_agentsim::record`, the code
`--to-trace` runs, rather than shelling out to it, and hashes with `assets::content_hash`. It refuses
an empty trace, one with no declared tool call, and one with nothing attributed. It writes the three
counts and the provenance key by key, keeping the manifest's comments, and runs `verify-docs`' own
check on the result before reporting `PASS`. `verify-docs` now also rejects a manifest that claims
entries and leaves `agent`, `model`, `repository_commit` or `wallclock_seconds` empty, which the
manifest's own comment already said it did. Five tests, one per refusal plus the seal itself and the
`unfilled` check.

**What.** `docs/11` point 2 §3 specifies `cargo xtask record-trace`, which writes `manifest.toml`,
fills `produced_by` from what actually ran, seals `sha256`, and **refuses an empty recording**. No
such command exists (`grep record-trace xtask/src` finds nothing). What exists is `aisme-agentsim
--to-trace` (`crates/aisme-agentsim/src/main.rs:160`) and the hash **check** in
`xtask/src/assets.rs`.

- **Harm today:** none. The path is open: a hand-written manifest is the provenance line *"a human
  maintains"* that `docs/11` warns will one day be wrong.
- **Bias:** **optimistic.** A zero-entry or unattributed trace sealed by hand passes `verify-docs`.
- **Minimum that closes it:** `cargo xtask seal-trace`. It runs `--to-trace`, refuses zero entries
  and refuses an all-unattributed trace, writes the three counts plus `entry_count`, and computes
  `sha256` with the **same** function `assets.rs` checks with. Orchestrating the daemon and the
  session stays a documented command sequence. Automating a one-off recording is not worth a
  command.
- **Falsified by:** a test that seals a synthetic `--emit-trace` WAL and a test that seals an empty
  one. The first must pass `verify-docs`; the second must be refused by name.

## Point 8 — What the fixture publishes

**Estado:** IMPLEMENTADO

**Done 2026-12-22:** `seal-trace` refuses a tool call whose `declared_intent` is not empty, `-`, or a
single identifier of at most 64 characters (`[A-Za-z0-9_.:-]`), and names the offending value and its
offset. Test: `an_intent_that_is_more_than_a_tool_name_is_refused`.

**What.** The trace carries `args_hash` and never paths (`docs/11` point 2 §2). The one free-text
field, `declared_intent`, is filled from `tool_name` (`crates/aisme-cli/src/declare.rs:51,99`):
`Bash`, `Read`, `Edit`. Tool names say what kind of work happened and nothing about its content.

- **Harm today:** none.
- **Bias:** toward over-publishing, if a later hook version sends more than `tool_name`.
- **Falsified by:** reading the recorded trace's `declared_intent` column before sealing. Anything
  other than a tool name or `-` stops the seal.

**Action:** `seal-trace` (point 7) refuses a `declared_intent` that is not a single identifier, so
the check is enforced rather than remembered.

## Point 9 — The recording

**Estado:** IMPLEMENTADO

**Sealed 2026-12-22**, attempt 5 under ADR-14 (`docs/22` point 11): 65 554 actions over 38 tool
calls, 14 774 attributed, 7 963 ambiguous, 42 779 unattributed, 0 events dropped in the kernel.

The first attempt was discarded on 2026-12-22 for 145 inferred denials. The re-record follows ADR-11, and `docs/21` points 2 and 7 change its scope and its summary. The re-record's second attempt ran unregistered and its third recorded 82 374 opens that the recorder cannot attribute; `docs/22` holds the fixes, and its point 4 — the join proven in a guest — now precedes any host recording. The procedure lives in `tools/reference-recording/`.

**Depends on:** points 2–7. Point 1 only changes how the result is read.

**Procedure**, by the owner, once:

1. Install the hook in `~/.claude/settings.json` (`deploy/hooks/aisme-hooks.json`).
2. Start the daemon as point 4 decides, with `--run --sensor` and `--socket`, and **no** `--policy`.
3. `aisme run` with the scopes point 5 decides, then `-- claude`, in this repository, for an actual
   working session.
4. Stop the daemon with `SIGTERM` (`F1.RT.07`).
5. `cargo xtask seal-trace`, then remove the hook.

**Prediction, written before measuring:** the session registers as `observed`; `attributed` is the
majority of actions (`2766ce2` measured 60 %, 21 of 35, on three sequential calls); `ambiguous` is
nonzero only if the agent issued parallel tool calls; `unattributed` includes every `aisme declare`
process's own loader opens; there are zero inferred denials if point 5 chose (a) correctly.
**A result of 0 attributed means point 4 is not solved**, not that the join is wrong.

**Measured, attempt 4** (`docs/22` point 11): the majority claim does not hold for a real session.
Of 48 778 opens, the corrected join (`docs/22` point 28) attributes 10 858 and marks 1 001
ambiguous. The rest is unattributed by rule: the MCP servers Claude Code starts at launch (one `npx`
process alone opened 18 971 files), the agent's own in-process tools and housekeeping (8 135), and
the hooks and their shells (432).

**Measured, attempt 5** (`docs/22` point 11): the same shape. 23 051 opens by the agent's children
while a call was in flight, 26 236 while none was (18 971 from the MCP server started at launch),
8 819 the agent's own.

## Point 10 — Closing

**Estado:** IMPLEMENTADO

- ADR-10 and ADR-11: marked **expired** in the commit that lands the fixture, with their follow-ups
  ticked; ADR-14, which made the recording, is marked **spent**.
- `docs/ai/invariants.md`: `I-12` links to ADR-10, ADR-11 and ADR-14.
- `docs/ai/STATE.md`: `F0.ASSET.02` moves to Done, and the *Blocked* entry is removed.
- `docs/CHANGELOG.md`: one line.
- Then GATE F2 is owed only its own run.

---

## Measurements to batch before implementing anything

Points 2, 3 and 4 are measurements with no dependency on each other and need one `sudo` between
them. Their order of value:

| # | Measurement | Settles |
|---|---|---|
| M1 | `readelf -S` on the built BPF object: which program sections it carries | point 2 |
| M2 | `sys_enter_openat/format` and `sys_exit_openat/format` on 7.2.15 | point 3 |
| M3 | daemon under `setpriv` with ambient `CAP_BPF`+`CAP_PERFMON`, `--run --sensor --socket`; as the user, `aisme run -- true` and one `aisme declare`; read the WAL | point 4 |

## Register of claims not verified

- **The socket is unreachable for a non-root user when the daemon runs as root.** Not measured, and
  no longer needed: under option (a) the daemon runs as the user, so the question does not arise.
- ~~**`CAP_BPF` + `CAP_PERFMON` are sufficient for `--sensor` with no root.**~~ **Falsified by M3a:**
  `CAP_DAC_READ_SEARCH` is needed too, for tracefs.
- ~~**The format offsets are unchanged on 7.2.**~~ **Verified by M2.**
- **A session in this repository needs `--scope ~/.cargo` beside the README's set.** Inferred from
  cargo's lock under `$CARGO_HOME`. Settled by point 9's scope smoke run, which loads no sensor.
- **"About 5 tool calls an hour"** is one session's measurement (`docs/11` M4), not a distribution.
  Point 6's direction holds unless a session reaches about 200 an hour.
