# Plan — attributing sensor events, and what the recording attempts taught

**Written 2026-12-22.** An amplified plan: each point goes through Challenge, Verification,
Implementation, Tests and Documentation, and nothing is changed until `challenge-implementar` runs
it. Its inputs are the reference-recording attempts made under ADR-11 on 2026-12-22, and the
public-repository security review made the same day. Every figure cites the file, line or command
output it was checked against.

## What was measured

| Attempt | What happened | Evidence |
|---|---|---|
| 2 | The session ran **unregistered**: `aisme run` connected to a socket file an earlier daemon left behind, 0.4 s before the new daemon bound its own. It warned on one stderr line, which Claude Code's full-screen interface erased, and ran unobserved | `aisme run` held no socket (`/proc/<pid>/fd`: 0, 1, 2); `38 event(s) drained`, all `ToolCall`; `a.sock` bound 08:19:36.17, session started 08:19:35.79 |
| 3 | Registered and observed: **82 374 `FileOpen`** from 1038 processes and 95 `ToolCall` in 289 s. **`seal-trace` refused it: 0 attributed** | `run: 82469 event(s) drained`; `FAIL seal-trace: no action is attributed (82374 unattributed, 0 ambiguous)` |

The recorder (`crates/aisme-agentsim/src/record.rs`, `attribute`) joins an action to a declaration
made by an ancestor of the action, or by a child of one, **at or before** the action
(`d.ts_ns <= event.ts_ns`). Two facts make that impossible for sensor events today.

---

## Point 1 — Declarations and sensor events are stamped on different clocks

**Estado:** AMPLIADO

**1. Challenge.**
- The sensor stamps `bpf_ktime_get_boot_ns()` (`crates/aisme-ebpf/src/main.rs:180`, `:293`), and
  its comment calls boot-monotonic *"the only clock §3.3 orders by"*.
- The daemon stamps declarations with `SystemTime::now()` since the epoch (`ipc.rs:570`), and so it
  does supervised opens (`ipc.rs:464`).
- Measured in attempt 3: declarations at `ts=1797924624750123656`, sensor opens at
  `ts=76176623966898`. No declaration is ever "at or before" a sensor action.
- The measured attribution in commit `2766ce2` (21 of 35) used supervised opens only, which share
  the declarations' clock. That is why the defect stayed hidden.

- **Harm today:** yes. No sensor action can be attributed.
- **Bias:** conservative in the recorder, which marks everything unexplained. The test record was
  optimistic, though: the README called attribution *"works"* on evidence from one producer only.
- **Falsified by:** a recording whose declarations and sensor actions share a clock and still
  attribute nothing.

**2. Verification.** Safe and clear. Boot time is monotonic, includes suspend, and is what the
kernel stamps. The daemon reads the same clock with `clock_gettime(CLOCK_BOOTTIME)`. Wall-clock
time stays available for display in `forensicd`, which already prints raw `ts`. Before the change
lands, every consumer of `ts_ns` is checked: `grep -rn "ts_ns" crates/` and confirm that none reads
it as epoch time. Each one that does is converted and named in the commit.

**3. Implementation.**
- One function in `aisme-agentd`, `fn boot_ns() -> u64`, reads `CLOCK_BOOTTIME` through `libc`.
  An error returns 0, with a comment: 0 is the documented "no timestamp" and sorts first.
- `ipc.rs:464` and `ipc.rs:570` call it instead of `SystemTime::now()`.
- The comment at `ipc.rs:464` gains one sentence: every event on the stream is stamped on the boot
  clock, because correlation compares timestamps across producers.
- `aisme-cli/src/declare.rs:165` stamps nothing that reaches the WAL. Checked during
  implementation, and changed only if it does.

**4. Tests.**
- New, in `aisme-agentd`: `a_declaration_is_stamped_on_the_boot_clock`. Read `CLOCK_BOOTTIME`,
  declare, read it again; the event's `ts_ns` lies between the two readings.
- New, in `aisme-agentsim/src/record.rs`: `sensor_shaped_events_are_attributed`. A declaration and
  a `FileOpen` share a boot-clock timeline, the action's process is a child of the declarer's
  parent, and one call is in flight. The action gets the declaration's token.
- Existing tests in `record.rs` keep passing unchanged, because they use synthetic timestamps.
- Acceptance: `cargo test -p aisme-agentd boot_clock` and
  `cargo test -p aisme-agentsim sensor_shaped`, 1 passed each; `cargo xtask test-skeleton` passes.

**5. Documentation.** Plan §3.3 states that every producer stamps the boot clock. CHANGELOG
*Fixed*. README's attribution row loses its *"not yet for sensor events"* once point 4 passes in a
guest, not before.

## Point 2 — Sensor events carry no parent process

**Estado:** AMPLIADO

**1. Challenge.**
- The BPF program leaves `ppid = 0`, and its comment says *"Ingest fills it from
  `/proc/<tgid>/status` (`F2.WS.02`)"* (`crates/aisme-ebpf/src/main.rs:185-189`). **No code does
  that.** The only writers of `ppid` are `declare.rs:74` and `ipc.rs:463`.
- The recorder walks parents (`record.rs`, `parents` map), so a sensor action stops at its own
  process: in attempt 3, 1038 processes and no parent known for any of them.

- **Harm today:** yes. Even with point 1 done, an action in a tool's subprocess cannot reach the
  declaring hook's parent.
- **Bias:** conservative in the result. The comment is optimistic: it describes work that does not
  exist.
- **Falsified by:** a sensor event reaching the WAL with a non-zero `ppid` from today's code.

**2. Verification.**
- **Not 100 % complete, by nature.** A process that exits before its first event is drained cannot
  be asked for its parent. The drain runs every tick, so most will still be alive, but how many is
  a measurement (point 4) and not an assumption.
- The fill must keep `I-22` (no heap allocation in the hot loop's steady state). That means a
  stack buffer, raw `open`/`read` of `/proc/<tgid>/stat`, and a fixed-capacity cache allocated at
  start.
- The fill happens in the L2 adapter, which is where `/proc` may be read. `aisme-core` stays free
  of I/O.
- The robust alternative is a fork tracepoint (`sched_process_fork`), which records every parent
  in the kernel. It is a new BPF program and outside F2's binding scope, so it is recorded as the
  upgrade path, not done.

**3. Implementation.**
- In `crates/aisme-linux/src/sensor.rs`, the drain loop (`:337`, before `out.push`) fills `ppid`
  when it is 0. The source is a `ParentCache`, a fixed array of `(tgid, ppid)` with 4096 slots,
  allocated in `start` and replaced in round-robin order.
- `/proc/<tgid>/stat` is read into a 512-byte stack buffer, and the parent is parsed as the fourth
  field after the last `)`. The command name may itself contain `)`.
- A process that is gone, or a line that does not parse, leaves 0, which is the documented "the
  producer did not have it". It is counted in a new drop-style counter, `parents_unknown`, reported
  where `AISME_DROPS` already is. A counter nobody reads may as well not exist.
- The BPF comment at `main.rs:185` is rewritten to name the function that does the fill, and the
  commit says so.

**4. Tests.**
- New, in `aisme-linux`: `the_parent_is_read_from_proc_stat`. It spawns a child and checks that
  its `ppid` reads back as this test's pid.
- New: `a_command_name_with_a_parenthesis_parses`, on the parser with a literal line such as
  `123 (a) b) S 45 …` → 45.
- New: `a_vanished_process_leaves_zero_and_counts`.
- The `I-22` allocation test (`F1.RT.03`) keeps passing, with the fill on its path.
- Acceptance: `cargo test -p aisme-linux parent`, 3 passed; `cargo xtask verify-budgets` passes.

**5. Documentation.** The BPF comment as above. Plan `F2.WS.02`'s row names the function. CHANGELOG
*Fixed*. The fork-tracepoint upgrade becomes one sentence under F3 in the plan.

## Point 3 — `seal-trace` can only write the committed fixture

**Estado:** AMPLIADO

**1. Challenge.** `xtask/src/seal.rs:22` fixes the output at `tests/fixtures/reference-trace`, so a
guest proof (point 4) or a dry run cannot seal without overwriting the fixture.
- **Harm today:** none. It blocks point 4.
- **Bias:** none.
- **Falsified by:** a seal into another directory that passes `verify-docs`' own check.

**2. Verification.** Safe. The default stays the fixture, so the documented command does not
change.

**3. Implementation.** `--out <dir>` on `seal-trace`, defaulting to `FIXTURE`. `parse` gains the
flag, `seal()` writes `<dir>/trace.txt` and `<dir>/manifest.toml`, and the existing post-seal
`assets::read` check runs on `<dir>`. The Annex H row and the plan row gain the flag.

**4. Tests.** New: `seal_into_another_directory_leaves_the_fixture_alone`. Seal a synthetic
`--emit-trace` WAL into a temp dir; the fixture's bytes are unchanged and the temp manifest passes
the check. The existing six tests are unchanged. Acceptance: `cargo test -p xtask seal`, 7 passed.

**5. Documentation.** `tools/reference-recording/README.md`, plan Annex H row, CHANGELOG *Added*.

## Point 4 — The join is proven in a guest before the host is used again

**Estado:** AMPLIADO

**1. Challenge.** Attempt 3 spent a host sensor load to find a defect a guest could have found.
`I-12` says kernel-touching tests run in disposable VMs, and the attribution join with the sensor
is exactly such a test. The existing guest scenario, `tests/scenarios/f2_ws11_inferred_denial.sh`,
checks denials and not attribution.
- **Harm today:** the path that wasted attempt 3 is still open.
- **Bias:** optimistic. A host recording is the first place the join meets sensor events.
- **Falsified by:** this scenario passing in a guest while a host recording still attributes
  nothing.

**2. Verification.** Safe: a guest, root in the guest, disposable.

**3. Implementation.** A new scenario, `tests/scenarios/f0_asset02_attribution.sh`, shaped like
`ws11` and run as
`cargo xtask vm run ubuntu-24.04 --with-dist -- "$(cat tests/scenarios/f0_asset02_attribution.sh)"`:
1. Start `aisme-agentd --run <wal> --serve-ipc <sock> --sensor` and wait for `ipc: serving`.
2. `aisme run --scope / -- sh -c '<pre-hook>; cat /etc/hostname; <post-hook>'`. Each hook is
   `aisme declare` fed the JSON payload Claude Code's hook sends (`deploy/hooks/aisme-hooks.json`),
   so the topology is the real one: the hook and the tool's subprocess are siblings under the
   agent.
3. `SIGTERM` the daemon, then
   `cargo xtask seal-trace <wal> --out <tmp> --agent scenario --model none --wallclock 1`.
4. Print `attribution: PASS` when `attributed ≥ 1` and the `cat` open of `/etc/hostname` carries
   the declared token. Otherwise print `FAIL`, with the counts and with `parents_unknown`
   (point 2).

**4. Tests.** The scenario is the test. Acceptance: the command above prints `attribution: PASS`,
pasted verbatim into STATE's Done table, beside `parents_unknown` as measured.

**5. Documentation.** STATE Done row. `docs/20` point 9's preconditions gain this scenario.
CHANGELOG.

## Point 5 — A session that fails to register is invisible

**Estado:** AMPLIADO

**Decided 2026-12-22 by the owner:** option (a).

**1. Challenge.** `aisme run` without `--trap-openat` warns once on stderr and runs unregistered
(`crates/aisme-cli/src/run.rs:265-270`, `:334-340`). The design says so and gives its reason
(`run.rs:219-222`): *"refusing it would invent a new reason for `aisme run` to fail"*. But a
full-screen agent erases that line at once. In attempt 2 the session ran unobserved for seven
minutes with nothing on screen, and the WAL held its declarations with no record that its actions
were not observed. That is the `I-17` class: a coverage gap that does not appear as a gap.
- **Harm today:** yes, measured in attempt 2.
- **Bias:** **optimistic**. An observer believes a session is watched when it is not.
- **Falsified by:** an unregistered session whose absence of observation the WAL or the screen
  states after the agent has started.

**2. Verification.** **BLOQUEO:** a behaviour change for `aisme run`, so the owner decides.
Options:
- **(a) Recommended.** When `AISME_AGENTD_SOCKET` is **set explicitly**, the operator asked for a
  daemon, so a failed registration **refuses to start** with the reason (exit 1). When it is unset
  and the default socket is absent, the session keeps today's warn-and-run. That keeps the
  design's reason for the casual case and closes the case where someone meant to be watched.
- **(b)** Warn-and-run always, but the daemon records each declaration that arrives from a
  session it never registered as a gap event, in `I-17`'s form.
- (a) and (b) combine.

**3. Implementation, under (a).**
- `register` (`run.rs:249`) learns whether the socket path came from the environment.
- With it set, connect failure and refusal return `Err`, as they already do under
  `--trap-openat`, with the message *"AISME_AGENTD_SOCKET is set, so this session must be
  registered: …"*.
- The doc comment at `run.rs:219-222` gains the explicit-socket case.

**4. Tests.** In `crates/aisme-cli/tests/session.rs`:
- New: `an_explicit_socket_that_does_not_answer_refuses_the_session`. Point
  `AISME_AGENTD_SOCKET` at a socket file with no listener (the attempt-2 shape); exit 1, the
  command never ran, no cgroup left behind.
- New: `no_socket_configured_still_warns_and_runs`.
- Acceptance: `cargo test -p aisme-cli explicit_socket no_socket_configured`, 2 passed.

**5. Documentation.** README *Monitor an agent* step 2 gains one sentence on the explicit-socket
rule. CHANGELOG *Changed*.

## Point 6 — `aisme run` prints its banner on standard output

**Estado:** AMPLIADO

**1. Challenge.** `run.rs:489` (`session … · scope … · cgroup …`), `run.rs:520` (`landlock: ABI …`)
and the `… ended: N delivered …` line in `supervise` all use `println!`. A wrapper's own diagnostics
then mix into the supervised command's output: `aisme run -- cmd | jq` hands `jq` the banner.
Measured: the smoke run's capture of `sh -c` output contained both banner lines.
- **Harm today:** yes, for every piped use.
- **Bias:** none on verdicts.
- **Falsified by:** `aisme run -- echo hi` producing exactly `hi\n` on stdout.

**2. Verification.** Safe. Four tests read `ended:` from **stdout**
(`crates/aisme-cli/tests/session.rs:281-283`, `:628`, `:732`, `:802`) and move to stderr in the
same change.

**3. Implementation.** `println!` becomes `eprintln!` at the three sites. The four test reads switch
from `stdout` to `stderr`.

**4. Tests.** New: `the_supervised_commands_stdout_is_untouched`, where
`aisme run --scope <tmp> -- echo hi` has stdout `== "hi\n"`. The four existing tests are adjusted
as above. Acceptance: `cargo test -p aisme-cli`, all pass.

**5. Documentation.** README transcripts are unchanged on a terminal. CHANGELOG *Fixed*.

## Point 7 — The daemon leaves its socket file behind

**Estado:** AMPLIADO

**1. Challenge.** The daemon removes a stale socket when it binds (`ipc.rs:1324`), so it never trips
over its own leftovers. But it does not remove the file when it exits. Attempt 2's race came from a
script that used the file's existence as readiness.
- **Harm today:** small. Anyone polling for the file gets a false "ready".
- **Bias:** optimistic about readiness.
- **Falsified by:** the socket path being absent after a clean `SIGTERM` exit.

**2. Verification.** Safe. Removal happens only on the clean shutdown path, and only if the path
still names the socket this process bound (compare the inode recorded at bind), so a newer
daemon's socket is never deleted.

**3. Implementation.** At bind, record the socket's `(dev, ino)`. On the clean exit after `SIGTERM`
or `SIGINT`, unlink the path if its `(dev, ino)` still matches.

**4. Tests.** New, in `aisme-agentd`: `a_clean_exit_removes_its_own_socket_and_no_other`. Run with
`--ticks N` and check the path is gone. Replace the file mid-run with another socket and check
that one survives the exit. Acceptance: `cargo test -p aisme-agentd own_socket`, 1 passed.

**5. Documentation.** `tools/reference-recording/README.md` keeps its rule (readiness is the
`ipc: serving` line), because a crash still leaves the file. CHANGELOG *Fixed*.

## Point 8 — Inferred denials fill with `ps` reading other users' environments

**Estado:** AMPLIADO

**1. Challenge.** Attempt 3 recorded **1111 inferred denials in 289 s**, every one
`/proc/<pid>/environ` with `errno=13`. They came from processes that load `libproc2` (`ps`,
`pgrep`), which read every process's environment. The kernel refuses it for other users'
processes, and the tools ignore the refusal.
- These are reads refused by ordinary permissions, not by AISME: the Landlock ruleset handles
  write rights only (`landlock.rs:211`).
- The README promises to record *"any `EACCES`/`EPERM` on `openat`"* (`README.md:86`), and that
  promise is right. A refused read of `/etc/shadow` is signal.
- **Harm today:** noise. 1111 records hide the few that matter.
- **Bias:** toward alert fatigue, which ends in the channel being ignored.
- **Falsified by:** a real session with procps use and no such records.

**2. Verification.** Recording stays exactly as it is: `I-26` says suppression silences
notification and never recording. What changes, when the suppression layer exists, is what is
*shown*. No code in F2. The suppression model is `docs/design/01_permission-model.md`'s, and its
phase is later than F2.

**3. Implementation.** Documentation only now. A shipped-suppression candidate is recorded in
`docs/design/01_permission-model.md`: *"`EACCES` on a read of `/proc/<pid>/environ` of a process
owned by another uid"*, with this measurement as its evidence. It is recorded and not shown.

**4. Tests.** None now. Acceptance: the candidate is in the design document with the figure, and
`cargo xtask verify-docs` passes.

**5. Documentation.** As above. `tools/reference-recording/README.md` already explains the count.

## Point 9 — Secret scanning is a gate step, and `.gitignore` names the files it refuses

**Estado:** AMPLIADO

**Decided 2026-12-22 by the owner:** GitHub's *non-provider patterns* stay off unless they are free. GitHub's documentation does not confirm that: its pages place generic patterns under *Secret Protection*, a paid product, and say availability *"depends on your plan"*. So they stay off. The alternative is parity in the local scanner, which runs earlier than GitHub's would. Of GitHub's ten generic patterns, `private-key` already matched the key formats and `url-with-password` the connection strings; `http-basic-auth-header` and `http-bearer-auth-header` were added to `tools/secret-scan` the same day, each with a planted sample in `--self-test`, which passes, and a canary that names the rule when broken.

**1. Challenge.** The repository is **public** (`gh api repos/ealcober/ai-sentinel`:
`"visibility":"public"`). The review of 2026-12-22 found:
- no credential in the tree or in any commit on any ref (`tools/secret-scan/secret-scan.sh`
  `--tree`, `--staged` and `--history`: `PASS`);
- GitHub **secret scanning** and **push protection** enabled; **non-provider patterns** disabled;
- the previous repository, `ealcober/AI-SYSTEM-MONITOR`, private;
- no `.env`, key or credential file ever tracked;
- no personal path in the tree beyond the hostname `pop-os` in three example outputs;
- the `.docx` files under `docs/research/` with no author metadata.

What is missing is enforcement. The scanner runs when somebody remembers. `.gitignore` covers
`.env*` and key files, but not `settings.local.json`, `.mcp.json`, `.netrc`, `.npmrc`, `.pypirc` or
SSH private keys by name, all of which `secret-scan` treats as credentials.
- **Harm today:** none; every scan is clean.
- **Bias:** optimistic. "Clean today" is not a guard.
- **Falsified by:** a commit carrying a planted credential that the pre-commit hook lets through.

**2. Verification.** Safe and within `I-27`: everything runs locally, and GitHub's scanning is a
repository setting, not a workflow, so it bills nothing. **BLOQUEO:** one owner action, and one
claim to check first. Is *non-provider patterns* free for a public repository? If yes, the owner
enables it in *Settings → Code security*.

**3. Implementation.**
- `xtask/src/gate.rs`, `toolchain_steps` (`:108`), gains a step beside `cargo deny`:
  `tools/secret-scan/secret-scan.sh --staged` at level `commit`, and `--history` at level `pr`.
  Each is `PASS` on exit 0, `FAIL` on 1, and on 2 `FAIL` with the usage message, never `SKIP`.
- `.gitignore` gains a commented block for `settings.local.json`, `.mcp.json`, `.netrc`, `.npmrc`,
  `.pypirc`, `id_rsa*`, `id_ed25519*`, `id_ecdsa*` and `id_dsa*`, matching the scanner's
  `RISKY_NAMES`.

**4. Tests.**
- `secret-scan.sh --self-test` stays the scanner's own proof, and the gate runs it at level `pr`.
- New, in `xtask`: `the_secret_scan_step_fails_on_a_finding`, with the step pointed at a temp repo
  holding a planted sample.
- Acceptance: `cargo xtask gate --level commit` lists `PASS secret-scan --staged`, and a commit with
  a planted `.env` is refused by the hook. That canary runs after the work is committed, so undoing
  it costs nothing.

**5. Documentation.** `tools/secret-scan/README.md` gains *"run by the gate"*. CLAUDE.md's *Build
and verify* block already lists the scanner. SECURITY.md gains one line naming the scanner and
push protection. CHANGELOG *Added*.

## Point 10 — ADR-11 records the attempts, and the last recording waits for point 4

**Estado:** AMPLIADO

**Decided 2026-12-22 by the owner:** amend ADR-11, as recommended in 2.

**1. Challenge.** ADR-11 permits one re-record and says the next one needs it superseded.
- Attempt 2 loaded the sensor and recorded no action.
- Attempt 3 recorded a full session that no code can attribute, and the WAL cannot be repaired:
  point 2's parents are gone with the processes.

The exception is spent on two loads that a guest could have saved (point 4).
- **Harm today:** none. The decision record is incomplete.
- **Bias:** toward an exception extended silently, which is what ADR-10 and ADR-11 exist to
  prevent.
- **Falsified by:** ADR-11's text already covering a further recording. It does not.

**2. Verification.** **BLOQUEO:** the owner decides whether one final recording is permitted.
**Recommended:** amend ADR-11 rather than write ADR-12. The amendment records attempts 2 and 3 with
their causes, defines a recording as *a session the sensor observed and the recorder could
attribute*, and permits **one** final recording **only after point 4 prints `attribution: PASS` in
a guest**, so the host is used to record and never again to discover.

**3. Implementation.** An *Amendment — 2026-12-22* section in ADR-11, before *Consequences*, with the
two attempts (the figures above) and the condition. The status line becomes *"Accepted, amended
2026-12-22"*. Attempts 2 and 3 keep their WALs on the owner's machine, never committed.

**4. Tests.** Docs only. Acceptance: `cargo xtask verify-docs` passes.
`grep -c "attribution: PASS" docs/adr/11_*.md` ≥ 1.

**5. Documentation.** ADR-11. STATE's `F0.ASSET.02` entry. `docs/20` point 9.

## Point 11 — The final recording and the close of `F0.ASSET.02`

**Estado:** AMPLIADO

**Depends on:** points 1–4, and 10's decision.

**Procedure:** `tools/reference-recording/` as its README states: `pin`, `smoke`, `start`,
`session`, `stop`, `seal`.

**Prediction, written before measuring:**
- the session registers;
- `FileOpen` in the tens of thousands;
- `attributed` > 0 and the majority of actions inside tool calls;
- `unattributed` includes the agent's own opens between calls and each hook's loader opens;
- `parents_unknown` small next to the total;
- no Landlock denial under `--scope /`.

**0 attributed means one of points 1–4 did not hold in the real topology**, and the recording is
not sealed.

**Closing**, one commit:
- the fixture;
- ADR-11 marked expired;
- `I-12` linked to ADR-11 in `docs/ai/invariants.md`;
- STATE: `F0.ASSET.02` to Done;
- CHANGELOG;
- `docs/20` points 9 and 10 closed.

Then GATE F2.

---

## Order and measurements

1. Points 6, 7 and 9 are independent and small. Point 5 waits for the owner.
2. Points 1, 2 and 3, then point 4 in a guest. Point 4's two numbers, `attribution` and
   `parents_unknown`, are the batch that decides whether 10 and 11 may proceed.
3. Point 8 is documentation and can go with any of them.

## Fallen claims, with their lesson

- *"Attribution works"* (README, status table): true for supervised opens, false for sensor
  events. Lesson: a join verified on one producer's events is not verified for another producer.
- *"Ingest fills `ppid` from `/proc/<tgid>/status`"* (`main.rs:185`): no code does. Lesson: a
  comment that names work elsewhere is a claim, and it needs a test that fails without that work.
- *"The majority of actions attributed"* (my prediction for attempt 3): 0. Same lesson as the
  first.
- *"`start` waits for the daemon"* (my script): it waited for a file. Lesson: readiness is what
  the component says, never the existence of an artefact it may have left behind.

## Register of claims not verified

- How many short-lived processes exit before their first event is drained (point 2). Point 4
  measures it.
- ~~Whether GitHub's *non-provider patterns* scanning is free for a public repository (point 9).~~ **Not confirmed** by GitHub's documentation, and so treated as not free; point 9 covers the patterns locally.
- That no consumer of `ts_ns` reads it as epoch time (point 1). The `grep` in point 1's
  verification settles it before the change.
