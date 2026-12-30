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

**Estado:** AUDITADO

**Implemented 2026-12-22.** `platform::boot_ns()` reads `CLOCK_BOOTTIME` and the declaration and supervised-open paths call it. The `ts_ns` consumers were checked first, as 2 says: `record.rs` compares relative times, `forensicd` prints the raw value, and `ring.rs` stamps a gap. None reads epoch time. `a_declaration_is_stamped_on_the_boot_clock` and `sensor_shaped_events_are_attributed` pass, `test-skeleton` passes, and plan §3.3 names the one clock.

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

**Estado:** AUDITADO

**Implemented 2026-12-22.** `ParentCache` in `crates/aisme-linux/src/sensor.rs` fills `ppid` at the drain with no allocation; `ParentCounts` reaches the daemon's run summary through `SessionSensor`. `cargo test -p aisme-linux parent`: 3 passed then, 5 since point 17 added two; `verify-budgets`: PASS. The BPF comment at `main.rs:185` names the fill and plan `F2.WS.02` carries it.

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
  upgrade path, not done. Point 17 takes that path, through `task_newtask` rather than
  `sched_process_fork`, under `ADR-12`.

**3. Implementation.**
- In `crates/aisme-linux/src/sensor.rs`, the drain loop (`:337`, before `out.push`) fills `ppid`
  when it is 0. The source is a `ParentCache`, a fixed array of `(tgid, ppid)` with 4096 slots,
  allocated in `start` and replaced in round-robin order.
- `/proc/<tgid>/stat` is read into a 512-byte stack buffer, and the parent is parsed as the fourth
  field after the last `)`. The command name may itself contain `)`.
- A process that is gone, or a line that does not parse, leaves 0, which is the documented "the
  producer did not have it". It is counted in `ParentCounts`, which the daemon prints in its run summary
  (`sensor: N event(s) given their parent from /proc, M without one`); M is
  `parents_unknown` below. It is shared the way `SessionWatch` is, because the frozen
  `Sensor` trait has no place for it (`ADR-08`). A counter nobody reads may as well
  not exist. *Corrected during implementation:* the plan had the counter reported
  "where `AISME_DROPS` already is", but nothing in user space reads `AISME_DROPS`:
  `grep -rn AISME_DROPS crates/aisme-agentd crates/aisme-linux/src` finds only the
  map's definition.
- The BPF comment at `main.rs:185` is rewritten to name the function that does the fill, and the
  commit says so.

**4. Tests.**
- New, in `aisme-linux`: `the_parent_is_read_from_proc_stat`. It spawns a child and checks that
  its `ppid` reads back as this test's pid.
- New: `a_command_name_with_a_parenthesis_parses`, on the parser with a literal line such as
  `123 (a) b) S 45 …` → 45.
- New: `a_vanished_process_has_no_parent_and_is_counted`, named so the acceptance
  filter below matches it.
- The `I-22` allocation test (`F1.RT.03`) keeps passing, with the fill on its path.
- Acceptance: `cargo test -p aisme-linux parent`, 3 passed (5 since point 17's two tests); `cargo xtask verify-budgets` passes.

**5. Documentation.** The BPF comment as above. Plan `F2.WS.02`'s row names the function. CHANGELOG
*Fixed*. The fork-tracepoint upgrade becomes one sentence under F3 in the plan.

## Point 3 — `seal-trace` can only write the committed fixture

**Estado:** AUDITADO

**Implemented 2026-12-22.** `--out <dir>` goes through `target_dir`, which copies the fixture's manifest in as the template when the directory has none. `cargo test -p xtask seal`: 7 passed, including `seal_into_another_directory_leaves_the_fixture_alone`. Annex H's comment and the plan row name the flag; `annex_h.rs`'s comment, which named ADR-10, now names ADR-11.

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

**Estado:** AUDITADO

**Passed, run 4, 2026-12-22** (ubuntu-24.04, kernel 6.8, `aisme-agentd` `dae02b8672b5`, after points
16–19). The verdicts, verbatim:
- `sensor: 97 event(s) carried their parent from the kernel, 1 given theirs from /proc, 0 without one`
- `run: final drain: 0 event(s) in 1 tick(s)`
- `resolver: 0 path(s) under the daemon's own /proc`
- `tool calls: 1 · attributed: 35 of the tool's 34 open(s) · ambiguous: 0 · unattributed: 63`
- `attribution: PASS`

The one parent from `/proc` is the supervisor's (tgid 1058, created outside the session). The 35th
attributed open is the end hook's own `/proc/self/maps` (point 23). The 63 unattributed are the
start hook's own open, the agent shell's, the supervisor's and the probe's: none falls inside the
declared call. Pasted into STATE's Done table.

*Earlier runs, kept for the record:*

~~**BLOQUEO:**~~ *(resolved by run 4 above)* the guest run itself, which the owner launches: `cargo xtask vm run ubuntu-24.04 --with-dist -- "$(cat tests/scenarios/f0_asset02_attribution.sh)"`. It must print `attribution: PASS`. The scenario exists, and its mechanics were dry-run on the host with the sensor taken out (no BPF loaded). The daemon was ready on its `ipc: serving` line, the session registered, the hook's two payloads landed (`1 tool call`), the summary parsed, and with no sensor the verdict was the expected `FAIL … did not meet` with the WAL head. The declarations in that WAL carry `ts=21993712683941`, the boot clock, which shows point 1 end to end through the real binaries. Found by the dry run and fixed: the binary path inside the agent shell was unquoted, so a path with a space split.

**Guest runs, 2026-12-22**, on the same binaries (`aisme-agentd` `05c0ffdc9269`):
1. `tool calls: 0`, 10 opens, all with a parent. No declaration reached the WAL, and no open
   after the agent shell's start did either. Explained by points 17 and 18.
2. With a socket probe added *before* the hook: `attribution: PASS`, `attributed: 1`, 88 of 98
   opens without a parent.
3. With the probe moved *after* the hook and the WAL printed with `ppid`: `attribution: PASS`,
   `attributed: 1`. The tool's own opens, 34 of them (the `sh` and the `cat`, seq 12–45), all
   read `ppid=0` and none was attributed. The one that counted was a hook's. All 88 opens after
   seq 10 were written in **one** tick, after the two declarations, which arrived between seq 11
   and seq 12: the loop did not tick for at least 37 ms (point 17).

Both PASS verdicts are void. The implementation checked `attributed ≥ 1`, where step 4 below asks
for the `cat`'s open to carry the token (point 16). The scenario now requires every open between
the two declarations, less the end hook's own, to be attributed.

*Corrected during implementation:* step 3 below planned `cargo xtask seal-trace … --out` inside the guest. The guest has no cargo; `--with-dist` stages every workspace binary except `xtask` (`xtask/src/vm.rs`, `build_dist_static`). The scenario therefore runs `aisme-agentsim --to-trace`, which recovers the trace with the same `record::from_events` that `seal-trace` uses, and computes `attributed` as actions − tool calls − unattributed − ambiguous.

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

**Estado:** AUDITADO

**Implemented 2026-12-22.** `register` (`crates/aisme-cli/src/run.rs`) refuses, when `AISME_AGENTD_SOCKET` is set, both a connect failure and a refused registration. Run separately, because `cargo test` takes a single filter (*corrected:* the acceptance line below names two): `cargo test -p aisme-cli --test session -- explicit_socket` passes 1 and `-- no_socket_configured` passes 1, and neither skipped (`--nocapture` printed no `SKIP`). *Corrected:* a refused session leaves its empty cgroup until somebody removes it, exactly as the existing `--trap-openat` refusal does, because `aisme run` enters the cgroup before it registers; the tests remove it with `release`. `tools/reference-recording/rec.sh`'s smoke phase now removes the variable instead of pointing it at nothing. README *Monitor an agent* states the rule.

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

**Estado:** AUDITADO

**Implemented 2026-12-22.** The session line, the Landlock line and the `ended:` summary go to stderr. Every banner reader in `crates/aisme-cli/tests/session.rs` reads stderr: the helper `release`, the session-line lookup, and the four `ended:` lookups (six `release` call sites, not the four the plan counted). `nothing_to_run_is_refused_without_creating_a_session` checks for the session line on stderr, where its absence still means something. New: `the_supervised_commands_stdout_is_untouched`, where stdout is exactly `hi\n`. `cargo test -p aisme-cli`: all pass.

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

**Estado:** AUDITADO

**Implemented 2026-12-22.** `serve_with` records each bound socket's `(dev, ino)` in `BOUND`. On a clean exit, `ipc::remove_own_socket` removes the path only while it still names that socket; it is called from `finish`, which also prints point 2's line. `finish` was extracted because the additions pushed `run_slice` past clippy's 100-line limit, and the limit was kept. `cargo test -p aisme-agentd --test stop`: 4 passed, including `a_clean_exit_removes_its_own_socket_and_no_other`. Writing that test exposed point 14.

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

**Estado:** AUDITADO

**Implemented 2026-12-22.** `docs/design/01_permission-model.md` §5.1 carries a *Shipped candidates* table, whose first row is this pattern with its figure. No code changes.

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

**Estado:** AUDITADO

**Implemented 2026-12-22**, as the new task `F0.GATE.09` (plan row added, since task ids are append-only). `toolchain_steps` (`xtask/src/gate.rs`) runs `secret_scan` with `--staged` at level `commit`, and with `--history` and `--self-test` at level `pr`; exit 1 and exit 2 are both `FAIL`. `.gitignore` names the credential files by name. SECURITY.md and the tool's README say the gate runs it. `cargo test -p xtask the_secret_scan_step`: 1 passed. *Ordering note:* the plan put the planted-`.env` canary through the real hook after the commit; the unit test already plants one in a throwaway repository and sees the step fail, so the hook canary stays a post-commit check.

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

**Estado:** AUDITADO

**Implemented 2026-12-22.** ADR-11 carries an *Amendment* that records attempts 2 and 3 with their causes (points 1, 2, 5, 7 and 14), the definition of a recording, and one final recording permitted only after point 4's `attribution: PASS`. `grep -c "attribution: PASS" docs/adr/11_*.md` → 1.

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

**Estado:** AUDITADO

**Sealed 2026-12-22**, attempt 5 under ADR-14: `PASS seal-trace: 65554 entries (38 tool calls) ·
attributed 14774 · ambiguous 7963 · unattributed 42779 · sha256 52bba844c6efcaf9c5a3eb8e48872ffb85d840eb3433952d20b7243584e9087d`,
the same hash as the dry seal. That is version 1.0.0; version 1.2.0 derives the same recording again under
point 40's rule. The procedure is `tools/reference-recording/`: its smoke phase
removes `AISME_AGENTD_SOCKET` (point 5), its readiness is the `ipc: serving` line (point 14), and
`seal-trace --out` serves a dry run (point 3).

**Depends on:** points 1–4, and 10's decision. **Since attempt 4, also on points 28–31.**

**Attempt 4, 2026-12-22, pinned at `eeff1be`, not sealed.** `rec.sh stop`:
- `48850 event(s) drained`, `WAL: 48850 lines`, 48 778 `FileOpen`, 72 `ToolCall` (36 calls);
- `0 without one`;
- **`1375 event(s) dropped in the kernel`**;
- `session: 118s`.

`aisme-agentsim --to-trace` on a copy of the WAL: **36 tool calls, 0 attributed, 48 778
unattributed**, 288 of them the harness's. `seal` refuses it on the drop count, and `seal-trace`
would refuse it on the attribution.

Both causes are measured from its own WAL:
- **The hook topology.** Point 28: every `aisme declare` runs under a `sh -c` that Claude Code
  spawns, so the recorder's sibling rule never meets a tool's process.
- **The loop.** Point 30: a 39 254 µs tick drained a full 512-event batch, and an 819-event ring
  cannot hold what arrives meanwhile.

The owner moves the WAL aside as `discarded-4`, as attempts 1–3 were, on their own machine and
never committed (`rec.sh start` refuses a non-empty `wal`). Once point 28 is implemented, it is
re-processed offline as that point's acceptance.

**A null load, 2026-12-22, pinned at `197e589`:** `start` and `stop` ran back to back, because they
were pasted as one block, so there was no session. The output read `stopped by signal after 84
tick(s)`, `0 event(s) drained`, `session: 0s`. By the definition ADR-14 inherits (a recording is a
session the sensor observed **and** the recorder could attribute), this is not a recording. It is
kept as `discarded-5`, a host sensor load of 84 ms recorded as such.

**Attempt 5, 2026-12-22, pinned at `197e589`, under ADR-14.** `rec.sh stop`:
- `65589 event(s) drained` and `WAL: 65589 lines`; 65 516 `FileOpen`, 73 `ToolCall`;
- `0 without one`;
- **`sensor: 0 event(s) dropped in the kernel`**, which is condition 3;
- `run: longest tick 45858 µs` with a full batch, absorbed by the 4 MiB ring;
- `run: resolver 314836 µs in 41422 kernel lookup(s), longest 5522 µs`, so the resolver is not
  the stall;
- `session: 252s`.

Recovered: 38 tool calls, **14 774 attributed** (22.6 %), 7 963 ambiguous (parallel tool calls),
438 harness, 8 819 agent, 2 background.

The first `seal` failed: `OutOfOrder { line: 24059 }`. The WAL is not in time order, and the trace
format is (point 38). A dry seal into a scratch directory then passed, with sha256 `52bba844…`.
The fixture is the real `seal` of this WAL.

**The sealed fixture, read before committing:** `trace.txt` is 65 563 lines and 4 064 602 bytes;
`grep -c /`, the owner's user name and `home` each give 0; its intents are `Bash` 34 and `Read` 4.
The manifest carries `agent = "Claude Code 2.1.356"`, `model = "opus"`, `repository_commit =
"197e589…"`, `wallclock_seconds = 252` and the three counts. `seal`'s hash is
`assets::content_hash` (each file's path, a NUL, then its bytes, `manifest.toml` excluded), so it
differs from the file's plain `sha256sum` by design.

**Measured against the prediction:**
- the session registered; `FileOpen` 65 516, in the tens of thousands; `attributed` > 0; `0
  without one`; no Landlock denial under `--scope /`: all held;
- *"the majority of actions inside tool calls"* did not hold, as in attempt 4 (see *Fallen
  claims*). Split from the WAL by a read-only script: 23 051 opens by the agent's children while a
  call was in flight, 26 236 by them while none was, 8 819 the agent's own, and 7 410 from
  processes outside the agent's subtree. Of the 26 236, 18 971 come from one child, the MCP server
  Claude Code starts at launch (the same count as attempt 4);
- all 14 774 attributed opens belong to the 34 `Bash` calls and none to the 4 `Read` calls, which
  Claude Code runs inside its own process. Point 40 reads this.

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
- ADR-14 marked spent, and ADR-10 and ADR-11 expired;
- `I-12` linked to all three in `docs/ai/invariants.md`;
- STATE: `F0.ASSET.02` to Done;
- CHANGELOG;
- `docs/20` points 9 and 10 closed.

Then GATE F2.

## Point 12 — An unknown parent erased a known one in the recorder

**Estado:** AUDITADO

**Emerged during implementation**, as a blocker for points 2 and 11.

**1. Challenge.** `record::from_events` built its parent map with
`parents.insert(event.tgid, event.ppid)`. A later event of the same process with `ppid = 0`
therefore overwrote a parent an earlier event carried. Point 2's drain gives exactly such events,
for a process that exited before `/proc` was asked.
- **Harm today:** yes, once point 2 is in. A chain broken by one late unknown parent leaves the
  rest of that process's actions unexplained.
- **Bias:** conservative. It is an absence read as a value.
- **Falsified by:** a recording where a process's events carry a known parent and then 0, and its
  actions are still attributed.

**2. Verification.** Safe: 0 is documented as "the producer did not have it" (`main.rs:185`).

**3. Implementation.** The first non-zero parent seen for a `tgid` is kept, and a 0 never replaces
it (`crates/aisme-agentsim/src/record.rs`, `from_events`).

**4. Tests.** New: `an_unknown_parent_does_not_erase_a_known_one`. Without the change, `cat`'s
link to the shell is cut and 1 action is attributed; with it, 3 are.
`cargo test -p aisme-agentsim`: 30 passed.

**5. Documentation.** The comment at the change. CHANGELOG *Fixed*.

## Point 13 — `register`'s documentation is attached to `json_string`

**Estado:** AUDITADO

**Implemented.** The block moved, unchanged, to directly above `fn register` in
`crates/aisme-cli/src/run.rs`. `json_string` keeps its own. Acceptance, as written: after `cargo doc
-p aisme-cli --no-deps --document-private-items`, `fn.register.html` has 2 matches of "Register the
session" and `fn.json_string.html` has 0.

**Emerged during implementation, not blocking, not implemented.**
`crates/aisme-cli/src/run.rs`: the doc comment that explains `register` sits directly above
`json_string` and ends in `json_string`'s own one-line summary, so rustdoc gives `register`'s text
to the wrong function. Rule 5 forbids fixing it in passing.
- **Harm today:** a reader of the generated docs is misled.
- **Bias:** none on behaviour.
- **Falsified by:** `cargo doc` showing `register`'s text on `register`.
- **Fix:** move the block to above `fn register`, leaving `json_string` its own summary.

**1. Challenge.** Verified in `crates/aisme-cli/src/run.rs` as it stands. Lines 214–233 are
`register`'s documentation: what it does, why every session registers, and its `# Errors`. Lines
234–240 are `json_string`'s, and `json_string` is defined at 241. Rustdoc attaches every `///` line
to the next item, so both blocks document `json_string`, and `register` (line 259) has none. The
helper was inserted between the comment and its function by `faee8d4` (2026-09-15). The simplest
fix is to move the block. Nothing needs rewording.
- **Harm today:** a reader of the generated docs, or of the source, is told `json_string` registers
  sessions.
- **Bias:** none on behaviour.
- **Falsified by:** `cargo doc` showing `register`'s text on `register` and not on `json_string`.

**2. Verification.** Safe: comments only, no code moves.

**3. Implementation.** The block from `/// Register the session with \`agentd\`, and keep the
connection.` through `/// never had, and the cost of no daemon there is a directory left behind.`
will be cut from above `json_string` and pasted directly above `fn register(`, unchanged.
`json_string` keeps the block that starts `/// One JSON string body, escaped.`

**4. Tests.** None behavioural. **Acceptance:** `cargo doc -q -p aisme-cli --no-deps
--document-private-items`, then `grep -c "Register the session" target/doc/aisme/run/fn.register.html`
prints at least 1, and the same `grep` on `target/doc/aisme/run/fn.json_string.html` prints 0.

**5. Documentation.** None beyond the move.

## Point 14 — `ipc: serving` was printed before the socket was bound

**Estado:** AUDITADO

**Emerged during implementation**, as a blocker for points 4, 5 and 7, and for
`tools/reference-recording`.

**1. Challenge.** `main.rs` printed `ipc: serving <path>` and only then spawned the thread that
binds the socket. Measured: a client that connected the moment it read the line got `NotFound`.
After attempt 2, that line became the readiness signal everywhere: `rec.sh start`, the guest
scenario, and point 7's own doctrine. With point 5, a client connecting in that window is
refused.
- **Harm today:** yes. It is a race on the exact signal adopted to remove a race.
- **Bias:** optimistic. It says ready before it is.
- **Falsified by:** a connection made immediately after the line succeeding, every time.

**2. Verification.** Safe. The line moves to the serving thread, after `bind`, and keeps its exact
text, so every reader keeps working.

**3. Implementation.** `serve_with` (`crates/aisme-agentd/src/ipc.rs`) prints the line right after
the bind. The two prints in `main.rs`, in the `--run` path and the standalone `--serve-ipc` path,
are gone, with a comment saying who prints it.

**4. Tests.** New: `the_serving_line_comes_after_the_bind`, in `crates/aisme-agentd/tests/stop.rs`:
connect the moment the line is read; the connection succeeds. The second half of point 7's test
failed with `NotFound` under the old order. `cargo test -p aisme-agentd --test stop`: 4 passed.

**5. Documentation.** The comment at the print. `tools/reference-recording/README.md` already
names the line as readiness, and that is now true. CHANGELOG *Fixed*.

## Point 15 — Plan citations by line number drift, and only task-anchored ones are checked

**Estado:** AUDITADO

**Implemented.**
- **The tool**, `tools/plan-citations/` (`rewrite.py` and its README), rewrote **46** citations.
  That is three more than the 43 counted while amplifying, which matched four digits only:
  `docs/10`, `docs/12` and `docs/20` hold one three-digit citation each.
- **`verify-docs`** gains `no document cites the plan by a bare line number`, and
  `task_citations_resolve` reads `docs/`, `docs/ai/`, `docs/adr/` and `docs/design/`. Both
  pass, and the wider read finds no stale anchored citation.
- **Tests:** `a_bare_plan_citation_is_refused` and `citations_in_subdirectories_are_checked`, 1
  passed each. A file planted with a bare citation makes `verify-docs` FAIL, and removing it
  restores PASS.
- `grep -rEc "plan \`?:[0-9]{4}"` reports 0 outside `docs/research/`.

*Corrected during implementation:*
- The tool is Python, not shell: it runs `git log` and `git show` per citation and parses the
  output.
- **Measured on its first dry run:** `git blame` resolved citations against the last commit that
  touched the line. STATE:287 came out as `F0.GATE.05`, because that line was edited today. The
  tool uses the oldest commit that added the citation (`git log --follow -S`).
- A task merely mentioned on the cited line is not the citation's target: only a task's row is.
- Four citations (`docs/14`, `docs/15` and two in `docs/17`) said "the recording" but pointed at
  `F0.GATE.07`'s row when they were written. The tool reproduces that faithfully, and they were
  corrected by hand to `F0.ASSET.02`, from their sentences. The README says its output must be
  read.
- CLAUDE.md's Conventions name the anchored form.

**Emerged during implementation, not blocking, not implemented.** The plan grows, and every line
added shifts what an informal `plan :NNNN` citation points at. `verify-docs` checks a citation that
sits next to its task id (`` `F2.WS.02` row (`:1633`) ``). It does not check a bare `:1360`: 15 of
those in `docs/10`, `docs/14`, `docs/15`, `docs/17`, ADR-10, STATE and CHANGELOG already pointed
at `F0.GATE.05` instead of `F0.ASSET.02` before this plan ran. This plan's own inserts
moved the 18 `:1370` citations, which were correct until then, and they were moved to `:1373` in
the same change. The 12 anchored ones were moved too, and `verify-docs` confirmed them.
- **Harm today:** a reader following a bare citation lands on the wrong row.
- **Bias:** none on behaviour; misleading navigation.
- **Falsified by:** a check that resolves every `plan :NNNN` and finds none stale.
- **Fix, to choose:** cite rows by task id instead of line, or extend the `verify-docs` check to
  bare `:NNNN` citations of the plan.

**1. Challenge.** Measured on 2026-12-22: **43** bare plan citations (`plan :NNNN` or
``plan `:NNNN` ``) in 12 documents. They are, in descending count, `docs/10`, STATE, `docs/06`,
CHANGELOG, `docs/20`, `docs/21`, `docs/15`, `docs/17`, ADR-11, `docs/14`, `docs/11` and `docs/05`.
`verify-docs` checks only the anchored form (`task_citations_resolve`,
`xtask/src/docgate.rs:642`), and only in top-level `docs/*.md`: its directory list is `["docs"]`,
so STATE (`docs/ai/`), the ADRs and `docs/design/` are never read. Choosing between the two fixes
the point offers:
- Dropping line numbers everywhere loses the one thing the anchored form gives, a check that can
  fail.
- Anchoring every citation keeps the check, and a task id is stable (task IDs are append-only, per
  CLAUDE.md).

So every bare citation becomes anchored, or becomes a section reference when the line it meant
names no task. A new check refuses the bare form, so the count stays at 0. The target of each
citation is **what the plan said at that line when the citation was written**. That is a
measurement (`git blame` gives the commit; `git show <commit>:docs/01_phase5_implementation_plan.md`
gives the line), not a guess.
- **Harm today:** a reader following a bare citation lands on the wrong row: 15 `:1360` already did.
- **Bias:** none on behaviour; misleading navigation.
- **Falsified by:** a bare citation surviving `verify-docs`.

**2. Verification.** Safe: documentation and one read-only check. The rewrite is mechanical, but
historical documents are touched, so every change is a citation and nothing else. The diff is
reviewed for that before committing.

**3. Implementation.**
1. **`tools/plan-citations/`** (`README.md` plus `rewrite.sh`, commented, root from
   `git rev-parse`; CLAUDE.md's rule for script tools). For each bare citation in `docs/**/*.md`
   (not `docs/research/`), it takes the line's commit from `git blame --porcelain` and reads the
   plan at that commit, at the cited line.
   - If that line names a task id (`` `F<n>.<AREA>.<nn>` ``), the citation becomes
     `` `TASK` row (`:M`) ``, where `M` is the line of that task's row today.
   - If it names none, the citation becomes `plan §<number of the nearest heading above it>`, with
     no line number.

   It prints every rewrite it makes (`file:line old → new`) and changes nothing with `--dry-run`.
2. **`xtask/src/docgate.rs`:**
   - `task_citations_resolve` reads `docs/`, `docs/ai/`, `docs/adr/` and `docs/design/`.
   - A new check, `no bare plan line citations`, fails on the regex
     ``plan `?:[0-9]{3,4}`?`` outside `docs/research/`, naming file and line.
   - Both are registered beside the existing checks in `verify-docs`.
3. Run the tool, read its output, commit the rewrite with the check.

**4. Tests.** New, in `docgate.rs`:
- `a_bare_plan_citation_is_refused`: a test body holding the bare form (the word *plan* and a
  four-digit line after a colon) gives one finding; the anchored form gives none.
- `citations_in_subdirectories_are_checked`: a stale anchored citation in a file under a
  `docs/ai`-shaped directory is reported. The directory walk is a parameter, so the test passes a
  temporary tree.

**Acceptance:**
- `cargo test -p xtask bare_plan_citation` reports 1 passed.
- `cargo test -p xtask citations_in_subdirectories` reports 1 passed.
- `cargo xtask verify-docs` PASS.
- `grep -rEc "plan \`?:[0-9]{4}" docs --include=*.md` reports 0 outside `docs/research/`.

**5. Documentation.** `tools/plan-citations/README.md`. CLAUDE.md's Conventions gain one line: plan
rows are cited as `` `TASK` row (`:N`) ``, which `verify-docs` checks, and never as a bare line.
CHANGELOG *Fixed*.

## Point 16 — The guest scenario passed on any single attributed action

**Estado:** AUDITADO

**Emerged from the guest runs.** Point 4's step 4 asks that the `cat`'s open of `/etc/hostname`
carry the declared token. The implementation checked `attributed ≥ 1`, and the guest printed PASS
twice with none of the tool's 34 opens attributed: the one that counted was a hook's own.
- **Harm today:** yes. The scenario gates point 11, the single recording ADR-11 allows.
- **Bias:** optimistic.
- **Falsified by:** a PASS whose WAL shows a tool open with `ppid=0` left unattributed.

**Implemented** in `tests/scenarios/f0_asset02_attribution.sh`. The expected opens are counted
from the WAL itself (`forensicd --tail`, now with `ppid=`): every open between the start and the
end declaration, less the end hook's own. PASS needs `attributed ≥ expected ≥ 1`. The trace
carries a hash of the arguments and not the path, so the WAL is the only place that says which
open was the tool's. Checked on an excerpt of run 3's WAL: 2 expected, which is correct for the
excerpt (seq 12 and 45 in the window; the end hook and the probe outside it). Also: the probe
runs last, so the hook keeps Claude Code's timing; the daemon's summary lines are printed; the
WAL is tailed once, because `--tail --once` advances its cursor.

## Point 17 — The WAL's fsync runs in the hot loop, so the drain lags

**Estado:** AUDITADO

**Implemented, host half.** The steps below, as written: `CLONE_THREAD` and `is_new_process` in
`aisme-ebpf-common`; `AISME_PARENTS`, `task_newtask` and `parent_of` in `aisme-ebpf`; three programs,
`ParentCounts::kernel` and `ParentCache::fill` in `aisme-linux`; the three-source summary line; the
attach line; the `task_newtask` block in `vm probe`; `ADR-12`; the plan's scope table and `F2.WS.02`
row; README; CHANGELOG. Measured:
- `cargo test -p aisme-ebpf-common new_process`: 1 passed.
- `cargo test -p aisme-linux parent`: 5 passed.
- `cargo xtask build-ebpf`: PASS. The object has a `task_newtask` function in its `tracepoint`
  section and an `AISME_PARENTS` map (`readelf -s`).

**Guest half, measured 2026-12-22:**
- Step 3 holds: `task_newtask_offset pid = 8  MATCHES` and `clone_flags = 32  MATCHES` on 5.4
  (`5.4.0-216-generic`) and on 6.8 (`6.8.0-138-generic`).
- Step 5 holds: point 4's run 4, `0 without one`, `attribution: PASS`.
- Step 4 is refuted as written. `--load-sensor` on 5.4 is `REFUSED` at `AISME_EVENTS`: no
  `BPF_MAP_TYPE_RINGBUF` below 5.8. F2's scope already excludes those kernels (the perf-buffer
  fallback is `F3.PT.*`), so the refusal is the one F2 is meant to give, and it judges nothing about
  `task_newtask`. The oldest kernel F2 supports in the VM matrix is debian-11 (5.10). Loading the
  three-program object there is the check step 4 meant. It is open, and it does not block point 11,
  whose host runs 7.2.15.

 *Corrected during implementation:* step 4 below names two existing tests as
reading `snapshot()`. Only `a_vanished_process_has_no_parent_and_is_counted` does
(`crates/aisme-linux/src/sensor.rs`); `the_parent_is_read_from_proc_stat` calls `read_parent`.

**Emerged from the guest runs.** `WalSink` fsyncs once per tick that wrote anything
(`crates/aisme-agentd/src/wal.rs:9-12`), on the loop's own thread. The comment at the loop
(`crates/aisme-agentd/src/main.rs`, "Nothing in the loop blocks") is false. Measured with the new
`run: longest tick` line, on the host with no sensor: **17 429 µs** for a tick with one event,
against a 1 ms budget. In the guest the loop stalled for at least 37 ms (point 4, run 3). While
it stalls, short-lived processes exit, and the drain's `/proc` read finds nothing: 88 of 98
opens without a parent, including every open of the tool.
- **Harm today:** yes. It voids attribution for exactly the processes a tool call is made of, and
  delays every event behind a disk round trip.
- **Bias:** conservative for attribution (unattributed rather than misattributed). Optimistic
  about the loop's latency, which `main.rs` claims and does not have.
- **Falsified by:** `longest tick` under the budget in a guest run with the sensor. Since the
  owner's decision below, this is point 20's falsifier. This point's own is in its challenge.
- **To decide, with an ADR,** because it touches durability (`F1.RT.05`):
  1. fsync off the loop (group commit on a timer or a writer thread), which keeps one tick's
     events at risk;
  2. the parent taken in the kernel, at fork (`sched_process_fork` gives parent and child with
     no CO-RE) or at the event (`bpf_get_current_task`), so drain latency stops mattering. The
     challenge below chooses `task_newtask`.

  The two are not exclusive. 2 fixes attribution under any load, and 1 fixes the loop.

**Owner's decision, 2026-12-22:** 2 first, here. 1 becomes point 20, with its own ADR, afterwards.
This point is therefore the parent taken in the kernel. The loop's latency is point 20's.

**1. Challenge.**
- **Why the kernel and not a faster drain.** A drain racing `exit` loses whenever a process lives
  less than one drain period. The tool's `sh` and `cat` lived about 1.6 ms (seq 12 to 45), and the
  loop's best period is 1 ms. Point 20 alone narrows the race and leaves it open. A parent written
  when the child is created cannot be lost to exit.
- **Which hook.** The plan names `sched_process_fork` for F3 (`F2.WS.02` row). Two measured facts
  choose `task:task_newtask` instead:
  1. In the host kernel's headers (`/usr/src/linux-headers-7.2.15-76070215/include/trace/events/sched.h`),
     `sched_process_fork` declares `parent_comm` and `child_comm` with `__string`, a 4-byte
     `__data_loc`. Its fixed offsets then depend on the kernel's version of that header, which the
     program cannot follow without CO-RE.
  2. `sched_process_fork` fires for threads too, and its record cannot tell a thread from a
     process. Thread entries would evict process entries from a bounded map under a build's
     thread pools.

  `task_newtask` (`include/trace/events/task.h`, same headers) has a fixed layout: `pid_t pid`,
  `char comm[TASK_COMM_LEN]` with `TASK_COMM_LEN = 16` (`include/linux/sched.h:325`), `u64
  clone_flags`, `short oom_score_adj`. That puts `pid` at 8 and `clone_flags` at 32 (8 + 4 + 16 =
  28, aligned to 8). `CLONE_THREAD` in `clone_flags` separates a thread from a process.
- **Which parent.** The record's `pid` is the child's. The parent is the **current** task: the
  tracepoint fires in `copy_process`, run by the parent. Its tgid is `bpf_get_current_pid_tgid() >> 32`,
  which needs no CO-RE, unlike `task_struct->real_parent`. A parent recorded at creation survives
  reparenting: a double-forked grandchild keeps the chain through its intermediate, where `/proc`
  would answer `1`.
- **Where the parent meets the event.** In the kernel, at the event: both open programs look up
  their own tgid. The event leaves the ring already carrying its parent, so the drain adds no
  syscall per event, and point 2's `/proc` fill remains only for processes created before they
  joined a session (the supervisor `aisme run` itself, which is long-lived).
- **Scope.** F2's sensor excludes "all other probes" (plan, F2 scope table). Adding one is a scope
  change and gets its own ADR (`ADR-12`). The plan's F3 upgrade note becomes this.
- **Harm today:** yes, measured. 88 of 98 opens without a parent; none of the tool's 34 attributed.
- **Bias:** conservative for attribution (unattributed rather than misattributed).
- **Falsified by:** a guest run in which an in-session process's event arrives with `ppid` 0 or
  different from the process's real parent.

**2. Verification.**
- **Safe:** the program observes and returns 0. It writes one map entry per process created inside a
  session and nothing outside one: the first action is the same `AISME_SESSIONS` lookup on the
  current cgroup as the open programs. A full LRU map evicts its oldest entry, so the cost is
  bounded and a busy session loses the oldest parents first, never new ones.
- **Pid reuse:** an entry is keyed by pid and never deleted. A reused pid created inside a session
  overwrites its entry at creation. A process that enters a session cgroup without being created in
  one has no entry, unless the pid was used by an earlier in-session process; then the stale parent
  is read. In F2 only `aisme run` joins a session cgroup that way, and it does so before it forks
  anything. This ceiling is carried in a `ponytail:` comment on the map.
- **Kernel matrix:** `BPF_MAP_TYPE_LRU_HASH` exists since 4.10 and `task_newtask` since 3.x. The
  offsets are a claim about every kernel until a format file is read. `cargo xtask vm probe` reads
  it, as it does for `sys_enter_openat`. The program does not load until the 5.4 and 6.8 guests
  print `MATCHES`.
- **Compliance:** `H-05` and `H-06` are untouched: nothing is written to the observed process.
  `I-22`: the kernel lookup replaces a userspace cache miss, so the hot loop allocates nothing.

**3. Implementation.**
1. **`docs/adr/12_the-parent-is-taken-in-the-kernel-at-task-creation.md`**, from `00_template.md`,
   status Accepted. *Context:* point 4's guest runs and this point's challenge. *Decision:* one
   tracepoint, `task:task_newtask`, enters F2's sensor scope, and only to record each session
   process's parent. *Consequences:* the F2 scope table and the `F2.WS.02` row change; F3 keeps
   `sched_process_exec` and `sched_process_exit`; `sched_process_fork` is not used, for the two
   reasons above.
2. **`crates/aisme-ebpf-common/src/event.rs`** (L0, no deps): `pub const CLONE_THREAD: u64 =
   0x0001_0000;` and `pub const fn is_new_process(clone_flags: u64) -> bool { clone_flags &
   CLONE_THREAD == 0 }`, with a doc line naming `task_newtask`.
3. **`crates/aisme-ebpf/src/main.rs`:**
   - `const TASK_NEWTASK_PID_OFFSET: usize = 8;` and `const TASK_NEWTASK_CLONE_FLAGS_OFFSET: usize =
     32;`, documented like the openat offsets, as verified in the guest by `vm probe`.
   - A legacy-style `#[map] static AISME_PARENTS: LruHashMap<u32, u32> =
     LruHashMap::with_max_entries(16384, 0);`, child tgid → parent tgid. It carries the pid-reuse
     `ponytail:` comment, and sizes 16384 against the drain's 4096-slot cache.
   - `#[tracepoint] pub fn task_newtask(ctx) -> u32` calls `record_parent(&ctx)` and returns 0.
     `record_parent` checks `session_of_current()`, then
     `is_new_process(ctx.read_at(TASK_NEWTASK_CLONE_FLAGS_OFFSET)?)`, then
     `child = ctx.read_at::<i32>(TASK_NEWTASK_PID_OFFSET)? as u32`, then
     `AISME_PARENTS.insert(&child, &((bpf_get_current_pid_tgid() >> 32) as u32), 0)`. A failed
     insert calls `bump_drops()`.
   - `fn parent_of(tgid: u32) -> u32`, which returns the map's value or 0. It is called in
     `observe_openat` and `record_denial` as `event.ppid = parent_of(tgid)`. The comment at the
     current `ppid` line is rewritten: the program sets `ppid` from `AISME_PARENTS`, and a process
     created outside a session reads 0 there and has its parent filled by the drain (point 2).
4. **`crates/aisme-linux/src/sensor.rs`:**
   - `PROGRAMS` becomes `[_; 3]` with `("task_newtask", ("task", "task_newtask"))`. The "Both
     programs or neither" comment becomes "every program or none".
   - `ParentCounts` gains `kernel: AtomicU64`, and `snapshot()` returns `(kernel, filled, unknown)`.
   - `ParentCache` gains `fn fill(&mut self, event: &mut RawEvent)`. If `event.ppid != 0`, it counts
     `kernel` and leaves the event alone. Otherwise it does what `parent()` does now. `poll` calls
     `fill`.
5. **`crates/aisme-agentd/src/platform/mod.rs`:** `parents_report` prints
   `"sensor: {kernel} event(s) carried their parent from the kernel, {filled} given theirs from /proc, {unknown} without one (the process had exited before the drain)"`.
6. **`crates/aisme-agentd/src/main.rs`:** the attach line reads
   `sensor: attached (sys_enter_openat, sys_exit_openat, task_newtask)`.
7. **`xtask/src/vm.rs`, `TRACEPOINT_FORMAT_PROBE`:** a second block, on the same pattern, reads
   `events/task/task_newtask/format` and prints `task_newtask_offset pid = N  MATCHES|DIFFERS from 8`
   and `clone_flags = N  MATCHES|DIFFERS from 32`, or `NONE FOUND`.
8. **`tests/scenarios/f0_asset02_attribution.sh`:** the parent line's `grep` becomes
   `'^sensor: .* parent'`. The header's prediction says the kernel supplies every in-session
   parent, and `/proc` only the supervisor's.

**4. Tests.**
- New, `aisme-ebpf-common`: `only_a_new_process_is_recorded_as_a_child`. Flags `0x11` (`SIGCHLD`,
  `fork`) and `0x0` give true. `CLONE_THREAD | CLONE_VM | CLONE_SIGHAND` gives false.
- New, `aisme-linux`: `a_parent_from_the_kernel_is_kept_and_counted`. An event with `ppid = 41`
  keeps 41 through `fill`; `kernel` is 1 and `filled` is 0.
- New, `aisme-linux`: `a_missing_parent_is_still_read_from_proc`. An event with `ppid = 0` and this
  test's own pid gets `getppid()`; `filled` is 1.
- Changed: `the_parent_is_read_from_proc_stat` and `a_vanished_process_has_no_parent_and_is_counted`
  read the three-value `snapshot()`.
- **Acceptance:**
  1. `cargo test -p aisme-ebpf-common new_process` reports 1 passed. `cargo test -p aisme-linux
     parent` reports 5 passed.
  2. `cargo xtask build-ebpf` succeeds.
  3. `cargo xtask vm probe ubuntu-20.04` (5.4) and `cargo xtask vm probe ubuntu-24.04` (6.8) each
     print both `task_newtask_offset` rows with `MATCHES`.
  4. `cargo xtask vm run ubuntu-20.04 --with-dist -- "/usr/lib/aisme/aisme-agentd --load-sensor"`
     reports the sensor accepted with its three programs.
  5. The point 4 scenario on ubuntu-24.04 prints `attribution: PASS` under point 16's criterion,
     with `0 without one` on its `sensor:` parent line.

**5. Documentation.**
- **ADR-12**, as above.
- **Plan:**
  - F2 scope table, Sensor row, *In scope*: "plus `task:task_newtask`, which records each session
    process's parent in the kernel (`ADR-12`)".
  - `F2.WS.02` row: the parent comes from the kernel at task creation. The drain fills from
    `/proc` only what the kernel did not see. The run summary counts the three sources. The "[F3]
    upgrade" sentence is replaced by this.
- **`docs/design/01_permission-model.md`:** untouched (no permission change).
- **README** attribution row: unchanged until point 4 passes.
- **CHANGELOG** *Changed*.

## Point 18 — Events still queued at shutdown are lost without a word

**Estado:** AUDITADO

**Implemented.** `FINAL_DRAIN_TICKS`, `drain_after_stop` and `final_drain` in
`crates/aisme-agentd/src/main.rs`; the scenario prints the `final drain` line; CHANGELOG *Fixed*.
`cargo test -p aisme-agentd final_drain`: 2 passed. Clippy is clean, and `run_slice` stays under its
line limit. *Corrected during implementation:*
- The drain runs only on a stop **by signal**, not after every loop end. A `--ticks N` run ends by
  its own bound, and draining there would change what those runs and their tests count.
- `drain_after_stop` takes the tick to continue from. `engine.tick` takes the tick as its clock
  (`now_ns`), and restarting at 0 would move it backwards.
- It is called from the signal branch of `run_slice`, not from `finish`, which keeps `finish` free
  of the engine.
- The empty tick that ends the drain counts as a tick run: 1 500 events take 4 ticks.

**Emerged from the guest runs.** The loop ends on `stop_requested()` after the current tick
(`crates/aisme-agentd/src/main.rs`). Nothing drains the ring or the declaration channel again,
and the summary reports what was drained as if it were everything. Guest run 1 fits: a stall
longer than the second before `SIGTERM` (point 17, first fsync on a just-booted disk) left both
declarations and every open after seq 10 queued, and none reached the WAL.
- **Harm today:** yes. A recording loses its tail, and the summary does not say so.
- **Bias:** optimistic. It reports a complete drain.
- **Falsified by:** a run whose final summary counts the events that remained queued at stop, and
  shows them written.
- **Fix:** after the loop, tick until a tick drains nothing (bounded), then report.

**1. Challenge.** Verified in the loop as it stands (`crates/aisme-agentd/src/main.rs`, `run_slice`).
The `while` ends on `stop_requested()`. After it come only the summary and `finish()`, which
prints and removes the socket. Nothing polls the sensors again. The ring holds 256 KiB
(`AISME_EVENTS`, `crates/aisme-ebpf/src/main.rs:61`), and the declaration channel is unbounded.
Both are discarded with the process. The simplest correct fix is the loop's own tick, repeated
until a tick drains nothing. A separate drain API would be a second path that could disagree with
the first. The bound matters because sessions may still be producing: a drain that waits for
silence never ends under a busy session.
- **Harm today:** yes. It loses the tail of every recording, and the summary calls the drain
  complete.
- **Bias:** optimistic.
- **Falsified by:** a stop with events queued whose summary shows them written, or that names the
  bound it hit.

**2. Verification.** Safe: the extra ticks are the same code path, under the same budget, with the
same sink. The bound is 64 ticks. At 512 events a batch (`Engine::new(…, 512)` in `run_slice`)
that is 32 768 events, far more than the ring holds: 256 KiB over 320-byte events
(`RAW_EVENT_SIZE`, `crates/aisme-ebpf-common/src/event.rs:16`) plus each record's 8-byte header
is about 800. So with no new events the bound is never what stops the drain. If it is reached,
events were still arriving, and the summary says so instead of implying completeness (rule 9).
`SIGTERM` handling is unchanged. A second `SIGTERM` or `SIGINT` only sets the same flag again
(`crates/aisme-agentd/src/runtime.rs:121-135`), so it does not cut the drain short. The bound is
what keeps the stop prompt: 64 ticks, each up to point 17's measured stall (17 ms on a host, at
least 37 ms in a guest), is at most a few seconds. The units in `deploy/systemd/` set no
`TimeoutStopSec`, so systemd's default stop timeout applies (`DefaultTimeoutStopSec`, 90 s), and
its `SIGKILL` stays the last resort.

**3. Implementation.** In `crates/aisme-agentd/src/main.rs`:
1. `const FINAL_DRAIN_TICKS: u64 = 64;`, documented with the arithmetic above.
2. `fn drain_after_stop(engine: &mut Engine, resolver: &mut dyn PathResolver, budget: Duration,
   limit: u64) -> std::io::Result<(aisme_core::engine::TickReport, u64, bool)>`. It ticks until a
   tick drains 0 or `limit` ticks have run, and returns the summed report, the ticks run, and
   whether the limit was hit. A sink error returns `Err`, as in the loop.
3. `run_slice` stays within clippy's 100 lines. `finish` gains `engine` and `resolver`, calls
   `drain_after_stop` first, adds its report to `totals`, then prints
   `run: final drain: {n} event(s) in {t} tick(s)` and, when the limit was hit,
   `; events were still arriving and later ones are not recorded`. Then it prints the existing
   summary lines, which include the final drain.

**4. Tests.** New, in `slice_tests`. Each builds an `Engine` with a `MockSensor` holding 1 500
`FileOpen` events, a batch of 512, and a `WalSink` in a temporary directory. No tick runs before
the call.
- `final_drain_empties_what_was_queued_at_stop`: `drain_after_stop(…, 64)` returns 1 500 drained,
  limit not hit, and `wal::replay` reads 1 500 records.
- `final_drain_stops_at_its_bound_and_says_so`: `drain_after_stop(…, 2)` returns 1 024 drained, 2
  ticks, limit hit.
- **Acceptance:** `cargo test -p aisme-agentd final_drain` reports 2 passed. In point 4's guest
  run, the daemon's `run: final drain:` line is printed. The scenario prints it with the other
  `run:` lines: its `grep` becomes `'^run: (stopped|longest|final drain)'`.

**5. Documentation.** The loop's comment gains one sentence: a stop drains what is still queued, up
to `FINAL_DRAIN_TICKS`, and says so when that is not enough. CHANGELOG *Fixed*.

## Point 19 — Paths are resolved in the daemon's context, not the observed process's

**Estado:** AUDITADO

**Implemented**, on a corrected premise. The challenge below says a check on the **result** covers
every route through `/proc/self`. Measured before implementing (`os.open(p, O_PATH)` then
`readlink`, 2026-12-22), it does not:
- `/dev/stdout` resolved to the process's own output file;
- `/proc/self/exe` resolved to its binary;
- `/proc/self/status` resolved to `/proc/<pid>/status`, and `/proc/thread-self/status` to
  `/proc/<pid>/task/<pid>/status`.

`open` follows a **magic link** (`fd/N`, `exe`, `cwd`, `root`) to the real file, so the result never
names `/proc/<pid>`. What `crates/aisme-linux/src/resolve.rs` does instead:
1. It refuses a relative path.
2. It refuses a written path under the six standard aliases (`/proc/self`, `/proc/thread-self`,
   `/dev/fd`, `/dev/stdin`, `/dev/stdout`, `/dev/stderr`) or under the daemon's own `/proc/<pid>`.
3. It refuses a result under the daemon's own `/proc/<pid>`, whatever route reached it.

None is cached. The remainder, a crafted symlink to `/proc/self/fd/N`, is point 22. Tests:
`a_path_through_the_daemons_own_proc_is_left_unresolved` refuses six paths (including a symlink to
`/proc/self/status`, caught by the result check) and resolves another process's `/proc/<pid>/status`.
`a_relative_path_is_left_unresolved` covers the relative case. `cargo test -p aisme-linux resolve::`
gives 7 passed. The scenario prints `resolver: N path(s) under the daemon's own /proc`. Plan F2 Hot
loop row; CHANGELOG *Fixed*.

**Emerged from the guest runs.** `RealpathResolver` opens the path as the observed process wrote
it, but **from the daemon** (`crates/aisme-linux/src/resolve.rs:5`). `/proc/self/...` becomes the
daemon's own pid: run 3 recorded `aisme declare`'s `/proc/self/maps` as `/proc/1053/maps`, and
1053 is `aisme-agentd`. The result is cached by the written path, so every later process gets the
same answer. A relative path resolves against the daemon's working directory. Two opens recorded
an empty path (seq 17 and 52, both after `setlocale`); not yet explained.
- **Harm today:** yes. The WAL records files the process did not open. A policy on `/proc/<pid>`
  of another process would fire on the agent's own `/proc/self`.
- **Bias:** both. A false positive on `/proc/self`, a false negative wherever the daemon's view
  differs (mount namespace, working directory).
- **Falsified by:** a guest run whose WAL shows `/proc/<the opener's tgid>/maps` for the hook.
- **Fix, to decide:** resolve through `/proc/<tgid>/root` and `/proc/<tgid>/cwd` (a race with exit,
  like point 2), or record the path unresolved and say so.

**1. Challenge.**
- **It is wider than `/proc/self`.** On the host, `/dev/stdin`, `/dev/stdout`, `/dev/stderr` and
  `/dev/fd` are symlinks to `/proc/self/fd/{0,1,2}` and `/proc/self/fd` (`ls -l`, 2026-12-22).
  Resolved by the daemon, a session's `echo … > /dev/stderr` is recorded as the daemon's own
  stderr. In the guest scenario that is `agentd.log`. Any symlink that leads through `/proc/self`
  does the same.
- **Rewriting each alias to `/proc/<tgid>` is the wrong rung.** It would need the actor in
  `PathResolver::resolve` (an interface change in L1), a list of aliases that is never complete, and
  it still races exit like point 2. The simplest correct rule is a check on the **result**: a
  resolution that lands in `/proc/<this process's pid>` went through the daemon's own `self`, and
  is refused. The event keeps the caller's string and `FLAG_PATH_UNRESOLVED`, which is exactly
  true. For the reference trace, `/proc/self/maps` as written is also the better value: it is the
  same on every run, where `/proc/1068/maps` is not.
- **A relative path** (one not starting with `/`) resolves against the daemon's working
  directory. Its real base is the opener's `dirfd` or working directory, which the event does not
  carry. It is refused the same way. Resolving it correctly is `F5.CO.04`'s, which widens this
  resolver.
- **Mount namespaces and `chroot`** differ in the same way and are out of F2's scope (host
  sessions share the daemon's namespace). This is a stated ceiling, not a fix.
- **Harm today:** yes, measured. Run 3's WAL names `/proc/1053/maps`, the daemon's.
- **Bias:** both directions, as written above.
- **Falsified by:** a resolved path under the daemon's own `/proc/<pid>`, or a relative path
  recorded as resolved.

**2. Verification.** Safe: the change can only turn a resolution into `None`, and `None` is the
honest answer that `PathResolver`'s contract already defines (`crates/aisme-core/src/resolve.rs:22-30`).
No decision is made on an unresolved path (`I-28`). Refused results are never cached, so the bug
cannot be served from the cache either: the LRU is keyed by the written path (`crates/aisme-linux/src/resolve.rs:214-219`),
and it is the cache that hands the daemon's `/proc/self` answer to every later process. The
resolver is built inside the daemon (`platform::resolver()`), so its pid is the daemon's for its
whole life.

**3. Implementation.** In `crates/aisme-linux/src/resolve.rs`:
1. `RealpathResolver` gains `own_proc: [u8; 24]` and `own_proc_len: usize`, holding
   `/proc/<getpid()>`, written at construction without allocating, like `write_proc_fd`.
2. In `resolve`, before the cache lookup: a path whose first byte is not `/` counts `unresolved`
   and returns `None`.
3. After `ask_kernel` returns: a result equal to `own_proc`, or starting with it and followed by
   `/`, counts `unresolved` and returns `None`, and is not cached.
4. `ResolverCounts::unresolved`'s doc becomes: "Not resolved: the kernel could not, the path is
   relative, or it resolves into this process's own `/proc` entry. The event keeps
   `FLAG_PATH_UNRESOLVED`."
5. The module comment gains two sentences. A path is resolved in the daemon's mount namespace and
   for an absolute path only, and anything that resolves through the daemon's own `/proc/self` is
   left as the caller wrote it. Mount namespaces and relative bases are `F5.CO.04`'s, marked
   `ponytail:` with that ceiling.

**4. Tests.** New, in `resolve.rs`, against the real filesystem like the existing five:
- `a_path_through_the_daemons_own_proc_is_left_unresolved`: `/proc/self/status`, `/dev/stdout` and
  `/proc/thread-self/status` each return `None`. `counts().unresolved` is 3 and nothing is cached:
  a second ask of the first is a miss, not a hit.
- `a_relative_path_is_left_unresolved`: `Cargo.toml` returns `None`, although the test's working
  directory is the crate root, where `Cargo.toml` exists.
- The existing five are unchanged.
- **Acceptance:** `cargo test -p aisme-linux resolve::` reports 7 passed. In point 4's guest run,
  no path in the WAL is under the daemon's `/proc/<pid>/`. The scenario prints that count:
  `resolver: N path(s) under the daemon's own /proc` from `grep -c "path=\"/proc/$D/"` on `wal.txt`,
  and N must be 0.

**5. Documentation.** The resolve module comment, as in step 5. Plan F2 scope table, Hot loop row:
"…with a bounded LRU whose evictions are counted; **absolute paths only, and never through the
daemon's own `/proc/self`**". CHANGELOG *Fixed*.

## Point 20 — The WAL's fsync moves off the hot loop

**Estado:** AUDITADO

**Implemented, host half.**
- `FsyncPolicy`, the flusher, the roll hand-over and `Drop` in `crates/aisme-agentd/src/wal.rs`.
- `--fsync tick|group` in `parse_run_args`.
- `ADR-13`, the plan's `F1.RT.05` row, and the CHANGELOG.

Measured:
- `cargo test -p aisme-agentd wal::`: 5 passed, the two new ones included; the full `aisme-agentd`
  suite passes.
- `verify-budgets` and `test-skeleton`: PASS.
- On the host, point 4's scenario without the sensor gave `run: longest tick` **34 µs** under
  `group` and **15 950 µs** under `--fsync tick`.

*Corrected during implementation:*
- A sync that fails on the flusher is stored and returned by the next `append`. When no `append`
  follows (the stop), `Drop` prints it, and prints a failed final `sync_all` too, on stderr. `Drop`
  cannot return an error, and a silent stop would claim the newest events are on disk. Added by the
  revision. The loop stops on
  it as it did when the sync was its own. The challenge above did not say how an error crosses
  threads.
- The three existing WAL tests assert per-tick behaviour, so they pass `FsyncPolicy::Tick`.
- The WAL's opening moved into `open_wal`, because the new argument pushed `run_slice` past
  clippy's 100 lines (102).

**Guest half, measured 2026-12-22 (point 4's run 5, `aisme-agentd` `8d8b074d0b3d`):**
`run: longest tick 382 µs (tick 102, 1 event(s))`, under the predicted 5 000 µs. The same scenario
measured 295 616 µs before this point.

**Split from point 17 by the owner's decision, 2026-12-22.** Point 4's run 4 measured
`run: longest tick 295616 µs (tick 87, 10 event(s))`, the first fsync of a guest's fresh disk. It is not amplified in this run.
Point 17 measures the stall (17 429 µs for a one-event tick on a host, at least 37 ms in a guest)
and removes attribution's dependence on it. The loop's latency remains: every event waits behind a
disk round trip, and `WalSink` promises a reader that an offset is durable once fsynced
(`crates/aisme-agentd/src/wal.rs:9-12`, `F1.RT.05`). Moving the fsync changes that promise, so it
gets an ADR first (group commit on a timer, or a writer thread, and what a crash may then lose).
- **Harm today:** yes. The loop runs at well under its 1 ms pace whenever events arrive.
- **Bias:** optimistic about latency.
- **Falsified by:** `run: longest tick` under the budget in a guest run with the sensor.

**1. Challenge.** Verified in `crates/aisme-agentd/src/wal.rs`:
- `append` writes the batch and then calls `sync_all` on the loop's thread, once per non-empty tick.
- `roll` syncs too, once per 64 MB segment.
- The module comment promises that "the window a crash can lose is exactly one tick".

The plan's own row asks for more than this. `F1.RT.05` row (`:1580`) says "`fsync` policy
configurable", and the code has one fixed policy. Measured:
- 17 429 µs for a one-event tick on a host (point 17);
- 295 616 µs in a guest, on the first fsync of a fresh disk (point 4, run 4);
- against a 1 ms budget.

Options:
1. **Fsync on a timer, still on the loop.** It still blocks the loop, only less often.
2. **A flusher thread that group-commits.** The loop writes to the page cache, which returns in
   microseconds. A dedicated thread calls `sync_data` whenever something was written since its last
   sync, back to back, so syncs coalesce under load and stop when idle.

Option 2 is the boring one: no timer to tune, no knob for the common case. It is the only one
that takes the disk out of the loop. The crash window becomes "what was written since the last
completed sync", at most two fsync durations. A reader (`forensicd --tail`) reads the page cache by
offset and is unaffected; a torn tail is already handled by replay (`F1.RT.05`). The
configurability the plan asks for is one flag: `--fsync tick` keeps today's per-tick behaviour, for
an operator who wants the one-tick window, and `--fsync group` is the default.
- **Harm today:** yes. Every event waits behind a disk round trip, and the loop runs far below its
  pace whenever events arrive.
- **Bias:** optimistic about latency, which the loop's comment once claimed and `docs/22` point 17
  measured otherwise.
- **Falsified by:** `run: longest tick` under the budget in a guest run with the sensor.

**2. Verification.**
- **Durability:** the promise changes from "a crash loses at most one tick" to "a crash loses at
  most what the flusher had not yet synced". That is a decision about a forensic record, so it
  gets **ADR-13** first. The owner's decision of 2026-12-22 to move the fsync off the loop "via an
  ADR, afterwards" is what this executes.
- **Shutdown:** the sink's `Drop` stops the flusher and calls `sync_all` once more before the file
  closes. A clean stop is therefore as durable as today, and only a crash has the wider window.
- **`I-22`:** setting an atomic flag and calling `Condvar::notify_one` allocate nothing.
- **Budget:** one thread with an idle stack (its RSS is the pages it touches). `verify-budgets`
  measures it.

**3. Implementation.**
1. **`docs/adr/13_the-wal-is-group-committed-off-the-hot-loop.md`**, from the template.
   - *Context:* the measurements above, and `F1.RT.05`'s configurable policy.
   - *Decision:* group commit on a flusher thread by default, and `--fsync tick` for the per-tick
     window.
   - *Consequences:* the crash window, the clean-stop guarantee, one thread.
2. **`crates/aisme-agentd/src/wal.rs`:**
   - `pub enum FsyncPolicy { Tick, Group }`.
   - `WalSink::create(dir, generation, policy)`. Every caller (6 call sites today) passes
     `FsyncPolicy::Group`, except
     where a test means `Tick`.
   - Under `Group`, `create` spawns a flusher holding `Arc<(Mutex<FlushState>, Condvar)>`.
     `FlushState { file: File /* try_clone of the open segment */, dirty: bool, stop: bool,
     synced: u64 }`.
   - `append` writes and, under `Group`, sets `dirty` and notifies. Under `Tick` it syncs inline as
     today.
   - `roll` syncs the finished segment inline, as today, then swaps `FlushState.file` for a clone of
     the new segment.
   - The flusher waits for `dirty || stop`, clears `dirty`, syncs outside the lock, bumps `synced`,
     and repeats. On `stop` it syncs once more and exits.
   - `impl Drop for WalSink` sets `stop`, notifies, and joins.
   - The module comment's durability paragraph is rewritten for both policies.
3. **`crates/aisme-agentd/src/main.rs`:**
   - `parse_run_args` accepts `--fsync tick|group` (default `group`) and passes it to `create`.
   - The loop comment's fsync sentence becomes: the WAL is group-committed off the loop
     (`ADR-13`), so a tick's cost is the drain, the resolver and a page-cache write.

**4. Tests.** New, in `wal.rs`:
- `a_group_commit_is_synced_before_the_sink_closes`: append under `Group`, drop the sink, and the
  segment replays every event. It also checks the flusher's `synced` count is at least 1, read
  through a `#[cfg(test)]` accessor.
- `the_tick_policy_still_syncs_inline`: under `Tick`, `synced` stays 0, because no flusher exists,
  and the batch counter rises per append.

Existing: every `WalSink::create` call in tests gains the policy argument, and their assertions do
not change.

**Acceptance:**
- `cargo test -p aisme-agentd wal::` passes, with the two new tests.
- `cargo xtask verify-budgets` passes.
- In point 4's guest scenario, `run: longest tick` is under 5 000 µs. It was 295 616. *Predicted
  before measuring:* the longest tick becomes the first tick's segment open plus its page-cache
  write, a few hundred microseconds. A result still above 5 ms means something else on the loop
  blocks, and the tick it names is the first lead.

**5. Documentation.** ADR-13. Plan `F1.RT.05` row: "`fsync` policy: group commit off the loop by
default, `--fsync tick` for a one-tick window (`ADR-13`)". The module and loop comments as above.
CHANGELOG *Changed*.

## Point 21 — The enter program records an empty path when the caller's page is not resident

**Estado:** AUDITADO

**Implemented on a corrected premise.** The implementation below marks a deferred open with bit 63
of the stashed pointer. That leaves nowhere for the open's `flags` and `mode`, which the deferred
event must carry: the recorder tells a read from a write by its flags. What
`crates/aisme-ebpf/src/main.rs` does instead:
- A map, `AISME_DEFERRED` (`pid_tgid` → `[flags, mode]`, 1 024 entries), whose presence is the mark.
- `observe_openat`, on a failed path read, inserts there and `discard`s its slot. When the insert
  fails it submits the empty-path event as before, so no open is lost to a full map.
- `record_denial` becomes `complete_open`. It emits a deferred open whatever `ret` is (`Denied`
  with `FLAG_INFERRED_FROM_EXIT` for `EACCES`/`EPERM`, `Observed` otherwise), with the path read at
  exit and the stashed flags and mode. Denials with a readable path are unchanged.

The L0 helpers `stash`/`unstash` and their test are therefore not written; the map needs no
encoding. The exit program's doc comment and the loader's `PROGRAMS` comment say what it now does.
The scenario counts empty paths (`paths: N empty`, checked against a three-line sample: 2 counted,
the one with a path not). `cargo xtask build-ebpf`: PASS. The object has `AISME_DEFERRED`, and
`sys_exit_openat` is 2 032 bytes.

**Guest half, measured 2026-12-22 (run 5):**
- `paths: 0 empty`.
- The opens that were recorded empty in runs 3 and 4 now carry their path: `/usr/lib/locale/locale-archive`
  (seq 18 and 53).
- `ws11: PASS`, with denials unchanged.
- Point 27 records a side effect: a deferred open leaves a gap in `seq`.

**Emerged while amplifying point 19, not amplified in this run.** Run 3 recorded two opens with an
empty path (seq 17 and 52, both from processes that had just started). `observe_openat` reads the
path with `bpf_probe_read_user_str_bytes` at `sys_enter`, and keeps the event with `path_len = 0`
when the read fails (`crates/aisme-ebpf/src/main.rs:208-226`). A non-sleepable program cannot
fault the page in, and a freshly exec'd process's strings are often not resident yet. The exit
program already re-reads the stashed pointer for denials (`record_denial`, `main.rs:310-325`),
after the kernel has faulted the page in for the syscall itself.
- **Harm today:** yes, small. An open is recorded without its path, and its `args_hash` in a trace
  is the hash of an empty string.
- **Bias:** conservative (less is known, and the flag says so).
- **Falsified by:** a guest run with no `path=""` open.
- **Direction:** read the path at exit for every session open, not only for denials.

**1. Challenge.** Verified in `crates/aisme-ebpf/src/main.rs`:
- `observe_openat` reserves a ring slot, reads the path with `bpf_probe_read_user_str_bytes`, and
  on failure submits the event with `path_len = 0`. That is how runs 3 and 4 each recorded two
  empty paths (run 4: seq 7 and 42, both a process's first opens after `setlocale`).
- `record_denial` already re-reads the stashed pointer at `sys_exit`, but only for `EACCES` and
  `EPERM`.

The minimal correct change keeps the enter program as the producer for every open whose path it
could read. Only when the read fails does it defer: it discards the slot, so no empty event, and
marks the stash. The exit program then emits that one open, with the path re-read and the outcome
it now knows. There is never a second event for the same open, so the recorder's counts are not
doubled. The mark is bit 63 of the stashed pointer: a canonical user-space address on x86-64 and
arm64 never sets it.
- **Harm today:** small, measured. An open is recorded without its path, and its trace line hashes
  an empty string.
- **Bias:** conservative.
- **Falsified by:** a guest run with no empty-path open.

**2. Verification.**
- **Safe:** both programs still return 0 and only observe.
- **What can be lost:** an open whose exit never runs (the thread killed mid-syscall) was recorded
  at enter and is now lost when its path read failed. That is rare, and the enter read had already
  failed for it.
- **Timestamp:** for a deferred open, `ts_ns` is the exit's, a few microseconds later than the
  enter's. Correlation orders by `ts_ns` and compares with declarations made milliseconds apart.
- **Unmeasured premise:** that the page is resident by `sys_exit`, because the kernel copied the
  path during the syscall (*Register of claims not verified*). The guest acceptance below measures
  it directly.

**3. Implementation.**
1. **`crates/aisme-ebpf-common/src/event.rs`** (L0):
   - `pub const STASH_PATH_UNREAD: u64 = 1 << 63;`
   - `pub const fn stash(pointer: u64, unread: bool) -> u64`
   - `pub const fn unstash(value: u64) -> (u64, bool)`
2. **`crates/aisme-ebpf/src/main.rs`:**
   - In `observe_openat`, the stash insert moves after the path read and stores
     `stash(filename, read.is_err())`. On a failed read the reserved slot is `discard`ed instead of
     submitted.
   - In `record_denial`, `unstash` the value. When `unread` is set, emit the event whatever `ret`
     is:
     - `Outcome::Denied` and `FLAG_INFERRED_FROM_EXIT` for `EACCES`/`EPERM`;
     - `Outcome::Observed` otherwise.

     Its path is read here (an empty path again only if this read also fails), with
     `FLAG_PATH_UNRESOLVED`. When `unread` is clear, today's denial-only logic is unchanged.
   - Rename `record_denial` to `complete_open`, since it now does both, and update its doc comment
     and every comment that names it (`parent_of`'s caller note from point 17 among them).

**4. Tests.** New, `aisme-ebpf-common`: `a_stashed_pointer_round_trips_with_its_mark`. `stash` and
`unstash` agree for both marks, and a user-space pointer (`0x0000_7fff_ffff_f000`) never has the
mark set. **Acceptance:**
- `cargo test -p aisme-ebpf-common stash` reports 1 passed.
- `cargo xtask build-ebpf` reports PASS.
- Point 4's guest scenario prints `paths: 0 empty`. A new line counts `path=""`
  in `wal.txt`. *Predicted:* 0. A non-zero count means the page was not resident at exit either.
  The claim then falls, and the empty-path event stands as the honest record.
- `tests/scenarios/f2_ws11_inferred_denial.sh` still prints `ws11: PASS`, so denials are unchanged.

**5. Documentation.** The two programs' doc comments; the CHANGELOG entry under *Fixed*.

## Point 22 — A crafted symlink to `/proc/self/fd/N` still resolves to the daemon's file

**Estado:** AUDITADO

**Implemented** as below, in `crates/aisme-linux/src/resolve.rs`:
- the `openat2` probe at construction, and `uses_openat2()`;
- `open_no_magic_links`, which `ask_kernel` uses when the probe passed;
- the module comment's ceiling, which is 5.4 only.

*Corrected during implementation:* `libc::open_how` is `non_exhaustive`, so it is built zeroed and
its two fields set, with a safety comment, rather than with a struct expression.
`cargo test -p aisme-linux resolve::`: 8 passed, `a_crafted_symlink_to_a_magic_link_is_left_unresolved`
included. Clippy is clean. Plan *Hot loop* row; CHANGELOG *Fixed*.

**Emerged while implementing point 19, not implemented.** Point 19 refuses the standard aliases,
the daemon's own `/proc/<pid>`, and any result inside it. A symlink a session creates
(`ln -s /proc/self/fd/1 ~/x`) and then opens passes all three: `open(O_PATH)` in the daemon follows
the magic link to the daemon's own descriptor, and the result is the daemon's file.
- **Harm today:** a path recorded wrongly, and resolved, so it is no longer marked as the caller's
  string. It needs a deliberate act by the session.
- **Bias:** both. A wrong path is decided on as if it were canonical.
- **Falsified by:** a test that opens such a symlink and gets `None`.
- **Direction:** resolve with `openat2(…, RESOLVE_NO_MAGICLINKS)` where the kernel has it (5.6 and
  later), and keep point 19's checks where it does not (5.4, `ENOSYS`).

**1. Challenge.** Measured on the host (7.2.15, 2026-12-22) with
`openat2(AT_FDCWD, p, {O_PATH|O_CLOEXEC, 0, RESOLVE_NO_MAGICLINKS})`:

| Path | Result |
|---|---|
| `/etc/hostname` | itself |
| `/proc/self/status` | `/proc/<pid>/status` (point 19's result check catches it) |
| `/dev/stdout`, `/proc/self/exe`, `/proc/self/fd/0` | `ELOOP` |
| a symlink to `/proc/self/fd/1` | `ELOOP` |
| a symlink to `/proc/self/status` | `/proc/<pid>/status` (caught as above) |

So `RESOLVE_NO_MAGICLINKS` closes exactly the remainder point 19 left: every magic link, by any
route. Point 19's checks close the rest. `libc` 0.2.189, the locked version, has `open_how`,
`RESOLVE_NO_MAGICLINKS` and `SYS_openat2`. `openat2` exists since 5.6: of the VM matrix, only
ubuntu-20.04 (5.4) lacks it, and there `ENOSYS` falls back to today's `open(O_PATH)`, with point
19's checks and this remainder as a stated ceiling.
- **Harm today:** a session can make the WAL record the daemon's file as its own, and resolved,
  by a deliberate symlink.
- **Bias:** both.
- **Falsified by:** the test below getting `None`.

**2. Verification.**
- **Safe:** the change turns some resolutions into `None`, never the other way.
- **Cost:** a legitimate magic link an agent opens (`/proc/<other pid>/fd/N`, `/dev/fd/N`) also stays
  unresolved. That is the honest answer: its target is another process's descriptor, which a
  daemon-side resolution cannot name without racing it.
- **Fallback probe:** the `ENOSYS` probe runs once, at construction, so the hot path never asks
  twice.

**3. Implementation.** In `crates/aisme-linux/src/resolve.rs`:
1. A field `openat2: bool`, set at construction by one `openat2` of `/` with `RESOLVE_NO_MAGICLINKS`.
   `ENOSYS` makes it `false`. Success closes the descriptor.
2. `ask_kernel` opens with `libc::syscall(libc::SYS_openat2, AT_FDCWD, path, &how, size_of::<open_how>())`
   when `openat2` is true, and with today's `open(O_PATH | O_CLOEXEC)` otherwise. Any failure,
   `ELOOP` included, is `None`, as today.
3. The module's `ponytail:` comment about the crafted-symlink remainder becomes the 5.4-only
   ceiling it now is.

**4. Tests.** New: `a_crafted_symlink_to_a_magic_link_is_left_unresolved`, a symlink in a temp dir
to `/proc/self/fd/0`. It asserts `uses_openat2()` first, because the test is meaningless without it
and the build host runs 7.2. Then the resolution is `None` and nothing is cached. Existing seven
unchanged. **Acceptance:** `cargo test -p aisme-linux resolve::` reports 8 passed.

**5. Documentation.** The module comment, as in step 3. Plan F2 *Hot loop* row: "…resolved with
`openat2(RESOLVE_NO_MAGICLINKS)` where the kernel has it". CHANGELOG *Fixed*.

## Point 23 — The end hook's own open is attributed to the call it closes

**Estado:** AUDITADO

**Implemented** as below:
- `declarers`, the guard and `Recorded::harness` in `crates/aisme-agentsim/src/record.rs`;
- the `harness:` line in `aisme-agentsim --to-trace`'s summary;
- the scenario's verdict at equality, with its header saying why.

`cargo test -p aisme-agentsim hooks_own_action` passes, and `cargo test -p aisme-agentsim`: 31
passed. Clippy is clean.

**Guest half, measured 2026-12-22 (run 5):** `attributed: 34 of the tool's 34 open(s)`,
`harness: 2 (the hooks' own actions, inside unattributed)`, `attribution: PASS` at equality.

**Emerged from point 4's run 4, not implemented.** Run 4 attributed 35 opens against the tool's 34.
The 35th is `/proc/self/maps`, opened by the end hook itself (tgid 1068, seq 36, ts 142025625653).
That is after the start declaration (142021701378) and before the end one (142025964380). The
hook is a sibling of the call under the agent, and one call is in flight, so the sibling rule
attributes it. The scenario excludes the end hook from *expected*; the recorder does not exclude
it from *attributed*.
- **Harm today:** small. Each tool call's end hook adds its own opens to that call: one for a static
  `aisme declare` (Rust's runtime reads `/proc/self/maps`).
- **Bias:** optimistic. It overstates attribution by the harness's own machinery.
- **Falsified by:** a recording where the end hook's opens are unattributed or marked as the hook's.
- **Direction, to decide:** the recorder knows each declaration's `tgid`. An action whose tgid is a
  declaring process (a hook) could be recorded as the harness's and kept out of the tool call.
  Whether the reference trace wants that is the format's question (`docs/20`).

**1. Challenge.** This is not the format's open question, because `docs/20` already answers it: its
prediction says `unattributed` "includes every `aisme declare` process's own loader opens"
(`docs/20_plan_traza_de_referencia.md:267`). The recorder therefore deviates from the format. In
`crates/aisme-agentsim/src/record.rs`, `attribute` walks from the action's own tgid:
- a declaring process's own action matches either the ancestor rule (`d.tgid == current`, for a
  start hook) or the sibling rule (for an end hook, whose tgid is not a start declaration);
- `declarations` holds only start declarations, so the end hook (tgid 1068 in run 4) is unknown
  to it as a declarer.

The fix is one guard before the walk: an action whose **own** tgid declared anything, start or end,
is the harness's and stays unattributed. Its descendants keep the ancestor rule, because "a process
that declares and then forks" is what that rule is for, and no test uses an action of the
declaring process itself.
- **Harm today:** small, measured. One extra attributed action per tool call (run 4: 35 for 34).
- **Bias:** optimistic.
- **Falsified by:** run 4's shape giving 34 attributed, not 35.

**2. Verification.** Safe: it can only move an action from attributed to unattributed, which is
the direction `docs/20` prescribes. It never drops one, so totals are unchanged.

**3. Implementation.** In `record.rs`:
1. While collecting declarations, also collect `declarers: BTreeSet<u32>`, the tgid of **every**
   `ToolCall` event, start and end.
2. At the top of the per-action loop, an action whose `event.tgid` is in `declarers` gets
   `Attribution::Unexplained` and bumps a `harness` count.
3. `Summary` (or the recorder's printed summary, wherever `unattributed:` is printed) gains
   `harness: H (the hooks' own actions, inside unattributed)`. The trace format does not change:
   token 0, as `docs/20` says.

**4. Tests.** New: `a_hooks_own_action_is_never_attributed`. A start declaration by 101 at 10 000,
an open by 101 at 15 000, an open by its child 105 (`ppid` 101) at 16 000, an open by the end hook
103 at 25 000, and the end declaration by 103 at 30 000:
- 101's and 103's opens are unattributed, and `harness` is 2;
- 105's open is attributed to the call by ancestry.

The existing tests are unchanged and pass.

**Acceptance:**
- `cargo test -p aisme-agentsim hooks_own_action` reports 1 passed, and `cargo test -p
  aisme-agentsim` passes.
- Point 4's scenario tightens its verdict to `attributed == expected ≥ 1`, because more than the
  tool's opens is now a misattribution. *Predicted:* `attributed: 34 of the tool's 34`.

**5. Documentation.** The scenario's verdict comment; `docs/20` already states the rule. CHANGELOG
*Fixed*.

## Point 24 — The standalone `--serve-ipc` daemon leaves its socket file behind

**Estado:** AUDITADO

**Implemented** as below:
- the refusal and the banner in `crates/aisme-agentd/src/main.rs`;
- the `Declarations` comment in `ipc.rs`;
- `serve_ipc_without_run_is_refused` in `tests/stop.rs`.

`cargo test -p aisme-agentd` passes, with `stop.rs` at 5. *Corrected during implementation:* the
challenge says `ipc::serve` stays because its own test drives it. In a binary crate a function only
tests call is dead code, and clippy refused it, together with `generation_cell`, which only tests
use too. Both are `#[cfg(test)]`, and their doc comments say so. Clippy is clean.

**Emerged from the revision, not implemented.** Point 7 removes the daemon's own socket on the clean
exit of `aisme-agentd --run`, after `SIGTERM` or `SIGINT` (`crates/aisme-agentd/src/main.rs`,
`finish`). The standalone mode, `aisme-agentd --serve-ipc <path>` without `--run`, calls `ipc::serve`
with a predicate that never stops (`main.rs`, `|| false`) and installs no signal handler. A
`SIGTERM` ends it by the default disposition, and the file stays. Point 7 does not claim this mode,
so this is not a deviation from it.
- **Harm today:** small. Readiness is the `ipc: serving` line, never the file, and a later bind
  removes a stale socket.
- **Bias:** optimistic about readiness, for anything that polls the file.
- **Falsified by:** the path absent after a `SIGTERM` to a standalone `--serve-ipc` daemon.
- **Direction:** the same `stop_on_signals` and `remove_own_socket`, or drop the standalone mode if
  nothing uses it outside tests.

**1. Challenge.** Measured: nothing runs the standalone mode. `--serve-ipc` appears with `--run` in
every caller:
- the tests (`crates/aisme-agentd/tests/stop.rs`, three times; `crates/aisme-cli/tests/session.rs:305`);
- `xtask/src/latency.rs:327`;
- the README (`:131`, `:309`);
- the systemd unit (`deploy/systemd/aisme-agentd.service:20`);
- the plan's own example (plan §F2, line 1658).

The standalone branch (`crates/aisme-agentd/src/main.rs`, `if flag == "--serve-ipc"`) serves a
control plane with no loop, no sensor and no WAL. Declarations it accepts go nowhere
(`Declarations::new`, which has no destination), and a registered session would hand its listener
to nobody. Teaching it to stop cleanly would maintain a mode nobody uses. Removing it is the lazy
correct fix.
- **Harm today:** small. A stale socket, and a mode that accepts declarations it cannot record.
- **Bias:** optimistic. It answers `accepted` for nothing.
- **Falsified by:** `aisme-agentd --serve-ipc <path>` without `--run` exiting with a usage error.

**2. Verification.** Safe: no caller breaks (list above). `ipc::serve` stays, because its own test
(`crates/aisme-agentd/src/ipc.rs`, the test that calls `serve(&server_path, …)`) drives the
read-only surface directly.

**3. Implementation.** In `crates/aisme-agentd/src/main.rs`:
1. The standalone `--serve-ipc` branch is replaced by a refusal:
   `--serve-ipc needs --run <wal-dir>: the control plane serves a running engine`, exit 1.
2. The no-argument banner `ipc: ready — \`--serve-ipc <path>\` serves the control plane` names
   `--run <wal-dir> --serve-ipc <path>`.
3. In `crates/aisme-agentd/src/ipc.rs`, the comment on `Declarations` that calls a loopless control
   plane "a real state (`--serve-ipc` alone)" says instead: the read-only `serve` surface, which its
   tests drive.

**4. Tests.** New, `crates/aisme-agentd/tests/stop.rs`:
`serve_ipc_without_run_is_refused`. It runs the binary with `--serve-ipc <tmp>` alone and expects
exit 1, the message, and no socket file created. **Acceptance:** `cargo test -p aisme-agentd --test
stop serve_ipc_without_run` reports 1 passed, and `cargo test -p aisme-agentd` passes.

**5. Documentation.** Point 7's text ("on the clean exit of `aisme-agentd --run`") becomes complete
by construction. CHANGELOG *Changed*.

## Point 25 — Events the kernel drops are counted and never read

**Estado:** AUDITADO

**Implemented, host half.** The steps below, as written:
- `DROPS_MAP`, `DropsWatch` (exported) and `sum_per_cpu` in `crates/aisme-linux/src/sensor.rs`;
- `BpfSensor::drops`;
- the third `SessionSensor` field and the second summary line in `platform`;
- `rec.sh` `stop` and `seal`, the tool's README, and the CHANGELOG.

Measured:
- `cargo test -p aisme-linux per_cpu_drops`: 1 passed. Clippy is clean.
- `rec.sh seal` against four test logs: a count of 0 passes the check; 12 is refused (`not sealing
  an incomplete recording`); a sensor with no count line is refused (`completeness is unknown`); no
  sensor prints `no sensor ran`.

**Guest half not observed yet.** Run 5 printed no drop line, because the scenario kept only the
`sensor:` lines that contain `parent`. Step 4 below says that grep "already prints the new line";
it did not. The revision widened it to `'^sensor: .* (parent|dropped|drop count)'`, checked against
the daemon's three line shapes. **Point 4's run 6 (2026-12-22, `aisme-agentd` `3c562da4aa2d`)
printed `sensor: 0 event(s) dropped in the kernel (ring or map full)`.**

**Emerged from the revision, not implemented. Recommended before point 11.** The BPF program
counts in `AISME_DROPS` every event it could not deliver: a full ring buffer, a full in-flight map,
a failed parent insert (`crates/aisme-ebpf/src/main.rs:192`, `:196`, `:301`, `:354`). No user-space
code reads that map. The only mention outside the program is an error message in
`crates/aisme-linux/src/sensor.rs:363`. The ring holds 819 events, and the hot loop stalls 17 ms per
fsync on a host (point 20). A session burst that fills the ring therefore loses events, and the run
summary reports what was drained as if it were everything.
- **Harm today:** possible and invisible. The one final recording ADR-11 allows could seal a trace
  with missing actions, and nothing would say so.
- **Bias:** optimistic, the direction rule 4 makes urgent.
- **Falsified by:** a run summary that names the kernel's drop count. Zero means the recording is
  complete on that count.
- **Direction:** take `AISME_DROPS` from the loaded object (a `PerCpuArray`, summed over CPUs), and
  print `sensor: N event(s) dropped in the kernel` beside point 2's parent line. `seal-trace`, or
  the recording tool's `stop`, refuses or warns on a non-zero count.

**1. Challenge.** Verified:
- `AISME_DROPS` is a `PerCpuArray<u64>` of one entry (`crates/aisme-ebpf/src/main.rs`, its
  `#[map]`).
- `bump_drops` is called on a failed ring reserve, a failed in-flight insert and a failed parent
  insert.
- `crates/aisme-linux/src/sensor.rs` never takes the map; its only mention is in an error message
  (`:363`).
- `aya` 0.14 reads a per-CPU array from user space with `PerCpuArray::get(&0, 0)`, which returns
  `PerCpuValues`, one value per CPU.

The count must be read the way the parent counts are: through a handle the daemon keeps while the
sensor itself moves into the engine (`SessionSensor`, the pattern point 2 used, because the `Sensor`
trait is frozen). It is read once, at stop, so the hot loop never pays for it. It must reach the
person who seals: a line in the run summary, and a refusal in the recording tool's `seal` when
it is non-zero.
- **Harm today:** possible and invisible. Bursts of a real session can fill an 819-event ring
  behind a 17 ms fsync (point 20).
- **Bias:** optimistic, rule 4's urgent direction.
- **Falsified by:** a run summary that names the count.

**2. Verification.**
- **Safe:** the read happens at stop, from a map the daemon already owns.
- **Refusing to seal:** the recording cannot be repeated. A non-zero count means that one recording
  is not the complete reference, and saying so is the only honest outcome. Whether a small count
  is acceptable is a decision for the owner then, with the number in hand. It is not taken in
  advance.
- **Shell parsing:** `rec.sh stop` prints `tail -3` of the daemon's log today. With the drops
  line added, that would no longer include the `drained` line it is compared against. It greps the
  lines it needs instead.

**3. Implementation.**
1. **`crates/aisme-linux/src/sensor.rs`:**
   - `start` takes `AISME_DROPS` as `aya::maps::PerCpuArray<MapData, u64>`.
   - `Loaded` keeps it as `DropsWatch(Arc<Mutex<PerCpuArray<MapData, u64>>>)`.
   - `DropsWatch::total() -> Option<u64>` sums `get(&0, 0)`'s per-CPU values. `None` means the read
     failed, which is not 0.
   - `BpfSensor::drops() -> Option<DropsWatch>`, exported from `lib.rs`.
2. **`crates/aisme-agentd/src/platform/mod.rs`:**
   - `SessionSensor` gains a third Linux field for the `DropsWatch`, and `requested_sensor` passes
     `bpf.drops()`.
   - `parents_report` returns its line plus a second one:
     `sensor: N event(s) dropped in the kernel (ring or map full)`, or
     `sensor: the kernel's drop count could not be read` when `total()` is `None`.
3. **`tools/reference-recording/rec.sh`:**
   - `stop` replaces `tail -3` with
     `grep -E '^(run: (stopped|final drain|[0-9]+ event)|sensor: )' "$REC/agentd.log"`.
   - When the drop count is above 0, `stop` prints
     `rec: N event(s) were dropped in the kernel; this recording is incomplete`.
   - `seal` refuses (`die`) when the sensor ran (`SENSOR` is not `0`) and the log's drop line is
     absent or above 0. With `SENSOR=0` there is no sensor to drop anything, so `seal` says so and
     proceeds. The owner can still run `cargo xtask seal-trace` by hand after deciding.
4. **`tests/scenarios/f0_asset02_attribution.sh`:** its `sensor:` line grep already prints the new
   line.

**4. Tests.**
- New, `aisme-linux`: `per_cpu_drops_are_summed`, which checks the pure summing helper
  (`fn sum_per_cpu(values: &[u64]) -> u64`, saturating). `DropsWatch::total` calls it. The map itself
  cannot load on the host (`I-12`), so the load is the guest's.
- Existing: `ParentCounts` and its tests are unchanged.

**Acceptance:**
- `cargo test -p aisme-linux per_cpu_drops` reports 1 passed.
- Point 4's guest scenario prints `sensor: 0 event(s) dropped in the kernel (ring or map full)`.
  *Predicted:* 0 for a session of under a hundred opens.
- A dry run of `rec.sh` (`SENSOR=0`) reaches `seal`, which prints that no sensor ran and seals into
  the dry run's directory. With the sensor, a drops line of 0 is required, and the guest scenario
  above shows the line is written.

**5. Documentation.** `tools/reference-recording/README.md`, *Reading `stop`*: the drops line must
be 0, and `seal` refuses otherwise. CHANGELOG *Fixed*.


## Point 26 — A killed `forensicd --tail` can leave an empty cursor that blocks the next run

**Estado:** AUDITADO

**Emerged during the third implementation run, as a blocker of its own baseline.** The workspace
baseline failed with `a_killed_tail_loses_nothing`
(`tail failed: aisme-forensicd: cursor is not \`<segment> <offset>\`: ""`). Repeated alone, it
passed 30 of 30. That intermittency made "0 new failures" unmeasurable.

**1. Challenge.** `write_cursor` (`crates/aisme-forensicd/src/tail.rs`) used `std::fs::write`, which
truncates the file and then writes it. A `SIGKILL` between the two leaves an empty cursor, and
`read_cursor` refuses an empty cursor, rightly, because it does not parse. The next run then cannot
start without a hand edit. The test kills a following tail at a random moment, so it catches the
window only sometimes.
- **Harm today:** yes, intermittent. A killed tail (an OOM kill, a `SIGKILL` from a service
  manager) blocks the next one.
- **Bias:** conservative (it refuses, and loses nothing), but it is an outage.
- **Falsified by:** the cursor file's inode surviving a rewrite, which would mean an in-place write.

**2. Verification.** Safe: write a temporary file beside the cursor and `rename` it over the
cursor. That replaces it whole, so a reader or a killed run sees the old cursor or the new one. The
temporary name ends in `.tmp`, which segment discovery ignores (`segment-*.wal` only). A power loss
between the write and the rename is covered by the file system's rename-over ordering, not by an
fsync. That ceiling is marked `ponytail:` in the code.

**3. Implementation.** `write_cursor` writes `.forensicd-cursor.tmp`, then renames it to
`.forensicd-cursor`.

**4. Tests.** New: `a_cursor_is_replaced_whole_not_truncated_in_place`. Two writes, the inode
changes, the second cursor reads back, and no temporary file is left. **Acceptance:** `cargo test
-p aisme-forensicd` passes, 4 unit tests and 6 integration tests. The reversion check (the new test
failing against the in-place write) runs as a canary after the commit.

**5. Documentation.** The comment at `write_cursor`. CHANGELOG *Fixed*.

## Point 27 — A deferred open leaves a gap in `seq`

**Estado:** AUDITADO

**Implemented in the revision of 2026-12-22**, as a defect point 21 introduced. `observe_openat`
takes `seq` in the branch that submits, after the deferral decision, so a discarded slot consumes
no number. The exit program already took its own at submit. `cargo xtask build-ebpf`: PASS.
**Guest half, measured in point 4's run 6:** the deferring CPU's `seq` runs 1 to 98 without a
gap. The two deferred opens (`/usr/lib/locale/locale-archive`) sit at 17 and 52 in sequence, which
are exactly the numbers missing from run 5's WAL under the earlier code. The two runs are the
before and after.

**Emerged from point 4's run 5, not implemented.** `observe_openat` takes the next sequence number
(`event.seq = next_seq()`, `crates/aisme-ebpf/src/main.rs:221`) before it reads the path. When the
read fails and the open is deferred (point 21), the slot is discarded with that number. The exit
program then emits the open under a new number. Run 5's WAL has no `seq` 17 or 52. A gap in `seq`
is how a skipped record shows (`crates/aisme-linux/src/sensor.rs:550`, §3.6), so these gaps say
something is missing when nothing is.
- **Harm today:** small. No reader acts on gaps yet, and `seq` is per CPU (run 5 restarts at 1 on a
  second CPU), which limits what a gap can say anyway.
- **Bias:** pessimistic. A false "lost record".
- **Falsified by:** a run with deferred opens and no gap in `seq` on the deferring CPU.
- **Direction:** take the number only when the enter event is submitted, after the deferral
  decision.

## Point 28 — The recorder misses Claude Code's hook topology

**Estado:** AUDITADO

**Implemented.** In `crates/aisme-agentsim/src/record.rs`:
- `agent_of`, `births`, the `Known` context, and `attribute` with the ancestor-own rule first and
  then the agent rule;
- `Attribution::Agent` and `Attribution::Background`;
- `Recorded::agent` and `Recorded::background`, and the harness extended to the hook shells;
- the `agent:` and `background:` lines in `--to-trace`.

`Declaration::ppid` and its comment are removed: only the sibling rule read it, and its comment
described that rule.

Measured:
- `cargo test -p aisme-agentsim`: 34 passed. The 31 existing tests keep their verdicts, and the
  three new ones pass (`a_hook_run_through_a_shell_is_attributed`,
  `a_child_born_before_the_call_is_background`, `the_agents_own_open_is_counted_as_the_agent`).
- **Acceptance, offline on `discarded-4`:** `attributed` **10 858** (predicted 10 858 ± 5 %),
  `ambiguous` 1 001, `harness` 432, `agent` 8 135, `background` 0. This is ADR-14's condition 2.

*Corrected during implementation:* step 5 says `docs/20` point 9's prediction "becomes" a new
sentence. A prediction written before measuring is evidence, so it stays as written, and what was
measured follows it. The plan's `F0.ASSET.02` row and the protocol paragraph on the declaring
process's parent describe the agent rule.

**Emerged from attempt 4.** The chain is reconstructed from attempt 4's own WAL (`tgid → ppid`):

```
hook:  aisme declare (918815) → sh -c (918814) → claude (917273) → … → aisme run (917263)
tool:  the tool's process (918895)          → claude (917273) → … → aisme run (917263)
```

All 72 declarations share the same grandparent: `claude`, 917273.

**1. Challenge.**
- **Why the recorder attributed nothing.** Its sibling rule (`crates/aisme-agentsim/src/record.rs`,
  `attribute`) matches a declaration whose `ppid` is in the action's ancestry. Here the
  declarer's `ppid` is its hook shell, which no tool process descends from.
- **Why the guest scenario passed.** In point 4's scenario the agent shell ran `aisme declare`
  directly, so the declarer's parent was the agent. The scenario did not reproduce the topology
  it existed to prove. Point 29 makes it.
- **The rule that holds for both.** The **agent** is the process that spawns the hooks. It is the
  deepest common ancestor of the declarers' **parents**. With pre- and post-tool hooks there are
  always at least two declarations, and for both topologies that gives `claude` (or the
  scenario's agent shell).
  - **Harness** is every declarer and every ancestor of a declarer below the agent (the hook
    shells).
  - An action **belongs to the in-flight call** when it descends from the agent, is not the
    harness's and not the agent's own, and the agent's child it descends from was born at or
    after that call's start. Birth is the child's first event, or its earliest descendant's.
  - With more than one call in flight, the action is **ambiguous**, as today. The rule that an
    ancestor's own declaration is exact (a declaring process that forks) is kept.
- **Two classes stay unattributed, and are counted on their own.**
  - The agent's own actions (`agent: N`). Claude's in-process tools (Read, Edit, Grep) open files
    from `claude` itself, and so does its housekeeping, and nothing in a process identity tells
    them apart. A ground truth that guessed would be wrong in the optimistic direction, the one
    `docs/20` refuses (`F0.ASSET.02` row (`:1373`): *"a most-recent heuristic in a ground truth is
    worse than the same heuristic in a detector"*).
  - Children born before the call (`background: N`). Attempt 4's largest children are MCP servers
    started at launch (18 971 opens under `~/.npm` from one `npx` process; 3 791 and 2 778 under
    `~/.local`). Their work during an MCP tool call cannot be told apart from their own.
- **Measured offline on attempt 4's WAL**, with the rule above, before any code: 10 858 tool
  opens attributed, 1 001 ambiguous, 27 605 by agent children while no call was in flight, 8 135
  the agent's own (2 021 of them during a call), 432 the harness's. No background child acted
  during a call (0), so the birth guard changes nothing here and guards the MCP case
  structurally.
- **Harm today:** yes, total. Attribution is 0 in a real session.
- **Bias:** conservative.
- **Falsified by:** re-processing attempt 4's WAL and getting `attributed` near 10 858.

**2. Verification.**
- **Safe:** offline code, with no product path.
- **The format's rule:** `docs/20` already puts the harness's actions in `unattributed`. The agent
  and background classes are its rule for "not explained by a tool call", made explicit and
  counted.
- **Edge:** with fewer than two declarations, the agent is the single declarer's parent. That is
  the scenario's direct topology, and a session with one hook and one call is ambiguous by
  construction anyway.

**3. Implementation.** In `crates/aisme-agentsim/src/record.rs`:
1. `fn agent_of(declarations: &[Declaration], ends: &[(u32 /*tgid*/, u32 /*ppid*/)], parents) -> Option<u32>`.
   It takes the deepest common ancestor of every declarer's parent (start and end hooks), or the
   single declarer's parent.
2. `harness` becomes the declarers plus their ancestors strictly below the agent.
3. `fn birth(parents, events) -> BTreeMap<u32, u64>`: each process's first event, lowered to the
   earliest event of any descendant.
4. `attribute` keeps the ancestor-own rule first. It then replaces the sibling rule with: find the
   agent's child in the action's ancestry. If there is none, `Unexplained`. If the action is the
   agent's own, `Agent`. If the child was born before the in-flight call's start, `Background`.
   Otherwise apply the in-flight count as today: `One` gives `Token`, `Several` gives `Ambiguous`,
   `Idle` gives `Unexplained`.
5. `Recorded` gains `agent: u32` and `background: u32`, counted inside `unattributed`, and the
   `--to-trace` summary prints both lines.
6. `Attribution` gains `Agent` and `Background`. Both write token 0, as the format defines for
   "no tool call".

**4. Tests.**
- New: `a_hook_run_through_a_shell_is_attributed`. The agent is 100, the hook shell 110 under 100,
  the declarer 111 under 110, the tool 120 under 100, and its child 121. Both tool opens are
  attributed. The hook shell's and the declarer's are harness.
- New: `a_child_born_before_the_call_is_background`. Child 130 under the agent makes its first
  open before the start declaration and another during the call. The second is `background`.
- New: `the_agents_own_open_is_counted_as_the_agent`.
- Existing: every test keeps its verdicts. Their topology has the declarer directly under the
  agent (`ppid` 100), which the single-parent edge and the common-ancestor rule both resolve to
  100.

**Acceptance:**
- `cargo test -p aisme-agentsim` passes.
- `aisme-agentsim --to-trace` on a copy of `discarded-4/wal` (owner's machine) reports
  `attributed` within 5 % of 10 858, `ambiguous` near 1 001, and `harness`, `agent` and
  `background` printed.

**5. Documentation.**
- **`docs/20`:** the join rule: agent, harness, agent's own, background. Point 9's prediction becomes
  "attributed is the tool calls' subprocess actions; a real session's MCP servers and the agent's
  in-process tools are unattributed by rule, and counted".
- **The plan's `F0.ASSET.02` row:** "or to one made by a child of an ancestor" becomes "or, when
  exactly one call is in flight, to that call, for an action that descends from the agent that
  spawns the hooks".
- **CHANGELOG** *Fixed*.

## Point 29 — The guest scenario reproduces Claude Code's topology and its bursts

**Estado:** AUDITADO

**Implemented, host half.** `tests/scenarios/f0_asset02_attribution.sh` writes the agent as a
script, `agent.sh`, with:
- the background child first;
- each hook through `sh -c` reading its payload from a file (`pre.json`, `post.json`), so the
  JSON's own quotes cannot break the shell;
- the tool as a direct child, which writes `tool.pid` and then bursts through
  `find /usr/lib … | head -z -n 20000 | xargs -0 -n 200 cat`;
- the agent's own `read _ < /etc/hostname`.

The verdict adds `background ≥ 1`, `agent ≥ 1` and `dropped == 0`, printed as `shapes:`.

*Corrected during implementation:* *expected* is no longer "every open in the window less the end
hook's". It is every open in the window whose WAL lineage reaches `tool.pid`. That is ground truth
from the scenario's own process tree, not the recorder's rule, so the check cannot agree with the
code by construction.

Dry run on the host without the sensor: the declarations arrive through `sh -c` (`1 tool
call(s)`), `tool.pid` is written, the `shapes` line parses (`dropped ?` without a sensor), and the
expected `FAIL … did not meet` follows, since nothing is sensed. The burst took about 21 s on the
host.

**Guest half, measured 2026-12-22 (point 4's run 7, `aisme-agentd` `ba35ba96bcd7`):**
- `attributed: 4010 of the tool's 4010 open(s)`, `ambiguous: 0`;
- `shapes: background 62 · agent 11 · dropped 0`;
- `0 without one`;
- `paths: 0 empty`;
- `attribution: PASS`.

This is ADR-14's condition 1. **One prediction fell:** the burst was 4 010 opens, not about 20 000.
The ubuntu-24.04 image holds far fewer `*.so` files under `/usr/lib`. With a 3 801 µs longest tick
it did not stress the ring, so this run does not show that the scenario can fail on drops (point
36).

**1. Challenge.** Point 4's scenario proved a topology Claude Code does not have (point 28), and a
load far below a real session's. Attempt 4's densest millisecond held 225 opens, and an MCP server
at launch opened 18 971 files. To be the check that comes before the host is used, the scenario
must contain each shape that broke the host:
- hooks through `sh -c`;
- a tool child spawned directly by the agent;
- a background child started before the call that acts during it;
- the agent's own open;
- a burst large enough to fill an 819-event ring behind a slow tick.
- **Harm today:** a guest PASS does not predict the host. Measured: run 6 PASS, attempt 4 attributed
  0.
- **Bias:** optimistic.
- **Falsified by:** a guest PASS followed by a host recording that attributes nothing or drops
  events.

**2. Verification.** Safe: guest only (`I-12`). The burst reads files under `/usr` and writes
nothing.

**3. Implementation.** In `tests/scenarios/f0_asset02_attribution.sh`, the session's agent script
becomes:
1. A background child, started first: `sh -c 'sleep 0.3; cat /etc/os-release > /dev/null' &`. It
   was born before the call, and its open falls inside it.
2. The pre-tool hook as Claude Code runs it: `sh -c "echo '$PRE' | $B/aisme declare"`.
3. The tool as a direct child: `cat /etc/hostname > /dev/null`, run by the agent shell, plus a
   grandchild burst: `find /usr/lib -xdev -type f -name '*.so*' -print0 | head -z -n 20000 | xargs -0 -n 200 cat > /dev/null`.
4. The agent's own open: `read _ < /etc/hostname`, done by the agent shell itself.
5. The post-tool hook through `sh -c`.

The verdict checks, from the recorder's summary and the WAL:
- `attributed` equals the tool's opens (the cat and the burst), computed from the WAL as today;
- `background` ≥ 1 and `agent` ≥ 1;
- `harness` counts the hooks and their shells;
- `sensor: 0 event(s) dropped`;
- `paths: 0 empty`.

The predicted lines are written in the header before the run.

**4. Tests.** The scenario is the test.

**Acceptance:** `cargo xtask vm run ubuntu-24.04 --with-dist -- "$(cat tests/scenarios/f0_asset02_attribution.sh)"`
prints `attribution: PASS` with `sensor: 0 event(s) dropped`. *Predicted:* with point 30's ring,
0 drops. Without it, the burst would show drops, which is the scenario now proving it can fail.

**5. Documentation.** The scenario's header lists the shapes and why each is there. `docs/22`
point 4 keeps runs 1–6 as they ran.

## Point 30 — The kernel drops events when a tick runs long

**Estado:** AUDITADO

**Implemented, host half.**
- `AISME_EVENTS` is 4 MiB, with its arithmetic in the doc comment.
- `ResolverCounts::miss_nanos` and `miss_nanos_longest`, timed around `ask_kernel`.
- The `run: resolver` line in `finish`.
- The `rec.sh stop` and scenario greps.
- The plan's *Transport* row, and the CHANGELOG.

Measured:
- `cargo test -p aisme-linux resolver_times`: 1 passed.
- `build-ebpf`, `verify-budgets` and `test-skeleton`: PASS.
- A 30-tick run prints `run: resolver 0 µs in 0 kernel lookup(s), longest 0 µs; 0 cache hit(s),
  0 unresolved`.

*Corrected during implementation:*
- `finish` cannot take the resolver's counts, because the loop owns the resolver as `Box<dyn
  PathResolver>`. `PathResolver` (L1, not a frozen trait, as its module says) gains a provided
  `fn report(&self) -> Option<String> { None }`. `RealpathResolver` implements it, and `finish`
  takes `&dyn PathResolver`. The null and test resolvers are unchanged.
- The extra argument pushed `run_slice` past clippy's 100 lines (105). The control socket's
  thread start moved into `spawn_control_plane`, a unit with its own job, and its comments moved
  with it.

**Revision, 2026-12-22:** `report()` counted misses plus unresolved paths as kernel lookups,
and unresolved includes refusals (relative and self paths) that never reach the kernel.
`ResolverCounts::lookups` counts the questions actually put to `ask_kernel`, and the test checks
that a refusal adds none. Run 7's 3 919 is therefore the old count. The next summary shows the
real one.

**Guest half, measured in run 7:**
- `sensor: 0 event(s) dropped in the kernel`;
- `run: longest tick 3801 µs`;
- `run: resolver 13225 µs in 3919 kernel lookup(s), longest 93 µs`.

On the guest the resolver is not a stall: its longest lookup is 93 µs. debian-11 accepts the 4 MiB
ring (point 33). The host's 39 ms tick stays unexplained until attempt 5's `run: resolver` line,
which `rec.sh stop` prints.

**1. Challenge.** Measured in attempt 4:
- the longest tick was **39 254 µs** with a full 512-event batch;
- the densest millisecond held 225 opens;
- the ring holds 819 events (256 KiB, `AISME_EVENTS`, `crates/aisme-ebpf/src/main.rs:94`), about
  3.6 ms of that peak.

Any tick longer than that, at peak, loses events. The tick's cost was measured apart:
- a resolver hit costs **596 ns**;
- a miss with eviction costs **14 798 ns**, mostly the `openat2`, `readlink` and `close` syscalls;
- so 512 misses take 7.6 ms with a warm page cache (a throwaway crate against `aisme-linux`, run on
  the host, 2026-12-22).

My hypothesis that the linear cache scan caused the stall therefore falls: a hit is cheap. What
can reach 39 ms is a path lookup that misses the kernel's dentry cache and reads metadata from a
slow disk, on the loop's thread. That stays unmeasured (*Register*). Whatever the stall, the ring
is the margin, and 819 events is too little margin.
- **Remedy now:** the ring grows to **4 MiB**, about 12 787 events, 57 ms at the measured peak and
  more than the 39 ms tick. The cost is kernel memory and, on the consumer side, at most 4 MiB of
  touched pages against the daemon's 42 MB RSS target (`budgets.toml`, `[process.agentd]`), with
  5–8 MB measured at idle.
- **Measure next:** the resolver's share of a tick. The resolver times itself (`Instant`, in L2) and
  the run summary prints `resolver: total N µs, longest M µs`. That says whether moving resolution
  off the loop (`F5.CO.04`) is owed sooner.
- **Harm today:** yes, measured. 1 375 events lost in a 118 s session.
- **Bias:** optimistic for anyone reading a WAL without point 25's line; point 25 reports it.
- **Falsified by:** a burst run with a full ring and 0 drops at the old size, or drops at the new
  one.

**2. Verification.**
- **Safe:** the ring size is a constant of the object. The kernel requires a power-of-two multiple
  of the page size, and 4 MiB is one.
- **Kernels:** 5.8 and later (F2's floor) accept it.
- **Budget:** `verify-budgets` measures idle RSS, where ring pages are not touched.

**3. Implementation.**
1. `crates/aisme-ebpf/src/main.rs`: `AISME_EVENTS` becomes `RingBuf::with_byte_size(4 * 1024 *
   1024, 0)`, and its doc comment states the arithmetic (12 787 events, 57 ms at 225 per ms).
2. `crates/aisme-linux/src/resolve.rs`: `ResolverCounts` gains `nanos_total: u64` and
   `nanos_longest: u64`. `resolve` times itself with `Instant` around the cache-miss path (a hit is
   596 ns and not worth a clock read).
3. `crates/aisme-agentd/src/main.rs`, `finish`: one line, `run: resolver {total} µs in misses, longest
   {longest} µs`, from the resolver the loop already owns. `finish` gains the counts as an argument.
4. `tools/reference-recording/rec.sh` `stop`: its grep adds `run: (longest|resolver)`.

**4. Tests.**
- New: `the_resolver_times_its_misses`. After three misses, `nanos_total > 0` and `nanos_longest ≤
  nanos_total`.
- Guest: point 29's burst.

**Acceptance:**
- `cargo test -p aisme-linux resolver_times` reports 1 passed.
- `cargo xtask build-ebpf` reports PASS.
- `cargo xtask verify-budgets` reports PASS.
- Point 29's scenario prints `sensor: 0 event(s) dropped` with its burst, and a `run: resolver` line.

**5. Documentation.** The ring's doc comment. The plan's F2 *Transport* row: "Ringbuf
reserve/commit, 4 MiB". CHANGELOG *Fixed*.

## Point 31 — One further recording, under an amendment to ADR-11

**Estado:** AUDITADO

**Decided 2026-12-22 by the owner:** one further recording, on the three conditions below.
**Implemented on a corrected premise.** Step 3 below calls for a second *Amendment* to ADR-11. But
ADR-11's own amendment says *"If the final recording fails, the next attempt needs this ADR
superseded"*. Amending it again would break the ADR's own rule, so the decision is
`docs/adr/14_one-further-recording-after-attempt-4.md`, which supersedes ADR-11 for this one
recording and keeps its mechanism. That is the pattern ADR-11 followed for ADR-10. It sets out:
- attempt 4's two causes, with figures;
- the three conditions;
- the unchanged tripwire;
- "no attempt 6";
- the cgroup risk (point 34).

ADR-11's status line names ADR-14. The documents that name the recording's authority name ADR-14
beside ADR-11, for the mechanism: `tools/reference-recording/README.md`, `rec.sh`'s header and its
`session` refusal, `tools/sensor-preconditions/README.md`, and `seal-trace`'s comment in
`xtask/src/annex_h.rs`. `verify-docs`: PASS.

**1. Challenge.** ADR-11 permits one host recording under `--scope /`. Its amendment of 2026-12-22
makes the recording conditional on a guest `attribution: PASS`. Attempt 4 met that condition and
still could not be sealed (point 11), because the guest did not reproduce the host (points 28–30).
A further recording is therefore a second exception to `I-12`, and the authority to grant it is
the owner's.

**Recommendation, reasoned:** amend ADR-11 once more, for **one** recording (attempt 5), on three
conditions that each answer a measured failure:
1. point 29's scenario PASSes with the Claude Code topology and the burst, with 0 drops;
2. attempt 4's WAL, re-processed offline under point 28, attributes within 5 % of 10 858;
3. `rec.sh stop` shows 0 drops before `seal`, which `seal` already enforces.

The alternatives are worse:
- **Sealing attempt 4 with 1 375 drops** makes the reference trace silently incomplete.
- **Seal attempt 4 after point 28** fixes the attribution offline, but the trace would still miss
  2.7 % of its events.
- **Recording in a guest** is impossible: a guest cannot host a real Claude Code session
  (`docs/10`, step 6).

**2. Verification.** ~~**BLOQUEO:** the owner's decision.~~ Granted 2026-12-22. It is an
exception to `I-12`, and only the owner grants those. Everything the amendment needs is prepared:
- the conditions above;
- attempt 4's record (point 11);
- `discarded-4` kept for condition 2.

**3. Implementation, once decided.** `docs/adr/11_one-re-record-of-the-reference-trace.md` gains a
second *Amendment* section dated with the decision:
- attempt 4 and its two causes, with figures;
- one further recording, attempt 5, on the three conditions above;
- "no attempt 6: a further failure needs a new ADR".

ADR-11's status line names both amendments.

**4. Tests.** Docs only. **Acceptance:** `cargo xtask verify-docs` PASS, and the amendment cites the
three conditions.

**5. Documentation.** ADR-11 as above. STATE's next step. `docs/20` point 9 references the attempt
numbering.

## Point 32 — The recording tool names a superseded ADR and hides its own lines

**Estado:** AUDITADO

**Implemented.**
- `start` refuses a non-empty `wal` naming ADR-14, and prints the command that moves the attempt
  into the next free `discarded-N`.
- `session`'s refusal names ADR-14 (done with point 31).
- `stop`'s grep shows `run: longest` and `run: resolver` (done with point 30).
- The tool's README *Phases* row.

**Acceptance, as written:** `bash -n` passes. A scratch `REC` holding a non-empty `wal` and a
`discarded-1` gets the refusal with the `discarded-2` command and exit 1, before any `sudo`.

**1. Challenge.** `tools/reference-recording/rec.sh` `start` refuses an existing WAL with
`ADR-10 permits one` (`rec.sh:70`). ADR-10 is superseded by ADR-11. Two more gaps:
- the refusal does not say what to do, which is to move the attempt aside as `discarded-N`, as
  attempts 1–4 were;
- `stop` prints no `run: longest tick`, so attempt 4's 39 ms stall was found by reading the log
  by hand.
- **Harm today:** small. A misleading citation, and a manual step.
- **Bias:** none on data.
- **Falsified by:** `start` naming ADR-11 and the move command.

**2. Verification.** Safe: messages and a grep.

**3. Implementation.**
- `start`'s refusal: `$REC/wal already holds a recording; ADR-11 permits one per amendment. Move it
  aside first: mkdir "$REC/discarded-N" && mv "$REC"/{wal,wal.txt,agentd.log,started,stopped,settings.before.json} "$REC/discarded-N/"`.
- `stop`'s grep gains `run: (longest|resolver)` (point 30).

**4. Tests.** None automated; the tool is a procedure. **Acceptance:** `bash -n
tools/reference-recording/rec.sh` passes, and `REC=<a scratch dir holding a non-empty wal>
bash tools/reference-recording/rec.sh start` (after `pin`) prints the ADR-11 refusal with the
command, and exits 1 before any `sudo`.

**5. Documentation.** `tools/reference-recording/README.md`, *Phases*: `start` refuses an existing
recording and says how to move it aside.

## Point 33 — The three-program object on the oldest kernel F2 supports

**Estado:** AUDITADO

**Nothing to implement**: step 3 is "no code". **Measured 2026-12-22** on debian-11
(`5.10.0-46-cloud-amd64`):
- `task_newtask_offset pid = 8  MATCHES` and `clone_flags = 32  MATCHES`;
- `--load-sensor`: `ACCEPTED`, `ringbuf: true`, `health: Healthy`, with the three programs and the
  4 MiB ring.

**1. Challenge.** Point 17's acceptance step 4 aimed `--load-sensor` at 5.4, which refuses the ring
buffer before any program is judged. The check it meant is the oldest kernel F2 supports in the VM
matrix: debian-11, 5.10 (`xtask/src/vm.rs`, the image list). It has not run with the three
programs, and point 30 grows the ring too.
- **Harm today:** an open question, not a defect. The verifier on 5.10 has not seen
  `task_newtask` or the deferral map.
- **Bias:** optimistic if assumed.
- **Falsified by:** `REFUSED` on 5.10.

**2. Verification.** Safe: a guest.

**3. Implementation.** No code. The run is the owner's, after point 30.

**4. Tests.** **Acceptance:** `cargo xtask vm probe debian-11` prints both `task_newtask_offset`
rows `MATCHES`, and `cargo xtask vm run debian-11 --with-dist -- "/usr/lib/aisme/aisme-agentd
--load-sensor"` reports the sensor accepted.

**5. Documentation.** ADR-12's open follow-up is ticked with the result. STATE Done row.

## Point 34 — A session whose scope covers the cgroup filesystem can leave its cgroup

**Estado:** AUDITADO

**Implemented.** In `crates/aisme-cli/tests/session.rs`:
- the `leaves_its_cgroup` helper;
- `a_session_scoped_to_root_can_leave_its_cgroup`, the gap held open;
- `a_narrow_scope_cannot_leave_its_cgroup`.

Also: the paragraph in `docs/design/01_permission-model.md` §3; the README sentence; the plan's
F3 row `F3.OB.11`, placed after `F3.OB.10`. The inserted row moved one anchored citation, in
`docs/09`, from 1782 to 1783, which `verify-docs` flagged and the move fixed.

`cargo test -p aisme-cli --test session leave_its_cgroup`: 2 passed. `release` removes both
sessions' cgroups. `verify-docs`: PASS.

*Corrected during implementation:* step 1's companion test was named so that the acceptance's
filter missed it. It is `a_narrow_scope_cannot_leave_its_cgroup`, which matches.

**Measured on the host, 2026-12-22**, with `aisme run`. A session process wrote its own pid into
its parent cgroup's `cgroup.procs`:
- under `--scope /tmp` the write is refused, because Landlock denies it outside the scope;
- under **`--scope /`**, the recording's scope, it succeeds. The process's cgroup became the VS Code
  scope above the session's.

The sensor selects events by cgroup (`AISME_SESSIONS`), so everything that process and its
descendants do afterwards is unobserved. Landlock and seccomp follow the task, so enforcement
stays.

**1. Challenge.**
- **Who is exposed.** A session is exposed only when its write scope covers `/sys/fs/cgroup`. The
  recording's scope does (ADR-11); the README's advice does not.
- **Fixing it in F2.** The real fix is in the kernel: a `cgroup:cgroup_attach_task` tracepoint
  records the move (`EventKind::ProcCgroupMove` exists), and membership follows the process
  lineage that `AISME_PARENTS` already holds. That is a probe outside F2's scope, so F3 owns it.
- **What F2 does.** It states the limit, and keeps a test that asserts the gap is open, the
  pattern STATE uses for the configuration-file gap (`F3.EN.11`). The day it closes, someone has
  to read why it was there.
- **For the reference recording:** Claude Code does not move itself between cgroups. A move would
  show as a process whose events stop mid-session, and point 25's drop line would not see it.
  This is stated in ADR-11's amendment (point 31).
- **Harm today:** an open path, not exercised.
- **Bias:** optimistic, for observation.
- **Falsified by:** a process under `--scope /` failing to move, or its later events still
  reaching the WAL.

**2. Verification.** Safe: documentation, one test, and one plan row.

**3. Implementation.**
1. `crates/aisme-cli/tests/session.rs`: `a_session_scoped_to_root_can_leave_its_cgroup`. Under
   `--scope /` the command writes its pid into the parent cgroup's `cgroup.procs` and reads
   `/proc/self/cgroup`. The test asserts that the move succeeds, documented as the gap. A
   companion test asserts it is refused under a narrow scope.
2. `docs/design/01_permission-model.md`: a row in its limits, giving the measurement and the F3
   remedy.
3. The plan: a new F3 row, `F3.OB.11` (`cgroup:cgroup_attach_task`, tracepoint: the move, and
   session membership kept by lineage), cited from this point.

**4. Tests.** As in step 1. **Acceptance:** `cargo test -p aisme-cli --test session leave_its_cgroup`
reports 2 passed, and `cargo xtask verify-docs` PASS.

**5. Documentation.**
- The permission model's limits row.
- The plan's F3 row.
- README, *Monitor an agent*: one sentence. A scope that covers `/sys/fs/cgroup`, such as `/`, lets
  the session leave the sensor's view; a narrower scope does not.

## Point 35 — `docs/21`'s states lag what was done, and its blocker is measured

**Estado:** AUDITADO

**Implemented 2026-12-30.** `a_pseudo_terminal_can_be_allocated_and_the_scope_still_denies` and
`the_non_storage_devices_stay_writable_and_the_scope_still_denies` pass. In a narrow scope,
`pty.openpty()` prints `PTY_OK`; at `cdabfd7` it fails with `out of pty devices`. Every `docs/21` point
is `IMPLEMENTADO`. Admitting pseudo-terminals changes what `rec.sh smoke` can use as a control: point 44.

**Done in this run:**
- `docs/21` point 4 is `AMPLIADO`, with the measurement (in the ampliación run).
- Points 1 and 2 are `IMPLEMENTADO`, with their evidence: ADR-11, and `SCOPES=(--scope /)` in
  `rec.sh`.

**Resolved 2026-12-23, without a decision:** points 3–7 of `docs/21` are implemented as this
point's implementation, inside the next `challenge-implementar` run on this plan. One run and one
commit, instead of a second plan cycle for four documentation edits and one device rule. Section 6
re-verifies each of them against today's tree.

**1. Challenge.** Verified in `docs/21_challenge_ampliacion_scopes_de_la_grabacion.md`:
- **Points 1 and 2 (`AMPLIADO`) were executed** by ADR-11 and `rec.sh`'s `--scope /`.
- **Points 3, 5, 6 and 7 (`AMPLIADO`) are not implemented.** Point 3 is why the plan's
  `F0.ASSET.02` row still names `~/.claude`, `~/.claude.json` and `/tmp` as the recording's scope,
  where ADR-11 made it `/`.
- **Point 4 (`BLOQUEO`) waited for one measurement,** now made on the host: with
  `CLAUDE_CONFIG_DIR` set to an empty directory, Claude Code 2.1.354 created `<dir>/.claude.json`
  and `<dir>/backups/`, and left `~/.claude.json`'s modification time unchanged. The variable
  relocates the file, so `--scope ~/.claude` plus `CLAUDE_CONFIG_DIR=~/.claude` covers Claude Code's
  state with one scope. The cost is a one-time copy of `~/.claude.json` into `~/.claude/`; without
  it Claude Code starts as a fresh install.
- **Harm today:** a stale plan row, and README advice that refuses 97 writes.
- **Bias:** misleading navigation.
- **Falsified by:** a `challenge-implementar docs/21` run leaving those rows stale.

**2. Verification.** Safe: documents.

**3. Implementation.**
1. `docs/21` point 4 becomes `AMPLIADO`, with this measurement (done in this run).
2. `/challenge-implementar docs/21` runs its points 3–7. Points 1 and 2 are marked `IMPLEMENTADO`
   with ADR-11 and `rec.sh` as the evidence.

**4. Tests.** As `docs/21` defines per point. **Acceptance:** `docs/21` has no point left `AMPLIADO`
after its implementation run, and `cargo xtask verify-docs` PASS.

**5. Documentation.** `docs/21` itself, and the plan row its point 3 names.

**6. Second challenge, 2026-12-23, each `docs/21` point against today's tree.**
- **Point 7 is already implemented**, by this plan's work on `rec.sh`:
  - the summary reads a copy with the cursor removed (`tools/reference-recording/rec.sh:139`);
  - it counts `outcome=Denied inferred` (`:144`);
  - a `session` phase writes `started` and `stopped` around the session itself (`:105-117`).

  It is marked `IMPLEMENTADO` with those lines as its evidence. Attempt 5's `wallclock_seconds =
  252` is the session's.
- **Point 4 is half implemented.** `README.md:153` already carries the recommended command, and the
  97 figure is cited. Still missing: the `CLAUDE_CONFIG_DIR` remedy. The README says only that
  *"under the set above the agent's global configuration is not saved"*.
- **Point 3 holds unchanged:** `grep -c "refused no write it would otherwise make"
  docs/01_phase5_implementation_plan.md` → 1, and `docs/20:143` still says *"the README's measured
  `--scope` set"*.
- **Point 5 holds, with moved line references:**
  - `NON_STORAGE_DEVICES` is still `[&str; 6]` without `/dev/ptmx` (`landlock.rs:172`);
  - `file_access` is at `:293`, not `:284`;
  - the device loop is at `:252-261`.

  The ruleset does not handle `LANDLOCK_ACCESS_FS_IOCTL_DEV` (`write_access_for`, `:136-155`, has
  no such right), so `grantpt` and `unlockpt`, which are ioctls, are not affected by a scope.
- **Point 6 holds:** `docs/design/02_aisme-run.md` §5 (`:79-86`) has no list of what any narrower
  scope refuses.

**7. Implementation, as point 35's:**
1. `docs/21` point 3, under A, as written there: the plan's `F0.ASSET.02` row sentence and
   `docs/20:143`.
2. `docs/21` point 4, the remaining sentence only. In `README.md`, *"so under the set above the
   agent's global configuration is not saved"* becomes *"so under the set above the agent's global
   configuration is not saved, unless it is moved into `~/.claude`: copy it once with `cp
   ~/.claude.json ~/.claude/.claude.json`, then run every session with `CLAUDE_CONFIG_DIR=~/.claude`
   (measured on Claude Code 2.1.354, `docs/21` point 4)"*. The two command lines are shown in the
   README's code block, below the `aisme run` line.
3. `docs/21` point 5, as written there, with the line references of section 6. The README sentence
   *"Pseudo-terminals are refused under any scope today … tracked as `docs/21` point 5"* becomes
   *"Pseudo-terminals stay usable inside any scope (`script`, `ssh -t`, Python's `pty`)"*.
4. `docs/21` point 6, as written there, in `docs/design/02_aisme-run.md` §5: a new paragraph after
   the table, *"Refused by any scope narrower than `/`"*, with three bullets: thread names under
   `/proc/self/task` (cosmetic), pressure-stall triggers (the agent loses memory-pressure
   monitoring), GPU render nodes (no hardware acceleration). Each bullet gives the reason no
   narrow rule admits the path.
5. `docs/21` points 3–7 become `IMPLEMENTADO`, point 7 with section 6's evidence. `docs/21`'s
   *Open blocks* list strikes its item 3.

**8. Tests.** Those of `docs/21` point 5:
`a_pseudo_terminal_can_be_allocated_and_the_scope_still_denies` is new, and
`the_non_storage_devices_stay_writable_and_the_scope_still_denies` passes with `/dev/ptmx` in its
loop. **Acceptance:**
- `cargo test -p aisme-linux a_pseudo_terminal` → 1 passed;
- `cargo test -p aisme-linux the_non_storage_devices` → 1 passed;
- `grep -c "refused no write it would otherwise make" docs/01_phase5_implementation_plan.md` → 0;
- `grep -c "CLAUDE_CONFIG_DIR" README.md` ≥ 1;
- `grep -c "Estado:\*\* AMPLIADO" docs/21_challenge_ampliacion_scopes_de_la_grabacion.md` → 0;
- `cargo xtask verify-docs` PASS.

**9. Documentation.** README (*Monitor an agent*), `docs/design/02_aisme-run.md` §5, `docs/20:143`,
the plan's `F0.ASSET.02` row, `docs/21`. CHANGELOG: *Fixed* for the pseudo-terminals, *Changed*
for the README's config remedy.

## Point 36 — The guest burst does not stress the ring

**Estado:** AUDITADO

**Implemented 2026-12-30.** The scenario names each failed condition; the block was run on the host with
three sets of values, and its three lines name what each lacks.

**Run in a guest 2026-12-30,** ubuntu-24.04: `attribution: PASS`, 4 011 of 4 011 opens, 0 dropped. The canary,
with a 4 096-byte ring, printed `attribution: FAIL - 289 dropped`, with 3 769 of 3 769 opens attributed, so
a drop does not read as a failed join.

**Emerged from point 4's run 7, not implemented.** Point 29's burst
(`find /usr/lib -xdev -type f -name '*.so*' … | head -z -n 20000 | xargs … cat`) produced 4 010 tool
opens on ubuntu-24.04, not the predicted ~20 000. The image has fewer shared objects. With a
3 801 µs longest tick and 0 drops, the run shows the 4 MiB ring holds this load. It does not show
that the scenario fails when the ring cannot, so the drop check has never been seen failing.
- **Harm today:** none to the recording. Attempt 5's `stop` counts drops and `seal` refuses any
  (ADR-14, condition 3).
- **Bias:** optimistic, about what the guest proves.
- **Falsified by:** a scenario run that drops events when the ring is shrunk back to 256 KiB.
- **Direction:** a burst sized by count rather than by file type (`find /usr -xdev -type f`, the
  first 50 000), and a one-off canary run with the ring at 256 KiB, after the commit, that must
  print `dropped` above 0.

**1. Challenge.**
- **The larger burst is not needed.** The claim it would test, that the 4 MiB ring holds a host's
  load, is measured on the host itself. Attempt 5 drained 65 589 events with a 45 858 µs longest
  tick, and dropped 0 (point 11). What the guest still lacks is one run in which the drop check
  fails. A canary gives that, whatever the burst's size.
- **256 KiB is too large for a reliable canary.** A ring record is the 320-byte `RawEvent`
  (`RAW_EVENT_SIZE`, `event.rs:16`) plus an 8-byte header, so 256 KiB holds about 800. The guest's
  longest tick was 3 801 µs (run 7). At that tick, 800 records are lost only if more than about
  210 opens arrive per millisecond, which is the host's peak, not the guest's. **4 KiB**, one
  page, holds 12 records: any burst of `xargs cat` overruns it in one tick. A ring buffer's size
  must be a power of two and a multiple of the page size, so 4 096 is valid.
- **The FAIL line misnames its cause.** Any failed condition prints *"declarations and sensed
  actions did not meet"* (`tests/scenarios/f0_asset02_attribution.sh:190`), including drops, a
  missing background child and a missing agent open. A canary that fails for the right reason
  would read as a join failure.
- **Harm today:** none. **Bias:** optimistic about the check's power. **Falsified by:** the canary
  run printing `attribution: PASS`.

**2. Verification.** Safe: the canary changes one constant, in a guest, after the commit, and
`git checkout` restores it.

**3. Implementation.**
- The burst is kept as it is.
- The scenario's `else` branch names each failed condition. A variable `WHY` collects, in order:
  - `attributed $ATTRIBUTED of $EXPECTED`, when they differ;
  - `$DROPPED dropped`, when not 0, or `drop count missing`, when absent;
  - `no background child`, when `BACKGROUND` < 1;
  - `no agent open`, when `AGENT` < 1;
  - `no tool open expected`, when `EXPECTED` < 1.

  The line becomes `echo "  attribution: FAIL - $WHY"`. The `PASS` condition is unchanged.
- **The canary**, after the commit, by the owner:
  1. `sed -i 's/with_byte_size(4 \* 1024 \* 1024, 0)/with_byte_size(4096, 0)/'
     crates/aisme-ebpf/src/main.rs`;
  2. `cargo xtask build-ebpf`;
  3. the scenario on ubuntu-24.04;
  4. `git checkout -- crates/aisme-ebpf/src/main.rs` and `cargo xtask build-ebpf` again.

**4. Tests.** The scenario is the test. **Acceptance:**
- `bash -n tests/scenarios/f0_asset02_attribution.sh` exits 0;
- the scenario on ubuntu-24.04 still prints `attribution: PASS`;
- the canary run prints `shapes: … dropped N` with N > 0 and `attribution: FAIL - … N dropped`;
- after the restore, `git status --porcelain` is empty.

**5. Documentation.** The scenario's header comment gains one sentence: the drop check is seen
failing with a one-page ring (this point). CHANGELOG: none; it is a test.

## Point 37 — `rec.sh start` does not see a running daemon

**Estado:** AUDITADO

**Implemented 2026-12-30.** `selftest.sh` prints three `ok` and `selftest: PASS`. Two differences from
section 3: `HOME` is scratch as well, because a `rec.sh` that ignored `SETTINGS` would edit the real
settings file, which is what section 4's reversal would have run; and the build adds
`aisme-forensicd`, which `stop` runs.

**Emerged during attempt 5, not implemented.** A second `start` while the daemon was running said
`wal already holds a recording` and printed the command that moves the WAL aside. Run, that
command would have moved the live recording's WAL from under its daemon. `start` writes
`$REC/daemon-up`, and `stop` removes it.
- **Harm today:** none; it was not run.
- **Bias:** destructive, if followed.
- **Falsified by:** a second `start` naming the running daemon and refusing without the move
  command.
- **Direction:** check `daemon-up` (and that the daemon's socket answers) before the `wal` check,
  and say "already started; run `session`".

**1. Challenge.**
- `start` checks the `wal` directory first (`rec.sh:73-77`) and never reads `daemon-up`. That
  marker is written at `:100` and removed by `stop` (`:123`).
- `session` already tells a live daemon from a dead one, by `pgrep -f "$REC/a.sock"` (`:108`).
- **The smallest fix is the same test, at the top of `start`:**
  - a marker with a live daemon is *"already started"*;
  - a marker with no daemon is a crashed run, whose hook may still be installed, so it says *"run
    `stop`"*, which removes the hook.
- **No test exists for `rec.sh`.** It cannot be exercised safely today, because `SETTINGS` is fixed
  to the owner's real `~/.claude/settings.json` (`:27`). Point 41 needs the same test harness.

**2. Verification.** Safe. Both branches refuse, and neither moves or deletes anything.

**3. Implementation.**
- `SETTINGS="${SETTINGS:-$HOME/.claude/settings.json}"`, and the comment above `REC` lists
  `SETTINGS` among the dry-run overrides.
- In `start`, after the `BIN` check and after point 41's check, before the `wal` check:

  ```bash
  if [ -f "$REC/daemon-up" ]; then
    LIVE=$(pgrep -f "$REC/a.sock" | head -1)
    [ -n "$LIVE" ] && die "a daemon is already recording into $REC/wal (pid $LIVE): run bash $0 session, or bash $0 stop"
    die "$REC/daemon-up is left by a daemon that is gone, and the hook may still be installed: run bash $0 stop"
  fi
  ```
- **New: `tools/reference-recording/selftest.sh`.** It needs no sudo and loads no BPF. It runs
  `rec.sh` against a scratch `REC` and a scratch `SETTINGS` (`{}`), with `BIN` pointing at
  `target/debug`. A fake `sudo` first in `PATH` prints `SUDO REACHED` and exits 99. Checks, each
  printing `ok` or `FAIL`:
  1. *Point 41:* `SENSOR=1 rec.sh start` exits 1, names ADR-14, prints no `SUDO REACHED`, and leaves
     `SETTINGS` unchanged.
  2. *Point 37:*
     - `SENSOR=0 rec.sh start` serves;
     - a second `start` exits 1, says `already recording`, and prints no `mv `;
     - `rec.sh stop` restores `SETTINGS` to `{}` (compared with `jq -S .`).
  3. *Point 37:* with `daemon-up` present and no daemon, `start` exits 1 and says `run bash`…`stop`.

  It kills only daemons whose command line holds its own scratch `REC`. It prints `selftest: PASS`
  and exits 0, or `selftest: FAIL` and exits 1. It builds with `cargo build -q -p aisme-agentd
  -p aisme-cli` first.

**4. Tests.** `selftest.sh` is the test. **Acceptance:** `bash tools/reference-recording/selftest.sh`
prints three `ok` and `selftest: PASS`, and exits 0. Run before the change, check 2 fails. That is
the reversal the revision repeats.

**5. Documentation.** `tools/reference-recording/README.md`:
- a *Self-test* section with the command, what it checks, its exit codes (0 pass, 1 fail), and
  that it needs no sudo and loads no BPF;
- the `start` description gains *"refuses while a daemon is recording, and after a crash points
  to `stop`"*.

## Point 38 — The recorder wrote entries in WAL order, and the format requires time order

**Estado:** AUDITADO

**Emerged from attempt 5's first `seal`, blocking point 11.** `seal-trace` refused the trace it had
just written: `OutOfOrder { line: 24059, t_offset_us: 5994192, previous_us: 5994195 }`.

**1. Challenge.** Measured on attempt 5's WAL: 12 lines step back in time, by up to 3.25 ms.
- 10 are a declaration after an open. A declaration is stamped when the control socket receives
  it, and it reaches the WAL a tick after sensed opens that happened later.
- 2 are opens. The ring is filled per CPU, and a deferred open is emitted at exit.

The recorder pushed entries in WAL order, so the written trace failed the format's own parser.
`duration_us`, taken from the last entry, could also miss the latest one. The fix is to sort the
entries by time after attribution. The sort is stable, so equal instants keep the recording's
order, and attribution, computed per event before the sort, is unchanged.
- **Harm today:** yes. A real recording could not be sealed.
- **Bias:** none on the data, which is a refusal.
- **Falsified by:** a WAL out of time order whose written trace does not parse.

**2. Verification.** Safe: an ordering of the output only.

**3. Implementation.** `crates/aisme-agentsim/src/record.rs`, `from_events`:
`trace.entries.sort_by_key(|entry| entry.t_offset_us)` before `duration_us`, with the measurement
in its comment.

**4. Tests.** New: `entries_are_in_time_order_even_when_the_wal_is_not`. An open precedes its
declaration in the input; the entries come out ordered, `duration_us` is the latest, the written
trace parses, and the open is still the call's. **Acceptance:** `cargo test -p aisme-agentsim
time_order` reports 1 passed. A dry `seal-trace --out` of attempt 5's WAL passes:
`65554 entries (38 tool calls) · attributed 14774 · ambiguous 7963 · unattributed 42779 · sha256
52bba844c6efcaf9c5a3eb8e48872ffb85d840eb3433952d20b7243584e9087d`.

**5. Documentation.** The comment at the sort. CHANGELOG *Fixed*.

## Point 39 — The sealed manifest named ADR-10 and called the fixture empty

**Estado:** AUDITADO

**Emerged while reading attempt 5's dry-sealed manifest before publishing it.**
- `xtask/src/seal.rs` writes `produced_by` with `(ADR-10)`.
- The fixture's manifest template, `tests/fixtures/reference-trace/manifest.toml`, says the
  recording is not an F0 deliverable and that "F0 leaves it empty".

Neither is true of a sealed recording under ADR-14. **Implemented:** `produced_by` names ADR-14 (by
ADR-11's mechanism), and the template's comment says when `F0.ASSET.02` records the fixture and that
the directory holds the schema until it is sealed. The fixture's sha256 excludes `manifest.toml`,
so it does not move: the dry seal gives `52bba844…` both before and after. `cargo test -p xtask
seal`: 7 passed. `verify-docs`: PASS.

**Privacy, checked on the dry-sealed trace before the real seal:**
- the trace holds offsets, action kinds, hashes, tokens and the declared tool name (`Bash` 34,
  `Read` 4);
- `grep -cE "/|ealcober|home|@"` gives 0;
- the manifest holds the agent, model, commit, duration and counts.
## Point 40 — The in-flight rule can credit a call with a helper the agent spawns during it

**Estado:** AUDITADO

**Implemented 2026-12-30.** Read-only over attempt 5's WAL, the rule gives 13 330 attributed, 7 828
ambiguous, 44 358 unattributed, 1 579 of them unconfirmed, and 2 background. That is version 1.2.0,
and 1.3.0 keeps its counts (`docs/20` point 11).
Four differences from section 3:
- **Only an open for reading counts as the marker.** The audit read the 36 children one by one: 35 open the
  snapshot read-only, once each, and the first **writes** it, 12 times. It is the shell Claude Code starts
  at the first command to read the user's profile and save the result. Its 53 opens are the agent's own, and
  version 1.1.0 credited them to the first call.
- **The marker is asked after the birth, not before the in-flight match.** A server started before the
  call never sources the snapshot either, so asking first would count it as unconfirmed, leave
  `background` at 0, and fail the scenario. The prediction's 1 526 already counted only children born
  in a call. With several calls in flight, a child without the marker is unconfirmed.
- `agent_child` takes the parent map and the agent, because `confirmed` is built with it before `Known`
  exists. A third test covers a helper beside two calls.
- The scenario's snapshot is under its own work directory, so it does not depend on the guest's `HOME`.

**In a guest,** 2026-12-30: `unconfirmed: 34`, `background: 60` and `attribution: PASS`. That scenario's
snapshot is written before the session, so the writing shell is covered by the unit test and by the
recording.

**Emerged while reading attempt 5's attribution before committing the fixture.** Point 28's rule
gives an action to the single in-flight call when the agent's child it descends from was born at or
after the call's start. A process that Claude Code spawns for itself during a `Bash` call, such as a
`git` query or a helper, meets the same condition and is credited to the call.

- **Harm today:** none measured. The fixture's `attributed` count may include such opens, and
  nothing consumes it yet. The correlation gate (§4.6) is the first consumer, in F3.
- **Bias:** optimistic, the direction `F0.ASSET.02` row (`:1373`) refuses. A correlator that uses
  the same time window would make the same error and score as right.
- **Bounded by measurement**, attempt 5's WAL:
  - excluding the MCP server born at launch, the agent's other children opened about 41 files per
    second while no call was in flight (7 265 opens over 178.5 s);
  - at that rate the 73.7 s of call windows would hold about 3 000 helper opens, a ceiling that
    assumes helpers run as often during a call as between calls;
  - the 4 `Read` windows, about 376 ms in all, would hold about 15 at that rate and hold 0. Read
    runs inside `claude`, so any child attributed to it would have been a helper. The 0 points
    toward fewer helpers during calls, but the window is too short to bound them.
- **Falsified by:** a measurement that names the process behind each attributed open. The WAL
  carries no command name, so it needs either the command name on the wire (`comm`, 16 bytes,
  from `bpf_get_current_comm`) or a guest scenario where the agent spawns a helper during a call
  and the count shows whether it was credited.

**Recommended:** measure before the correlation gate scores against the fixture, not before it is
committed. The WAL stays on the owner's machine, so a corrected rule re-derives the trace offline
and the manifest's `version` moves, as for condition 2. The full challenge-ampliar pass comes
with the next run on this plan.

**1. Challenge, measured 2026-12-23 without a wire change.**
- **The wire cannot carry a command name today.** `RawEvent` has 15 reserved bytes
  (`event.rs:165`), and `comm` is 16. Adding it is an L0 layout change and a `WIRE_VERSION` bump.
  That is too much for a question the WAL can already answer.
- **The WAL already identifies the tool's processes.** Claude Code's `Bash` tool runs each command
  in a shell that first sources a snapshot under `~/.claude/shell-snapshots/`. A helper does not.
  Measured on attempt 5's WAL with a read-only script, over the agent's direct children whose
  first open falls in a call window (harness excluded):
  - **36 children open a snapshot**, with 21 211 opens. 35 read it, for 34 `Bash` calls, and one, the
    first, writes it (53 opens). **No child born outside a window opens one** (0).
  - **40 children never do**, with 1 526 opens: 1 391 with one call in flight, so attributed today,
    and 135 with several, so ambiguous. Their largest are 190 and 185 opens, then a run of 45s,
    which is a helper repeated with the same shape. Their paths are Claude Code's
    `/tmp/claude-<uid>/` (750), the repository (about 370) and the loader's (about 180).
- **The bias is therefore measured, not bounded: 1 391 of the 14 774 attributed (9.4 %)** come from
  children with no evidence of being the tool's, 1 444 (9.8 %) with the shell that writes the snapshot. That is well under the rate-based ceiling of
  about 3 000 above, and still optimistic. It is the error `F0.ASSET.02` row (`:1373`) refuses in
  a ground truth.
- **Two remedies:**
  - **(A), recommended.** The in-flight rule also requires evidence: the agent's child must have
    sourced the tool's shell snapshot somewhere in its subtree. A child born during a call without
    it is a new class, `unconfirmed`, counted apart and never attributed. This moves the error to
    the conservative side: an unconfirmed tool process is visible as unattributed, while a helper
    counted as the tool's is not (`record.rs`'s own principle).
  - **(B)** Keep the rule, and state the 9.4 % in the manifest and the plan row beside
    `attributed`. The correlation gate then scores against a ground truth known to be about 9 %
    optimistic, in the direction its correlator would share.
- **Cost of (A):**
  - **The marker is Claude Code's.** Another agent needs its own, and the constant says so. The
    reference trace is a Claude Code session, and so is every recording `rec.sh` makes.
  - **If Claude Code moves the snapshot, the failure is loud.** Every `Bash` child becomes
    unconfirmed, `attributed` falls to 0, and `seal-trace` refuses a trace with nothing attributed
    (plan `seal-trace` row (`:3876`)).
  - **The guest scenario gains the marker,** in point 29's agent, and a helper child.
- **Falsified by:** the re-derived trace (point 42's version 1.1.0) attributing fewer than 13 000,
  or more than 13 700. That would mean the script's split and the recorder's rule disagree, and the
  difference is read before sealing.
- **Finer rules, measured 2026-12-23** on the same WAL. The script reproduces today's 14 774
  attributed, 7 963 ambiguous and 2 background exactly. Its figures are the same whichever way it
  pairs ends with starts, first-in-first-out or last-in-first-out, because the text dump lacks the
  `toolcall_id`:
  - **Owning a confirmed shell by its birth adds 0.** The rule tried: a shell born while exactly
    one `Bash` call was open belongs to that call, even beside a `Read`, which spawns no process.
    It yields the same 13 383 as (A). All 7 828 ambiguous opens of confirmed shells come from
    shells born while another `Bash` call was open, so they are parallel `Bash` calls.
  - **Parallel `Bash` calls stay ambiguous.** Nothing on the wire links a declaration to its shell:
    no command line, and `execs = 0` in the fixture. Pairing by spawn order would be a guess in the
    optimistic direction. Tagging the command through the hook (`updatedInput`) would modify the
    observed agent, which `H-06` forbids.
  - **The 40 helpers are Claude Code's own `git` queries.** Their most opened names are `HEAD`,
    `config`, `.gitignore`, `exclude` and `attributes`. They are born from 10.5 ms to 27 s after the
    call's start, median 1.6 s, which is not the command's shape.
  - **(A) also contains point 43.** After the last moment with no call open (171.5 s), 204 helper
    opens are attributed only because three calls never close. Under (A) they are unconfirmed. The
    3 051 confirmed opens after that moment belong to the single call open from 185.5 s to 198.5 s.

**2. Verification.** (A) is safe, testable and conservative. (B) is clear but leaves a known
optimistic error in a published ground truth.

~~**BLOQUEO:** the owner decides between (A) and (B).~~ **Decided (A) by the owner on 2026-12-23.**
The choice defines the published fixture's ground truth, and the fixture has an audience outside
this repository. (A) costs one Claude Code-specific constant, and it fails loudly. (B) would publish
an error in the direction this project treats as urgent. Section 3 is the implementation, and
"Under (B)" below no longer applies.

**3. Implementation, under (A).**
- `crates/aisme-agentsim/src/record.rs`:
  - `const TOOL_SHELL_MARKER: &str = "/.claude/shell-snapshots/";` with a `ponytail:` comment:
    Claude Code's Bash tool sources a snapshot from there; another agent needs its own marker; if
    the path moves, `attributed` falls to 0 and `seal-trace` refuses, so the failure is loud.
  - `Known` gains `confirmed: HashSet<u32>`, the agent's children whose subtree opened a path
    containing the marker. It is filled in one pass over the `FileOpen` events, before
    attribution, with the same walk to the agent's child that `attribute` uses (factored into one
    `fn agent_child(tgid, &Known) -> Option<u32>`, so the two cannot disagree).
  - In `attribute`, after `under_agent` is established and before the in-flight match: a child not
    in `confirmed` returns `Attribution::Unconfirmed`. Ambiguity is decided only among confirmed
    children.
  - `Attribution::Unconfirmed` is counted in `unattributed` and in `Tally::unconfirmed`, and
    `Recorded` gains `unconfirmed: u32`.
- `crates/aisme-agentsim/src/main.rs`: `unconfirmed: N (agent children born during a call that
  never sourced the tool's shell snapshot, inside unattributed)`.
- `tests/scenarios/f0_asset02_attribution.sh`, point 29's agent:
  - the scenario writes `$HOME/.claude/shell-snapshots/snapshot-scenario.sh` (one comment line);
  - the tool's shell sources it first: `. "$HOME/.claude/shell-snapshots/snapshot-scenario.sh";`
    before `echo $$ > tool.pid`;
  - during the call, the agent also spawns a helper, `sh -c 'cat /etc/hostname >/dev/null'`,
    with no snapshot;
  - the summary parses `unconfirmed:`, and PASS also needs `unconfirmed` ≥ 1, with `attributed`
    still equal to the tool's own opens;
  - `WHY` (point 36) gains `no unconfirmed helper`.
- **Re-derivation, by the owner, offline,** after point 42:
  `cargo xtask seal-trace ~/.local/share/aisme-rec/wal --agent "Claude Code 2.1.356" --model opus
  --wallclock 252 --commit 197e589aee9c06ccba9d24084270267c6baaadb3 --version 1.1.0`.
  It does not go through `rec.sh seal`, which would read today's `claude --version`.
  - **Predicted:** about 13 383 attributed, 7 828 ambiguous and 44 305 unattributed, of which about
    1 526 are unconfirmed, within ±2 %.
  - **Outside ±2 %:** the script and the rule differ, and the difference is read before
    committing.

**4. Tests, under (A).**
- Changed: every `record.rs` test whose tool child is attributed through the agent rule gains one
  `FileOpen` of `/home/u/.claude/shell-snapshots/s.sh` in that child's subtree, before its other
  opens. At least `a_hook_run_through_a_shell_is_attributed`; the implementer finds the rest by
  running the module.
- New:
  - `a_child_born_during_a_call_without_the_tool_marker_is_unconfirmed`: two children born during
    one call, one sourcing the marker; only the marked one's opens carry the token, and the other's
    count as `unconfirmed`.
  - `the_marker_in_a_grandchild_confirms_its_agent_child`: the marker opened by the tool shell's
    child confirms the shell.
  - `the_shell_that_writes_the_snapshot_is_unconfirmed`, with the open flags of the recording.
- **Acceptance:**
  - `cargo test -p aisme-agentsim` passes, with the new tests;
  - the guest scenario on ubuntu-24.04 prints `unconfirmed: N` with N ≥ 1 and `attribution: PASS`;
  - the offline re-derivation lands within the prediction, and `cargo xtask verify-docs` reports
    `v1.3.0 · sha256 matches`.

**5. Documentation, under (A).**
- The plan's `F0.ASSET.02` row: the in-flight clause gains *"and whose subtree sourced the agent's
  tool shell snapshot (for Claude Code, `~/.claude/shell-snapshots/`); a child born during a call
  without it is counted as unconfirmed"*. The sealed figures move to version 1.1.0's.
- `record.rs`'s module doc, the same sentence.
- STATE's Done row for `F0.ASSET.02`: the 1.1.0 figures, and *"open on it"* removed.
- CHANGELOG: *Changed*, one line.

**Under (B):** the plan row and the manifest's comment state *"of `attributed`, up to 1 391
(9.4 %) come from agent children with no evidence of being the tool's (`docs/22` point 40)"*.
Nothing else changes.

## Point 41 — `rec.sh` still loads the sensor on the host after ADR-14 is spent

**Estado:** AUDITADO

**Implemented 2026-12-30.** `selftest.sh`'s first check prints `ok`: exit 1, ADR-14 named, `sudo` not
reached and the settings unchanged.

**1. Challenge.**
- ADR-14 is spent (its status line), and says *"No attempt 6. A further failure needs a new ADR"*.
  `I-12` names it as the last of the exception's three ADRs (`docs/ai/invariants.md`).
- `rec.sh start` with its default `SENSOR=1` still runs `sudo setpriv … aisme-agentd --sensor`
  (`rec.sh:92-94`) once the `wal` is moved aside. Its own refusal message still says *"ADR-14
  permits one more"* (`:75`).
- **Harm today:** none; nobody ran it.
- **Bias:** compliance. The exception creeps by a script that still permits it, which is the risk
  ADR-14 names first.
- **Falsified by:** `SENSOR=1 rec.sh start` refusing on a sealed fixture before it reaches `sudo`.

**2. Verification.** Safe. The refusal comes before any side effect. `SENSOR=0` dry runs, which
load no BPF, keep working.

**3. Implementation.**
- In `start`, first after the `BIN` check, when `SENSOR=1`, read `entry_count` from
  `$REPO/tests/fixtures/reference-trace/manifest.toml` with `sed -n 's/^entry_count = \([0-9]*\).*/\1/p'`.
  - **Empty** (unreadable) → `die "cannot read the fixture's entry_count; not loading the sensor"`.
    An absent value is not read as 0 (general rule 9).
  - **Above 0** → `die "the reference trace is sealed and ADR-14 is spent: a further host sensor
    load needs a new ADR (I-12). SENSOR=0 runs without the sensor."`
- The `wal` refusal (`:75`) drops *"and ADR-14 permits one more"*. It reads *"… already holds a
  recording. Move it aside first:"*.
- The header comment (`:2-3`) gains: *"ADR-14 is spent (2026-12-22): `start` refuses the sensor
  once the fixture is sealed; `SENSOR=0` dry runs remain."*

**4. Tests.** Check 1 of `tools/reference-recording/selftest.sh` (point 37). **Acceptance:** that
check prints `ok`, and `selftest: PASS`.

**5. Documentation.** `tools/reference-recording/README.md`: one sentence under `start`, the
refusal and its reason. ADR-14: no change, the script now enforces what it says.

## Point 42 — `seal-trace` writes version 1.0.0 whatever the fixture held

**Estado:** AUDITADO

**Implemented 2026-12-30.** `cargo test -p xtask seal`: 10 passed. Three differences from section 3:
- **An option with no value is an error.** `--out` or `--version` written without one read as absent, and an
  absent `--out` means the fixture. `a_flag_without_its_value_is_refused`.
- **`--out` writes its manifest template with `entry_count = 0`.** The template is the fixture's own
  manifest, which is sealed, so a first seal into an empty directory would have been refused.
- A manifest with no `entry_count` is refused, since an absent count is not a zero. `Meta` holds the
  version as three numbers.

**1. Challenge.**
- `seal` writes `("version", string("1.0.0"))` unconditionally (`xtask/src/seal.rs:276`), and
  overwrites `trace.txt` without reading what the directory holds (`:266`).
- A second seal into the fixture, with different content, keeps version 1.0.0 and passes
  `verify-docs`, because the hash is rewritten with it. `assets.rs:4-5` names that as the reason
  manifests exist: *"an unversioned corpus edit can turn a red build green"*.
- Point 40's re-derivation needs exactly that second seal.
- **Harm today:** none; one seal.
- **Bias:** optimistic. A changed ground truth looks like the certified one.
- **Falsified by:** a reseal without a higher version being refused, with the fixture untouched.

**2. Verification.** Safe. The check runs before any write.

**3. Implementation.**
- `parse` accepts `--version <x.y.z>`: three dot-separated unsigned integers, or a usage error.
  `Meta` gains `version: Option<String>`. The usage string adds `[--version <x.y.z>]`.
- In `seal`, before `std::fs::write(dir.join("trace.txt"), …)`:
  1. `crate::assets::read(dir)`;
  2. **when its `entry_count` > 0**, the directory is sealed:
     - with no `--version`, `Err("the fixture is sealed at v{current}; a reseal names --version
       above it")`;
     - with a version not strictly above `current` (compared as a `(u64, u64, u64)` tuple),
       `Err("--version {v} is not above the sealed v{current}")`;
  3. the version written is `--version`'s, or `"1.0.0"` for a first seal.
- `rec.sh seal` is unchanged: on the sealed fixture it is refused by this check, which is the
  intended default.

**4. Tests**, in `seal.rs`'s module:
- `a_sealed_directory_is_not_resealed_without_a_higher_version`:
  - seal into a scratch directory;
  - seal again with no version: `Err`, and `trace.txt`'s bytes unchanged;
  - with `1.0.0`: `Err`;
  - with `1.1.0`: `Ok`, and the manifest reads `version = "1.1.0"`.
- `a_version_must_have_three_numbers`: `parse` refuses `--version 1.1` and `--version 1.x.0`.

**Acceptance:** `cargo test -p xtask seal` passes with 9 tests (7 + 2); `cargo xtask verify-docs`
PASS.

**5. Documentation.**
- The plan's `seal-trace` row (`:3876`) gains: *"a sealed directory is resealed only with
  `--version` above its own"*.
- CHANGELOG: *Changed*, one line.

---

## Point 43 — Three of attempt 5's calls have no end, and the recorder reads them as still running

**Estado:** PENDIENTE

**Emerged 2026-12-23 while measuring point 40's finer rules.** Attempt 5's WAL holds 38 starts and
35 ends (73 `ToolCall` events). The hook subscribes to all four end events
(`deploy/hooks/aisme-hooks.json`: `PostToolUse`, `PostToolUseFailure`, `PermissionDenied`,
`PostToolBatch`), so a failed or denied call is not the cause. After the last moment with no call
open (171.5 s), five calls start (185.5, 198.5, 201.5, 203.1 and 224.8 s) and two end (both at
203.2 s). `in_flight_from` (`record.rs:476`) therefore never returns to zero for the last 80 s of
the session.

- **Harm today:** three effects, each measured or bounded by point 40's script:
  - 204 helper opens are attributed in that stretch, inside point 40's 1 391. This is optimistic,
    and (A) removes it;
  - every action after 198.5 s is tangled, so ambiguous rather than attributed. This is
    conservative;
  - idle activity after a call's real end reads as in flight, so it is background rather than
    unexplained. Both carry token 0, so this is neutral for the counts.
- **Absence read as a value:** a call with no end is treated as running until the recording
  stops, and nothing in the recorder's summary or the manifest says how many there were.
- **Falsified by:** a cause found for the three missing ends that is not the harness, such as a
  declaration lost between `aisme declare` and the daemon. `crates/aisme-cli/src/declare.rs`
  returns 0 without a word on three paths:
  - the socket refuses (`:79-83`);
  - the write fails or exceeds its 100 ms budget (`:95-106`);
  - the daemon answers `rate_limited`, which is read and not obeyed (`:107-111`).
- **To amplify:** the cause, which the next session can measure in a guest by interrupting a call
  with Esc and stopping the daemon with a call in flight. Then the remedy, which at minimum is an
  `unclosed: N` line in the recorder's summary and the manifest.

## Point 44 — The smoke run's control expects a pseudo-terminal to be refused

**Estado:** AUDITADO

**Emerged 2026-12-30 while implementing point 35, and it blocks that point.** `rec.sh smoke` runs three
writes under `/`, where all must pass, and under the discarded set, where none may. One of the three
allocates a pseudo-terminal, which every scope admits since point 35.

**1. Challenge.** Left as it was, `smoke` prints `SMOKE FAIL` with nothing wrong. Removing the
pseudo-terminal from the writes would lose a check of ADR-11's Decision 3 under `/`. It stays there,
and the control counts the other two.
- **Harm today:** none; the ADR is spent, and `smoke` loads no sensor. **Bias:** conservative.
  **Falsified by:** the control printing `COMM_OK` or `HOME_RENAME_OK`.

**2. Verification.** Safe: the control can still fail, with two writes a narrow scope refuses.

**3. Implementation.** `tools/reference-recording/rec.sh`, `smoke`: the control's count matches
`(COMM|RENAME)_OK`, and its comment and message say what is expected.

**4. Tests.** The three writes, run by hand on the host with this tree's `aisme run`, no sensor: under
`--scope /`, `PTY_OK COMM_OK HOME_RENAME_OK`; under two narrow scopes, `PTY_OK` alone. The whole phase
prints `SMOKE PASS` and exits 0 with a scratch `HOME` outside `/tmp`, which the control admits, and a
stand-in for `claude`.

**5. Documentation.** `tools/reference-recording/README.md`, the `smoke` row.

## Point 45 — A `start` that fails after installing the hook leaves it installed

**Estado:** PENDIENTE

**Emerged 2026-12-30 from point 37's reversal, not implemented.** `rec.sh start` installs the hook, and
then `sudo` can be refused or the daemon can fail to serve. Both exit before `daemon-up` is written, so
`stop` answers `nothing was started` and the hook stays in the settings file; the next `start` refuses
because the file already has hooks.
- **Harm today:** a path, in the owner's own settings; the backup is in `$REC/settings.before.json`.
  **Bias:** none on a recording, which does not begin. **Falsified by:** a refused `start` that leaves
  the settings as they were.
- **Direction:** install the hook after the daemon serves, and check it in `selftest.sh` with its fake
  `sudo`.

## Order and measurements

1. Points 6, 7 and 9 are independent and small. Point 5 waits for the owner.
2. Points 1, 2 and 3, then point 4 in a guest. Point 4's two numbers, `attribution` and
   `parents_unknown`, are the batch that decides whether 10 and 11 may proceed.
3. Point 8 is documentation and can go with any of them.
4. **Second round, after the guest runs:** points 17, 18 and 19 are independent and go in one
   `challenge-implementar` run. Measurement batch, all in guests, predicted before any is run:
   - `vm probe` on ubuntu-20.04 (5.4) and ubuntu-24.04 (6.8). Both `task_newtask_offset` rows
     `MATCHES`: point 17's constants hold. Any `DIFFERS`: the program does not ship with those
     constants. The kernel that differs is named, and the constant becomes per-kernel or the hook
     changes.
   - `--load-sensor` on ubuntu-20.04: accepted, so the three-program object passes the oldest
     verifier. Refused: the refusal names the program, and point 17 goes back to its challenge.
   - Point 4's scenario on ubuntu-24.04. `attribution: PASS` with `0 without one`, a `run: final
     drain:` line and `resolver: 0 path(s) under the daemon's own /proc` means 17, 18 and 19 hold.
     PASS with a non-zero unknown count means in-session processes escape `task_newtask`, and
     which ones is in the WAL. FAIL with a zero unknown count means the join itself is wrong, not
     its inputs.
5. Point 20 (ADR first) and point 21 come after, and do not block point 11. Point 11 waits for
   step 4's PASS.
6. **Third round, the points amplified on 2026-12-22 after the revision.**
   - **Point 25 first**: it is recommended before point 11, because the one recording ADR-11
     allows must be able to say whether it is complete.
   - Then points 20, 21, 22, 23 and 24, which are independent. Points 13 and 15 are documentation
     and tooling, and can go in the same run.
   - Measurement batch, in guests, predicted before any is run: point 4's scenario on ubuntu-24.04
     after 20, 21, 23 and 25, which must print:
     - `run: longest tick` under 5 000 µs (point 20);
     - `paths: 0 empty` (point 21);
     - `attributed: 34 of the tool's 34` with the verdict at equality (point 23);
     - `sensor: 0 event(s) dropped in the kernel` (point 25).

     Also `tests/scenarios/f2_ws11_inferred_denial.sh` must still print `ws11: PASS` (point 21).
   - Any line that misses its prediction names the point to reopen.
7. **Fourth round, after attempt 4:**
   - **Point 31 first**, since it is the owner's decision: whether a further recording is
     authorised at all.
   - Then points 28, 29, 30 and 32 in one run. Point 28 is offline and re-processes `discarded-4`;
     point 29's scenario needs points 28 and 30.
   - Then point 33 (guest), and points 34 and 35, which are independent.
   - Measurements, predicted before any is run:
     - `discarded-4` re-processed: `attributed` within 5 % of 10 858, `ambiguous` near 1 001;
     - point 29's scenario: `attribution: PASS`, 0 drops, `background ≥ 1`, `agent ≥ 1`;
     - debian-11 `--load-sensor` accepted.
   - Then attempt 5, if point 31 is granted.

8. **Fifth round, after the fixture, amplified 2026-12-23:**
   - **Points 35, 36, 37, 41 and 42 in one `challenge-implementar` run.** They are independent,
     except that 37 and 41 both edit `start` (41's check first) and share `selftest.sh`.
   - **Point 40 is decided (A)** and goes in the same run, after 42, because its re-derivation
     needs `--version`.
   - **Point 43 is PENDIENTE** and needs a `challenge-ampliar` pass, with its guest measurement,
     before it is implemented. It does not block the others.
   - Measurements, predicted above, after the commit:
     - point 36's canary in a guest (FAIL naming the drops);
     - the scenario on ubuntu-24.04 (PASS, and `unconfirmed` ≥ 1 under (A));
     - under (A), the owner's offline re-derivation (about 13 383 attributed, ±2 %).

## Fallen claims, with their lesson

- *"Attribution works"* (README, status table): true for supervised opens, false for sensor
  events. Lesson: a join verified on one producer's events is not verified for another producer.
- *"Ingest fills `ppid` from `/proc/<tgid>/status`"* (`main.rs:185`): no code does. Lesson: a
  comment that names work elsewhere is a claim, and it needs a test that fails without that work.
- *"The majority of actions attributed"* (my prediction for attempt 3): 0. Same lesson as the
  first.
- *"`start` waits for the daemon"* (my script): it waited for a file. Lesson: readiness is what
  the component says, never the existence of an artefact it may have left behind.
- *"The parent fill leaves few events without a parent"* (point 4's prediction): 88 of 98. Lesson:
  a fill that races process exit is only as good as the drain's latency, and that latency was
  claimed (`main.rs`: "Nothing in the loop blocks"), never measured.
- *"`attribution: PASS`"* (guest runs 2 and 3): the check accepted any single action, where the
  plan asked for the tool's own. Lesson: when implementing an acceptance check, a weaker predicate
  than the plan's is a defect, not a simplification.
- *"`--load-sensor` on 5.4 judges the three-program object"* (mine, point 17's acceptance step 4):
  5.4 refuses the ring buffer before any program is judged, and F2 does not support it. Lesson:
  the oldest kernel for a check is the oldest the phase supports, not the oldest in the matrix.
- *"The scenario's `sensor:` grep already prints the drop line"* (mine, point 25's step 4): it
  keeps only lines with `parent`, so run 5 could not show the count. Lesson: when an acceptance
  depends on a filter, run the filter on the new line before claiming it passes.
- *"A deferred open is invisible except for its path"* (mine, point 21): the discarded slot had
  already taken a sequence number. Lesson: everything an event consumes before it can be
  discarded is part of the deferral.
- *"The guest scenario proves the join in the real topology"* (mine, point 4): its hooks ran
  `aisme declare` directly from the agent, and Claude Code runs them through `sh -c`. Run 6 PASSed
  and attempt 4 attributed 0. Lesson: a scenario that stands in for a host is checked against the
  host's own process tree, read from a host WAL, before its PASS is trusted.
- *"Attributed is the majority of actions"* (`docs/20` point 9, and point 11's prediction): in a
  real session the MCP servers' and the agent's own opens dominate. Offline, about 10 858 of
  48 778 opens are a tool's. Lesson: a session's background is part of its shape, and the
  prediction names it.
- *"The resolver's linear cache scan stalls the loop"* (mine, point 30): a hit costs 596 ns.
  Lesson: time the suspected stage before naming it.
- *"A check on the resolved result covers every route through `/proc/self`"* (mine, point 19's
  amplification): a magic link (`/proc/self/fd/N`, `exe`, `cwd`, `root`) resolves to the real file,
  so `/dev/stdout` came back as the process's own output file. Lesson: in `/proc`, a link and its
  target live in different namespaces of meaning; test the routes, not just the destination.
- *"The probe tells where the declaration was lost"* (mine, run 2): placed before the hook, it
  changed the hook's timing. Lesson: a probe goes where it cannot move what it measures.
- *"36 children source a snapshot: one per `Bash` call, plus two calls that started a second shell"*
  (mine, point 40): one of them writes it. The count was two over, the explanation was written without
  looking at the two, and the open flags were in the WAL. Lesson: a surplus with a plausible reason is
  opened and read, one by one, before the reason is written down.

## Register of claims not verified

- ~~How many short-lived processes exit before their first event is drained (point 2).~~
  **Measured** in point 4's run 3: 88 of 98 opens, behind the stall of point 17.
- That guest run 1's lost declarations are point 17's stall plus point 18's shutdown. Fits every
  number in that run; not reproduced on demand.
- ~~That `task_newtask` fires in the **parent's** context (point 17).~~ **Measured** in point 4's
  run 4: every in-session event carried its real parent, 97 of 97 (`ppid` 1058 → 1061 → 1065 →
  1066 matches the scenario's process tree).
- ~~That `task_newtask`'s offsets on 5.4 and 6.8 are 8 and 32 (point 17).~~ **Measured** by
  `vm probe`: `MATCHES` on both.
- That older kernels declared `sched_process_fork`'s command names as fixed 16-byte arrays, so that
  its offsets move across the matrix. It is from memory. Point 17's choice does not rest on it
  alone: the 7.2.15 layout with `__string` and the missing thread/process distinction are both
  read from the headers.
- ~~That the caller's path page is resident by `sys_exit_openat` (point 21).~~ **Measured** in
  point 4's runs 5 and 6: `paths: 0 empty`, with the deferred opens carrying their path.
- ~~That a session process can leave its session cgroup by writing its pid into a `cgroup.procs`
  it owns, and so leave the sensor's view.~~ **Measured** on the host (point 34): yes under a
  scope that covers `/sys/fs/cgroup` (`--scope /`), no under a narrow one (`--scope /tmp`).
- That attempt 4's 39 ms tick was a dentry-cache miss reading metadata from a slow disk on the
  loop's thread (point 30). Not measured. Point 30's resolver timing measures the resolver's share.
- That an MCP server's work during an MCP tool call cannot be told apart from its own (point 28's
  `background` class). It is a reasoned limit, not measured on a session with MCP tool calls.
- ~~Whether GitHub's *non-provider patterns* scanning is free for a public repository (point 9).~~ **Not confirmed** by GitHub's documentation, and so treated as not free; point 9 covers the patterns locally.
- ~~That Claude Code spawns no helper during a `Bash` call whose opens point 28's rule credits to
  the call (point 40).~~ **Measured** (point 40): 1 444 of the 14 774 come from agent children
  that never read the tool's shell snapshot.
- That every agent child **reading** `~/.claude/shell-snapshots/` is a `Bash` tool's shell, and no
  helper does (point 40's marker). It fits attempt 5: 35 such children, all in call windows, for
  34 `Bash` calls. Not confirmed from Claude Code's source.
- Why three of attempt 5's calls have no end (point 43): an interrupted call firing no end hook, a
  call still running at `stop`, or a declaration lost on one of `declare.rs`'s silent paths. None
  is measured.
- That Claude Code's `Grep` and `Glob` tools spawn their search process directly, with no shell
  snapshot, so that under point 40's (A) their work would count as unconfirmed. Attempt 5 has no
  such call, so the fixture is not affected. Not confirmed from Claude Code's source.
- ~~That no consumer of `ts_ns` reads it as epoch time (point 1).~~ **Checked** in point 1's
  implementation: `record.rs` compares relative times, `forensicd` prints the raw value, `ring.rs`
  stamps a gap.

---

## Revision (challenge-revision), 2026-12-22 — audited, not sealed

**Scope.** The points with code or documentation in `6641b43`, `d0a1fdf`, `b019812` and `0613ed3`:
1–10, 12, 14 and 16–19, audited against the code as of `0613ed3`. All sixteen are `AUDITADO`.

**Not sealed, by rule.** A seal needs every point `AUDITADO`. Point 11 is `BLOQUEO`: the final host
recording is the owner's, and it is the step after this revision. Points 13, 15 and 20–25 are
`PENDIENTE` by decision or as they emerged; point 25 is recommended before point 11, because the
recording cannot be repeated. The seal belongs to the run that closes point 11.

**Reversion, real and not mental.** Each point's production change was undone on a clean tree, its
tests were run, and the change was restored with `git checkout`. Every one failed with the fix
undone:

| Point | Change undone | Test that failed |
|---|---|---|
| 1 | the declaration stamped on the wall clock | `a_declaration_is_stamped_on_the_boot_clock` |
| 2 | `/proc` read returns nothing | 3 of the 5 `parent` tests |
| 3 | `--out` ignored | `seal_into_another_directory_leaves_the_fixture_alone` |
| 5 | explicit socket not enforced | `an_explicit_socket_that_does_not_answer_refuses_the_session` |
| 6 | the session line on stdout | `the_supervised_commands_stdout_is_untouched` |
| 7 | own socket never removed | `a_clean_exit_removes_its_own_socket_and_no_other` |
| 9 | the scan always passes | `the_secret_scan_step_fails_on_a_finding`; and with a planted `.env`, the pre-commit hook itself exits 1 with `FAIL tools/secret-scan/secret-scan.sh --staged` |
| 12 | a zero parent overwrites a known one | `an_unknown_parent_does_not_erase_a_known_one` |
| 14 | `ipc: serving` printed before the bind (window widened by 50 ms) | `the_serving_line_comes_after_the_bind` |
| 17 | the kernel's parent overwritten; threads counted as processes | `a_parent_from_the_kernel_is_kept_and_counted`; `only_a_new_process_is_recorded_as_a_child` |
| 18 | the final drain drains nothing | both `final_drain` tests |
| 19 | the alias check removed | `a_path_through_the_daemons_own_proc_is_left_unresolved` |

Points 4 and 16 are guest checks (point 4's run 4), and 8 and 10 are documentation, checked by
`verify-docs` and by reading the design document's row.

**Acceptance criteria, run as written.** All pass. Point 2's count reads 5 where it says 3 (below).
Suite: `cargo test --workspace`, 425 passed, 0 failed. Clippy `-D warnings` is clean, `fmt` is
clean, and `verify-docs`, `verify-budgets`, `verify-layering` and `test-skeleton` all PASS.

**Findings.**
- MENOR, remediated: README said 405 tests; 425.
- MENOR, remediated: point 2's acceptance said 3 `parent` tests; 5 since point 17.
- New, not a deviation: point 24 (the standalone `--serve-ipc` mode leaves its socket).
- New, recommended before point 11: point 25 (kernel drops are counted and never read).
- Wiring checked: the callers of every changed symbol (`boot_ns`, `ParentCounts::snapshot`,
  `ParentCache::fill`, `PROGRAMS`, `parents_report`, `drain_after_stop`, `final_drain`,
  `RealpathResolver::resolve`, `secret_scan`, `target_dir`, `remove_own_socket`) compile against the
  new contracts, and none is left unused. No `ts_ns` consumer reads it as epoch time. No script
  reads `aisme run`'s banner from stdout alone.

**Constraints that hold from here.**
- Every producer stamps `CLOCK_BOOTTIME`.
- A session process's parent comes from `AISME_PARENTS`, and `/proc` serves only processes created
  outside a session.
- The resolver never answers from the daemon's own `/proc`, and never resolves a relative path.
- A stop by signal drains before it reports.
- A named `AISME_AGENTD_SOCKET` makes registration mandatory.
- The gate scans for credentials at every commit.

---

## Revision (challenge-revision), 2026-12-22, second round — audited, not sealed

**Scope.** `38edd09` (points 13, 15, 20–26) and `d8bfe02`, against the code as of `d8bfe02`. Points
13, 15, 20, 21, 22, 23, 24 and 26 are `AUDITADO`.

**Not sealed, by rule.**
- Point 11, the final recording, is `BLOQUEO`.
- Point 25's guest half has not been observed, because the scenario hid its line until this
  revision.
- Point 27, remediated here, awaits its guest run.

**Closed by point 4's run 6** (2026-12-22): points 25 and 27 hold in the guest, and both are
`AUDITADO`. The only point not audited is 11, the final recording, which is the owner's and seals
this plan.

**Reversion, real.** Each production change was undone on a clean tree and restored with
`git checkout`. The test failed in every case:

| Point | Change undone | Test that failed |
|---|---|---|
| 15 | bare citations never found; only the first directory read | `a_bare_plan_citation_is_refused`; `citations_in_subdirectories_are_checked` |
| 20 | no flusher under `Group` | `a_group_commit_is_synced_before_the_sink_closes` |
| 22 | `openat2` never used | `a_crafted_symlink_to_a_magic_link_is_left_unresolved` |
| 23 | the harness guard removed | `a_hooks_own_action_is_never_attributed` |
| 24 | `--serve-ipc` alone accepted (the first attempt did not apply, so it was redone on the formatted text) | `serve_ipc_without_run_is_refused` |
| 25 | the per-CPU sum wrapping | `per_cpu_drops_are_summed` |
| 26 | the cursor written in place (canary after `38edd09`) | `a_cursor_is_replaced_whole_not_truncated_in_place` |

Point 13's acceptance is `cargo doc` (2 matches on `register`, 0 on `json_string`). Point 21 is
eBPF, which no host test can load (`I-12`); its guest run gave `paths: 0 empty`.

**Findings, remediated.**
- **BLOQUEANTE, point 20:** the WAL's `Drop` discarded a failed final `sync_all`, and a flusher
  failure after the last `append` was never read. Both are printed now.
- **BLOQUEANTE, point 21, recorded as point 27:** a deferred open's discarded slot consumed a
  `seq`. The number is taken at submit.
- **BLOQUEANTE, point 25:** the scenario's grep hid the drop line, so its acceptance could not be
  met. Widened.

**Constraints that hold from here.**
- The WAL keeps the disk off the loop by default, and every sync failure is reported, returned or
  printed.
- No discarded event consumes a sequence number.
- Every plan citation is anchored and checked.
- A hook's own actions are never a tool call's.

---

## Revision (challenge-revision), 2026-12-22, third round — audited, not sealed

**Scope.** `2116b1c` (points 28–35) and `30a5126`, against the code as of `30a5126`. Points 28–34
are `AUDITADO`.

**Not sealed, by rule.**
- Point 11 (attempt 5, the recording) and point 35 (`docs/21`'s own run) are `BLOQUEO`.
- Point 36 (a burst that stresses the ring) is `PENDIENTE`.

**Reversion, real.** Each change undone on a clean tree, its test run, and restored with
`git checkout`:

| Point | Change undone | Test that failed |
|---|---|---|
| 28 | no agent (ancestry only) | `a_hook_run_through_a_shell_is_attributed`, `a_child_born_before_the_call_is_background`, `a_hooks_declaration_explains_the_actions_of_its_sibling`, `a_spurious_end_does_not_close_another_call` |
| 28 | no birth guard | `a_child_born_before_the_call_is_background` |
| 28 | the agent's own action not set apart | `the_agents_own_open_is_counted_as_the_agent` |
| 28 | hook shells not harness | `a_hook_run_through_a_shell_is_attributed` |
| 30 | misses not timed | `the_resolver_times_its_misses` |

- **29, 31 and 33** are a guest scenario, an ADR and a guest run, verified in run 7 and on debian-11.
- **32:** a scratch `REC` gets the ADR-14 refusal, with exit 1.
- **34:** the tests characterise kernel and Landlock behaviour, with no production change to
  revert; 2 passed.
- **28's acceptance offline on `discarded-4`:** 10 858 attributed, re-run in this revision.
- **13:** `cargo doc` 2/0.

**Findings, all MENOR, remediated.**
- The recorder's module comment omitted the agent rule.
- The scenario's header described the earlier topology (hooks run directly by the agent).
- A test comment called the direct-hook topology "the topology a real agent has".
- `report()` overstated kernel lookups (point 30, above).

A process error of mine, recorded: an ad-hoc `sed` canary on uncommitted code, against rule 12. It
was inert: placed after the early return, so it tested nothing. It was removed by hand, and the
diff was checked back to the intended change. The canary on the lookup count runs after the
commit.

**Constraints that hold from here.**
- An action is a tool call's only through ancestry, or through the agent rule with one call in
  flight and a child born in it.
- The agent's own actions and pre-call children are never attributed.
- The ring is 4 MiB.
- The resolver reports what it cost.
- A scope that covers `/sys/fs/cgroup` is a known gap, tested.

---

## Revision (challenge-revision), 2026-12-30, fourth round — audited, not sealed

**Scope.** `270a1ce` (points 35, 36, 37, 40, 41, 42 and 44) and points 11, 38 and 39, against the code as of
`88de729`, with `docs/21`, whose points 3 to 7 are point 35's. All are `AUDITADO`.

**Not sealed, by rule.** Points 43 and 45 are `PENDIENTE`: neither is amplified.

**Reversion, real.** Each change undone in a copy of the tree, and its test run:

| Point | Change undone | What failed |
|---|---|---|
| 35 | `/dev/ptmx` out of the list; no rule on `/dev/pts` | `a_pseudo_terminal_can_be_allocated_and_the_scope_still_denies`, each time |
| 36 | a 4 096-byte ring, in a guest | the scenario: `attribution: FAIL - 289 dropped` |
| 37 | the `daemon-up` block | `selftest.sh`, checks 2 and 3 |
| 38 | the sort | `entries_are_in_time_order_even_when_the_wal_is_not` |
| 40 | the marker not asked; asked before the birth; writing counted as reading | the three tests of the point; `a_child_born_before_the_call_is_background`; `the_shell_that_writes_the_snapshot_is_unconfirmed` |
| 41 | the sealed check | `selftest.sh`, check 1 |
| 42 | any version accepted; no version accepted; an option with no value | `a_sealed_directory_is_not_resealed_without_a_higher_version`, twice; `a_flag_without_its_value_is_refused` |

- **11 and 39** are the sealed fixture: `verify-docs` recomputes its hash, and `trace.txt` holds no path, user
  name or address.
- **37, a real crash:** the daemon killed with `SIGKILL`, `start` points to `stop`, and `stop` removes the hook.
- **44:** the whole smoke phase prints `SMOKE PASS`.

**Findings, remediated.**
- *Blocking, point 40:* the shell that writes the snapshot was taken for a tool's, and its 53 opens were
  credited to the first call. The fixture is version 1.2.0.
- *Minor, point 42:* an option without its value read as absent.
- *Minor:* a test's comment claimed a check on `/dev/pts` it does not make; the scenario's header predicted
  1 background open where 60 are counted, and a burst of 20 000 where the image gives 4 010.

**Constraints that hold from here.**
- An agent child is a tool's only if its subtree opens the snapshot for reading.
- A sealed fixture changes only with a version above its own.
- `rec.sh start` loads no sensor while the fixture is sealed, and never advises moving a live recording.
- A pseudo-terminal is admitted by every scope, so no check uses one as something a scope refuses.
