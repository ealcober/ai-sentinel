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

**Estado:** IMPLEMENTADO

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

**Estado:** IMPLEMENTADO

**Implemented 2026-12-22.** `ParentCache` in `crates/aisme-linux/src/sensor.rs` fills `ppid` at the drain with no allocation; `ParentCounts` reaches the daemon's run summary through `SessionSensor`. `cargo test -p aisme-linux parent`: 3 passed; `verify-budgets`: PASS. The BPF comment at `main.rs:185` names the fill and plan `F2.WS.02` carries it.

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
- Acceptance: `cargo test -p aisme-linux parent`, 3 passed; `cargo xtask verify-budgets` passes.

**5. Documentation.** The BPF comment as above. Plan `F2.WS.02`'s row names the function. CHANGELOG
*Fixed*. The fork-tracepoint upgrade becomes one sentence under F3 in the plan.

## Point 3 — `seal-trace` can only write the committed fixture

**Estado:** IMPLEMENTADO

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

**Estado:** BLOQUEO

**BLOQUEO:** the guest run itself, which the owner launches: `cargo xtask vm run ubuntu-24.04 --with-dist -- "$(cat tests/scenarios/f0_asset02_attribution.sh)"`. It must print `attribution: PASS`. The scenario exists, and its mechanics were dry-run on the host with the sensor taken out (no BPF loaded). The daemon was ready on its `ipc: serving` line, the session registered, the hook's two payloads landed (`1 tool call`), the summary parsed, and with no sensor the verdict was the expected `FAIL … did not meet` with the WAL head. The declarations in that WAL carry `ts=21993712683941`, the boot clock, which shows point 1 end to end through the real binaries. Found by the dry run and fixed: the binary path inside the agent shell was unquoted, so a path with a space split.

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

**Estado:** IMPLEMENTADO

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

**Estado:** IMPLEMENTADO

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

**Estado:** IMPLEMENTADO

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

**Estado:** IMPLEMENTADO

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

**Estado:** IMPLEMENTADO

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

**Estado:** IMPLEMENTADO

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

**Estado:** BLOQUEO

**BLOQUEO:** point 4's `attribution: PASS` in a guest (ADR-11's amendment makes it the condition), then the recording itself, which needs the owner's `sudo` and a working session. The procedure in `tools/reference-recording/` is ready for it: its smoke phase removes `AISME_AGENTD_SOCKET` (point 5), its readiness is the `ipc: serving` line (point 14), and `seal-trace --out` serves a dry run (point 3).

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

## Point 12 — An unknown parent erased a known one in the recorder

**Estado:** IMPLEMENTADO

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

**Estado:** PENDIENTE

**Emerged during implementation, not blocking, not implemented.**
`crates/aisme-cli/src/run.rs`: the doc comment that explains `register` sits directly above
`json_string` and ends in `json_string`'s own one-line summary, so rustdoc gives `register`'s text
to the wrong function. Rule 5 forbids fixing it in passing.
- **Harm today:** a reader of the generated docs is misled.
- **Bias:** none on behaviour.
- **Falsified by:** `cargo doc` showing `register`'s text on `register`.
- **Fix:** move the block to above `fn register`, leaving `json_string` its own summary.

## Point 14 — `ipc: serving` was printed before the socket was bound

**Estado:** IMPLEMENTADO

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

**Estado:** PENDIENTE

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

## Point 16 — The guest scenario passed on any single attributed action

**Estado:** IMPLEMENTADO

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

**Estado:** PENDIENTE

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
- **Falsified by:** `longest tick` under the budget in a guest run with the sensor.
- **To decide, with an ADR,** because it touches durability (`F1.RT.05`):
  1. fsync off the loop (group commit on a timer or a writer thread), which keeps one tick's
     events at risk;
  2. the parent taken in the kernel, at fork (`sched_process_fork` gives parent and child with
     no CO-RE) or at the event (`bpf_get_current_task`), so drain latency stops mattering.

  The two are not exclusive. 2 fixes attribution under any load, and 1 fixes the loop.

## Point 18 — Events still queued at shutdown are lost without a word

**Estado:** PENDIENTE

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

## Point 19 — Paths are resolved in the daemon's context, not the observed process's

**Estado:** PENDIENTE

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
- *"The parent fill leaves few events without a parent"* (point 4's prediction): 88 of 98. Lesson:
  a fill that races process exit is only as good as the drain's latency, and that latency was
  claimed (`main.rs`: "Nothing in the loop blocks"), never measured.
- *"`attribution: PASS`"* (guest runs 2 and 3): the check accepted any single action, where the
  plan asked for the tool's own. Lesson: when implementing an acceptance check, a weaker predicate
  than the plan's is a defect, not a simplification.
- *"The probe tells where the declaration was lost"* (mine, run 2): placed before the hook, it
  changed the hook's timing. Lesson: a probe goes where it cannot move what it measures.

## Register of claims not verified

- ~~How many short-lived processes exit before their first event is drained (point 2).~~
  **Measured** in point 4's run 3: 88 of 98 opens, behind the stall of point 17.
- That guest run 1's lost declarations are point 17's stall plus point 18's shutdown. Fits every
  number in that run; not reproduced on demand.
- ~~Whether GitHub's *non-provider patterns* scanning is free for a public repository (point 9).~~ **Not confirmed** by GitHub's documentation, and so treated as not free; point 9 covers the patterns locally.
- That no consumer of `ts_ns` reads it as epoch time (point 1). The `grep` in point 1's
  verification settles it before the change.
