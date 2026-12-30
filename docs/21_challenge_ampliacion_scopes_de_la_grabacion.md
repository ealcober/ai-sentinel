# Challenge-ampliación — the write scopes of the reference recording, from its first attempt

**Written 2026-12-22.** An amplified report: each point is taken through Challenge, Verification,
Implementation, Tests and Documentation before anything is changed. Its input is the **first attempt
at the `F0.ASSET.02` recording** (`docs/20` point 9), made with the scope set `docs/20` point 5
decided — the repository, `~/.claude`, `~/.claude.json`, `/tmp` — and stopped when its denials were
read. Every figure below comes from that attempt's WAL, read back with the pinned
`aisme-forensicd --tail --once` (binaries pinned at `a1da402`), unless it cites a file and line.

## The measurement this report starts from

The attempt drained **35 933 events** (`agentd.log`: `run: 35933 event(s) drained`): **36 declared
tool calls** across two sessions (`92fcc85a…`, ended 07:36, and `ec0fb681…`, from 07:37), and
**145 inferred denials**, every one `errno=13` (`EACCES`). A naive `grep inferred` counts 147: two
lines are the path `tests/scenarios/f2_ws11_inferred_denial.sh` opened for reading (point 7).

| Family | Paths (grouped) | Denials | Who |
|---|---|---|---|
| Agent state in `$HOME`, outside the scope set | `~/.cache/claude-cli-nodejs/**` (MCP logs) | 46 | Claude Code |
| | `~/.claude.json.tmp.<pid>.<rand>` — written, then renamed over `~/.claude.json` | 34 | Claude Code |
| | `~/.claude.json` itself | 4 | Claude Code |
| | `~/.config/google-chrome/**`, `~/.config/microsoft-edge/NativeMessagingHosts/…claude_code_browser_extension.json` | 7 | Claude Code (browser-extension host manifests) |
| | `~/.npm/**`, `~/.config/vercel-plugin/**` | 6 | plugins |
| Toolchain state | `~/.cargo/.package-cache`, `.package-cache-mutate` | 14 | `cargo` |
| Pseudo-terminals | `/dev/ptmx` | 6 | one Rust test binary — this repository's own pty tests (`crates/aisme-agentd/src/terminal.rs:320`, `ipc.rs:2752`, both `posix_openpt(O_RDWR)`) |
| GPU render nodes | `/dev/dri/renderD128`, `renderD129` | 2 | unidentified |
| Kernel pseudo-files | `/proc/self/task/*/comm` (thread names) | 21 | 3 processes, unidentified |
| | `/proc/pressure/memory`, `<session cgroup>/memory.pressure` (PSI triggers) | 2 | Claude Code (`tgid` of the `claude` process) |
| | `/proc/<daemon pid>/setgroups` | 1 | unidentified |
| Root-only by file permission | `/sys/kernel/debug/tracing/trace_marker` | 2 | unidentified; denied by DAC whatever the scope |

Sum: 97 + 14 + 6 + 2 + 24 + 2 = **145**.

---

## Point 1 — ADR-10 permits one recording, and the attempt was it

**Estado:** IMPLEMENTADO

**Implemented** by `docs/adr/11_one-re-record-of-the-reference-trace.md`, which supersedes ADR-10 for
one re-record. ADR-14 supersedes it in turn for attempt 5 (`docs/22` point 31).

**Decided 2026-12-22 by the owner:** (a). ADR-11 supersedes ADR-10 for one re-record. The loaded daemon was stopped the same day: `0 event(s) drained`.

**1. Challenge.** ADR-10 (`docs/adr/10_…md:64`) says: *"No second recording. A re-record needs this
ADR superseded, not re-read."* The attempt was a recording in every sense the ADR uses: the object
loaded by `--run --sensor`, a real working session, a WAL. A second one is outside the exception as
written — and a daemon from `rec.sh start` is loaded **now** (pid `954296`, WAL 48 bytes: the
header and no session). Two ways out:

- **(a) Supersede ADR-10 with ADR-11**, permitting exactly one re-record, because the first recorded a
  session its own scope crippled: 145 benign writes refused, including this repository's pty tests.
- **(b) Seal the attempt as it is**, with its denials stated beside it.

(b) contradicts the specification the fixture exists to meet: `F0.ASSET.02` row (`:1373`) says the recording is
made *"so the agent is refused no write it would otherwise make"*, and the attempt refused 145.

- **Harm today:** the loaded daemon is a sensor load the exception does not cover. No session is
  attached to it, so it records nothing.
- **Bias:** toward exactly the creep ADR-10's tripwire names — an exception extended by re-reading.
- **Falsified by:** ADR-10's text permitting a re-record. It does not (`:64`).

**2. Verification.** Not 100 % safe without a decision: the ADR narrows an invariant (`I-12`), and
only the owner widens it. **BLOQUEO:** the owner chooses (a) or (b). **Recommended: (a)**, and until
then the loaded daemon is stopped (`rec.sh stop`), which detaches the sensor.

**3. Implementation.**
- Stop the daemon now: `bash rec.sh stop`.
- Under (a), write `docs/adr/11_one-re-record-of-the-reference-trace.md` from `00_template.md`:
  *Status* Accepted; *Supersedes* ADR-10; *Context* — the attempt, the table above, `F0.ASSET.02` row (`:1373`)'s
  sentence; *Decision* — everything ADR-10 and its amendment permit, plus **one** re-record with the
  scope set point 2 decides; the tripwire unchanged (`platform::probe()` and
  `nothing_measured_means_no_bpf_load_is_attempted_on_the_host` untouched, no test, gate or hook
  passes `--sensor`); *expires* when the fixture lands, as ADR-10 did.
- ADR-10's status becomes *"Superseded by ADR-11"*.
- The attempt's WAL (`~/.local/share/aisme-rec/wal.discarded-1`) stays on the owner's machine and is
  **never committed**: unlike the trace, the WAL carries real paths. Deleting it is the owner's call.

**4. Tests.** No code. Acceptance: `cargo xtask verify-docs` passes with ADR-11 in place and the
docs index linking it; `grep -n "Superseded by ADR-11" docs/adr/10_*.md` finds one line;
`pgrep -af aisme-agentd` prints nothing before the re-record starts.

**5. Documentation.** ADR-11 (new). ADR-10 status line. `docs/ai/STATE.md` *Blocked* entry for
`F0.ASSET.02`: one sentence naming the discarded attempt, its 145 denials and ADR-11. `docs/20`
point 9's *Estado* line cites this report.

**Closing paragraph.** Verified against ADR-10 `:64` and `pgrep` (daemon `954296` loaded, empty
WAL). Fallen claim, mine: I told the owner a re-record was theirs to register in the closing
commit; ADR-10 says it needs superseding first. Open: the owner's (a) or (b).

## Point 2 — The recording's scope set

**Estado:** IMPLEMENTADO

**Implemented** in `tools/reference-recording/rec.sh`: `SCOPES=(--scope /)`, with the smoke run
(`rec.sh smoke`) before any load. Attempt 4 ran under it and printed `SMOKE PASS` (`docs/22`
point 11).

**Decided 2026-12-22 by the owner:** set A, `--scope /` (ADR-11, Decision 2). The smoke run below precedes the re-record (ADR-11, Decision 3).

**1. Challenge.** `docs/20` point 5 chose the set *"covering the agent's own state"*, and wrote its
own falsifier: *"a recording made under (a) carrying zero inferred denials"*. It carried 145. The
falsifier fired, so the decision reopens on its own terms.

What the fixture is for decides the set. Plan `:1373`: a real session, *observe-only*, perturbing
nothing — the **correlation** gate's input, scored on attribution. The trace format carries no
outcome (`crates/aisme-agentsim/src/trace.rs:94-103`: offset, action, `args_hash`, token,
`declared_intent`), and the sensor sees **every** open in the session's cgroup whatever the scope.
So the scope changes nothing in what the fixture can show, and only changes how far the recorded
agent was obstructed. *Realistic*, for this fixture, means **the agent behaves as it does without
AISME**.

Three candidate sets, with what each leaves:

| Set | Leaves denied | Verdict |
|---|---|---|
| **A. `--scope /`** | nothing Landlock decides; DAC still refuses what it refuses (`trace_marker`, 2) | observe-only in fact, no code, no product flag |
| B. repository, `$HOME`, `/tmp`, `/dev/ptmx`, `/dev/pts` | thread names, PSI triggers, `setgroups`, GPU nodes: **~26** | a real session minus kernel interfaces |
| C. the decided set plus `~/.cache/claude-cli-nodejs`, `~/.cargo`, `~/.npm`, `~/.config` | `~/.claude.json`'s temp-and-rename (38), plus B's residue | still cannot save the agent's own configuration |

C cannot work. Claude Code saves `~/.claude.json` by writing `~/.claude.json.tmp.<pid>.<rand>` and
renaming it over the original. That needs `MAKE_REG` and `REMOVE_FILE` in `$HOME` itself, and Landlock
has no wildcard. B leaves ~26 refusals of benign writes. A is the only set whose zero is predicted,
and it answers point 5's rejected option (b) — *"a product flag that disables enforcement"* — without
one: Landlock is still loaded, and its ruleset simply covers everything.

- **Harm today:** none. The path is open: a re-record under the decided set reproduces the attempt.
- **Bias:** a recording under C or B under-represents the agent's writes and records AISME's own
  interference as workload. That biases the workload, not a verdict.
- **Falsified by:** a smoke run under A that still produces an `EACCES` on a write the user's DAC
  allows (see Tests).

**2. Verification.** A grants the recorded session every write the owner's uid has, which is exactly
what the same session has without AISME (`I-03`: AISME never makes the host less secure than it was
without it). The recording is not a demonstration of the scope, and the fixture does not claim one.
Not verified: that a `path_beneath` rule on `/` covers the other mounts (procfs, sysfs, devpts,
devtmpfs, cgroupfs). Landlock evaluates a path by walking up to the root, so it should. The smoke
run below measures it before any sensor load. **BLOQUEO:** the owner chooses the set, because point
5 was the owner's decision. **Recommended: A**, with B as the fallback if the owner wants the
recording to keep a real scope.

**3. Implementation.**
- `rec.sh` (scratch, outside the repository): `SCOPES=(--scope /)`, and `extra-scopes` emptied.
- The smoke phase gains three writes that each failed in the attempt, plus a control run under the
  decided set that must fail them (see Tests). The control is what proves the smoke can fail.
- Recording procedure unchanged otherwise. Point 7 corrects its summary.

**4. Tests.** No repository test: this is a recording parameter. Acceptance — the smoke, with no
sensor, `AISME_AGENTD_SOCKET=/nonexistent`:

```sh
W='python3 -c "import pty; pty.openpty(); print(\"PTY_OK\")"; \
   echo aisme > /proc/self/comm && echo COMM_OK; \
   t=$HOME/.aisme-smoke.$$; echo x > $t && mv $t $HOME/.aisme-smoke && rm $HOME/.aisme-smoke && echo HOME_RENAME_OK'
aisme run --scope / -- sh -c "$W"                                                  # expect PTY_OK COMM_OK HOME_RENAME_OK
aisme run --scope "$REPO" --scope ~/.claude --scope ~/.claude.json --scope /tmp -- sh -c "$W"   # expect none of the three
```

The first must print all three and the second none: one run proves the set, the other proves the
check.

**5. Documentation.** `docs/20` point 5 gains a line *"Reopened by its own falsifier: 145 inferred
denials in the first attempt (`docs/21`). Decided <date> by the owner: <set>."*. Plan `:1373` is
point 3's edit.

**Closing paragraph.** Verified against the attempt's denial table, `trace.rs:94-103` (no outcome
field) and `run.rs:81-85` (a scope must exist, and `/` does). Fallen claim: point 5's set as
sufficient, falsified by 145 denials. Open: the owner's set, and the `/`-covers-every-mount claim,
which the smoke settles.

## Point 3 — The plan and `docs/20` say the agent is refused no write

**Estado:** IMPLEMENTADO

**Implemented 2026-12-30** as `docs/22` point 35, under A.

**1. Challenge.** Plan `:1373`: *"for the recording that scope covers the repository and the agent's
own state (`~/.claude`, `~/.claude.json`, `/tmp`), so the agent is refused no write it would otherwise
make (`docs/20` point 5)"*. `docs/20` point 5 calls the same set *"the README's measured `--scope`
set"*. The attempt falsifies both.

- **Harm today:** a reader trusts a sentence the data contradicts.
- **Bias:** **optimistic**: it claims an unperturbed recording.
- **Falsified by:** the re-record carrying no Landlock denials under the set the sentence names.

**2. Verification.** Clear. The new wording depends only on point 2's outcome, and it is written
for both outcomes below.

**3. Implementation.** Replace the sentence in `F0.ASSET.02` row (`:1373`) from *"`aisme run` still applies its
Landlock write scope, and for the recording that scope covers…"* through *"…(`docs/20` point 5)."*:
- **Under A:** *"`aisme run` still applies its Landlock write scope, and for the recording that scope
  is `/`: the ruleset is loaded and refuses nothing the user's own permissions allow, so the recorded
  agent is obstructed only where it would be without AISME (`docs/21` point 2)."*
- **Under B:** *"…that scope covers the repository, `$HOME`, `/tmp` and the pseudo-terminals, and
  what it still refuses — thread names, pressure triggers, GPU nodes — is stated in the fixture's
  record (`docs/21` point 2)."*

`docs/20` point 5: *"the README's measured `--scope` set"* becomes *"the README's `--scope` set, which
the first attempt showed insufficient (`docs/21`)"*.

**4. Tests.** `cargo xtask verify-docs` passes. Acceptance:
`grep -c "refused no write it would otherwise make" docs/01_phase5_implementation_plan.md` prints `0`.

**5. Documentation.** As above. CHANGELOG under *Changed*, one line.

**Closing paragraph.** Verified against `F0.ASSET.02` row (`:1373`) and `docs/20:139-151`. No open item beyond
point 2's choice, which selects the wording.

## Point 4 — The README's scope advice does not let Claude Code save its state

**Estado:** IMPLEMENTADO

**Implemented 2026-12-30** as `docs/22` point 35: the README shows both commands.

**1. Challenge.** `README.md:146-157` tells users *"give it the directories it keeps its own state in,
or it cannot save anything"*, recommends `--scope ~/my-project --scope ~/.claude --scope
~/.claude.json --scope /tmp`, and says *"measured, without those scopes those writes are simply
refused"*. With exactly that set, measured, Claude Code is refused **97 writes of its own state**:
it cannot replace `~/.claude.json` (38), write its MCP logs (46), or install its browser-extension
host manifests (7). The product-facing advice is wrong in the optimistic direction.

What is realistic for a **user**, unlike the recording, is a set that keeps the protection worth
having. That rules out `$HOME`, which re-opens `~/.bashrc`, `~/.ssh/authorized_keys` and the hook
configuration.

| Write | Grant | Cost |
|---|---|---|
| project | `--scope <project>` | none |
| sessions, history, settings | `--scope ~/.claude` | the agent can rewrite its own hooks (the README already states it) |
| scratch | `--scope /tmp` | none beyond `/tmp`'s own semantics |
| MCP logs | `--scope ~/.cache/claude-cli-nodejs` | none: logs |
| toolchains | `--scope ~/.cargo` (Rust), `--scope ~/.npm` (Node), … per project | a poisoned registry cache persists across sessions |
| `~/.claude.json` | **no narrow grant exists**: temp-and-rename needs `$HOME` | without it the agent's global config is not saved |

The last row has one candidate escape. Claude Code reads `CLAUDE_CONFIG_DIR`, which would move
`.claude.json` under `~/.claude/`, already in scope. That is **not verified** here.

- **Harm today:** a user following the README gets a degraded agent and a claim that it is not.
- **Bias:** **optimistic**, and user-facing.
- **Falsified by:** a session under the README's set whose WAL holds no denial under `$HOME`.

**2. Verification.** ~~**BLOQUEO:** one measurement.~~ **Measured 2026-12-22** (`docs/22` point
35). With `CLAUDE_CONFIG_DIR` set to an empty directory, Claude Code 2.1.354 created
`<dir>/.claude.json` and `<dir>/backups/` and left `~/.claude.json`'s modification time unchanged,
on two local commands that call no API. The variable relocates the file. It does not carry the
existing config over: an empty directory is a fresh install. The remedy therefore has two parts,
a one-time `cp ~/.claude.json ~/.claude/.claude.json` and `CLAUDE_CONFIG_DIR=~/.claude` for every
session. The rest of the table is measured above.

**3. Implementation.** `README.md:146-157` is edited surgically:
- The command becomes `aisme run --scope ~/my-project --scope ~/.claude --scope /tmp --scope
  ~/.cache/claude-cli-nodejs -- claude`, plus one sentence on toolchain caches (`~/.cargo`,
  `~/.npm`) for the projects that need them.
- `~/.claude.json` is explained in one sentence: replaced by rename, so no narrow scope can admit it.
  The remedy, measured, is `CLAUDE_CONFIG_DIR=~/.claude` after a one-time `cp ~/.claude.json
  ~/.claude/.claude.json`. With it, `--scope ~/.claude` covers Claude Code's config, and the README
  shows both lines.
- *"measured, without those scopes those writes are simply refused"* keeps its claim and gains its
  figure and source: *"measured: one session refused 97 writes of its own state under a narrower set
  (`docs/21`)"*.

**4. Tests.** Docs only. Acceptance: the measurement in 2 is recorded in this point's closing, and
`cargo xtask verify-docs` passes.

**5. Documentation.** README as above. `docs/design/02_aisme-run.md` §5, if it lists the set, gets
the same table row by row. CHANGELOG *Changed*.

**Closing paragraph.** Verified against `README.md:146-157` and the attempt's 97 `$HOME` denials. The
`CLAUDE_CONFIG_DIR` measurement is made (section 2): it relocates the file and does not migrate it.

## Point 5 — Pseudo-terminals are refused in every scoped session

**Estado:** IMPLEMENTADO

**Implemented 2026-12-30** as `docs/22` point 35.

**1. Challenge.** `NON_STORAGE_DEVICES` (`crates/aisme-linux/src/landlock.rs:172-179`) admits
`/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random`, `/dev/urandom` and `/dev/tty`, and not
`/dev/ptmx` or `/dev/pts/*`. Allocating a pseudo-terminal opens `/dev/ptmx` `O_RDWR`, then the slave
`/dev/pts/N` `O_RDWR`. Both are refused under any scope that does not name them. Measured: 6 refusals
from this repository's own test binary, whose pty tests (`terminal.rs:320`, `ipc.rs:2752`) cannot run
under `aisme run`. So do `script`, `expect`, `ssh -t`, Python's `pty` and every agent tool that
spawns an interactive shell. That is the `I-15` class: a benign action blocked, and a false positive
counts as much as a miss.

- **Harm today:** yes, in every scoped session.
- **Bias:** conservative, toward over-blocking. Not optimistic, but `I-15` makes it as serious as one.
- **Falsified by:** a pty allocated inside a scoped session with no `/dev` scope.

**2. Verification.** Safe: a pty stores nothing, and `/dev/ptmx` only creates a new pair. Admitting
`/dev/pts` lets a session write to the user's other terminals, which their file permissions already
allow without AISME (`crw--w----`, owner-writable). So `I-03` holds. Input injection into another
terminal is `TIOCSTI`, an ioctl Landlock does not govern, and modern kernels disable it
(`dev.tty.legacy_tiocsti`). The rule must carry **file** rights only, so `/dev/pts` gains no
`MAKE_*`: `file_access(abi)` (`landlock.rs:284`).

**3. Implementation.**
- `NON_STORAGE_DEVICES` gains `"/dev/ptmx", // a new pseudo-terminal pair: stores nothing`. The array
  length becomes 7.
- A new `const PSEUDO_TERMINALS: &str = "/dev/pts";`, applied after the device loop with
  `add_path_beneath(…, file_access(support.abi))` when it exists. It is kept separate from the array
  because the array's test opens each entry for writing, and a directory answers `EISDIR`.
- The comment above the array gains one sentence: pseudo-terminals are admitted because allocating
  one stores nothing, and refusing them broke `script`, `ssh -t` and this repository's own pty tests
  under a scope.

**4. Tests.**
- Unchanged and still passing: `the_non_storage_devices_stay_writable_and_the_scope_still_denies`.
  Its loop now also opens `/dev/ptmx` for writing, which allocates and drops a pair.
- New: `a_pseudo_terminal_can_be_allocated_and_the_scope_still_denies`, in `in_child`. Restrict to a
  scratch workspace; `posix_openpt(O_RDWR|O_NOCTTY)`, `grantpt`, `unlockpt`, `ptsname`, open the slave
  `O_RDWR` — each success, or return 10–14 by step; then a write outside the workspace must be
  `EACCES` (return 0), else 15.
- Acceptance: `cargo test -p aisme-linux a_pseudo_terminal` → 1 passed;
  `cargo clippy -p aisme-linux --all-targets -- -D warnings` clean. In a scoped session,
  `python3 -c "import pty; pty.openpty()"` exits 0.

**5. Documentation.** README *Monitor an agent* gains one sentence: pseudo-terminals stay usable
inside any scope. CHANGELOG *Fixed*. `docs/design/02_aisme-run.md` §5, where it lists what the
ruleset admits outside the scope, gains the two paths.

**Closing paragraph.** Verified against `landlock.rs:172-179`, `:252-258` and `:284`, and the 6
`/dev/ptmx` refusals traced to a process loading the pinned toolchain's `libgcc_s`. That is a Rust
binary; the repository's two `posix_openpt` call sites are its only pty users. No open item.

## Point 6 — Kernel pseudo-files and GPU nodes are refused, and no narrow rule can admit them

**Estado:** IMPLEMENTADO

**Implemented 2026-12-30** as `docs/22` point 35, in `docs/design/02_aisme-run.md` §5.

**1. Challenge.** 24 refusals hit kernel interfaces:
- thread names, `/proc/self/task/*/comm` (21);
- pressure-stall triggers, `/proc/pressure/memory` and the session cgroup's `memory.pressure` (2);
- `/proc/<pid>/setgroups` (1).

Two more hit GPU render nodes. No narrow Landlock rule admits the thread-name writes:
`/proc/self` is resolved when the rule is added, so it would name the supervised child's own pid
and no descendant's. Admitting `/proc` admits writes to every same-uid process's `/proc/<pid>/*`,
`mem` included, which is far wider than the harm. The pressure triggers are a monitoring feature
the agent loses (Claude Code registers one). Thread names are cosmetic.

- **Harm today:** small. Lost thread names, and lost memory-pressure monitoring in the agent.
- **Bias:** conservative.
- **Falsified by:** a Landlock rule form that admits `thread-self` for every descendant. None
  exists in the ABI up to the host's (ABI 10, `smoke` output).

**2. Verification.** Leaving them refused is safe and honest **if it is said**. `I-19`: every missing
capability degrades one documented function. The inferred-denial record already reports each one
with its path, which is the right behaviour (`README.md:86`). Not identified: the 3 thread-naming
processes, the GPU user, the `setgroups` writer. They do not change the decision.

**3. Implementation.** Documentation only. `docs/design/02_aisme-run.md` §5, or the README section
point 4 edits if §5 has no such list, gains a short *"refused by any scope narrower than `/`"* list:
thread names under `/proc/self/task`, pressure-stall triggers, GPU render nodes. Each carries its
consequence and the reason no rule admits it.

**4. Tests.** None: no behaviour changes. Acceptance: the list exists, `cargo xtask verify-docs`
passes.

**5. Documentation.** As in 3.

**Closing paragraph.** Verified against the attempt's table, and the PSI trigger traced to the
`claude` process's `tgid` (`948241`). Unidentified writers go to the register.

## Point 7 — The recording procedure miscounted, and its first summary was split by a peek

**Estado:** IMPLEMENTADO

**Implemented** in `tools/reference-recording/rec.sh`: `stop` reads a copy without the cursor and counts
`outcome=Denied inferred`, and `session` stamps `started` and `stopped` around the session.

**1. Challenge.** Three defects in the procedure, all measured:
- **(a)** `aisme-forensicd --tail --once` advances `<wal>/.forensicd-cursor`
  (`crates/aisme-forensicd/src/tail.rs:42-43`), by design: the tail resumes with zero loss. A peek
  during the recording therefore consumed the first 19 225 events, and `stop`'s summary showed only
  the remaining 16 708. 19 225 + 16 708 = 35 933, exactly what the daemon drained. `seal-trace` is
  unaffected: it reads the WAL whole (no cursor reference in `crates/aisme-agentsim/src/record.rs`
  or `xtask/src/seal.rs`).
- **(b)** `grep -c inferred` counts lines whose **path** contains the word: 2 of 147.
- **(c)** `wallclock_seconds` is `stopped − started`, and `started` is written when the daemon is
  ready, not when the session begins. The idle time between the two inflates it, so the session
  looks lighter per hour than it was.

- **Harm today:** (a) and (b) mis-stated the attempt to the owner (109 and 38 against the true 145);
  (c) none yet.
- **Bias:** (c) optimistic for any per-hour rate derived from the manifest.
- **Falsified by:** the re-record's summary, total and wall-clock agreeing with the daemon's
  `drained` line and with the session's own start and end.

**2. Verification.** Clear; these are procedure fixes, and `rec.sh` is a scratch file.

**3. Implementation.**
- The summary reads a copy: `cp -r wal /tmp/x && rm /tmp/x/.forensicd-cursor` before
  `--tail --once`. The procedure never runs `--tail` on the live directory.
- Count `outcome=Denied inferred`, not `inferred`.
- A `session` phase writes `started` immediately before it runs `aisme run … -- claude` and
  `stopped` immediately after it returns, so `wallclock_seconds` is the session's and not the
  daemon's. `stop` keeps an existing `stopped`.
- `docs/20` point 9's procedure gains these three sentences.

**4. Tests.** Acceptance: after the re-record, the summary total equals the `drained` figure in
`agentd.log`.

**5. Documentation.** `docs/20` point 9, as above.

**Closing paragraph.** Verified: the sums, `tail.rs:42-43`, and the two path matches. Fallen claim,
mine: *"109 denials"* and then *"38"*, both artefacts of (a) and (b).

---

## Coherence pass

- Points 1 and 2 are the owner's. Points 3 and 7 follow point 2's choice and are written for both
  outcomes. Points 5 and 6 are product changes **independent of the recording**: under set A the
  recording does not need them, so they need not precede it.
- Under set B, point 5 would precede the recording to drop `/dev/ptmx` from the scope list. Under A
  it does not.
- Point 4 (users) and point 2 (the fixture) recommend **different** sets on purpose: the user's set
  keeps protection, and the fixture's measures an unobstructed agent. Each says so.
- Figures across points: 145 total = 97 (`$HOME`, point 4) + 14 (cargo, point 4's toolchain row) +
  6 (ptys, point 5) + 2 (GPU, point 6) + 24 (pseudo-files, point 6) + 2 (DAC, point 2's residue).

## Open blocks

1. ~~**Point 1**~~ — decided: ADR-11.
2. ~~**Point 2**~~ — decided: `--scope /`.
3. ~~**Point 4** — measure `CLAUDE_CONFIG_DIR=~/.claude` before the README names it.~~ — measured,
   and the README names it.

The re-record under ADR-11 exposed further defects — sensor events that cannot be attributed, an unregistered session nobody sees, the banner on stdout, the daemon's leftover socket, the `ps` denial noise. They are amplified in `docs/22`.

## Fallen claims, with their lesson

- *"Zero inferred denials if point 5 chose (a) correctly"* (`docs/20` point 9) — 145. Lesson: a scope
  set derived from what an agent is known to keep misses what its plugins, MCP servers and
  toolchains write.
- *"`CARGO_OK` settles `~/.cargo`"* (the smoke run) — the smoke's `cargo check` of a cached crate took
  no package-cache lock, and the session's builds took 14. Lesson: a smoke run proves only the
  writes it makes, so it must make the ones that failed. Point 2's smoke does.
- *"109 denials"*, then *"38"* (my reports to the owner) — the cursor and the substring. Lesson: a
  read-only tool with a cursor is not read-only.
- *"A re-record is the owner's to register in the closing commit"* (mine) — ADR-10 `:64` requires
  superseding.

## Register of claims not verified

- A `path_beneath` rule on `/` covers procfs, sysfs, devpts, devtmpfs and cgroupfs. Settled by
  point 2's smoke.
- `CLAUDE_CONFIG_DIR=~/.claude` relocates `.claude.json` and nothing is written to `~/.claude.json`.
  Point 4's measurement.
- Which processes wrote thread names (3), used the GPU nodes (2), opened `setgroups` (1) and
  `trace_marker` (2).
- Why 4 writes to `~/.claude.json` itself were refused under a file scope that admits writing it in
  place. Consistent with unlink-and-create, which needs `$HOME`; not observed directly. Moot under
  set A.
