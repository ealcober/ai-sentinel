# Plan — what fourteen open projects teach AISME, second part: surfaces, attribution, and what the agent sandboxes show

**Written 2026-12-23.** The second of two files of one study. `docs/23` holds its frame: the sources
with their commits and licences, the question reformulated as five measurable ones, what AISME
already has, what is rejected and why, and points 1–22. This file holds points 23–45, the order of
work, the measurement batch, the fallen claims and the register. Point 45 emerged from the
measurements and follows 44 here. A point number names one point in either file.

Every point is `PENDIENTE`. Each goes through `challenge-ampliar` before any implementation, and
every kernel claim it rests on is in the measurement batch or the register, not in the prose.
Citations read `repo@commit:path:line`, with the commits in `docs/23`'s source table.

**Relation to other plans.** Nothing here enters F2: its out-of-scope list is binding. Points 28–30
reformulate `docs/22` points 40, 43 and 36, and they change no decision of that plan: the owner chose
remedy (A) for point 40 on 2026-12-23.

## Point 23 — One machine-readable table says what each tier can see, and every surface reads it

**Estado:** PENDIENTE

- **Source:** rustinel's `field_availability.rs` is *"the source of truth for field-level
  compatibility"*. Its `doctor`, its generated documentation and its compatibility baseline all
  consume it (`rustinel@4071bc0:src/field_availability.rs:3-6`). Its `doctor` reports events
  dropped under load (`rustinel@4071bc0:src/doctor/telemetry.rs`).
- **AISME today:** the capability matrix is prose in Annex D, and the banner (`F8.UI.07` row
  (`:2010`)) and `aisme status` (`F8.CLI.01` row (`:2011`)) are separate tasks. `I-16` and `I-19`
  require honest coverage.
- **Proposal:** one table in `aisme-core` (no I/O, so L1 is fine) mapping each tier and capability to
  the detectors and event kinds it can produce. The banner, `aisme status`, a `doctor` view, the
  manifest of a recording and Annex D are generated from it, and `verify-docs` checks Annex D
  against it.
- **Falsified by:** a capability whose absence changes what a detector can see without the table
  changing.

## Point 24 — A runtime report of what was not seen and what was not enforced

**Estado:** PENDIENTE

- **Source:** rustinel's `doctor`, above, and kunai's loss line, which names the most frequent event
  types as filtering hints (`kunai@b634027:kunai/src/bin/main.rs:2981`).
- **Proposal:** `aisme status --gaps` prints, per session, per-family drops (point 8), enforcement
  gaps (point 13), unclosed tool calls (point 29) and `late` events (point 7), each with what it means
  for the session's evidence. It is the CLI half of point 26.

## Point 25 — The desktop shell's own attack surface: Tauri hardening

**Estado:** PENDIENTE

- **Source, a counterexample:** Sanctum's Tauri shell:
  - runs with no content security policy and the global Tauri API exposed to every page
    (`Sanctum@7fcde5f:gui/src-tauri/tauri.conf.json:6-8`);
  - offers kernel-driver installation as a UI command
    (`Sanctum@7fcde5f:gui/src-tauri/src/driver_controller.rs:13`).
- **AISME today:** `F8.UI.01` row (`:2004`) is a Tauri v2 shell; the server enforces authorization
  classes on every method (`F8.API.03` row (`:2003`)). `ui/src` holds only `.gitkeep`. The plan
  states no CSP, no capability set and no rule on what the shell may call.
- **Proposal:** `F8.UI.01` gains four requirements:
  - a strict CSP, with no remote origins and no inline script;
  - `withGlobalTauri` off;
  - a capability file that grants only the commands the views use;
  - no privileged operation reachable from the shell other than through `F8.API.01`, where the
    server decides.

  `test-ui-e2e` (GATE F8a) gains a check that the shipped `tauri.conf.json` has a non-null CSP.
- **Falsified by:** a shipped shell configuration that a test cannot tell apart from Sanctum's.

## Point 26 — The timeline shows gaps as gaps

**Estado:** PENDIENTE

- **Proposal:** `F8.UI.02` row (`:2005`) renders `Gap` records (point 9), throttled stretches,
  enforcement gaps and unclosed calls as visible bands on the session timeline, never as empty time.
  This is `I-17` in the UI. A session with a gap shows it in its header, and `aisme verify` reports
  it.
- **Falsified by:** a recorded session with a non-zero drop count whose timeline shows no band.

## Point 27 — Replay a recorded session through a candidate policy, without privileges

**Estado:** PENDIENTE

- **Source:** rustinel records telemetry once and replays it unprivileged through a candidate
  configuration, on any platform (`rustinel@4071bc0:README.md`, *Capture once, replay as your rules
  improve*).
- **AISME today:** the reference trace and `aisme-agentsim` replay a session for the correlation
  gate. Learning mode produces rule proposals (`F7.CB.04` row (`:1959`)).
- **Proposal:** `aisme policy replay <wal> --policy <candidate>` reports, without privileges, which
  verdicts and findings would change. It is how a rule is tested against the benign corpus before
  it is promoted.

---

## Point 28 — `docs/22` point 40, reformulated: the marker now, exec identity for the next recording

**Estado:** PENDIENTE

- **What does not change:** the decision between (A) and (B) for the sealed WAL stays the owner's,
  and the study supports (A). The WAL holds no exec events (`execs = 0`), so the snapshot marker is
  the only evidence available offline.
- **What the study adds for any later recording:** with exec observation (`F3.OB.01` row (`:1733`))
  and process identity (point 5), the tool's shell is identified by its own exec, not by a file it
  sources. A hash of the command the hook receives, matched against a hash of the shell's argument
  vector computed in `agentd` (only the hash is stored, `I-08`), pairs parallel calls exactly. That
  resolves the 7 828 ambiguous opens `docs/22` point 40 measured, which nothing in today's wire can
  pair.
- **A second agent has the same kind of marker under another name.** Codex keeps its shell snapshots
  in `<codex home>/shell_snapshots`, with an underscore (`codex@254fb63:codex-rs/core/src/shell_snapshot.rs:121`),
  where Claude Code uses `shell-snapshots`. So `docs/22` point 40's constant is per agent, as that
  point says, and a recorder that supports Codex names Codex's.
- **Compliance:** a new host recording needs a new ADR (`I-12`). Argument capture is redacted after
  provenance matching (`F3.OB.01`).
- **Falsified by:** Claude Code's shell receiving the command by a route other than its argument
  vector, which is register item 6.

## Point 29 — `docs/22` point 43, reformulated: a process's exit is independent evidence of a call's end

**Estado:** PENDIENTE

- **What the study adds:** kunai and tetragon both observe exits (`kunai@b634027:kunai-ebpf/src/probes/exit.rs`;
  `tetragon@c59c467:bpf/process/bpf_exit.c`). A tool shell that exits ends its call's window even if
  the end hook was lost, and a call with neither an end nor an exit is `unclosed`, counted.
- **For the sealed WAL:** it holds no exit events, so `docs/22` point 43's `unclosed: N` line is the
  whole remedy there.
- **Proposal:** `docs/22` point 43's amplification takes this as its second signal for recordings
  made with `F3.OB.02` row (`:1734`).

## Point 30 — `docs/22` point 36, reformulated: the canary measures isolation, not only loss

**Estado:** PENDIENTE

- **What the study adds:** with point 8's two rings, the canary floods the file family through a
  small file ring and passes only when the process family drops 0 and the file family's drops are
  recorded as `Gap` records (point 9).
- **Until point 8 lands:** `docs/22` point 36's canary stands as amplified, with one ring.

---

## Point 31 — The escalate trap does not see `io_uring`, so an escalate-class open can skip the question

**Estado:** PENDIENTE

- **Source:** codex's sandbox denies `io_uring_setup`, `io_uring_enter` and `io_uring_register` with
  `EPERM` in every filter mode (`codex@254fb63:codex-rs/linux-sandbox/src/seccomp.rs:155-157`), *"to
  prevent bypassing socket-family restrictions"* (`codex@254fb63:codex-rs/linux-sandbox/README.md:96`).
- **AISME today:** under `aisme run --trap-openat`, the filter traps `open`, `openat` and `openat2`
  (`crates/aisme-linux/src/seccomp.rs:240-290`). An `io_uring` `IORING_OP_OPENAT` enters none of
  them. Landlock still denies what it denies, because it is an LSM. The escalate class is different:
  Landlock allows those paths so that the supervisor can ask (`F3.EN.12` row (`:1786`)), so an open
  that is not trapped is not asked.
- **Proposal:** the session's filter returns `EPERM` for the three `io_uring` syscalls, as codex's
  does, with a reason the run prints once. The observation half is point 1. M1's script shows
  whether `io_uring` is reachable from a session at all, and M6 measures the same class of bypass
  through another ABI.
- **Compliance:** enforcement on the session, before `exec`, like Landlock (`I-01` concerns the
  observed process's memory and control flow, which this leaves alone). `I-15`: a runtime that uses
  `io_uring` must fall back on `EPERM`. Which ones do is register item 9.
- **Harm today:** a path through the escalate class that is never asked. **Bias:** optimistic, since
  the session looks supervised. **Falsified by:** a guest run in which an `io_uring` open of an
  escalate-class path under `--trap-openat` is asked.

## Point 32 — Syscalls of another ABI pass the escalate trap untrapped

**Estado:** PENDIENTE

- **Source:**
  - codex's filter adds every rule again with the x32 bit set, because *"x32 shares
    AUDIT_ARCH_X86_64, so the architecture check alone does not enforce these restrictions for x32
    callers"* (`codex@254fb63:codex-rs/linux-sandbox/src/seccomp.rs:116-129`);
  - sandbox-runtime warns that on 32-bit x86, `socketcall()` bypasses a filter that checks only
    `socket()` (`sandbox-runtime@47408b1:src/sandbox/generate-seccomp-filter.ts:147`);
  - rustinel watches IA32 activity, and resolves the offset it needs from BTF
    (`rustinel@4071bc0:src/sensor/linux/task_btf.rs`, `ia32_status_offset`).
- **AISME today:** the filter checks the audit arch first, and *"if it is not ours, allow"*
  (`crates/aisme-linux/src/seccomp.rs:248`). It compares the number without masking the x32 bit.
  An x86-64 process can still issue i386 syscalls through `int 0x80` where the kernel keeps IA32
  emulation, and x32 ones where it builds the x32 ABI.
- **Proposal:** measure (batch M6, `tools/sensor-study-batch/m6_compat_syscalls.sh`). If either ABI
  opens an escalate-class path without asking, a non-native arch and the x32 bit are denied or
  trapped, never allowed. Which of the two is `challenge-ampliar`'s question, since the supervisor
  can read an i386 pointer but `ADDFD` must still hand back a descriptor (`I-28`).
- **Measured 2026-12-23 (M6), on the host,** kernel 7.3.9-76070309 with `CONFIG_IA32_EMULATION=y`
  and the x32 ABI not built. `aisme run` is Landlock and seccomp in user space, with no BPF, as
  GATE F2's enforcement lines were run. Three sessions with `--trap-openat --escalate`, the opens made
  by `tools/sensor-study-batch/m6_probe.c` (sha256 `5a98d31ec1573b15`):
  ```
  native: m6: native res=-13      ended: 0 delivered, 1 denied, 1 asked    M6: native: TRAPPED
  i386:   m6: i386 res=3 read 'i386'   ended: 0 delivered, 0 denied, 0 asked    M6: i386: BYPASS
  x32:    m6: x32 res=-38         ended: 0 delivered, 0 denied, 0 asked    M6: x32: n/a
  ```
  The prediction held. The escalate class was read without the question through `int 0x80`. The guest
  run on 6.8 is owed, as the measurement of record. The denial rules that the supervisor enforces go
  through the same trap, so by construction they share the hole (reasoned, not measured); Landlock's
  denials do not, because Landlock is an LSM and sees every open.
- **Harm today:** yes. The escalate class is decoration for any session that can run 32-bit code,
  which an agent can write. **Bias:** optimistic. **Falsified by:** the guest run printing `TRAPPED`
  or `n/a` for both foreign ABIs.

## Point 33 — The agent-configuration class has a fourth route: read-only binds over a writable root

**Estado:** PENDIENTE

- **Source:**
  - codex re-applies protected subpaths under a writable root as read-only bind mounts, *"for example
    `.git`, resolved `gitdir:`, and `.codex`"* (`codex@254fb63:codex-rs/linux-sandbox/README.md:99`);
  - sandbox-runtime keeps a list of files that *"can be used for code execution or data exfiltration"*:
    `.gitconfig`, `.gitmodules`, `.bashrc`, `.bash_profile`, `.zshrc`, `.zprofile`, `.profile`,
    `.ripgreprc`, `.mcp.json`, and the directories `.vscode`, `.idea`, `.claude/commands`,
    `.claude/agents` (`sandbox-runtime@47408b1:src/sandbox/sandbox-utils.ts:21-48`). It keeps `.git`
    writable for git itself and denies only `.git/hooks` and `.git/config`
    (`sandbox-runtime@47408b1:src/sandbox/linux-sandbox-utils.ts:432-463`). It compares paths
    case-insensitively, so `.cLauDe/Settings.locaL.json` is the same file
    (`sandbox-runtime@47408b1:src/sandbox/sandbox-utils.ts:53`).
- **AISME today:** `F3.EN.11` row (`:1785`) owns the class, records that Landlock cannot express "the
  workspace except `.claude`", and leaves three routes to the owner (`docs/14` point 4). AISME's list
  is four entries: `.claude/settings.json`, `.vscode/tasks.json`, `.mcp.json`, `.git/config`.
- **Proposal, for the owner's existing decision:**
  - a fourth route: a mount namespace for the session, with each protected path bound read-only over
    the writable workspace, before `exec`. New top-level entries stay creatable, which is what makes
    Landlock's enumeration route unworkable;
  - and, whichever route is chosen, the class's list grows from sandbox-runtime's, whose files run
    code on the host as surely as `.git/config` does.
- **Compliance:** a session environment set before `exec`, like Landlock (`I-01`). `I-15`: a read-only
  bind makes a rename onto it fail, so `git config` in a session fails. sandbox-runtime's choice
  (`.git` writable, its config and hooks denied) is the measured place to start. Register item 10.
- **Falsified by:** a host on which a session cannot create its mount namespace, which then needs
  the degradation named (`I-19`).

## Point 34 — On WSL2, `AF_VSOCK` reaches the Windows host, and the network hooks see only IP

**Estado:** PENDIENTE

- **Source:** codex blocks `AF_VSOCK` sockets even when networking is otherwise allowed
  (`codex@254fb63:codex-rs/linux-sandbox/src/seccomp.rs:263`; `README.md:94-96`).
- **AISME today:** Network Slam at L2 is the cgroup `connect` hook for IPv4 and IPv6
  (`F3.EN.10`). WSL2 is the Windows strategy (`ADR-02`), and its interop with the Windows host runs
  over vsock. A vsock connection is not an IP connection, so the hook cannot see it.
- **Proposal:** at `F3.EN.10`, `AF_VSOCK` sockets in a session are denied, in kernel by the same
  cgroup's `sock_create` hook or by the session's seccomp filter. `F8.UI.07` already states that
  native Windows processes are not covered; the vsock channel is the session's route to them.
- **Falsified by:** a WSL2 guest in which a session's `socket(AF_VSOCK, …)` fails without any AISME
  rule. Register item 11.

## Point 35 — `F3.EN.11` promises to deny AISME's sockets, and no Landlock right governs that

**Estado:** PENDIENTE

- **Source:** codex rejects Landlock for its filesystem policies because it *"cannot isolate
  app-server Unix sockets"* (`codex@254fb63:codex-rs/linux-sandbox/README.md:86`).
- **AISME today:** `F3.EN.11` row (`:1785`): *"every session ruleset denies access to AISME's
  binaries, config, WAL and sockets"*. A session must reach `agentd`'s socket to declare tool calls
  (`F2.WS.03`; `tests/scenarios/f0_asset02_attribution.sh` declares from inside `aisme run`). What
  protects the control plane is server-side: authorization classes on every method, with the
  human-principal test by session-cgroup membership (`F8.API.03` row (`:2003`)).
- **Proposal:** the row says what each mechanism does. Landlock denies the binaries, config and
  WAL. The sockets are reachable by design, and every method a session can call is decided by
  `F8.API.03`. A test asserts that a session's connection cannot call a human-principal method.
- **Harm today:** a plan row that claims a protection its mechanism lacks. **Bias:** optimistic.
  **Falsified by:** a Landlock ABI with a right that denies `connect` to a pathname socket, which is
  register item 12.

## Point 36 — The kernel's own integrity, as tamper evidence: syscall-table hooks, hidden modules, probes on AISME

**Estado:** PENDIENTE

- **Source:** tracee defines events for a hooked syscall table, a hidden kernel module, ftrace hooks
  and kprobe attachments (`tracee@2f9dc40:pkg/events/core.go:139`, `:206`, `:210`, `:211`).
- **AISME today:** `bpf` and `perf_event_open` calls are observed (`F3.OB.10` row (`:1742`)), and the
  link watchdog keeps AISME's programs attached (`F3.LD.03` row (`:1755`)). Nothing checks whether
  something else has hooked the kernel functions AISME depends on.
- **Proposal:** with point 3's program enumeration, a periodic check for kprobes, ftrace hooks and BPF
  programs attached to AISME's attach points, recorded as tamper evidence (`H-05`: evidence, not
  concealment). The syscall-table and hidden-module checks need kernel symbols, so they are a
  candidate for L3, measured for cost first.
- **Falsified by:** the check's cost exceeding the idle CPU budget, or its findings on a clean host.

## Point 37 — A syscall issued from memory that no file backs is a fileless-execution signal

**Estado:** PENDIENTE

- **Source:** tracee checks the instruction pointer of selected syscalls. If its memory area is
  neither file-backed nor the vDSO, it emits `suspicious_syscall_source` once per syscall, area and
  process (`tracee@2f9dc40:pkg/ebpf/c/tracee.bpf.c:5673-5717`).
- **AISME today:** fileless execution is `memfd_create` and `execveat(AT_EMPTY_PATH)`
  (`F3.OB.08` row (`:1740`)), in the never-promptable `FILELESS_EXECUTE` class (`I-05`). Code that
  calls the kernel from an anonymous page, as M6's own script does, is not covered.
- **Proposal:** the check on the security-relevant syscalls of a session (exec, open with write,
  connect, `mprotect`), deduplicated as tracee does, as a `FILELESS_EXECUTE` signal.
- **Compliance:** `I-15`: JIT runtimes run code from anonymous memory. Whether they issue syscalls
  from it is register item 13, and the benign corpus decides it.
- **Falsified by:** the benign corpus producing one finding.

## Point 38 — Every sensed field says whether it is known

**Estado:** PENDIENTE

- **Source:** quark guards each piece of an event with a flag, so an incomplete event is seen as
  incomplete (`quark@24152a2:README.md:81`, *TRANSPARENCY*).
- **AISME today:** absence is carried by convention. `ppid = 0` means unknown and never init
  (`tests/scenarios/f0_asset02_attribution.sh`, the WAL comment); an empty path means unread
  (`docs/22` point 21). A missing value read as a value hides what was not observed, which `I-17`
  forbids for gaps in the record.
- **Proposal:** a presence bitmap in the event (L0, one of the reserved header bytes beside point
  5's field), with one bit per field that can be unknown: parent, path, identity. Consumers read the
  bit, not the value.
- **Falsified by:** a field that is never unknown, which then needs no bit.

## Point 39 — An exited process stays resolvable for the events that arrive after it

**Estado:** PENDIENTE

- **Source:** quark's process cache *"keeps soon-to-be-purged elements for a little while so that you
  can still lookup a process that just exited"* (`quark@24152a2:README.md:75`).
- **AISME today:** `docs/22` point 17 measured 88 of 98 opens reaching the drain after their process
  had exited, so `/proc` knew nothing of them. The WAL's fsync moved off the loop (`ADR-13`) to
  shorten that lag; nothing keeps an exited process's facts for late events.
- **Proposal:** the drain's process table retains an exited process, keyed by point 5's identity,
  for a bounded time after its exit event (point 29), with a fixed capacity (`I-22`).

## Point 40 — Paths from the mount namespace's root, which `chroot` does not move

**Estado:** PENDIENTE

- **Source:** quark builds paths from the process's root by default, and from the root of its mount
  namespace with `QQ_MNTNS_PATHS`, which `chroot` does not change (`quark@24152a2:README.md:79`).
- **AISME today:** path canonicalization is in user space, published as prefixes (`F3.PT.03`), with a
  bounded resolution cache (`F5.CO.04`). Which root a path is relative to is not stated.
- **Proposal:** `F3.PT.03` states it: policy prefixes and recorded paths are relative to the
  session's mount-namespace root, and a path seen under a `chroot` is recorded with both forms, so a
  `chroot` cannot make a protected path read as another.
- **Falsified by:** a session that cannot `chroot`, which `aisme run`'s sessions cannot without
  `CAP_SYS_CHROOT`. The point then matters for agents in containers.

## Point 41 — A policy rule carries the examples it must and must not match, checked at compile time

**Estado:** PENDIENTE

- **Source:** codex's execpolicy rules carry `match` and `not_match` example invocations, *"validated
  at load time (think of them as unit tests)"*, and `host_executable` binds a basename rule to the
  absolute paths it may resolve to (`codex@254fb63:codex-rs/execpolicy/README.md:5`, `:9`, `:30`).
- **AISME today:** guardrails are compile-time assertions (Annex B §B.12); the compiler requirements
  are §B.2. A rule's examples are not part of the language.
- **Proposal:** AISME-PL gains optional `match` and `not_match` blocks per rule, which the compiler
  evaluates and refuses on failure, and an executable binding for exec rules. A rule that allows
  `git` then allows `/usr/bin/git` and not a `git` earlier on the session's `PATH`.
- **Compliance:** additive to the grammar (Annex B §B.0). `I-15` gains a check at authoring time.

## Point 42 — The shell parse behind `DT-04(b)` returns "understood" or "not parsed", never a guess

**Estado:** PENDIENTE

- **Source:** codex parses a shell command with tree-sitter-bash and accepts only a sequence of plain
  word commands joined by `&&`, `||`, `;` and `|`. Any other construct (substitution, redirection,
  control flow) returns `None` (`codex@254fb63:codex-rs/shell-command/src/bash.rs:29`).
- **AISME today:** `F5.DT.02` parses a `Bash` tool call's command to derive the expected children,
  and its parser is reviewed under `DEP.SUP.06`.
- **Proposal:** the same principle. A command the parser does not fully understand yields "not
  parsed", and `DT-04(b)` skips it with a count, rather than an empty expected set that would make
  every child look unexpected (`I-15`). tree-sitter-bash is a compiled C grammar, which `DEP.SUP.06`
  weighs against a smaller pure-Rust parser.

## Point 43 — Findings carry ATT&CK tags, and each detector carries a sample with its expected count

**Estado:** PENDIENTE

- **Source:** every Sigma rule carries ATT&CK tags and a `falsepositives` field (123 of 123 Linux
  process-creation rules declare `falsepositives`). Regression tests point a rule to a real event
  sample and fail when the expected number of matches is not produced
  (`sigma@7e5653f:regression_data/README.md:1-8`). Its 448 regression definitions cover Windows and
  Cisco rules, and no Linux rule references one.
- **AISME today:** Annex G maps detectors to the OWASP Top 10 for Agentic Applications (§G.3), not to
  ATT&CK. Each detector has a benign twin (`F5.DT.08`).
- **Proposal:** §G.3 gains an ATT&CK column, and each Annex G detector names its scenario sample and
  the exact finding count the gate expects, for the scenario and for its twin.

## Point 44 — Community Linux rules as optional, notify-only detectors over exec events

**Estado:** PENDIENTE

- **Source:** SigmaHQ holds 211 Linux rules, 123 of them on process creation (`sigma@7e5653f:rules/linux/`).
  rustinel runs Sigma rules on endpoint telemetry (`rustinel@4071bc0:README.md`).
- **AISME today:** AISME's detectors are written for agent sessions (Annex G). It runs no rule
  written outside the project.
- **Proposal:** once exec events exist (`F3.OB.01`), an optional pack of Sigma process-creation rules,
  signed (point 20), loaded under point 19's trust rule, and **notify-only**: a community rule never
  blocks or escalates, because its false-positive profile is not this project's (`I-15`). It widens
  coverage for what an agent's subprocesses do that no agent-specific detector names.
- **Falsified by:** the benign corpus producing notifications that the twin rule cannot silence.

## Point 45 — `--trap-openat` refuses directory opens, so Python, `ls` and `find` cannot run under it

**Estado:** PENDIENTE

- **Emerged 2026-12-23 from M6's first guest run,** which printed denials and no result for every
  session, including the native control. Reproduced on the host, where `aisme run` needs no BPF:
  ```
  cat /etc/hostname:   exit 0 · ended: 4 delivered, 0 denied, 0 asked · O_DIRECTORY denials: 0
  ls /etc:             exit 2 · ended: 10 delivered, 23 denied, 0 asked · O_DIRECTORY denials: 1
  find /etc/ssl:       exit 1 · ended: 11 delivered, 23 denied, 0 asked · O_DIRECTORY denials: 1
  python3 -I -c pass:  exit 1 · ended: 9 delivered, 12 denied, 0 asked · O_DIRECTORY denials: 2
                       Fatal Python error: Failed to import encodings module
  ```
- **AISME today:** the supervisor reproduces a read-only open relative to the working directory and
  refuses every other shape, naming the flag, `O_DIRECTORY` among them
  (`crates/aisme-linux/src/seccomp.rs:727-765`). The README states that trap mode refuses every
  **write** and recommends it *"for scripted runs and testing"* (`README.md:172-176`). It does not
  state that a read-only directory open is refused too, so any interpreter whose importer lists
  directories cannot start.
- **Harm today:** a documented mode fails for most scripted runs, and a user reads the failure as
  the tool's own. **Bias:** optimistic, in the documentation.
- **Proposal:** a read-only `O_DIRECTORY` open, with no create, truncate or temporary-file flag, joins
  the reproducible subset. A directory descriptor opened by the supervisor and handed over with
  `ADDFD` means what the caller asked for, which is the subset's own test, and `I-28` holds: the caller
  never re-resolves the path. Until then, the README's trap-mode paragraph and its *Known gaps* row
  name the limit.
- **Falsified by:** a directory open whose reproduced descriptor differs observably from the caller's
  own, which `challenge-ampliar` checks with `getdents64` on both.

---

## Order and measurements

**Predicted before anything is run.** Guest measurements run in disposable VMs (`I-12`), in one
batch, before any point is implemented. Each has a script in `tools/sensor-study-batch/`, which
prints its own verdict:

| # | Measurement | Prediction | What each outcome means |
|---|---|---|---|
| M1 | In an `aisme run` session on ubuntu-24.04, one `IORING_OP_OPENAT` through raw `io_uring` syscalls, beside an `openat` control; the WAL's events for each file (`m1_io_uring.sh`) | `GAP`: the control is sensed, the `io_uring` open reads the file and records **0** events | **Measured 2026-12-23: `GAP`**, as predicted (point 1) |
| M2 | An `fmod_ret/security_file_open` program that returns `-EACCES` for one command name, on ubuntu-24.04 (6.8) and debian-11 (5.10), both `CONFIG_BPF_LSM=y` with `bpf` absent from the active list, and on ubuntu-20.04 (5.4) as the control (`m2_fmod_ret.sh`) | 5.4: `REFUSED at load`; 5.10 and 6.8: **unknown**, which is the point | **Measured 2026-12-23: `DENIES` on 6.8 and 5.10, `REFUSED at load` on 5.4.** Point 12 goes to an ADR |
| M3 | **Measured 2026-12-23**, on the host, parsing only: the policy object under `aya-obj` 0.3.0 and 0.6.0 (`m3_parse/`) | written before the run: fails identically, because `type_size` is unchanged | **both `unexpected BTF type id 45`**; type 45 is a forward-declared key struct. An upgrade does not unblock `F2.WS.04` (point 16) |
| M4 | The tracepoint offsets on each kernel | the verified constants | **baseline measured**: `cargo xtask vm probe` printed `MATCHES` for all five offsets on 5.4, 5.10 and 6.8 (2026-12-22, `vm/images/*.probe.log`, local). The comparison with a runtime reader waits for point 15's reader |
| M5 | Boot-and-load of the eBPF object per kernel in an initramfs (point 17) | under 30 s per kernel | measured when point 17 is built, because the measurement is that build; aya's `test-distro` is where it starts |
| M6 | Three `aisme run --trap-openat --escalate /tmp/m6-` sessions on ubuntu-24.04: a native `openat`, an i386 `open` through `int 0x80`, an x32 `openat` (`m6_compat_syscalls.sh`) | native `TRAPPED`; i386 `BYPASS`, since Ubuntu keeps IA32 emulation; x32 `n/a`, since Ubuntu does not build the x32 ABI | **First guest run, 2026-12-23: no verdict.** The Python harness cannot start under `--trap-openat` (point 45). **Rebuilt with a static probe and run on the host** (kernel 7.3.9, IA32 emulation on, x32 off; `aisme run` is user space only): native `TRAPPED`, **i386 `BYPASS`**, x32 `n/a`. Point 32 is a live hole; the guest run confirms it on 6.8 |
| M7 | A session's `socket(AF_VSOCK, …)` on a WSL2 guest (point 34) | succeeds, since no AISME hook names vsock | measured with `F3.EN.10`, which does not exist yet; until then point 34 is a design requirement |

**Then, by area, each through `challenge-ampliar` in this order:**
1. **Holes in what is enforced today, first:** points 31, 32 and 45 concern `aisme run --trap-openat`,
   which exists. M6 shows 32 is live. Point 35 corrects a plan row. Point 12's ADR comes next, since
   M2 changes the tier model.
2. Q1 and Q3, points 1, 2, 8, 9, 10, 36, 37: blind spots and loss, because they decide what the
   evidence can claim.
3. Q2, points 5, 6, 7, 38, 39, 40: identity, with its ADR. Points 5 and 38 share the header's
   reserved bytes and go together.
4. Q4, points 12–22, 33, 34, 41, 42: enforcement, trust and content. Point 12 waits for M2. Point 33
   feeds a decision that is already the owner's (`docs/14` point 4). Point 16's remedy is
   `F2.WS.04`'s own work.
5. Q5, points 23–27, 43, 44: surfaces, beginning with point 23, because 24–26 read it.
6. Points 28–30 go with `docs/22`'s own runs, not with this plan's.
7. Points 3, 4 and 11 are small, and they go with the area they touch.

---

## The second batch of sources

The owner added seven repositories on 2026-12-23: `openai/codex`, `anthropic-experimental/sandbox-runtime`,
`aquasecurity/tracee`, `falcosecurity/libs`, `elastic/ebpf`, `aya-rs/aya` and `SigmaHQ/sigma`.
`elastic/quark` joined them, because it holds the event sourcing that `elastic/ebpf` no longer does.
All eight were read in the same way as the first six, and their rows are in `docs/23`'s source table.
What they confirm is recorded in the points they confirm (1, 6, 7, 8, 9, 16, 17, 28); what they add is
points 31–44.

## Fallen claims, with their lesson

- *"Kunai: a static binary with no C dependency for eBPF."* **False.** It compiles a C shim with clang
  for CO-RE relocations (`kunai@b634027:kunai-common/src/co_re/c/shim.c`, `kunai-common/build.rs`).
  Lesson: "pure Rust" in a description is a claim about the code, and the code decides it.
- *"Throttle the emitting thread rather than dropping, as tetragon does."* **False for tetragon**,
  which drops and marks the gap (`tetragon@c59c467:bpf/process/bpf_rate.h:65`). The idea is rejected
  on its merits in point 11. Lesson: a pattern attributed to a project is checked in that project.
- *"yara-x compiles rule logic to WebAssembly that runs isolated."* **True for rules compiled from
  source; false for serialized rules**, which carry precompiled native code loaded through an `unsafe`
  call (point 20). Lesson: a sandbox's boundary is where its inputs come from.
- *"yara-x's parsers are safe Rust."* **True for its format modules, not for the whole engine**,
  which has 259 `unsafe` occurrences (point 22).
- *"Inviolable detections, unbreakable traceability."* **Not a property any local system has**
  (`H-17`). The reachable property is tamper-evidence with external anchoring, plus gaps that are
  recorded and shown (section 0).
- *"Sanctum protects its agent as PPL and consumes ETW-TI."* **True as code, deprecated by its
  author**: both crates sit under *Deprecated modules* (`Sanctum@7fcde5f:readme.md:61`). Its
  `PsSetCreateProcessNotifyRoutineEx` registration is real (`Sanctum@7fcde5f:driver/src/lib.rs:172`).

- *"`elastic/ebpf` holds the eBPF probes of a commercial endpoint product"* (this plan's own proposal
  table, in its first version). **Outdated:** the repository holds host isolation only, and the event
  sourcing *"is now part of elastic/quark"* (`ebpf@debc7df:README.md`). Lesson: a repository's role is
  read in its README before it is proposed.
- *"aya's release notes settle point 16 before M3 is run"* (the same table). **False:** `aya-obj`'s
  CHANGELOG ends at v0.2.2 while the crate is at 0.6.0 (`aya@0ae7218:aya-obj/CHANGELOG.md`,
  `aya-obj/Cargo.toml:6`). M3 settled it, and it found the cause in the object, not in the library.
- *"The aya version behind `F2.WS.04`'s blocker is three minor releases old"* (point 16's first
  title). **Wrong twice:** 0.14 to 0.16 is two minor releases, and the version is not the cause.
- *M6's first harness: "Python's standard library is enough to drive three opens under
  `--trap-openat`."* **False:** Python cannot start under trap mode (point 45). The guest printed
  three `CRASHED` verdicts that measured nothing, and the script showed only six lines per session,
  so the reason was out of sight. Lessons: a control that fails says the harness failed, and the
  rebuilt script says `INCONCLUSIVE` then; and output is not truncated before it has been read.

**Verified as stated:** kunai orders events chronologically before delivery (point 7); rustinel ties
process identity to the start time in clock ticks (`rustinel@4071bc0:src/utils/process.rs:92`) and
verifies updates with minisign (point 20); tetragon enforces inline by return override and signal
(points 12, 13); ClamAV's newer parsers are Rust behind a C FFI (`clamav@206f853:libclamav_rust/src/ffi_util.rs`).

## Register of claims not verified

1. That an `io_uring` `IORING_OP_OPENAT` does not fire the `sys_enter_openat` tracepoint (point 1).
   It is the reason kunai probes `io_issue_sqe`, and it is M1.
2. That `fmod_ret` on a `security_` function loads without `bpf` in the active LSM list (point 12).
   Not stated in tetragon's documentation either way; M2.
3. ~~That `aya 0.16` / `aya-obj 0.6` resolve the BTF type that `aya-obj 0.3.0` rejects (point 16).~~
   **Measured** (M3): they do not; type 45 is a forward declaration in the object.
4. The kernel floor of the open-coded task iterator tetragon's start-up scan uses (point 6). Not read
   from kernel sources in this study.
5. That `fentry`/`kprobe` on `security_file_open` fits the T0-L2 budget (point 2). Not measured.
6. That Claude Code's `Bash` tool passes the command in its shell's argument vector (point 28). Not
   read from Claude Code's source.
7. That kprobing `security_` functions is stable enough across the matrix to replace tracepoints
   (point 2). kunai pins each probed prototype per version for this reason; not checked for AISME's
   matrix.
8. That Codex passes the shell snapshot's path in its shell's argument vector. Its own test looks for
   it there (`codex@254fb63:codex-rs/core/tests/suite/shell_snapshot.rs:1366`); not run.
9. Which runtimes an agent session uses call `io_uring`, and whether each falls back on `EPERM`
   (point 31). libuv, under Node.js, is the one to check first. Not measured.
10. That read-only binds over `.git/config` break `git config` in a session, and what else breaks
    (point 33). Reasoned from `rename(2)` onto a mount point; not measured.
11. That a WSL2 session can open an `AF_VSOCK` socket to the Windows host (point 34). Not measured;
    M7.
12. That no Landlock right governs `connect(2)` to a pathname UNIX socket (point 35). From codex's
    README; not read from the kernel's Landlock documentation in this study.
13. That JIT runtimes do not issue syscalls from their anonymous code pages (point 37). Not measured.
14. That `fmod_ret` on `security_file_open` needs `CONFIG_BPF_LSM=y` in the kernel's build, though not
    `bpf` in the active list (point 12). Both kernels that denied have it; no kernel without it was
    tried.
