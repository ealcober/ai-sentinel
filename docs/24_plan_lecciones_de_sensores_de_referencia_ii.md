# Plan — what fourteen open projects teach AISME, second part: surfaces, attribution, and what the agent sandboxes show

**Written 2026-12-23.** The second of two files of one study. `docs/23` holds its frame: the sources
with their commits and licences, the question reformulated as five measurable ones, what AISME
already has, what is rejected and why, and points 1–22. This file holds points 23–54, the order of
work, the measurement batch, the fallen claims and the register. Points 45–54 emerged from the
measurements, the implementation and its audit, and follow 44 here. A point number names one point in either file.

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

**Estado:** AUDITADO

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

**1. Challenge, measured 2026-12-23 on the host.** `aisme run` is Landlock and seccomp in user
space, so it runs on the host as GATE F2's enforcement lines do. A static probe, run under
`aisme run --scope <dir> --trap-openat --escalate <dir>/esc-`, opened `<dir>/esc-uring` through one
`IORING_OP_OPENAT`: `probe: uring res=4 · ended: 0 delivered, 0 denied, 0 asked`. The escalate-class
file was opened, and nobody was asked.
- **Harm today:** yes, in the shipped trap mode. **Bias:** optimistic. **Falsified by:** the same
  run printing `1 asked`.
- **Why deny rather than trap:** the supervisor reproduces opens; it cannot reproduce a ring that
  submits many operations later, from a kernel worker. A refusal in the filter costs nothing and
  wakes no one.
- **Why `EPERM`:** codex's sandbox and Docker's default profile both refuse `io_uring` with
  `EPERM`, and runtimes that use it fall back on that errno. The kernel has the syscall, and the
  policy refuses it, which `EPERM` says and `ENOSYS` would not.

**2. Verification.** Safe: a kernel decision in the filter, inherited across `exec` like the rest of
it, and only under `--trap-openat`. Scope-only sessions keep `io_uring`, and Landlock still denies
what it denies there. `I-15`: a runtime without a fallback fails under trap mode. Trap mode is not
for interactive agents (README), and register item 9 stays open until a runtime is seen failing.

**3. Implementation.**
- `crates/aisme-linux/src/seccomp.rs`: the six-instruction array in `install_openat_filter`
  (`:252-303`) is replaced by `fn filter_program() -> Vec<libc::sock_filter>`, which builds the
  program from two lists and computes every jump. The array's comment block, *"Three syscalls open a
  path, and trapping one of them traps nothing"*, is kept and extended with the new lists' reasons:
  - `TRAPPED`: `open`, `openat`, `openat2`, and point 47's two;
  - `REFUSED_EPERM`: `io_uring_setup`, `io_uring_enter`, `io_uring_register`;
  - program shape: load arch; not native → `RET_ERRNO|ENOSYS` (point 32); load nr; x32 bit set →
    `RET_ERRNO|ENOSYS` (point 32); each `TRAPPED` → `RET_USER_NOTIF`; each `REFUSED_EPERM` →
    `RET_ERRNO|EPERM`; otherwise `RET_ALLOW`.
  - New constants: `SECCOMP_RET_ERRNO: u32 = 0x0005_0000`, `BPF_JSET_K: u16 = 0x45`.
- `install_openat_filter` keeps its name and contract: one listener, installed in `aisme run`'s
  pre-exec hook, irreversible and inherited.

**4. Tests.**
- New, pure: `the_filter_program_decides_by_arch_and_number`. A twenty-line interpreter of the four
  classic-BPF opcodes the program uses runs it over synthetic `seccomp_data`. Native `openat`,
  `open`, `openat2`, `creat`, `open_by_handle_at` → `USER_NOTIF`; native `io_uring_setup`,
  `io_uring_enter`, `io_uring_register` → `ERRNO|EPERM`; native `read` → `ALLOW`; i386 arch with any
  number → `ERRNO|ENOSYS`; native arch with the x32 bit and `openat` → `ERRNO|ENOSYS`.
- New, in a supervised child like the existing ones: `io_uring_setup_is_refused_in_the_kernel_and_wakes_no_one`.
  The child calls `io_uring_setup(4, &params)` and gets `-1` with `errno == EPERM`; the supervisor
  counts 0 notifications.
- **Acceptance:** `cargo test -p aisme-linux seccomp` passes with both tests, and
  `cargo xtask test-skeleton` still passes. On the host, `tools/sensor-study-batch/trap_probe.c`'s
  `uring` mode under trap mode prints `res=-1` and the session `0 asked` (M8).
- **Measured at implementation, 2026-12-23:** `cargo test -p aisme-linux`: 55 passed, among them
  `the_filter_program_decides_by_arch_and_number` and
  `io_uring_setup_is_refused_in_the_kernel_and_wakes_no_one`; clippy clean; `cargo xtask
  test-skeleton`: `PASS`. On the host: `uring: probe: uring res=-1 · ended: 0 delivered, 0 denied, 0
  asked`, `-1` being `EPERM`.
- **As built:** `filter_program()` emits load-arch, the arch check, load-nr, the x32 check, five
  traps, three `EPERM` refusals and four returns. The comment *"Three syscalls open a path"* moved to
  the `TRAPPED` list's doc, extended with `creat`'s measurement; `install_openat_filter`'s doc, which
  said one syscall was trapped, describes the program.

**5. Documentation.** Point 46 carries the README. The filter's doc comment names the three lists and
why each errno is the one it is.
- **Audited 2026-12-30.** The filter answering `ALLOW` for the three numbers turns two tests red. Docker's
  default profile, read at its source, names no `io_uring` syscall and answers `EPERM` by default.

## Point 32 — Syscalls of another ABI pass the escalate trap untrapped

**Estado:** AUDITADO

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
- **Measured 2026-12-23 (M6), on the host,** kernel 7.3 with `CONFIG_IA32_EMULATION=y`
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

**1. Challenge.** Three ways to close it, compared:
- **Refuse a foreign arch and the x32 bit in the filter, with `ENOSYS`.** Arch-agnostic, no
  per-arch syscall tables, nothing new in the supervisor. A 32-bit or x32 program cannot run under
  trap mode at all, and fails at its first syscall.
- **Mirror the trapped list for each ABI** (codex's approach for x32, `seccomp.rs:116-129`). It keeps
  32-bit programs running, at the price of a table per ABI (i386: `open` 5, `creat` 8, `openat` 295,
  `open_by_handle_at` 342, `io_uring` 425–427, `openat2` 437; x32: the x86-64 numbers with bit
  `0x40000000`, read from `asm/unistd_32.h` and `asm/unistd_x32.h`), and a supervisor that decodes
  each ABI's arguments.
- **Kill the process on a foreign arch.** Loud, but a stronger action than this project's
  enforcement verbs, which deny and freeze.

The first is taken. Trap mode is for scripted runs (README), a 32-bit userland in an agent session is
rare, and a table per ABI is the kind of list that is wrong silently when a syscall is added. The
x32 half matters even where the kernel lacks the ABI: a kernel built with it shares
`AUDIT_ARCH_X86_64`, so the arch check alone never stops it.
- **Harm today:** yes, measured (M6, host): the i386 open was read with 0 asked. **Bias:**
  optimistic. **Falsified by:** M6 printing `TRAPPED` or a refusal for i386 with today's filter.

**2. Verification.** Safe: the filter refuses before the syscall runs, and a refused syscall changes
nothing. Clear: the refusal is the kernel's `ENOSYS`, which is what a program sees on a kernel
without the ABI. `I-19`: the degradation is named in the README (point 46): *trap mode runs native
64-bit programs only*.

**3. Implementation.** In point 31's `filter_program()`:
- after loading the arch: not `NATIVE_AUDIT_ARCH` → `SECCOMP_RET_ERRNO | ENOSYS`, replacing today's
  `RET_ALLOW` for a foreign arch (`seccomp.rs:248-250`), and the comment that says *"if it is not
  ours, allow"* is rewritten to say why it refuses;
- after loading the number, on `x86_64` only: `BPF_JSET_K` with `0x4000_0000` → `SECCOMP_RET_ERRNO | ENOSYS`;
- `tools/sensor-study-batch/m6_compat_syscalls.sh`'s verdict for a negative `res` reads `REFUSED (res
  -38)`, whoever refused it, the kernel or the filter, and the prediction lines say the i386 arm is
  expected `REFUSED` once the filter ships.

**4. Tests.**
- Point 31's `the_filter_program_decides_by_arch_and_number` covers both refusals.
- New, supervised child, `x86_64` only: `a_syscall_of_a_foreign_abi_gets_enosys`. The child issues an
  i386 `open` through `int 0x80` (inline `asm!`, path in a `MAP_32BIT` page) and an x32 `openat`
  through `syscall(0x4000_0000 | 257, …)`; both return `-ENOSYS`, and the supervisor counts 0
  notifications.
- **Acceptance:** `cargo test -p aisme-linux seccomp` passes; M6 on the host and in a guest prints
  native `TRAPPED`, i386 `REFUSED (res -38)`, x32 `REFUSED (res -38)`.
- **Measured at implementation, 2026-12-23:** `a_syscall_of_a_foreign_abi_gets_enosys` passes (an i386
  `open` through `int 0x80` and an x32 `openat` both get `-ENOSYS`, and the supervisor is never
  woken). M6 on the host, kernel 7.3, with the probe at sha256 `5a98d31ec1573b15`: `native: TRAPPED
  (asked 1, res -13)`, `i386: REFUSED (res -38)`, `x32: REFUSED (res -38)`. The guest run on 6.8 is
  `docs/25` step 1.

**5. Documentation.** Point 46 carries the README. `docs/ai/memory/a-foreign-abi-skips-the-trap.md`
describes the filter's rule in the present tense, keeps the measurement as its source, and keeps
the lesson for any new filter.
- **Audited 2026-12-30.** The filter answering `ALLOW` for a foreign ABI turns two tests red.
- **Guest, kernel 6.8.0-138, the binaries of `280ba9a`:** native `res=-13`, i386 `res=-38`, x32
  `res=-38`: every ABI refused as predicted. Each session then ran into its 60 s timeout, so
  `aisme run` printed no `ended:` line and the script no verdict. That is point 52.
- **Accepted 2026-12-30, in a guest,** kernel 6.8.0-138 with `CONFIG_IA32_EMULATION=y` and the x32 ABI
  not built, with the binaries of `811776f` and the same probe, as predicted:
  ```
  M6: native: TRAPPED (asked 1, res -13)
  M6: i386: REFUSED (res -38: the filter or the kernel refused the ABI)
  M6: x32: REFUSED (res -38: the filter or the kernel refused the ABI)
  ```
  Since that kernel offers i386, its `-38` is the filter's. The x32 one could be either's; the unit
  test, which reads the filter's own answer, is what covers it.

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
- **Falsified by:** a session that cannot `chroot`. An `aisme run` session can, inside a user namespace
  of its own: measured on the host 2026-12-30, and a file protected by a trap-mode rule stayed refused
  after it. The point is about what is recorded.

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

**Estado:** AUDITADO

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


**1. Challenge.** A read-only directory open is reproducible exactly. The supervisor already locates
the path with `O_PATH` (`seccomp.rs:862-867`) and reopens the located descriptor through
`/proc/self/fd` (`open_located`, `:911-927`), and reopening an `O_PATH` directory descriptor
read-only gives a descriptor that reads the same entries the caller's own would. Two details make
it faithful: passing `O_DIRECTORY` to the reopen, so a located non-directory answers `ENOTDIR` as
the kernel would, and passing that errno through instead of today's `EACCES`.
- **Harm today:** yes, measured: `ls`, `find` and `python3` fail under trap mode (this point's
  table), which the README recommends for scripted runs. **Bias:** optimistic, in the documentation.
  **Falsified by:** a directory descriptor handed over that lists different entries than the
  caller's own, which the test below compares.

**2. Verification.** Safe: `I-28` holds, because the descriptor handed over is the one the supervisor
located and decided on, and the caller never re-resolves the path. A policy rule matches the
directory's canonical path like a file's. Clear: `O_DIRECTORY` joins point 49's allowlist, and a
write-mode or temporary-file directory open stays refused by name.

**3. Implementation**, after point 49, which turns `reproducible` into an allowlist:
- `O_DIRECTORY` is in point 49's `REPRODUCED` set; `O_TMPFILE`, which carries the `O_DIRECTORY` bit,
  is tested as a whole mask first and stays refused by name;
- `open_located(located, flags)` passes `flags & O_DIRECTORY` to the reopen, and returns the
  kernel's errno;
- in `serve_notifications_with`, a reopen that fails with `ENOTDIR` answers `ENOTDIR` and records
  *"not a directory"*; other reopen failures keep `EACCES` and *"the supervisor could not open it"*.

**4. Tests.**
- Changed: `a_flag_outside_the_subset_is_denied_by_name`: `O_RDONLY | O_DIRECTORY` is reproducible;
  `O_WRONLY | O_DIRECTORY` is refused as `O_WRONLY`; `O_TMPFILE` as `O_TMPFILE`.
- New, supervised child: `a_read_only_directory_open_is_reproduced`. The child opens `/etc` with
  `O_RDONLY | O_DIRECTORY | O_CLOEXEC`, reads it with `getdents64`, and the entry names equal those
  of the same directory read by the parent unsupervised.
- New: `o_directory_on_a_file_answers_enotdir`: `/etc/hostname` with `O_DIRECTORY` returns `-1`,
  `errno == ENOTDIR`.
- **Acceptance:** `cargo test -p aisme-linux seccomp` passes; on the host, under
  `aisme run --scope / --trap-openat`, `ls /etc` and `python3 -I -c pass` exit 0, where today they
  exit 2 and 1 (M8).
- **Measured at implementation, 2026-12-23:** `cargo test -p aisme-linux seccomp`: 16 passed, among
  them `a_read_only_directory_open_is_reproduced` (three entries listed through the handed
  descriptor) and `o_directory_on_a_file_answers_enotdir`; clippy clean. On the host, under
  `aisme run --scope / --trap-openat`: `ls /etc` exit 0 (7 delivered, 0 denied); `python3 -I -c pass`
  exit 0 (18 delivered, 10 denied, every denial *"there is no such file"*); `find /etc/ssl -maxdepth
  1` exit 0; `trap_probe dir` `res=3`.

**5. Documentation.** Point 46 carries the README. `docs/ai/memory/trap-mode-refuses-directories.md`
is rewritten to the present: trap mode reproduces read-only directory opens, and the harness lesson
stays, renamed in its description to what remains true (a control arm is checked first).
- **Audited 2026-12-30.** Refusing `O_DIRECTORY` again turns three tests red, and dropping its `ENOTDIR`
  two.
- **As built:** `refused_by_type(kind, flags)` answers `ENOTDIR` from the located file's type, before
  any policy is asked, and the reopen no longer carries `O_DIRECTORY`. The kernel checks the
  directory before the link, so `O_DIRECTORY | O_NOFOLLOW` on a symbolic link answers `ENOTDIR`
  (`-20`), as it does outside a session, and so does `O_DIRECTORY` on a FIFO.
- **Found by this audit:** listing `/proc/self/fd` through a reproduced directory gave the caller the
  supervisor's descriptors. That is point 53.

## Point 46 — The README states trap mode's protection without its limits

**Estado:** AUDITADO

- **Emerged 2026-12-23 from points 31, 32 and 45.** The README's status table marks *"Kernel
  enforcement, file opens (seccomp user-notification …)"* as **works** (`README.md:42`). Its *What it
  stops today* table says *"use `open` or `openat2` instead of `openat` — trapped too … all three
  path-opening syscalls are filtered"* (`README.md:83`). Its trap-mode paragraph names the refusal of
  writes and no other limit (`README.md:172-176`).

**1. Challenge.** Each claim is narrower than it reads. `creat`, `open_by_handle_at` (point 47),
`io_uring` (point 31) and a foreign ABI (point 32) all opened a path untrapped, and directories are
refused (point 45). `I-16`: the product never implies protection it does not have. The fix is the
code (points 31, 32, 45, 47–49), and the README describes what the code then does, including what
it still does not do.
- **Harm today:** yes, a reader trusts a row the measurements contradict. **Bias:** optimistic.
  **Falsified by:** a README sentence about trap mode that a test in this plan contradicts.

**2. Verification.** Clear and compliant: present tense, the shipped behaviour, every limit named
beside the capability it limits.

**3. Implementation**, in the same commit as the code, so the README never describes a state that
does not exist:
- Status row (`README.md:42`): *"Kernel enforcement, file opens (seccomp user-notification on
  `open`, `openat`, `openat2`, `creat` and `open_by_handle_at`; `io_uring` and syscalls of a foreign
  ABI refused in the filter; the decision is taken on what the descriptor *names*, never on the path a
  caller typed)"*, still **works**.
- *What it stops today* (`README.md:83`): the row becomes *"use another syscall to open a path
  (`open`, `openat2`, `creat`, `open_by_handle_at`, `io_uring`, a 32-bit or x32 syscall) | trapped,
  or refused in the kernel | the filter traps every path-opening syscall and refuses `io_uring` and
  foreign ABIs"*.
- Trap-mode paragraph (`README.md:172-176`), one sentence added: *"It reproduces read-only opens of
  files and directories, refuses writes, FIFOs and `io_uring`, and runs native 64-bit programs only:
  a 32-bit program gets `ENOSYS` from its first syscall."*
- *Known gaps*: one row, *"`io_uring` opens are not seen by the sensor"* (`docs/23` point 1, M1),
  with *"trap mode refuses `io_uring`; scope-only sessions and the sensor's record do not cover it"*.
  **Corrected at implementation:** the README has no *Known gaps* table; its list of what is not
  covered is the *"Not yet, and said plainly"* paragraph after *What it stops today*
  (`README.md:88`), and the sentence goes there.

**4. Tests.** No code. **Acceptance:** `cargo xtask verify-docs` passes, and each README sentence
above names a behaviour a test of points 31, 32, 45, 47, 48 or 49 asserts.
- **Measured at implementation, 2026-12-23:** `cargo xtask verify-docs` `PASS`. Each sentence maps
  to a test: the status row and the *"another syscall"* row to
  `the_filter_program_decides_by_arch_and_number`, `creat_and_open_by_handle_at_are_trapped_and_refused_by_name`,
  `io_uring_setup_is_refused_in_the_kernel_and_wakes_no_one` and `a_syscall_of_a_foreign_abi_gets_enosys`;
  the trap-mode sentence to `a_read_only_directory_open_is_reproduced`,
  `o_nofollow_on_a_symbolic_link_answers_eloop`, `the_handed_descriptor_is_close_on_exec_only_when_asked`
  and `a_fifo_is_refused_by_name_and_does_not_hold_the_supervisor`; the `io_uring` sensor sentence to
  M1.

**5. Documentation.** This point is the documentation.
- **Audited 2026-12-30.** The status row, the other-syscall row and the trap-mode paragraph were read against
  the filter and the supervisor; the FIFO clause names `O_NONBLOCK` (point 48), and the test count is
  the suite's.

## Point 47 — `creat` and `open_by_handle_at` open a path without being trapped

**Estado:** AUDITADO

- **Emerged 2026-12-23 reading the filter for points 31 and 32.** The filter traps three numbers
  (`seccomp.rs:252-303`). x86-64 has two more syscalls that open a path: `creat` (85), and
  `open_by_handle_at` (304, which needs `CAP_DAC_READ_SEARCH`).
- **Measured on the host:** `trap_probe creat <dir>/esc-creat` under `--trap-openat --escalate
  <dir>/esc-`: `probe: creat res=3 · ended: 0 delivered, 0 denied, 0 asked`, and the file exists. A
  write inside the scope was made untrapped, although trap mode refuses every write.

**1. Challenge.** Both are opens, and the supervisor already has the answer: `creat(path, mode)` is
`open(path, O_CREAT | O_WRONLY | O_TRUNC, mode)`, which the subset refuses by name. Trapping them is
two numbers in point 31's `TRAPPED` list and one decode line.
- **Harm today:** yes, measured. **Bias:** optimistic. **Falsified by:** the probe printing `1 asked`
  or a refusal with today's filter.

**2. Verification.** Safe and conservative: both are refused, `creat` by its flags and
`open_by_handle_at` as a shape the supervisor does not reproduce. Scope-only sessions are unchanged.

**3. Implementation.**
- `TRAPPED` gains `libc::SYS_creat` and `libc::SYS_open_by_handle_at` (x86-64; `creat` does not
  exist on aarch64, so it sits under `cfg(target_arch = "x86_64")` with `open`).
- `Notification::open_request` decodes `SYS_creat` as `OpenRequest { dirfd: AT_FDCWD, path_addr:
  args[0], flags: O_CREAT | O_WRONLY | O_TRUNC }`.
- The refusal for a shape the supervisor cannot reproduce names the syscall:
  `Notification::shape_name()` returns `"openat2"`, `"open_by_handle_at"` or `"a syscall this
  filter does not name"`, and the record reads *"a shape this supervisor cannot reproduce
  ({name})"*, replacing the fixed *"(openat2)"* (`seccomp.rs:1102`), which would misname the new one.

**4. Tests.**
- New, supervised child: `creat_and_open_by_handle_at_are_trapped_and_refused_by_name`. `creat` of a
  temporary path returns `-1` with `errno == EACCES`, the record says `O_CREAT`, and the file does
  not exist; `open_by_handle_at` returns `-1` and the record names it.
- **Acceptance:** `cargo test -p aisme-linux seccomp` passes; `trap_probe creat` under trap mode on
  the host prints `res=-1`, the file is absent, and the session `0 delivered, 1 denied` (M8).
- **Measured at implementation, 2026-12-23:** `creat_and_open_by_handle_at_are_trapped_and_refused_by_name`
  passes (both `EACCES`, the file absent, the records `O_CREAT` and *"a shape this supervisor cannot
  reproduce (open_by_handle_at)"*). On the host: `creat: probe: creat res=-13 · ended: 0 delivered, 1
  denied, 0 asked · file absent`. The acceptance's `res=-1` meant "refused"; the probe prints the
  errno, `EACCES`.

**5. Documentation.** Point 46's README rows name both syscalls.
- **Audited 2026-12-30.** Dropping either syscall from `TRAPPED`, or naming every refused shape `openat2`,
  turns a test red. `asm/unistd_64.h` was read for every other call that takes a path and gives a
  descriptor: `open_tree` gives an `O_PATH` one, measured under trap mode to read nothing (`EBADF`),
  and reopening it enters the trap. `uselib` is register item 16.

## Point 48 — A FIFO in the session holds the supervisor, and every open of the session with it

**Estado:** AUDITADO

- **Emerged 2026-12-23 reading `open_located`** (`seccomp.rs:911-927`): it reopens the located file
  with `O_RDONLY`, and a FIFO opened for reading blocks until a writer appears.
- **Measured on the host:** a FIFO in the scope, outside the escalate prefix, opened by `trap_probe
  fifo` under trap mode: `exit 124 after 15s`, no result line and no `ended:` line. The supervisor
  answers one notification at a time (`serve_notifications_with`, `:1081`), so while it waits, every
  open of the session waits. Without AISME, only the opening thread would block. `I-10`: every wait
  is bounded.

**1. Challenge.** Reproducing a FIFO open faithfully would need the supervisor to block on the
caller's behalf, which is the defect. Opening it `O_NONBLOCK` and clearing the flag hands over a
descriptor whose reads return end-of-file at once when no writer is present, which is not what the
caller asked for. So a FIFO is refused by name, as every shape outside the subset is.
- **Harm today:** yes, a session can hang itself, and a hung supervisor reads as a hung agent.
  **Bias:** towards a failure that looks like AISME's. **Falsified by:** the same run returning
  within the timeout with today's code.

**2. Verification.** Safe: the check runs on the `O_PATH` descriptor, which never blocks. Clear: the
refusal is named. `I-15`: a scripted run that reads a FIFO fails under trap mode, which point 46's
README sentence names.

**3. Implementation.** In `serve_notifications_with`, after `locate_errno` and before the decision:
`fstat` the located descriptor (valid on `O_PATH` since Linux 3.6); `S_ISFIFO` → `respond_deny(…,
EACCES)` and record *"a FIFO is not reproduced: opening one would hold the supervisor until a
writer appears"*.

**4. Tests.**
- New, supervised child: `a_fifo_is_refused_by_name_and_does_not_hold_the_supervisor`. A FIFO made
  in a temporary directory; the child opens it read-only and gets `-1`, `errno == EACCES`, within its
  `alarm(20)`; it then opens `/etc/hostname` and is delivered, which shows the supervisor still
  serving; the record names the FIFO.
- **Acceptance:** `cargo test -p aisme-linux seccomp` passes; `trap_probe fifo` on the host returns
  within 2 s with `res=-1` (M8).
- **Measured at implementation, 2026-12-23:** `cargo test -p aisme-linux seccomp`: 17 passed, among
  them `a_fifo_is_refused_by_name_and_does_not_hold_the_supervisor`; clippy clean. On the host:
  `fifo: exit 0 in 0s · probe: fifo res=-13 · ended: 0 delivered, 1 denied, 0 asked`. The refusal is
  `EACCES` (`-13`), which the acceptance's `res=-1` meant as "refused"; the probe prints the errno.
- **As built:** the type checks live in `fn refused_by_type(kind, nofollow)`, beside point 49's
  `ELOOP`, because the supervisor loop went past clippy's 100-line limit with both inline.

**5. Documentation.** Point 46's trap-mode sentence names FIFOs.
- **Audited 2026-12-30.** Reproducing the FIFO turns two tests red; the supervised one is released by a
  writer after five seconds, so a regression fails instead of hanging the suite.
- **As built:** only an open that would block is refused. With `O_NONBLOCK` the kernel answers at once,
  and so does the supervisor, with the descriptor the caller asked for.

## Point 49 — The supervisor ignores flags that change what an open means, `O_NOFOLLOW` among them

**Estado:** AUDITADO

- **Emerged 2026-12-23 reading `reproducible`** (`seccomp.rs:738-765`): it refuses six named flags
  and passes every other bit, while the supervisor locates with `O_PATH | O_CLOEXEC` and reopens
  with `O_RDONLY | O_CLOEXEC`, whatever the caller asked (`:866`, `:918`). The descriptor it hands
  over is always close-on-exec (`newfd_flags = O_CLOEXEC`, `:1014`).
- **Measured on the host:** a symbolic link `link → real` in the scope. Outside a session,
  `open(link, O_RDONLY | O_NOFOLLOW)` returns `-ELOOP` (`res=-40`). Under trap mode it returns a
  descriptor of `real` (`res=3 · 1 delivered`). A program that refuses symbolic links to defend
  itself loses that defence under AISME. `I-03`: AISME never makes a monitored application less
  secure than it was.

**1. Challenge.** The subset's own rule is that a descriptor that does not mean what the caller
asked for is worse than a refusal (`seccomp.rs:729-733`). A denylist of six flags cannot keep that
rule as the kernel adds flags. An allowlist can: the flags the supervisor reproduces exactly pass,
and every other bit is refused by name.
- **Reproduced exactly:** `O_RDONLY`; `O_CLOEXEC`, by setting `newfd_flags` only when asked;
  `O_NONBLOCK`, `O_NOCTTY` and `O_NOATIME`, passed to the reopen; `O_LARGEFILE`, a no-op on 64-bit; `O_DIRECTORY`
  (point 45); `O_NOFOLLOW`, by locating with it and answering `ELOOP` when the located descriptor is
  a symbolic link, which is what the kernel answers.
- **Refused by name:** `O_CREAT`, `O_TRUNC`, `O_APPEND`, `O_EXCL`, `O_PATH`, `O_TMPFILE`, `O_DIRECT`,
  `O_SYNC`, `O_DSYNC`, `O_ASYNC`, write modes, and any other bit as *"an unrecognised flag bit"*.
- **Corrected at implementation, 2026-12-23: `O_NOATIME` is reproduced, not refused.** Refusing it
  risks a false positive (`I-15`) for tools that read with it, and it can be reproduced exactly: the
  reopen runs as the caller's own user, so the kernel's owner check gives the same answer, and its
  `EPERM` is passed back as the caller's. `O_LARGEFILE` is accepted in the kernel's spelling,
  `0o100000`, as well as glibc's `0` (`libc-0.2.189`, `gnu/b64/mod.rs:194`).
- **Harm today:** yes, measured for `O_NOFOLLOW`. **Bias:** optimistic, towards a security the
  caller believes it has. **Falsified by:** the same run returning `-ELOOP` with today's code.

**2. Verification.** Safe: everything not reproduced is refused, which is the subset's safe
direction. Clear: each refusal names its flag. `O_CLOEXEC` is the one change that grants more than
today's behaviour, by handing an inheritable descriptor when the caller asked for one, which is what
the kernel does.

**3. Implementation.**
- `reproducible(dirfd, flags)`: masks tested first (`O_TMPFILE`, then `O_SYNC` before `O_DSYNC`),
  then the named flags, then the access mode must be `O_RDONLY`, then
  `flags & !(REPRODUCED | O_ACCMODE) != 0` refuses as *"an unrecognised flag bit"*. `REPRODUCED =
  O_CLOEXEC | O_NONBLOCK | O_NOCTTY | O_NOATIME | O_NOFOLLOW | O_LARGEFILE | KERNEL_O_LARGEFILE`, and
  point 45 adds `O_DIRECTORY`.
- `locate_errno(pid, path, nofollow)`: adds `O_NOFOLLOW` to the `O_PATH` locate when asked. In
  `serve_notifications_with`, after locating, an `fstat` showing `S_ISLNK` with `O_NOFOLLOW` asked
  answers `ELOOP` and records *"the final component is a symbolic link and O_NOFOLLOW was asked"*.
  This shares point 48's `fstat`.
- `open_located(located, flags)` passes `flags & (O_NONBLOCK | O_NOCTTY | O_NOATIME)` (point 45 adds
  `O_DIRECTORY`) and returns the reopen's errno; an `EPERM` with `O_NOATIME` asked is answered
  `EPERM`, and other reopen failures keep `EACCES`.
- `respond_with_fd(listener, id, fd, cloexec)` sets `newfd_flags` to `O_CLOEXEC` only when
  `cloexec`, which is `flags & O_CLOEXEC != 0`.
- The `reproducible` doc comment (*"Limit one of `Q-13`"*) is rewritten to describe the allowlist, and
  the commit says so.

**4. Tests.**
- Changed: `a_flag_outside_the_subset_is_denied_by_name` gains `O_DIRECT`, `O_SYNC`, `O_DSYNC`,
  `O_EXCL`, `O_ASYNC`, `O_TMPFILE` and one unassigned bit, each refused by name, and accepts
  `O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_NOATIME` with the kernel's `O_LARGEFILE`. Point 45 removes
  `O_DIRECTORY` from the refused list.
- New, supervised child: `o_nofollow_on_a_symbolic_link_answers_eloop`: a link in a temporary
  directory, opened with `O_NOFOLLOW`, returns `-1` and `errno == ELOOP`; the target opened with
  `O_NOFOLLOW` is delivered.
- New: `the_handed_descriptor_is_close_on_exec_only_when_asked`: two opens, with and without
  `O_CLOEXEC`; `fcntl(fd, F_GETFD) & FD_CLOEXEC` matches each.
- **Acceptance:** `cargo test -p aisme-linux seccomp` passes; `trap_probe nofollow` on the host under
  trap mode prints `res=-40`, as it does outside a session (M8).
- **Measured at implementation, 2026-12-23:** `cargo test -p aisme-linux seccomp`: 14 passed, among
  them `o_nofollow_on_a_symbolic_link_answers_eloop` and
  `the_handed_descriptor_is_close_on_exec_only_when_asked`; clippy clean. On the host:
  `nofollow: probe: nofollow res=-40 · ended: 0 delivered, 1 denied, 0 asked`.

**5. Documentation.** The `reproducible` doc comment, and point 46's README sentence, which says trap
mode reproduces read-only opens as the caller asked for them.
- **Audited 2026-12-30.** Three reversals, each red: an unknown bit let through, `O_NOFOLLOW` ignored, and
  close-on-exec always set.

## Point 50 — An `xtask` test still expects the reference fixture's provenance to be empty

**Estado:** AUDITADO

- **Emerged 2026-12-23 from `challenge-implementar`'s baseline** (`cargo test --workspace`: 440 passed,
  1 failed, before any change). `seal::tests::a_manifest_claiming_entries_with_empty_provenance_is_unfilled`
  copies the real fixture's `manifest.toml` (`xtask/src/seal.rs:332-336`) and asserts its provenance
  fields are unfilled (`:457`). Since the fixture was sealed (`c8af5c1`), they are filled, so the test
  fails.
- **Why nothing caught it:** the commit gate's toolchain steps are `cargo fmt`, `cargo clippy`,
  `cargo deny` and the secret scan, as every gate run in this session printed. No step runs the test
  suite.
- **Harm today:** a red test on `main` that every baseline must carry. **Bias:** towards a suite
  nobody trusts. **Falsified by:** the test passing on today's tree.
- **Resolved in the same run, because it blocked the commit:** a red test is a FAIL, and a FAIL is
  fixed before committing, never carried. The test empties the four provenance fields in its scratch
  copy (`set` for `agent`, `model`, `repository_commit`, `wallclock_seconds`) instead of reading
  them from the sealed fixture, and its comment says why. **Measured:** `cargo test -p xtask seal`:
  7 passed; `cargo test --workspace`: 450 passed, 0 failed. The gate's half is point 51.
- **Audited 2026-12-30.** The test calls `assets::read` on a manifest it writes, and asserts the four names
  that `assets.rs` reports.

## Point 51 — The commit gate runs no tests

**Estado:** PENDIENTE

- **Emerged 2026-12-23 with point 50.** `gate --level commit` runs the Annex H members and four
  toolchain steps, `cargo fmt`, `cargo clippy`, `cargo deny` and the secret scan, as every gate run
  in this session printed. A test that turns red reaches `main` without a word.
- **Harm today:** point 50 sat red for a day. **Bias:** towards a suite nobody trusts.
  **Falsified by:** a gate level below `pr` that runs `cargo test --workspace`.
- **To amplify:** whether the commit level runs `cargo test --workspace` within its 10-minute budget
  (`CLAUDE.md`, *Build and verify*), measured on this machine, or whether the `pr` level carries it
  and the session protocol says when to run it.

## Point 52 — Before Linux 6.11, a trap-mode session never ends

**Estado:** AUDITADO

- **Emerged 2026-12-23 from M6 in a guest** (kernel 6.8): each program printed its result, and each
  `aisme run` was killed by its timeout. On the host (7.3) the same sessions end.

**1. Challenge.** Two waits, each for the other, read at the kernel's sources for 6.8, 6.10 and 6.11:
- `SECCOMP_IOCTL_NOTIF_RECV` returns when the filter loses its last user only from 6.11
  (`recv_wait_event`, `kernel/seccomp.c`). Before, it sleeps for ever. `poll` answers `POLLHUP` on all
  three.
- Until 6.10 a process leaves the filter when it is **reaped** (`release_task`, `kernel/exit.c:281` in
  6.8), and `aisme run` reaped its command after the loop.

The loop also read every failed receive as the end. A process killed while its open is held gives
`ENOENT`, and the rest of the session then got `ENOSYS` from every open.
- **Harm today:** yes: trap mode is unusable on Ubuntu 24.04, 22.04 and Debian 12, and a killed
  process ends the supervision of its siblings on every kernel. **Bias:** conservative: opens are
  refused, never allowed. **Falsified by:** M6 ending in a guest with the binaries of `280ba9a`.

**2. Verification.** Safe: `poll` decides only when to receive. `I-10`: a wait that could not end can.

**3. Implementation.** `next_held` (`crates/aisme-linux/src/seccomp.rs`) polls, receives, goes on after
`ENOENT` and `EINTR`, and returns `None` on `POLLHUP`; any other errno is an error. `aisme run` waits
for its command on a thread of its own (`crates/aisme-cli/src/run.rs`), started after the only fork.
The tests' `supervised` helper reaps the same way, so the suite ends on those kernels too.

**4. Tests.**
- `a_target_that_dies_while_held_does_not_end_the_session`: red with a bare receive.
- No unit test on a 6.11 or later kernel can show the other half, because the receive returns there.
  M6 in a guest is that test, and says `DID NOT END` when it fails.
- **Measured on the host:** `sh -c 'exit 7'` and `kill -9 $$` leave 7 and 137.
- **Acceptance** is M6 in the 6.8 guest printing its three verdicts, with `exit 0` for each session.
  **Measured 2026-12-30**, with the binaries of `811776f`: the three sessions printed `ended:` and
  `exit 0`, where those of `280ba9a` ran into their timeout.

**5. Documentation.** M6's script and README name `DID NOT END`. CHANGELOG, *Fixed*.

## Point 53 — `/proc/self` names the supervisor, not the program that opens it

**Estado:** AUDITADO

- **Emerged 2026-12-30 from the audit of point 45.** Measured on the host with the binaries of
  `280ba9a`: a supervised program that read `/proc/self/status` got the supervisor's (`Name: aisme`),
  and one that listed `/proc/self/fd` got the supervisor's descriptors.

**1. Challenge.** `/proc/self` is a link that names whoever resolves it, and the supervisor resolves
it. Rewriting the path's text would miss `/dev/fd`, `/proc/mounts` and `/etc/mtab`, which reach the
same place. The located file says where it landed, so the test is on what it names.
- **Harm today:** yes. Python lists `/proc/self/fd` to choose what to close before an `exec`, so a
  wrong list leaks descriptors into the child; point 45 opened that listing. **Bias:** optimistic.
  **Falsified by:** M8's `self` route answering `1` with those binaries. It answers `0`.

**2. Verification.** `I-28` holds: the target's own entry is located, decided on and reopened like any
other. The thread group comes from `/proc/<tid>/status` while the caller is held, and every answer
checks that the notification is still valid. A path that spells the supervisor's pid out is about
the supervisor and is answered so.

**3. Implementation.** `locate_for_target` and `thread_group`, in `crates/aisme-linux/src/seccomp.rs`,
in front of `locate_errno`.

**4. Tests.** `proc_self_is_the_target_and_not_the_supervisor`: `/proc/self/status`,
`/proc/thread-self/status`, `/proc/self/fd` and `/dev/fd`; red without the function. **Acceptance:**
`m8_trap_host.sh` prints `M8: PASS`, and `FAIL` on `self` for the binaries of `280ba9a`. Both measured
2026-12-30.

**5. Documentation.** CHANGELOG, *Fixed*. The README's *"as the caller asked for them"* covers it.

## Point 54 — A process that outlives its parent is refused every open in trap mode

**Estado:** PENDIENTE

- **Emerged 2026-12-30** from checking point 52: `sh -c 'sleep 2 & exit 7'` under trap mode refuses
  `sleep` 13 opens, *"the path argument could not be read"*. The binaries of `280ba9a` do the same.
- **Reading:** the orphan is adopted by a process outside the session, so `aisme run` is no longer its
  ancestor and Yama refuses the read (`ADR-09` rests on that ancestry).
- **Harm today:** a daemonized helper cannot start in trap mode. **Bias:** conservative.
  **Falsified by:** the same command delivering `sleep`'s opens.
- **To amplify:** `PR_SET_CHILD_SUBREAPER` on `aisme run`, which keeps orphans its descendants, and
  who reaps them then (point 52).

## Point 55 — A test of the WAL tail fails on a loaded machine

**Estado:** PENDIENTE

- **Emerged 2026-12-30** in a workspace run with another build in progress: `a_killed_tail_loses_nothing`
  failed with *"the killed run printed nothing at all"*. Alone it passed 20 of 20, and the next
  workspace run passed.
- **Reading:** the test kills the tail after a fixed 400 ms (`crates/aisme-forensicd/tests/tail.rs`), and
  a loaded machine may not have printed the first record by then.
- **Harm today:** none in the product; a false red in the suite. **Bias:** conservative.
  **Falsified by:** the same failure with the test waiting for the first line instead of the clock.
- **To amplify:** read the child's first line, then kill it.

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
| M6 | Three `aisme run --trap-openat --escalate /tmp/m6-` sessions on ubuntu-24.04: a native `openat`, an i386 `open` through `int 0x80`, an x32 `openat` (`m6_compat_syscalls.sh`) | native `TRAPPED`; i386 `BYPASS`, since Ubuntu keeps IA32 emulation; x32 `n/a`, since Ubuntu does not build the x32 ABI | **First guest run, 2026-12-23: no verdict.** The Python harness cannot start under `--trap-openat` (point 45). **Rebuilt with a static probe and run on the host** (kernel 7.3, IA32 emulation on, x32 off; `aisme run` is user space only): native `TRAPPED`, **i386 `BYPASS`**, x32 `n/a`. Point 32 is a live hole; the guest run confirms it on 6.8. **Second guest run, 2026-12-23, kernel 6.8, binaries of `280ba9a`:** native `-13`, i386 and x32 `-38`, all refused, and no session ended (`exit 124`, point 52). **Third guest run, 2026-12-30, same kernel, binaries of `811776f`:** native `TRAPPED (asked 1, res -13)`, i386 and x32 `REFUSED (res -38)`, `exit 0` for the three, as predicted. Points 32 and 52 are closed |
| M8 | Trap-mode correctness on the host, where `aisme run` needs no BPF: `tools/sensor-study-batch/trap_probe.c` under `--trap-openat --escalate`, one route per run (points 31, 45, 47, 48, 49) | written before the run: `creat` and `uring` open with 0 asked; `nofollow` follows the link; `dir` refused; `fifo` hangs | **Measured 2026-12-23, as predicted:** `creat res=3`, `uring res=4`, both `0 asked`; `nofollow res=3` where outside a session it is `-40`; `dir res=-13`; `fifo` `exit 124` after the timeout. After the fix: `creat`, `uring` and `fifo` refused, `nofollow -40`, `dir` a descriptor. **Scripted 2026-12-30** as `m8_trap_host.sh`, with a `self` route (point 53): `M8: PASS`; the binaries of `280ba9a` fail on `self` alone |
| M7 | A session's `socket(AF_VSOCK, …)` on a WSL2 guest (point 34) | succeeds, since no AISME hook names vsock | measured with `F3.EN.10`, which does not exist yet; until then point 34 is a design requirement |

**Then, by area, each through `challenge-ampliar` in this order:**
1. **Holes in what is enforced today, first:** points 31, 32, 45, 47, 48 and 49 concern
   `aisme run --trap-openat`, which exists, and M6 and M8 show each is live. Point 46 is their README,
   in the same commit. Implementation order: 49 (the allowlist), 45, 48, then 31, 32 and 47 (the
   filter), then 46. Point 35 corrects a plan row. Point 12's ADR comes next, since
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
- *"All three path-opening syscalls are filtered"* (the README's *What it stops today*, and the
  filter's own comment, *"Three syscalls open a path"*). **Incomplete:** `creat`, `open_by_handle_at`
  and `io_uring` open a path too, and a foreign ABI reaches the same calls by other numbers (points 31,
  32, 47, M8). Lesson: a list of the ways to do something is checked against the kernel's own table,
  not against the ways one remembers.
- *M6's first harness: "Python's standard library is enough to drive three opens under
  `--trap-openat`."* **False:** Python cannot start under trap mode (point 45). The guest printed
  three `CRASHED` verdicts that measured nothing, and the script showed only six lines per session,
  so the reason was out of sight. Lessons: a control that fails says the harness failed, and the
  rebuilt script says `INCONCLUSIVE` then; and output is not truncated before it has been read.
- *"The supervisor's loop ends when the last supervised process does."* **False before Linux 6.11**
  (point 52). Every test had run on a newer kernel. Lesson: the lifetime of a kernel object is
  measured on the oldest kernel that ships it, not on the developer's.
- *"The supervisor reproduces an open as the caller asked for it"* (point 49). **False for
  `/proc/self`**, which names whoever resolves it (point 53). Lesson: when one process acts for
  another, each path whose meaning depends on the reader is a case of its own.
- *This audit's first test for a process killed while held* passed with the defect in place, because
  its two opens never overlapped. Lesson: a regression test is seen red before it is believed.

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
15. That no other device or file type blocks the supervisor's reopen the way a FIFO does (point 48).
    Character devices that block on open, such as a modem line, were not tried.
16. That no kernel in the matrix offers `uselib(2)`, which maps a file named by path (point 47). It
    needs `CONFIG_USELIB`; the matrix's configurations were not read.
17. That the filter builds and behaves the same on aarch64. Its lists and `open_request` are written
    for it, and no aarch64 build was made.

---

## Audit seal (challenge-revision), 2026-12-30

- **State:** sealed and audited.
- **Scope:** points 31, 32, 45, 46, 47, 48, 49, 50, 52 and 53, implemented in `280ba9a` and `811776f`.
  Every other point of `docs/23` and `docs/24` is `PENDIENTE` and outside this seal; 51 and 54 came
  out of this work and are open.
- **Files audited:** `crates/aisme-linux/src/seccomp.rs`, `crates/aisme-cli/src/run.rs`,
  `xtask/src/seal.rs`, `README.md`, `tools/sensor-study-batch/`.
- **Symbols and their callers,** in `crates/aisme-linux/src/seccomp.rs` unless named:
  - `filter_program`, with `TRAPPED` and `REFUSED_EPERM` -> the filter's installation;
  - `next_held` -> the supervisor's loop, and `recv_errno` -> `next_held` and `recv`;
  - `open_request`, `locate_for_target` (with `thread_group`), `refused_by_type` and `open_located`
    -> the supervisor's loop, in that order;
  - `serve_notifications` -> `aisme-cli`'s `platform::serve_notifications` -> `run.rs`, which reaps
    the command on its own thread.
- **Technical verification:** `cargo test --workspace` 453 passed, 0 failed; clippy 0 warnings; `cargo
  fmt`, `verify-docs`, `verify-layering` and `secret-scan` pass; M8 on the host `PASS`; M6 in a 6.8
  guest as predicted.
- **Constraints a later change keeps:**
  - a syscall that opens a path is trapped or refused, and so is any foreign ABI;
  - a flag outside `REPRODUCED` is refused, never ignored;
  - the file's type is judged before the policy is asked, and no reopen can block the supervisor;
  - a path that means its reader is resolved for the calling process;
  - the supervisor polls before it receives, and the command is reaped while it supervises.
