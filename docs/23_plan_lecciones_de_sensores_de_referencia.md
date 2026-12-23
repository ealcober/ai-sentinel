# Plan — what six open sensors teach AISME about blind spots, identity, loss, trust and honest coverage

**Written 2026-12-23.** A study plan: each point records what a reference project does, cited to the
line, what AISME does today, cited to the line, and what to adapt. Every point is `PENDIENTE`. It
goes through `challenge-ampliar` before any implementation, and every kernel claim it rests on is in
the measurement batch or the register at the end, not in the prose.

**Sources.** Each was cloned read-only, at depth 1, into a scratch directory, and nothing from them was
built or run. Citations read `repo@commit:path:line`.

| Project | Commit | Licence | What AISME may take |
|---|---|---|---|
| `VirusTotal/yara-x` | `4d30e6e` | BSD-3-Clause | a dependency, and code with attribution |
| `kunai-project/kunai` | `b634027` | GPL-3.0 | **ideas only**: GPL-3.0 code cannot enter `crates/aisme-ebpf` (GPL-2.0-only) or the Apache-2.0 engine (`LICENSE.md`) |
| `Karib0u/rustinel` | `4071bc0` | Apache-2.0 | code, with a `NOTICE` entry |
| `0xflux/Sanctum` | `7fcde5f` | no licence file, so all rights reserved | **ideas only**; the author has stopped work on it (`Sanctum@7fcde5f:readme.md:5`) |
| `cilium/tetragon` | `c59c467` | Apache-2.0; its BPF code is `GPL-2.0-only OR BSD-2-Clause` | code, with a `NOTICE` entry |
| `Cisco-Talos/clamav` | `206f853` | GPL-2.0 | **ideas only** for the Apache-2.0 engine |

**Relation to other plans.** Nothing here enters F2: its out-of-scope list is binding. The points
map to F3, F5, F7 and F8 tasks. Points 28–30 reformulate `docs/22` points 40, 43 and 36, and they
change no decision that `docs/22` leaves to the owner.

---

## 0. The question, reformulated

**The question as asked:** which open-source Rust engines rival commercial EDR suites, and how do
their patterns give *unbreakable traceability* and *inviolable detections*.

**Why it is reformulated.** Three words in it cannot be promised, by this project's own rules:
- *Unbreakable* and *inviolable*: a record on a machine whose root is compromised is
  **tamper-evident, not immutable**. Real non-repudiation needs external anchoring (`H-17`, `I-18`,
  `F5.FO.03` row (`:1873`)). The documentation and the UI use the correct term.
- *Antivirus*: AISME observes and bounds AI-agent sessions. It does not scan a whole host for malware,
  and every observed process stays unmodified (`I-01`). A false positive weighs as much as a miss
  (`I-15`).
- *Rival a commercial suite*: the comparison that matters is whether a session can act without
  being seen, be joined to the wrong intent, lose events silently, or have its policy swapped. Global
  threat intelligence does not bear on any of these.

**The question, reformulated as five that can be measured:**

| # | Question | Points |
|---|---|---|
| Q1 | **Blind spots:** which actions of a session can happen without producing an event? | 1–4 |
| Q2 | **Identity and order:** can an event be joined to the wrong process or the wrong moment? | 5–7 |
| Q3 | **Loss:** when events are lost, is the gap recorded where it happened, and can a flood of one kind hide another? | 8–11 |
| Q4 | **Enforcement and trust:** can a decision be missed silently, and can anything AISME loads (offsets, policy, rules, compiled artifacts) be swapped to blind or steer it? | 12–22 |
| Q5 | **Honesty of every surface:** do the CLI, the GUI and the fixture's manifest show what AISME cannot see? | 23–27 |

**What AISME already has, so that no point re-adopts it.** The pasted study's five patterns, against
the plan:

| Pattern in the study | Where AISME has it |
|---|---|
| Synchronous interception at blocking points | BPF-LSM T0 reading maps only, `seccomp_unotify` for T1, the cgroup freezer for T2 (`H-01`, `I-09`); Landlock and cgroup `connect` hooks deny in kernel at L2 (§2.2.1) |
| Verdict state in kernel | the path trie and atomic double-map publication (`F3.PT.02` row (`:1771`)) |
| Capture at the hook, no TOCTOU | the kernel-resolved `struct file` as path source (`F3.OB.04` row (`:1736`)); descriptors delivered with `ADDFD`, never a path to re-resolve (`I-28`) |
| Back-pressure | per-CPU aggregation of high-frequency events (`F3.RB.04` row (`:1752`)); drop accounting (`F3.RB.03` row (`:1751`)); gaps recorded as gaps (`I-17`) |
| Privilege separation | `agentd` and `forensicd` split (`H-03`); `aisme-loaderd`; the engine never draws UI (`F8.UA.01`) |

**Rejected or deferred from the study, with what rejects it:**

| Proposal in the study | Verdict | Because |
|---|---|---|
| A Windows kernel driver in Rust (`windows-drivers-rs`), as Sanctum does | rejected | `H-14`: kernel-mode Rust on Windows is not viable for the MVP; `H-15`: the Windows driver is `[POST]` and WSL2 is the Windows strategy |
| ELAM + PPL protection of the agent | deferred `[POST]` | `H-15`; Sanctum itself lists its ELAM/PPL crates under *Deprecated modules* (`Sanctum@7fcde5f:readme.md:61`) |
| A DLL injected into every process, `ntdll` hooking | forbidden | `I-01`, `H-06`: AISME never modifies an observed process (`Sanctum@7fcde5f:readme.md:56`) |
| Patching the kernel's syscall dispatch table (Sanctum's *Alt Syscalls*) | forbidden | `I-01`/`I-03`; its own README records that HVCI blocks it (`Sanctum@7fcde5f:readme.md:39`) |
| `fanotify` permission events for open/exec | rejected for enforcement | they block the opener on a user-space reply and mark whole mounts, so non-session processes pay (`I-14`). ClamAV refuses to start without excluding its own UID, because the self-loop is real (`clamav@206f853:clamonacc/clamonacc.c:420`), and it allows by default on error (`clamav@206f853:clamonacc/scan/thread.c:163`) |
| macOS Endpoint Security `AUTH` events | deferred | macOS is `[POST]` (plan §4.12 platform table) and reviving it needs an ADR (risk `R-13`) |
| Throttling or suspending the emitting thread instead of dropping events | rejected as stated | point 11 |

---

## Point 1 — `io_uring` can open files without passing the syscall tracepoints the sensor uses

**Estado:** PENDIENTE

- **Source:** kunai probes `io_uring` submission, not the syscall: `kprobe` on `io_issue_sqe`
  (`kunai@b634027:kunai-ebpf/src/probes/io_uring.rs:18`), recording only the opcode (`:61`). Its doc
  comments pin the probed function's prototype per kernel version (`:9-16`).
- **AISME today:** file observation is `sys_enter_openat`/`sys_exit_openat` and the `openat2` pair
  (`F3.OB.03` row (`:1735`)). `io_uring` appears nowhere in the plan.
- **Proposal:** measure first (batch M1). If an `IORING_OP_OPENAT` inside a session produces no
  sensor event, the gap is closed by point 2. Until then it is a declared coverage gap, shown as such
  (`I-16`, `I-17`).
- **Compliance:** observation only (`I-01`); a kprobe needs no reboot (`H-16`).
- **Harm today:** a possible blind spot: an agent's file access through `io_uring` would be unseen,
  and at L2 nothing would deny it from the trace. **Bias:** optimistic, since coverage appears complete.
  **Falsified by:** M1 showing the `openat` tracepoint fires for `IORING_OP_OPENAT`.
- **To amplify:** whether an `io_uring` ring opened by a session is itself a signal, `F3.OB.10`
  style (`F3.OB.10` row (`:1742`)).

## Point 2 — Observe at the LSM functions, which every path to an open passes, at L2 as at L3

**Estado:** PENDIENTE

- **Source:** kunai attaches its file and exec observation to the kernel's LSM functions with
  kprobes: `security_file_open` (`kunai@b634027:kunai-ebpf/src/probes/fs.rs:637`) and
  `security_bprm_check` (`kunai@b634027:kunai-ebpf/src/probes/execve.rs:32`). tetragon documents why:
  hooking a syscall with a user pointer races, while a later `security_` function works on
  kernel-resident state (`tetragon@c59c467:docs/content/en/docs/concepts/tracing-policy/hooks.md:14`).
- **AISME today:** `security_file_open` is planned as an **LSM program** in observe mode
  (`F3.OB.04` row (`:1736`)), which needs `bpf` in the active LSM list, so L3 only.
- **Proposal:** at L2, observe the same functions with `fentry` (BTF) or `kprobe`, which need no
  boot parameter. This gives L2 the TOCTOU-safe path source and covers every route to an open:
  `openat`, `openat2`, `io_uring`, `open_by_handle_at`.
- **Compliance:** observation only; the T0 CPU budget (`budgets.toml`) applies, and the in-kernel
  session filter is still the first action (§F3.1, *In-kernel filtering*).
- **Harm today:** none. It is an L2 coverage improvement. **Bias:** n/a. **Falsified by:** a
  `fentry`/`kprobe` on `security_file_open` that costs more than the T0-L2 budget under `npm ci`, or
  that is unavailable on a matrix kernel.
- **To amplify:** the cost measurement; kunai-style per-kernel prototype checks for each probed
  function, read from BTF at load (point 15); and whether the tracepoints stay as a cross-check.
  Two independent sources that disagree are an evasion signal, which is Sanctum's *ghost hunting*
  idea (`Sanctum@7fcde5f:readme.md:81`).

## Point 3 — Kernel module and BPF program loads by a session are not observed

**Estado:** PENDIENTE

- **Source:** kunai records `init_module`/`finit_module` (`kunai@b634027:kunai-ebpf/src/probes/init_module.rs`)
  and `bpf_prog_load` (`kunai@b634027:kunai-ebpf/src/probes/bpf.rs`). tetragon enumerates loaded
  programs with a BPF iterator (`tetragon@c59c467:bpf/process/bpf_prog_iter.c:7`).
- **AISME today:** `bpf` and `perf_event_open` are observed as anti-instrumentation signals
  (`F3.OB.10` row (`:1742`)). Module loading appears nowhere in the plan.
- **Proposal:** add `init_module`/`finit_module` by a session process to the observation probes, as
  a `SYSTEM_CONFIG` signal (`I-05`). Add a periodic enumeration of loaded BPF programs beside the
  link watchdog (`F3.LD.03` row (`:1755`)), so that a foreign program on AISME's attach points is
  recorded.
- **Compliance:** observation; `I-02` is untouched, because AISME hides nothing.
- **Harm today:** a blind spot for a high-impact action. **Bias:** optimistic. **Falsified by:** a
  session that loads a module producing an event through an existing probe.

## Point 4 — Credentials that change without the kernel's credential-commit path

**Estado:** PENDIENTE

- **Source:** kunai keeps a per-task baseline of credentials, compares it on every event, and emits
  `creds_tampered` when they differ outside `commit_creds`
  (`kunai@b634027:kunai/src/bin/main.rs:290`).
- **AISME today:** the header carries `uid` only (`crates/aisme-ebpf-common/src/event.rs`, `RawEvent`).
  There is no credential-change detector in Annex G.
- **Proposal:** a candidate detector for privilege escalation inside a session, behind a benign twin
  (`F5.DT.08`). It is the lowest-priority point: an agent session that escalates through a kernel
  exploit is rare, and the detector needs effective credentials on the wire.
- **Falsified by:** the benign corpus producing a single finding (`I-15`).

---

## Point 5 — Process identity: a pid is not an identity; the leader's start time makes it one

**Estado:** PENDIENTE

- **Source:** three projects arrive at the same identity independently:
  - kunai: `ProcUuid { leader_start_time_ns, random, tgid }` (`kunai@b634027:kunai-common/src/uuid.rs:14`);
  - tetragon: `exec_id = node:ktime:pid` (`tetragon@c59c467:pkg/process/process_id_linux.go:13-14`), and
    its enforcer drops a decision whose task start time differs, so a reused pid is never punished
    (`tetragon@c59c467:bpf/process/bpf_enforcer.c:17`);
  - rustinel: before acting on a process, it re-checks its start time and counts mismatches
    (`rustinel@4071bc0:src/response/mod.rs:24`).
- **AISME today:** `RawEvent` carries `pid`, `tgid` and `ppid`, and 15 reserved header bytes
  (`crates/aisme-ebpf-common/src/event.rs`, the layout comment above `RawEvent`). `AISME_PARENTS` is keyed
  by pid and carries a pid-reuse ceiling in a `ponytail:` comment (`docs/22` point 17, section 2).
- **Proposal:** a `leader_start_ns: u64` header field, taken from 8 of the 15 reserved bytes, so the
  event stays 320 bytes and `WIRE_VERSION` moves. The identity everywhere above L0 becomes
  `(tgid, leader_start_ns)`, and `AISME_PARENTS` is keyed and valued by it. The read of
  `current->group_leader->start_boottime` comes from a BTF-resolved read plan (point 15).
- **Compliance:** an L0 layout change, so an ADR. L1 traits are frozen after GATE F1, so a trait
  signature does not change. The identity type grows additively (`ADR-08`).
- **Harm today:** bounded: a reused pid inside one session reads a stale parent (`docs/22`
  point 17). **Bias:** optimistic, because a wrong join is invisible. **Falsified by:** a guest run in
  which a reused pid is joined to the earlier process under the new key.

## Point 6 — Processes that existed before the session's first event have no lineage

**Estado:** PENDIENTE

- **Source:** tetragon runs a one-shot in-kernel scan of every process at start-up, with an
  open-coded task iterator, instead of reading `/proc`, so nothing races and no pid namespace hides a
  process (`tetragon@c59c467:bpf/process/bpf_proc_scan.c:17`).
- **AISME today:** a session's parents are recorded at task creation (`ADR-12`). A process created
  before the sensor attached has no entry, and the drain fills what it can (`docs/22` point 2).
- **Proposal:** at session registration, seed `AISME_PARENTS` for the session cgroup's existing
  members. Use a task iterator where the kernel has one, and otherwise a `/proc` scan that re-checks
  each process's start time after reading it (point 5).
- **To amplify:** the kernel floor for the open-coded task iterator, which is register item 4.

## Point 7 — Events reach the hot loop out of time order, and a hold window puts them back

**Estado:** PENDIENTE

- **Source:** kunai keeps events in a `BTreeMap` keyed by `(timestamp, seq)` and releases only those
  older than a watermark, holding each for 100 ms (`kunai@b634027:kunai/src/bin/main.rs:2589`).
- **AISME today:** measured on attempt 5's WAL, 12 lines step back in time, by up to 3.25 ms, and
  the recorder sorts its output (`docs/22` point 38). The hot loop correlates in arrival order. Ordering
  across producers is `F5.CO.03` row (`:1867`).
- **Proposal:** a bounded hold in the drain, sized from measurement rather than borrowed: the
  measured 3.25 ms maximum, with a margin, is about 10 ms, not kunai's 100 ms, which serves per-CPU
  perf buffers. An event older than the watermark that arrives late is passed on and counted as
  `late`, never dropped.
- **Compliance:** `I-22`: a fixed-capacity structure, allocated at start. T1 latency gains the hold,
  so the hold is applied to correlation only and never to an enforcement decision, which is taken in
  the kernel.
- **Falsified by:** a guest burst whose `late` count is above 0 with a 10 ms hold.

---

## Point 8 — One ring for every event: a file flood can drop the exec or tool event that matters

**Estado:** PENDIENTE

- **Source:** rustinel drains four rings, one per event family (`rustinel@4071bc0:src/sensor/linux/ebpf.rs:465-477`),
  each with its own received, decoded and dropped counters (`:741`).
- **AISME today:** one ring, `AISME_EVENTS`, 4 MiB (`crates/aisme-ebpf/src/main.rs:97`), and one drop
  counter (`docs/22` point 25).
- **Proposal:** two rings and two drop counters: **process and control** (exec, exit, task creation,
  module load) and **file**. The first is small and must never drop. Per-family counters go to the
  run summary and to the WAL's gap records (point 9).
- **Harm today:** an attacker, or a build, that saturates the ring with opens can push out the
  task-creation records that attribution needs. **Bias:** optimistic for attribution, because the
  lost parents read as unexplained rather than as a gap. **Falsified by:** point 30's canary, under a
  file flood, dropping 0 process-family events with one ring.

## Point 9 — Loss and throttling are written into the record where they happen

**Estado:** PENDIENTE

- **Source:**
  - kunai turns every loss it reads into an event in the output stream, with counts and the most
    frequent event types (`kunai@b634027:kunai/src/bin/main.rs:2981`, `:3018`);
  - tetragon emits a throttle message when it starts dropping a cgroup's events
    (`tetragon@c59c467:bpf/process/bpf_rate.h:65`).
- **AISME today:** `I-17` requires gaps in the record as gaps. The drop count reaches the run summary
  and `rec.sh seal` refuses a non-zero one (`docs/22` point 25), but the WAL has no record at the
  moment of loss.
- **Proposal:** a `Gap` event in the WAL, at the drain tick where a counter moves, carrying the family
  and the count, and Merkle-chained like any other (`F5.FO.01`). The timeline renders it (point 26).
- **Falsified by:** a WAL with a non-zero drop counter and no `Gap` record between the same ticks.

## Point 10 — First-of-kind in the kernel, with a count, cuts ring pressure without losing the fact

**Estado:** PENDIENTE

- **Source:** kunai keys an LRU map by `(inode, task)` (`kunai@b634027:kunai-ebpf/src/probes/fs.rs:40-43`)
  and emits a read or a write once per file per task, not per syscall.
- **AISME today:** aggregation of high-frequency low-value events is planned (`F3.RB.04` row (`:1752`)).
- **Proposal:** for read-only opens of the same inode by the same process identity (point 5), the
  first is emitted and the rest are counted in the map, flushed as one aggregate record. A write, an
  exec, a deny and the first read of a sensitive class are always emitted.
- **Compliance:** `I-26` concerns suppression rules, and this is aggregation with the count kept.
  `I-17` holds because nothing is lost without a number.
- **Falsified by:** the reference workload's event rate not falling, or a detector in Annex G that
  needs every read.

## Point 11 — Throttling the process that floods the sensor is rejected

**Estado:** PENDIENTE

- **Source:** the pasted study recommends slowing or suspending the emitting thread instead of
  dropping events. tetragon, which it cites, does not do this: it drops the flooding cgroup's events
  and emits a throttle record (`tetragon@c59c467:bpf/process/bpf_rate.h:73`).
- **Why rejected:** a build is a legitimate flood. `npm ci` issues tens of thousands of opens per
  second (§2.2.1). Slowing it would make AISME the cause of a broken session (`I-15`, `I-10`). An
  attacker who can trigger the throttle could also slow the user's own work at will.
- **What replaces it:** points 8–10. The flood loses only file-family detail, each loss is a
  recorded gap, and enforcement does not depend on telemetry, because T0 decides in the kernel
  from maps. A lost event can never become an allow.
- **Falsified by:** a measured case in which a recorded gap hides an action that no T0 rule could
  have denied, in a class this project treats as never promptable (`I-05`).

---

## Point 12 — `fmod_ret` on `security_` functions might deny in kernel at L2 without a reboot

**Estado:** PENDIENTE

- **Source:** tetragon overrides return values with `bpf_override_return` on error-injectable
  functions, and with `fmod_ret` on `security_` functions from kernel 5.7
  (`tetragon@c59c467:docs/content/en/docs/concepts/tracing-policy/selectors.md:1270`;
  `bpf/process/bpf_enforcer.c:49`).
- **AISME today:** L3 needs BPF-LSM, which needs `lsm=...,bpf` on the kernel command line and a
  reboot (`H-16`). L2 denies with Landlock and the cgroup `connect` hook (§2.2.1).
- **Proposal:** measure (batch M2) whether an `fmod_ret` program on `security_file_open` loads and
  denies on a kernel whose active LSM list lacks `bpf`. If it does, L2 gains a kernel-resolved,
  TOCTOU-free deny without a reboot, and the tier model changes. That is an architectural decision,
  so an ADR, which `H-16` is then amended by rather than contradicted.
- **Compliance:** `I-09`: an `fmod_ret` program reads maps and returns, like the LSM programs.
  The same verifier-friendliness harness applies (`F3.EN.08` row (`:1775`)).
- **Falsified by:** M2 refused at load on the stock matrix kernels. Then `H-16` stands as written
  and this point closes.

## Point 13 — An enforcement decision that is not applied is counted, by reason

**Estado:** PENDIENTE

- **Source:** tetragon keeps a map of missed enforcement notifications keyed by reason: overwritten,
  no action, stale (`tetragon@c59c467:bpf/process/bpf_enforcer.h:34`).
- **AISME today:** `I-10` bounds every wait, and `I-17` records observation gaps. There is no
  counterpart for a decision taken and not applied, for example a `seccomp_unotify` reply after the
  target died, or a freeze whose cgroup had emptied.
- **Proposal:** an enforcement-gap counter per reason in each enforcer, surfaced in the WAL (point 9)
  and in the gap report (point 24).
- **Falsified by:** each enforcer's chaos test (`test-uiagent-chaos`, GATE F8b) showing every
  unapplied decision already in an existing record.

## Point 14 — Exec of a file the session itself wrote, decided in the kernel

**Estado:** PENDIENTE

- **Source:** kunai's `(inode, task)` LRU marks files as they are written
  (`kunai@b634027:kunai-ebpf/src/probes/fs.rs:43`).
- **AISME today:** `DT-13` (write-then-exec) is a user-space join over the causal window
  (`F5.DT.05` row (`:1887`)). It is detected after the exec has started.
- **Proposal:** at L3, a kernel map of inodes written by a session (by device and inode, point 21),
  read in `lsm/bprm_check_security` (`F3.EN.02` row (`:1763`)). An exec of a marked inode returns
  `ESCALATE` before it runs, and the user-space join stays as the L2 detector.
- **Compliance:** `I-09` holds, because the program only reads a map. `I-15`: agents routinely write
  and run their own scripts, so this needs a policy class that escalates once per inode, and a benign
  twin.
- **Falsified by:** the benign corpus escalating more than `I-15` allows.

---

## Point 15 — Offsets and kernel layouts are read from the running kernel at load

**Estado:** PENDIENTE

- **Source:**
  - rustinel: *"Tracepoint records are not a kernel ABI. Every offset consumed by the eBPF programs is
    resolved from tracefs and patched into the object before load"*
    (`rustinel@4071bc0:src/sensor/linux/tracepoint_format.rs:3-4`), using `EbpfLoader::override_global`
    (`rustinel@4071bc0:src/sensor/linux/ebpf.rs:195`);
  - rustinel also builds *bounded probe-read plans from runtime BTF* for `task_struct` fields such as
    `start_boottime` (`rustinel@4071bc0:src/sensor/linux/task_btf.rs:1`, `:273`);
  - kunai gets CO-RE relocations through a small C shim compiled with clang
    (`kunai@b634027:kunai-common/src/co_re/c/shim.c`).
- **AISME today:** the offsets are compile-time constants (`crates/aisme-ebpf/src/main.rs:151-166`). A
  program does not load until `cargo xtask vm probe` prints `MATCHES` on the guests (`docs/22`
  point 17, section 2).
- **Proposal:** the loader reads each tracepoint's `format` file at load and patches the offsets
  into read-only globals. A format that lacks a field the program needs refuses that program by name,
  and that one capability degrades (`I-19`). `vm probe` stays as the matrix test of the reader.
  `task_struct` reads use rustinel's BTF read plans, which are Apache-2.0 and adaptable, rather than
  kunai's C shim (GPL-3.0, and C in the build).
- **Falsified by:** the runtime reader producing offsets different from the verified 24/32/40/16/8/32
  on the 5.4 and 6.8 guests (batch M4).

## Point 16 — The aya version behind `F2.WS.04`'s BTF-map blocker is three minor releases old

**Estado:** PENDIENTE

- **Source:** rustinel builds with `aya 0.16.0` and `aya-obj 0.6.0` (`rustinel@4071bc0:Cargo.lock`,
  the `aya` and `aya-obj` entries). kunai pins `aya 0.14.0` with `aya-ebpf` from git.
- **AISME today:** `F2.WS.04`'s double buffer is blocked by `aya-obj 0.3.0`'s BTF resolver
  (`unexpected BTF type id 45`, STATE *Blocked*). The workspace pins `aya = "=0.14.0"`
  (`crates/aisme-linux/Cargo.toml:24`) and `aya-ebpf = "=0.2.1"` (`crates/aisme-ebpf/Cargo.toml:19`).
  Neither reference project uses BTF maps or map-of-maps: both declare legacy `#[map]` only
  (`kunai@b634027:kunai-ebpf/src/probes/fs.rs:42`; `rustinel@4071bc0:ebpf/src/process.rs:96`).
- **Proposal:** batch M3: load the standalone `.maps` object that fails today under `aya 0.16`.
  The answer either unblocks `F2.WS.04`'s publication or confirms the second-object route (STATE
  *What unblocks it*).
- **Falsified by:** M3 failing identically, in which case nothing changes.

## Point 17 — A kernel matrix that boots a kernel and an initramfs, not a VM image

**Estado:** PENDIENTE

- **Source:** kunai's kernel test copies its test binary in as `/init` of an initramfs
  (`kunai@b634027:scripts/ci/test_kernel.sh:37`), boots each mainline kernel under QEMU, loads and
  attaches every probe, and powers off (`kunai@b634027:kunai/src/tests/kernel.rs:122`).
- **AISME today:** `test-kernels` is `PENDING F3` (`F3.EN.08` row (`:1775`)), and guests are full
  snapshot VMs (`cargo xtask vm`).
- **Proposal:** `test-kernels` loads every program in an initramfs per matrix kernel. Full VMs stay
  for behaviour (scenarios, enforcement). It is local (`I-27`) and in a guest (`I-12`). The kernel
  images are downloaded once and verified by checksum.
- **Falsified by:** boot-and-load per kernel taking as long as a VM boot (batch M5).

## Point 18 — Self-protection must fail open on its own error

**Estado:** PENDIENTE

- **Source:** kunai's LSM self-protection returns allow when its own program errors: *"we don't block
  on error to prevent DOS"* (`kunai@b634027:kunai-ebpf/src/probes/lsm.rs:28`, `:66`).
- **AISME today:** `F3.EN.05` row (`:1766`) plans `lsm/bpf`, `lsm/ptrace_access_check` and
  `lsm/task_kill` for self-protection, and does not state the error path.
- **Proposal:** the row gains the rule: a self-protection program that cannot complete its lookup
  allows, counts the error (point 13), and the integrity watchdog reports `DEGRADED` (`F3.LD.03`).
  An error in AISME must never block the machine (`I-10`).
- **Falsified by:** a fault-injection test (§4.9) in which a failed map lookup in a self-protection
  hook denies.

---

## Point 19 — Inputs that another account can write are a way to blind the engine

**Estado:** PENDIENTE

- **Source:** rustinel checks every configuration and rule input before reading it: owner, links,
  and no write access for another account on the entry **or any parent directory**. On failure it
  rejects the whole input, *"so a reload keeps the previous generation"*
  (`rustinel@4071bc0:src/utils/trust.rs:1-25`).
- **AISME today:** policy publication is atomic in the kernel (`F3.PT.02` row (`:1771`)), and
  `.aisme/**` is `SELF_PROTECTION` inside a session (`F5.DT.07`). The plan does not state ownership
  and permission checks on the inputs the engine reads at load and reload.
- **Proposal:** the same rule for `budgets.toml`-adjacent runtime configuration, compiled policy,
  detector baselines and suppression rules. A failed check keeps the running generation and records
  why.
- **Falsified by:** a policy file writable by the session user being loaded without a refusal.

## Point 20 — Every loaded artifact is signed, and nothing precompiled is loaded unsigned

**Estado:** PENDIENTE

- **Source:**
  - rustinel verifies a signed checksum catalogue with an embedded minisign key before using a
    release or a rule pack (`rustinel@4071bc0:src/signature.rs:6`);
  - ClamAV verifies its signature databases before use (`clamav@206f853:libclamav_rust/src/cvd.rs:325`);
  - yara-x's serialized rules carry precompiled native code, loaded through
    `wasmtime::Module::deserialize`, which is `unsafe` (`yara-x@4d30e6e:lib/src/wasm/runtime/native.rs:51`;
    `lib/src/compiler/rules.rs:889`). Loading an untrusted rules file is loading native code. The
    WebAssembly sandbox protects only rules compiled from source.
- **AISME today:** release signing and SBOM (§5.3); signed agent baseline profiles (`F5.DT.13` row
  (`:1894`)).
- **Proposal:** one rule, stated once in §5.3: any artifact the engine loads that it did not compile
  itself carries a signature checked against an embedded key. That covers compiled policy shipped
  rather than compiled locally, detector baselines, offset databases (`H-07`) and any future rule
  bundle. A precompiled native artifact is never accepted from outside the release.

## Point 21 — A file's identity for hashing and verdicts: device, inode and `ctime`, checked against the kernel

**Estado:** PENDIENTE

- **Source:** kunai's hash cache:
  - keys on mount namespace, path, device, inode, size, `mtime` and `ctime`, *"unlike mtime, users
    cannot set ctime"* (`kunai@b634027:kunai/src/cache.rs:368-378`);
  - opens with `O_PATH` and re-opens through `/proc/self/fd`, so the bytes hashed are the checked
    inode's (`:47-70`);
  - compares the kernel's inode, `mtime` and `ctime`, captured at the event, with what user space
    sees, and reports a mismatch as an error instead of hashing another file (`:133-140`, `:454-472`).
- **AISME today:** `F3.OB.01` row (`:1733`) records a *binary hash ref* at exec, and the `File` node
  carries `inode` and `content_hash` (Annex A.1). The identity of the hashed file and the race are not
  specified.
- **Proposal:** that specification for `F3.OB.01` and point 14: the kernel captures
  `(dev, ino, ctime)` at the hook; the hash is computed on the reopened descriptor; a mismatch is
  recorded as `hash_unavailable: changed`, never as a hash.
- **Falsified by:** a test that rewrites a binary between exec and hashing and gets a hash.

---

## Point 22 — Content scanning (yara-x) only behind a detector that needs it

**Estado:** PENDIENTE

- **Source:** yara-x:
  - runs rule conditions as WebAssembly under `wasmtime` with epoch interruption
    (`yara-x@4d30e6e:lib/src/wasm/mod.rs:795`) and a scan timeout
    (`lib/src/scanner/mod.rs:240`);
  - fuzzes each format parser and the compiler (`yara-x@4d30e6e:lib/fuzz/fuzz_targets/`, 12 targets);
  - has no `unsafe` in its format modules. The engine has 259 occurrences, in SIMD, the
    WebAssembly runtime and the scan context (`grep -rn unsafe lib/src`).
- **AISME today:** Annex G's detectors are behavioural. No detector consumes file content beyond a
  hash and entropy (`File` node, Annex A.1).
- **Proposal:** no dependency until a detector needs content. The likely first one is `DT-13`, a
  session that downloads and runs a payload. Then yara-x runs in a separate unprivileged worker that
  receives read-only descriptors, never in `agentd` (`H-03`, the RSS budget), under Landlock and
  seccomp, with its rules compiled from source at start (point 20).
- **Falsified by:** an Annex G detector that cannot be written without content matching.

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

## Order and measurements

**Predicted before anything is run** (rule 5). All in guests (`I-12`), in one batch, before any
point is implemented:

| # | Measurement | Prediction | What each outcome means |
|---|---|---|---|
| M1 | In an `aisme run` session on ubuntu-24.04, one `IORING_OP_OPENAT` through liburing, the sensor's event count before and after | the `openat` tracepoint records **0** events for it | 0 → point 1 is a real gap, and point 2 is the remedy; 1 → point 1 closes |
| M2 | An `fmod_ret/security_file_open` program that returns `-EACCES` for one path, loaded on a guest whose `/sys/kernel/security/lsm` lacks `bpf` | **unknown**: the outcome is the point | loads and denies → point 12 goes to an ADR; refused → point 12 closes and `H-16` stands |
| M3 | The standalone `.maps` object that fails at `aya-obj 0.3.0`, loaded with `aya 0.16` | unknown | loads → `F2.WS.04`'s publication is unblocked by an upgrade; fails → the second-object route stands |
| M4 | The runtime tracefs reader (point 15) on the 5.4 and 6.8 guests | the same offsets as the verified constants | equal → the reader replaces the constants; different → the reader is wrong, or a constant is |
| M5 | Boot-and-load of the eBPF object per kernel in an initramfs (point 17) | under 30 s per kernel | under → `test-kernels` uses it; over → full VMs stay |

**Then, by area, each through `challenge-ampliar` in this order:**
1. Q1 and Q3, points 1, 2, 8, 9, 10: blind spots and loss come first, because they decide what the
   evidence can claim.
2. Q2, points 5, 6, 7: identity, with its ADR.
3. Q4, points 12–22: enforcement, trust and content. Point 12 waits for M2.
4. Q5, points 23–27: surfaces, beginning with point 23, because 24–26 read it.
5. Points 28–30 go with `docs/22`'s own runs, not with this plan's.
6. Points 3, 4 and 11 are small, and they go with the area they touch.

---

## Proposed additions to the study, not yet read

Each repository exists (checked with `git ls-remote` on 2026-12-23). None was cloned or read; each
would enter this plan only by the owner's choice.

| Repository | Why it may matter |
|---|---|
| `openai/codex` | confines an agent's commands with Landlock and seccomp in Rust: the closest prior work to `aisme run`'s supervision |
| `anthropic-experimental/sandbox-runtime` | the sandbox an agent harness uses for its own commands, which is the boundary AISME observes from outside |
| `aquasecurity/tracee` | an eBPF runtime sensor with a signature engine and a process tree |
| `falcosecurity/libs` | a modern eBPF probe, syscall coverage and drop handling at scale |
| `elastic/ebpf` | the eBPF probes of a commercial endpoint product, published openly |
| `aya-rs/aya` | the library itself: its release notes settle point 16 before M3 is run |
| `SigmaHQ/sigma` | a shared detection format, if AISME's detectors are ever exported |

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

**Verified as stated:** kunai orders events chronologically before delivery (point 7); rustinel ties
process identity to the start time in clock ticks (`rustinel@4071bc0:src/utils/process.rs:92`) and
verifies updates with minisign (point 20); tetragon enforces inline by return override and signal
(points 12, 13); ClamAV's newer parsers are Rust behind a C FFI (`clamav@206f853:libclamav_rust/src/ffi_util.rs`).

## Register of claims not verified

1. That an `io_uring` `IORING_OP_OPENAT` does not fire the `sys_enter_openat` tracepoint (point 1).
   It is the reason kunai probes `io_issue_sqe`, and it is M1.
2. That `fmod_ret` on a `security_` function loads without `bpf` in the active LSM list (point 12).
   Not stated in tetragon's documentation either way; M2.
3. That `aya 0.16` / `aya-obj 0.6` resolve the BTF type that `aya-obj 0.3.0` rejects (point 16); M3.
4. The kernel floor of the open-coded task iterator tetragon's start-up scan uses (point 6). Not read
   from kernel sources in this study.
5. That `fentry`/`kprobe` on `security_file_open` fits the T0-L2 budget (point 2). Not measured.
6. That Claude Code's `Bash` tool passes the command in its shell's argument vector (point 28). Not
   read from Claude Code's source.
7. That kprobing `security_` functions is stable enough across the matrix to replace tracepoints
   (point 2). kunai pins each probed prototype per version for this reason; not checked for AISME's
   matrix.
