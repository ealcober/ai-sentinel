# ADR-12 — Take each session process's parent in the kernel, at task creation, with `task:task_newtask`

**Status**: Accepted · **Date**: 2026-12-22
**Raised by**: the owner, on `docs/22` point 17 · **Supersedes in part**: the F2 scope table's
"all other probes" exclusion, for this one tracepoint; the `F2.WS.02` row's "[F3] upgrade" note

## Context

Correlation attributes a sensed action to a declared tool call by walking the action's parents
(`crates/aisme-agentsim/src/record.rs`, `attribute`), so every sensed event needs its parent.
The F2 sensor left `ppid` at 0, and the drain filled it from `/proc/<tgid>/stat`
(`docs/22` point 2).

Three guest runs of `docs/22` point 4 (`tests/scenarios/f0_asset02_attribution.sh`, ubuntu-24.04,
2026-12-22) measured what that costs:
- **88 of 98** sensor opens reached the drain with no parent;
- **none** of the tool's own 34 opens (`sh` and `cat`) was attributed;
- the hot loop stalled at least 37 ms behind the WAL's per-tick fsync, and those processes lived
  about 1.6 ms. On a host with no sensor the stall measured 17 429 µs for a one-event tick.

A drain that races `exit` loses whenever a process outlives less than one drain period. Making the
drain faster (`docs/22` point 20) narrows that race and leaves it open.

Two kernel sources could supply the parent without CO-RE (which needs a vmlinux BTF F2 does not
load):
- **`sched_process_fork`**, the one the plan named for F3. In the host's 7.2.15 headers
  (`include/trace/events/sched.h`) it declares `parent_comm` and `child_comm` with `__string`, a
  4-byte `__data_loc`. Fixed offsets would then follow each kernel's version of that header. It
  also fires for threads, and its record cannot tell a thread from a process.
- **`task_newtask`** (`include/trace/events/task.h`, same headers) has a fixed layout: `pid_t pid`,
  `char comm[16]` (`TASK_COMM_LEN = 16`, `include/linux/sched.h:325`), `u64 clone_flags`, `short
  oom_score_adj`. That puts `pid` at 8 and `clone_flags` at 32. `CLONE_THREAD` in `clone_flags`
  separates a thread from a process.

Verified in guests on 2026-12-22:
- `task_newtask` fires in the parent's context: every in-session event in `docs/22` point 4's
  run 4 carried its real parent, 97 of 97.
- The offsets are 8 and 32 on 5.4 and 6.8 (`vm probe`).

## Decision

One tracepoint, `task:task_newtask`, enters F2's sensor. It does one thing: for each **process**
created inside a session, it records child tgid → parent tgid in an LRU map, `AISME_PARENTS`.
The parent is the current task's tgid (`bpf_get_current_pid_tgid() >> 32`), because the tracepoint
runs in the task that is creating the child. Both open programs set `ppid` from that map. The
drain's `/proc` fill remains only for processes created outside a session, which in F2 is the
supervisor `aisme run`. The run summary counts all three sources: kernel, `/proc`, and none.

The program loads only after `cargo xtask vm probe` reads `pid = 8` and `clone_flags = 32` from the
format file on the 5.4 and 6.8 guests.

`sched_process_fork` is not used, for the two reasons above. F3 keeps `sched_process_exec` and
`sched_process_exit` as planned (`F3.OB.01`, `F3.OB.02`).

## Consequences

**Good.** An event carries its parent however late it is drained, and under any load. A
double-forked grandchild keeps its chain through its intermediate, where `/proc` would answer 1.
The drain makes no extra syscall per event.

**Costs.**
- One more BPF program, loaded with the other two or none at all
  (`crates/aisme-linux/src/sensor.rs`, `PROGRAMS`).
- One more map of 16 384 entries, in kernel memory and not in `agentd`'s RSS.
- F2's scope widens by one tracepoint, against its "all other probes" exclusion.

**Risks.**
- The map is keyed by pid and never deleted. A reused pid created inside a session overwrites its
  entry. A process that joins a session cgroup without being created in one would read a stale
  parent if its pid belonged to an earlier session process. In F2 only `aisme run` joins that way,
  before it forks anything. The ceiling is named on the map. A `sched_process_exit` delete closes
  it, if a second joiner appears.
- Offsets wrong on some kernel: `vm probe` names the kernel and the field before the program ships.

**Reversal cost.** Low. Delete the program and the map, and `ppid` falls back to the drain's `/proc`
fill, which stays in place. `RawEvent`'s layout does not change: `ppid` was already on the wire.

## Follow-up actions

- [x] `cargo xtask vm probe ubuntu-20.04` and `ubuntu-24.04`: both `task_newtask_offset` rows
  `MATCHES` (2026-12-22).
- [x] `--load-sensor` on debian-11 (5.10, the oldest kernel F2 supports): `ACCEPTED` with the
  three programs and the 4 MiB ring (2026-12-22). 5.4 refuses the ring buffer first, as F2's
  scope expects.
- [x] `docs/22` point 4's scenario: `attribution: PASS`, `0 without one` (2026-12-22, 6.8).

## Sources

- `/usr/src/linux-headers-7.2.15-76070215/include/trace/events/task.h`, `.../sched.h`, and
  `include/linux/sched.h:325`, read on the owner's host on 2026-12-22.
- `docs/22_plan_atribucion_de_eventos_del_sensor.md`, points 4, 17 and 20.
