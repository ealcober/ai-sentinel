# The session sensor, end to end — what `F2.WS.11` half B stands on

**Date:** 2026-10-14 · **Amplifies:** `docs/17` point 5 · **Task:** `F2.WS.11` (half B), with the
sensor plumbing `F2.WS.01` and `F2.WS.08` left unconnected

## Why this document exists

`docs/17` point 5 amplified one program — `sys_exit_openat` — on the premise that the enter-side
pipeline already ran. **It does not**, and three measurements against the source say so:

| Premise of `docs/17` point 5 | What the source says |
|---|---|
| The sensor runs inside `aisme-agentd --run` | `platform::sensors` composes `BpfSensor` only when `caps.ringbuf` is set (`crates/aisme-agentd/src/platform/mod.rs:172`), and `probe()` never sets it (`:56-60`) — on a host by design (`ADR-10`, `I-12`), **and in a guest too**, because `--run` calls the same `probe()`. The sensor has only ever been loaded by `--load-sensor`, which attaches and detaches at once |
| Sessions are in `AISME_SESSIONS` | `BpfSensor::watch` has **one** caller, a test (`crates/aisme-linux/src/sensor.rs:464`). The map is always empty, so the enter program has never emitted a session event anywhere |
| A session is one `tgid` | The map is keyed by `tgid` (`crates/aisme-ebpf/src/main.rs:36`). Under `sh -c 'rm …'` the `rm` is a grandchild with its own `tgid`, so the process that is denied is the one that is not watched — while `ADR-09` makes *every descendant* supervised |

A fourth premise fell on reading the plan: `docs/17` says `FLAG_INFERRED_FROM_EXIT` *"is already
named in the plan's `RawEvent` block"*. It is not — `grep INFERRED_FROM_EXIT
docs/01_phase5_implementation_plan.md` finds nothing; the block names bits 0 and 1 only (`:1441`).

So an exit program written today would record nothing on any machine, and the guest line that is
meant to prove it would pass vacuously or fail for an unrelated reason. This document amplifies the
four pieces that half B stands on, in the order they must land.

## The skeleton

1. The sensor loads in `--run` when the operator asks for it.
2. A session is watched by its cgroup, and watched before it starts.
3. The exit program records the denial.
4. What reads the WAL shows it, and the guest line that proves it.
5. The plan and the documents, corrected.

---

## 1. The sensor loads in `--run` when the operator asks for it

### 1. Challenge

*Is it the best solution?* Three ways exist to get a `BpfSensor` into `--run`:

- **Make `probe()` measure the ring buffer.** That is `F3.LD.01`'s work, and `ADR-10` names
  `probe()` and its test `nothing_measured_means_no_bpf_load_is_attempted_on_the_host` as the
  tripwire of its exception. Changing them here would be the exception growing.
- **Load whenever the object is embedded.** Then `cargo test` on a developer's machine that ran
  `build-ebpf` attempts a BPF load, which is exactly what `I-12` forbids.
- **An explicit flag, `--sensor`.** The operator asks; nothing infers. `probe()` and its test are
  untouched, no test passes the flag, and the guest script does.

The third is chosen. It is the boring mechanism and the only one that leaves both `ADR-10`'s
tripwire and `I-12` exactly where they are.

*Coherent with the specs?* `I-19` says the daemon starts without its sensors and says so. That is
the right behaviour when the sensor is **inferred** to be unavailable. When the operator **asked**
for it, a daemon that starts without it reports a machine as observed that is not — the same
argument `--policy` already makes for refusing to start on a policy that does not compile
(`crates/aisme-agentd/src/main.rs`, the comment above `policy_in_force`).

*Simpler?* No smaller change reaches a guest.

### 2. Verification

- **Safe.** The flag loads the program `ADR-10` already loaded on 7.1.5 and the matrix loaded on
  6.8 (`ACCEPTED`). It observes; `H-05` forbids `bpf_probe_write_user`.
- **`I-12`.** No test, gate or hook passes `--sensor` on a host. The guard is a test that runs the
  daemon **without** the flag and asserts no BPF load was attempted — which is the existing
  tripwire's property, restated for `--run`.
- **Compliance.** Loading a BPF program needs `CAP_BPF` and `CAP_PERFMON` or root. The daemon's unit
  has an empty capability set (`F1.RT.07`), so in the target deployment the **loader** attaches and
  the daemon reads pinned maps. That split is `F3.LD.*`; F2 runs the daemon as root in a guest, and
  this document says so rather than implying the split exists.

### 3. Implementation

- `parse_run_args` gains `--sensor` (a `bool` on `RunArgs`).
- `platform::sensors` takes the request: when `--sensor` is set it composes `BpfSensor` whatever
  `caps.ringbuf` says, and **a start failure fails the daemon** — `run_slice` returns the error,
  `main` exits 1 with the sensor's own words. Without the flag, behaviour is exactly today's.
- `probe()` and `nothing_measured_means_no_bpf_load_is_attempted_on_the_host` are **not touched**.

### 4. Tests

- **New, host:** `--run` without `--sensor` composes no `BpfSensor` (the composition reports its
  sensor count, and it equals today's).
- ~~**New, host:** `--run --sensor` on a build without an embedded object exits 1.~~ **Dropped at
  implementation, and the reason is the point:** the object is embedded on every machine that has
  run `cargo xtask build-ebpf`, so on a developer's machine this test would *attempt a BPF load on
  the host* — the one thing `I-12` forbids. Whether a test is safe cannot depend on what the
  machine built earlier. The refusal path is exercised in the guest instead, on 5.4.
- **Guest (point 4):** `--run --sensor` as root prints that the sensor attached.

### 5. Documentation

README *Monitor an agent*: `--sensor`, that it needs root or `CAP_BPF`+`CAP_PERFMON`, and that
without it the daemon records declarations and supervised opens but no kernel events. Plan §F2
"Sensor" row: the flag and why it is not `probe()`.

---

## 2. A session is watched by its cgroup, and watched before it starts

### 1. Challenge

*Is it the best solution?* Two ways to cover a session's descendants:

- **Track forks:** a `sched_process_fork` program adds a child's `tgid` when its parent is watched.
  A second program, a second map write per fork, and an exit program to remove entries — or the map
  fills with dead `tgid`s that the kernel will reuse for unrelated processes.
- **Key by cgroup:** `bpf_get_current_cgroup_id()` returns the cgroup v2 id of the current task.
  `aisme run` already puts every session in its own cgroup (`enter_session_cgroup`,
  `crates/aisme-cli/src/run.rs:140`), descendants inherit it, and a process cannot leave it without
  a write the session's ruleset denies. One lookup, no fork tracking, no reuse hazard: a cgroup id
  is not recycled the way a pid is.

The cgroup is chosen. It is also what `ipc.rs` already treats as the session boundary
(`in_session_cgroup`, `:113`).

*Coherent?* The plan says *"Session filtering is one kernel-side hash lookup on `tgid`"* (§F2
"Sensor" row, `:1615`). It stays one lookup; the key changes, and the row is corrected (point 5).
**Who writes the map is also wrong in the plan**: the doc comment says `aisme run` writes it
(`crates/aisme-ebpf/src/main.rs:29`), but `aisme run` is unprivileged and cannot write a BPF map.
The daemon writes it, from `registerSession`, which already carries the session's cgroup path.

*Simpler?* The ordering point below is the whole of the rest.

### 2. Verification

- **Ordering is a security property.** `on_session` runs **after** the answer to `registerSession`
  is written (`crates/aisme-agentd/src/ipc.rs:1221-1233`), and `aisme run` forks the command after
  it reads that answer. A watch written in `on_session` today would race the agent's first opens.
  The watch is therefore written **before** the answer, and a watch that fails is reported in the
  answer, so `aisme run` can say *this session is not observed by the sensor* instead of implying
  that it is.
- **The id is the cgroup directory's inode.** On cgroup v2 the kernfs node id that
  `bpf_get_current_cgroup_id` returns is what `stat` reports as `st_ino` on the directory, on a
  64-bit kernel. **Not verified on this matrix** — it goes to the register below and is proven in the
  guest by the strongest possible test: if the two differ, no session event arrives at all.
- **The path is already constrained.** `checked_session_cgroup` (`ipc.rs:613`) refuses a path outside
  `/sys/fs/cgroup`, so a client cannot ask the daemon to watch an arbitrary directory's inode.
- **Limit, stated:** a session that creates a child cgroup of its own moves its processes out of the
  watched id. The session's ruleset denies writes under `/sys/fs/cgroup`, so this needs a scope that
  includes it. Recorded, not fixed.
- **Limit, stated:** `enter_session_cgroup` joins `/sys/fs/cgroup` by a literal path (`run.rs:146`);
  a hybrid host mounting v2 at `/sys/fs/cgroup/unified` (Ubuntu 20.04) cannot create a session
  cgroup. That host already fails today and is out of this document's scope.

### 3. Implementation

- `AISME_SESSIONS` becomes `HashMap<u64, u64>` — cgroup id → session id. The enter program looks up
  `bpf_get_current_cgroup_id()` instead of `tgid`. The doc comment says the daemon writes it.
- `BpfSensor::start` takes the sessions map out of the object (`take_map`) and keeps it behind an
  `Arc<Mutex<…>>`; `BpfSensor::sessions()` returns a `SessionWatch` handle with `watch(cgroup_id,
  session_id)` and `unwatch(cgroup_id)`. The handle is how the IPC thread reaches a map the hot loop's
  sensor owns, without the engine or the `Sensor` trait learning about it (the trait is frozen,
  `ADR-08`; this is an adapter method named only by the composition root).
- `platform::sensors` returns the handle beside the sensors; `run_slice` passes it to the IPC
  thread.
- In `ipc.rs`, a registration with a cgroup is watched **before** the answer: the cgroup's inode is
  read, written through the handle, and the answer carries `"observed": true|false`. On
  unregistration — the session's end, which `release_when_empty` already detects — it is unwatched.
- `aisme run` prints `sensor: not observed (<reason>)` when the answer says `false`, and nothing when
  the daemon has no sensor to offer (an absent capability, not a failure).

### 4. Tests

- **Changed:** `crates/aisme-linux/src/sensor.rs:464` (`watch` before `start`) moves to the handle:
  there is no handle before `start`.
- **New, host:** a registration whose cgroup is outside `/sys/fs/cgroup` is refused before any
  watch — the existing `checked_session_cgroup` tests, extended to assert no watch was attempted.
- **New, host:** the answer to `registerSession` carries `observed` and is written after the watch
  call returns — the order asserted with a fake `SessionWatch` that records the call, against the
  production `serve_with`.
- **Guest (point 4):** a grandchild's open is recorded with the session's id — the property the
  `tgid` key could not give.

### 5. Documentation

Plan §F2 "Sensor" row: keyed by cgroup id, written by the daemon. `docs/design/02_aisme-run.md`:
the session is observed before the command starts, and says so when it is not. Memory: a note that
`on_session` runs after the reply, so anything that must precede the session cannot live there.

---

## 3. The exit program records the denial

### 1. Challenge

*Is it the best solution?* `docs/17` defers the `(tgid, seq)` join to user space and has the exit
event carry the errno alone. An exit event with no path says *something was denied*, which is
true and nearly useless to a reader. The standard alternative — the one `opensnoop` uses — joins
**in the kernel**: the enter program stashes the `filename` pointer in a per-thread map keyed by
`pid_tgid`, and the exit program reads the string at exit from the same pointer. One record then
carries path and errno, and nothing in user space joins anything.

*Coherent?* The path read at exit is the caller's memory, read again; it can have changed. It is
therefore `FLAG_PATH_UNRESOLVED`, exactly like the enter event's — provenance, never permission
(`I-28`). Nothing decides from it; the denial has already happened.

*Simpler?* Emit **only** permission failures. `-ENOENT` is the common failure of `openat` (every
`PATH` lookup), it is not a denial, and recording it would fill the ring with noise that buries the
one record this task exists for. So: `ret == -EACCES || ret == -EPERM`, and nothing else.

### 2. Verification

- **An `EACCES` is not necessarily the session's ruleset.** A file mode refuses opens too. The record
  states the fact — *this open failed with this errno, inferred at exit* — and **never names the
  denier**. Attributing it to Landlock needs the session's scope, which belongs to correlation
  (`F5`), not to the sensor. `docs/17` asked for an *ambiguous* record in that case; the honest form
  is that **every** inferred record is unattributed, so an ordinary-permission `EACCES` and a
  Landlock one are recorded identically and neither claims more than the kernel said.
- **Bounded.** The stash map holds 4 096 in-flight opens and the entry is deleted at exit. An entry
  whose exit never runs (a thread killed mid-syscall) is overwritten by that `pid_tgid`'s next enter;
  the map cannot grow past its bound, and a full map is a skipped stash counted in `AISME_DROPS`.
- **Offsets.** `sys_exit_openat`'s `ret` is at offset **16** by the same layout as the enter record.
  **Not verified** — the guest probe reads it from the format file, exactly as it reads the enter
  offsets (`xtask/src/vm.rs`, `TRACEPOINT_FORMAT_PROBE`).
- **Wire.** Bit 2 is free (`event.rs`: bits 0 and 1). `errno` consumes 4 bytes of `FilePayload`'s
  20-byte reserved tail at offset 236, 4-aligned; the struct stays 256 B and `RawEvent` 320 B.
  Whether consuming a reserved tail moves `WIRE_VERSION` is read from `version.rs` before the edit,
  not assumed.

### 3. Implementation

- `crates/aisme-ebpf-common`: `FLAG_INFERRED_FROM_EXIT = 1 << 2`, with a doc comment that keeps it
  distinct from `FLAG_PATH_UNRESOLVED` (*we did not observe this decision* vs *we did not resolve
  this path*); `FilePayload.errno: u32` (positive errno, zero when none), reserved tail to 16 B.
- `crates/aisme-ebpf`: `AISME_INFLIGHT: HashMap<u64, u64>` (`pid_tgid` → `filename` pointer, 4 096).
  The enter program, after its session lookup succeeds, stashes the pointer. A new
  `sys_exit_openat` program: look up and delete the stash; if `ret` is `-EACCES` or `-EPERM`,
  reserve a `RawEvent`, write it whole from `ZERO`, set `kind = FileOpen`, `outcome = Denied`,
  `flags = FLAG_PATH_UNRESOLVED | FLAG_INFERRED_FROM_EXIT`, the errno, the session id from the
  same cgroup lookup, and the path read from the stashed pointer.
- `crates/aisme-linux/src/sensor.rs`: load and attach the second program; both or neither — a sensor
  with only the enter half attached reports itself `Detached` with the reason rather than half
  healthy.

### 4. Tests

- **New, host (no kernel):** the wire constants — bit 2 distinct from bits 0 and 1, `errno` at
  offset 236, `FilePayload` still 256 B — in `aisme-ebpf-common`'s existing layout tests.
- **Guest (point 4):** one denied write produces exactly one record with the flag and errno 13; a
  write inside the scope produces none; a failed open of a missing file produces none.

### 5. Documentation

Plan `RawEvent` block (`:1441`): bit 2. `crates/aisme-ebpf-common` doc comments. Memory
`landlock-l2-file-deny.md`: the record is inferred, unattributed, and why.

---

## 4. What reads the WAL shows it, and the guest line that proves it

### 1. Challenge

*Best solution?* The guest needs to read the WAL and decide. `aisme-forensicd --tail <wal> --once`
already prints the WAL as lines; the guest line asserts on its output, which tests the reader a user
would use instead of a test-only dumper.

*Coherent?* GATE F2 asks for its enforcement lines in **one** guest boot (plan, GATE F2 block). This
line joins that boot rather than adding one.

### 2. Verification

- **What `forensicd` prints for a `FileOpen` is read before it is relied on.** If it does not print
  the outcome and flags, it gains them; a guest line that greps for text the reader never prints
  passes nothing and fails silently.
- **Prediction, written before the boot.** On 6.8: the daemon prints the sensor attached; the
  Landlock line's `touch /tmp/outside` fails with `EACCES`; `forensicd --once` prints exactly **one**
  line with `inferred` and `errno 13` for `/tmp/outside`, and none for the write inside the scope.
  - *If no session line appears at all*, the cgroup id is not the inode (point 2's register row) or
    the watch did not precede the fork — the first is a register finding, the second a defect.
  - *If the denial appears but the path is empty*, the stash or the exit-time read failed; the record
    is still valid and the path read is the defect.
  - *If two denial records appear*, `touch` retried with different flags; the line counts records per
    path and the prediction is wrong, not the code.
  - *On 5.4*, the load is `REFUSED` (no ring buffer) and the daemon exits 1 — `--sensor` was asked
    for, so that is correct, and the line reports `SKIP` with the kernel's words.

### 3. Implementation

- `aisme-forensicd`: a `FileOpen` line prints the outcome and, when set, `inferred` and the errno.
- The guest line is a **script file**, `tests/scenarios/f2_ws11_inferred_denial.sh`, that decides
  and prints its own verdict. GATE F2's other lines are still prose in the plan; this one is a
  file because its assertion is four counts, and a count left to a reader is the check that prints
  PASS while measuring nothing.
- The same script reads `sys_exit_openat/format` and compares `ret` with 16, so the offset is
  checked in the boot that relies on it rather than in a separate `vm probe`.

### 4. Tests

- **New, host:** `forensicd`'s rendering of a synthetic inferred `FileOpen` — a real `RawEvent`
  through the production formatter.
- **Guest:** the line above, on 6.8, and on 5.4 for the refusal.
- **Unchanged, host:** `a_denial_the_filter_does_not_trap_wakes_nobody` keeps asserting on an
  operation the filter does not trap.

### 5. Documentation

Plan GATE F2 block: the new line and its prediction. `docs/ai/STATE.md`: the guest output, verbatim.

---

## 5. The plan and the documents, corrected

- Plan §F2 "Sensor" row (`:1615`): keyed by session **cgroup id**, written by the **daemon** before
  `registerSession` is answered, enabled with `--sensor`.
- Plan `RawEvent` block (`:1441`): bit 2 `FLAG_INFERRED_FROM_EXIT`; `FilePayload.errno`.
- Plan `F2.WS.11` row: half B's done-condition is *recorded, inferred and unattributed*; the denier is
  correlation's (`F5`).
- `docs/17` point 5: a line at its head pointing here, saying its premises are this document's
  table — a surgical edit; the point's own text is the record of what was believed.
- `crates/aisme-ebpf/src/main.rs:29`: the map's writer is the daemon.

## Register of claims not verified

| Claim | How it is verified | Where |
|---|---|---|
| ~~`bpf_get_current_cgroup_id()` equals `st_ino` of the session's cgroup v2 directory on 64-bit kernels~~ **Verified on 6.8 (ubuntu-24.04), 2026-12-22:** 105 session `FileOpen` records arrived. The first boot recorded none, for a different reason: the sensor was started twice and the daemon watched the first load's map (`BpfSensor::start`) | A session event arrives in the guest at all | Point 2, guest |
| `sys_exit_openat`'s `ret` is at offset 16 on every matrix kernel. **Verified on 6.8** (`exit_offset ret = 16  MATCHES`); the rest of the matrix is unmeasured | The format-file probe | Point 3, `vm probe` |
| ~~A tracepoint program on `sys_exit_openat` may call `bpf_probe_read_user_str` on the stashed pointer~~ **Verified on 6.8:** the program loaded and the inferred denial carried its path | The verifier accepts the program in the guest | Point 3, guest |
| ~~`aisme run` creates and joins a session cgroup when run as root by cloud-init in the guest~~ **Verified on 6.8:** `cgroup /sys/fs/cgroup/system.slice/cloud-final.service/aisme-1242b703befce62c` | The guest line prints the session's cgroup | Point 4, guest |
| ~~Consuming `FilePayload`'s reserved tail does not require a `WIRE_VERSION` change~~ **Verified:** `SCHEMA_HASH` digests the `RawEvent` offsets and the kind codes and nothing inside a payload (`crates/aisme-ebpf-common/src/version.rs:30-48`), so a field that consumes a payload's tail moves no hashed number — which is §3.6's append-only rule as the code enforces it | Read before the edit | Point 3 |

## Order of landing

Points 1 → 2 → 3 → 4, each with host tests green before the next. Points 1–3 change code the host
suite exercises; point 4 is the one guest boot, and its commands go to the owner as a block.
