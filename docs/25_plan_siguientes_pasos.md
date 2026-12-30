# Plan — next steps after the reference trace and the open-sensor study

**Written 2026-12-23.** The order of work across the plans that are open, so that the next session
starts from one list. It decides nothing new: each step names the plan that holds its reasoning, the
command or skill that runs it, and who runs it. Each step carries an `Estado:` line, updated when it
closes, so an interrupted session resumes at the first step that is not done.

**Steps 1 to 3 are audited. The open ones continue in `docs/29`,** which holds the current order.

## Where things stand

- **`F0.ASSET.02` is sealed**, version 1.3.0 (`tests/fixtures/reference-trace/`), with remedy (A) of
  `docs/22` point 40: only what the tool's own shell did is attributed.
- **`docs/23` and `docs/24` study fourteen open projects** in 55 points. The measurement batch has run:
  - **M1:** a file opened through `io_uring` reaches no sensor event (point 1);
  - **M2:** `fmod_ret` on `security_file_open` denies at L2 without a reboot on 5.10 and 6.8 (point 12);
  - **M3:** `F2.WS.04`'s BTF blocker is a forward-declared key type, not the aya version (point 16);
  - **M6, on the host:** an i386 `int 0x80` open bypasses the escalate trap of
    `aisme run --trap-openat` (point 32). Its first harness found that trap mode refuses directory
    opens (point 45).
- **GATE F2 is still owed**: its own run is what closes the phase (STATE, *Next up*).

## Open plans

| Plan | States | What is left |
|---|---|---|
| `docs/20` | 13 `AUDITADO` | nothing |
| `docs/21` | 7 `AUDITADO` | nothing |
| `docs/22` | 43 `AUDITADO`, 2 `PENDIENTE` | amplify 43 and 45, then implement, audit and seal |
| `docs/23` + `docs/24` | 10 `AUDITADO`, 45 `PENDIENTE` | amplify, in `docs/24`'s order |
| `docs/26` | 5 `AUDITADO` | nothing |
| `docs/27` | 6 `AUDITADO` | nothing |
| `docs/28` | 3 `AUDITADO` | nothing |

---

## Step 1 — M6 in a guest

**Estado:** AUDITADO

- **Why:** on the host (kernel 7.3), the i386 open bypassed the trap before `docs/24` point 32 and
  is refused after it. The guest run on 6.8, with the shipped binaries, is the measurement of record.
  The run of 2026-12-23 refused all three opens and never ended (`docs/24` point 52), so this run also
  proves that a session ends on a kernel before 6.11.
- **Who:** the owner.
- **Commands:**
  ```bash
  sh tools/sensor-study-batch/build_m6_probe.sh --check
  cargo xtask vm run ubuntu-24.04 --with-dist -- "$(cat tools/sensor-study-batch/m6_compat_syscalls.sh)"
  ```
- **Predicted:** native `TRAPPED`, i386 `REFUSED (res -38)`, x32 `REFUSED (res -38)`, and
  `exit 0` for each session.
- **Measured 2026-12-30:** as predicted, on kernel 6.8 with the binaries of `811776f`. The result is in
  `docs/24` points 32 and 52 and in its measurement table.

## Step 2 — Close the holes in shipped code: `docs/24` points 31, 32 and 45–49

**Estado:** AUDITADO

- **Why:** they concern `aisme run --trap-openat`, which exists today, and each is measured (M6, M8).
  Point 31: `io_uring` skips the trap. Point 32: a non-native ABI skips it. Point 45: trap mode
  refuses directory opens, so Python, `ls` and `find` cannot run. Point 47: `creat` and
  `open_by_handle_at` skip it. Point 48: a FIFO holds the supervisor. Point 49: flags such as
  `O_NOFOLLOW` are ignored. Point 46: the README says what the trap does and does not do.
- **Implemented 2026-12-23, audited and sealed 2026-12-30** (`docs/24`, *Audit seal*). The audit found
  and closed two more: point 52, a session that never ended before Linux 6.11, and point 53,
  `/proc/self` naming the supervisor.
- **Found on the way:** `docs/24` point 50, a red `xtask` test since the fixture was sealed, fixed in
  the same run; point 51, a commit gate that runs no tests, open; and point 54, a process that
  outlives its parent is refused every open, open.

## Step 2-bis — Implement `docs/26`: the names of a file

**Estado:** AUDITADO

- **Why:** a trap-mode rule has to hold when the session renames the file and when the operator wrote the
  rule through a symbolic link, or keeps a protected file somewhere else and links it.
- **Implemented 2026-12-30,** its five points, **and audited and sealed the same day.**

## Step 3 — Implement `docs/22`'s amplified points

**Estado:** AUDITADO

- **What:** points 35 (`docs/21` points 3–6), 36 (the 4 KiB ring canary), 37 (`rec.sh start` sees a
  running daemon), 41 (`rec.sh` refuses the host sensor once the fixture is sealed), 42
  (`seal-trace --version`), and 40 (remedy (A): only children that sourced the tool's shell snapshot
  are attributed), in that order, 40 after 42.
- **Who:** the agent, with `/challenge-implementar docs/22`; the owner commits.
- **Implemented 2026-12-30,** with point 44, which came up on the way, **and audited the same day.** The
  audit moved the reference trace to version 1.2.0 (13 330 attributed): the shell that writes the snapshot
  is not a tool's.
- **Measured in a guest,** ubuntu-24.04: the attribution scenario prints `attribution: PASS` with
  `unconfirmed: 34`, and point 36's canary prints `attribution: FAIL - 289 dropped`.
- **Also:** amplify `docs/22` points 43, the three calls with no end, and 45, the hook a failed `start`
  leaves installed (`docs/29` steps 1 and 2).

## Step 4 — The ADR for `docs/23` point 12

**Estado:** PENDIENTE, continues in `docs/29` step 5

- **Why:** M2 shows L2 can deny in the kernel without a reboot, which changes the tier model of plan
  §2.2.1 and qualifies `H-16`.
- **Before it:** two measurements in `docs/23` point 12: a static target that prints the errno it
  receives, and a kernel built without `CONFIG_BPF_LSM` (`docs/24` register item 14).
- **Who:** the agent writes it; the owner decides it, as for any ADR.

## Step 5 — Amplify the rest of `docs/23` and `docs/24`

**Estado:** PENDIENTE, continues in `docs/29` step 6

- **Order:** as `docs/24`'s *Order and measurements* gives it, after steps 2 and 4: blind spots and
  loss; identity, with its ADR; enforcement and trust; surfaces and the GUI. Points 28–30 travel with
  `docs/22`'s runs.
- **Waiting on the owner:** the route for the agent-configuration class (`docs/14` point 4), to which
  `docs/24` point 33 adds a fourth.
- **Who:** the agent, with `/challenge-ampliar`.

## Step 6 — Revisions to the seal, then GATE F2

**Estado:** PENDIENTE, continues in `docs/29` steps 2 and 4

- **What:** `/challenge-revision` of each plan until its seal (`docs/22` first), then GATE F2's own
  run, whose output goes into STATE verbatim.
- **Who:** the agent for the revisions; the owner runs the gate's guest lines.

## Owed later, not in this order

- M5, the initramfs kernel matrix, when `docs/23` point 17 is built.
- M7, `AF_VSOCK` on WSL2, when `F3.EN.10` exists (`docs/24` point 34).
- `F2.WS.04`'s key type: iterate on the host with `tools/sensor-study-batch/m3_parse/` before any
  guest (`docs/23` point 16).
- The host's 45 ms tick.
