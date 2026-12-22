# Handoff — `F2.WS.11` half B, the session sensor

**Written 2026-10-14.** For whoever picks this up next, human or model. The reasoning is in
[`docs/19`](../../19_challenge_ampliacion_sensor_de_sesion.md); this note is the state.

> **Closed 2026-12-22: `ws11: PASS` on ubuntu-24.04.** The output and the defect the first boot
> found (the sensor loaded twice, its session map orphaned) are in `docs/ai/STATE.md`'s Done table.
> What follows is the state as it was handed over, kept because its failure guide is how that
> defect was found.

## Where it is

**Built and tested on the host. Not yet run in a guest, and the guest run is what closes it.**

What exists, and where:

| Piece | Where | Proven by |
|---|---|---|
| `aisme-agentd --run --sensor` loads the kernel sensor or refuses to start | `crates/aisme-agentd/src/{main.rs,platform/mod.rs}` (`requested_sensor`, `asked_sensor`) | guest only — a host test would load BPF (`I-12`) |
| Sessions watched by **cgroup id**, before `registerSession` is answered | `crates/aisme-agentd/src/ipc.rs` (`SessionObserver`, `register_session`), `crates/aisme-linux/src/sensor.rs` (`SessionWatch`) | `a_registration_is_watched_before_it_is_answered_and_says_so` |
| Unwatched when the session's cgroup empties | `platform::release_when_empty` | guest |
| `aisme run` says when a session is not observed | `crates/aisme-cli/src/run.rs` (`not_observed`) | `an_unobserved_session_is_reported_and_an_absent_sensor_is_not` |
| `sys_exit_openat`, path joined in the kernel through `AISME_INFLIGHT` | `crates/aisme-ebpf/src/main.rs` | guest (the verifier) |
| `FLAG_INFERRED_FROM_EXIT` (bit 2), `FilePayload.errno` | `crates/aisme-ebpf-common/src/{event,payload}.rs` | `inferred_from_exit_is_a_third_independent_bit`, compile-time offsets |
| `forensicd` prints `errno`, `outcome`, `inferred` | `crates/aisme-forensicd/src/tail.rs` | `an_inferred_denial_says_it_was_inferred_and_carries_its_errno` |

## What closes it

One boot, by the owner — it needs the VM tooling and runs as root in the guest:

```bash
cargo xtask build-ebpf
cargo xtask vm run ubuntu-24.04 --with-dist -- "$(cat tests/scenarios/f2_ws11_inferred_denial.sh)"
```

The script prints `ws11: PASS`, `FAIL` with the WAL lines, or `SKIP` with the kernel's words. Its
prediction is written at the top of the file. Optionally `ubuntu-20.04` too: the prediction there is
`SKIP` (5.4 has no ring buffer).

**If it fails, read the failure against the prediction before changing code:**

- `no session event at all` — the cgroup id `bpf_get_current_cgroup_id` returns is not the cgroup
  directory's `st_ino`, or the watch did not precede the command. The first is the one claim in
  `docs/19`'s register that only a guest can settle.
- An inferred record with an empty path — the stash or the exit-time read failed; the denial itself
  is recorded correctly.
- `exit_offset ret … DIFFERS` — the program's `OPENAT_EXIT_RET_OFFSET` is wrong for that kernel.

## What is deliberately not here

- **The denier.** Every inferred record is unattributed: a file mode refuses an open exactly as
  Landlock does. Attribution needs the session's scope and belongs to correlation (`F5`).
- **`open` and `openat2`.** The sensor traces `openat` only, as F2's sensor row says; the
  enforcement filter traps all three.
- **The privilege split.** `--sensor` needs root or `CAP_BPF` + `CAP_PERFMON` in the daemon itself.
  The target deployment attaches in `aisme-loaderd` and gives the daemon pinned maps (`F3.LD.*`).

## After it passes

Paste the output into `docs/ai/STATE.md`, move `F2.WS.11` to Done, and add the README *What it stops
today* row for an inferred denial. GATE F2 is then owed only the reference recording
(`F0.ASSET.02`, the owner's) and its own run.
