# Plan — what is open on 2026-12-30, and the order to close it

**Written 2026-12-30.** It takes over from `docs/25`, whose steps 1 to 3 are audited and whose open steps
continue here. Each step names the plan that holds its reasoning, what runs it and who runs it. Each
carries an `Estado:` line, updated when it closes, so an interrupted session resumes at the first step that
is not done.

## Where things stand

- **Sealed:** `docs/20` (13 points), `docs/26` (5), `docs/27` (6) and `docs/28` (3), and in `docs/24` the ten
  points about the escalate trap. `docs/21` is audited, 7 points of 7.
- **The reference trace is version 1.3.0:** 65 554 actions over 38 tool calls; 13 330 attributed, 7 828
  ambiguous, 44 358 unattributed. `verify-docs` checks its hash and recomputes its counts.
- **Trap mode** (`aisme run --trap-openat`) holds a rule across renames, hard links and symbolic links; a
  session cannot speak for its supervisor; and a prompt takes one key, alone, as its answer. An `escalate`
  rule is friction. A file that no session may read needs a `deny` rule.
- **On `main` at `e93fd8f`:** 493 tests pass, and `gate --level commit` gives 8 `PASS`, 0 `FAIL`, 1 `SKIP`
  (`F0.VER.12` needs hardware this host lacks) and 1 `PENDING F3`.

## Open plans

| Plan | States | What is left |
|---|---|---|
| `docs/22` | 43 `AUDITADO`, 2 `PENDIENTE` | steps 1 and 2 |
| `docs/23` | 22 `PENDIENTE` | steps 5 and 6 |
| `docs/24` | 10 `AUDITADO`, 23 `PENDIENTE` | steps 3 and 6; points 28 to 30 travel with step 1 |
| Phase F2 | its gate has not closed it | step 4 |

---

## Step 1 — Amplify `docs/22` points 43 and 45

**Estado:** PENDIENTE

- **What:**
  - point 43: three of the recording's 38 calls have no end, so the recorder reads them as running until the
    recording stops, and nothing says how many there were. `docs/24` point 29 proposes a process's exit as
    independent evidence of a call's end;
  - point 45: a `rec.sh start` that fails after installing the hook leaves it in the owner's settings.
- **Who:** the agent, with `/challenge-ampliar docs/22 puntos 43 y 45`. Point 43 needs one guest run, by the
  owner: a call interrupted with Esc, and a daemon stopped with a call in flight.
- **Done when:** both points are `AMPLIADO`, with that run predicted, and its result beside the prediction.

## Step 2 — Implement them, then audit and seal `docs/22`

**Estado:** PENDIENTE

- **Who:** the agent, with `/challenge-implementar docs/22` and `/challenge-revision docs/22`; the owner commits.
- **If point 43 changes a count,** the fixture is sealed again from the same recording under a higher
  version. No new recording is made: ADR-14 is spent.
- **Done when:** `docs/22` carries its seal, with 45 points `AUDITADO`.

## Step 3 — Three small points of `docs/24`: 55, 51 and 54

**Estado:** PENDIENTE

- **Order and reason:** 55 first, a WAL-tail test that fails on a loaded machine; then 51, the commit gate
  runs no tests, because a gate that runs a flaky test teaches people to ignore it; then 54, a process that
  outlives its parent is refused every open in trap mode.
- **Before 51:** `cargo test --workspace` timed on this machine against the gate's 10-minute budget. Within
  it, the commit level runs the tests; over it, the `pr` level does and `docs/ai/AGENTS.md` says when.
- **Who:** the agent, with `/challenge-ampliar docs/24 puntos 55, 51 y 54` and then `/challenge-implementar`.

## Step 4 — GATE F2

**Estado:** PENDIENTE

- **Why here:** `docs/25` placed it after the study's points. No open point of `docs/23` or `docs/24` is in
  F2's scope (STATE, *Open, not blocking*), so the phase does not wait for them.
- **What:** the gate's block in the plan (`GATE F2`, §F2), its enforcement lines in one guest boot. The agent
  first checks each line against today's binaries and hands it over as one command block, with its
  prediction written beside it.
- **Who:** the owner runs it. Its output goes into STATE verbatim, and a `FAIL` keeps the phase open.
- **Then:** the interface freeze (plan §3.2).

## Step 5 — The ADR for `docs/23` point 12

**Estado:** PENDIENTE

- **Why:** the kernel can refuse an open at tier L2 without a reboot, measured on 5.10 and 6.8. That changes
  the tier model of plan §2.2.1 and qualifies `H-16`.
- **Before it:** two guest measurements, a static target that prints the errno it receives and a kernel built
  without `CONFIG_BPF_LSM` (`docs/24`, register item 14).
- **Who:** the agent writes it; the owner runs the guests and decides.

## Step 6 — Amplify the rest of `docs/23` and `docs/24`

**Estado:** PENDIENTE

- **Order:** as `docs/24`'s *Order and measurements* gives it: blind spots and loss; identity, with its ADR;
  enforcement and trust; surfaces and the GUI.
- **Who:** the agent, with `/challenge-ampliar`, one area for each run.

## Decisions that wait for the owner

| Decision | Recommendation | Why |
|---|---|---|
| How a session is kept from writing the configuration its own host executes, such as `.claude/settings.json` (`docs/14` point 4, `docs/24` point 33) | Read-only binds over those files in a mount namespace, once it is measured which kernels of the matrix let a session create one | It is the only route of the four that needs neither F3 nor a wider trap and still lets the session create files at the workspace's root |
| Whether L2 denies in the kernel (step 5) | Decide with the ADR and its two measurements in hand | The denial is measured on two kernels, and what it needs from the kernel's build is not |

## Owed later, not in this order

- An aarch64 build: the filter's lists are written for it and none has been made (`docs/24` register item 17,
  `docs/26` register item 4).
- M5, the initramfs kernel matrix, when `docs/23` point 17 is built.
- M7, `AF_VSOCK` on WSL2, when `F3.EN.10` exists (`docs/24` point 34).
- `F2.WS.04`'s key type: iterate on the host with `tools/sensor-study-batch/m3_parse/` before any guest
  (`docs/23` point 16).
- The host's 45 ms tick.
