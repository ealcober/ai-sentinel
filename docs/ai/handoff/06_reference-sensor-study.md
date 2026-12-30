# Handoff — the open-sensor study and its measurement batch

**Written 2026-12-23.** For whoever picks this up next, human or model. The order of work is
[`docs/29`](../../29_plan_pendientes_y_siguientes_pasos.md), which continues `docs/25`; this note is what the session left in flight and how
to read it.

## What the session did

- Sealed `F0.ASSET.02` at version 1.0.0, and amplified `docs/22` points 35–37 and 40–43. The owner
  chose remedy (A) for point 40.
- Studied fourteen open projects, read-only, into `docs/23` and `docs/24`: 45 points, 22 and 23 per
  file, numbered once across both.
- Ran the measurement batch with `tools/sensor-study-batch/`. Its results and their predictions are
  in `docs/24`'s measurement table, and five durable facts are in `docs/ai/memory/`:
  `io-uring-skips-syscall-tracepoints`, `fmod-ret-denies-without-bpf-lsm`,
  `a-forward-declared-key-has-no-size`, `a-foreign-abi-skips-the-trap`,
  `trap-mode-refuses-directories`.

## In flight

Nothing. **M6 in a guest** (`docs/25` step 1) gave its three verdicts on kernel 6.8 on 2026-12-30, and
`docs/24` is sealed for the trap's points. `docs/26`, `docs/27` and `docs/28` are
audited and sealed. `docs/25` step 3 is audited, with its two guest runs, and
`docs/22` waits for points 43 and 45 to be sealed (`docs/29` steps 1 and 2). `docs/20` is sealed.
The rebuilt script embeds a static probe (sha256 `5a98d31ec1573b15`); `build_m6_probe.sh --check`
says whether the embedded bytes still match `m6_probe.c`.

## Read before changing anything

- **A harness under `--trap-openat` checks its control arm first,** and measures one open with a
  static binary, so nothing else in the process is trapped (`trap-mode-refuses-directories`). M6's
  first guest run, in Python, measured nothing: trap mode refused directory opens then, and Python
  could not start.
- **`aisme run` can be reproduced on the host for diagnosis.** It is Landlock and seccomp in user
  space, with no BPF, as GATE F2's enforcement lines were run. Anything that loads BPF stays in a
  guest (`I-12`).
- **The reference repositories are not in the tree.** Each citation in `docs/23` and `docs/24`
  carries its commit, so any of them can be cloned again at that commit to check it.
