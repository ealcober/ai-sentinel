# sensor-preconditions

The measurement batch that established, on the owner's host, what the reference recording needs
before it may load the sensor (`docs/20` points 3 and 4; M2 and M3 there). It is kept as the record
of exactly what was run, and to rerun M2 on a new kernel.

**M3 loads a BPF program on the host**, which only ADR-10's amendment, ADR-11 and ADR-14 permit, and only
for the reference recording. Those ADRs are expired or spent, so M3 refuses once the reference trace is
sealed (`docs/20` point 13); a further load needs a new ADR (`I-12`). It is not a test and no gate runs it.

## What it measures

| Step | Measures | Result on 7.2.15 (`docs/20`) |
|---|---|---|
| M2 | The `sys_enter_openat` and `sys_exit_openat` format files: the offsets the BPF program compiles in (`filename` 24, `flags` 32, `mode` 40; `ret` 16) | as compiled |
| M3a | The daemon as your uid with ambient `CAP_BPF` and `CAP_PERFMON` only | refused: `tracefs not found` (tracefs is root-only) |
| M3b | The same plus `CAP_DAC_READ_SEARCH`, then one trivial session and one declaration | attached; the session registered; the WAL held `FileOpen` and `ToolCall` records |

## Run it

```bash
tools/sensor-preconditions/m-batch.sh            # M2, and M3 while no trace is sealed; asks for sudo once
SKIP_M2=1 tools/sensor-preconditions/m-batch.sh  # skip the format files
ONLY_M3B=1 tools/sensor-preconditions/m-batch.sh # only the capability set that works
```

It runs as your user, and `sudo` is used for exactly two things: reading the format files, and
starting the daemon through `setpriv`, which drops back to your uid. It needs the debug binaries
built first (`cargo xtask build-ebpf && cargo build`). Its output is teed to
`${TMPDIR:-/tmp}/aisme-m-batch/m-batch.out`.
