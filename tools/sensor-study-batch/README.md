# sensor-study-batch

The measurement batch of `docs/23`, which studies open sensors against AISME's plan. Each
measurement answers one question that a point of that plan rests on. Each is predicted, in
`docs/23` and in the script's own header, before it is run. Each script prints its own verdict:
a check that leaves the comparison to a person is the one that prints PASS while measuring
nothing.

| # | Question | Where it runs | Script |
|---|---|---|---|
| M1 | Does a file opened through `io_uring` reach the sensor? (`docs/23` point 1) | guest, with the AISME binaries | `m1_io_uring.sh` |
| M2 | Can `fmod_ret` on `security_file_open` deny an open without `bpf` in the active LSM list? (point 12) | guest, no AISME binary | `m2_fmod_ret.sh` |
| M3 | Is `F2.WS.04`'s `unexpected BTF type id 45` aya-obj 0.3.0's, or the object's? (point 16) | host: parsing only, no `bpf(2)` call | `m3_parse/` |
| M6 | Does an open made through another syscall ABI (i386 `int 0x80`, x32) escape `aisme run --trap-openat`'s escalate trap? (point 32) | guest, with the AISME binaries | `m6_compat_syscalls.sh`, which embeds `m6_probe.c` |
| M8 | Does each other route to a path (`creat`, `io_uring`, `O_NOFOLLOW` on a link, a directory, a FIFO) behave under `--trap-openat` as the subset says? (points 31, 45, 47, 48, 49) | host: `aisme run` is Landlock and seccomp, no BPF | `trap_probe.c` |

M4, the tracepoint offsets on each kernel, is already measured by `cargo xtask vm probe`. M5, the
initramfs kernel matrix, is measured when `docs/23` point 17 is built, because the measurement is
that build. `docs/23` says why for both.

## Why the guest scripts compile nothing

A cloud image has Python 3, because cloud-init is Python, and it has no compiler or liburing. So:

- **M1** drives `io_uring` with raw syscalls from Python's standard library (`ctypes`, `mmap`), from
  the ABI in `include/uapi/linux/io_uring.h`.
- **M2** finds its attach target by name in `/sys/kernel/btf/vmlinux`, and loads 16 hand-assembled
  instructions with `bpf(2)`. Its result therefore does not depend on which `bpftool` a distribution
  ships: debian-11's can no longer be installed (`xtask/src/vm.rs`, the bpftool step). The 16
  instructions were checked byte for byte against clang's assembly of the same program. The program
  returns `-EACCES` only for a process named `m2-target`, a copy of `cat`, so nothing else on the
  guest is affected. It stays attached only while the script's Python process holds its descriptor.
- **M6** cannot use Python: under `--trap-openat` the supervisor refuses directory opens, and
  Python's importer lists directories, so it cannot start (`docs/24` point 45). Its opens come from
  `m6_probe.c`, a static binary with no libc and no loader, so the measured open is the only one the
  process makes. The guest has no compiler, so `build_m6_probe.sh` builds the probe and embeds it,
  base64, in `m6_compat_syscalls.sh`, and the guest prints its sha256. `build_m6_probe.sh --check`
  says whether the embedded bytes match a fresh build of the source.

## Run

From the repository root. The guest commands follow `I-12`: they run in a disposable VM, never on
the host. The owner runs them.

```bash
cargo xtask build-ebpf                     # M1 needs the current eBPF object in the dist
cargo xtask vm run ubuntu-24.04 --with-dist -- "$(cat tools/sensor-study-batch/m1_io_uring.sh)"
cargo xtask vm run ubuntu-24.04 -- "$(cat tools/sensor-study-batch/m2_fmod_ret.sh)"
cargo xtask vm run debian-11 -- "$(cat tools/sensor-study-batch/m2_fmod_ret.sh)"
cargo xtask vm run ubuntu-20.04 -- "$(cat tools/sensor-study-batch/m2_fmod_ret.sh)"
sh tools/sensor-study-batch/build_m6_probe.sh --check    # the embedded probe matches m6_probe.c
cargo xtask vm run ubuntu-24.04 --with-dist -- "$(cat tools/sensor-study-batch/m6_compat_syscalls.sh)"
cargo +stable run -q --release --manifest-path tools/sensor-study-batch/m3_parse/Cargo.toml -- \
  crates/aisme-ebpf-policy/target/bpfel-unknown-none/release/aisme-ebpf-policy
```

M8 runs on the host, as GATE F2's enforcement lines do: trap mode loads no BPF. One probe per run,
against a daemon started by hand, with the route and the session's `ended:` line read together:

```bash
gcc -O1 -static -Wall -Wextra -Werror -o /tmp/trap-probe tools/sensor-study-batch/trap_probe.c
B=target/x86_64-unknown-linux-gnu/release; W=$(mktemp -d); mkdir -p "$W/wal" "$W/scope"
"$B/aisme-agentd" --run "$W/wal" --serve-ipc "$W/a.sock" > "$W/agentd.log" 2>&1 &
AISME_AGENTD_SOCKET="$W/a.sock" timeout 10 "$B/aisme" run --scope "$W/scope" --trap-openat \
  --escalate "$W/scope/esc-" -- /tmp/trap-probe creat "$W/scope/esc-creat"
```

The other modes are `uring`, `nofollow` (on a symbolic link), `dir` and `fifo` (on a FIFO outside
the escalate prefix, which is the case that reaches the reopen). Each prints `probe: <mode> res=<n>`,
and `aisme run` prints the session's `ended: … delivered, … denied, … asked`.

`m3_parse` is not a workspace member and has its own `[workspace]` table. It needs `cargo +stable`
because aya-obj 0.6 declares `rust-version` 1.98, and the repository pins 1.97.1.

## Verdicts

| Script | Verdicts |
|---|---|
| M1 | `GAP`: the `io_uring` open read the file, and the sensor recorded nothing for it. `COVERED`: the sensor recorded it. `SKIP`: `io_uring` is unavailable, or its open failed. `FAIL`: the control open was not sensed. |
| M2 | `DENIES`: `m2-target` refused while attached, `cat` not, and both read again once detached. `LOADS, DOES NOT DENY`. `REFUSED at load` or `REFUSED at attach`, with errno and the verifier's last lines. `INCONCLUSIVE`: a control failed. |
| M3 | one line per aya-obj version: `parsed`, with its maps, or `ERROR` with the full error chain |
| M6 | the native control first: `TRAPPED` (the supervisor was asked) or not. When it is not, i386 and x32 are `INCONCLUSIVE`, because the harness failed, not the ABI. Otherwise one line per ABI: `TRAPPED`, `BYPASS` (a descriptor with 0 asked), `REFUSED` (a negative `res`: the filter or the kernel refused the ABI), `CRASHED` (no result line) |

## Exit codes

The guest scripts always exit 0, because `vm run` reports the guest's output and the verdict is the
line. `m3-parse` exits 0 when both parses ran, whatever they said, and 2 on a usage or read error.
`build_m6_probe.sh` exits 0 when it embedded the probe or, with `--check`, when the embedded probe
matches; 1 when `--check` finds a difference; 2 without `gcc` or outside the repository.
