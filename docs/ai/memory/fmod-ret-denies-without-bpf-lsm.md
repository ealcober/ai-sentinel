---
name: fmod-ret-denies-without-bpf-lsm
description: An fmod_ret program on security_file_open denies opens on 5.10 and 6.8 without `bpf` in the active LSM list and without a reboot; 5.4 refuses it
type: platform-limit
---

BPF-LSM programs need `bpf` in the active LSM list, which needs `lsm=...,bpf` on the kernel command
line and a reboot (`H-16`). An `fmod_ret` program on a `security_` function is a different program
type (`BPF_PROG_TYPE_TRACING`, `BPF_MODIFY_RETURN`), and it does not need that.

Measured in guests on 2026-12-23 with `tools/sensor-study-batch/m2_fmod_ret.sh`, a program that
returns `-EACCES` only for one command name:

| Kernel | Active LSM list | `CONFIG_BPF_LSM` | Result |
|---|---|---|---|
| 6.8 (ubuntu-24.04) | no `bpf` | y | denies while attached, others unaffected, restored when detached |
| 5.10 (debian-11) | no `bpf` | y | same |
| 5.4 (ubuntu-20.04) | no `bpf` | not set | refused at load, `EINVAL` |

**Why it matters:** L2 can then deny in the kernel, on the kernel-resolved `struct file`, with no
reboot. That changes the tier model of plan §2.2.1, so `docs/23` point 12 goes to an ADR.

**How to apply:** do not cite this as proven beyond what was measured. Two things are open: whether
a kernel built without `CONFIG_BPF_LSM` accepts it, and the exact errno a static target receives
(the measured denial hit the dynamic loader's open of `libc.so.6`). Both come before the ADR.

**Source:** `docs/23` point 12 and measurement M2, measured in guests 2026-12-23
