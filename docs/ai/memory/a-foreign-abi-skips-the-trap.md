---
name: a-foreign-abi-skips-the-trap
description: A seccomp filter must refuse non-native arches and the x32 bit; allowed, an i386 `int 0x80` open bypassed aisme run's escalate trap, and x32 shares the native audit arch
type: domain
---

`aisme run --trap-openat`'s filter loads the audit arch first and **refuses** anything that is not
the native one with `ENOSYS`, then refuses syscall numbers with the x32 bit the same way
(`crates/aisme-linux/src/seccomp.rs`, `filter_program`). An x86-64 process can still issue i386
syscalls with `int 0x80` wherever the kernel keeps `CONFIG_IA32_EMULATION=y`, which Ubuntu does, and
those arrive with `AUDIT_ARCH_I386` and i386's numbers. A 32-bit or x32 program therefore cannot run
under trap mode.

Measured on the host on 2026-12-23 (kernel 7.3) with `tools/sensor-study-batch/m6_compat_syscalls.sh`
and `--escalate`, against a filter that allowed a foreign arch: the native `openat` was asked and
denied; the i386 `open` returned a descriptor and read the file with **0 asked**. With the filter
that refuses it: native `TRAPPED`, i386 and x32 `REFUSED (res -38)`.

x32 is the other half: it shares `AUDIT_ARCH_X86_64`, so an arch check alone does not stop it. A
filter must mask or reject syscall numbers with bit `0x40000000` set. codex's filter says so in a
comment (`codex-rs/linux-sandbox/src/seccomp.rs`).

**Why it matters:** the escalate class exists because Landlock allows those paths so that the
supervisor can ask. An untrapped open is not denied by Landlock and is not asked, so the class is
decoration for any session that can run 32-bit code, which an agent can write.

**How to apply:** a seccomp filter in this project treats a non-native arch and the x32 bit as deny
or trap, never allow, and a list of trapped syscalls is checked against the kernel's syscall table
(`creat` was missing from this one: `docs/24` point 47). Test it with a static probe (`m6_probe.c`),
and check the native control arm first.

**Source:** `docs/24` point 32 and measurement M6, measured on the host 2026-12-23
