---
name: a-foreign-abi-skips-the-trap
description: A seccomp filter that allows non-native arches is bypassed by an i386 `int 0x80` syscall from an x86-64 process, and x32 shares the native audit arch
type: domain
---

`aisme run --trap-openat`'s filter loads the audit arch first and **allows** anything that is not
the native one (`crates/aisme-linux/src/seccomp.rs`, *"if it is not ours, allow"*). An x86-64
process can still issue i386 syscalls with `int 0x80` wherever the kernel keeps
`CONFIG_IA32_EMULATION=y`, which Ubuntu does. Those arrive with `AUDIT_ARCH_I386` and are never
trapped.

Measured on the host on 2026-12-23 (kernel 7.3), `tools/sensor-study-batch/m6_compat_syscalls.sh`
logic with `--escalate`: the native `openat` was asked and denied; the i386 `open` returned a
descriptor and read the file with **0 asked**; the x32 `openat` returned `ENOSYS` because the kernel
does not build the x32 ABI.

x32 is the other half: it shares `AUDIT_ARCH_X86_64`, so an arch check alone does not stop it. A
filter must mask or reject syscall numbers with bit `0x40000000` set. codex's filter says so in a
comment (`codex-rs/linux-sandbox/src/seccomp.rs`).

**Why it matters:** the escalate class exists because Landlock allows those paths so that the
supervisor can ask. An untrapped open is not denied by Landlock and is not asked, so the class is
decoration for any session that can run 32-bit code, which an agent can write.

**How to apply:** a seccomp filter in this project treats a non-native arch and the x32 bit as deny
or trap, never allow. Test it with a static probe (`m6_probe.c`), not with Python (see
`trap-mode-refuses-directories`). The remedy is `docs/24` point 32.

**Source:** `docs/24` point 32 and measurement M6, measured on the host 2026-12-23
