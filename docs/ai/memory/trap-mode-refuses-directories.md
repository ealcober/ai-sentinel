---
name: trap-mode-refuses-directories
description: A harness under `aisme run --trap-openat` checks its control arm first and uses a static probe, because a refused shape can keep the harness itself from starting
type: domain
---

The supervisor reproduces the open flags in an allowlist and refuses every other bit, naming the
flag (`crates/aisme-linux/src/seccomp.rs`, `reproducible`). A read-only `O_DIRECTORY` open is in the
allowlist (`docs/24` point 45). When it was refused, measured on the host on 2026-12-23:

| Command under `--trap-openat` | Result |
|---|---|
| `cat /etc/hostname` | exit 0, 4 delivered, 0 denied |
| `ls /etc` | exit 2, one `O_DIRECTORY` denial |
| `find /etc/ssl -maxdepth 1` | exit 1, one `O_DIRECTORY` denial |
| `python3 -I -c pass` | exit 1, `Fatal Python error: Failed to import encodings module` |

Python's importer lists directories, so it could not start. With directories reproduced, the same
commands exit 0. A redirect such as `> /dev/null` inside the session still fails, because every
write is refused, and so does an open of a FIFO without `O_NONBLOCK` (`docs/24` point 48).

**Why it matters:** a harness written in Python fails in every arm, the control included, and
prints denials that look like the thing being measured. `docs/24` M6's first guest run printed three
verdicts that measured nothing for this reason.

**How to apply:**
- A measurement under trap mode uses a static binary with no libc and no loader, as
  `tools/sensor-study-batch/m6_probe.c` does, so the measured open is the only one.
- Check the control arm before reading the others. A control that is not trapped means the harness
  failed, not the thing under test.
- `aisme run` is Landlock and seccomp in user space, with no BPF, so it can be reproduced on the
  host for diagnosis, as GATE F2's enforcement lines were.
- Trap mode runs native 64-bit programs only (`a-foreign-abi-skips-the-trap`).

**Source:** `docs/24` point 45, measured on the host 2026-12-23
