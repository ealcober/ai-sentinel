---
name: trap-mode-refuses-directories
description: Under `aisme run --trap-openat` the supervisor refuses read-only directory opens, so Python, ls and find cannot run there; use a static probe for any harness
type: domain
---

The supervisor reproduces one shape of `openat` and refuses every other, naming the flag
(`crates/aisme-linux/src/seccomp.rs`, `reproducible`). `O_DIRECTORY` is refused even read-only.
Measured on the host on 2026-12-23:

| Command under `--trap-openat` | Result |
|---|---|
| `cat /etc/hostname` | exit 0, 4 delivered, 0 denied |
| `ls /etc` | exit 2, one `O_DIRECTORY` denial |
| `find /etc/ssl -maxdepth 1` | exit 1, one `O_DIRECTORY` denial |
| `python3 -I -c pass` | exit 1, `Fatal Python error: Failed to import encodings module` |

Python's importer lists directories, so it cannot start. A redirect such as `> /dev/null` inside the
session also fails, because every write is refused.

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
- The remedy is `docs/24` point 45.

**Source:** `docs/24` point 45, measured on the host 2026-12-23
