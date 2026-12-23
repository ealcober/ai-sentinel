---
name: io-uring-skips-syscall-tracepoints
description: A file opened with io_uring IORING_OP_OPENAT produces no sys_enter_openat event, so the sensor records nothing for it
type: platform-limit
---

The sensor observes files at the `openat`/`openat2` syscall tracepoints (`F3.OB.03`). An `io_uring`
submission opens a file without entering the `openat` syscall. It does not enter the seccomp filter
either.

Measured in a guest on 2026-12-23 (ubuntu-24.04, kernel 6.8, `io_uring_disabled` 0) with
`tools/sensor-study-batch/m1_io_uring.sh`: inside an `aisme run` session with the sensor attached,
the `openat` control produced 1 WAL event, and the `io_uring` open returned descriptor 6, read the
file, and produced **0** events. The kernel dropped nothing.

**Why it matters:** a session can read a file that the record never shows, and under
`--trap-openat` an escalate-class open through `io_uring` is not asked.

**How to apply:** do not treat syscall tracepoints as complete file coverage. The remedies are
`docs/23` point 2 (observe at `security_file_open`, which every route passes) and `docs/24` point 31
(deny the `io_uring` syscalls in a session's filter, as codex's sandbox does). Raw `io_uring` from
Python's standard library is enough to test it in a cloud image, outside trap mode.

**Source:** `docs/23` point 1 and measurement M1, measured in a guest 2026-12-23
