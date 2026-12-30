---
name: seccomp-notify-end-needs-poll-and-reap
description: Before Linux 6.11 a seccomp supervisor learns that its session ended only through poll's POLLHUP, and only once the target is reaped
type: platform-limit
---

`SECCOMP_IOCTL_NOTIF_RECV` returns when the filter has no user left only from Linux 6.11. Before, it
sleeps for ever, and `poll` on the listener answers `POLLHUP` instead. Until 6.10 a process also stays
in the filter until it is **reaped**, not until it exits. Read in `kernel/seccomp.c` and
`kernel/exit.c` at 6.8, 6.10 and 6.11.

**Why it matters:** a supervisor that receives in a loop and reaps its child afterwards passes every
test on a new kernel and hangs at the end of every session on Ubuntu 24.04 (6.8). The host here is
newer than most of the matrix, so the host cannot show it.

`NOTIF_RECV` also answers `ENOENT` when a target died while held: the kernel does not take back the
count it added. That is one process, not the session.

**How to apply:** poll, then receive; go on after `ENOENT` and `EINTR`; reap the target on another thread
while the loop runs (`next_held` in `crates/aisme-linux/src/seccomp.rs`, `aisme run`). Measure anything
about the notifier's lifetime in the 6.8 guest.

**Source:** `docs/24` point 52, measured in a 6.8 guest: the hang on 2026-12-23, the end on 2026-12-30
