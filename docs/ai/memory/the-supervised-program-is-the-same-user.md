---
name: the-supervised-program-is-the-same-user
description: Uid, session id and session cgroup do not tell a supervised program from its supervisor; the registering connection does
type: domain
---

`SO_PEERCRED` gives the same uid for `aisme run` and for the program it runs. The program reads its
session id in `/proc/self/cgroup`, and `aisme run` joins the session's cgroup before it registers, so
being inside one says nothing either; which one it is inside says the only id it may register. What tells them apart is the connection that sent
`registerSession`: it precedes the command, it is close-on-exec, and an id registers once.

**Why it matters:** the user alone does not say who is asking.

**How to apply:** a new method that changes what governs a session, or writes its record, checks
`Ancillary::supervises` (`crates/aisme-agentd/src/ipc.rs`) or requires `HumanPrincipal`. Its test calls it
as the agent, with the supervisor's own call as the control. And a name the program chose is printed with
`{:?}`, never raw.

**Source:** `docs/27`, measured on the host 2026-12-30
