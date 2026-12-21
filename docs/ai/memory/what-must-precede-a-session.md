---
name: what-must-precede-a-session
description: The daemon's on_session callback runs after the registerSession answer is written, so anything that must happen before the session's command starts belongs inside register_session
type: domain
---

`aisme run` forks the session's command only after it reads the daemon's answer to `registerSession`. That answer is **the** ordering point: whatever the daemon does before writing it has happened before the agent's first syscall.

`serve_connection` calls `on_session` **after** `writeln!(writer, "{answer}")` (`crates/aisme-agentd/src/ipc.rs`). It is the right place for work that may lag the session — releasing its cgroup when it empties — and the wrong place for anything that must precede it. Watching the session in the kernel sensor there would race the agent's first opens, and the opens lost would be the ones made before anyone was looking.

So the kernel watch is written inside `register_session`, before the answer is built, and the answer reports it (`"observed": true|false`, with `"sensor"` naming why not). A daemon with no sensor omits the key: an absent capability is not an unobserved session.

**Source:** `docs/19` point 2, 2026-10-14

Related: [[the-declarer-is-not-an-ancestor]], [[yama-blocks-the-supervisor]]
