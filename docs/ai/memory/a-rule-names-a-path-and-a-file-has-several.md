---
name: a-rule-names-a-path-and-a-file-has-several
description: A path rule holds only if the session cannot rename the file and the rule is compared in canonical form; both sides have to be made true
type: domain
---

The supervisor judges an open by its **canonical path**. That closes every spelling of one name, and
leaves two ways for a rule to stop applying in silence:

- **The file gets another name.** `link`, `rename` and their variants act on a file inside the write
  scope. Landlock stops a move between directories, because it never grants
  `LANDLOCK_ACCESS_FS_REFER`, and says nothing within one. Trap mode refuses the five calls in its
  filter (`REFUSED_EPERM`, `crates/aisme-linux/src/seccomp.rs`).
- **The rule has another name.** What the operator writes goes through symbolic links; an open never
  does. The daemon resolves the rule's side at registration (`resolved_path`,
  `cover_link_targets`, `crates/aisme-agentd/src/ipc.rs`).

**Why it matters:** a rule that cannot match looks exactly like a rule that had nothing to match.

**How to apply:** whoever compares two paths brings both to canonical form, and widens only rules that
restrict. A test of a path rule needs a control that shows the rule firing, and one run with the path
reached through a link. Counting hard links is no substitute: 14 768 of 22 765 files in this
repository's `target/` have more than one name.

**Source:** `docs/26`, measured on the host 2026-12-30
