# Plan — the names of a file: a rule that names a path holds whatever the file is called

**Written 2026-12-30.** Trap mode (`aisme run --trap-openat`) decides on a path. The supervisor
locates the file first and decides on its canonical path, so a symbolic link, a `..` or `/proc/self/fd`
changes nothing (`I-28`). This plan covers what that leaves: the program changing the file's name,
the operator writing a rule by a name that is not the canonical one, and a protected file that is a
link to somewhere else. In all three, the rule does not apply and nothing says so.

**Numbering.** Points are this file's own. Two open points of the same area stay where they were
written: `docs/24` point 51 (the commit gate runs no tests) and point 54 (a process that outlives its
parent is refused every open).

## Measurements this plan rests on

Host, kernel 7.3, 2026-12-30, the release binaries of `5687d0c`. `aisme run` is Landlock and seccomp in
user space, with no BPF, so `I-12` admits it. The predictions were written before the run and held.
`deny` is a daemon policy with that verdict; `escalate` is `--escalate` with nobody to answer.

| What the program does to a protected file, inside the write scope | `escalate` | `deny` | With point 1's filter |
|---|---|---|---|
| Opens it by its name (control) | refused, 1 asked | refused | refused, 1 asked |
| `link` to another name in the same directory | **read, 0 asked** | **read** | `EPERM` |
| `linkat` through an `open_tree` descriptor | **read, 0 asked** | **read** | `EPERM` |
| `rename` in the same directory | **read, 0 asked** | **read** | `EPERM` |
| `renameat2` with `RENAME_EXCHANGE` | **read, 0 asked** | **read** | `EPERM` |
| `rename` of the directory that holds it | **read, 0 asked** | **read** | `EPERM` |
| `link` or `rename` into another directory, or from outside the scope | `EXDEV` | `EXDEV` | `EPERM` |
| Symbolic link to it | refused, 1 asked | refused | refused, 1 asked |
| `open_tree`, `unlink`, then `/proc/self/fd/N` | refused | refused | refused |
| Bind mount in a user namespace | `EPERM` | `EPERM` | `EPERM` |
| A hard link that existed before the session | **read, 0 asked** | **read** | **read** (point 4) |

`EXDEV` is Landlock: moving or linking across directories needs `LANDLOCK_ACCESS_FS_REFER`, which every
ruleset denies unless it grants it, and AISME's does not (`crates/aisme-linux/src/landlock.rs`).

| How the operator wrote the rule | Result |
|---|---|
| `deny` under `${workspace}`, `--scope` given by its canonical path | refused |
| The same rule, `--scope` given through a symbolic link | **read** |
| `--escalate` with a prefix that goes through a symbolic link | **read, 0 asked** |
| `deny` on `<link>/**`, where `<link>` is a symbolic link; opened as `<link>/f` | **read** |
| The same rule; opened by the canonical path | **read** |
| `deny` on `<dir>`, a real directory whose file `f` is a symbolic link; opened by either name | **read** |
| `--escalate <dir>/`, the same directory; opened by either name | **read, 0 asked** |

Benign programs with and without point 1's filter, same exit code and same output: `ls`, `git status`,
`git log`, `git diff`, `python3` with a subprocess, `node -e`, `cargo --version`, `grep -r`, `mkdir`.
`mv` fails with the filter. The `git` commands exit 128 in trap mode either way.

**With points 1–3 and 5 implemented,** the same runs on the same host: every row of the first table marked
*read* answers `EPERM`, except the last, and every row of the second is refused, or asked under
`--escalate`.

---

## Point 1 — A program renames or links a protected file and opens it by the new name

**Estado:** AUDITADO

**1. Challenge.** Four ways to close it, compared:
- **Refuse the syscalls that give an existing file another name,** in the filter: `link`, `linkat`,
  `rename`, `renameat`, `renameat2`. Trap mode already refuses every open for writing, so the save
  pattern that needs a rename, a temporary file moved over the old one, cannot get that far today.
- **Trap them and decide on both names.** The supervisor is not confined by Landlock, so it would have
  to enforce the scope itself before renaming for the caller. It is the right design once trap mode
  reproduces writes, and too much for what exists.
- **Ask about any file with more than one name.** In this repository's `target/`, 14 768 of 22 765 files
  have one. It also misses renames.
- **Remember the inodes of the protected class.** A glob such as `**/.env` needs a walk of the disk at
  the start of each session, and a file created later is not in it.

The first is taken.
- **Harm today:** yes, measured: `deny` and `escalate` rules alike. Only inside the write scope, and only
  with `--trap-openat`; without it nothing decides on reads. **Bias:** optimistic. **Falsified by:** any
  row of the first table marked *read* being refused by the binaries of `5687d0c`.

**2. Verification.** Safe: refused in the kernel, before the call acts. `I-28`: nothing is resolved twice.
`I-19`: the README names the cost. The filter covers a kernel without Landlock too, where the `EXDEV`
rows would not hold. The foreign ABIs and `io_uring`, which also rename and link, are refused already.

**3. Implementation.** `crates/aisme-linux/src/seccomp.rs`:
- `REFUSED_EPERM` gains the five numbers. `SYS_link` and `SYS_rename` do not exist on aarch64, so the
  list is split by `cfg(target_arch)`, as `TRAPPED` is. `filter_program` computes its jumps from the
  lists and does not change.
- `REFUSED_EPERM`'s comment gives the second reason beside `io_uring`'s, and `filter_program`'s and
  `install_openat_filter`'s say *"`io_uring` and every call that renames or links a file"*.
- `EPERM`, not `EXDEV`: `mv` answers `EXDEV` by copying, which ends in a refused write and a worse message.

**4. Tests.**
- Extended: `the_filter_program_decides_by_arch_and_number` expects `EPERM` for the five.
- New, supervised child, `aisme-linux`: `a_protected_file_keeps_its_name`. Each call on a file in the
  child's own directory returns `EPERM`, the file keeps its name, and the supervisor is not woken.
- New, `crates/aisme-cli/tests/session.rs`: `a_rule_holds_after_the_program_tries_to_rename_the_file`,
  with a `deny` policy: `ln` and `mv` fail and the content is never printed.
- `trap_probe.c` gains the routes `link`, `rename`, `rename-dir` and `exchange`, and `m8_trap_host.sh`
  runs them, each expecting the call's `EPERM`.
- **Acceptance:** `cargo test --workspace` passes, and `m8_trap_host.sh` prints `M8: PASS`; with the
  binaries of `5687d0c` it prints `FAIL` on the four new routes.
- **Measured 2026-12-30:** both, as written. With the five calls allowed, the two `aisme-linux` tests and
  the session test turn red.

**5. Documentation.** README, the trap-mode paragraph: *"refuses … and every rename and hard link"*.
CHANGELOG, *Security*. The Notes of the `F3.EN.12` row gain one sentence: when the supervisor
reproduces writes, a rename needs a supervised route that decides on both names, because editors save
that way. The comments above are rewritten and declared in the commit.

## Point 2 — `${workspace}`, `${home}` and `--escalate` are compared as they were spelled

**Estado:** AUDITADO

**1. Challenge.** The open is judged by its canonical path and the rule by the operator's spelling. A
project opened through a symbolic link is ordinary, and so is a `/home` that is itself a link. The
daemon is the one place where the three values meet, so it resolves them there, once, at
registration. Doing it in `aisme run` would leave any other client with the same defect.
- **Harm today:** yes, measured for `${workspace}` and `--escalate`; `${home}` is the same code path,
  reasoned. **Bias:** optimistic for `deny` and `escalate` rules, conservative for `allow` rules.
  **Falsified by:** the second row of the second table refusing the open.

**2. Verification.** Safe: the paths come from the operator and from the user database, never from the
agent. A path that cannot be resolved keeps its spelling, and the daemon says so on stderr: an absence
leaves a trace. The supervisor and the daemon see the same filesystem, since the session has no mount
namespace of its own.

**3. Implementation.** `crates/aisme-agentd/src/ipc.rs`:
- `resolved_path` takes a literal path, resolves the longest ancestor that exists with
  `std::fs::canonicalize`, and puts the rest back unchanged. `None` when the result is the same.
- `resolved_pattern` does the same for a glob, up to the last `/` before its first wildcard. The two are
  apart because `[` is an ordinary character in a path and opens a class in a glob: a target that
  holds one is not written into a pattern, and the daemon says so on stderr.
- `compile_for_session` binds `workspace` and `home` to their resolved form.
- `register_session` keeps each `escalate` prefix and adds its resolved form when it differs. Adding only
  asks more.

`crates/aisme-cli/src/run.rs`: `parse` refuses an `--escalate` prefix that is not absolute. A relative one
is compared with absolute paths and matches nothing.

**4. Tests.**
- New in `ipc.rs`: `a_spelling_is_resolved_and_what_it_means_is_kept`, over a scratch directory: a link in
  the middle, at the end, to the root, a prefix that ends mid-name (`…/link/esc-`), a glob, a path with
  no link, and a target whose name holds `[`.
- New in `ipc.rs`: `a_linked_workspace_is_still_the_exception_it_was_written_as`. Point 3 covers a `deny`
  rule by itself, so an `except` on `${workspace}` is where the binding alone decides.
- New, `session.rs`: `a_workspace_reached_through_a_link_keeps_its_rules` and
  `an_escalate_prefix_through_a_link_still_asks`.
- New in `run.rs`: `a_relative_escalate_prefix_is_refused`.
- **Acceptance:** those tests pass, and each is red with the binding, or the prefix, left as spelled;
  `a_workspace_reached_through_a_link_keeps_its_rules` is red only with point 3 undone too.
- **Measured 2026-12-30:** as written.

**5. Documentation.** CHANGELOG, *Security*. The usage line and README say `--escalate` takes an absolute
prefix. The comment on `${workspace}` in `run.rs` says the daemon resolves it.

## Point 3 — A rule whose own path is a symbolic link matches nothing

**Estado:** AUDITADO

**1. Challenge.** `~/.aws` kept in a dotfiles directory is a link, and the skeleton policy names
`${home}/.aws/**`. No open can match that rule, by either name. Refusing such a policy would turn a
common setup into a failure to start, and a warning alone leaves the file unprotected. The rule keeps
what it says and also covers what it points to.
- **Harm today:** yes, measured with a `deny` rule. **Bias:** optimistic. **Falsified by:** the fourth
  row of the second table refusing the open.

**2. Verification.** Safe, in one direction only: the resolved form is added to `deny` and `escalate` rules.
An `allow` rule, and any `except`, stays as written, because widening either permits more. The form is
taken at registration. A session that points the link elsewhere later does not uncover the first
target.

**3. Implementation.** `compile_for_session`, after `compile`: for each rule whose verdict is `Deny` or
`Escalate`, each `Term::PathUnder` gains `resolved_path` of its values and each `Term::PathGlob`
`resolved_pattern`, then is sorted and deduplicated, which is the canonical order `compile` promises
(`cover_link_targets`). `aisme-core` does not
change: resolving a path is I/O, and L1 has none.

**4. Tests.**
- New, `session.rs`: `a_rule_that_names_a_link_covers_its_target`, by both names, with `deny`.
- New in `ipc.rs`: `an_allow_rule_and_an_except_are_not_widened`.
- **Acceptance:** both pass, and the first is red with the added form removed.
- **Measured 2026-12-30:** as written, and the second is red when an `allow` rule is widened.

**5. Documentation.** CHANGELOG, *Security*. The header of `deploy/policy/skeleton.aisme` says what a rule
on a link covers.

## Point 4 — A name the file already had is another path, and the README says so

**Estado:** AUDITADO

**1. Challenge.** A hard link made before the session is a second canonical path of the same file, and a
rule names paths. Point 1 stops a session from making one. Asking about every file with several names
is ruled out by point 1's count.
- **Harm today:** only where such a link already exists inside what the agent can read. **Bias:**
  optimistic. **Falsified by:** the last row of the first table being refused.

**2. Verification.** It is a stated limit, not a fix (`I-19`): the product does not imply a protection it does
not have.

**3. Implementation.** None in code.

**4. Tests.** None: there is no behaviour to pin. **Acceptance:** the README carries the sentence.

**5. Documentation.** README, the trap-mode paragraph: *"A rule names paths: a file that already had
another name when the session started is judged by the name it is opened with."*

## Point 5 — A file inside a protected directory is a symbolic link to somewhere else

**Estado:** AUDITADO

**1. Challenge.** `~/.aws` is a real directory and `~/.aws/credentials` is a link into a dotfiles
directory. The open is judged as the target, which `${home}/.aws/**` does not name. Three ways to close it:
- **Judge both names of an open.** The supervisor would have to report every link it crossed, and the
  file would still be read by its canonical name.
- **Refuse a policy whose directory holds a link.** It turns a common setup into a failure to start.
- **Search the directory once, when the session registers,** and add what its links lead to. Taken: the
  rule already gains its own target there (point 3).
- **Harm today:** yes, measured, for `deny` and `--escalate`. **Bias:** optimistic. **Falsified by:** the
  last two rows of the second table being refused by the binaries of `df48855`.

**2. Verification.** Safe, in one direction only, as in point 3: only `deny` and `escalate` widen. What it
must not do is block ordinary programs, so four targets are not followed: a device (a masked `systemd`
unit is a link to `/dev/null`), what the system installs (`/usr` and its like: on the host, `~/.local` has
four links into it), a directory that contains the one the link is in or the one the rule names, and one
that does not exist. The links in `/proc` are not followed either: they lead to whatever a process uses.
A link the rule's `except` names is left alone. An `except` on a path below a linked directory is not
carried over to the target, which refuses more. The search does not leave its filesystem, except through
a link. Each value of a rule reads at most 10 000 entries and gains at most 256 values, because every open
is compared with each and a session can leave links for the next one. Every link not followed is reported
on stderr, with its name quoted, except a device, one the `except` names and one the rule already covers.

**Limits, stated:** a pattern with no directory, such as `**/.env`, is not searched. The links are the
ones there when the session registers. A target whose name holds `*`, `?` or `[` cannot be written in a
glob, so a `path_glob` rule does not cover it (point 2). A link left in a protected directory of the
workspace makes the next session refuse what it leads to: more is refused, never less.

**3. Implementation.** `crates/aisme-agentd/src/links.rs`, new: `values_behind` takes one value of a rule and
returns those to add. `Names` says how a value names files: `path_under`, `path_glob` or an `--escalate`
prefix. A linked directory keeps what is left of the glob: `kept/*/*.pem` through `kept/dir` gives
`<target>/*.pem`. In `ipc.rs`, `cover_link_targets` calls it for each value and `escalate_prefixes` for each
prefix.

**4. Tests.**
- New in `links.rs`: `a_linked_file_and_a_linked_directory_are_covered_by_every_kind_of_rule`,
  `a_link_inside_what_a_link_leads_to_is_followed_and_a_loop_ends`,
  `a_directory_is_followed_after_one_of_its_files`,
  `a_directory_full_of_links_adds_a_bounded_number`,
  `the_links_of_a_process_are_not_followed`,
  `what_would_block_ordinary_programs_is_not_followed` and
  `the_search_is_bounded_and_takes_the_nearest_first`.
- New, `session.rs`: `a_file_linked_into_a_protected_directory_is_protected`, by both names, with `deny` and
  with `--escalate`, and a file beside the target that is still read.
- **Acceptance:** `cargo test --workspace` passes, and those tests turn red with each of these undone: the
  search for a rule, the search for a prefix, the `except`, the device, the system's files, `/proc`, the
  bound on values, the enclosing directory, and the links behind a link.
- **Measured 2026-12-30:** as written, 470 passed. A protected directory with 9 000 links to as many files
  holds a registration for 0.04 s, and 23 s without the bound on values. Predicted under 0.5 s for a rule on a whole home, whose
  search reaches the bound; measured 0.7 s the first time and 0.09 s the second, in a debug build. A
  directory such as `~/.ssh` takes under 1 ms.

**5. Documentation.** README, the trap-mode paragraph. CHANGELOG, *Security*. The header of
`deploy/policy/skeleton.aisme`.

---

## Order

1. Points 2 and 3 share `resolved_path`, so 2, then 3; 1 is independent; 4 goes with the README text.
2. Points 1–4 are implemented in one run and one commit, with this file, and point 5 in the next. `docs/25` places it before its
   step 3, because a rule that fails silently comes first.
3. A guest run is not needed for acceptance: nothing here depends on the kernel's version beyond what M6
   and M8 cover. The next guest run carries M6 as it is.

## Register of claims not verified

1. That `${home}` through a linked `/home` fails as `${workspace}` does. Reasoned from
   `compile_for_session`; not measured, because it needs another user database entry.
2. ~~That the kernel-side lowering of a policy is not reached by `compile_for_session`'s result.~~
   **Read:** the result goes to `SessionFacts` and `decideOpen` alone, and `lower` has no caller in
   `aisme-agentd`. Whoever connects the two checks the longer lists against the lowering's budget.
3. That no program of the benign corpus renames in trap mode. The nine above were run; the corpus was not.
4. That the aarch64 filter builds: its list is written, and no aarch64 build was made, as in `docs/24`
   register item 17.

## Audit seal (challenge-revision), 2026-12-30

- **State:** sealed and audited.
- **Scope:** points 1 to 5, implemented in `df48855` and `f754723`. The seal says that a rule holds
  whatever the file is called; it says nothing about other ways around trap mode.
- **Files audited:** `crates/aisme-linux/src/seccomp.rs`, `crates/aisme-agentd/src/ipc.rs`,
  `crates/aisme-agentd/src/links.rs`, `crates/aisme-cli/src/run.rs`, `crates/aisme-cli/src/main.rs`,
  `crates/aisme-cli/tests/session.rs`, `deploy/policy/skeleton.aisme`, `README.md`,
  `tools/sensor-study-batch/`.
- **Symbols and their callers,** in `crates/aisme-agentd/src/ipc.rs` unless named:
  - `REFUSED_EPERM` (`seccomp.rs`) -> `filter_program`;
  - `resolved_path` -> `resolved_pattern`, `compile_for_session`, `cover_link_targets`, `escalate_prefixes`;
  - `cover_link_targets` -> `compile_for_session` -> `register_session`;
  - `escalate_prefixes` -> `register_session`;
  - `values_behind` (`links.rs`) -> `cover_link_targets` and `escalate_prefixes`;
  - `parse` (`run.rs`) -> refuses a relative `--escalate`.
- **What the audit corrected,** all in point 5: a linked file hid the link to its directory; links in `/proc`
  and links into the system were followed; the number of values had no bound; names were printed raw.
- **Technical verification:** `cargo test --workspace` 470 passed, 0 failed; clippy 0 warnings; `cargo fmt`,
  `verify-docs`, `verify-layering`, `test-skeleton` and `secret-scan` pass; M8 on the host `PASS`. Thirteen
  reversals, at least one for each of points 1, 2, 3 and 5, turn the tests the plan names red. Point 4 is text.
- **Constraints a later change keeps:**
  - no call gives an existing file another name in trap mode, unless both names are decided on;
  - a rule and an open are compared in canonical form;
  - only `deny` and `escalate` rules widen, never an `allow` or an `except`;
  - what a session can leave on disk adds a bounded amount of work to the next registration.
