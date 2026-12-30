# Plan — who speaks for a session, and what a file name can print

**Written 2026-12-30.** The daemon's control socket authorizes by user, and the supervised program runs
as the same user as its supervisor. This plan covers what follows from that in trap mode
(`aisme run --trap-openat`): a program that registers its own session again, and one that asks in its
supervisor's place. It also covers the two places where a file name, which the program chooses, is
printed to a person: the permission prompt and the log viewer.

**Numbering.** Points are this file's own.

## Measurements this plan rests on

Host, kernel 7.3, 2026-12-30, release binaries. `aisme run` is Landlock and seccomp in user space, with
no BPF, so `I-12` admits it. The predictions were written before the run and held.

| What the supervised program does | `f754723` | With this plan |
|---|---|---|
| Opens a file under `--escalate`, answered *deny* (control) | refused, asked | refused, asked |
| Reads its session id in `/proc/self/cgroup`, sends `registerSession` with it and `"escalate":[]` | `accepted` | `this session is already registered` |
| Opens the same file again | **read, 0 asked** | refused, asked |
| Opens a file named `kept`, line break, `FAKE: allowed`, `ESC[31m`; the prompt shows | **two lines, the second in red** | one quoted line, `kept\nFAKE: allowed\u{1b}[31m` |

---

## Point 1 — A session id registers once

**Estado:** IMPLEMENTADO

**1. Challenge.** `register_session` stored what the caller declared under the id it gave, replacing what
was there, and the rules a session runs under are part of it.
- **Refusing callers inside a session cgroup** does not work: `aisme run` joins the session's cgroup
  before it registers, so the supervisor is inside it by construction.
- **A secret handed to the supervisor** adds a thing to keep secret from a program with the same user.
- **Refusing an id that is registered** needs neither. The id is 64 random bits and the registration
  precedes the command, so the supervisor is always first.
- **Harm today:** yes, measured: a program drops its `--escalate` prefixes. Read in the source, not run:
  with a daemon policy, it has it compiled again with a `${workspace}` it chooses. **Bias:** optimistic. **Falsified by:** a second registration
  answered `accepted`, or a verdict that changes after one.

**2. Verification.** The check and the insertion share one lock (`keep_facts`), so two registrations
cannot both be first. A refused one reaches neither the sensor nor `on_session`. A restarted daemon has
no sessions, and the old supervisor's connection is gone with it: every open it asks about is denied.

**3. Implementation.** `crates/aisme-agentd/src/ipc.rs`: `keep_facts` refuses an occupied id, and a table
it cannot lock. `checked_session_cgroup` takes the id and requires the last component to be
`aisme-<that id>`: the sensor attributes by cgroup, so a new id on an existing session's directory would
take over that session's events.

**4. Tests.** `a_session_id_registers_once_and_the_second_changes_nothing`; one more row in
`a_cgroup_that_is_not_a_session_directory_is_refused_and_named`; and, end to end,
`a_supervised_program_cannot_speak_for_its_supervisor` (`crates/aisme-cli/tests/session.rs`), which is
also the program that tries. **Acceptance:** `cargo test -p aisme-agentd -p aisme-cli` passes, and with
the refusal undone those three fail.

**5. Documentation.** Plan Annex I, the `registerSession` row. `Method::idempotent`'s comment.

## Point 2 — Only the connection that registered a session asks for it

**Estado:** IMPLEMENTADO

**1. Challenge.** `decideOpen` answered any local caller. An answer grants nothing, because the
supervisor delivers the descriptor, but the call writes a `FileOpen` with the pid and path the caller
gives, and can put a question on the user's terminal. The caller's pid would identify the supervisor,
and reads 0 for a peer in a pid namespace the daemon cannot see. The connection has no such case, and
`aisme run` holds one for the whole session.
- **Harm today:** a forged record; read in the source and held by the test, not run as an attack.
  **Bias:** optimistic: a record nobody can trust reads as evidence. **Falsified by:** an open recorded
  from a second connection.

**2. Verification.** `UnixStream` is close-on-exec, so the command does not inherit the connection.

**3. Implementation.** `Ancillary::supervises` carries the session its connection registered;
`serve_connection` sets it and `decide_open` compares it before it records anything.

**4. Tests.** `only_the_registering_connection_may_ask_and_another_leaves_no_record`, with the
registering connection as its control. `a_blocked_adjudication_does_not_freeze_the_daemon` registers over
its own connection. **Acceptance:** both pass, and with the comparison undone the first fails.

**5. Documentation.** Plan Annex I, the `decideOpen` row.

## Point 3 — A file name cannot write on the permission prompt

**Estado:** IMPLEMENTADO

**1. Challenge.** The prompt printed the path raw, so a name with a line break or a terminal sequence
wrote on the screen where a person was deciding. Escaping in the caller would leave the next caller
exposed; `TerminalAdjudicator::prompt` and `notify` are where every summary is printed.
- **Harm today:** yes, measured on a pty. **Bias:** optimistic: it can make a *deny* look decided, or
  hide what is asked. **Falsified by:** a name that adds a line or a control character to the prompt.

**2. Verification.** `{:?}` escapes control characters, line separators and bidirectional marks, and
keeps accented letters. The quotes show where the name ends. The declared intent was already printed so.

**3. Implementation.** `crates/aisme-agentd/src/terminal.rs`: `{:?}` in both places.

**4. Tests.** `a_file_name_cannot_write_on_the_prompt`. **Acceptance:** it passes, and fails with `{}`.

**5. Documentation.** CHANGELOG.

## Point 4 — A file name cannot print a record

**Estado:** IMPLEMENTADO

**1. Challenge.** `aisme-forensicd --tail` prints one line per record and printed the path raw: a line
break in a name printed a line that reads as a record, and a space let it carry an `outcome=` of its own.
- **Harm today:** in the printed text only; the WAL holds the bytes as they were. **Bias:** either way,
  as the name's author chooses. **Falsified by:** one record printed as two lines.

**2. Verification.** The format is read by scripts, and a count that matches nothing reads as a clean 0.
Every reader in the tree is changed with it: `tests/scenarios/f0_asset02_attribution.sh`,
`tests/scenarios/f2_ws11_inferred_denial.sh`, `tools/reference-recording/rec.sh` and
`tools/sensor-study-batch/m1_io_uring.sh`.

**3. Implementation.** `render` prints `path="…"`, quoted and escaped. `rec.sh` anchors
`outcome=Denied inferred` to the end of the line, where no name can reach.

**4. Tests.** `a_file_name_cannot_print_a_record_or_a_field`, and
`an_inferred_denial_says_it_was_inferred_and_carries_its_errno` with the new format. **Acceptance:** both
pass, and fail with the path printed raw.

**5. Documentation.** `docs/22`, the two lines that quote the old format.

---

## Register of claims not verified

1. That the two guest scenarios and `m1_io_uring.sh` count as before with the new format. Their patterns
   were run against lines printed by the new binary's format, and the scenarios were not run in a guest.
