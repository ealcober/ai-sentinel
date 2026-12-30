# Plan — who speaks for a session, and what a file name can print

**Written 2026-12-30.** The daemon's control socket authorizes by user, and the supervised program runs
as the same user as its supervisor. This plan covers what follows from that in trap mode
(`aisme run --trap-openat`): a program that registers its own session again, one that asks in its
supervisor's place, and one that sets the policy generation or sends a line that never ends. It also
covers the two places where a file name, which the program chooses, is printed to a person: the
permission prompt and the log viewer.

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
| Registers another id, with no `cgroup`, and sends `decideOpen` for it with pid 1 and `/etc/forged` | **recorded** (`e9a8787`) | both refused, 0 records |
| Sends `setPolicyGeneration` with 999; `getCapabilities` then answers | **999** (`e9a8787`) | refused, no generation |
| Sends 12 MB with no line break; the daemon's memory in 5 s | **18 → 45 MB**, no answer (`e9a8787`) | refused by name, 18 → 20 MB |

---

## Point 1 — A session id registers once

**Estado:** AUDITADO

**1. Challenge.** `register_session` stored what the caller declared under the id it gave, replacing what
was there, and the rules a session runs under are part of it.
- **Refusing callers inside a session cgroup** does not work: `aisme run` joins the session's cgroup
  before it registers, so the supervisor is inside it by construction.
- **A secret handed to the supervisor** adds a thing to keep secret from a program with the same user.
- **Refusing an id that is registered** needs neither. The id is 64 random bits and the registration
  precedes the command, so the supervisor is always first.
- **Harm today:** yes, measured: a program drops its `--escalate` prefixes. Read in the source, not run:
  with a daemon policy, it has it compiled again with a `${workspace}` it chooses. **Bias:**
  optimistic. **Falsified by:** a second registration answered `accepted`, or a verdict that changes after one.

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

**Estado:** AUDITADO

**1. Challenge.** `decideOpen` answered any local caller. An answer grants nothing, because the
supervisor delivers the descriptor, but the call writes a `FileOpen` with the pid and path the caller
gives, and can put a question on the user's terminal. The caller's pid would identify the supervisor,
and reads 0 for a peer in a pid namespace the daemon cannot see. The connection has no such case, and
`aisme run` holds one for the whole session.
- **The connection alone is not enough:** a program registers an id of its own making and asks for it.
  So a process inside a session registers that session and no other. The daemon reads which one in the
  peer's cgroup, and `aisme run` is inside its own when it registers.
- **Harm today:** yes, measured: a forged record. **Bias:** optimistic: a record nobody can trust reads
  as evidence. **Falsified by:** an open recorded from a second connection, or for a made-up id.

**2. Verification.** `UnixStream` is close-on-exec, so the command does not inherit the connection.
A session started inside another is the innermost one its cgroup names. A process whose cgroup cannot be
read, or names no session while being in one, is refused: that includes `aisme run` in a container whose
pids the daemon cannot see.

**3. Implementation.** `Ancillary::supervises` carries the session its connection registered;
`serve_connection` sets it and `decide_open` compares it before it records anything. `Peer::session` is
what `innermost_session` reads in `/proc/<pid>/cgroup`, and `register_session` compares it.

**4. Tests.** `only_the_registering_connection_may_ask_and_another_leaves_no_record`, with the
registering connection as its control, and `a_process_inside_a_session_registers_that_session_only`.
`a_blocked_adjudication_does_not_freeze_the_daemon` registers over
its own connection. **Acceptance:** they pass, and with each comparison undone its test fails.

**5. Documentation.** Plan Annex I, the `decideOpen` and `registerSession` rows.

## Point 3 — A file name cannot write on the permission prompt

**Estado:** AUDITADO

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

**Estado:** AUDITADO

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

**5. Documentation.** `docs/22`, the three lines that quote the old format.

## Point 5 — The policy generation comes from outside every session

**Estado:** AUDITADO

**1. Challenge.** `setPolicyGeneration` asked for a local peer, which the supervised program is. The
number is stamped on the WAL segments opened from then on, and says which policy a record was made
under. Its one caller is `aisme-loaderd --publish`, which the operator or the service manager starts.
- **Harm today:** yes, measured. It changes no verdict. **Bias:** optimistic: a record under one policy
  reads as made under another. **Falsified by:** a generation accepted from inside a session.

**2. Verification.** `HumanPrincipal` asks what `LocalPeer` did, and that the caller is in no session. A
publication run inside a session tells the daemon nothing, warns and exits 0, as without a daemon.

**3. Implementation.** `crates/aisme-proto/src/rpc.rs`: the class of `Method::SetPolicyGeneration`.

**4. Tests.** `the_generation_is_told_once_and_answered_thereafter` and
`every_annex_i_method_is_here_with_its_class`. **Acceptance:** both pass, and fail with the old class.

**5. Documentation.** Plan Annex I, the `setPolicyGeneration` row.

## Point 6 — A request line has a maximum length

**Estado:** AUDITADO

**1. Challenge.** The reader kept bytes until a line break came, and searched all of them again at each
read. A program that never sent one grew the daemon and kept a core busy.
- **Harm today:** yes, measured. **Bias:** neither way in a verdict; the daemon ends, and then every held
  open is denied. **Falsified by:** a line above the limit that is buffered.

**2. Verification.** 64 KiB: a `decideOpen` with a 4 096-byte path escaped in full is under 25 KiB, and 64
connections of that length are 4 MiB. A registration whose `--escalate` prefixes go past it is refused
by name, and a trap-mode session then does not start.

**3. Implementation.** `MAX_REQUEST` in `Requests::next`; `serve_connection` answers `-32600` with the
limit and closes the connection.

**4. Tests.** `a_request_line_has_a_maximum_length`, with the longest legitimate request as its control.
**Acceptance:** it passes, and with the limit undone it fails.

**5. Documentation.** Plan Annex I.2.

---

## Register of claims not verified

1. That the two guest scenarios and `m1_io_uring.sh` count as before with the new format. Their patterns
   were run against hand-written lines in the format point 4's tests fix, not in a guest.

## Left for the phase that implements them

`respondEscalation` and `pairDevice` answer `unimplemented`, and their class admits a local peer. F8a gives
them the rule of point 5 when it implements them: a session's own processes do not answer its escalations
or pair a device.

## Audit seal (challenge-revision), 2026-12-30

- **State:** sealed and audited.
- **Scope:** points 1 to 6. Points 1 to 4 were implemented in `e9a8787`, and 5 and 6 with this audit. The
  seal is about who may speak for a session on the control socket and what a file name prints; it says
  nothing about other ways around trap mode.
- **Files audited:** `crates/aisme-agentd/src/ipc.rs`, `crates/aisme-agentd/src/terminal.rs`,
  `crates/aisme-proto/src/rpc.rs`, `crates/aisme-forensicd/src/tail.rs`, `crates/aisme-cli/src/run.rs`,
  `crates/aisme-cli/tests/session.rs`, `crates/aisme-loaderd/src/policy.rs`, the two guest scenarios and
  the two tools that read the log viewer.
- **Symbols and their callers,** in `ipc.rs` unless named:
  - `keep_facts` and `checked_session_cgroup` -> `register_session` -> `serve_line`;
  - `innermost_session` -> `peer_of` -> `Peer::session` -> `register_session`;
  - `Ancillary::supervises` <- `serve_connection`; -> `serve_line` -> `decide_open`;
  - `MAX_REQUEST` -> `Requests::next` -> `serve_connection`;
  - `Method::auth` (`rpc.rs`) -> `Peer::satisfies` -> `serve_line`;
  - `render` (`tail.rs`) -> `tail`, and the four scripts.
- **What the audit corrected:** point 2 let a program register an id of its own making and write records
  under it; the register said the scripts' patterns had been run against the binary's output, and they
  were run against hand-written lines; a test's comment said the agent does not share the owner's uid.
- **Technical verification:** `cargo test --workspace` 477 passed, 0 failed; clippy 0 warnings; `cargo fmt`,
  `verify-docs`, `verify-layering`, `test-skeleton` and `secret-scan` pass; M8 on the host `PASS`. Eight
  reversals, at least one for each point, turn the tests the plan names red.
- **Constraints a later change keeps:**
  - a session's facts are written once, by the first registration of its id;
  - a process inside a session registers that session only;
  - nothing is recorded for a caller before it is known to be the session's supervisor;
  - a method that changes what governs a session, or how its record reads, asks for more than `LocalPeer`;
  - a name the program chose is printed quoted and escaped.
