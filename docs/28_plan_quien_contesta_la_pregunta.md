# Plan — who answers the permission prompt

**Written 2026-12-30.** Under `aisme run --trap-openat`, a rule that escalates holds the open and asks in
the session's own terminal. This plan covers what counts as the answer: one key, by itself, after the
question was on the screen. What was typed before, and what a terminal sends of its own accord, is not one.

The program and the question share that terminal, and an escalation stays friction and a record, and a `deny` rule the control (plan §F2, the *Adjudication*
row of its scope table). A file no session may read belongs under `deny`.

**Numbering.** Points are this file's own.

## Measurements this plan rests on

Host, kernel 7.3, 2026-12-30, release binaries, a real pseudo-terminal; no BPF, so `I-12` admits it. The
program sleeps one second and reads a file under `--escalate`; `a` is the *always allow* key. The
predictions were written before the run and held.

| What reaches the terminal | `cdabfd7` | With this plan |
|---|---|---|
| `a`, 0.7 s before the prompt | **file read** | denied |
| `a` held down from before the prompt until 3 s after it | **file read** | denied |
| `a`, 2 s after the prompt (control) | file read | file read |
| The program calls `ioctl(0, TIOCSTI, …)` | `ENOTTY`: the call reaches the kernel | `EPERM` |
| The program calls `ioctl(0, TIOCLINUX, …)` | `ENOTTY`: the call reaches the kernel | `EPERM` |

The `ioctl` rows are M8's, run with no terminal on standard input, so they show who answers the call and
not a key arriving.

What a terminal sends that is not an answer, 2 s after the prompt (points 1 and 2 are in both columns):

| What reaches the terminal | `270a1ce` | With point 3 |
|---|---|---|
| The up arrow, `ESC [ A` | **file read** | denied |
| One mouse movement, with reporting on | **file read** | denied |
| The terminal's reply to `ESC[6n`, which the program sent | **file read** | denied |
| The words `and then`, begun after a pause | **file read** | denied |
| `a`, alone (control) | file read | file read |
| In `xterm`: its reply to `ESC[6n`, and its reply to `ESC[c` | **file read** | denied |
| In `xterm`: no question put to it, and no key (control) | denied | denied |

Another process reading the same terminal, in the test harness: with a budget of 3 s, 4 waits of 12 took
8.5 s; with point 3 all 12 end within 3.1 s.

---

## Point 1 — A key counts after a silence with the prompt on the screen

**Estado:** AUDITADO

**1. Challenge.** The prompt read the first key available, and a terminal keeps what was typed before
anybody reads it. A program that says *"press a to continue"* and then opens the file has its answer
waiting. So does a person typing to the agent when the prompt appears.
- **Discarding once** (`tcflush`) covers the first case. The next letter of a word, or the repeat of a
  held key, arrives after it.
- **Asking for a word instead of a key** changes the design note's prompt (§7.3) and makes every answer
  slower.
- **A silence** covers all three, and costs a person who reads the question nothing. What comes after a
  silence is point 3's.
- **Harm today:** yes, measured. **Bias:** optimistic. **Falsified by:** a verdict from a key that no
  silence precedes.

**2. Verification.** The silence is 700 ms, above the 660 ms X.Org waits by default before a held key
first repeats. It is spent from the prompt's own ten seconds, so the wait stays bounded: a terminal that is
never silent is answered *deny*. A terminal that closes is *deny* too.

**3. Implementation.** `crates/aisme-agentd/src/terminal.rs`: `SETTLE`, and `settled`, which
`ask_the_terminal` calls after it writes the prompt, and again after anything that was not an answer.

**4. Tests.** `a_key_typed_before_the_prompt_does_not_answer_it`, with early keys and a held one. Its
control is `a_human_answers_in_the_terminal_and_the_verdict_follows`, which types after the silence, as do
`a_key_that_is_not_an_answer_is_not_one` and `a_blocked_adjudication_does_not_freeze_the_daemon`.
**Acceptance:** `cargo test -p aisme-agentd` passes, and with the call to `settled` undone the first fails.

**5. Documentation.** README, the paragraph about a rule that escalates.

## Point 2 — A supervised program cannot type into its terminal

**Estado:** AUDITADO

**1. Challenge.** Two `ioctl` requests put text in a terminal's input as if it had been typed. `TIOCSTI`
types a character in the caller's own terminal. `TIOCLINUX` pastes a selection on a virtual console.
A kernel can refuse the first (`dev.tty.legacy_tiocsti` = 0, as on this host), and a host where it does not
would let the program answer its own prompt.
- **Trapping `ioctl`** would wake the supervisor for every terminal operation.
- **Refusing the two requests in the filter** costs one comparison per syscall that is allowed, and two
  more per `ioctl`.
- **Harm today:** a path on hosts that allow the request; not run, since this host refuses it.
  **Bias:** optimistic. **Falsified by:** either request answered with anything but `EPERM`.

**2. Verification.** The kernel reads 32 bits of the request, and the filter compares the same 32: with a
bit set above them, the request is the same and is refused the same. Terminal size, modes and job control
are other requests and stay allowed.

**3. Implementation.** `crates/aisme-linux/src/seccomp.rs`: `REFUSED_IOCTLS`, `SECCOMP_DATA_ARG1_LOW`, and
the last block of `filter_program`.

**4. Tests.** `the_filter_program_decides_by_arch_and_number` reads the decision off the program, and
`a_supervised_program_cannot_type_into_its_terminal` asks the kernel, with an allowed request as its
control. M8 has two new routes, `type` and `paste`. **Acceptance:** `cargo test -p aisme-linux` passes,
`m8_trap_host.sh` prints `M8: PASS`, and with the list emptied both tests fail.

**5. Documentation.** README, the trap-mode paragraph. `tools/sensor-study-batch/README.md`, the M8 row.

## Point 3 — A key counts alone

**Estado:** AUDITADO

**1. Challenge.** Found by the audit of points 1 and 2. A terminal sends more than keys, and the four
answers are common characters. An arrow holds an `A`, and a mouse movement or a reply to a question about
the cursor holds a `1`. The program being asked about can put that question to the terminal, and the reply
allowed the open with nobody at the keyboard.
- **Recognising the sequences** needs a list of every one a terminal can send, and one that is missing is
  an answer.
- **Asking for Enter after the key** changes the design note's prompt (§7.3).
- **A key by itself** needs no list: a terminal writes a sequence whole, and a word goes on.
- **Harm today:** yes, measured. **Bias:** optimistic. **Falsified by:** a verdict from a byte that came
  with another, or with another within 300 ms.

**2. Verification.** 300 ms is long for the next letter of a word, and adds that much to each answer. The
silence of point 1 is asked for again after anything discarded, so the end of a sequence is not an answer
either. Both waits come out of the ten seconds. Only small letters allow, as the prompt shows them, since a
capital ends many sequences; with Caps Lock on, `d` still denies. An agent with an interface of its own
reads the terminal too and can take a key that `poll` announced, so the answer is read through a descriptor
that never blocks.

**3. Implementation.** `crates/aisme-agentd/src/terminal.rs`: `ALONE`, `resumable`, the loop of
`ask_the_terminal`, and `verdict_of`.

**4. Tests.** `a_key_that_does_not_come_alone_is_not_an_answer`, `a_capital_allows_nothing` and
`another_reader_does_not_hold_the_prompt_past_its_budget`. The controls are point 1's.
**Acceptance:** `cargo test -p aisme-agentd` passes. The first fails with any one of these undone: the
silence before, the single byte, the silence after, the silence asked for again. The second fails with the
capitals back, and the third with a descriptor that blocks.

**5. Documentation.** README, the paragraph about a rule that escalates.

---

## Register of claims not verified

1. That a program answers its own prompt with `TIOCSTI` where the kernel allows it. Reasoned from the
   request's meaning; the next guest run on a kernel that allows it can show it.
2. That the aarch64 filter builds, as in `docs/26`'s register, item 4.

## Audit seal (challenge-revision), 2026-12-30

- **State:** sealed and audited.
- **Scope:** points 1 to 3. Points 1 and 2 were implemented in `e7a0e0f`, and 3 with this audit. The seal is
  about what the prompt takes as an answer in the cases measured above. It does not say that no program can
  bring an answer about: the control for a file no session may read is a `deny` rule.
- **Files audited:** `crates/aisme-agentd/src/terminal.rs`, `crates/aisme-linux/src/seccomp.rs`,
  `tools/sensor-study-batch/m8_trap_host.sh` and its `trap_probe`, and the documents that name them.
- **Symbols and their callers:**
  - `settled`, `wait_readable`, `resumable` and `verdict_of` (`terminal.rs`) -> `ask_the_terminal` ->
    `TerminalAdjudicator::ask` -> `decide_open` (`ipc.rs`);
  - `REFUSED_IOCTLS` and `SECCOMP_DATA_ARG1_LOW` (`seccomp.rs`) -> `filter_program` -> `aisme run`.
- **What the audit corrected:** the plan said that nothing but a person's key answers, and an arrow, a mouse
  movement, a terminal's reply or a word did; a wait could outlast its budget when another process read the
  same terminal.
- **Technical verification:** `cargo test --workspace` 488 passed, 0 failed; clippy 0 warnings; `cargo fmt`,
  `verify-docs`, `verify-layering`, `test-skeleton` and `secret-scan` pass; M8 on the host `PASS`. Nine
  reversals, at least one for each point, turn the tests the plan names red.
- **Constraints a later change keeps:**
  - an answer is one byte, with 700 ms of silence before it and 300 ms after;
  - every wait comes out of the prompt's budget, and no read of the terminal blocks;
  - anything that is not an answer is discarded, and the silence is asked for again;
  - only the small letters on the prompt allow;
  - the filter refuses `TIOCSTI` and `TIOCLINUX` by the 32 bits the kernel reads.
