# Plan — who answers the permission prompt

**Written 2026-12-30.** Under `aisme run --trap-openat`, a rule that escalates holds the open and asks in
the session's own terminal. This plan covers what counts as the answer: a key a person pressed after the
question was on the screen, and nothing else that arrives in that terminal.

An escalation stays friction and a record, and a `deny` rule the control (plan §F2, the *Adjudication*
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

The last two rows are M8's, run with no terminal on standard input, so they show who answers the call and
not a key arriving.

---

## Point 1 — A key counts after a silence with the prompt on the screen

**Estado:** IMPLEMENTADO

**1. Challenge.** The prompt read the first key available, and a terminal keeps what was typed before
anybody reads it. A program that says *"press a to continue"* and then opens the file has its answer
waiting. So does a person typing to the agent when the prompt appears.
- **Discarding once** (`tcflush`) covers the first case. The next letter of a word, or the repeat of a
  held key, arrives after it.
- **Asking for a word instead of a key** changes the design note's prompt (§7.3) and makes every answer
  slower.
- **A silence** covers all three, and costs a person who reads the question nothing.
- **Harm today:** yes, measured. **Bias:** optimistic. **Falsified by:** a verdict from a key that no
  silence precedes.

**2. Verification.** The silence is 700 ms, above the 660 ms X.Org waits by default before a held key
first repeats. It is spent from the prompt's own ten seconds, so the wait stays bounded: a terminal that is
never silent is answered *deny*. A terminal that closes is *deny* too.

**3. Implementation.** `crates/aisme-agentd/src/terminal.rs`: `SETTLE`, and `settled`, which
`ask_the_terminal` calls after it writes the prompt.

**4. Tests.** `a_key_typed_before_the_prompt_does_not_answer_it`, with early keys and a held one. Its
control is `a_human_answers_in_the_terminal_and_the_verdict_follows`, which types after the silence, as do
`a_key_that_is_not_an_answer_is_not_one` and `a_blocked_adjudication_does_not_freeze_the_daemon`.
**Acceptance:** `cargo test -p aisme-agentd` passes, and with the call to `settled` undone the first fails.

**5. Documentation.** README, the paragraph about a rule that escalates.

## Point 2 — A supervised program cannot type into its terminal

**Estado:** IMPLEMENTADO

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

---

## Register of claims not verified

1. That a program answers its own prompt with `TIOCSTI` where the kernel allows it. Reasoned from the
   request's meaning; the next guest run on a kernel that allows it can show it.
2. That the aarch64 filter builds, as in `docs/26`'s register, item 4.
