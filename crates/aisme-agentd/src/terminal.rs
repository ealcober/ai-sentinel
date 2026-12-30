// SPDX-License-Identifier: Apache-2.0
//! `TerminalAdjudicator` — the human, in the terminal the session already owns
//! (`F2.WS.06`).
//!
//! `docs/design/01_permission-model.md` §7.3 makes the argument and it is why
//! `aisme run` is the default onboarding path: when a session is started as
//! `aisme run -- <cmd>` **we own the terminal**, so the prompt goes where the
//! developer is already looking — over SSH, in a container, in tmux, and in
//! WSL2 where the daemon is in Linux and the desktop is in Windows. It sidesteps
//! the entire GNOME/KDE/Wayland/X11 problem for the commonest developer case.
//!
//! **`agentd` has no controlling terminal; the session does.** `aisme run` sends
//! the path of its own in `registerSession`, and this opens it when it must ask.

use std::time::Duration;

use aisme_core::adjudicate::{
    AdjudicationChannel, Adjudicator, BoxFuture, Escalation, GrantCeiling, TimeoutDefault, Warning,
};
use aisme_ebpf_common::Verdict;

/// What a keystroke means. §7.3's four answers, and nothing else is one.
///
/// A key that is not here is **not** a default: it is re-read, because a
/// mistyped character that silently meant `deny` would teach an operator that
/// their answer does not matter.
const fn verdict_of(key: u8) -> Option<Verdict> {
    match key {
        b'd' | b'D' => Some(Verdict::Deny),
        // Allow once, this session, and always differ in the *grant* they
        // create, which is `F7`'s; at F2 all three permit this syscall and the
        // grant is recorded as not yet implemented rather than faked.
        // As the prompt shows them: a capital ends many of the sequences a
        // terminal sends, and a capital *deny* is the only one that is safe.
        b'1' | b's' | b'a' => Some(Verdict::Allow),
        _ => None,
    }
}

/// An answer given without a human, for gates and unattended runs.
///
/// **Read once, in `aisme run`, before `exec`** — never here, and never from
/// the daemon's own environment. An adjudicator that read its environment could
/// be steered by anything able to set a variable in the daemon, which includes
/// the agent it is adjudicating.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unattended(pub Verdict);

/// Ask a human in the session's terminal.
pub struct TerminalAdjudicator {
    /// The session's controlling terminal. `None` is a real state: a session
    /// with no terminal is answered with the timeout verdict at once, rather
    /// than waiting a budget it cannot spend on a prompt nobody will see.
    tty: Option<String>,
    /// When set, every question is answered with this and recorded as
    /// unattended, so a gate's run is never mistaken for a human's decision.
    unattended: Option<Unattended>,
    /// How many were answered without a human, for the summary.
    pub answered_unattended: u64,
    /// How long a human has. Defaults to §2.20.5's value for this channel; a
    /// caller may shorten it, and a gate does.
    budget: Duration,
}

/// How long the keyboard must be silent, with the prompt on the screen, before a
/// key counts as its answer (`docs/28` point 1).
///
/// A key typed before the prompt answers something else, and so does the next
/// letter of a word or the repeat of a key held down. Every key inside the
/// silence starts it again. It is longer than the wait before a held key first
/// repeats (660 ms is X.Org's default), or that repeat would arrive as an
/// answer, and shorter than reading the question takes.
pub const SETTLE: Duration = Duration::from_millis(700);

/// How long nothing may follow a key for it to be an answer (`docs/28` point 3).
///
/// A terminal sends more than keys, and always several bytes together: an arrow
/// is `ESC [ A`, a mouse movement has digits in it, and so does the reply to a
/// question about the cursor, which the program being asked about can put to the
/// terminal. A word being typed goes on sooner than this too.
const ALONE: Duration = Duration::from_millis(300);

impl TerminalAdjudicator {
    /// One for a session.
    #[must_use]
    pub const fn new(tty: Option<String>, unattended: Option<Unattended>) -> TerminalAdjudicator {
        TerminalAdjudicator {
            tty,
            unattended,
            answered_unattended: 0,
            // A terminal the developer is looking at is the focused case;
            // §2.20.5 gives it 10 s.
            budget: AdjudicationChannel::Terminal.budget(true),
        }
    }

    /// The same adjudicator with a shorter budget.
    ///
    /// The default is §2.20.5's and stays the default; this exists because a
    /// test that proves the timeout works must not take ten seconds to do it,
    /// and because a deployment with a different T2 ceiling will need it.
    #[must_use]
    pub const fn with_budget(mut self, budget: Duration) -> TerminalAdjudicator {
        self.budget = budget;
        self
    }

    /// §7.3's prompt, as the design note draws it.
    ///
    /// Composed here rather than in the design note's words being re-invented:
    /// the note is the source, and this renders it.
    #[must_use]
    pub fn prompt(request: &Escalation) -> String {
        use std::fmt::Write as _;

        // Quoted and escaped, as the claimed intent below is. The summary holds a
        // file name, and the program being asked about chose it: raw, a line
        // break or a terminal sequence in it writes on the screen where a person
        // is deciding (`docs/27` point 3).
        let mut out = format!("\n⚠ AISME  {:?}\n", request.summary);
        if let Some(intent) = &request.declared_intent {
            // An agent's declared intent is shown as a **claim**, never as a
            // fact: `DT-04` exists because a declaration may be a lie.
            let _ = writeln!(out, "         Stated intent: {intent:?}");
        }
        let _ = writeln!(
            out,
            "         {} · rule {}",
            request.group.as_str(),
            request.rule_id
        );
        out.push_str("         [d] deny  [1] allow once  [s] allow this session  [a] always > ");
        out
    }

    /// Write the prompt and wait for one keystroke, alone, within `budget`.
    ///
    /// Returns `None` when the budget ran out or the terminal could not be
    /// used — the caller then applies the channel's timeout default, which for
    /// the escalate class is `deny`.
    fn ask_the_terminal(&self, request: &Escalation, budget: Duration) -> Option<Verdict> {
        use std::io::{Read as _, Write as _};
        use std::os::unix::fs::OpenOptionsExt as _;

        let tty = self.tty.as_ref()?;
        // Opened read-write: the prompt goes to the terminal itself, never to
        // stdout, which a pipe the agent controls could capture — and an agent
        // that can read the prompt can answer it.
        let mut handle = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(tty)
            .ok()?;
        handle.write_all(Self::prompt(request).as_bytes()).ok()?;
        handle.flush().ok()?;
        // The answer is read through a descriptor that never blocks: another
        // process reading the same terminal can take what `poll` announced, and
        // a read that then waited would outlast the budget. The prompt is not
        // written through it, because a terminal busy with output would refuse it.
        let mut keys = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(tty)
            .ok()?;

        // One keystroke means one keystroke. A terminal is in canonical mode by
        // default and hands a reader nothing until a newline, so `[d] deny …`
        // would sit there having answered nothing until the budget ran out —
        // measured: the prompt returned the timeout verdict while the answer
        // was already typed. Raw mode is restored before returning, whatever
        // happens, so the session's terminal is left as it was found.
        let _raw = RawMode::enter(&handle);

        let deadline = std::time::Instant::now() + budget;
        // Larger than a key, so that what came with one is seen with it.
        let mut typed = [0u8; 256];
        loop {
            // Every time, not once: the rest of a sequence that was not an answer
            // is not one either.
            if !settled(&mut keys, deadline)
                || !wait_readable(
                    &keys,
                    deadline.saturating_duration_since(std::time::Instant::now()),
                )
            {
                // The budget is enforced here and not by the caller, so a
                // caller that forgot to time out still fails closed.
                let _ = handle.write_all(b"\n(no answer within the budget)\n");
                return None;
            }
            match keys.read(&mut typed) {
                Ok(0) => return None,
                Ok(n) => {
                    if let Some(verdict) = verdict_of(typed[0]) {
                        if n == 1 && !wait_readable(&keys, ALONE) {
                            let _ = handle.write_all(b"\n");
                            return Some(verdict);
                        }
                    }
                    // Not one of the four, or not alone: ask again rather than
                    // choose.
                }
                // Interrupted for the same reason `wait_readable` can be, and
                // with the same answer: resume, the deadline still bounds it.
                // Would block: another reader took it.
                Err(e) if resumable(&e) => {}
                Err(_) => return None,
            }
        }
    }
}

/// Whether a read that failed says nothing about the terminal: a signal arrived,
/// or another process reading the same terminal was first.
fn resumable(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::{Interrupted, WouldBlock};
    matches!(e.kind(), Interrupted | WouldBlock)
}

/// Discard what is typed until the keyboard has been silent for [`SETTLE`].
///
/// `false` when that does not happen before `deadline`, or the terminal cannot be
/// read: the caller then denies.
fn settled(handle: &mut std::fs::File, deadline: std::time::Instant) -> bool {
    use std::io::Read as _;

    let mut typed = [0u8; 256];
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return false;
        }
        if !wait_readable(handle, SETTLE.min(left)) {
            return left >= SETTLE;
        }
        match handle.read(&mut typed) {
            Ok(n) if n > 0 => {}
            Err(e) if resumable(&e) => {}
            _ => return false,
        }
    }
}

/// A terminal put into raw mode for the life of the value, and restored when
/// it is dropped.
///
/// Dropped on every path, including a `?` that leaves early: a prompt that
/// returned without restoring would hand the developer back a terminal with no
/// echo and no line editing, which is the sort of damage a guard must not do.
struct RawMode {
    fd: std::os::fd::RawFd,
    saved: Option<libc::termios>,
}

impl RawMode {
    /// Holds the descriptor rather than a borrow of the `File`: the caller
    /// still needs it mutably to write the prompt and read the answer.
    fn enter(handle: &std::fs::File) -> RawMode {
        use std::os::fd::AsRawFd as _;

        let fd = handle.as_raw_fd();
        // SAFETY: a zeroed `termios` is the documented input; `tcgetattr`
        // fills it or fails, and the result is checked.
        let mut saved: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: the descriptor is valid for the call and `saved` is ours.
        if unsafe { libc::tcgetattr(fd, std::ptr::addr_of_mut!(saved)) } != 0 {
            // Not a terminal — a pipe or a file. Nothing to set and nothing to
            // restore, and the read below still works.
            return RawMode { fd, saved: None };
        }
        let mut raw = saved;
        // Characters as they are typed, not lines, and not echoed: the answer
        // is one key and the prompt already shows the choices.
        raw.c_lflag &= !(libc::ICANON | libc::ECHO);
        raw.c_cc[libc::VMIN] = 1;
        raw.c_cc[libc::VTIME] = 0;
        // SAFETY: `raw` is a complete `termios` derived from the one the
        // kernel just gave us.
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, std::ptr::addr_of!(raw)) };
        RawMode {
            fd,
            saved: Some(saved),
        }
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        if let Some(saved) = self.saved {
            // SAFETY: restoring the exact settings read in `enter`, on the
            // descriptor they were read from.
            unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, std::ptr::addr_of!(saved)) };
        }
    }
}

/// Whether the descriptor has something to read before `timeout`.
///
/// **A signal is not an answer, and it is not a timeout either.** `poll` returns
/// `EINTR` whenever a caught signal arrives, and Linux never restarts it — not
/// even under `SA_RESTART`. Treating that as *the budget ran out* reads an
/// absence as a value: measured, a 300 ms budget was given up on in **4.4 ms**
/// because another thread reaped a child. The daemon reaps children, so this
/// would deny a developer who was about to type. The wait is therefore against
/// a deadline, and an interruption resumes it with the time that is left.
fn wait_readable(handle: &std::fs::File, timeout: Duration) -> bool {
    use std::os::fd::AsRawFd as _;

    let deadline = std::time::Instant::now() + timeout;
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        let mut fds = libc::pollfd {
            fd: handle.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = i32::try_from(left.as_millis()).unwrap_or(i32::MAX);
        // SAFETY: one `pollfd` we own, and a count that matches it.
        let rc = unsafe { libc::poll(std::ptr::addr_of_mut!(fds), 1, ms) };
        if rc < 0
            && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
            && !left.is_zero()
        {
            continue;
        }
        return rc > 0 && fds.revents & libc::POLLIN != 0;
    }
}

impl Adjudicator for TerminalAdjudicator {
    fn channel(&self) -> AdjudicationChannel {
        AdjudicationChannel::Terminal
    }

    fn budget(&self) -> Duration {
        self.budget
    }

    fn notify(&mut self, warning: &Warning) {
        // `Verdict::Warn` is a notice and never a question: it must not block,
        // and it must not be answerable.
        if let Some(tty) = &self.tty {
            use std::io::Write as _;
            if let Ok(mut handle) = std::fs::OpenOptions::new().write(true).open(tty) {
                let _ = writeln!(
                    handle,
                    "⚠ AISME  {:?} · rule {}",
                    warning.summary, warning.rule_id
                );
            }
        }
    }

    fn ask(&mut self, request: &Escalation) -> BoxFuture<'_, Verdict> {
        // `I-05`'s three groups are refused **before** the prompt is composed,
        // not after the human answers: asking about something that cannot be
        // permitted teaches an operator that their answer does not matter.
        if request.group.never_promptable() {
            return Box::pin(async { Verdict::Deny });
        }
        if let Some(Unattended(verdict)) = self.unattended {
            self.answered_unattended += 1;
            return Box::pin(async move { verdict });
        }
        let budget = self.budget();
        let answer = self.ask_the_terminal(request, budget);
        let fallback = match AdjudicationChannel::Terminal.on_timeout() {
            TimeoutDefault::Deny | TimeoutDefault::SessionDefault => Verdict::Deny,
        };
        Box::pin(async move { answer.unwrap_or(fallback) })
    }

    fn max_grant(&self) -> GrantCeiling {
        // A human at the machine's own terminal is the local ceiling.
        GrantCeiling::LOCAL
    }
}

#[cfg(test)]
// A panic is the failure report in a test; the daemon's code stays denied.
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::{TerminalAdjudicator, Unattended, SETTLE};
    use aisme_core::adjudicate::{Adjudicator as _, Escalation};
    use aisme_core::enforce::EscalationId;
    use aisme_core::ontology::{PermissionGroup, SessionId, Severity};
    use aisme_ebpf_common::Verdict;
    use std::io::Write as _;

    /// A real pseudo-terminal: the master is ours to type into, the slave is
    /// what the adjudicator opens by path. Nothing here stands in for a
    /// terminal — this **is** one.
    fn pty() -> (std::fs::File, String) {
        use std::os::fd::FromRawFd as _;

        // SAFETY: `posix_openpt` returns a descriptor we then own.
        let master = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
        assert!(
            master >= 0,
            "posix_openpt: {}",
            std::io::Error::last_os_error()
        );
        // SAFETY: the descriptor just returned.
        assert_eq!(unsafe { libc::grantpt(master) }, 0);
        // SAFETY: as above.
        assert_eq!(unsafe { libc::unlockpt(master) }, 0);
        // **`ptsname_r`, never `ptsname`.** The plain form returns a pointer
        // into libc's own **static** storage and is not thread-safe, and every
        // test in this binary runs in the same process: measured under
        // `--test-threads 8`, two tests opening a pty at once raced on that
        // buffer and one of them adjudicated against the *other's* terminal,
        // waited for a key nobody would type there, and returned its timeout
        // verdict — `left: Deny, right: Allow`. Green alone, red under load,
        // and the defect was in the harness rather than in the product.
        let mut buffer = [0 as libc::c_char; 256];
        // SAFETY: `buffer` is ours, outlives the call, and its own length is
        // passed; the descriptor is the master we just opened.
        let rc = unsafe { libc::ptsname_r(master, buffer.as_mut_ptr(), buffer.len()) };
        assert_eq!(rc, 0, "ptsname_r: {}", std::io::Error::last_os_error());
        // SAFETY: on success the buffer holds a NUL-terminated name.
        let name = unsafe { std::ffi::CStr::from_ptr(buffer.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        // SAFETY: we own `master` and nothing else does.
        (unsafe { std::fs::File::from_raw_fd(master) }, name)
    }

    fn question(group: PermissionGroup) -> Escalation {
        Escalation::new(
            EscalationId(1),
            SessionId(1),
            group,
            "escalate-aws",
            Severity::High,
            "read ~/.aws/credentials",
        )
        .with_declared_intent("checking the deploy configuration")
    }

    /// Drive a future to completion on this thread.
    ///
    /// Every future this adjudicator returns is ready when it is polled — the
    /// blocking read happens before the `async` block is built — so a
    /// poll-once executor is the whole of what is needed, and pulling in a
    /// runtime to prove that would be the wrong trade.
    fn block_on<T>(future: aisme_core::adjudicate::BoxFuture<'_, T>) -> T {
        use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

        const VTABLE: RawWakerVTable = RawWakerVTable::new(
            |_| RawWaker::new(std::ptr::null(), &VTABLE),
            |_| {},
            |_| {},
            |_| {},
        );
        // SAFETY: the vtable's four functions are all no-ops over a null
        // pointer they never dereference, which is sound for a waker nothing
        // ever wakes.
        let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) };
        let mut cx = Context::from_waker(&waker);
        let mut future = future;
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("this adjudicator's futures are ready when polled"),
        }
    }

    /// Ask on `slave` while `presses` are typed into `master` in turn, one every
    /// `every`, the first at once.
    fn ask_while_typing(
        presses: &[&[u8]],
        every: std::time::Duration,
        budget: std::time::Duration,
    ) -> Verdict {
        let (mut master, slave) = pty();
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for press in presses.iter().cycle() {
                    if done.load(std::sync::atomic::Ordering::Relaxed) {
                        break;
                    }
                    master.write_all(press).unwrap();
                    std::thread::sleep(every);
                }
            });
            let mut adjudicator = TerminalAdjudicator::new(Some(slave), None).with_budget(budget);
            let verdict = block_on(adjudicator.ask(&question(PermissionGroup::Credentials)));
            done.store(true, std::sync::atomic::Ordering::Relaxed);
            verdict
        })
    }

    /// A person who reads the prompt and then types: each press comes after a
    /// silence longer than [`SETTLE`].
    fn ask_a_person_who_types(presses: &[&[u8]]) -> Verdict {
        ask_while_typing(
            presses,
            SETTLE + super::ALONE,
            std::time::Duration::from_secs(10),
        )
    }

    /// What is typed before the prompt, or without a pause across it, is not its
    /// answer (`docs/28` point 1). The control is the test below, where the same
    /// key after a silence is.
    #[test]
    fn a_key_typed_before_the_prompt_does_not_answer_it() {
        for early in [&b"a"[..], b"a\n", b"1sa\n1"] {
            let (mut master, slave) = pty();
            master.write_all(early).unwrap();
            master.flush().unwrap();
            let mut adjudicator =
                TerminalAdjudicator::new(Some(slave), None).with_budget(SETTLE * 3);
            let verdict = block_on(adjudicator.ask(&question(PermissionGroup::Credentials)));
            assert_eq!(verdict, Verdict::Deny, "{early:?} answered the prompt");
        }
        let held = ask_while_typing(&[b"a"], SETTLE / 10, SETTLE * 4);
        assert_eq!(held, Verdict::Deny, "a key held down answered the prompt");
    }

    /// What a terminal sends that is not a key a person pressed as an answer: an
    /// arrow, a mouse movement, its replies to a program's questions, a paste
    /// (`docs/28` point 3). Each holds one of the four keys, and each comes after
    /// a silence.
    #[test]
    fn a_key_that_does_not_come_alone_is_not_an_answer() {
        std::thread::scope(|scope| {
            for sent in [
                &b"\x1b[A"[..],
                b"\x1b[<35;11;5M",
                b"\x1b[24;1R",
                b"\x1b[?1;2c",
                b"\x1b[200~a\x1b[201~",
                b"1;2c",
                b"and then",
            ] {
                scope.spawn(move || {
                    let verdict = ask_while_typing(&[b"", sent], SETTLE + super::ALONE, SETTLE * 4);
                    assert_eq!(verdict, Verdict::Deny, "{sent:?} answered the prompt");
                });
            }
            // A word typed a key at a time, begun after a silence: its first
            // letter is followed by another, and its last follows one.
            scope.spawn(|| {
                let mut word = vec![&b""[..]; 9];
                word.extend([&b"a"[..], b"r", b"i", b"a"]);
                let verdict = ask_while_typing(&word, super::ALONE / 3, SETTLE * 4);
                assert_eq!(verdict, Verdict::Deny, "a word answered the prompt");
            });
        });
    }

    /// The prompt shows small letters, and a capital ends many of the sequences a
    /// terminal sends (`docs/28` point 3).
    #[test]
    fn a_capital_allows_nothing() {
        for key in b'A'..=b'Z' {
            assert_ne!(super::verdict_of(key), Some(Verdict::Allow));
        }
    }

    /// An agent with an interface of its own reads the terminal all the time, and
    /// can take a key between `poll` and the read. The wait stays bounded.
    #[test]
    fn another_reader_does_not_hold_the_prompt_past_its_budget() {
        use std::io::{Read as _, Write as _};
        use std::time::Duration;

        let budget = Duration::from_secs(2);
        std::thread::scope(|scope| {
            // Who reads first is a race, so it is run many times over.
            for _ in 0..24 {
                scope.spawn(move || {
                    let (mut master, slave) = pty();
                    let mut other = std::fs::File::open(&slave).unwrap();
                    std::thread::spawn(move || {
                        let mut taken = [0u8; 64];
                        while other.read(&mut taken).is_ok_and(|n| n > 0) {}
                    });
                    // Typed for half the budget; closing the master three
                    // budgets later ends a read that is still waiting.
                    std::thread::spawn(move || {
                        for _ in 0..50 {
                            master.write_all(b"x").unwrap();
                            std::thread::sleep(budget / 100);
                        }
                        std::thread::sleep(budget * 3);
                    });
                    let started = std::time::Instant::now();
                    let mut adjudicator =
                        TerminalAdjudicator::new(Some(slave), None).with_budget(budget);
                    let verdict =
                        block_on(adjudicator.ask(&question(PermissionGroup::Credentials)));
                    assert_eq!(verdict, Verdict::Deny);
                    assert!(started.elapsed() < budget * 2, "{:?}", started.elapsed());
                });
            }
        });
    }

    /// Each of §7.3's four answers, typed into a real terminal.
    #[test]
    fn a_human_answers_in_the_terminal_and_the_verdict_follows() {
        for (key, expected) in [
            (b'd', Verdict::Deny),
            (b'1', Verdict::Allow),
            (b's', Verdict::Allow),
            (b'a', Verdict::Allow),
        ] {
            let verdict = ask_a_person_who_types(&[&[key]]);
            assert_eq!(verdict, expected, "key {}", key as char);
        }
    }

    /// A key that is not one of the four is re-read, not taken as a default.
    #[test]
    fn a_key_that_is_not_an_answer_is_not_one() {
        // Noise, then the real answer, typed after the prompt with raw mode
        // already on.
        let verdict = ask_a_person_who_types(&[b"x", b"q", b"1"]);
        assert_eq!(
            verdict,
            Verdict::Allow,
            "a mistyped key was taken as an answer"
        );
    }

    /// No answer within the budget is `deny`, and the wait is **bounded**.
    ///
    /// The budget is enforced by the adjudicator and not by the caller, so a
    /// caller that forgot to time out still fails closed.
    #[test]
    fn silence_within_the_budget_is_a_deny_and_the_wait_is_bounded() {
        let (_master, slave) = pty();
        // Nothing is typed.
        let mut adjudicator = TerminalAdjudicator::new(Some(slave), None)
            .with_budget(std::time::Duration::from_millis(300));
        let started = std::time::Instant::now();
        let verdict = block_on(adjudicator.ask(&question(PermissionGroup::Credentials)));
        let waited = started.elapsed();
        assert_eq!(verdict, Verdict::Deny);
        assert!(
            waited >= std::time::Duration::from_millis(250),
            "it gave up in {waited:?}, before the budget it promised"
        );
        assert!(
            waited < std::time::Duration::from_secs(3),
            "it waited {waited:?}, which is not a budget"
        );
    }

    /// A signal that arrives mid-prompt does not end the wait.
    ///
    /// The flaky version of this is the test above under parallel load, which
    /// is how the defect was found; this one is deterministic. `SIGCONT` is
    /// chosen because its default action harms nothing — what makes it
    /// interrupt `poll` is that a handler is installed, and Linux returns
    /// `EINTR` from `poll` even under `SA_RESTART`. It is delivered to **this**
    /// thread with `pthread_kill`, so it cannot land on another test's thread.
    #[test]
    fn a_signal_does_not_end_the_wait_early() {
        extern "C" fn noop(_: libc::c_int) {}
        // SAFETY: installing a handler for a signal whose default action is to
        // continue an already-running process; the handler does nothing.
        unsafe { libc::signal(libc::SIGCONT, noop as *const () as libc::sighandler_t) };

        // SAFETY: `pthread_self` takes nothing and cannot fail.
        let me = unsafe { libc::pthread_self() };
        let ticker = std::thread::spawn(move || {
            for _ in 0..5 {
                std::thread::sleep(std::time::Duration::from_millis(40));
                // SAFETY: a thread id taken from the thread now waiting, which
                // is joined below and therefore still alive.
                unsafe { libc::pthread_kill(me, libc::SIGCONT) };
            }
        });

        let (_master, slave) = pty();
        let mut adjudicator = TerminalAdjudicator::new(Some(slave), None)
            .with_budget(std::time::Duration::from_millis(300));
        let started = std::time::Instant::now();
        let verdict = block_on(adjudicator.ask(&question(PermissionGroup::Credentials)));
        let waited = started.elapsed();
        ticker.join().unwrap();

        assert_eq!(verdict, Verdict::Deny);
        assert!(
            waited >= std::time::Duration::from_millis(250),
            "a signal ended the wait after {waited:?}: an interruption was read as a timeout"
        );
    }

    /// A session with no terminal is answered at once, not after a budget it
    /// cannot spend on a prompt nobody will see.
    #[test]
    fn no_terminal_yields_the_timeout_verdict_immediately() {
        let mut adjudicator = TerminalAdjudicator::new(None, None);
        let started = std::time::Instant::now();
        let verdict = block_on(adjudicator.ask(&question(PermissionGroup::Credentials)));
        assert_eq!(verdict, Verdict::Deny);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "it waited {:?} for a terminal it does not have",
            started.elapsed()
        );
    }

    /// `I-05`'s groups are refused **before** a prompt is composed: asking about
    /// something that cannot be permitted teaches an operator that their answer
    /// does not matter.
    #[test]
    fn a_never_promptable_group_is_refused_without_asking() {
        let never = PermissionGroup::ALL
            .iter()
            .copied()
            .find(|g| g.never_promptable())
            .expect("I-05 names three");
        let (mut master, slave) = pty();
        // An answer is waiting. If it were read, this would return Allow.
        master.write_all(b"a").unwrap();
        master.flush().unwrap();
        let mut adjudicator = TerminalAdjudicator::new(Some(slave), None);
        let verdict = block_on(adjudicator.ask(&question(never)));
        assert_eq!(verdict, Verdict::Deny);
    }

    /// The unattended answer is the one passed in, and the **ambient
    /// environment is ignored**.
    ///
    /// This is the test that fixes the ordering rule: `AISME_TERMINAL_ANSWER` is
    /// read once, in `aisme run`, before `exec`. An adjudicator that read its
    /// own environment could be steered by anything able to set a variable in
    /// the daemon — which includes the agent it adjudicates.
    #[test]
    fn the_unattended_answer_is_the_one_passed_in_and_never_the_environment() {
        // SAFETY: single-threaded within this test, and the point is that the
        // value below is NOT read.
        unsafe { std::env::set_var("AISME_TERMINAL_ANSWER", "a") };

        let mut adjudicator = TerminalAdjudicator::new(None, Some(Unattended(Verdict::Deny)));
        let verdict = block_on(adjudicator.ask(&question(PermissionGroup::Credentials)));
        assert_eq!(
            verdict,
            Verdict::Deny,
            "the adjudicator read its own environment"
        );
        assert_eq!(
            adjudicator.answered_unattended, 1,
            "not recorded as unattended"
        );

        // SAFETY: as above.
        unsafe { std::env::remove_var("AISME_TERMINAL_ANSWER") };
    }

    /// The prompt is §7.3's, and it shows a declared intent as a claim.
    #[test]
    fn the_prompt_carries_the_four_answers_and_marks_intent_as_claimed() {
        let text = TerminalAdjudicator::prompt(&question(PermissionGroup::Credentials));
        for answer in [
            "[d] deny",
            "[1] allow once",
            "[s] allow this session",
            "[a] always",
        ] {
            assert!(text.contains(answer), "missing {answer}: {text}");
        }
        assert!(text.contains("read ~/.aws/credentials"), "{text}");
        assert!(
            text.contains("\"checking the deploy configuration\""),
            "a declared intent must be shown quoted, as a claim: {text}"
        );
    }

    /// A file name cannot write on the prompt: no line of its own, no terminal
    /// sequence, no reversed text (`docs/27` point 3). An ordinary name with
    /// accents and spaces is shown as it is.
    #[test]
    fn a_file_name_cannot_write_on_the_prompt() {
        let mut asked = question(PermissionGroup::Credentials);
        let plain = TerminalAdjudicator::prompt(&asked).lines().count();
        asked.summary = "read /w/a\n⚠ AISME  allowed\r\u{1b}[31m\u{9b}2J\u{202e}txt\u{2028}".into();
        let text = TerminalAdjudicator::prompt(&asked);
        assert_eq!(text.lines().count(), plain, "a line was added: {text:?}");
        assert!(
            !text.contains(
                |c: char| (c.is_control() && c != '\n') || matches!(c, '\u{202e}' | '\u{2028}')
            ),
            "{text:?}"
        );
        asked.summary = "read /w/año nuevo/it's.txt".into();
        let text = TerminalAdjudicator::prompt(&asked);
        assert!(text.contains("\"read /w/año nuevo/it's.txt\""), "{text}");
    }
}
