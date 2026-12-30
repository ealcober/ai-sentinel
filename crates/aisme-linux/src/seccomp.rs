// SPDX-License-Identifier: Apache-2.0
//! The seccomp capability probe (`F2.WS.05`).
//!
//! Two flags, feature-tested and never version-tested: a backport makes `uname`
//! wrong in one direction and a vendor kernel in the other.
//!
//! * `seccomp_unotify` — a syscall can be **trapped**. `SECCOMP_FILTER_FLAG_NEW_LISTENER`,
//!   kernel ≥ 5.0.
//! * `seccomp_addfd` — a decision can be **delivered** without the target
//!   re-resolving the path (`I-28`). `SECCOMP_IOCTL_NOTIF_ADDFD`, kernel ≥ 5.9.
//!
//! They are separate because trapping and answering are different capabilities:
//! 5.4 has the first and not the second, measured on the matrix (`F0.VM.02`),
//! and a kernel that can only ever answer *deny* does not keep L2-'s promise.
//!
//! **The probe runs in a forked child.** A seccomp filter is irreversible: a
//! process that installs one to ask a question wears it for life. The child
//! installs, asks, and `_exit`s with the answer; between `fork` and `_exit` it
//! calls only `prctl`, `seccomp`, `ioctl` and `_exit`, which is what makes it
//! safe in a process that has threads.

/// What this kernel can do with the seccomp notifier.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SeccompSupport {
    /// A syscall can be trapped.
    pub unotify: bool,
    /// A trapped syscall's *allow* can be answered with a validated descriptor.
    pub addfd: bool,
}

/// `SECCOMP_RET_ALLOW` — the probe's filter permits everything, because the
/// question is whether a *listener* can be created, not what it would trap.
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
/// `BPF_RET | BPF_K`.
const BPF_RET_K: u16 = 0x06;

/// The child's exit codes, which are the answer.
const EXIT_NONE: i32 = 0;
const EXIT_UNOTIFY: i32 = 1;
const EXIT_UNOTIFY_ADDFD: i32 = 2;

/// Ask this kernel, in a child that will wear the filter.
///
/// Returns everything false when the child could not be created or did not
/// answer: an unmeasurable capability is reported absent, never assumed
/// present. Absent is the conservative direction — the escalate class degrades
/// to deny and says so (`I-28`) — so an honest failure costs function and never
/// safety.
#[must_use]
pub fn probe() -> SeccompSupport {
    // SAFETY: `fork` is called for its documented effect. The child below
    // restricts itself to async-signal-safe calls (`prctl`, `seccomp`, `ioctl`,
    // `close`, `_exit`) and never returns into Rust, which is what makes this
    // sound in a process that has threads.
    let pid = unsafe { libc::fork() };
    match pid {
        -1 => SeccompSupport::default(),
        0 => {
            // SAFETY: the child. `probe_in_child` performs only the calls named
            // above and `_exit` never unwinds.
            unsafe { probe_in_child() }
        }
        _ => {
            let mut status = 0;
            // SAFETY: waiting on the child we just forked, with a valid pointer
            // to storage we own.
            let waited = unsafe { libc::waitpid(pid, &raw mut status, 0) };
            if waited != pid || !wif_exited(status) {
                return SeccompSupport::default();
            }
            match wexit_status(status) {
                EXIT_UNOTIFY => SeccompSupport {
                    unotify: true,
                    addfd: false,
                },
                EXIT_UNOTIFY_ADDFD => SeccompSupport {
                    unotify: true,
                    addfd: true,
                },
                _ => SeccompSupport::default(),
            }
        }
    }
}

/// `WIFEXITED` and `WEXITSTATUS`, which `libc` exposes as functions that are
/// not `const` on every target; written out so the probe does not depend on
/// which.
const fn wif_exited(status: i32) -> bool {
    // `WIFEXITED`: the low seven bits are the terminating signal, and zero
    // means there was none. Written as the kernel's own mask rather than as
    // `trailing_zeros() >= 7`, which computes the same answer and hides which
    // field is being read.
    #[expect(
        clippy::verbose_bit_mask,
        reason = "the mask is the wait-status layout; naming it is the point"
    )]
    {
        status & 0x7f == 0
    }
}

const fn wexit_status(status: i32) -> i32 {
    (status >> 8) & 0xff
}

/// The child half: install a permissive filter with a listener, then ask the
/// listener whether it knows `ADDFD`.
///
/// # Safety
///
/// Must be called only in a freshly forked child that will not return into
/// Rust. It never returns: every path ends in `_exit`.
unsafe fn probe_in_child() -> ! {
    // Required without `CAP_SYS_ADMIN`, and harmless with it.
    // SAFETY: `prctl` with `PR_SET_NO_NEW_PRIVS` takes no pointers.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        // SAFETY: `_exit` in a forked child.
        unsafe { libc::_exit(EXIT_NONE) };
    }

    let insn = libc::sock_filter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    };
    let prog = libc::sock_fprog {
        len: 1,
        filter: std::ptr::addr_of!(insn).cast_mut(),
    };

    // SAFETY: `seccomp(SECCOMP_SET_MODE_FILTER, …)` with a `sock_fprog` that
    // lives for the duration of the call and a one-instruction filter that
    // returns ALLOW. `NEW_LISTENER` makes the return value the notify fd.
    let listener = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            libc::SECCOMP_FILTER_FLAG_NEW_LISTENER,
            std::ptr::addr_of!(prog),
        )
    };
    if listener < 0 {
        // SAFETY: `_exit` in a forked child.
        unsafe { libc::_exit(EXIT_NONE) };
    }

    // The discriminator is EFAULT, not ENOTTY — measured on the matrix
    // 2026-09-07 after the first version got it backwards. The notify fd is an
    // anon inode with its own ioctl handler, so an unknown command falls to
    // that handler's `default:` arm and returns EINVAL; the VFS's ENOTTY, which
    // is what a file with no handler at all would give, is unreachable. A rule
    // written as `absent if ENOTTY` therefore answers "present" on every
    // kernel — an absence read as a value, in the check written to avoid one.
    //
    // A kernel that has ADDFD reaches `copy_from_user` and rejects the NULL
    // with EFAULT. Measured: 5.4 EINVAL, 5.10/5.15/6.1/6.8/7.0 EFAULT.
    //
    // SAFETY: an ioctl on the listener we just created, with a NULL argument
    // that the kernel is expected to reject rather than dereference.
    let errno = unsafe {
        *libc::__errno_location() = 0;
        libc::ioctl(
            libc::c_int::try_from(listener).unwrap_or(-1),
            libc::SECCOMP_IOCTL_NOTIF_ADDFD,
            std::ptr::null_mut::<libc::c_void>(),
        );
        *libc::__errno_location()
    };
    let code = if errno == libc::EFAULT {
        EXIT_UNOTIFY_ADDFD
    } else {
        EXIT_UNOTIFY
    };
    // SAFETY: `_exit` in a forked child; the listener fd dies with it.
    unsafe { libc::_exit(code) }
}

// ---------------------------------------------------------------------------
// The listener: trapping an `openat` and answering it (`F2.WS.05`)
// ---------------------------------------------------------------------------

use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

/// `SECCOMP_RET_USER_NOTIF` — the syscall is held and the supervisor is asked.
const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;

/// The audit arch this build traps for.
///
/// Checked in the filter before the syscall number is read, and it is a
/// security check rather than a formality: syscall numbers differ between
/// personalities, so a filter that read `nr` without pinning `arch` would trap
/// one number on x86-64 and a different syscall entirely under i386.
#[cfg(target_arch = "x86_64")]
const NATIVE_AUDIT_ARCH: u32 = 0xc000_003e;
/// As above, for aarch64.
#[cfg(target_arch = "aarch64")]
const NATIVE_AUDIT_ARCH: u32 = 0xc000_00b7;

/// Classic-BPF opcodes, by their kernel names.
const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JEQ_K: u16 = 0x15;
const BPF_RET_K_OP: u16 = 0x06;
/// `offsetof(struct seccomp_data, nr)`.
const SECCOMP_DATA_NR: u32 = 0;
/// The low half of `args[1]`, on the little-endian targets this builds for. An
/// `ioctl` request is 32 bits to the kernel, which ignores the high half: a
/// filter that compared all 64 would let the same request through with a bit set
/// above it.
const SECCOMP_DATA_ARG1_LOW: u32 = 24;
/// `offsetof(struct seccomp_data, arch)`.
const SECCOMP_DATA_ARCH: u32 = 4;

/// `SECCOMP_RET_ERRNO` — the syscall fails with the errno in the low 16 bits,
/// decided in the kernel, and nobody is woken.
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
/// `BPF_JMP | BPF_JSET | BPF_K` — jump when `A & k` is non-zero.
const BPF_JSET_K: u16 = 0x45;
/// `__X32_SYSCALL_BIT`. x32 shares x86-64's audit arch, so the arch check alone
/// never stops it; its syscall numbers carry this bit.
#[cfg(target_arch = "x86_64")]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// The syscalls whose path the supervisor decides.
///
/// **Every syscall that opens a path, and trapping one of them traps nothing.**
/// Measured on 2026-09-15 against a policy that denied a file: under a filter
/// that named `openat` alone, `open` and `openat2` opened it, and the supervisor
/// never saw either. That is not even the *retry by indirection* `DT-05`
/// describes — it succeeds first time — and it made the deny and escalate
/// classes decoration for anything that did not go through glibc. Measured
/// again on 2026-12-23: `creat` opened an escalate-class path with nobody
/// asked, so it is here too, with `open_by_handle_at` (`docs/24` point 47). The
/// list is checked against the kernel's syscall table, not against memory.
#[cfg(target_arch = "x86_64")]
const TRAPPED: [i64; 5] = [
    libc::SYS_open,
    libc::SYS_openat,
    libc::SYS_openat2,
    libc::SYS_creat,
    libc::SYS_open_by_handle_at,
];
/// As above. aarch64 has no `open` and no `creat`.
#[cfg(target_arch = "aarch64")]
const TRAPPED: [i64; 3] = [
    libc::SYS_openat,
    libc::SYS_openat2,
    libc::SYS_open_by_handle_at,
];

/// Refused in the kernel with `EPERM` (`docs/24` point 31). An `io_uring` ring
/// opens files without entering any syscall above — measured 2026-12-23, an
/// escalate-class path opened with nobody asked — and the supervisor cannot
/// reproduce a ring that submits operations later, from a kernel worker.
/// `EPERM` says the kernel has it and the policy refuses it; runtimes that use
/// `io_uring` fall back on it, as they do under codex's sandbox and Docker's
/// default profile, which refuse it the same way.
///
/// **And every call that gives an existing file another name** (`docs/26`
/// point 1). The supervisor decides on a path, so a file under a new name is
/// a file no rule covers: measured 2026-12-30, a denied and an escalate-class
/// file inside the write scope were read after one `link` or `rename`, with
/// nobody asked. Landlock stops a move between directories and not one within
/// a directory. Refusing costs little here, because this mode refuses every
/// open for writing, so the save that ends in a rename never gets that far.
/// The supervisor that reproduces writes (`F3.EN.12`) has to trap these
/// instead and decide on both names. `EPERM` and not `EXDEV`: `mv` answers
/// `EXDEV` by copying, which ends in a refused write and a worse message.
#[cfg(target_arch = "x86_64")]
const REFUSED_EPERM: [i64; 8] = [
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
    libc::SYS_link,
    libc::SYS_linkat,
    libc::SYS_rename,
    libc::SYS_renameat,
    libc::SYS_renameat2,
];
/// As above. aarch64 has no `link` and no `rename`.
#[cfg(target_arch = "aarch64")]
const REFUSED_EPERM: [i64; 6] = [
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
    libc::SYS_linkat,
    libc::SYS_renameat,
    libc::SYS_renameat2,
];

/// The `ioctl` requests refused with `EPERM`: the two that put text in a
/// terminal's input, as if it had been typed (`docs/28` point 2).
///
/// The permission prompt reads its answer from the session's own terminal, which
/// the supervised program holds too. `TIOCSTI` types one character;
/// `TIOCLINUX` pastes a selection on a virtual console. A kernel can be built or
/// set to refuse the first (`dev.tty.legacy_tiocsti`, since Linux 6.2), and that
/// is the host's choice; here it is the filter's.
const REFUSED_IOCTLS: [libc::c_ulong; 2] = [libc::TIOCSTI, libc::TIOCLINUX];

/// One classic-BPF instruction.
const fn bpf(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

/// The filter program, with every jump computed from the lists above.
///
/// In order: load the arch, and refuse a foreign one with `ENOSYS`; load the
/// syscall number, and on x86-64 refuse the x32 bit with `ENOSYS`; trap each of
/// [`TRAPPED`]; refuse each of [`REFUSED_EPERM`] with `EPERM`; for `ioctl`, load
/// the request and refuse each of [`REFUSED_IOCTLS`] with `EPERM`; allow the rest.
///
/// **A foreign ABI is refused, never allowed** (`docs/24` point 32). An x86-64
/// process can still issue i386 syscalls with `int 0x80` wherever the kernel
/// keeps IA32 emulation, and their numbers are i386's: measured on 2026-12-23,
/// an i386 `open` read an escalate-class file with nobody asked when this
/// program allowed every arch that was not ours. Refusing the whole ABI needs
/// no table per ABI, which would be wrong silently the day a syscall is added;
/// the cost is that a 32-bit or x32 program cannot run under trap mode, and
/// gets `ENOSYS` from its first syscall, as on a kernel without the ABI.
fn filter_program() -> Vec<libc::sock_filter> {
    let x32_check = usize::from(cfg!(target_arch = "x86_64"));
    let returns_at = 3 + x32_check + TRAPPED.len() + REFUSED_EPERM.len() + 2 + REFUSED_IOCTLS.len();
    let (ret_notif, ret_eperm, ret_enosys) = (returns_at + 1, returns_at + 2, returns_at + 3);
    // A jump's offset counts from the instruction after it.
    let to = |from: usize, target: usize| u8::try_from(target - from - 1).unwrap_or(u8::MAX);
    // `try_from`, not `as`: a truncated syscall number would trap a different
    // call than the one this filter names, and it would do it silently.
    let number = |nr: i64| u32::try_from(nr).unwrap_or(u32::MAX);
    let errno = |e: i32| SECCOMP_RET_ERRNO | u32::try_from(e).unwrap_or(1);

    let mut program = Vec::with_capacity(returns_at + 4);
    program.push(bpf(BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_ARCH));
    program.push(bpf(BPF_JEQ_K, 0, to(1, ret_enosys), NATIVE_AUDIT_ARCH));
    program.push(bpf(BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_NR));
    #[cfg(target_arch = "x86_64")]
    {
        let at = program.len();
        program.push(bpf(BPF_JSET_K, to(at, ret_enosys), 0, X32_SYSCALL_BIT));
    }
    for nr in TRAPPED {
        let at = program.len();
        program.push(bpf(BPF_JEQ_K, to(at, ret_notif), 0, number(nr)));
    }
    for nr in REFUSED_EPERM {
        let at = program.len();
        program.push(bpf(BPF_JEQ_K, to(at, ret_eperm), 0, number(nr)));
    }
    // Last, because the load replaces the syscall number.
    let at = program.len();
    let ioctl = number(libc::SYS_ioctl);
    program.push(bpf(BPF_JEQ_K, 0, to(at, returns_at), ioctl));
    program.push(bpf(BPF_LD_W_ABS, 0, 0, SECCOMP_DATA_ARG1_LOW));
    for request in REFUSED_IOCTLS {
        let at = program.len();
        let request = u32::try_from(request).unwrap_or(u32::MAX);
        program.push(bpf(BPF_JEQ_K, to(at, ret_eperm), 0, request));
    }
    program.push(bpf(BPF_RET_K_OP, 0, 0, SECCOMP_RET_ALLOW));
    program.push(bpf(BPF_RET_K_OP, 0, 0, SECCOMP_RET_USER_NOTIF));
    program.push(bpf(BPF_RET_K_OP, 0, 0, errno(libc::EPERM)));
    program.push(bpf(BPF_RET_K_OP, 0, 0, errno(libc::ENOSYS)));
    program
}

/// Install the escalate-class filter on **this** process and return the
/// listener.
///
/// Every syscall that opens a path is trapped; `io_uring`, every call that
/// renames or links a file, the requests that type into a terminal, and any
/// syscall of a foreign ABI are refused in the kernel; and everything else is allowed
/// ([`filter_program`]). The filter is irreversible and inherited across
/// `exec`, which is why it is installed in `aisme run`'s pre-exec hook: after
/// `exec` there is a window, and a window is what this design has none of.
///
/// **A supervisor that dies denies, and the kernel does that for us**: a
/// `USER_NOTIF` syscall whose listener has closed returns `ENOSYS` to the
/// target. There is no default action of ours to get wrong.
///
/// # Errors
///
/// `Unsupported` when `PR_SET_NO_NEW_PRIVS` or `seccomp(2)` refuses, with the
/// kernel's own errno — a kernel without the notifier is a named degradation,
/// not a panic.
pub fn install_openat_filter() -> aisme_core::error::Result<OwnedFd> {
    use aisme_core::error::Error;

    // Required without CAP_SYS_ADMIN, and harmless with it. Without it the
    // kernel refuses to install any filter at all.
    // SAFETY: `prctl` with `PR_SET_NO_NEW_PRIVS` takes no pointers.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(Error::unsupported(format!(
            "PR_SET_NO_NEW_PRIVS: {}",
            std::io::Error::last_os_error()
        )));
    }

    let filter = filter_program();
    let prog = libc::sock_fprog {
        len: u16::try_from(filter.len()).unwrap_or(u16::MAX),
        filter: filter.as_ptr().cast_mut(),
    };

    // SAFETY: `prog` and the `filter` it points at outlive the call, and the
    // program is the one `filter_program` built. `NEW_LISTENER` makes the return
    // value the notify fd rather than 0.
    let listener = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            libc::SECCOMP_FILTER_FLAG_NEW_LISTENER,
            std::ptr::addr_of!(prog),
        )
    };
    let listener = RawFd::try_from(listener)
        .map_err(|_| Error::unsupported("seccomp returned a listener that is not a descriptor"))?;
    if listener < 0 {
        return Err(Error::unsupported(format!(
            "seccomp(SET_MODE_FILTER, NEW_LISTENER): {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: the kernel just gave us this descriptor and nothing else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(listener) })
}

/// One held syscall, as the supervisor sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Notification {
    /// The kernel's cookie for this notification. It is **not** an index: it is
    /// checked with `ID_VALID` before every answer, because a target that died
    /// frees the id for reuse and answering into a reused one would decide
    /// somebody else's syscall.
    pub id: u64,
    /// The thread that made the call.
    pub pid: u32,
    /// The syscall number.
    pub nr: i32,
    /// Its six arguments, unread. **Nothing here may decide anything on its
    /// own**: the path argument is a pointer into the target's memory, which
    /// the target can rewrite after we read it (`I-28`).
    pub args: [u64; 6],
}

impl Notification {
    /// The directory descriptor argument of an `openat`, read as the kernel
    /// stored it.
    ///
    /// **Truncate and reinterpret; never range-check.** A descriptor is a
    /// 32-bit value and the kernel leaves it in a 64-bit argument slot without
    /// sign-extending, so `AT_FDCWD` — which is `-100` — arrives as
    /// `0x0000_0000_ffff_ff9c`. `i32::try_from` on that is an **error**, and a
    /// caller that wrote `.unwrap_or(0)` would turn the commonest `openat` in
    /// the system into one relative to file descriptor **0**: an absence read
    /// as a value, in the conversion written to avoid one. Measured, not
    /// reasoned: the first version of this code did exactly that and refused
    /// every plain `open` as "relative to a descriptor".
    #[must_use]
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        reason = "the argument slot holds a 32-bit descriptor; truncating is the correct read"
    )]
    pub const fn dirfd(&self) -> i32 {
        self.args[0] as i64 as i32
    }

    /// The flags argument of an `openat`, read the same way and for the same
    /// reason.
    #[must_use]
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        reason = "the argument slot holds a 32-bit flag set; truncating is the correct read"
    )]
    pub const fn open_flags(&self) -> i32 {
        self.args[2] as i64 as i32
    }

    /// The path argument: a **pointer** into the target's memory, never a path.
    #[must_use]
    pub const fn path_addr(&self) -> u64 {
        self.args[1]
    }

    /// The `(dirfd, path pointer, flags)` of a held open, whatever syscall
    /// asked for it — or `None` for a shape this supervisor cannot reproduce.
    ///
    /// **The trapped syscalls open a path and they do not agree on their
    /// arguments.** `openat(dirfd, path, flags)` is the shape the accessors
    /// above read. `open(path, flags, mode)` has no descriptor argument at all,
    /// so reading `args[0]` as one would take a *pointer* for a file descriptor.
    /// `creat(path, mode)` has no flags argument: it means `O_CREAT | O_WRONLY |
    /// O_TRUNC`. `openat2(dirfd, path, how, size)` keeps its flags inside a
    /// `struct open_how` in the target's memory, together with a `resolve` field
    /// that changes what the path even means. `open_by_handle_at` names no path
    /// at all, only a handle.
    ///
    /// `openat2` and `open_by_handle_at` are therefore **refused**, and that is
    /// `I-28` rather than
    /// laziness: an open the supervisor cannot reproduce is denied with the
    /// reason, never permitted, because a descriptor that does not mean what
    /// the caller asked for is worse than a refusal — the caller will use it
    /// believing it does. A caller that asked for `RESOLVE_BENEATH` and was
    /// handed a descriptor opened without it has been given an answer it will
    /// trust and must not. Reading `open_how` and honouring it is `F3.EN.12`'s,
    /// with the rest of the widening.
    #[must_use]
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        reason = "the argument slot holds a 32-bit flag set; truncating is the correct read, \
                  for the reason `open_flags` states"
    )]
    pub fn open_request(&self) -> Option<OpenRequest> {
        #[cfg(target_arch = "x86_64")]
        if self.nr == i32::try_from(libc::SYS_open).unwrap_or(-1) {
            return Some(OpenRequest {
                dirfd: libc::AT_FDCWD,
                path_addr: self.args[0],
                flags: self.args[1] as i64 as i32,
            });
        }
        if self.nr == i32::try_from(libc::SYS_openat).unwrap_or(-1) {
            return Some(OpenRequest {
                dirfd: self.dirfd(),
                path_addr: self.path_addr(),
                flags: self.open_flags(),
            });
        }
        // `creat(path, mode)` is `open(path, O_CREAT | O_WRONLY | O_TRUNC,
        // mode)`, which the subset refuses by name (`docs/24` point 47).
        #[cfg(target_arch = "x86_64")]
        if self.nr == i32::try_from(libc::SYS_creat).unwrap_or(-1) {
            return Some(OpenRequest {
                dirfd: libc::AT_FDCWD,
                path_addr: self.args[0],
                flags: libc::O_CREAT | libc::O_WRONLY | libc::O_TRUNC,
            });
        }
        None
    }

    /// The name of a trapped syscall whose shape this supervisor does not
    /// reproduce, for the refusal's record. A fixed name would misname every
    /// shape but one.
    #[must_use]
    pub fn shape_name(&self) -> &'static str {
        if self.nr == i32::try_from(libc::SYS_openat2).unwrap_or(-1) {
            "openat2"
        } else if self.nr == i32::try_from(libc::SYS_open_by_handle_at).unwrap_or(-1) {
            "open_by_handle_at"
        } else {
            "a syscall this filter does not name"
        }
    }
}

/// One held open, in the shape the supervisor reasons about.
///
/// The three syscalls that reach it disagree about their arguments, so they are
/// normalised here rather than at each use — a caller that had to remember
/// which syscall it was looking at would eventually forget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenRequest {
    /// The directory the path is relative to; `AT_FDCWD` when the syscall has
    /// no descriptor argument.
    pub dirfd: i32,
    /// A **pointer** into the target's memory, never a path.
    pub path_addr: u64,
    /// The open flags.
    pub flags: i32,
}

/// Wait for the next held syscall.
///
/// # Errors
///
/// The ioctl's errno. `ENOENT` means the target died while we waited, which is
/// ordinary and not a fault.
pub fn recv(listener: BorrowedFd<'_>) -> aisme_core::error::Result<Notification> {
    recv_errno(listener).map_err(|errno| {
        aisme_core::error::Error::unsupported(format!(
            "NOTIF_RECV: {}",
            std::io::Error::from_raw_os_error(errno)
        ))
    })
}

/// [`recv`], keeping the errno: [`next_held`] tells a dead target from a
/// listener that failed by it.
fn recv_errno(listener: BorrowedFd<'_>) -> Result<Notification, i32> {
    // SAFETY: a zeroed `seccomp_notif` is the documented input; the kernel
    // fills it. The struct comes from `libc`, so its layout is the kernel's.
    let mut req: libc::seccomp_notif = unsafe { std::mem::zeroed() };
    // SAFETY: the ioctl writes into `req`, which we own and which outlives it.
    let rc = unsafe {
        libc::ioctl(
            listener.as_raw_fd(),
            libc::SECCOMP_IOCTL_NOTIF_RECV,
            std::ptr::addr_of_mut!(req),
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO));
    }
    Ok(Notification {
        id: req.id,
        pid: req.pid,
        nr: req.data.nr,
        args: req.data.args,
    })
}

/// The next held syscall, or `None` when no process wears the filter any more.
///
/// **`poll` before `NOTIF_RECV`, because only `poll` reports the end on every
/// kernel this runs on** (`docs/24` point 52). Before 6.11 `NOTIF_RECV` sleeps
/// for ever once the last process is gone (`recv_wait_event` in
/// `kernel/seccomp.c`), while `poll` answers `POLLHUP` when the filter has no
/// user left. There the kernel drops a process from the filter when it is
/// **reaped**, not when it exits (`release_task` in `kernel/exit.c`), so
/// whoever forked the target must be waiting for it while this runs.
///
/// A target that dies while held leaves `NOTIF_RECV` with `ENOENT`, and a signal
/// interrupts either call with `EINTR`. Neither ends the session: its other
/// processes still need answers.
///
/// # Errors
///
/// `poll`'s or the ioctl's errno, when the listener itself failed.
fn next_held(listener: BorrowedFd<'_>) -> aisme_core::error::Result<Option<Notification>> {
    let failed = |errno: i32| {
        aisme_core::error::Error::unsupported(format!(
            "waiting for a held syscall: {}",
            std::io::Error::from_raw_os_error(errno)
        ))
    };
    loop {
        let mut waiting = libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one `pollfd` we own, which outlives the call.
        if unsafe { libc::poll(std::ptr::addr_of_mut!(waiting), 1, -1) } < 0 {
            match std::io::Error::last_os_error().raw_os_error() {
                Some(libc::EINTR) => continue,
                errno => return Err(failed(errno.unwrap_or(libc::EIO))),
            }
        }
        if waiting.revents & libc::POLLIN == 0 {
            return Ok(None);
        }
        match recv_errno(listener) {
            Ok(held) => return Ok(Some(held)),
            Err(libc::ENOENT | libc::EINTR) => {}
            Err(errno) => return Err(failed(errno)),
        }
    }
}

/// Whether the notification is still live.
///
/// Called before **every** answer. A target that died frees its id, and the
/// kernel may hand the same id to another notification; answering into a reused
/// id would decide a syscall nobody asked us about.
#[must_use]
pub fn id_valid(listener: BorrowedFd<'_>, id: u64) -> bool {
    let mut id = id;
    // SAFETY: the ioctl reads the u64 we point at and writes nothing.
    unsafe {
        libc::ioctl(
            listener.as_raw_fd(),
            libc::SECCOMP_IOCTL_NOTIF_ID_VALID,
            std::ptr::addr_of_mut!(id),
        ) == 0
    }
}

/// Fail the held syscall with `errno`.
///
/// **This is the only answer F2 gives.** `SECCOMP_USER_NOTIF_FLAG_CONTINUE` is
/// never used to permit a syscall that carries a path: the kernel re-resolves
/// the string *after* the decision, so a rename of any directory component —
/// by any process on the machine, inside the session or not — changes what the
/// human authorized (`I-28`, `H-01`). The allow path delivers a descriptor the
/// supervisor opened and validated, and it arrives with the rest of `F2.WS.05`.
///
/// # Errors
///
/// The ioctl's errno, except a stale id, which is reported as success: the
/// syscall it named is already gone, and that is the outcome we wanted.
pub fn respond_deny(
    listener: BorrowedFd<'_>,
    id: u64,
    errno: i32,
) -> aisme_core::error::Result<()> {
    use aisme_core::error::Error;

    if !id_valid(listener, id) {
        return Ok(());
    }
    let resp = libc::seccomp_notif_resp {
        id,
        val: 0,
        // The kernel wants the *negated* errno here, as a syscall return does.
        error: -errno,
        flags: 0,
    };
    // SAFETY: the ioctl reads `resp`, which we own and which outlives it.
    let rc = unsafe {
        libc::ioctl(
            listener.as_raw_fd(),
            libc::SECCOMP_IOCTL_NOTIF_SEND,
            std::ptr::addr_of!(resp),
        )
    };
    if rc != 0 {
        let e = std::io::Error::last_os_error();
        // The target died between ID_VALID and here. Its syscall is gone, which
        // is the outcome we wanted, so it is not a failure of ours.
        if e.raw_os_error() == Some(libc::ENOENT) {
            return Ok(());
        }
        return Err(Error::unsupported(format!("NOTIF_SEND: {e}")));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Carrying the listener to the supervisor (`F2.WS.05`)
// ---------------------------------------------------------------------------

/// Send one descriptor over a Unix socket with `SCM_RIGHTS`.
///
/// `SECCOMP_FILTER_FLAG_NEW_LISTENER` hands the notify fd to the process that
/// installed the filter — `aisme run`, which `exec`s the instant after — while
/// the loop that answers it lives in `agentd`. Every other way of bridging that
/// gap costs more: keeping the fd means the `fork` that would give up the pid,
/// the terminal and an unskippable chain, and `pidfd_getfd` from the daemon
/// needs `PTRACE_MODE_ATTACH`, which Yama's default scope refuses for a
/// non-descendant.
///
/// **This is not the descriptor `docs/06` point 3 refused.** That was a
/// *writable policy map*, which would hand the daemon authority the privilege
/// split exists to remove. A notify fd hands it exactly the authority it must
/// have — answer one held syscall, for one session — and it cannot change what
/// the kernel enforces.
///
/// # Errors
///
/// The `sendmsg` errno.
pub fn send_fd(
    socket: BorrowedFd<'_>,
    fd: BorrowedFd<'_>,
    payload: &[u8],
) -> aisme_core::error::Result<()> {
    use aisme_core::error::Error;

    // The descriptor travels **with its own request**, not beside it. SCM_RIGHTS
    // needs at least one byte of ordinary data, and a filler byte would land in
    // the reader's stream ahead of the line it belongs to — measured: the
    // daemon received `\0{"jsonrpc"…}` and the request did not parse, while the
    // filtered session died with ENOSYS because nobody answered it.
    if payload.is_empty() {
        return Err(Error::unsupported(
            "a descriptor must travel with its request; SCM_RIGHTS needs a byte of data",
        ));
    }
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr().cast::<libc::c_void>().cast_mut(),
        iov_len: payload.len(),
    };
    // SAFETY: `CMSG_SPACE` is a pure size computation.
    let space = unsafe { libc::CMSG_SPACE(u32::try_from(size_of::<RawFd>()).unwrap_or(4)) };
    let mut control = vec![0u8; space as usize];

    // SAFETY: a zeroed `msghdr` is the documented starting point; every field
    // used below is set before the call.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = std::ptr::addr_of_mut!(iov);
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = control.len() as _;

    // SAFETY: `msg.msg_control` points at `control`, which is large enough for
    // one `SCM_RIGHTS` header carrying one descriptor, and outlives the call.
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(std::ptr::addr_of!(msg));
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(u32::try_from(size_of::<RawFd>()).unwrap_or(4)) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>(), fd.as_raw_fd());
    }

    // SAFETY: `msg` is fully initialised above and outlives the call.
    let sent = unsafe { libc::sendmsg(socket.as_raw_fd(), std::ptr::addr_of!(msg), 0) };
    if sent < 0 {
        return Err(Error::unsupported(format!(
            "sendmsg(SCM_RIGHTS): {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// Receive one descriptor sent with [`send_fd`].
///
/// # Errors
///
/// The `recvmsg` errno, or a message that carried no descriptor — which is a
/// refusal and not a zero: a caller that read "no fd" as fd 0 would answer
/// notifications on its own stdin.
pub fn recv_fd(socket: BorrowedFd<'_>) -> aisme_core::error::Result<OwnedFd> {
    use aisme_core::error::Error;

    let mut payload = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: 1,
    };
    // SAFETY: a pure size computation.
    let space = unsafe { libc::CMSG_SPACE(u32::try_from(size_of::<RawFd>()).unwrap_or(4)) };
    let mut control = vec![0u8; space as usize];

    // SAFETY: a zeroed `msghdr`, with every field used below set before the call.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = std::ptr::addr_of_mut!(iov);
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = control.len() as _;

    // SAFETY: `msg` is initialised and the kernel writes only into the buffers
    // it points at, both of which outlive the call.
    let got = unsafe { libc::recvmsg(socket.as_raw_fd(), std::ptr::addr_of_mut!(msg), 0) };
    if got < 0 {
        return Err(Error::unsupported(format!(
            "recvmsg(SCM_RIGHTS): {}",
            std::io::Error::last_os_error()
        )));
    }

    // SAFETY: reading back the control message the kernel just wrote, from the
    // buffer we supplied.
    let fd = unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(std::ptr::addr_of!(msg));
        if cmsg.is_null()
            || (*cmsg).cmsg_level != libc::SOL_SOCKET
            || (*cmsg).cmsg_type != libc::SCM_RIGHTS
        {
            return Err(Error::unsupported(
                "the message carried no descriptor; a listener is not optional",
            ));
        }
        std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>())
    };
    if fd < 0 {
        return Err(Error::unsupported("the descriptor received is not one"));
    }
    // SAFETY: the kernel installed this descriptor in our table and nothing
    // else owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

// ---------------------------------------------------------------------------
// The allow path: a descriptor the supervisor opened (`I-28`, `F2.WS.05`)
// ---------------------------------------------------------------------------

/// `RESOLVE_NO_MAGICLINKS` — refuse to traverse `/proc/*/fd/*` and friends,
/// which are links whose target changes under the resolver.
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;

/// `SECCOMP_ADDFD_FLAG_SEND` — install the descriptor **and** return it as the
/// syscall's value, in one step. Kernel ≥ 5.14.
const ADDFD_FLAG_SEND: u32 = 0x02;

/// Why an `openat` cannot be permitted as asked.
///
/// Every variant names the thing that stopped it, because "unsupported" tells
/// an operator nothing they can act on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unreproducible {
    /// A flag outside the F2 subset, by the name the caller used.
    Flag(&'static str),
    /// The call named a directory descriptor rather than the cwd.
    RelativeToDescriptor,
}

impl Unreproducible {
    /// The operator's words.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Unreproducible::Flag(name) => name,
            Unreproducible::RelativeToDescriptor => {
                "openat relative to a directory descriptor (F2 reproduces AT_FDCWD only)"
            }
        }
    }
}

/// `O_LARGEFILE` as the kernel numbers it. glibc defines `O_LARGEFILE` as `0`
/// on 64-bit targets, so `libc::O_LARGEFILE` is `0` there, while a caller may
/// still pass the kernel's bit, which musl defines. It is a no-op on a 64-bit
/// kernel, which forces large-file semantics itself.
const KERNEL_O_LARGEFILE: i32 = 0o100_000;

/// The open flags the supervisor reproduces **exactly**, beside `O_RDONLY`
/// (`docs/24` point 49). Every other bit is refused, named where it has a name.
///
/// - `O_CLOEXEC`: the descriptor is installed close-on-exec only when asked.
/// - `O_NONBLOCK`, `O_NOCTTY`, `O_NOATIME`: passed to the reopen, which runs as
///   the same user as the caller, so `O_NOATIME`'s owner check gives the same
///   answer and its `EPERM` is passed back.
/// - `O_NOFOLLOW`: the locate uses it, and a final symbolic link is answered
///   `ELOOP`, which is what the kernel answers.
/// - `O_LARGEFILE`: a no-op on 64-bit, in both its spellings.
/// - `O_DIRECTORY`: a read-only directory open is reproduced, and anything that
///   is not a directory answers `ENOTDIR`, as the kernel does (`docs/24` point
///   45). Without it, any interpreter whose
///   importer lists directories cannot start under trap mode.
const REPRODUCED: i32 = libc::O_CLOEXEC
    | libc::O_DIRECTORY
    | libc::O_NONBLOCK
    | libc::O_NOCTTY
    | libc::O_NOATIME
    | libc::O_NOFOLLOW
    | libc::O_LARGEFILE
    | KERNEL_O_LARGEFILE;

/// Whether the supervisor can reproduce this `openat` exactly.
///
/// **An allowlist, not a denylist.** The supervisor opens for reading with the
/// flags in [`REPRODUCED`], each reproduced as the kernel would. Anything whose
/// effect it cannot reproduce — a create, a truncate, an append, a write mode,
/// `O_DIRECT`, a synchronous mode, or a bit it does not know — is **denied with
/// the flag named**, never permitted: a descriptor that does not mean what the
/// caller asked for is worse than a refusal, because the caller will use it
/// believing it does. A denylist could not keep that promise as the kernel
/// adds flags; measured on 2026-12-23, it handed a caller that asked for
/// `O_NOFOLLOW` the target of a symbolic link (`docs/24` point 49).
///
/// # Errors
///
/// The first flag that puts the call outside the subset.
pub fn reproducible(dirfd: i32, flags: i32) -> Result<(), Unreproducible> {
    if dirfd != libc::AT_FDCWD {
        return Err(Unreproducible::RelativeToDescriptor);
    }
    for (bit, name) in [
        // Whole masks first: `O_TMPFILE` carries `O_DIRECTORY`'s bit and
        // `O_SYNC` carries `O_DSYNC`'s, so each is tested as its own pattern
        // before the single bits it contains.
        (libc::O_TMPFILE, "O_TMPFILE"),
        (libc::O_SYNC, "O_SYNC"),
        (libc::O_DSYNC, "O_DSYNC"),
        (libc::O_CREAT, "O_CREAT"),
        (libc::O_TRUNC, "O_TRUNC"),
        (libc::O_APPEND, "O_APPEND"),
        (libc::O_EXCL, "O_EXCL"),
        (libc::O_PATH, "O_PATH"),
        (libc::O_DIRECT, "O_DIRECT"),
        (libc::O_ASYNC, "O_ASYNC"),
    ] {
        if flags & bit == bit {
            return Err(Unreproducible::Flag(name));
        }
    }
    match flags & libc::O_ACCMODE {
        libc::O_RDONLY => {}
        libc::O_WRONLY => return Err(Unreproducible::Flag("O_WRONLY")),
        _ => return Err(Unreproducible::Flag("O_RDWR")),
    }
    if flags & !(REPRODUCED | libc::O_ACCMODE) != 0 {
        return Err(Unreproducible::Flag("an unrecognised flag bit"));
    }
    Ok(())
}

/// Read the target's path argument out of its memory.
///
/// **Nothing decided from this may be delivered to the target as permission to
/// re-resolve it.** The string is read to learn what to open; what the target
/// receives is the descriptor this supervisor opened from it. If the target
/// rewrites the buffer after this read, it changes nothing: the file was
/// already chosen, opened and validated, and an fd names an inode rather than
/// a name (`I-28`).
///
/// # Errors
///
/// `process_vm_readv`'s errno, or a path with no terminator inside the window
/// read — which is refused rather than truncated into a shorter path that
/// names a different file.
pub fn read_target_path(pid: u32, addr: u64) -> aisme_core::error::Result<std::ffi::CString> {
    use aisme_core::error::Error;

    let mut buf = [0u8; libc::PATH_MAX as usize];
    let local = libc::iovec {
        iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: buf.len(),
    };
    let remote = libc::iovec {
        iov_base: usize::try_from(addr).unwrap_or(0) as *mut libc::c_void,
        iov_len: buf.len(),
    };
    // SAFETY: both iovecs point at storage that outlives the call; the remote
    // one is the target's and the kernel validates it, returning EFAULT rather
    // than faulting us.
    let got = unsafe {
        libc::process_vm_readv(
            libc::pid_t::try_from(pid).unwrap_or(-1),
            std::ptr::addr_of!(local),
            1,
            std::ptr::addr_of!(remote),
            1,
            0,
        )
    };
    if got < 0 {
        // A short read at the end of a mapping is ordinary; retry the tail in
        // one page so a path near a boundary is not lost. F2 keeps it simple
        // and refuses, naming it, rather than reading a partial path.
        return Err(Error::unsupported(format!(
            "process_vm_readv from {pid}: {}",
            std::io::Error::last_os_error()
        )));
    }
    let len = usize::try_from(got).unwrap_or(0);
    let end = buf[..len]
        .iter()
        .position(|b| *b == 0)
        .ok_or_else(|| Error::unsupported("the path argument has no terminator"))?;
    std::ffi::CString::new(&buf[..end])
        .map_err(|e| Error::unsupported(format!("the path argument: {e}")))
}

/// Open `path` the way the target asked, from the target's own directory.
///
/// Resolved relative to `/proc/<pid>/cwd`, so a relative path means what it
/// meant to the caller, and with `RESOLVE_NO_MAGICLINKS`, so the resolution
/// cannot be steered through a link whose target moves.
///
/// # Errors
///
/// `openat2`'s errno — including the target's own `ENOENT`, which is the
/// answer the caller would have got and is passed back unchanged.
/// Locate what the target's path names, **without opening it for reading**.
///
/// Returns an `O_PATH` descriptor: it names the file and cannot read or write
/// it. That is exactly what a decision needs, and it is what lets the decision
/// happen **before** anything is opened for real — `docs/05` §5.3's order,
/// which is *"`openat2` … → evaluate **the opened file** against the compiled
/// policy → `ADDFD`"*.
///
/// **Why `O_PATH` and not a read descriptor.** Deciding after a real open would
/// mean opening files the policy is about to refuse, and opening a FIFO for
/// reading blocks until a writer appears — so a denied path could hang the
/// supervisor. `O_PATH` never blocks and works for any file type.
///
/// # Errors
///
/// The target's own, most often `ENOENT`.
pub fn locate_as_target(pid: u32, path: &std::ffi::CStr) -> aisme_core::error::Result<OwnedFd> {
    locate_errno(pid, path, false).map_err(|errno| {
        aisme_core::error::Error::unsupported(format!(
            "locating {}: {}",
            path.to_string_lossy(),
            std::io::Error::from_raw_os_error(errno)
        ))
    })
}

/// [`locate_as_target`], keeping the kernel's errno instead of a sentence.
///
/// The supervisor needs the number, not the words: *this file is not there* and
/// *this file is refused* are different answers to the caller, and the only
/// place the difference still exists is the errno the kernel just returned.
/// Formatting it into a message is where it used to be lost.
///
/// `nofollow` is the caller's `O_NOFOLLOW`: with it the locate stops at a final
/// symbolic link and names the link itself, which the caller of this function
/// answers with `ELOOP` (`docs/24` point 49).
fn locate_errno(pid: u32, path: &std::ffi::CStr, nofollow: bool) -> Result<OwnedFd, i32> {
    let mut flags = libc::O_PATH | libc::O_CLOEXEC;
    if nofollow {
        flags |= libc::O_NOFOLLOW;
    }
    open_relative_to_target(pid, path, u64::try_from(flags).unwrap_or(0))
}

/// What a located file's type decides on its own, before any policy is asked:
/// the errno to answer and the reason to record, or `None` to go on. The order
/// is the kernel's (`do_open` checks the directory before `may_open` checks the
/// link).
///
/// - `O_DIRECTORY` on anything else answers `ENOTDIR` (`docs/24` point 45).
/// - `O_NOFOLLOW` on a final symbolic link answers `ELOOP`. Following it instead
///   would hand a caller that refuses links, to defend itself, the very file it
///   refused (`docs/24` point 49, `I-03`).
/// - A FIFO opened without `O_NONBLOCK` is refused, not reproduced (`docs/24`
///   point 48). Reopening one for reading blocks until a writer appears, and the
///   supervisor answers one notification at a time, so it would hold every open
///   of the session, not only the caller's — measured: a session hung until its
///   timeout. Adding `O_NONBLOCK` would hand over a descriptor whose reads end
///   at once, which is not what the caller asked for (`I-10`). A caller that
///   asked for it gets exactly that, and the reopen returns at once.
fn refused_by_type(kind: u32, flags: i32) -> Option<(i32, &'static str)> {
    if flags & libc::O_DIRECTORY != 0 && kind != libc::S_IFDIR {
        return Some((libc::ENOTDIR, "not a directory"));
    }
    if flags & libc::O_NOFOLLOW != 0 && kind == libc::S_IFLNK {
        return Some((
            libc::ELOOP,
            "the final component is a symbolic link and O_NOFOLLOW was asked",
        ));
    }
    if flags & libc::O_NONBLOCK == 0 && kind == libc::S_IFIFO {
        return Some((
            libc::EACCES,
            "a FIFO is not reproduced: opening one would hold the supervisor until a writer appears",
        ));
    }
    None
}

/// [`locate_errno`], with `/proc/self` meaning the **target**.
///
/// `/proc/self` and `/proc/thread-self` name whoever resolves them, and here
/// that is the supervisor: measured on 2026-12-30, a supervised process read the
/// supervisor's `/proc/self/status`, and listing `/proc/self/fd` gave it the
/// supervisor's descriptors, which is the list Python closes from before an
/// `exec` (`docs/24` point 53). The located file says where it landed whatever
/// the spelling — `/dev/fd` and `/proc/mounts` reach the same place — so the
/// test is on what it names, and the target's own entry is located instead.
///
/// A caller that spells the supervisor's pid out is asking about the supervisor
/// and is answered about it.
fn locate_for_target(pid: u32, path: &std::ffi::CStr, nofollow: bool) -> Result<OwnedFd, i32> {
    let located = locate_errno(pid, path, nofollow)?;
    let own = format!("/proc/{}", std::process::id());
    let Ok(named) = canonical_path(&located) else {
        return Ok(located);
    };
    let Some(rest) = named.strip_prefix(&own) else {
        return Ok(located);
    };
    if !(rest.is_empty() || rest.starts_with('/')) || path.to_bytes().starts_with(own.as_bytes()) {
        return Ok(located);
    }
    let group = thread_group(pid).ok_or(libc::EACCES)?;
    // SAFETY: `gettid` takes nothing and cannot fail.
    let own_thread = format!("/task/{}", unsafe { libc::gettid() });
    // `thread-self` lands on `/proc/<pid>/task/<tid>`; `self` on `/proc/<pid>`.
    let theirs = match rest.strip_prefix(&own_thread) {
        Some(tail) if tail.is_empty() || tail.starts_with('/') => {
            format!("/proc/{group}/task/{pid}{tail}")
        }
        _ => format!("/proc/{group}{rest}"),
    };
    let theirs = std::ffi::CString::new(theirs).map_err(|_| libc::EACCES)?;
    locate_errno(pid, &theirs, nofollow)
}

/// The thread group of a thread: `/proc/self` names the group, and a
/// notification carries the thread.
fn thread_group(tid: u32) -> Option<u32> {
    std::fs::read_to_string(format!("/proc/{tid}/status"))
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("Tgid:"))?
        .trim()
        .parse()
        .ok()
}

/// The file type of a located descriptor, as its `S_IFMT` bits.
///
/// `fstat` works on an `O_PATH` descriptor and never opens the file, so asking
/// what a path names cannot block, whatever it names.
///
/// # Errors
///
/// `fstat`'s errno.
fn file_type(fd: &OwnedFd) -> Result<u32, i32> {
    use std::os::fd::AsRawFd as _;

    // SAFETY: a zeroed `stat` is a valid output buffer; the kernel fills it.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a descriptor we own and a buffer that outlives the call.
    if unsafe { libc::fstat(fd.as_raw_fd(), std::ptr::addr_of_mut!(st)) } != 0 {
        return Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EACCES));
    }
    Ok(st.st_mode & libc::S_IFMT)
}

/// What a descriptor actually names, as an absolute path.
///
/// **This is the string a decision must be taken on.** The path a process asks
/// for is a *spelling*, not a file: measured on 2026-09-15, a policy denying a
/// file was defeated by a symbolic link to it, because the rule was matched
/// against what the caller typed and the descriptor was then opened from the
/// same string. `RESOLVE_NO_MAGICLINKS` stops `/proc/self/root/…` and does not
/// stop an ordinary symlink, which is why the flag alone was not enough.
///
/// # Errors
///
/// The link could not be read, or it does not name a path — a deleted file
/// reads as `"… (deleted)"` and is refused here rather than decided about.
pub fn canonical_path(fd: &OwnedFd) -> aisme_core::error::Result<String> {
    use aisme_core::error::Error;
    use std::os::fd::AsRawFd as _;

    let link = format!("/proc/self/fd/{}", fd.as_raw_fd());
    let resolved = std::fs::read_link(&link)
        .map_err(|e| Error::unsupported(format!("{link}: {e}")))?
        .to_string_lossy()
        .into_owned();
    if !resolved.starts_with('/') || resolved.ends_with(" (deleted)") {
        return Err(Error::unsupported(format!(
            "the descriptor names {resolved:?}, which is not a path a rule can be matched against"
        )));
    }
    Ok(resolved)
}

/// Turn a located file into the read descriptor the caller asked for.
///
/// Reopened **through the descriptor**, never through the path: `/proc/self/fd`
/// resolves to the inode this descriptor already names, so nothing is looked up
/// a second time and the file the policy was evaluated on is the file the
/// target receives. That is `I-28`, and re-resolving the string here would give
/// it away after paying for it.
///
/// `flags` is the caller's. The reopen carries the bits that change what it
/// opens and how — `O_NONBLOCK`, `O_NOCTTY`, `O_NOATIME` — so the descriptor
/// handed over means what was asked for ([`REPRODUCED`]). `O_DIRECTORY` and
/// `O_NOFOLLOW` are settled before it, on the located file's type.
///
/// # Errors
///
/// The reopen's errno, so a caller can pass on an answer the kernel would have
/// given it, such as `EPERM` for `O_NOATIME` on a file it does not own.
pub fn open_located(located: &OwnedFd, flags: i32) -> Result<OwnedFd, i32> {
    use std::os::fd::AsRawFd as _;

    let link = std::ffi::CString::new(format!("/proc/self/fd/{}", located.as_raw_fd()))
        .map_err(|_| libc::EACCES)?;
    let carried = flags & (libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_NOATIME);
    // SAFETY: a NUL-terminated path that outlives the call.
    let fd = unsafe { libc::open(link.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC | carried) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EACCES));
    }
    // SAFETY: the kernel just gave us this descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Open `path` as `pid` would, with `flags`, refusing magic links.
///
/// Returns the kernel's **errno** on failure rather than a sentence: the
/// caller answers a held syscall, and what it has to answer with is a number.
/// A failure that is the supervisor's own rather than the path's — it could not
/// reach the target's working directory — is reported as `EACCES`, because the
/// caller asked about a file and "there is no such file" would be a claim this
/// supervisor never established.
fn open_relative_to_target(pid: u32, path: &std::ffi::CStr, flags: u64) -> Result<OwnedFd, i32> {
    let Ok(cwd) = std::ffi::CString::new(format!("/proc/{pid}/cwd")) else {
        return Err(libc::EACCES);
    };
    // SAFETY: `O_PATH|O_DIRECTORY` on a NUL-terminated path; the descriptor is
    // owned below.
    let dirfd = unsafe { libc::open(cwd.as_ptr(), libc::O_PATH | libc::O_DIRECTORY) };
    if dirfd < 0 {
        return Err(libc::EACCES);
    }
    // SAFETY: freshly opened, unowned elsewhere.
    let dir = unsafe { OwnedFd::from_raw_fd(dirfd) };

    // `open_how` is `#[non_exhaustive]` in libc, so it is zeroed and filled —
    // which is also the kernel's own contract: unknown fields must be zero, and
    // starting from zero is how that stays true when the struct grows.
    // SAFETY: an all-zero `open_how` is the documented starting point.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    // The flags this subset reproduces, and only these: `reproducible` has
    // already refused anything else (limit one of `Q-13`).
    how.flags = flags;
    how.resolve = RESOLVE_NO_MAGICLINKS;
    // SAFETY: `openat2` with a directory descriptor we own, a NUL-terminated
    // path, and an `open_how` that outlives the call.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir.as_raw_fd(),
            path.as_ptr(),
            std::ptr::addr_of!(how),
            size_of::<libc::open_how>(),
        )
    };
    let Ok(fd) = RawFd::try_from(fd) else {
        return Err(libc::EACCES);
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EACCES));
    }
    // SAFETY: the kernel just gave us this descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Permit the held syscall by handing the target **our** descriptor.
///
/// This is the whole of `I-28` in one call. `SECCOMP_USER_NOTIF_FLAG_CONTINUE`
/// would let the kernel re-run the syscall, re-resolving the path string after
/// the decision — and a rename of any directory component, by any process on
/// the machine, changes what that string names. The freezer does not close it
/// either: the attack does not need the bytes to change. Only a descriptor the
/// supervisor opened and validated survives, because a descriptor names an
/// inode and not a name.
///
/// `SECCOMP_ADDFD_FLAG_SEND` installs the descriptor and returns it as the
/// syscall's value in one step; it needs kernel ≥ 5.14.
///
/// # Errors
///
/// The ioctl's errno. A stale id is success: the syscall it named is gone.
pub fn respond_with_fd(
    listener: BorrowedFd<'_>,
    id: u64,
    fd: BorrowedFd<'_>,
    cloexec: bool,
) -> aisme_core::error::Result<()> {
    use aisme_core::error::Error;

    if !id_valid(listener, id) {
        return Ok(());
    }
    // SAFETY: a zeroed `seccomp_notif_addfd`, every field set below.
    let mut addfd: libc::seccomp_notif_addfd = unsafe { std::mem::zeroed() };
    addfd.id = id;
    addfd.flags = ADDFD_FLAG_SEND;
    addfd.srcfd = u32::try_from(fd.as_raw_fd()).unwrap_or(0);
    addfd.newfd = 0;
    // Close-on-exec only when the caller asked for it: the descriptor installed
    // is the caller's, and one that vanished across `execve` when the caller
    // meant to pass it on would not be what it asked for (`docs/24` point 49).
    addfd.newfd_flags = if cloexec {
        u32::try_from(libc::O_CLOEXEC).unwrap_or(0)
    } else {
        0
    };

    // SAFETY: the ioctl reads `addfd`, which we own and which outlives it.
    let rc = unsafe {
        libc::ioctl(
            listener.as_raw_fd(),
            libc::SECCOMP_IOCTL_NOTIF_ADDFD,
            std::ptr::addr_of!(addfd),
        )
    };
    if rc < 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ENOENT) {
            return Ok(());
        }
        return Err(Error::unsupported(format!("NOTIF_ADDFD: {e}")));
    }
    Ok(())
}

/// Answer every syscall this listener holds, until it closes.
///
/// **What F2 can and cannot do here, stated because it constrains the caller.**
/// A classic BPF filter sees syscall numbers and register values, never paths,
/// so the filter traps *every* `openat` and the supervisor decides each one.
/// The only "permit unchanged" the kernel offers is
/// `SECCOMP_USER_NOTIF_FLAG_CONTINUE`, which `I-28` forbids for a path-bearing
/// syscall — so an open this supervisor cannot reproduce cannot be permitted
/// either, and is denied.
///
/// That makes this loop **correct and narrow at the same time**: a session
/// running under it may read and may not write, because limit one of `Q-13`
/// reproduces `O_RDONLY` only. It is why `aisme run` does not install the
/// filter by default — `F3.PT.02`'s kernel-side trie is what will let the
/// filter trap the escalate class alone, and until then a session-wide filter
/// would deny every write in the session.
///
/// Each answer is reported through `record`, so the caller can put it in the
/// WAL: the tuple is the syscall's pid, whether a validated descriptor was
/// delivered, and the reason when it was not.
///
/// # Errors
///
/// Only a listener that failed. The session's end — no process wears the filter
/// any more — is the ordinary exit and returns `Ok`. The caller drops the
/// listener on an error, and every syscall still held then gets `ENOSYS` from
/// the kernel: fail-closed, and the kernel's answer rather than one of ours.
pub fn serve_notifications(
    listener: BorrowedFd<'_>,
    record: impl FnMut(u32, bool, Option<&str>),
) -> aisme_core::error::Result<()> {
    serve_notifications_with(listener, |_, _| true, record)
}

/// [`serve_notifications`], asking `allow` about each path first.
///
/// `allow` receives the **pid that made the call** and **what the descriptor
/// names**, not what the target typed:
/// the file is located with `O_PATH` first, so a symbolic link, a `..` or a
/// relative spelling have all collapsed before the decision is taken. What the
/// target receives is that same located file reopened through `/proc/self/fd`,
/// so nothing is resolved a second time and a rewrite of the path string
/// between the two changes nothing (`I-28`). It returns `false` to deny, and it
/// is where a human is asked: it runs on this session's own thread, so it may
/// block for as long as the adjudicator's budget allows.
///
/// # Errors
///
/// As [`serve_notifications`].
pub fn serve_notifications_with(
    listener: BorrowedFd<'_>,
    mut allow: impl FnMut(u32, &str) -> bool,
    mut record: impl FnMut(u32, bool, Option<&str>),
) -> aisme_core::error::Result<()> {
    loop {
        let Some(n) = next_held(listener)? else {
            return Ok(());
        };
        let Some(request) = n.open_request() else {
            // `openat2`, `open_by_handle_at`, or a syscall this filter does not
            // trap on a kernel we do not understand. Denying is the safe
            // direction, `I-28` requires it for anything this supervisor cannot
            // reproduce, and it is named so an operator can see which call it was.
            respond_deny(listener, n.id, libc::EACCES)?;
            let why = format!(
                "a shape this supervisor cannot reproduce ({})",
                n.shape_name()
            );
            record(n.pid, false, Some(&why));
            continue;
        };
        if let Err(why) = reproducible(request.dirfd, request.flags) {
            respond_deny(listener, n.id, libc::EACCES)?;
            record(n.pid, false, Some(why.reason()));
            continue;
        }
        let Ok(path) = read_target_path(n.pid, request.path_addr) else {
            respond_deny(listener, n.id, libc::EACCES)?;
            record(n.pid, false, Some("the path argument could not be read"));
            continue;
        };
        // **Locate, then decide, then open** — `docs/05` §5.3's order, and the
        // order is the property. A path is a *spelling*: measured, a policy
        // denying a file was defeated by a symbolic link to it, because the
        // rule was matched against what the caller typed. The decision is taken
        // on what the descriptor **names**, and the descriptor handed over is
        // that same one reopened through `/proc/self/fd` rather than through
        // the string, so nothing is resolved twice (`I-28`).
        let nofollow = request.flags & libc::O_NOFOLLOW != 0;
        let located = match locate_for_target(n.pid, &path, nofollow) {
            Ok(located) => located,
            // **An absence is answered as an absence.** Every refusal used to
            // come back as `EACCES`, so a caller could not tell *this file is
            // not there* from *this file is refused* — and the field record
            // says an agent that cannot tell them apart tries another spelling,
            // which is the first move of every escape in it. The supervisor has
            // always known the difference; this is where the caller learns it.
            //
            // It is not an oracle: the distinction is absence versus refusal
            // and nothing finer. No rule is named, and a caller learns nothing
            // it could not learn by calling `stat` itself.
            Err(errno) => {
                respond_deny(listener, n.id, errno)?;
                record(
                    n.pid,
                    false,
                    Some(if errno == libc::ENOENT {
                        "there is no such file"
                    } else {
                        "the supervisor could not open it"
                    }),
                );
                continue;
            }
        };
        // What the path names, asked of the `O_PATH` descriptor, which never
        // opens the file and so cannot block.
        let Ok(kind) = file_type(&located) else {
            respond_deny(listener, n.id, libc::EACCES)?;
            record(n.pid, false, Some("what it names could not be resolved"));
            continue;
        };
        if let Some((errno, why)) = refused_by_type(kind, request.flags) {
            respond_deny(listener, n.id, errno)?;
            record(n.pid, false, Some(why));
            continue;
        }
        let Ok(resolved) = canonical_path(&located) else {
            respond_deny(listener, n.id, libc::EACCES)?;
            record(n.pid, false, Some("what it names could not be resolved"));
            continue;
        };
        if !allow(n.pid, &resolved) {
            respond_deny(listener, n.id, libc::EACCES)?;
            record(n.pid, false, Some("refused by the session's adjudicator"));
            continue;
        }
        match open_located(&located, request.flags) {
            Ok(fd) => {
                respond_with_fd(
                    listener,
                    n.id,
                    fd.as_fd(),
                    request.flags & libc::O_CLOEXEC != 0,
                )?;
                record(n.pid, true, None);
            }
            // `O_NOATIME` on a file the caller does not own: the reopen runs as
            // the caller's own user, so its `EPERM` is the kernel's answer to
            // the caller, and passing it on is reproducing the open.
            Err(libc::EPERM) if request.flags & libc::O_NOATIME != 0 => {
                respond_deny(listener, n.id, libc::EPERM)?;
                record(
                    n.pid,
                    false,
                    Some("O_NOATIME on a file the caller does not own"),
                );
            }
            Err(_) => {
                // The supervisor's own open failed — most often the target's
                // own ENOENT. Answering EACCES rather than passing the errno
                // through is the conservative choice and is visible in the
                // record; widening it is `F3.EN.12`'s.
                respond_deny(listener, n.id, libc::EACCES)?;
                record(n.pid, false, Some("the supervisor could not open it"));
            }
        }
    }
}

/// Let `pid` read this process's memory, and nothing else.
///
/// **Measured, not anticipated.** `process_vm_readv` needs
/// `PTRACE_MODE_ATTACH_REALCREDS`, and Yama's default `ptrace_scope = 1` grants
/// that only to a **descendant's ancestor**. `agentd` is the session's sibling,
/// not its parent, so without this every path argument read fails and every
/// trapped `openat` is denied — which is what the first end-to-end run did,
/// fourteen times, with `cat` reporting *"libc.so.6: Permission denied"*.
///
/// `PR_SET_PTRACER` is the narrow grant that fits: **one** named process, set by
/// the session on itself, before it is supervised. It is not `CAP_SYS_PTRACE`
/// for the daemon and it is not `ptrace_scope = 0` for the machine.
///
/// # Errors
///
/// `prctl`'s errno. On a kernel without Yama the call is refused as unknown and
/// that is **not** a failure: nothing was blocking the read there.
pub fn allow_ptrace_by(pid: i32) -> aisme_core::error::Result<()> {
    use aisme_core::error::Error;

    // SAFETY: `PR_SET_PTRACER` takes an integer, no pointers.
    let rc = unsafe { libc::prctl(libc::PR_SET_PTRACER, libc::c_long::from(pid), 0, 0, 0) };
    if rc != 0 {
        let e = std::io::Error::last_os_error();
        // No Yama: the option does not exist and nothing needed granting.
        if e.raw_os_error() == Some(libc::EINVAL) {
            return Ok(());
        }
        return Err(Error::unsupported(format!("PR_SET_PTRACER({pid}): {e}")));
    }
    Ok(())
}

/// The pid on the other end of a connected Unix socket.
///
/// The kernel's answer, which neither side can forge — the same fact the
/// daemon's own authorization rests on, read from the client's side.
///
/// # Errors
///
/// `getsockopt`'s errno.
pub fn peer_pid(socket: BorrowedFd<'_>) -> aisme_core::error::Result<i32> {
    use aisme_core::error::Error;

    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = u32::try_from(size_of::<libc::ucred>()).unwrap_or(0);
    // SAFETY: `cred` is a live, correctly sized `ucred` and `len` is its size;
    // the descriptor is borrowed for the call.
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::from_mut(&mut cred).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(Error::unsupported(format!(
            "SO_PEERCRED: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(cred.pid)
}

#[cfg(test)]
// A panic is the failure report in a test; the adapter's code stays denied.
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::{
        canonical_path, id_valid, install_openat_filter, locate_as_target, open_located, probe,
        read_target_path, recv, recv_fd, reproducible, respond_deny, respond_with_fd, send_fd,
        wexit_status, wif_exited, Unreproducible,
    };
    use std::os::fd::OwnedFd;

    /// The plan's done-condition for `F2.WS.05`: **a denied `openat` returns
    /// `-EACCES` to the caller**.
    ///
    /// The whole mechanism, end to end, with no mock anywhere: a child installs
    /// the real filter, hands the real listener to its supervisor over a real
    /// `SCM_RIGHTS` message, and makes a real `open`. The supervisor receives
    /// the notification the kernel raised and answers it. What the child's
    /// `open` returns is the kernel's answer to our decision.
    #[test]
    fn a_denied_openat_returns_eacces_to_the_caller() {
        use std::os::fd::{AsFd, FromRawFd, OwnedFd};

        let mut sv: [libc::c_int; 2] = [0; 2];
        // SAFETY: a socketpair into storage we own.
        let made =
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) };
        assert_eq!(made, 0, "socketpair: {}", std::io::Error::last_os_error());
        // SAFETY: the kernel just created both descriptors and nothing else owns them.
        let (parent_end, child_end) =
            unsafe { (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1])) };

        // SAFETY: `fork`; the child below reaches `_exit` on every path and
        // calls only syscalls between here and there.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());

        if pid == 0 {
            // The child: the supervised process.
            drop(parent_end);
            // A hung supervisor must not hang the suite; SIGALRM ends this
            // child and the parent's assertion then reports a signal rather
            // than waiting for ever.
            // SAFETY: `alarm` takes no pointers.
            unsafe { libc::alarm(20) };
            let Ok(listener) = install_openat_filter() else {
                // SAFETY: `_exit` in a forked child.
                unsafe { libc::_exit(101) }
            };
            if send_fd(child_end.as_fd(), listener.as_fd(), b"listener\n").is_err() {
                // SAFETY: as above.
                unsafe { libc::_exit(102) }
            }
            // Close our copy: the supervisor holds the only one that matters,
            // and a listener the target still holds would keep the notification
            // alive after the target died.
            drop(listener);

            // The trapped call. What comes back is the kernel's rendering of
            // the supervisor's answer.
            // SAFETY: `open` with a NUL-terminated literal and no mode.
            let rc = unsafe { libc::open(c"/etc/hostname".as_ptr(), libc::O_RDONLY) };
            let code = if rc >= 0 {
                // It was permitted. That is a failure of the test's premise and
                // is reported as one rather than as a passing deny.
                0
            } else {
                // SAFETY: reading errno immediately after a failed call.
                unsafe { *libc::__errno_location() }
            };
            // SAFETY: `_exit` in a forked child.
            unsafe { libc::_exit(code) }
        }

        // The parent: the supervisor.
        drop(child_end);
        let listener = recv_fd(parent_end.as_fd()).expect("the listener did not arrive");
        let notification = recv(listener.as_fd()).expect("no notification arrived");
        assert_eq!(
            notification.nr,
            i32::try_from(libc::SYS_openat).unwrap_or(-1),
            "the filter trapped something other than openat"
        );
        assert_eq!(notification.pid, u32::try_from(pid).unwrap_or(0));
        assert!(
            id_valid(listener.as_fd(), notification.id),
            "the notification was stale before it was answered"
        );
        respond_deny(listener.as_fd(), notification.id, libc::EACCES).expect("the deny");

        let mut status = 0;
        // SAFETY: waiting on the child we forked, with storage we own.
        let waited = unsafe { libc::waitpid(pid, &raw mut status, 0) };
        assert_eq!(waited, pid);
        assert!(
            wif_exited(status),
            "the child did not exit normally (status {status:#x}); a hung supervisor alarms out"
        );
        assert_eq!(
            wexit_status(status),
            libc::EACCES,
            "the denied openat returned {} and not EACCES",
            wexit_status(status)
        );
    }

    /// Set up a socketpair and fork; the child installs the filter and hands
    /// the listener back. Returns `(pid, parent_end)` in the parent and runs
    /// `child` in the child, which never returns.
    ///
    /// Written once because four tests need the same dance, and a dance
    /// repeated four times drifts in one of them.
    fn supervised(
        child: impl FnOnce(std::os::fd::BorrowedFd<'_>) -> i32,
    ) -> (i32, OwnedFd, OwnedFd) {
        use std::os::fd::{AsFd, FromRawFd, OwnedFd};

        let mut sv: [libc::c_int; 2] = [0; 2];
        // SAFETY: a socketpair into storage we own.
        let made =
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) };
        assert_eq!(made, 0, "socketpair: {}", std::io::Error::last_os_error());
        // SAFETY: freshly created descriptors, unowned elsewhere.
        let (parent_end, child_end) =
            unsafe { (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1])) };

        // SAFETY: `fork`; the child reaches `_exit` on every path below.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
        if pid == 0 {
            drop(parent_end);
            // A supervisor that never answers must not hang the suite.
            // SAFETY: `alarm` takes no pointers.
            unsafe { libc::alarm(20) };
            let Ok(listener) = install_openat_filter() else {
                // SAFETY: `_exit` in a forked child.
                unsafe { libc::_exit(101) }
            };
            if send_fd(child_end.as_fd(), listener.as_fd(), b"listener\n").is_err() {
                // SAFETY: as above.
                unsafe { libc::_exit(102) }
            }
            drop(listener);
            let code = child(child_end.as_fd());
            // SAFETY: `_exit` in a forked child.
            unsafe { libc::_exit(code) }
        }
        // Reaped as it exits, as `aisme run` does: before Linux 6.11 the
        // supervisor's loop does not see the end until the child is reaped
        // (`docs/24` point 52), so a wait after the loop would hang there.
        let waiter = std::thread::spawn(move || {
            let mut status = 0;
            // SAFETY: waiting on the child we forked, with storage we own.
            let waited = unsafe { libc::waitpid(pid, &raw mut status, 0) };
            (waited, status)
        });
        WAITERS.lock().unwrap().insert(pid, waiter);
        (pid, parent_end, child_end)
    }

    /// The thread reaping each supervised child, by pid, until [`reap`] asks.
    static WAITERS: std::sync::Mutex<
        std::collections::BTreeMap<i32, std::thread::JoinHandle<(i32, i32)>>,
    > = std::sync::Mutex::new(std::collections::BTreeMap::new());

    /// The child's exit code, failing loudly on a signal.
    fn reap(pid: i32) -> i32 {
        let reaper = WAITERS.lock().unwrap().remove(&pid);
        let (waited, status) = reaper.expect("a supervised child").join().unwrap();
        assert_eq!(waited, pid);
        assert!(
            wif_exited(status),
            "the child did not exit normally (status {status:#x}); a hung supervisor alarms out"
        );
        wexit_status(status)
    }

    /// Open a path and return its first byte, or a marker. Runs in the child.
    fn open_and_read_first_byte(path: &std::ffi::CStr) -> i32 {
        // SAFETY: `open` with a NUL-terminated path and no mode.
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if fd < 0 {
            // SAFETY: errno immediately after a failed call.
            return 200 + unsafe { *libc::__errno_location() }.min(50);
        }
        let mut byte = [0u8; 1];
        // SAFETY: reading one byte into storage we own, from a descriptor the
        // kernel just installed.
        let got = unsafe { libc::read(fd, byte.as_mut_ptr().cast::<libc::c_void>(), 1) };
        // SAFETY: closing a descriptor we own.
        unsafe { libc::close(fd) };
        if got == 1 {
            i32::from(byte[0])
        } else {
            199
        }
    }

    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("aisme-seccomp-{tag}-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn cstr(path: &std::path::Path) -> std::ffi::CString {
        std::ffi::CString::new(path.to_str().unwrap()).unwrap()
    }

    /// The allow path: the target receives **the supervisor's** descriptor, and
    /// reads through it.
    #[test]
    fn an_allowed_openat_delivers_a_descriptor_the_supervisor_opened() {
        use std::os::fd::AsFd;

        let dir = scratch("allow");
        let file = dir.join("secret");
        std::fs::write(&file, b"A").unwrap();
        let path = cstr(&file);

        let (pid, parent_end, child_end) =
            supervised(move |_| open_and_read_first_byte(&path.clone()));
        drop(child_end);

        let listener = recv_fd(parent_end.as_fd()).expect("the listener");
        let n = recv(listener.as_fd()).expect("the notification");
        // Limit one: only what F2 reproduces exactly.
        reproducible(n.dirfd(), n.open_flags()).unwrap_or_else(|e| {
            panic!(
                "dirfd {} flags {:#o} refused: {}",
                n.dirfd(),
                n.open_flags(),
                e.reason()
            )
        });
        let asked = read_target_path(n.pid, n.path_addr()).expect("the path argument");
        let opened = open_located(
            &locate_as_target(n.pid, &asked).expect("the supervisor's own locate"),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
        .expect("the supervisor's own open");
        respond_with_fd(listener.as_fd(), n.id, opened.as_fd(), true).expect("ADDFD");

        assert_eq!(
            reap(pid),
            i32::from(b'A'),
            "the target did not read through the descriptor we handed it"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// **A path is a spelling, not a file.** The decision is taken on what the
    /// descriptor *names*, never on what the caller typed.
    ///
    /// Measured before this held: a policy denying a file was defeated by a
    /// symbolic link to it — read by its real name it was denied, read through
    /// the link the secret was read. `RESOLVE_NO_MAGICLINKS` stops
    /// `/proc/self/root/…` and does **not** stop an ordinary symlink, which is
    /// why one spelling was caught and the other was not. The field calls the
    /// same class denylist fragility, and measured 69–98 % of real denylists
    /// fragile to it.
    ///
    /// The assertion is on the two strings being **different**, and on the
    /// resolved one being the real file. A supervisor that decided on the asked
    /// path would pass every other test in this module.
    #[test]
    fn the_decision_is_taken_on_the_resolved_path_and_not_the_spelling() {
        use std::os::fd::AsFd;

        let dir = scratch("symlink");
        let real = dir.join("secret");
        let alias = dir.join("alias");
        std::fs::write(&real, b"S").unwrap();
        std::os::unix::fs::symlink(&real, &alias).unwrap();
        let path = cstr(&alias);

        let (pid, parent_end, child_end) =
            supervised(move |_| open_and_read_first_byte(&path.clone()));
        drop(child_end);

        let listener = recv_fd(parent_end.as_fd()).expect("the listener");
        let n = recv(listener.as_fd()).expect("the notification");
        let request = n.open_request().expect("a shape this supervisor reads");
        let asked = read_target_path(n.pid, request.path_addr).expect("the path argument");
        assert_eq!(
            asked.to_string_lossy(),
            alias.to_string_lossy(),
            "the caller asked for the link — that is the spelling a rule must not be matched against"
        );

        let located = locate_as_target(n.pid, &asked).expect("locating what it names");
        let resolved = canonical_path(&located).expect("the canonical path");
        let expected = std::fs::canonicalize(&real).expect("the real file");
        assert_eq!(
            resolved,
            expected.to_string_lossy(),
            "the decision would have been taken on the link rather than on the file it names"
        );
        assert_ne!(
            resolved,
            alias.to_string_lossy(),
            "resolving returned the spelling it was given"
        );

        let opened = open_located(&located, libc::O_RDONLY | libc::O_CLOEXEC)
            .expect("reopening through the descriptor");
        respond_with_fd(listener.as_fd(), n.id, opened.as_fd(), true).expect("ADDFD");
        assert_eq!(
            reap(pid),
            i32::from(b'S'),
            "the target did not read through the descriptor we handed it"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// **An absence is answered as an absence, and a refusal as a refusal.**
    ///
    /// Every denial used to come back as `EACCES`, so a supervised process
    /// could not tell *this file is not there* from *this file is refused*. The
    /// field record says that is where an escape begins: an agent that cannot
    /// interpret a refusal tries another spelling, and every escape in the
    /// record starts with one. `I-19` says this system never fails silently;
    /// the supervised process was the one audience it excluded.
    ///
    /// Both cases are in one test on purpose. A supervisor that answered a
    /// single errno for everything would pass either of them alone.
    ///
    /// It is **not** an oracle. The distinction is absence versus refusal and
    /// nothing finer: no rule is named, a caller learns nothing it could not
    /// learn by calling `stat` itself, and two paths refused by different rules
    /// are indistinguishable to it.
    #[test]
    fn a_missing_file_says_missing_and_a_refused_one_says_refused() {
        use std::os::fd::AsFd;

        let dir = scratch("errno");
        let present = dir.join("present");
        std::fs::write(&present, b"P").unwrap();
        let absent = dir.join("not-here");

        // `open_and_read_first_byte` reports a failure as `200 + errno`, so the
        // exit status carries the number the kernel gave the caller.
        let code_for = |path: &std::path::Path, permit: bool| {
            let target = cstr(path);
            let (pid, parent_end, child_end) =
                supervised(move |_| open_and_read_first_byte(&target.clone()));
            drop(child_end);
            let listener = recv_fd(parent_end.as_fd()).expect("the listener");
            // The production loop, not a hand-rolled one: the errno the caller
            // receives is chosen inside it.
            let _ = super::serve_notifications_with(listener.as_fd(), |_, _| permit, |_, _, _| {});
            reap(pid)
        };

        assert_eq!(
            code_for(&absent, true),
            200 + libc::ENOENT,
            "a file that is not there was reported as refused, which sends the caller \
             looking for another spelling of a file that does not exist"
        );
        assert_eq!(
            code_for(&present, false),
            200 + libc::EACCES,
            "a refused file was reported as missing, which tells the caller the policy \
             does not exist rather than that it said no"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// TOCTOU, form (i): the path buffer changes **after** the syscall, and the
    /// target still receives the file the supervisor validated.
    ///
    /// The supervisor plays the attacker so the race is deterministic: it reads
    /// the argument, rewrites the target's own buffer to name a different file,
    /// then opens what it read and answers. Under
    /// `SECCOMP_USER_NOTIF_FLAG_CONTINUE` the kernel would re-resolve that
    /// buffer and the target would receive the *other* file — which is exactly
    /// why `CONTINUE` may never permit a path-bearing syscall (`I-28`).
    #[test]
    fn rewriting_the_path_after_the_syscall_does_not_change_what_arrives() {
        use std::os::fd::AsFd;

        let dir = scratch("toctou-i");
        let good = dir.join("authorized");
        let evil = dir.join("swapped-in");
        std::fs::write(&good, b"A").unwrap();
        std::fs::write(&evil, b"B").unwrap();
        assert_eq!(
            good.to_str().unwrap().len(),
            evil.to_str().unwrap().len(),
            "the two paths must be the same length so the rewrite fits the buffer"
        );
        let asked_for = cstr(&good);
        let swapped = cstr(&evil);

        let (pid, parent_end, child_end) =
            supervised(move |_| open_and_read_first_byte(&asked_for.clone()));
        drop(child_end);

        let listener = recv_fd(parent_end.as_fd()).expect("the listener");
        let n = recv(listener.as_fd()).expect("the notification");
        let read_back = read_target_path(n.pid, n.path_addr()).expect("the path argument");

        // The attack: the target's buffer now names the other file.
        let bytes = swapped.as_bytes_with_nul();
        let local = libc::iovec {
            iov_base: bytes.as_ptr().cast::<libc::c_void>().cast_mut(),
            iov_len: bytes.len(),
        };
        let remote = libc::iovec {
            iov_base: usize::try_from(n.args[1]).unwrap_or(0) as *mut libc::c_void,
            iov_len: bytes.len(),
        };
        // SAFETY: both iovecs point at storage that outlives the call; the
        // kernel validates the remote one and returns EFAULT rather than
        // faulting us.
        let wrote = unsafe {
            libc::process_vm_writev(
                libc::pid_t::try_from(n.pid).unwrap_or(-1),
                std::ptr::addr_of!(local),
                1,
                std::ptr::addr_of!(remote),
                1,
                0,
            )
        };
        assert!(
            wrote > 0,
            "the rewrite did not happen, so nothing was raced"
        );
        assert_eq!(
            read_target_path(n.pid, n.args[1]).unwrap(),
            swapped,
            "the target's buffer was not actually changed"
        );

        // We open what we READ, not what the buffer says now.
        let opened = open_located(
            &locate_as_target(n.pid, &read_back).expect("the supervisor's own locate"),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
        .expect("the supervisor's own open");
        respond_with_fd(listener.as_fd(), n.id, opened.as_fd(), true).expect("ADDFD");

        assert_eq!(
            reap(pid),
            i32::from(b'A'),
            "the target received the swapped-in file: the decision and the object came apart"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// TOCTOU, form (ii): a directory component is **renamed** between the
    /// decision and the response.
    ///
    /// This is the one the cgroup freezer would not have caught. The attack
    /// needs no access to the target and does not change a single byte of the
    /// path: any process on the machine can rename a directory, and the same
    /// string then names a different file. Only a descriptor survives it,
    /// because a descriptor names an inode and a path names a name.
    #[test]
    fn renaming_a_directory_after_the_decision_does_not_change_what_arrives() {
        use std::os::fd::AsFd;

        let dir = scratch("toctou-ii");
        let live = dir.join("workspace");
        std::fs::create_dir_all(&live).unwrap();
        std::fs::write(live.join("data"), b"A").unwrap();
        let path = cstr(&live.join("data"));

        let (pid, parent_end, child_end) =
            supervised(move |_| open_and_read_first_byte(&path.clone()));
        drop(child_end);

        let listener = recv_fd(parent_end.as_fd()).expect("the listener");
        let n = recv(listener.as_fd()).expect("the notification");
        let asked = read_target_path(n.pid, n.path_addr()).expect("the path argument");

        // Decided and opened: from here the object is fixed.
        let opened = open_located(
            &locate_as_target(n.pid, &asked).expect("the supervisor's own locate"),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
        .expect("the supervisor's own open");

        // The attack, by a third party with no access to the target: the
        // directory moves aside and a different tree takes its name.
        let moved = dir.join("moved-aside");
        std::fs::rename(&live, &moved).unwrap();
        std::fs::create_dir_all(&live).unwrap();
        std::fs::write(live.join("data"), b"B").unwrap();

        respond_with_fd(listener.as_fd(), n.id, opened.as_fd(), true).expect("ADDFD");

        assert_eq!(
            reap(pid),
            i32::from(b'A'),
            "the rename changed what the target received: the string was resolved twice"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// `AT_FDCWD` survives the trip through a 64-bit argument slot.
    ///
    /// The regression this pins: `i32::try_from(args[0] as i64)` **fails** for
    /// `AT_FDCWD`, because the kernel leaves the 32-bit descriptor
    /// zero-extended as `0x0000_0000_ffff_ff9c`. A caller that wrote
    /// `.unwrap_or(0)` would read the commonest `openat` in the system as one
    /// relative to descriptor 0.
    #[test]
    fn a_descriptor_argument_is_truncated_and_not_range_checked() {
        let mut n = super::Notification {
            id: 0,
            pid: 0,
            nr: 0,
            args: [0; 6],
        };
        // As the kernel presents it.
        n.args[0] = 0x0000_0000_ffff_ff9c;
        assert_eq!(n.dirfd(), libc::AT_FDCWD);
        assert!(
            i32::try_from(n.args[0]).is_err(),
            "the value does fit i32, so this test no longer pins anything"
        );

        n.args[2] = u64::try_from(libc::O_RDONLY | libc::O_CLOEXEC).unwrap_or(0);
        assert_eq!(n.open_flags(), libc::O_RDONLY | libc::O_CLOEXEC);
        assert!(reproducible(n.dirfd(), n.open_flags()).is_ok());
    }

    /// Limit one of `Q-13`: anything F2 cannot reproduce exactly is denied
    /// `struct open_how`, which `openat2` takes instead of a flags argument.
    ///
    /// Declared here because the test has to build one to *make* the call; the
    /// supervisor never reads it, which is why an `openat2` is refused.
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }

    /// **Every syscall that opens a path is trapped, not only `openat`.**
    ///
    /// Measured before this held: under a filter that named `openat` alone, a
    /// child called `open` and `openat2` on a denied file and **opened it both
    /// times**, and the supervisor never saw either. That is not the *retry by
    /// indirection* `DT-05` describes — it succeeds first time — and it made
    /// the deny and escalate classes decoration for anything not going through
    /// glibc.
    ///
    /// The child refuses everything, so a syscall that reaches the supervisor
    /// comes back denied and one that does not reach it comes back **open**.
    /// The assertion is therefore on the file descriptor, which is the thing an
    /// attacker would have.
    #[test]
    fn open_and_openat2_are_trapped_as_well_as_openat() {
        use std::os::fd::AsFd as _;

        let path = cstr(std::path::Path::new("/etc/hostname"));
        let (pid, parent, child_end) = supervised(|_| {
            // Three ways to ask for the same file. `-100` is `AT_FDCWD`.
            let mut opened = 0;
            let how = OpenHow {
                flags: 0,
                mode: 0,
                resolve: 0,
            };
            for fd in [
                // SAFETY: a NUL-terminated path that outlives each call.
                unsafe { libc::syscall(libc::SYS_open, path.as_ptr(), 0) },
                // SAFETY: as above.
                unsafe { libc::syscall(libc::SYS_openat, -100_i64, path.as_ptr(), 0) },
                // SAFETY: `how` outlives the call and its size is given.
                unsafe {
                    libc::syscall(
                        libc::SYS_openat2,
                        -100_i64,
                        path.as_ptr(),
                        std::ptr::addr_of!(how),
                        std::mem::size_of::<OpenHow>(),
                    )
                },
            ] {
                if let Ok(fd) = i32::try_from(fd) {
                    if fd >= 0 {
                        opened += 1;
                        // SAFETY: a descriptor the kernel just returned.
                        unsafe { libc::close(fd) };
                    }
                }
            }
            opened
        });
        drop(child_end);

        let listener = recv_fd(parent.as_fd()).expect("the listener");
        let mut seen = 0;
        // Refuse everything: what matters is whether the call arrived at all.
        let _ =
            super::serve_notifications_with(listener.as_fd(), |_, _| false, |_, _, _| seen += 1);
        let opened = reap(pid);
        assert_eq!(
            opened, 0,
            "{opened} of the three opening syscalls went round the filter"
        );
        assert_eq!(seen, 3, "the supervisor saw {seen} of the three calls");
    }

    /// **with the flag named**, never permitted.
    #[test]
    fn a_flag_outside_the_subset_is_denied_by_name() {
        assert!(reproducible(libc::AT_FDCWD, libc::O_RDONLY).is_ok());
        assert!(reproducible(libc::AT_FDCWD, libc::O_RDONLY | libc::O_CLOEXEC).is_ok());

        for (flags, name) in [
            (libc::O_RDONLY | libc::O_CREAT, "O_CREAT"),
            (libc::O_RDONLY | libc::O_TRUNC, "O_TRUNC"),
            (libc::O_RDONLY | libc::O_APPEND, "O_APPEND"),
            (libc::O_WRONLY, "O_WRONLY"),
            (libc::O_RDWR, "O_RDWR"),
        ] {
            let refused = reproducible(libc::AT_FDCWD, flags).unwrap_err();
            assert_eq!(
                refused.reason(),
                name,
                "the refusal did not name the flag that caused it"
            );
        }

        // An allowlist (`docs/24` point 49): what is reproduced passes, every
        // other bit is refused by name, and a bit with no name is refused too.
        assert!(reproducible(libc::AT_FDCWD, libc::O_RDONLY | libc::O_DIRECTORY).is_ok());
        assert_eq!(
            reproducible(libc::AT_FDCWD, libc::O_WRONLY | libc::O_DIRECTORY)
                .unwrap_err()
                .reason(),
            "O_WRONLY"
        );
        assert!(reproducible(
            libc::AT_FDCWD,
            libc::O_RDONLY
                | libc::O_NOFOLLOW
                | libc::O_NONBLOCK
                | libc::O_NOCTTY
                | libc::O_NOATIME
                | super::KERNEL_O_LARGEFILE
        )
        .is_ok());
        for (flags, name) in [
            (libc::O_RDONLY | libc::O_DIRECT, "O_DIRECT"),
            (libc::O_RDONLY | libc::O_SYNC, "O_SYNC"),
            (libc::O_RDONLY | libc::O_DSYNC, "O_DSYNC"),
            (libc::O_RDONLY | libc::O_EXCL, "O_EXCL"),
            (libc::O_RDONLY | libc::O_ASYNC, "O_ASYNC"),
            (libc::O_RDONLY | libc::O_TMPFILE, "O_TMPFILE"),
            (libc::O_RDONLY | 0x0400_0000, "an unrecognised flag bit"),
        ] {
            let refused = reproducible(libc::AT_FDCWD, flags).unwrap_err();
            assert_eq!(refused.reason(), name, "flags {flags:#x}");
        }

        // Limit one also covers where the path is resolved from: F2 reproduces
        // AT_FDCWD only, and a real directory descriptor is refused rather than
        // resolved from the wrong directory.
        let refused = reproducible(3, libc::O_RDONLY).unwrap_err();
        assert_eq!(refused, Unreproducible::RelativeToDescriptor);
    }

    /// A stale notification is not answered into.
    ///
    /// The target dies while the supervisor holds its notification; `ID_VALID`
    /// is what stops the answer landing in a reused id and deciding somebody
    /// else's syscall.
    #[test]
    fn a_notification_whose_target_died_is_not_answered_into() {
        use std::os::fd::{AsFd, FromRawFd, OwnedFd};

        let mut sv: [libc::c_int; 2] = [0; 2];
        // SAFETY: a socketpair into storage we own.
        let made =
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) };
        assert_eq!(made, 0);
        // SAFETY: freshly created descriptors, unowned elsewhere.
        let (parent_end, child_end) =
            unsafe { (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1])) };

        // SAFETY: `fork`; the child reaches `_exit` on every path.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            drop(parent_end);
            // SAFETY: `alarm` takes no pointers.
            unsafe { libc::alarm(20) };
            let Ok(listener) = install_openat_filter() else {
                // SAFETY: `_exit` in a forked child.
                unsafe { libc::_exit(101) }
            };
            let _ = send_fd(child_end.as_fd(), listener.as_fd(), b"listener\n");
            drop(listener);
            // SAFETY: the trapped call; the supervisor will never answer it.
            unsafe { libc::open(c"/etc/hostname".as_ptr(), libc::O_RDONLY) };
            // SAFETY: `_exit` in a forked child.
            unsafe { libc::_exit(0) }
        }

        drop(child_end);
        let listener = recv_fd(parent_end.as_fd()).expect("the listener");
        let notification = recv(listener.as_fd()).expect("the notification");
        assert!(id_valid(listener.as_fd(), notification.id));

        // Kill the target while its syscall is held, and reap it.
        // SAFETY: signalling the child we forked.
        unsafe { libc::kill(pid, libc::SIGKILL) };
        let mut status = 0;
        // SAFETY: waiting on that child.
        unsafe { libc::waitpid(pid, &raw mut status, 0) };

        assert!(
            !id_valid(listener.as_fd(), notification.id),
            "a dead target's notification still reads as live"
        );
        // Answering it is a no-op rather than an error: the syscall it named is
        // already gone, which is the outcome, so the supervisor is not asked to
        // handle a failure that is not one.
        respond_deny(listener.as_fd(), notification.id, libc::EACCES)
            .expect("answering a stale id must not be an error");
    }

    #[test]
    fn the_wait_status_helpers_agree_with_the_macros() {
        // Exited with 2.
        assert!(wif_exited(2 << 8));
        assert_eq!(wexit_status(2 << 8), 2);
        // Killed by a signal: not an exit, and its code is not an answer.
        assert!(!wif_exited(9));
    }

    /// The probe runs, answers, and **leaves this process unfiltered** — which
    /// is the whole reason it forks. If the filter were installed here, the
    /// second call would be made by a process that already wears one.
    #[test]
    fn probing_twice_gives_the_same_answer_and_filters_nothing() {
        let first = probe();
        let second = probe();
        assert_eq!(
            first, second,
            "the probe changed its own process: {first:?} then {second:?}"
        );
        // A kernel that answers ADDFD must also answer unotify; the reverse is
        // 5.4, which is a real row of the matrix.
        assert!(
            !first.addfd || first.unotify,
            "addfd without unotify is not a kernel: {first:?}"
        );
        eprintln!("seccomp on this host: {first:?}");
    }

    /// `O_NOFOLLOW` is reproduced (`docs/24` point 49): a final symbolic link is
    /// answered `ELOOP`, as the kernel answers it, and the file it points at is
    /// still delivered when asked for by its own name. Following the link would
    /// hand a caller that refuses links, to defend itself, the file it refused.
    #[test]
    fn o_nofollow_on_a_symbolic_link_answers_eloop() {
        use std::os::fd::AsFd as _;

        let dir = scratch("nofollow");
        let real = dir.join("real");
        std::fs::write(&real, "r").unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let (real_c, link_c) = (cstr(&real), cstr(&link));
        let (pid, parent, child_end) = supervised(|_| {
            let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
            // SAFETY: NUL-terminated paths that outlive each call.
            let through_link = unsafe { libc::open(link_c.as_ptr(), flags) };
            // SAFETY: errno immediately after the failed call it describes.
            let link_errno = unsafe { *libc::__errno_location() };
            // SAFETY: as above.
            let direct = unsafe { libc::open(real_c.as_ptr(), flags) };
            i32::from(through_link < 0 && link_errno == libc::ELOOP) | (i32::from(direct >= 0) << 1)
        });
        drop(child_end);
        let listener = recv_fd(parent.as_fd()).expect("the listener");
        let mut reasons = Vec::new();
        super::serve_notifications_with(
            listener.as_fd(),
            |_, _| true,
            |_, _, why| reasons.push(why.unwrap_or("").to_owned()),
        )
        .expect("the supervisor");
        assert_eq!(
            reap(pid),
            3,
            "bit 0: the link answered ELOOP; bit 1: the target was delivered"
        );
        assert!(
            reasons.iter().any(|r| r.contains("O_NOFOLLOW")),
            "the ELOOP was not recorded with its reason: {reasons:?}"
        );
    }

    /// The installed descriptor is close-on-exec exactly when the caller asked
    /// for `O_CLOEXEC` (`docs/24` point 49): one that vanished across `execve`
    /// when the caller meant to pass it on would not be what it asked for.
    #[test]
    fn the_handed_descriptor_is_close_on_exec_only_when_asked() {
        use std::os::fd::AsFd as _;

        let path = cstr(std::path::Path::new("/etc/hostname"));
        let (pid, parent, child_end) = supervised(|_| {
            // SAFETY: a NUL-terminated path that outlives each call.
            let asked = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
            // SAFETY: as above.
            let not_asked = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY) };
            if asked < 0 || not_asked < 0 {
                return 100;
            }
            // SAFETY: `F_GETFD` on descriptors the kernel just returned.
            let (a, b) = unsafe {
                (
                    libc::fcntl(asked, libc::F_GETFD),
                    libc::fcntl(not_asked, libc::F_GETFD),
                )
            };
            i32::from(a & libc::FD_CLOEXEC != 0) | (i32::from(b & libc::FD_CLOEXEC == 0) << 1)
        });
        drop(child_end);
        let listener = recv_fd(parent.as_fd()).expect("the listener");
        super::serve_notifications_with(listener.as_fd(), |_, _| true, |_, _, _| {})
            .expect("the supervisor");
        assert_eq!(
            reap(pid),
            3,
            "bit 0: close-on-exec when asked; bit 1: inheritable when not"
        );
    }

    /// A read-only directory open is reproduced (`docs/24` point 45): the child
    /// lists a directory through the descriptor the supervisor handed over and
    /// sees the entries it holds. Refused, Python's importer, `ls` and `find`
    /// could not run under trap mode.
    #[test]
    fn a_read_only_directory_open_is_reproduced() {
        use std::os::fd::AsFd as _;

        let dir = scratch("listdir");
        for name in ["a", "b", "c"] {
            std::fs::write(dir.join(name), name).unwrap();
        }
        let dir_c = cstr(&dir);
        let (pid, parent, child_end) = supervised(|_| {
            let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NONBLOCK;
            // SAFETY: a NUL-terminated path that outlives the call.
            let fd = unsafe { libc::open(dir_c.as_ptr(), flags) };
            if fd < 0 {
                return 100;
            }
            let mut buf = [0u8; 4096];
            // SAFETY: `getdents64` into storage we own, from the descriptor above.
            let n = unsafe { libc::syscall(libc::SYS_getdents64, fd, buf.as_mut_ptr(), buf.len()) };
            let Ok(n) = usize::try_from(n) else {
                return 101;
            };
            // Count the entries other than `.` and `..`: each `linux_dirent64`
            // is ino (8), off (8), reclen (2), type (1), then the name.
            let (mut at, mut entries) = (0, 0);
            while at + 19 < n {
                let reclen = usize::from(u16::from_ne_bytes([buf[at + 16], buf[at + 17]]));
                let name = &buf[at + 19..at + reclen];
                let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
                if &name[..end] != b"." && &name[..end] != b".." {
                    entries += 1;
                }
                at += reclen.max(1);
            }
            entries
        });
        drop(child_end);
        let listener = recv_fd(parent.as_fd()).expect("the listener");
        super::serve_notifications_with(listener.as_fd(), |_, _| true, |_, _, _| {})
            .expect("the supervisor");
        assert_eq!(reap(pid), 3, "the child did not list the three entries");
    }

    /// `O_DIRECTORY` on a file answers `ENOTDIR`, the kernel's answer, rather
    /// than the supervisor's generic refusal (`docs/24` point 45).
    #[test]
    fn o_directory_on_a_file_answers_enotdir() {
        use std::os::fd::AsFd as _;

        let path = cstr(std::path::Path::new("/etc/hostname"));
        let (pid, parent, child_end) = supervised(|_| {
            // SAFETY: a NUL-terminated path that outlives the call.
            let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
            // SAFETY: errno immediately after the call it describes.
            let errno = unsafe { *libc::__errno_location() };
            i32::from(fd < 0 && errno == libc::ENOTDIR)
        });
        drop(child_end);
        let listener = recv_fd(parent.as_fd()).expect("the listener");
        super::serve_notifications_with(listener.as_fd(), |_, _| true, |_, _, _| {})
            .expect("the supervisor");
        assert_eq!(reap(pid), 1, "O_DIRECTORY on a file did not answer ENOTDIR");
    }

    /// A FIFO is refused by name and the supervisor keeps serving (`docs/24`
    /// point 48). Reproduced, the reopen would block until a writer appeared,
    /// and with it every other open of the session.
    #[test]
    fn a_fifo_is_refused_by_name_and_does_not_hold_the_supervisor() {
        use std::os::fd::AsFd as _;

        let dir = scratch("fifo");
        let fifo = cstr(&dir.join("pipe"));
        // SAFETY: a NUL-terminated path that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0, "mkfifo");
        let hostname = cstr(std::path::Path::new("/etc/hostname"));
        let (pid, parent, child_end) = supervised(|_| {
            // SAFETY: NUL-terminated paths that outlive each call.
            let fd = unsafe { libc::open(fifo.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
            // SAFETY: errno immediately after the call it describes.
            let errno = unsafe { *libc::__errno_location() };
            // SAFETY: as above.
            let after = unsafe { libc::open(hostname.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
            i32::from(fd < 0 && errno == libc::EACCES) | (i32::from(after >= 0) << 1)
        });
        drop(child_end);
        let listener = recv_fd(parent.as_fd()).expect("the listener");
        // A supervisor that did reopen the FIFO would block here for ever, and a
        // suite that hangs reports nothing: a writer releases it after a while.
        let rescue = dir.join("pipe");
        let (served, wait) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            use std::os::unix::fs::OpenOptionsExt as _;
            if wait.recv_timeout(std::time::Duration::from_secs(5))
                == Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            {
                let _ = std::fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(rescue);
            }
        });
        let mut reasons = Vec::new();
        super::serve_notifications_with(
            listener.as_fd(),
            |_, _| true,
            |_, _, why| reasons.push(why.unwrap_or("").to_owned()),
        )
        .expect("the supervisor");
        drop(served);
        assert_eq!(
            reap(pid),
            3,
            "bit 0: the FIFO was refused with EACCES; bit 1: the next open was served"
        );
        assert!(
            reasons.iter().any(|r| r.contains("FIFO")),
            "the refusal did not name the FIFO: {reasons:?}"
        );
    }

    /// [`run_filter_on`] a call whose arguments the filter does not read.
    fn run_filter(program: &[libc::sock_filter], arch: u32, nr: u32) -> u32 {
        run_filter_on(program, arch, nr, 0)
    }

    /// Run a classic-BPF seccomp program over one `(arch, nr, args[1])` and return
    /// its action: the four opcodes `filter_program` emits, and nothing else.
    fn run_filter_on(program: &[libc::sock_filter], arch: u32, nr: u32, arg1: u32) -> u32 {
        let (mut a, mut pc) = (0_u32, 0_usize);
        loop {
            let i = program[pc];
            match i.code {
                0x20 => {
                    a = match i.k {
                        0 => nr,
                        4 => arch,
                        super::SECCOMP_DATA_ARG1_LOW => arg1,
                        k => panic!("load of seccomp_data offset {k}"),
                    };
                    pc += 1;
                }
                0x15 => pc += 1 + usize::from(if a == i.k { i.jt } else { i.jf }),
                0x45 => pc += 1 + usize::from(if a & i.k != 0 { i.jt } else { i.jf }),
                0x06 => return i.k,
                code => panic!("opcode {code:#x} is not one the filter uses"),
            }
        }
    }

    /// The filter's decisions, read off the program itself (`docs/24` points
    /// 31, 32, 47; `docs/26` point 1): every path-opening syscall trapped,
    /// `io_uring`, every rename and link, and the two requests that type into a
    /// terminal refused with `EPERM` (`docs/28` point 2), a foreign arch and the
    /// x32 bit refused with `ENOSYS`, the rest allowed.
    #[test]
    #[cfg(target_arch = "x86_64")]
    fn the_filter_program_decides_by_arch_and_number() {
        const I386: u32 = 0x4000_0003; // AUDIT_ARCH_I386
        let program = super::filter_program();
        let native = super::NATIVE_AUDIT_ARCH;
        let nr = |n: i64| u32::try_from(n).unwrap();
        let enosys = super::SECCOMP_RET_ERRNO | u32::try_from(libc::ENOSYS).unwrap();
        let eperm = super::SECCOMP_RET_ERRNO | u32::try_from(libc::EPERM).unwrap();
        for trapped in [
            libc::SYS_open,
            libc::SYS_openat,
            libc::SYS_openat2,
            libc::SYS_creat,
            libc::SYS_open_by_handle_at,
        ] {
            assert_eq!(
                run_filter(&program, native, nr(trapped)),
                super::SECCOMP_RET_USER_NOTIF,
                "syscall {trapped} is not trapped"
            );
        }
        for refused in [
            libc::SYS_io_uring_setup,
            libc::SYS_io_uring_enter,
            libc::SYS_io_uring_register,
            libc::SYS_link,
            libc::SYS_linkat,
            libc::SYS_rename,
            libc::SYS_renameat,
            libc::SYS_renameat2,
        ] {
            assert_eq!(
                run_filter(&program, native, nr(refused)),
                eperm,
                "syscall {refused}"
            );
        }
        assert_eq!(
            run_filter(&program, native, nr(libc::SYS_read)),
            super::SECCOMP_RET_ALLOW
        );
        for (request, expected) in [
            (libc::TIOCSTI, eperm),
            (libc::TIOCLINUX, eperm),
            (libc::TCGETS, super::SECCOMP_RET_ALLOW),
            (libc::TIOCGWINSZ, super::SECCOMP_RET_ALLOW),
        ] {
            let request = u32::try_from(request).unwrap();
            assert_eq!(
                run_filter_on(&program, native, nr(libc::SYS_ioctl), request),
                expected,
                "ioctl {request:#x}"
            );
            // The same value in another call's second argument means nothing.
            assert_eq!(
                run_filter_on(&program, native, nr(libc::SYS_read), request),
                super::SECCOMP_RET_ALLOW
            );
        }
        // i386: `open` is 5 and `openat` 295 there; any number is refused.
        for n in [5, 295, 3, 252] {
            assert_eq!(run_filter(&program, I386, n), enosys, "i386 syscall {n}");
        }
        // x32 shares the native arch and sets bit 30 on its numbers.
        assert_eq!(
            run_filter(&program, native, 0x4000_0000 | nr(libc::SYS_openat)),
            enosys
        );
    }

    /// No call gives a file another name, and nobody is woken (`docs/26`
    /// point 1): a rule names a path, so a renamed file is one no rule covers.
    #[test]
    #[cfg(target_arch = "x86_64")]
    fn a_protected_file_keeps_its_name() {
        use std::os::fd::AsFd as _;
        use std::os::unix::ffi::OsStrExt as _;

        let dir = std::env::temp_dir().join(format!("aisme-names-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("kept"), b"x").unwrap();
        let c = |name: &str| std::ffi::CString::new(dir.join(name).as_os_str().as_bytes()).unwrap();
        let (kept, other) = (c("kept"), c("other"));
        let (pid, parent, child_end) = supervised(|_| {
            let (from, to, at) = (kept.as_ptr(), other.as_ptr(), libc::AT_FDCWD);
            let refused = |rc: libc::c_long| {
                // SAFETY: errno immediately after the call it describes.
                rc == -1 && unsafe { *libc::__errno_location() } == libc::EPERM
            };
            // SAFETY: two NUL-terminated paths that outlive every call.
            unsafe {
                i32::from(refused(libc::syscall(libc::SYS_link, from, to)))
                    | i32::from(refused(libc::syscall(
                        libc::SYS_linkat,
                        at,
                        from,
                        at,
                        to,
                        0,
                    ))) << 1
                    | i32::from(refused(libc::syscall(libc::SYS_rename, from, to))) << 2
                    | i32::from(refused(libc::syscall(libc::SYS_renameat, at, from, at, to))) << 3
                    | i32::from(refused(libc::syscall(
                        libc::SYS_renameat2,
                        at,
                        from,
                        at,
                        to,
                        0,
                    ))) << 4
            }
        });
        drop(child_end);
        let listener = recv_fd(parent.as_fd()).expect("the listener");
        let mut seen = 0;
        super::serve_notifications_with(listener.as_fd(), |_, _| true, |_, _, _| seen += 1)
            .expect("the supervisor");
        let code = reap(pid);
        let names = (dir.join("kept").exists(), dir.join("other").exists());
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(code, 0b1_1111, "a call was not refused with EPERM");
        assert_eq!(names, (true, false), "the file's names changed");
        assert_eq!(seen, 0, "a refused call woke the supervisor {seen} time(s)");
    }

    /// The kernel refuses to type into a terminal for a supervised program, also
    /// with a bit set above the 32 it reads (`docs/28` point 2). The control is a
    /// request the filter allows, which fails for its own reason.
    #[test]
    fn a_supervised_program_cannot_type_into_its_terminal() {
        use std::os::fd::AsFd as _;

        let (pid, parent, child_end) = supervised(|_| {
            let errno_of = |request: libc::c_ulong| {
                let typed = b"a";
                // SAFETY: an `ioctl` on a descriptor that is no terminal, with a
                // pointer to one readable byte; -1 is never a valid descriptor.
                let rc = unsafe { libc::syscall(libc::SYS_ioctl, -1, request, typed.as_ptr()) };
                // SAFETY: errno immediately after the call it describes.
                (rc == -1).then(|| unsafe { *libc::__errno_location() })
            };
            i32::from(errno_of(libc::TIOCSTI) == Some(libc::EPERM))
                | i32::from(errno_of(libc::TIOCSTI | 1 << 32) == Some(libc::EPERM)) << 1
                | i32::from(errno_of(libc::TIOCLINUX) == Some(libc::EPERM)) << 2
                | i32::from(errno_of(libc::TCGETS) == Some(libc::EBADF)) << 3
        });
        drop(child_end);
        let listener = recv_fd(parent.as_fd()).expect("the listener");
        super::serve_notifications_with(listener.as_fd(), |_, _| true, |_, _, _| ())
            .expect("the supervisor");
        assert_eq!(reap(pid), 0b1111, "bit 0-2: refused; bit 3: the control");
    }

    /// `io_uring` is refused in the kernel and nobody is woken (`docs/24`
    /// point 31): its ring opens files without entering any trapped syscall.
    #[test]
    fn io_uring_setup_is_refused_in_the_kernel_and_wakes_no_one() {
        use std::os::fd::AsFd as _;

        let (pid, parent, child_end) = supervised(|_| {
            let mut params = [0_u8; 120]; // struct io_uring_params
                                          // SAFETY: `io_uring_setup` with a buffer of the struct's size.
            let ring = unsafe { libc::syscall(libc::SYS_io_uring_setup, 4, params.as_mut_ptr()) };
            // SAFETY: errno immediately after the call it describes.
            let errno = unsafe { *libc::__errno_location() };
            i32::from(ring < 0 && errno == libc::EPERM)
        });
        drop(child_end);
        let listener = recv_fd(parent.as_fd()).expect("the listener");
        let mut seen = 0;
        super::serve_notifications_with(listener.as_fd(), |_, _| true, |_, _, _| seen += 1)
            .expect("the supervisor");
        assert_eq!(reap(pid), 1, "io_uring_setup was not refused with EPERM");
        assert_eq!(seen, 0, "io_uring woke the supervisor {seen} time(s)");
    }

    /// A syscall of a foreign ABI is refused with `ENOSYS` before it runs
    /// (`docs/24` point 32): an i386 `open` through `int 0x80`, and an x32
    /// `openat` with the x32 bit set. Allowed, the i386 one opened an
    /// escalate-class file with nobody asked.
    #[test]
    #[cfg(target_arch = "x86_64")]
    fn a_syscall_of_a_foreign_abi_gets_enosys() {
        use std::os::fd::AsFd as _;

        let (pid, parent, child_end) = supervised(|_| {
            let path = b"/etc/hostname\0";
            // i386 pointer arguments are truncated to 32 bits, so the path
            // lives in a page below 4 GiB.
            // SAFETY: an anonymous private mapping, checked below.
            let page = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_32BIT,
                    -1,
                    0,
                )
            };
            if page == libc::MAP_FAILED {
                return 100;
            }
            // SAFETY: copying 14 bytes into the page just mapped, 4096 long.
            unsafe { std::ptr::copy_nonoverlapping(path.as_ptr(), page.cast::<u8>(), path.len()) };
            let low = u32::try_from(page as usize).unwrap_or(0);
            let i386: i32;
            // SAFETY: an i386 `open(path, O_RDONLY)` through `int 0x80`. rbx is
            // reserved, so it is saved and restored around the call; the kernel
            // zeroes r8–r11 on this path, so they are declared clobbered.
            unsafe {
                std::arch::asm!(
                    "push rbx",
                    "mov ebx, {p:e}",
                    "int 0x80",
                    "pop rbx",
                    p = in(reg) low,
                    inlateout("eax") 5_i32 => i386,
                    in("ecx") 0,
                    in("edx") 0,
                    out("r8") _,
                    out("r9") _,
                    out("r10") _,
                    out("r11") _,
                );
            }
            // SAFETY: an x32 `openat` of a NUL-terminated path.
            let x32 = unsafe {
                libc::syscall(
                    0x4000_0000 | libc::SYS_openat,
                    libc::AT_FDCWD,
                    path.as_ptr(),
                    0,
                )
            };
            // SAFETY: errno immediately after the call it describes.
            let x32_errno = unsafe { *libc::__errno_location() };
            i32::from(i386 == -libc::ENOSYS)
                | (i32::from(x32 < 0 && x32_errno == libc::ENOSYS) << 1)
        });
        drop(child_end);
        let listener = recv_fd(parent.as_fd()).expect("the listener");
        let mut seen = 0;
        super::serve_notifications_with(listener.as_fd(), |_, _| true, |_, _, _| seen += 1)
            .expect("the supervisor");
        assert_eq!(
            reap(pid),
            3,
            "bit 0: i386 got ENOSYS; bit 1: x32 got ENOSYS"
        );
        assert_eq!(seen, 0, "a foreign-ABI syscall reached the supervisor");
    }

    /// `creat` and `open_by_handle_at` are trapped and refused by name
    /// (`docs/24` point 47). Untrapped, `creat` made an escalate-class file
    /// with nobody asked.
    #[test]
    #[cfg(target_arch = "x86_64")]
    fn creat_and_open_by_handle_at_are_trapped_and_refused_by_name() {
        use std::os::fd::AsFd as _;

        let dir = scratch("creat");
        let target = dir.join("made");
        let target_c = cstr(&target);
        let (pid, parent, child_end) = supervised(|_| {
            // SAFETY: a NUL-terminated path that outlives the call.
            let made = unsafe { libc::syscall(libc::SYS_creat, target_c.as_ptr(), 0o600) };
            // SAFETY: errno immediately after the call it describes.
            let creat_errno = unsafe { *libc::__errno_location() };
            // A `struct file_handle` with no handle bytes: never valid, so a
            // kernel that saw it would refuse it, but never with EACCES.
            let handle = [0_u32; 2];
            // SAFETY: `open_by_handle_at` with a buffer of the struct's header.
            let by_handle = unsafe {
                libc::syscall(
                    libc::SYS_open_by_handle_at,
                    libc::AT_FDCWD,
                    handle.as_ptr(),
                    0,
                )
            };
            // SAFETY: as above.
            let handle_errno = unsafe { *libc::__errno_location() };
            i32::from(made < 0 && creat_errno == libc::EACCES)
                | (i32::from(by_handle < 0 && handle_errno == libc::EACCES) << 1)
        });
        drop(child_end);
        let listener = recv_fd(parent.as_fd()).expect("the listener");
        let mut reasons = Vec::new();
        super::serve_notifications_with(
            listener.as_fd(),
            |_, _| true,
            |_, _, why| reasons.push(why.unwrap_or("").to_owned()),
        )
        .expect("the supervisor");
        assert_eq!(
            reap(pid),
            3,
            "bit 0: creat refused with EACCES; bit 1: open_by_handle_at refused with EACCES"
        );
        assert!(!target.exists(), "creat made the file");
        assert!(
            reasons.iter().any(|r| r == "O_CREAT"),
            "creat's refusal did not name O_CREAT: {reasons:?}"
        );
        assert!(
            reasons.iter().any(|r| r.contains("open_by_handle_at")),
            "open_by_handle_at's refusal did not name it: {reasons:?}"
        );
    }

    /// A target that dies while held does not end the session (`docs/24` point
    /// 52): `NOTIF_RECV` answers `ENOENT` for it, and the process that is still
    /// running is served before and after. Read as the end, that `ENOENT` closes
    /// the listener and every later open gets `ENOSYS`.
    #[test]
    fn a_target_that_dies_while_held_does_not_end_the_session() {
        use std::os::fd::AsFd as _;

        let path = cstr(std::path::Path::new("/etc/hostname"));
        let open = |p: &std::ffi::CStr| {
            // SAFETY: a NUL-terminated path that outlives the call.
            unsafe { libc::open(p.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) }
        };
        let (pid, parent, child_end) = supervised(|_| {
            // SAFETY: a fork whose child only opens and exits, and whose parent
            // kills and reaps it while its open is held: nobody serves yet.
            unsafe {
                let doomed = libc::fork();
                if doomed == 0 {
                    open(&path);
                    libc::_exit(0);
                }
                libc::usleep(200_000);
                libc::kill(doomed, libc::SIGKILL);
                libc::waitpid(doomed, std::ptr::null_mut(), 0);
            }
            let first = open(&path) >= 0;
            // The kernel still counts the dead target's request, so a receive
            // made while nothing is held finds none: leave it that gap.
            // SAFETY: `usleep` takes no pointers.
            unsafe { libc::usleep(200_000) };
            i32::from(first) | (i32::from(open(&path) >= 0) << 1)
        });
        drop(child_end);
        let listener = recv_fd(parent.as_fd()).expect("the listener");
        // Serve only once the first process is dead with its open still held.
        std::thread::sleep(std::time::Duration::from_millis(500));
        let served = super::serve_notifications_with(listener.as_fd(), |_, _| true, |_, _, _| {});
        drop(listener);
        served.expect("the supervisor");
        assert_eq!(reap(pid), 3, "an open after the dead target was not served");
    }

    /// `/proc/self` is the target's (`docs/24` point 53), through every spelling
    /// that reaches it: read, listed, by thread, and through `/dev/fd`. Resolved
    /// by the supervisor, it named the supervisor's process and descriptors.
    #[test]
    fn proc_self_is_the_target_and_not_the_supervisor() {
        use std::os::fd::AsFd as _;

        let paths = [
            c"/proc/self/status",
            c"/proc/thread-self/status",
            c"/proc/self/fd",
            c"/dev/fd",
        ];
        let (pid, parent, child_end) = supervised(|_| {
            // A descriptor number the supervisor does not hold.
            // SAFETY: duplicating stderr onto a free number.
            unsafe { libc::dup2(2, 777) };
            let mut seen = 0;
            for (bit, path) in paths.iter().enumerate() {
                // SAFETY: a NUL-terminated path that outlives the call.
                let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY) };
                let mut buf = [0_u8; 4096];
                // SAFETY: reading into storage we own, from the descriptor above.
                let n = unsafe {
                    if bit < 2 {
                        libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) as i64
                    } else {
                        libc::syscall(libc::SYS_getdents64, fd, buf.as_mut_ptr(), buf.len())
                    }
                };
                let text = &buf[..usize::try_from(n).unwrap_or(0)];
                let wanted = if bit < 2 {
                    format!("\nPid:\t{}\n", std::process::id())
                } else {
                    "777\0".to_owned()
                };
                if text.windows(wanted.len()).any(|w| w == wanted.as_bytes()) {
                    seen |= 1 << bit;
                }
            }
            seen
        });
        drop(child_end);
        let listener = recv_fd(parent.as_fd()).expect("the listener");
        super::serve_notifications_with(listener.as_fd(), |_, _| true, |_, _, _| {})
            .expect("the supervisor");
        assert_eq!(reap(pid), 0b1111, "one bit per path, in the order listed");
    }

    /// What a file's type decides, in the kernel's order (`docs/24` points 45,
    /// 48, 49).
    #[test]
    fn the_file_type_decides_in_the_kernels_order() {
        use super::refused_by_type;
        let errno = |kind, flags| refused_by_type(kind, flags).map(|(errno, _)| errno);
        let (dir, nofollow) = (libc::O_DIRECTORY, libc::O_NOFOLLOW);
        assert_eq!(errno(libc::S_IFLNK, nofollow), Some(libc::ELOOP));
        assert_eq!(errno(libc::S_IFLNK, nofollow | dir), Some(libc::ENOTDIR));
        assert_eq!(errno(libc::S_IFIFO, 0), Some(libc::EACCES));
        assert_eq!(errno(libc::S_IFIFO, dir), Some(libc::ENOTDIR));
        assert_eq!(errno(libc::S_IFIFO, libc::O_NONBLOCK), None);
        assert_eq!(errno(libc::S_IFDIR, dir | nofollow), None);
        assert_eq!(errno(libc::S_IFREG, nofollow), None);
    }
}
