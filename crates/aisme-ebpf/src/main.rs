// SPDX-License-Identifier: GPL-2.0-only
//! The BPF programs.
//!
//! Built for `bpfel-unknown-none` by `cargo xtask build-ebpf`, never by
//! `cargo check --workspace`. The object it produces is embedded into
//! `aisme-agentd` with `include_bytes!`.
//!
//! GPL-2.0-only is not a preference: the verifier inspects which helpers a
//! program calls, and a `gpl_only` helper requires the program to declare a
//! GPL-compatible licence at load time. `LICENSE` below is that declaration, and
//! it is read by the kernel, not by a human.

#![no_std]
#![no_main]

// F0 pinned the toolchain and proved it builds against Aya. `F2.WS.01` adds
// the first real program: one tracepoint. The full probe set is F3.

use aya_ebpf::helpers::{
    bpf_get_current_cgroup_id, bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
    bpf_ktime_get_boot_ns, bpf_probe_read_user_str_bytes,
};
use aya_ebpf::macros::{map, tracepoint};
use aya_ebpf::maps::{Array, HashMap, LpmTrie, LruHashMap, PerCpuArray, RingBuf};
use aya_ebpf::programs::TracePointContext;
use aisme_ebpf_common::{
    EventKind, Outcome, RawEvent, FLAG_INFERRED_FROM_EXIT, FLAG_PATH_UNRESOLVED, FLAG_TRUNCATED,
};

/// Sessions to observe: session cgroup id → `session_id`, written by the
/// **daemon** when `aisme run` registers a session, before the registration is
/// answered and so before the session's command exists (§3.3 step 1,
/// `docs/19` point 2). `aisme run` is unprivileged and cannot write a BPF map.
///
/// Filtering here rather than in user space is the whole point: the non-session
/// overhead of §2.22 is one hash lookup per `openat`, against a firehose that
/// would otherwise cross the ring boundary to be discarded.
///
/// Keyed by **cgroup**, not `tgid`: every descendant inherits the session's
/// cgroup, so the grandchild in `sh -c 'rm …'` is covered by the same lookup,
/// and a cgroup id is not recycled the way a pid is.
#[map]
static AISME_SESSIONS: HashMap<u64, u64> = HashMap::with_max_entries(1024, 0);

/// Opens in flight: `pid_tgid` → the `filename` pointer the enter program saw.
///
/// The exit tracepoint carries the return value and not the arguments, so the
/// enter program leaves the pointer here and the exit program takes it back —
/// the join is in the kernel, and one record carries both the path and the
/// errno (`docs/19` point 3). Only session opens are stashed. The exit program
/// deletes its entry; one whose exit never ran is overwritten by that thread's
/// next open, so the map cannot grow past its bound, and a full map is a
/// skipped stash counted in `AISME_DROPS`.
#[map]
static AISME_INFLIGHT: HashMap<u64, u64> = HashMap::with_max_entries(4096, 0);

/// Opens whose path the enter program could not read: `pid_tgid` → the
/// open's `[flags, mode]` (`docs/22` point 21).
///
/// A freshly exec'd process's strings are often not resident yet, and a
/// non-sleepable program cannot fault them in. Rather than an event with an
/// empty path, the enter program defers that open here and the exit program
/// emits it, with the path read after the kernel has copied it for the syscall
/// itself and with the flags the recorder needs to tell a read from a write.
/// Presence is the mark: one event per open, never two. The exit program
/// deletes its entry; one whose exit never ran is overwritten by that thread's
/// next deferral, so the map stays bounded.
#[map]
static AISME_DEFERRED: HashMap<u64, [u32; 2]> = HashMap::with_max_entries(1024, 0);

/// Each session process's parent: child tgid → parent tgid, written by
/// `task_newtask` when the child is created and read by both open programs
/// (`docs/22` point 17, `ADR-12`).
///
/// Written at creation, it cannot be lost to the child's exit the way a later
/// `/proc` read can, and it survives reparenting: a double-forked grandchild
/// keeps its chain through the intermediate, where `/proc` would answer 1.
/// LRU, so a full map forgets the oldest parents and never refuses a new one.
/// 16 384 entries against the drain's 4 096-slot cache.
///
/// ponytail: keyed by pid and never deleted. A reused pid created inside a
/// session overwrites its entry; one that *joins* a session cgroup without
/// being created in one would read a stale parent if its pid was an earlier
/// session process's. In F2 only `aisme run` joins that way, before it forks
/// anything. A `sched_process_exit` delete closes it, if a second joiner ever
/// appears.
#[map]
static AISME_PARENTS: LruHashMap<u32, u32> = LruHashMap::with_max_entries(16384, 0);

/// The event ring: 4 MiB holds about 12 787 events of [`RAW_EVENT_SIZE`] (plus
/// each record's 8-byte header), 57 ms at the 225 opens per millisecond a real
/// session peaked at — more than its longest measured tick, 39 ms, during which
/// a 256 KiB ring (819 events) dropped 1 375 (`docs/22` point 30). The loader may
/// coerce the size, and the kernel requires a power-of-two multiple of the page
/// size.
#[map]
static AISME_EVENTS: RingBuf = RingBuf::with_byte_size(4 * 1024 * 1024, 0);

/// Per-CPU monotonic sequence. Per-CPU is what makes it monotonic without an
/// atomic: one producer per CPU, so `seq` totally orders that producer's events
/// and nothing more is claimed (`RawEvent::seq`).
#[map]
static AISME_SEQ: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

/// Per-CPU count of events the ring had no room for. `F2.WS.02` turns the
/// delta into a `DropNotice`: a drop that is not counted is an absence read as
/// a value.
#[map]
static AISME_DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

/// The policy double buffer (`F2.WS.04`), side A.
///
/// Two named tries and an index, not `BPF_MAP_TYPE_ARRAY_OF_MAPS`, and the
/// reason is measured rather than chosen: that type exists at the pinned
/// `aya-ebpf 0.2.1` only as a **BTF** map, and BTF is what this toolchain's
/// pairing cannot produce readably — `unexpected BTF type id 45`, measured on
/// 6.8 and 5.4 (`docs/06` point 1). The legacy `#[map]` style below is the one
/// proven to load on every kernel in the matrix.
///
/// **Nothing in this object reads them.** Kernel-side evaluation is F3's; the
/// seam F2 proves is compile → artefact → atomic publish, and the key layout,
/// the value size and the update semantics are where a compiler's output meets
/// reality. A lookup here would make the map look load-bearing when it is not.
#[map]
static AISME_POLICY_A: LpmTrie<[u8; 200], u8> = LpmTrie::with_max_entries(1024, 0);

/// Side B. Publication fills whichever of the two is **idle** — the one no
/// reader is pointed at — and then swaps the index, so a reader never observes
/// a partially filled trie. Filling one shared trie in place is the torn read
/// this pair exists to prevent.
#[map]
static AISME_POLICY_B: LpmTrie<[u8; 200], u8> = LpmTrie::with_max_entries(1024, 0);

/// `[generation, active_index]`.
///
/// The publisher writes the generation first and the index **last**, so the
/// index write is the publication: everything before it is invisible. A reader
/// that wants both consistently reads the index, then the generation, then the
/// index again, and retries when it moved.
#[map]
static AISME_POLICY_META: Array<u64> = Array::with_max_entries(2, 0);

/// Byte offset of `filename` in the `sys_enter_openat` trace-event record.
///
/// The record is `common_*` (8 bytes) + `__syscall_nr` (4, padded to 8), then
/// one 8-byte slot per syscall argument: `dfd` at 16, `filename` at 24,
/// `flags` at 32, `mode` at 40. This is an ABI detail of a *format file*, not
/// of the kernel headers, so it is **verified in the guest** against
/// `/sys/kernel/debug/tracing/events/syscalls/sys_enter_openat/format` by
/// `cargo xtask vm probe` rather than trusted here.
const OPENAT_FILENAME_OFFSET: usize = 24;
/// `flags`, by the same layout.
const OPENAT_FLAGS_OFFSET: usize = 32;
/// `mode`, by the same layout.
const OPENAT_MODE_OFFSET: usize = 40;
/// `ret` in the `sys_exit_openat` record: `common_*` (8) and `__syscall_nr`
/// (4, padded to 8), then the return value. Verified in the guest against that
/// event's own format file, like the three above.
const OPENAT_EXIT_RET_OFFSET: usize = 16;
/// `pid` in the `task:task_newtask` record: `common_*` (8), then `pid_t pid`.
/// The child's, since the record describes the task being created. Verified in
/// the guest against that event's format file by `cargo xtask vm probe`.
const TASK_NEWTASK_PID_OFFSET: usize = 8;
/// `clone_flags`: after `pid` (4) and `char comm[16]` comes the `u64`, aligned
/// to 8, so 8 + 4 + 16 = 28 rounds to 32. Verified like `pid`.
const TASK_NEWTASK_CLONE_FLAGS_OFFSET: usize = 32;

/// The two errnos that mean *refused*. `ENOENT` is the common failure of
/// `openat` — every `PATH` lookup — and is not a denial; recording it would
/// bury the record this program exists for.
const EPERM: i64 = 1;
/// See [`EPERM`].
const EACCES: i64 = 13;

/// `sys_enter_openat` — the one probe `F0.VER.03` justified: glibc issues
/// `openat` for `open()` and never `openat2`, so this is what sees `cat` and
/// `sh`.
///
/// Always returns 0. A tracepoint's return value cannot deny anything, and
/// this program observes; enforcement is seccomp and Landlock (`F2.WS.05`).
#[tracepoint]
pub fn sys_enter_openat(ctx: TracePointContext) -> u32 {
    let _ = observe_openat(&ctx);
    0
}

fn observe_openat(ctx: &TracePointContext) -> Result<(), i32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    let pid = pid_tgid as u32;

    // Not a session: the cheapest possible exit, before any reserve.
    let Some(session_id) = session_of_current() else {
        return Ok(());
    };

    // SAFETY: reading a fixed offset inside the trace-event record the kernel
    // handed this program. The offset is a compile-time constant inside the
    // record's size, and the guest probe checks it against the format file.
    let filename: *const u8 = unsafe { ctx.read_at(OPENAT_FILENAME_OFFSET) }?;
    // SAFETY: as above.
    let flags: u64 = unsafe { ctx.read_at(OPENAT_FLAGS_OFFSET) }?;
    // SAFETY: as above.
    let mode: u64 = unsafe { ctx.read_at(OPENAT_MODE_OFFSET) }?;

    // For the exit program. A failed insert is a full map, and the open still
    // gets its enter record: what is lost is only the chance to see its errno.
    if AISME_INFLIGHT.insert(pid_tgid, filename as u64, 0).is_err() {
        bump_drops();
    }

    let Some(mut slot) = AISME_EVENTS.reserve::<RawEvent>(0) else {
        bump_drops();
        return Ok(());
    };

    // The reserved bytes are whatever the ring last held, so the event is
    // written whole from ZERO before any field is set: a slot must never carry
    // a stale byte into user space.
    let event: &mut RawEvent = slot.write(RawEvent::ZERO);
    // SAFETY: a helper with no arguments and no pointers; unsafe only because
    // every `bpf_*` helper is. Boot-monotonic is the only clock §3.3 orders by.
    event.ts_ns = unsafe { bpf_ktime_get_boot_ns() };
    // `seq` is taken at submit, below: a deferred open discards this slot, and
    // a number taken here would leave a gap that reads as a lost record
    // (`docs/22` point 27).
    event.session_id = session_id;
    event.pid = pid;
    event.tgid = tgid;
    // The parent `task_newtask` recorded when this process was created, read
    // without CO-RE (`task_struct->real_parent` would need a vmlinux BTF F2
    // does not load). A process created outside a session — `aisme run`
    // itself — reads 0 here and the drain fills it from `/proc/<tgid>/stat`
    // (`aisme-linux`'s `ParentCache`, `docs/22` point 2). 0 means "the producer
    // did not have it": tgid 0 is `swapper` and can never be a real parent, so
    // the sentinel is unambiguous.
    event.ppid = parent_of(tgid);
    event.uid = bpf_get_current_uid_gid() as u32;
    event.kind = EventKind::FileOpen.into();
    event.outcome = Outcome::Observed.into();

    // SAFETY: the payload union's members are all-integer `repr(C)` structs of
    // the same size, so writing through one member is defined; `kind` above
    // says this event's range is File, which is what makes `.file` the right
    // member to write.
    let file = unsafe { &mut event.payload.file };
    file.flags = flags as u32;
    file.mode = mode as u32;
    let read = {
        let dest = &mut file.path;
        // SAFETY: `filename` is the syscall's own argument pointer, read into
        // a bounded buffer by a helper that faults safely on a bad address —
        // which is why a failure here is a value, not a crash.
        unsafe { bpf_probe_read_user_str_bytes(filename, dest) }.map(<[u8]>::len)
    };

    // Provenance, always: this is the caller's string, not the kernel's
    // resolution, and nothing may decide from it (`I-28`).
    event.flags = FLAG_PATH_UNRESOLVED;
    match read {
        Ok(len) => {
            file.path_len = len as u16;
            // The helper truncates and reports the length including its NUL,
            // capped at the buffer, so a full buffer is the only truncation
            // signal available. A path of exactly PATH_MAX_INLINE - 1 bytes is
            // therefore reported as truncated when it was exact: the error is
            // toward claiming *less* is known, which is the safe direction for
            // a provenance flag.
            if len + 1 >= file.path.len() {
                event.flags |= FLAG_TRUNCATED;
            }
        }
        Err(_) => {
            // The pointer did not resolve. The event is still real — a session
            // called `openat` — and the exit program emits it, path and all,
            // once the kernel has read the string for the syscall (`docs/22`
            // point 21). Only when that deferral cannot be stashed is it
            // submitted here with an empty path, `path_len == 0` with
            // FLAG_PATH_UNRESOLVED saying exactly that much and no more.
            file.path_len = 0;
        }
    }

    let deferred =
        read.is_err() && AISME_DEFERRED.insert(pid_tgid, [flags as u32, mode as u32], 0).is_ok();
    if deferred {
        slot.discard(0);
    } else {
        event.seq = next_seq();
        slot.submit(0);
    }
    Ok(())
}

/// The parent `task_newtask` recorded for `tgid`, or 0 when it saw none.
fn parent_of(tgid: u32) -> u32 {
    // SAFETY: a lookup in a map this program owns; the reference is copied out
    // before anything else can touch the entry.
    unsafe { AISME_PARENTS.get(&tgid) }.copied().unwrap_or(0)
}

/// `task:task_newtask` — a task is being created, and the current task is the
/// one creating it (`docs/22` point 17, `ADR-12`).
///
/// Records the parent of each **process** created inside a session. It runs in
/// `copy_process`, before the child can run, so the entry exists before the
/// child's first open. Always returns 0: it observes.
#[tracepoint]
pub fn task_newtask(ctx: TracePointContext) -> u32 {
    let _ = record_parent(&ctx);
    0
}

fn record_parent(ctx: &TracePointContext) -> Result<(), i32> {
    // The creator's cgroup, which the child inherits: not a session, no entry.
    if session_of_current().is_none() {
        return Ok(());
    }
    // SAFETY: fixed offsets inside the record the kernel handed this program,
    // checked in the guest against `task_newtask`'s format file.
    let clone_flags: u64 = unsafe { ctx.read_at(TASK_NEWTASK_CLONE_FLAGS_OFFSET) }?;
    if !aisme_ebpf_common::event::is_new_process(clone_flags) {
        return Ok(());
    }
    // SAFETY: as above.
    let child: i32 = unsafe { ctx.read_at(TASK_NEWTASK_PID_OFFSET) }?;
    let parent = (bpf_get_current_pid_tgid() >> 32) as u32;
    if AISME_PARENTS.insert(child as u32, parent, 0).is_err() {
        bump_drops();
    }
    Ok(())
}

/// The session the current task belongs to, by its cgroup.
fn session_of_current() -> Option<u64> {
    // SAFETY: a helper with no arguments and no pointers.
    let cgroup = unsafe { bpf_get_current_cgroup_id() };
    // SAFETY: `get` on a BPF hash map is unsafe only because the returned
    // reference borrows map memory that another CPU may update; it is read
    // here and copied out immediately.
    unsafe { AISME_SESSIONS.get(&cgroup) }.copied()
}

/// `sys_exit_openat` — the record of a denial nobody was notified about
/// (`F2.WS.11` half B).
///
/// A Landlock deny happens in the kernel and wakes no supervisor, which is the
/// point of it; the only trace it leaves is the errno the caller gets. This
/// program reads that errno and, for `EACCES` and `EPERM` only, emits a
/// `FileOpen` with `outcome = Denied` and [`FLAG_INFERRED_FROM_EXIT`]. It does
/// not say who denied: a file mode refuses an open the same way, and the record
/// claims the fact and never the denier.
///
/// It also emits the opens the enter program deferred because it could not
/// read their path (`AISME_DEFERRED`, `docs/22` point 21): one event per open,
/// with its outcome, whichever program writes it.
///
/// Always returns 0, like the enter program: it observes.
#[tracepoint]
pub fn sys_exit_openat(ctx: TracePointContext) -> u32 {
    let _ = complete_open(&ctx);
    0
}

/// The exit half of a session open: a denial the enter record could not show,
/// or an open the enter program deferred because it could not read the path
/// (`docs/22` point 21). Anything else was already recorded at enter.
fn complete_open(ctx: &TracePointContext) -> Result<(), i32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    // No stash: not a session open, or the stash was full. Either way there is
    // no path to report, and the cheapest exit is here.
    // SAFETY: as in `session_of_current`.
    let Some(filename) = (unsafe { AISME_INFLIGHT.get(&pid_tgid) }).copied() else {
        return Ok(());
    };
    let _ = AISME_INFLIGHT.remove(&pid_tgid);
    // SAFETY: as above.
    let deferred = unsafe { AISME_DEFERRED.get(&pid_tgid) }.copied();
    if deferred.is_some() {
        let _ = AISME_DEFERRED.remove(&pid_tgid);
    }

    // SAFETY: a fixed offset inside the record the kernel handed this program,
    // checked in the guest against the format file.
    let ret: i64 = unsafe { ctx.read_at(OPENAT_EXIT_RET_OFFSET) }?;
    let denied = ret == -EACCES || ret == -EPERM;
    if !denied && deferred.is_none() {
        return Ok(());
    }
    let Some(session_id) = session_of_current() else {
        return Ok(());
    };

    let Some(mut slot) = AISME_EVENTS.reserve::<RawEvent>(0) else {
        bump_drops();
        return Ok(());
    };
    // Written whole from ZERO first, as the enter program does, so no stale
    // byte of the ring reaches user space.
    let event: &mut RawEvent = slot.write(RawEvent::ZERO);
    // SAFETY: as in `observe_openat`.
    event.ts_ns = unsafe { bpf_ktime_get_boot_ns() };
    event.seq = next_seq();
    event.session_id = session_id;
    event.pid = pid_tgid as u32;
    event.tgid = (pid_tgid >> 32) as u32;
    // As in `observe_openat`.
    event.ppid = parent_of(event.tgid);
    event.uid = bpf_get_current_uid_gid() as u32;
    event.kind = EventKind::FileOpen.into();
    // The path is read **again** from the caller's memory, at exit, and can
    // have changed since the enter program saw it: it is the caller's string,
    // exactly as unresolved as the enter record's (`I-28`). A deferred open
    // that succeeded, or failed for any other reason, is an observation like
    // the enter record it replaces; only a refusal is inferred.
    if denied {
        event.outcome = Outcome::Denied.into();
        event.flags = FLAG_PATH_UNRESOLVED | FLAG_INFERRED_FROM_EXIT;
    } else {
        event.outcome = Outcome::Observed.into();
        event.flags = FLAG_PATH_UNRESOLVED;
    }

    // SAFETY: as in `observe_openat` — `kind` says File, so `.file` is the
    // member that means something.
    let file = unsafe { &mut event.payload.file };
    if denied {
        file.errno = (-ret) as u32;
    }
    if let Some([flags, mode]) = deferred {
        file.flags = flags;
        file.mode = mode;
    }
    let read = {
        let dest = &mut file.path;
        // SAFETY: the pointer the enter program stashed for this same thread
        // and syscall, read by a helper that faults safely on a bad address.
        unsafe { bpf_probe_read_user_str_bytes(filename as *const u8, dest) }.map(<[u8]>::len)
    };
    match read {
        Ok(len) => {
            file.path_len = len as u16;
            if len + 1 >= file.path.len() {
                event.flags |= FLAG_TRUNCATED;
            }
        }
        // The denial is real whether or not its path could be read back.
        Err(_) => file.path_len = 0,
    }

    slot.submit(0);
    Ok(())
}

/// The next per-CPU sequence number, starting at 1: `seq == 0` is a slot
/// nobody wrote, like `kind == 0`.
fn next_seq() -> u64 {
    let Some(cell) = AISME_SEQ.get_ptr_mut(0) else {
        return 0;
    };
    // SAFETY: a per-CPU array element is owned by this CPU for the duration of
    // this program, which the kernel does not preempt, so this is not shared.
    unsafe {
        *cell = (*cell).wrapping_add(1);
        *cell
    }
}

/// Count one event the ring had no room for.
fn bump_drops() {
    if let Some(cell) = AISME_DROPS.get_ptr_mut(0) {
        // SAFETY: as `next_seq`.
        unsafe { *cell = (*cell).wrapping_add(1) };
    }
}


/// Compile-time proof that the wire types build for `bpfel-unknown-none` with
/// the layout user space expects (`F1.EV.01`): the BPF side of `H-04`.
const _: () = assert!(core::mem::size_of::<aisme_ebpf_common::RawEvent>() == aisme_ebpf_common::RAW_EVENT_SIZE);

/// The licence string the verifier reads when the object is loaded.
#[unsafe(link_section = "license")]
#[used]
pub static LICENSE: [u8; 4] = *b"GPL\0";

/// `no_std` with `no_main` has no runtime to unwind into. A BPF program cannot
/// panic in the Rust sense anyway — the verifier rejects unbounded loops, so this
/// is unreachable by construction and exists to satisfy the target.
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
