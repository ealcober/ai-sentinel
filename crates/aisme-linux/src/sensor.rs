// SPDX-License-Identifier: Apache-2.0
//! `BpfSensor` — one tracepoint, one real ring buffer (`F2.WS.01`).
//!
//! The Linux end of [`Sensor`]. It loads the object `cargo xtask build-ebpf`
//! produces, attaches `syscalls/sys_enter_openat` and `sys_exit_openat`, and drains
//! `BPF_MAP_TYPE_RINGBUF` into the caller's batch without allocating.
//!
//! **It does not fall back to a perf buffer.** Annex D.1 records the fallback
//! for kernels below 5.8, and `F3.PT.*` owns it: a second transport with its
//! own ordering and copy semantics, shipped untested inside a risk-removal
//! phase, would add the risk the phase exists to remove. Here the absence is
//! reported as [`ErrorKind::Unsupported`] naming the kernel and the map type.

use std::time::{Duration, Instant};

use aisme_core::capability::CapabilitySet;
use aisme_core::error::{Error, ErrorKind, Result};
use aisme_core::sensor::{EventBatch, Sensor, SensorConfig, SensorHealth};
use aisme_ebpf_common::{RawEvent, RAW_EVENT_SIZE};
use aya::maps::{HashMap as BpfHashMap, MapData, PerCpuArray, RingBuf};
use aya::programs::TracePoint;
use aya::{Ebpf, EbpfLoader};

/// The programs, and the trace events they attach to. `F0.VER.03`
/// settled the choice by disassembly: glibc issues `openat` for `open()` and
/// never `openat2`, so this is the one probe that sees `cat` and `sh`.
///
/// The exit program is `F2.WS.11` half B: it records the opens that failed with
/// `EACCES` or `EPERM`, which is how a denial nobody was notified about is
/// recorded and not only enforced (`docs/19` point 3). It also emits the opens
/// whose path the enter program could not read, once the kernel has (`docs/22`
/// point 21).
///
/// `task_newtask` records each session process's parent in the kernel when it
/// is created, so an event carries its parent however late it is drained
/// (`docs/22` point 17, `ADR-12`).
///
/// Each entry is the program's symbol in the object — also its name to `aya` —
/// and the tracepoint it attaches to.
const PROGRAMS: [(&str, (&str, &str)); 3] = [
    ("sys_enter_openat", ("syscalls", "sys_enter_openat")),
    ("sys_exit_openat", ("syscalls", "sys_exit_openat")),
    ("task_newtask", ("task", "task_newtask")),
];
/// Map names, as the BPF object exports them.
const EVENTS_MAP: &str = "AISME_EVENTS";
/// Sessions to observe: session cgroup id → `session_id`.
const SESSIONS_MAP: &str = "AISME_SESSIONS";
/// Events the program could not deliver, per CPU (`docs/22` point 25).
const DROPS_MAP: &str = "AISME_DROPS";

/// The object, embedded when `cargo xtask build-ebpf` has produced one.
///
/// Empty otherwise, which `start` reports rather than failing the build: the
/// object is produced by a different toolchain for a different target, so
/// requiring it at compile time would make `cargo check --workspace` depend on
/// a nightly cross-build. See `build.rs`.
#[cfg(bpf_object_present)]
pub(crate) const OBJECT: &[u8] = include_bytes!(env!("AISME_BPF_OBJECT"));
/// No object was built; `start` says so and names the command.
///
/// **`pub(crate)` on both arms, or the crate does not compile without the
/// object.** This arm was private while the other was not, so `policy.rs` —
/// which reads `OBJECT` to decide whether a load is even possible — compiled
/// only on a machine where `cargo xtask build-ebpf` had already run. That is
/// every developer's machine after the first build and **no fresh clone**,
/// which is the one configuration a contributor starts from, and it defeats the
/// property the comment above states: that a missing object is reported at run
/// time rather than failing the build.
#[cfg(not(bpf_object_present))]
pub(crate) const OBJECT: &[u8] = &[];

/// Every link of an error, joined — because a wrapper that hides its cause is
/// how a diagnosis becomes a guess.
///
/// `aya_obj::ParseError::BtfError` is declared `#[error("BTF error")]` and keeps
/// the reason — invalid header, unknown type kind, invalid string offset, and
/// four more — only in `source()`. Formatting with `to_string()` prints the
/// wrapper and discards the answer, which is what turned one real failure into
/// "aya cannot parse this toolchain's BTF": a cause asserted rather than
/// established (`AGENTS.md` §3-bis).
pub(crate) fn error_chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut last = text.clone();
    let mut source = error.source();
    while let Some(link) = source {
        let next = link.to_string();
        // aya repeats a link verbatim in some chains ("failed to create map X:
        // failed to create map X"); a diagnostic that says the same thing twice
        // reads as two problems.
        if next != last {
            text.push_str(": ");
            text.push_str(&next);
            last = next;
        }
        source = link.source();
    }
    text
}

/// One tracepoint, one ring buffer, no allocation on the drain path.
pub struct BpfSensor {
    loaded: Option<Loaded>,
    /// Set when the attachment is known to be gone. The watchdog that would
    /// re-attach is `F3.LD.03`; this only reports.
    detached: Option<String>,
}

/// What exists once `start` succeeds. `Ebpf` owns the programs and their
/// links; dropping it detaches, which is what `stop` relies on.
struct Loaded {
    /// Kept alive and never read again: dropping it closes the links and
    /// unloads the programs. Its maps were taken out at `start`.
    _ebpf: Ebpf,
    ring: RingBuf<MapData>,
    sessions: SessionWatch,
    /// Each drained event's parent, filled from `/proc` (`docs/22` point 2).
    parents: ParentCache,
    /// The program's drop count, read when the daemon stops (`docs/22` point 25).
    drops: DropsWatch,
}

impl BpfSensor {
    /// A sensor that has not attached yet.
    #[must_use]
    pub fn new() -> BpfSensor {
        BpfSensor {
            loaded: None,
            detached: None,
        }
    }

    /// The kernel release, for a message a reader can act on. Read from
    /// `/proc`, not from `uname(2)`, to keep this crate free of a libc call
    /// for one string; an unreadable file yields `"unknown"` rather than a
    /// guess, because a version invented here would be worse than absent.
    fn kernel_release() -> String {
        std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map_or_else(|_| "unknown".to_owned(), |s| s.trim().to_owned())
    }

    /// The handle that adds and removes sessions, once the sensor has started.
    ///
    /// `None` before `start`: there is no map to write, and a watch queued
    /// against a sensor that may never attach would report a session observed
    /// that is not.
    #[must_use]
    pub fn sessions(&self) -> Option<SessionWatch> {
        self.loaded.as_ref().map(|l| l.sessions.clone())
    }

    /// The parent-fill counts, once the sensor has started — a handle for the
    /// same reason `sessions` is one: the sensor moves into the engine, and the
    /// frozen `Sensor` trait has no place for them (`ADR-08`).
    #[must_use]
    pub fn parent_counts(&self) -> Option<std::sync::Arc<ParentCounts>> {
        self.loaded.as_ref().map(|l| l.parents.counts.clone())
    }

    /// The program's drop count, once the sensor has started — a handle for
    /// the same reason `parent_counts` is one.
    #[must_use]
    pub fn drops(&self) -> Option<DropsWatch> {
        self.loaded.as_ref().map(|l| l.drops.clone())
    }
}

/// Read access to `AISME_DROPS`: every event the program could not deliver,
/// because the ring or a map was full (`docs/22` point 25).
///
/// **Read once, when the daemon stops**, never on the hot loop. A ring that
/// filled during a burst loses events in the kernel, and without this count the
/// run summary would report what was drained as if it were everything.
#[derive(Clone)]
pub struct DropsWatch(std::sync::Arc<std::sync::Mutex<PerCpuArray<MapData, u64>>>);

impl DropsWatch {
    /// The drops summed over every CPU, or `None` when the map could not be
    /// read — which is not zero, and is reported as unknown.
    #[must_use]
    pub fn total(&self) -> Option<u64> {
        let map = self.0.lock().ok()?;
        let per_cpu = map.get(&0, 0).ok()?;
        Some(sum_per_cpu(&per_cpu))
    }
}

/// The sum of one per-CPU counter, saturating: a counter that wrapped would
/// otherwise read as fewer drops than happened.
fn sum_per_cpu(values: &[u64]) -> u64 {
    values.iter().fold(0u64, |sum, v| sum.saturating_add(*v))
}

/// Write access to `AISME_SESSIONS`: session cgroup id → session id.
///
/// **A handle and not a method on the sensor**, because the two live on
/// different threads. The sensor moves into the engine and is polled by the hot
/// loop; sessions are registered on the control socket's threads. The map is
/// taken out of the object at `start` and shared here, so neither the engine nor
/// the frozen `Sensor` trait has to learn that a session exists (`ADR-08`).
///
/// The key is the **cgroup**, not the `tgid`: every descendant of a session
/// inherits its cgroup, so one lookup covers `sh -c 'rm …'`'s grandchild, which
/// a `tgid` key never saw. And a cgroup id is not recycled the way a pid is.
#[derive(Clone)]
pub struct SessionWatch(std::sync::Arc<std::sync::Mutex<BpfHashMap<MapData, u64, u64>>>);

impl SessionWatch {
    /// Observe every process in the cgroup whose id is `cgroup_id` as part of
    /// `session_id`.
    ///
    /// # Errors
    ///
    /// `Failed` when the map refuses the write — full, or the kernel said no.
    pub fn watch(&self, cgroup_id: u64, session_id: u64) -> Result<()> {
        let mut map = self
            .0
            .lock()
            .map_err(|_| Error::failed("AISME_SESSIONS: a writer panicked holding it"))?;
        map.insert(cgroup_id, session_id, 0)
            .map_err(|e| Error::failed(format!("AISME_SESSIONS insert: {e}")))
    }

    /// Stop observing `cgroup_id`. One that was not watched is not an error:
    /// closing a session twice must be safe.
    pub fn unwatch(&self, cgroup_id: u64) {
        if let Ok(mut map) = self.0.lock() {
            let _ = map.remove(&cgroup_id);
        }
    }
}

impl Default for BpfSensor {
    fn default() -> BpfSensor {
        BpfSensor::new()
    }
}

/// Slots in the parent cache. A power of two, so a slot is a mask.
const PARENT_SLOTS: usize = 4096;

/// Where each sensed event's parent came from — the kernel, `/proc` at the
/// drain, or nowhere — shared with the daemon, which reports all three when it
/// stops.
///
/// **Counted because the `/proc` fill cannot be complete.** A process that
/// exits before its first event is drained has no `/proc` entry left to ask,
/// and its events keep `ppid = 0`. The kernel supplies the parent of every
/// process created inside a session (`docs/22` point 17); the other two counts
/// say how much was left to the drain and how much it lost, and a counter
/// nobody reads would leave that a guess.
#[derive(Default)]
pub struct ParentCounts {
    kernel: std::sync::atomic::AtomicU64,
    filled: std::sync::atomic::AtomicU64,
    unknown: std::sync::atomic::AtomicU64,
}

impl ParentCounts {
    /// `(carried from the kernel, given from /proc, left without one)`.
    #[must_use]
    pub fn snapshot(&self) -> (u64, u64, u64) {
        use std::sync::atomic::Ordering::Relaxed;
        (
            self.kernel.load(Relaxed),
            self.filled.load(Relaxed),
            self.unknown.load(Relaxed),
        )
    }
}

/// Each sensed process's parent, read from `/proc` at the drain and cached by
/// `tgid` (`docs/22` point 2).
///
/// The BPF program sets `ppid` for every process created inside a session
/// (`task_newtask`, `docs/22` point 17). It leaves 0 for a process created
/// outside one — the supervisor `aisme run`, which joins its session cgroup
/// itself — and correlation walks parents, so this fills those while the
/// process can still be asked.
///
/// **No allocation after `start`** (`I-22`): the slots are allocated once, the
/// path and the line are stack buffers, and the file is read with raw
/// `open`/`read`. Direct-mapped, one entry per slot, so a collision replaces.
///
/// ponytail: a cached parent outlives its process. A `tgid` reused while still
/// cached would be given its predecessor's parent; Linux hands pids out
/// sequentially up to `pid_max` (4 194 304), so that needs four million forks in
/// one session. Only processes created outside a session reach this cache, and
/// in F2 that is the long-lived supervisor.
struct ParentCache {
    slots: Box<[(u32, u32)]>,
    counts: std::sync::Arc<ParentCounts>,
}

impl ParentCache {
    fn new() -> ParentCache {
        ParentCache {
            slots: vec![(0, 0); PARENT_SLOTS].into_boxed_slice(),
            counts: std::sync::Arc::default(),
        }
    }

    /// Give `event` its parent: the kernel's when it carries one, otherwise
    /// `/proc`'s, and count which.
    fn fill(&mut self, event: &mut RawEvent) {
        if event.ppid != 0 {
            self.counts
                .kernel
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return;
        }
        event.ppid = self.parent(event.tgid);
    }

    /// The parent of `tgid`, or 0 when it can no longer be read.
    fn parent(&mut self, tgid: u32) -> u32 {
        use std::sync::atomic::Ordering::Relaxed;
        let slot = tgid as usize & (PARENT_SLOTS - 1);
        if tgid != 0 && self.slots[slot].0 == tgid {
            self.counts.filled.fetch_add(1, Relaxed);
            return self.slots[slot].1;
        }
        if let Some(parent) = read_parent(tgid) {
            self.slots[slot] = (tgid, parent);
            self.counts.filled.fetch_add(1, Relaxed);
            parent
        } else {
            self.counts.unknown.fetch_add(1, Relaxed);
            0
        }
    }
}

/// Read `ppid` from `/proc/<tgid>/stat` without allocating.
fn read_parent(tgid: u32) -> Option<u32> {
    if tgid == 0 {
        return None;
    }
    // "/proc/" + up to ten digits + "/stat" + NUL fits in 32 bytes.
    let mut path = [0u8; 32];
    let mut len = 0;
    for &b in b"/proc/" {
        path[len] = b;
        len += 1;
    }
    let mut digits = [0u8; 10];
    let mut n = tgid;
    let mut count = 0;
    while n > 0 {
        digits[count] = b'0' + (n % 10) as u8;
        n /= 10;
        count += 1;
    }
    for i in (0..count).rev() {
        path[len] = digits[i];
        len += 1;
    }
    for &b in b"/stat" {
        path[len] = b;
        len += 1;
    }
    // `path[len]` is already the NUL the array was zeroed with.

    // SAFETY: `path` is NUL-terminated and outlives the call.
    let fd = unsafe { libc::open(path.as_ptr().cast(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    // The command name is at most 16 bytes (`TASK_COMM_LEN`), so `ppid` lies
    // well inside the first 512 bytes of the line.
    let mut line = [0u8; 512];
    // SAFETY: `fd` was just opened; `line` is writable for its full length.
    let read = unsafe { libc::read(fd, line.as_mut_ptr().cast(), line.len()) };
    // SAFETY: `fd` is ours and closed exactly once.
    unsafe { libc::close(fd) };
    let read = usize::try_from(read).ok()?;
    parse_ppid(&line[..read])
}

/// `ppid` from a `/proc/<pid>/stat` line: the field after the state, which
/// follows the **last** `)`, because the command name in parentheses may itself
/// contain `)` and spaces (`proc(5)`).
fn parse_ppid(stat: &[u8]) -> Option<u32> {
    let close = stat.iter().rposition(|&b| b == b')')?;
    let mut fields = stat[close + 1..]
        .split(|&b| b == b' ')
        .filter(|f| !f.is_empty());
    let _state = fields.next()?;
    std::str::from_utf8(fields.next()?).ok()?.parse().ok()
}

/// The cause of a load failure, **only where one was actually established**.
///
/// A cause asserted rather than measured is the thing this project treats as a
/// defect everywhere else, and this message has produced two of them. It once
/// blamed `BPF_MAP_TYPE_RINGBUF` for every failure, and a run on 6.8 reported a
/// missing-BTF parse error dressed as a ring-buffer problem. It then blamed the
/// ring buffer for **any** map-creation failure, and an unprivileged run on
/// **7.1.5** was told its kernel was older than 5.8 — measured:
///
/// ```text
/// failed to create map `AISME_DROPS`: Operation not permitted (os error 1)
///   — a kernel below 5.8 has no BPF_MAP_TYPE_RINGBUF
/// ```
///
/// A permission failure and an absent map type are different facts, and the
/// reader acts on them differently: one needs `CAP_BPF`, the other needs a
/// different kernel. Where neither is established the answer is the empty
/// string, because the loader's own words are better than a guess appended to
/// them.
fn cause_of(text: &str) -> &'static str {
    // aya's word for a tracefs it cannot *read* is "not found". Measured on a
    // 7.2 host (`docs/20` M3): a daemon running as the user with CAP_BPF and
    // CAP_PERFMON got exactly this, and attached once CAP_DAC_READ_SEARCH was
    // added, so the honest reading names permission first and absence second.
    if text.contains("tracefs not found") {
        return " — tracefs is readable only by root on most distributions: a daemon running as \
                a user needs CAP_DAC_READ_SEARCH beside CAP_BPF and CAP_PERFMON; otherwise \
                tracefs is not mounted at /sys/kernel/tracing";
    }
    // Checked before the map type, because a refusal to create *any* map is
    // what a missing capability looks like from here, and it is the far more
    // common reason on a developer's machine.
    if text.contains("Operation not permitted") || text.contains("os error 1") {
        return " — loading a BPF program needs CAP_BPF and CAP_PERFMON, or root; this is a \
                permission refusal and says nothing about the kernel's age";
    }
    if text.contains("map") && text.contains("create") {
        return " — a kernel below 5.8 has no BPF_MAP_TYPE_RINGBUF, and F2 requires it; the \
                perf-buffer fallback is F3.PT.*, not this phase";
    }
    ""
}

impl Sensor for BpfSensor {
    fn start(&mut self, _cfg: &SensorConfig) -> Result<()> {
        // A started sensor stays the one it is. The composition root starts it
        // to reach its session map (`platform::requested_sensor`, and
        // `platform::sensors`), and `Engine::start` then starts every sensor it
        // holds. A second load built new maps and attached new programs while
        // `SessionWatch` kept the first load's session map alive: the daemon
        // wrote every watch into a map no attached program read, and a guest
        // session recorded nothing at all (`ws11: FAIL - no session event`).
        if self.loaded.is_some() {
            return Ok(());
        }
        if OBJECT.is_empty() {
            return Err(Error::unsupported(
                "no BPF object is embedded; run `cargo xtask build-ebpf` and rebuild",
            ));
        }

        // Loading *is* the ring-buffer feature test. A kernel without
        // BPF_MAP_TYPE_RINGBUF (below 5.8) refuses to create the map, and the
        // load fails there. Asking the kernel beats reading its version
        // string: a backport makes the version wrong in one direction and a
        // vendor kernel in the other, which is the lesson F0.VM.02 paid for.
        let mut ebpf = EbpfLoader::new().load(OBJECT).map_err(|e| {
            // The loader's own words first, then the kernel, and a cause only
            // where one was actually established. An earlier version of this
            // message blamed BPF_MAP_TYPE_RINGBUF for every failure; a run on
            // 6.8 then reported a missing-BTF parse error dressed as a
            // ring-buffer problem, which is a cause asserted rather than
            // measured — the thing this project treats as a defect everywhere
            // else.
            let text = error_chain(&e);
            let likely = cause_of(&text);
            Error::unsupported(format!(
                "kernel {} refused the object: {text}{likely}",
                Self::kernel_release()
            ))
        })?;

        // Every program or none. A failure on a later one returns before
        // `loaded` is set, so `ebpf` is dropped and the earlier ones detach
        // with it: a sensor that records opens but not the denials among them,
        // or not their parents, would report part of a picture as the whole.
        for (name, (category, event)) in PROGRAMS {
            let program: &mut TracePoint = ebpf
                .program_mut(name)
                .ok_or_else(|| Error::new(ErrorKind::Invalid, format!("no program {name}")))?
                .try_into()
                .map_err(|e| {
                    Error::new(
                        ErrorKind::Invalid,
                        format!("{name} is not a tracepoint: {e}"),
                    )
                })?;
            program
                .load()
                .map_err(|e| Error::failed(format!("verifier rejected {name}: {e}")))?;
            program.attach(category, event).map_err(|e| {
                let text = error_chain(&e);
                let likely = cause_of(&text);
                Error::failed(format!("attach {category}/{event}: {text}{likely}"))
            })?;
        }

        let ring = ebpf
            .take_map(EVENTS_MAP)
            .ok_or_else(|| Error::new(ErrorKind::Invalid, format!("no map {EVENTS_MAP}")))
            .and_then(|m| {
                RingBuf::try_from(m)
                    .map_err(|e| Error::new(ErrorKind::Invalid, format!("{EVENTS_MAP}: {e}")))
            })?;

        let sessions = ebpf
            .take_map(SESSIONS_MAP)
            .ok_or_else(|| Error::new(ErrorKind::Invalid, format!("no map {SESSIONS_MAP}")))
            .and_then(|m| {
                BpfHashMap::try_from(m)
                    .map_err(|e| Error::new(ErrorKind::Invalid, format!("{SESSIONS_MAP}: {e}")))
            })?;

        let drops = ebpf
            .take_map(DROPS_MAP)
            .ok_or_else(|| Error::new(ErrorKind::Invalid, format!("no map {DROPS_MAP}")))
            .and_then(|m| {
                PerCpuArray::try_from(m)
                    .map_err(|e| Error::new(ErrorKind::Invalid, format!("{DROPS_MAP}: {e}")))
            })?;

        self.detached = None;
        self.loaded = Some(Loaded {
            _ebpf: ebpf,
            ring,
            sessions: SessionWatch(std::sync::Arc::new(std::sync::Mutex::new(sessions))),
            parents: ParentCache::new(),
            drops: DropsWatch(std::sync::Arc::new(std::sync::Mutex::new(drops))),
        });
        Ok(())
    }

    fn poll(&mut self, out: &mut EventBatch, budget: Duration) -> Result<usize> {
        let Some(loaded) = self.loaded.as_mut() else {
            return Err(Error::new(ErrorKind::Detached, "poll before start"));
        };
        let deadline = Instant::now() + budget;
        let mut added = 0usize;
        // Non-blocking: `next` returns None when the ring is empty, so this
        // loop ends on an empty ring, a full batch or the budget — never on a
        // syscall that could block past it.
        while out.remaining() > 0 {
            let Some(item) = loaded.ring.next() else {
                break;
            };
            let bytes: &[u8] = &item;
            // A record of the wrong size is a producer this binary cannot
            // read. It is skipped rather than parsed, and the skip shows as a
            // gap in `seq` rather than as a silently misread event (§3.6).
            if let Ok(exact) = <[u8; RAW_EVENT_SIZE]>::try_from(bytes) {
                let mut event = RawEvent::from_bytes(exact);
                // The kernel's parent when the program had one; otherwise asked
                // now, while the process most likely still exists (`docs/22`
                // points 2 and 17).
                loaded.parents.fill(&mut event);
                // `push` cannot fail: `remaining() > 0` was just checked, and
                // this is the only writer.
                if out.push(event).is_ok() {
                    added += 1;
                }
            }
            drop(item);
            if Instant::now() >= deadline {
                break;
            }
        }
        Ok(added)
    }

    fn capabilities(&self) -> CapabilitySet {
        // Only what this sensor actually established. The full probe — BTF,
        // Landlock, the LSM list, seccomp — is `F3.LD.01`; reporting anything
        // here that was not measured would be an absence read as a value.
        // Built from NONE by assignment rather than by a struct expression:
        // `CapabilitySet` is `#[non_exhaustive]`, so a literal is refused
        // outside its own crate. That refusal is the point — it is what lets
        // the type grow a field without this call site silently defaulting it
        // (`ADR-08`).
        let mut caps = CapabilitySet::NONE;
        caps.ringbuf = self.loaded.is_some();
        caps
    }

    fn health(&self) -> SensorHealth {
        match (&self.detached, &self.loaded) {
            (Some(reason), _) => SensorHealth::Detached {
                reason: reason.clone(),
            },
            (None, Some(_)) => SensorHealth::Healthy,
            (None, None) => SensorHealth::Detached {
                reason: "not started".to_owned(),
            },
        }
    }

    fn stop(&mut self) -> Result<()> {
        // Dropping `Ebpf` closes every link and unloads the programs, so
        // detaching is exactly this. Nothing is pinned, so nothing survives.
        self.loaded = None;
        self.detached = Some("stopped".to_owned());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Everything here runs on the host, so it exercises only what needs no
    /// kernel: `I-12` forbids a kernel-touching test outside a VM, and the
    /// load, attach and drain are covered by `cargo xtask vm run`.
    /// **A permission refusal is not a diagnosis about the kernel's age.**
    ///
    /// Measured on 2026-09-15: an unprivileged load on **7.1.5** was told
    /// *"a kernel below 5.8 has no `BPF_MAP_TYPE_RINGBUF`"*, because the cause
    /// was chosen by asking whether the text mentioned creating a map — which
    /// `EPERM` does. A reader acts differently on the two: one needs `CAP_BPF`,
    /// the other needs a different kernel.
    ///
    /// The third case is the one that matters most and has no test anywhere
    /// else: where **no** cause is established, nothing is appended. A guess
    /// glued to the loader's own words reads exactly like a finding.
    #[test]
    fn a_load_failure_names_a_cause_only_where_one_is_established() {
        let denied =
            cause_of("failed to create map `AISME_EVENTS`: Operation not permitted (os error 1)");
        assert!(
            denied.contains("CAP_BPF") && !denied.contains("5.8"),
            "a permission refusal was reported as an old kernel: {denied}"
        );

        let absent =
            cause_of("failed to create map `AISME_EVENTS`: Invalid argument (os error 22)");
        assert!(
            absent.contains("5.8"),
            "a map the kernel does not know was not explained: {absent}"
        );

        let unreadable = cause_of("tracefs not found");
        assert!(
            unreadable.contains("CAP_DAC_READ_SEARCH") && unreadable.contains("not mounted"),
            "an unreadable tracefs was reported as a single cause, or as none: {unreadable}"
        );

        assert_eq!(
            cause_of("BTF error: unexpected BTF type id 45"),
            "",
            "a cause was invented for a failure nothing here explains"
        );
    }

    /// A wrapper's own message is not a diagnosis. This is the check that the
    /// reason survives to the reader — the failure that made it necessary was
    /// a load error whose top link said only "BTF error".
    #[test]
    fn an_error_reports_every_link_of_its_chain_not_only_the_outermost() {
        use std::error::Error as _;
        use std::fmt;

        #[derive(Debug)]
        struct Echo(std::io::Error);
        impl fmt::Display for Echo {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("failed to create map X")
            }
        }
        impl std::error::Error for Echo {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }

        #[derive(Debug)]
        struct Wrapper(std::io::Error);
        impl fmt::Display for Wrapper {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                // Exactly the shape that hid the cause: a constant string.
                f.write_str("BTF error")
            }
        }
        impl std::error::Error for Wrapper {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }

        let inner = std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid BTF header");
        let wrapped = Wrapper(inner);
        assert_eq!(wrapped.to_string(), "BTF error", "the wrapper discards it");
        assert!(wrapped.source().is_some());
        assert_eq!(
            error_chain(&wrapped),
            "BTF error: invalid BTF header",
            "the chain keeps it"
        );

        // An error with no source is itself, with nothing appended.
        let plain = std::io::Error::other("nothing under this");
        assert_eq!(error_chain(&plain), "nothing under this");

        // A chain that repeats a link says it once: aya produces
        // "failed to create map X: failed to create map X", and a diagnostic
        // that says the same thing twice reads as two problems.
        let echoed = Echo(std::io::Error::other("failed to create map X"));
        assert_eq!(error_chain(&echoed), "failed to create map X");
    }

    #[test]
    fn a_sensor_that_never_started_is_detached_and_claims_nothing() {
        let sensor = BpfSensor::new();
        assert_eq!(
            sensor.health(),
            SensorHealth::Detached {
                reason: "not started".to_owned()
            }
        );
        // The capability is derived from what was established, not asserted.
        assert!(!sensor.capabilities().ringbuf);
        assert_eq!(sensor.capabilities(), CapabilitySet::NONE);
    }

    /// A live child's parent reads back as this process, through the
    /// allocation-free reader the drain uses (`docs/22` point 2).
    #[test]
    fn the_parent_is_read_from_proc_stat() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let parent = read_parent(child.id());
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(parent, Some(std::process::id()));
    }

    /// The command name sits in parentheses and may itself contain `)` and
    /// spaces, so the parent is taken after the **last** `)`.
    #[test]
    fn a_command_name_with_a_parenthesis_parses() {
        assert_eq!(parse_ppid(b"123 (a) b) S 45 1 1 0 -1"), Some(45));
        assert_eq!(parse_ppid(b"7 (x y) R 1 7 7"), Some(1));
        assert_eq!(parse_ppid(b"no parenthesis here"), None);
        assert_eq!(parse_ppid(b"9 (cut) S"), None, "a line cut before ppid");
    }

    /// A process that is gone leaves 0 — "the producer did not have it" — and
    /// is counted, never guessed; a cached one is answered without `/proc`.
    #[test]
    fn a_vanished_process_has_no_parent_and_is_counted() {
        let mut cache = ParentCache::new();
        let mut child = std::process::Command::new("true")
            .spawn()
            .expect("spawn true");
        let gone = child.id();
        child.wait().expect("reap");
        assert_eq!(cache.parent(gone), 0);
        assert_eq!(cache.counts.snapshot(), (0, 0, 1));

        let me = std::process::id();
        let mine = cache.parent(me);
        assert_ne!(mine, 0, "a live process has a parent");
        assert_eq!(
            cache.parent(me),
            mine,
            "the second answer comes from the cache"
        );
        assert_eq!(cache.counts.snapshot(), (0, 2, 1));
    }

    /// Per-CPU drops are summed, and a sum that would wrap saturates rather
    /// than reading as fewer drops than happened (`docs/22` point 25).
    #[test]
    fn per_cpu_drops_are_summed() {
        assert_eq!(sum_per_cpu(&[]), 0);
        assert_eq!(sum_per_cpu(&[3, 0, 4]), 7);
        assert_eq!(sum_per_cpu(&[u64::MAX, 1]), u64::MAX);
    }

    /// A parent the kernel supplied is kept, and counted as the kernel's: the
    /// drain never overwrites it with a later `/proc` answer (`docs/22`
    /// point 17).
    #[test]
    fn a_parent_from_the_kernel_is_kept_and_counted() {
        let mut cache = ParentCache::new();
        let mut event = RawEvent::ZERO;
        event.tgid = std::process::id();
        event.ppid = 41;
        cache.fill(&mut event);
        assert_eq!(event.ppid, 41);
        assert_eq!(cache.counts.snapshot(), (1, 0, 0));
    }

    /// An event the kernel had no parent for is still given one from `/proc`.
    #[test]
    fn a_missing_parent_is_still_read_from_proc() {
        let mut cache = ParentCache::new();
        let mut event = RawEvent::ZERO;
        event.tgid = std::process::id();
        cache.fill(&mut event);
        // SAFETY: `getppid` takes no arguments and cannot fail.
        let real = unsafe { libc::getppid() };
        assert_eq!(event.ppid, u32::try_from(real).expect("a pid"));
        assert_eq!(cache.counts.snapshot(), (0, 1, 0));
    }

    #[test]
    fn polling_before_start_is_detached_rather_than_empty() {
        // An empty result would be indistinguishable from "no events", which
        // is an absence read as a value: the hot loop would see a healthy,
        // quiet sensor where there is no sensor at all.
        let mut sensor = BpfSensor::new();
        let mut batch = EventBatch::with_capacity(4);
        let err = sensor
            .poll(&mut batch, Duration::from_millis(1))
            .expect_err("must not report zero events");
        assert_eq!(err.kind, ErrorKind::Detached);
        assert!(batch.is_empty());
    }

    #[test]
    fn watching_before_start_is_refused_rather_than_queued() {
        // No handle exists before `start`, so there is nothing to queue a watch
        // on: a session cannot be reported observed by a sensor that never ran.
        assert!(BpfSensor::new().sessions().is_none());
    }

    #[test]
    fn stop_is_idempotent_and_leaves_the_sensor_readable() {
        let mut sensor = BpfSensor::new();
        sensor.stop().expect("stopping a stopped sensor is fine");
        sensor.stop().expect("twice, too");
        assert!(matches!(sensor.health(), SensorHealth::Detached { .. }));
    }
}
