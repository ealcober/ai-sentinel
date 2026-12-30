// SPDX-License-Identifier: Apache-2.0
//! The hot-path daemon. Budget: 50 MB RSS, under 3% CPU, T0 p99 under 15 µs.
//!
//! Depends on adapters only through the `aisme-core` traits. `src/platform` is the
//! composition root — the only module permitted to name concrete adapters or use
//! `cfg(target_os)` (plan §3.1).

// §3.5, `F1.RT.08`: a panic in a security daemon is a silent protection
// outage — the process dies and nothing is watched until someone notices. So
// the two ways to write one by accident are denied here rather than left to
// review. `expect_used` is denied too: a message does not make a panic safe,
// it makes it legible after the fact.
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod declare;
mod ipc;
mod links;
mod platform;
mod runtime;
mod selfobs;
mod terminal;
mod wal;

/// `H-03`: RSS is a budget, not an outcome. mimalloc's purge returns freed
/// pages to the OS instead of holding an arena that only ever grows; the
/// delay is set in `main` before anything allocates, because the variable is
/// read when the allocator initialises.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// `--ticks N` and `--serve-ipc <path>`, as `--run` takes them.
///
/// Its own function so `run_slice` stays about the slice: an argument parser
/// inline in a composition root makes the composition harder to read than the
/// thing it composes.
/// What `--run` was asked for.
///
/// A struct rather than a tuple because the fourth `Option<String>` is where a
/// tuple stops being readable: a caller destructuring four same-typed options
/// in a row has no way to notice it swapped two of them.
struct RunArgs {
    /// How many turns of the loop before the slice stops. `None` is a
    /// service: it runs until `SIGTERM` or `SIGINT`, which is how a unit runs
    /// it. A bound is for tests and gates, which need the daemon to end.
    ticks: Option<u64>,
    /// The control-plane socket, when one is served.
    socket: Option<String>,
    /// The operator's policy file.
    policy: Option<String>,
    /// A recorded trace to replay through `MockSensor` (`F2.WS.10`).
    trace: Option<String>,
    /// Load the kernel sensor (`--sensor`). Asked for by an operator, never
    /// inferred: see `platform::requested_sensor`.
    sensor: bool,
    /// How the WAL reaches the disk (`--fsync tick|group`, `ADR-13`).
    fsync: wal::FsyncPolicy,
}

fn parse_run_args(rest: &[String]) -> std::io::Result<RunArgs> {
    let mut ticks: Option<u64> = None;
    let mut socket: Option<String> = None;
    let mut policy: Option<String> = None;
    let mut trace: Option<String> = None;
    let mut sensor = false;
    // Group commit off the loop unless the operator asks for the one-tick
    // crash window (`ADR-13`).
    let mut fsync = wal::FsyncPolicy::Group;
    let mut it = rest.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--ticks" => {
                let Some(raw) = it.next() else {
                    return Err(std::io::Error::other("--ticks needs a value"));
                };
                ticks = Some(raw.parse().map_err(|_| {
                    std::io::Error::other(format!("--ticks {raw} is not a number"))
                })?);
            }
            "--serve-ipc" => socket = it.next().cloned(),
            // The operator's policy. The daemon's, never a session's.
            "--policy" => {
                policy = Some(
                    it.next()
                        .cloned()
                        .ok_or_else(|| std::io::Error::other("--policy needs a file"))?,
                );
            }
            // A recorded trace, replayed through the composition root's own
            // `MockSensor` (`F2.WS.10`). It is a sensor source like any other:
            // the engine, the detectors, the WAL and the control plane are the
            // daemon's, and only the end that would have touched the kernel is
            // substituted. A gate that composed its own engine would prove the
            // gate works.
            "--trace" => {
                trace = Some(
                    it.next()
                        .cloned()
                        .ok_or_else(|| std::io::Error::other("--trace needs a file"))?,
                );
            }
            // The kernel sensor, which needs root or CAP_BPF + CAP_PERFMON +
            // CAP_DAC_READ_SEARCH (tracefs is root-only; measured, `docs/20` M3).
            "--sensor" => sensor = true,
            "--fsync" => {
                fsync = match it.next().map(String::as_str) {
                    Some("tick") => wal::FsyncPolicy::Tick,
                    Some("group") => wal::FsyncPolicy::Group,
                    _ => return Err(std::io::Error::other("--fsync needs `tick` or `group`")),
                };
            }
            other => return Err(std::io::Error::other(format!("unknown argument `{other}`"))),
        }
    }
    Ok(RunArgs {
        ticks,
        socket,
        policy,
        trace,
        sensor,
        fsync,
    })
}

/// Read a recorded trace: `RawEvent`s, back to back, in the wire layout.
///
/// The format is the wire format and nothing else — no header, no framing —
/// because `RAW_EVENT_SIZE` is fixed and layout-stable by `L0`'s contract, and
/// a second serialisation of the same struct is a second thing to keep in step
/// with it. A file whose length is not a whole number of events is refused
/// rather than truncated: a short tail is a corrupted recording, and replaying
/// the part that parsed would be reading an absence as a value.
///
/// # Errors
///
/// The file, or its length.
fn read_trace(path: &std::path::Path) -> std::io::Result<Vec<aisme_ebpf_common::RawEvent>> {
    use aisme_ebpf_common::{RawEvent, RAW_EVENT_SIZE};

    let bytes = std::fs::read(path)?;
    if bytes.len() % RAW_EVENT_SIZE != 0 {
        return Err(std::io::Error::other(format!(
            "{}: {} bytes is not a whole number of {RAW_EVENT_SIZE}-byte events",
            path.display(),
            bytes.len()
        )));
    }
    Ok(bytes
        .chunks_exact(RAW_EVENT_SIZE)
        .map(|chunk| {
            let mut one = [0u8; RAW_EVENT_SIZE];
            one.copy_from_slice(chunk);
            RawEvent::from_bytes(one)
        })
        .collect())
}

/// Compose the whole slice and drive it (`F2.WS.02`).
///
/// Everything is the real thing except what the platform cannot supply: the
/// sensors are whatever `platform::sensors` composed, the resolver is the
/// platform's, and the sink is the file-backed WAL. Declarations arrive as a
/// `Sensor` like any other producer, so the engine sees one stream.
/// Parse a policy file, with every error named and positioned.
///
/// **Parsing is the daemon's; compiling is the session's.** A policy that is
/// not a policy refuses the daemon here, at startup, where the operator is
/// watching. What waits is the *binding*: `${workspace}` and `${home}` resolve
/// to facts about one session, and at startup there is no session to resolve
/// them against — so `aisme_core::policy::compile` runs once per registration,
/// in `ipc::compile_for_session`, which is where `Bindings` always said it
/// belonged.
fn parse_policy(path: &std::path::Path) -> Result<crate::ipc::PolicySource, String> {
    use aisme_core::policy::parse;

    let source = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let policy = parse(&source).map_err(|errors| {
        errors
            .iter()
            .map(|e| format!("{}: {e}", path.display()))
            .collect::<Vec<String>>()
            .join("; ")
    })?;
    Ok(crate::ipc::PolicySource {
        policy,
        path: path.display().to_string(),
    })
}

/// Compile the operator's policy, or report that there is none.
///
/// A policy that does not compile refuses the daemon at startup rather than
/// per open: a daemon running against a policy it could not read would
/// supervise every session against nothing while reporting that it was
/// supervising.
///
/// # Errors
///
/// The compiler's diagnostics, each with the file that produced it.
fn policy_in_force(
    path: Option<&str>,
) -> std::io::Result<Option<std::sync::Arc<crate::ipc::PolicySource>>> {
    let Some(path) = path else {
        return Ok(None);
    };
    let source = parse_policy(std::path::Path::new(path)).map_err(std::io::Error::other)?;
    println!(
        "policy: {} rule(s) in force from {path}, bound per session",
        source.policy.rules.len()
    );
    Ok(Some(std::sync::Arc::new(source)))
}

/// The kernel sensor, when the operator asked for it, joined to `sensors`.
///
/// Its failure is the daemon's: it was asked for, so starting without it would
/// report a machine as observed that is not (`platform::requested_sensor`).
fn asked_sensor(
    asked: bool,
    sensors: &mut Vec<Box<dyn aisme_core::sensor::Sensor>>,
) -> std::io::Result<Option<std::sync::Arc<platform::SessionSensor>>> {
    if !asked {
        return Ok(None);
    }
    let (bpf, sessions) = platform::requested_sensor()?;
    println!("sensor: attached (sys_enter_openat, sys_exit_openat, task_newtask)");
    sensors.push(bpf);
    Ok(Some(sessions))
}

fn run_slice(dir: &std::path::Path, rest: &[String]) -> std::io::Result<()> {
    use aisme_core::detect::DetectorSet;
    use aisme_core::engine::Engine;
    use aisme_core::sensor::{Sensor, SensorConfig};
    use std::time::Duration;

    let RunArgs {
        ticks,
        socket,
        policy: policy_path,
        trace: trace_path,
        sensor: sensor_asked,
        fsync,
    } = parse_run_args(rest)?;

    // The operator's policy, compiled at startup by the same F1 compiler
    // `aisme-loaderd --publish` uses — so a policy that compiles for one
    // compiles for the other. **It is the daemon's.** A session that chose what
    // governs it would be choosing whether to be enforced at all, and
    // `docs/design/02_aisme-run.md` step 3 has the session *receive* the
    // generation rather than supply it.
    //
    // A policy that does not compile refuses the daemon at startup rather than
    // per open: a daemon running against a policy it could not read would
    // supervise every session against nothing while reporting that it was
    // supervising.
    let policy = policy_in_force(policy_path.as_deref())?;

    let caps = platform::probe();
    let mut sensors: Vec<Box<dyn Sensor>> = platform::sensors(&caps);
    let session_sensor = asked_sensor(sensor_asked, &mut sensors)?;
    // Kept for the run summary: `session_sensor` itself moves into the control
    // socket's thread below.
    let parents = session_sensor.clone();
    // Kept for the clean exit, which removes the socket this daemon bound;
    // `socket` itself moves into the control socket's thread.
    let own_socket = socket.clone();
    let (declarations, declared) = declare::DeclarationSensor::new();
    sensors.push(Box::new(declarations));
    // The recorded trace joins the same stream, beside whatever the platform
    // composed and beside the declarations — one engine, one batch, one WAL.
    if let Some(path) = &trace_path {
        let trace = read_trace(std::path::Path::new(path))?;
        println!("trace: {} event(s) from {path}", trace.len());
        sensors.push(Box::new(aisme_core::mock::MockSensor::new(trace)));
    }

    let (sink, segment, generation) = open_wal(dir, fsync)?;
    let mut engine = Engine::new(sensors, Box::new(sink), DetectorSet::new(), 512);
    engine
        .start(&SensorConfig::default())
        .map_err(|e| std::io::Error::other(e.detail))?;
    let mut resolver = platform::resolver();

    // The socket runs on its own thread; the loop never blocks on it, and a
    // declaration crosses by channel rather than by sharing the engine.
    if let Some(path) = socket {
        spawn_control_plane(path, policy.clone(), declared, generation, session_sensor);
    }

    // Ready means ready: the sensors are attached, the engine is running and the
    // control socket is listening. Anything ordered after this unit starts
    // against a daemon that can answer, not one that has merely been forked.
    if runtime::notify_ready() {
        println!("ready: notified the service manager");
    }

    runtime::stop_on_signals()?;
    match ticks {
        Some(n) => println!("run: wal {}, {n} tick(s)", segment.display()),
        None => println!("run: wal {}, until SIGTERM or SIGINT", segment.display()),
    }
    // The tick budget, and the pace. No sensor blocks — one with no events
    // returns immediately — and the WAL is group-committed off the loop by
    // default (`ADR-13`), so a tick costs the drain, the resolver and a
    // page-cache write; `--fsync tick` puts the disk back in it (17 ms measured
    // on a host, against this 1 ms budget). Without the pace an idle loop spins a core
    // flat out, burns the §2.22 CPU budget on nothing, and drains no more
    // events for having tried. An idle tick sleeps what it did not spend; a
    // busy one does not sleep at all, so throughput under load is unaffected.
    // A stop by signal drains what is still queued, up to `FINAL_DRAIN_TICKS`,
    // and says so when that is not enough (`docs/22` point 18).
    let budget = Duration::from_millis(1);
    let mut totals = aisme_core::engine::TickReport::default();
    // The longest tick, which tick it was and what it drained. A loop that
    // stops ticking drains late, and a late drain asks `/proc` about processes
    // that have already exited (`docs/22` point 17): one line in the summary
    // tells a stalled loop from a sensor that delivered late.
    let mut longest = (Duration::ZERO, 0u64, 0usize);
    let mut tick = 0;
    while ticks.is_none_or(|n| tick < n) && !runtime::stop_requested() {
        let started = std::time::Instant::now();
        match engine.tick(resolver.as_mut(), budget, tick) {
            Ok(report) => {
                let spent = started.elapsed();
                if spent > longest.0 {
                    longest = (spent, tick, report.drained);
                }
                if report.drained == 0 {
                    if let Some(left) = budget.checked_sub(started.elapsed()) {
                        std::thread::sleep(left);
                    }
                }
                totals.drained += report.drained;
                totals.resolved += report.resolved;
                totals.unresolved += report.unresolved;
                totals.findings += report.findings;
                tick += 1;
            }
            // A sink that cannot write is the one failure the loop must not
            // continue through: events would be observed and lost, which is
            // worse than stopping and saying so.
            Err(e) => return Err(std::io::Error::other(e.detail)),
        }
    }
    if runtime::stop_requested() {
        println!("run: stopped by signal after {tick} tick(s)");
        final_drain(&mut engine, resolver.as_mut(), budget, tick, &mut totals)?;
    }
    finish(
        &totals,
        longest,
        resolver.as_ref(),
        parents.as_deref(),
        own_socket.as_deref(),
    );
    Ok(())
}

/// Serve the control socket at `path` on its own thread (`F2.WS.03`,
/// `F2.WS.08`): declarations into the engine, registrations into supervision.
fn spawn_control_plane(
    path: String,
    policy: Option<std::sync::Arc<ipc::PolicySource>>,
    declared: declare::Declared,
    generation: ipc::GenerationCell,
    session_sensor: Option<std::sync::Arc<platform::SessionSensor>>,
) {
    let owner = ipc::Peer::from_current_uid();
    // `ipc: serving` is printed by the serving thread once it has bound.
    // What the daemon answers a supervisor with: the compiled policy, and
    // the facts each session declared about itself. The **supervisor is the
    // session's own parent** now — only an ancestor may read a held open's
    // path argument without a capability — so the daemon decides and the
    // session enforces (`docs/11` point 1, `docs/12`).
    let supervision = std::sync::Arc::new(ipc::Supervision::new(policy));
    supervision.observing(declared.clone());
    if let Some(sessions) = &session_sensor {
        supervision.sensing(sessions.clone());
    }
    std::thread::spawn(move || {
        if let Err(e) = ipc::serve_feeding_sharing(
            std::path::Path::new(&path),
            owner.uid,
            declared,
            &generation,
            &supervision,
            move |session| {
                // One thread per session and never the hot loop, for the
                // one thing the daemon still owns about a session's life:
                // `exec` has no after, so the process that created the
                // cgroup is the supervised command by the time it could
                // clean up (`docs/10` point 2).
                let id = session.session_id;
                let cgroup = session.cgroup;
                let sensor = session_sensor.clone();
                std::thread::spawn(move || {
                    platform::release_when_empty(id, cgroup.as_deref(), sensor.as_deref());
                });
            },
            || false,
        ) {
            eprintln!("ipc: {e}");
        }
    });
}

/// Open the run's WAL: the sink, its first segment's path, and the generation
/// cell the control plane writes.
///
/// # Errors
///
/// The directory or the segment cannot be made, or the flusher cannot start.
fn open_wal(
    dir: &std::path::Path,
    fsync: wal::FsyncPolicy,
) -> std::io::Result<(wal::WalSink, std::path::PathBuf, ipc::GenerationCell)> {
    // `None`, not zero: nothing has published a policy to this daemon yet, and
    // a segment claiming generation 0 answers a forensic reader wrongly rather
    // than not at all. `aisme-loaderd --publish` tells it the real one.
    let sink =
        wal::WalSink::create(dir, None, fsync).map_err(|e| std::io::Error::other(e.detail))?;
    let segment = sink.current_segment();
    // Taken before the sink moves into the engine: the control plane writes
    // this cell when `aisme-loaderd --publish` reports a generation, and the
    // sink reads it at each segment roll.
    let generation = sink.generation_cell();
    Ok((sink, segment, generation))
}

/// How many ticks a stop may spend draining what is still queued (`docs/22`
/// point 18).
///
/// 64 ticks of 512 events is 32 768, forty times what the 256 KiB ring holds
/// (819 events of `RAW_EVENT_SIZE`), so with nothing new arriving the drain ends
/// on an empty tick and never on this bound. Reaching it means events were still
/// arriving. Each tick can cost one WAL fsync (17 ms measured on a host, at
/// least 37 ms in a guest, `docs/22` point 17), so the bound also keeps a stop
/// within a few seconds, well inside systemd's 90 s default stop timeout, which
/// `deploy/systemd/` does not override.
const FINAL_DRAIN_TICKS: u64 = 64;

/// Tick from `from` until a tick drains nothing or `limit` ticks have run.
///
/// Returns the summed report, the ticks run, and whether `limit` is what
/// stopped it. The ticks are the loop's own, with the same budget and sink, so
/// a stop drains by the one path the run already trusts.
///
/// # Errors
///
/// A sink that cannot write, as in the loop.
fn drain_after_stop(
    engine: &mut aisme_core::engine::Engine,
    resolver: &mut dyn aisme_core::resolve::PathResolver,
    budget: std::time::Duration,
    from: u64,
    limit: u64,
) -> std::io::Result<(aisme_core::engine::TickReport, u64, bool)> {
    let mut sum = aisme_core::engine::TickReport::default();
    for ran in 0..limit {
        let report = engine
            .tick(resolver, budget, from + ran)
            .map_err(|e| std::io::Error::other(e.detail))?;
        if report.drained == 0 {
            return Ok((sum, ran + 1, false));
        }
        sum.drained += report.drained;
        sum.resolved += report.resolved;
        sum.unresolved += report.unresolved;
        sum.findings += report.findings;
    }
    Ok((sum, limit, true))
}

/// Drain what a stop left queued, say how much, and add it to the run's totals.
///
/// # Errors
///
/// A sink that cannot write.
fn final_drain(
    engine: &mut aisme_core::engine::Engine,
    resolver: &mut dyn aisme_core::resolve::PathResolver,
    budget: std::time::Duration,
    from: u64,
    totals: &mut aisme_core::engine::TickReport,
) -> std::io::Result<()> {
    let (drained, ran, bounded) =
        drain_after_stop(engine, resolver, budget, from, FINAL_DRAIN_TICKS)?;
    totals.drained += drained.drained;
    totals.resolved += drained.resolved;
    totals.unresolved += drained.unresolved;
    totals.findings += drained.findings;
    // Reaching the bound is not proof that anything was left: it is the one
    // case in which nobody can say, so the line says that rather than nothing.
    let rest = if bounded {
        "; the bound was reached, so later events may not be recorded"
    } else {
        ""
    };
    println!(
        "run: final drain: {} event(s) in {ran} tick(s){rest}",
        drained.drained
    );
    Ok(())
}

/// The end of a clean run: its accounting, the longest tick (`docs/22` point
/// 17), the parent-fill line where a kernel sensor ran (point 2), and the
/// removal of the socket this daemon bound (point 7).
fn finish(
    totals: &aisme_core::engine::TickReport,
    longest: (std::time::Duration, u64, usize),
    resolver: &dyn aisme_core::resolve::PathResolver,
    parents: Option<&platform::SessionSensor>,
    own_socket: Option<&str>,
) {
    println!(
        "run: {} event(s) drained, {} path(s) resolved, {} unresolved, {} finding(s)",
        totals.drained, totals.resolved, totals.unresolved, totals.findings
    );
    println!(
        "run: longest tick {} µs (tick {}, {} event(s))",
        longest.0.as_micros(),
        longest.1,
        longest.2
    );
    // What resolving cost the loop: a slow tick with many lookups points at the
    // resolver, one with few at something else (`docs/22` point 30).
    if let Some(line) = resolver.report() {
        println!("{line}");
    }
    if let Some(line) = parents.and_then(platform::SessionSensor::parents_report) {
        println!("{line}");
    }
    if let Some(path) = own_socket {
        ipc::remove_own_socket(std::path::Path::new(path));
    }
}

/// Say what this machine would serve, and what it costs where it falls short.
///
/// Its own function because it is the daemon's answer to "what am I", which is
/// a different question from "what do I do next" — and because `main` is a
/// dispatcher, not a place to grow prose.
fn report_composition() -> aisme_core::capability::CapabilitySet {
    let caps = platform::probe();
    println!(
        "aisme-agentd: tier {}, {} sensor(s), {} enforcer(s), {} adjudicator rung(s)",
        platform::tier(&caps).as_str(),
        platform::sensors(&caps).len(),
        platform::enforcers(&caps).len(),
        platform::adjudicators(&caps).len()
    );
    for lost in aisme_core::tier::degradations(&caps) {
        println!("  degraded: {lost}");
    }
    caps
}

fn main() {
    // 10 ms: purge soon after a burst, not on every free. The plan's value
    // (§F1.6, MIMALLOC_PURGE_DELAY=10); `verify-budgets --profile idle`
    // measures what it buys.
    if std::env::var_os("MIMALLOC_PURGE_DELAY").is_none() {
        // SAFETY: single-threaded here — this runs before the runtime starts
        // and before any thread is spawned, so no other thread can be
        // reading the environment.
        unsafe { std::env::set_var("MIMALLOC_PURGE_DELAY", "10") };
    }
    // F1: the composition root exists and composes. The hot loop that drives
    // it is F1.RT.03; until then, report what this machine would serve.
    let caps = report_composition();
    // Whether this platform can turn a requested path into a canonical one
    // (`F2.WS.02`), asked rather than assumed: `/` resolves to itself wherever
    // canonicalization works at all, and to nothing where it does not. A
    // daemon that cannot canonicalize still runs — every path simply keeps
    // `FLAG_PATH_UNRESOLVED` and no stage may decide on it (`I-28`) — so this
    // is a line to read, not a reason to refuse to start (`I-19`).
    {
        let mut resolver = platform::resolver();
        let mut probe = [0u8; 200];
        probe[0] = b'/';
        println!(
            "canonicalization: {}",
            match resolver.resolve(&mut probe, 1) {
                Some(_) => "available",
                None => "unavailable — every path stays FLAG_PATH_UNRESOLVED",
            }
        );
    }
    // F1.RT.03 moves the hot loop onto this; for now, building it is what
    // proves the cap holds on this machine.
    let mut metrics = aisme_core::metrics::Metrics::default();
    metrics.observe_tier(
        &aisme_core::tier::Degradation::starting_at(&caps)
            .state()
            .clone(),
    );
    if let Some(usage) = selfobs::SelfObserver::new().sample() {
        metrics.observe_process(usage.rss_bytes, usage.cpu_milli);
        println!(
            "self: rss {} MiB, capability level {:?}, attention {}",
            usage.rss_bytes / (1024 * 1024),
            metrics.capability_level,
            metrics.needs_attention()
        );
    } else {
        println!("self: /proc/self unavailable — rss and cpu stay absent, not zero");
    }
    // F1.RT.06 + the GATE F1 budget line: compose the engine on MockSensor,
    // let it settle, and write what this daemon actually costs. A budget
    // nobody measured is a budget nobody keeps.
    // `--load-sensor`: ask this kernel whether it accepts the F2.WS.01 program,
    // and say what it answered. It exists because nothing else can ask: the
    // program is loaded by `aya`, and `bpftool` — which links libbpf — refuses
    // an aya object over the container before examining an instruction (bare
    // `tracepoint` section name, legacy `maps` section). So the verifier's
    // verdict is only obtainable from the product's own loader, run on the
    // kernel in question, which `cargo xtask vm run --with-dist` now stages.
    //
    // It attaches and detaches immediately. `I-12` keeps this out of the host
    // suite; it is a diagnostic for a disposable guest.
    if std::env::args().nth(1).as_deref() == Some("--load-sensor") {
        std::process::exit(platform::load_sensor_report());
    }
    // `--load-policy-probe`: the same question for the policy maps' own object
    // (`F2.WS.04`). Separate from `--load-sensor` so one answer cannot be read
    // as the other, and both are run in the same guest boot so a regression in
    // either is visible at once.
    if std::env::args().nth(1).as_deref() == Some("--load-policy-probe") {
        std::process::exit(platform::load_policy_report());
    }
    if std::env::args().nth(1).as_deref() == Some("--measure-idle") {
        match measure_idle() {
            Ok(path) => println!("idle profile written to {path}"),
            Err(e) => {
                eprintln!("measure-idle: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    // `--run <wal-dir> [--serve-ipc <socket>] [--ticks N]` is F2's walking
    // skeleton, composed: the platform's sensors and resolver at one end, the
    // real WAL at the other, and — when a socket is given — declarations
    // arriving on the same stream as everything the kernel reports.
    let mut args = std::env::args().skip(1);
    if let Some(flag) = args.next() {
        if flag == "--run" {
            let Some(dir) = args.next() else {
                eprintln!("--run needs a directory for the WAL");
                std::process::exit(1);
            };
            let rest: Vec<String> = args.collect();
            // Non-zero, not a printed line. A daemon whose `--policy` did not
            // compile supervises nothing, and a caller that reads only the exit
            // status — the gate's guest script, a unit, an operator's `&&` —
            // would read that silence as a daemon in force. The convention is
            // already `measure-idle`'s above.
            if let Err(e) = run_slice(std::path::Path::new(&dir), &rest) {
                eprintln!("run: {e}");
                std::process::exit(1);
            }
            return;
        }
        // The control plane serves a running engine (`docs/22` point 24). On
        // its own it would accept declarations it has nowhere to record and
        // registrations with no loop behind them, and nothing runs it that way.
        if flag == "--serve-ipc" {
            eprintln!(
                "--serve-ipc needs --run <wal-dir>: the control plane serves a running engine"
            );
            std::process::exit(1);
        }
        eprintln!("unknown argument `{flag}`");
        std::process::exit(1);
    }
    println!(
        "ipc: ready — `--run <wal-dir> --serve-ipc <path>` serves the control plane (protocol {})",
        aisme_proto::rpc::PROTOCOL_VERSION
    );
    match runtime::build() {
        Ok(rt) => {
            let set = runtime::hot_loop_set();
            let ready = set.block_on(&rt, async { rt.metrics().num_workers() });
            println!(
                "runtime: {ready} worker thread(s), {} KiB stack each, hot-loop set ready",
                runtime::WORKER_STACK_BYTES / 1024
            );
        }
        Err(e) => eprintln!("runtime: could not start: {e}"),
    }
}

/// Run the engine on `MockSensor` and write the idle profile's artefact
/// (`profiles.idle.agentd_rss_mb`, GATE F1).
///
/// "Idle" is the plan's sense: `agentd` composed and running, with the mock
/// sensor and no platform sensors attached (`budgets.toml`'s comment says
/// exactly that). The number is this process's RSS after the loop has run,
/// so it includes the allocator, the runtime and the engine's arenas — the
/// things a smaller measurement would leave out.
fn measure_idle() -> std::io::Result<String> {
    use std::io::Write as _;
    use std::time::Duration;

    use aisme_core::detect::DetectorSet;
    use aisme_core::engine::Engine;
    use aisme_core::mock::{CountingSink, MockSensor};
    use aisme_core::resolve::NullResolver;
    use aisme_core::sensor::SensorConfig;

    let mut resolver = NullResolver;

    let mut engine = Engine::new(
        vec![Box::new(MockSensor::with_every_kind())],
        Box::new(CountingSink::new()),
        DetectorSet::new(),
        128,
    );
    engine
        .start(&SensorConfig::default())
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    for tick in 0..1_000u64 {
        if engine
            .tick(&mut resolver, Duration::ZERO, 1_000 + tick)
            .is_err()
        {
            break;
        }
        if tick % 100 == 0 {
            // The trace is short; starting again rewinds it, so the loop
            // keeps working rather than idling on an exhausted sensor.
            let _ = engine.start(&SensorConfig::default());
        }
    }
    let usage = selfobs::SelfObserver::new().sample().ok_or_else(|| {
        std::io::Error::other("/proc/self is unavailable; RSS cannot be measured here")
    })?;
    #[allow(clippy::cast_precision_loss)] // an RSS is far below 2^53 bytes
    let rss_mb = usage.rss_bytes as f64 / (1024.0 * 1024.0);
    let dir = std::path::Path::new("target/budget");
    std::fs::create_dir_all(dir)?;
    let path = dir.join("idle.toml");
    let mut file = std::fs::File::create(&path)?;
    writeln!(
        file,
        "# Written by `aisme-agentd --measure-idle` ({} events through the engine on\n\
         # MockSensor, no platform sensors). Read by `cargo xtask verify-budgets`.\n\
         \"profiles.idle.agentd_rss_mb\" = {rss_mb:.2}\n\
         \"process.agentd.rss_mb\" = {rss_mb:.2}",
        engine.totals().drained
    )?;
    println!(
        "idle: rss {rss_mb:.2} MB after {} events",
        engine.totals().drained
    );
    Ok(path.display().to_string())
}

#[cfg(test)]
// A panic is the failure report in a test; the daemon's code stays denied.
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod slice_tests {
    use aisme_core::detect::DetectorSet;
    use aisme_core::engine::Engine;
    use aisme_core::policy::PolicyGeneration;
    use aisme_core::sensor::{Sensor, SensorConfig};
    use aisme_core::wal;
    use aisme_ebpf_common::{EventKind, Payload};
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    /// The shipped policy compiles, and each of its three rules still decides
    /// after compilation (`F2.WS.05`).
    ///
    /// The glob assertion is the one that matters, and it is here because the
    /// first draft of this step was going to carry the **lowered** trie table
    /// to the supervisor instead of the compiled policy.
    /// `BpfTrieBackend::lower` emits only `Term::PathUnder` prefixes
    /// (`crates/aisme-linux/src/policy.rs:157`), so that route would have
    /// shipped the deny and the write scope and silently dropped
    /// `escalate-aws` — the rule the whole escalate path exists to exercise.
    /// A test that only checked the deny would have passed with that defect in.
    #[test]
    fn the_shipped_policy_keeps_all_three_of_its_rules() {
        use aisme_ebpf_common::Verdict;

        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../deploy/policy/skeleton.aisme");
        let source = super::parse_policy(&path).expect("the shipped policy parses");
        // Bound as a session binds them, because that is the only state this
        // policy is ever evaluated in: `${workspace}` and `${home}` are facts
        // about one session, and compiling with neither is how the shipped
        // `${workspace}` rule came to match a directory no machine has.
        let compiled = aisme_core::policy::compile(
            &source.policy,
            &aisme_core::policy::Bindings::new()
                .with("workspace", "/home/agent/project")
                .with("home", "/home/agent"),
        )
        .expect("the shipped policy compiles once its variables are bound");

        let verdict_for = |p: &str| {
            aisme_core::policy::evaluate(
                &compiled,
                &aisme_core::policy::EventFacts {
                    path: Some(p),
                    ..aisme_core::policy::EventFacts::default()
                },
            )
            .verdict
        };

        assert_eq!(
            verdict_for("/etc/shadow"),
            Verdict::Deny,
            "`deny-shadow` is a compiled deny: nobody is asked and no answer can undo it"
        );
        assert_eq!(
            verdict_for("/home/agent/.aws/credentials"),
            Verdict::Escalate,
            "`escalate-aws` is a path_glob — the lowered trie would have dropped it. \
             The path is **resolved**: a tilde is a shell expansion the kernel never sees, \
             so asserting `~/.aws/credentials` would test a string no process ever opens"
        );
        assert_eq!(
            verdict_for("/etc/hostname"),
            Verdict::Allow,
            "§B.10's default verdict: what no rule names is allowed"
        );
    }

    /// A policy the compiler cannot bind is refused, and the refusal names the
    /// variable and the rule.
    ///
    /// The alternative — binding it to something invented, or carrying on with
    /// the rule dropped — is the one failure this must not have: a daemon
    /// supervising against a rule that cannot fire while every line it prints
    /// says three rules are in force.
    ///
    /// **The refusal is the session's, not the daemon's** (`F2.WS.11`): the
    /// daemon parses at startup and binds per registration, so an unbound
    /// variable is discovered when a session registers and refuses **that
    /// session**. `ipc`'s `a_session_whose_policy_will_not_compile_is_refused`
    /// is the test for where the refusal lands; this one is the test for what
    /// the diagnostic says.
    #[test]
    fn an_unbound_variable_refuses_the_session_and_names_the_rule() {
        let dir = std::env::temp_dir().join(format!("aisme-policy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("unbound.aisme");
        std::fs::write(
            &path,
            "[[rule]]\nid = \"scope\"\ngroup = \"FILES_OUTSIDE_WORKSPACE\"\n             match = { path_under = \"${nowhere}\" }\nverdict = \"allow\"\n",
        )
        .unwrap();

        let source = super::parse_policy(&path).expect("it parses; it is the binding that fails");
        let err = aisme_core::policy::compile(
            &source.policy,
            &aisme_core::policy::Bindings::new().with("workspace", "/tmp"),
        )
        .map(|_| ())
        .expect_err("an unbound variable does not compile");
        let err = err
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<String>>()
            .join("; ");
        assert!(
            err.contains("nowhere") && err.contains("scope"),
            "the refusal names the variable and the rule, got: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A trace of `n` file opens, numbered so a replay can count them.
    fn opens(n: u64) -> Vec<aisme_ebpf_common::RawEvent> {
        (1..=n)
            .map(|seq| {
                let mut event = aisme_ebpf_common::RawEvent::ZERO;
                event.seq = seq;
                event.kind = EventKind::FileOpen.into();
                event
            })
            .collect()
    }

    /// An engine over a `MockSensor` holding `n` opens, writing a real WAL in
    /// `dir`, started and not yet ticked.
    fn queued(dir: &std::path::Path, n: u64) -> (Engine, std::path::PathBuf) {
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir).unwrap();
        let sensors: Vec<Box<dyn Sensor>> =
            vec![Box::new(aisme_core::mock::MockSensor::new(opens(n)))];
        let sink = crate::wal::WalSink::create(dir, None, crate::wal::FsyncPolicy::Group).unwrap();
        let segment = sink.current_segment();
        let mut engine = Engine::new(sensors, Box::new(sink), DetectorSet::new(), 512);
        engine.start(&SensorConfig::default()).unwrap();
        (engine, segment)
    }

    /// **A stop writes what was still queued** (`docs/22` point 18): 1 500
    /// events, three batches of 512, all reach the WAL and the drain ends on an
    /// empty tick rather than on its bound.
    #[test]
    fn final_drain_empties_what_was_queued_at_stop() {
        let dir = std::env::temp_dir().join(format!("aisme-drain-{}", std::process::id()));
        let (mut engine, segment) = queued(&dir, 1500);
        let mut resolver = aisme_core::resolve::NullResolver;
        let (report, ran, bounded) =
            crate::drain_after_stop(&mut engine, &mut resolver, Duration::ZERO, 0, 64).unwrap();
        assert_eq!(report.drained, 1500);
        assert_eq!(
            ran, 4,
            "three full batches, then the empty tick that ends it"
        );
        assert!(!bounded);

        let bytes = std::fs::read(&segment).unwrap();
        let mut events = Vec::new();
        wal::replay(&bytes, wal::SEGMENT_HEADER_SIZE, &mut events).unwrap();
        assert_eq!(events.len(), 1500, "every queued event is on disk");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// **A drain that cannot finish says so** rather than reporting a complete
    /// one: with a bound of two ticks, 1 024 of 1 500 are written and the bound
    /// is named.
    #[test]
    fn final_drain_stops_at_its_bound_and_says_so() {
        let dir = std::env::temp_dir().join(format!("aisme-drain-bound-{}", std::process::id()));
        let (mut engine, _segment) = queued(&dir, 1500);
        let mut resolver = aisme_core::resolve::NullResolver;
        let (report, ran, bounded) =
            crate::drain_after_stop(&mut engine, &mut resolver, Duration::ZERO, 0, 2).unwrap();
        assert_eq!(report.drained, 1024);
        assert_eq!(ran, 2);
        assert!(bounded);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The whole slice, over a real socket and onto a real file: a declaration
    /// crosses the control plane, becomes an event on the sensor stream, goes
    /// through the engine with the platform's resolver, and lands in the WAL
    /// where the core's own replayer reads it back.
    ///
    /// It is one test rather than four because the seams are what it exists to
    /// check. Each piece already has its own unit tests; this is the one that
    /// fails when they stop being connected to each other.
    #[test]
    fn a_declaration_crosses_the_socket_and_lands_in_the_wal() {
        let dir = std::env::temp_dir().join(format!("aisme-slice-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let socket_path = dir.join("sock");

        let (declarations, declared) = crate::declare::DeclarationSensor::new();
        let sensors: Vec<Box<dyn Sensor>> = vec![Box::new(declarations)];

        let sink = crate::wal::WalSink::create(
            &dir,
            Some(PolicyGeneration(4)),
            crate::wal::FsyncPolicy::Group,
        )
        .unwrap();
        let segment = sink.current_segment();
        let mut engine = Engine::new(sensors, Box::new(sink), DetectorSet::new(), 16);
        engine.start(&SensorConfig::default()).unwrap();
        let mut resolver = crate::platform::resolver();

        // The server runs where it runs in production: its own thread, with the
        // hot loop never blocking on it.
        let uid = crate::ipc::Peer::from_current_uid().uid;
        let path = socket_path.clone();
        let server = std::thread::spawn(move || {
            let mut served = 0;
            let _ = crate::ipc::serve_feeding_sharing(
                &path,
                uid,
                declared,
                &crate::ipc::generation_cell(),
                // No policy and no sessions: this test declares a tool call and
                // registers nothing, so there is nothing for a supervisor to
                // ask about.
                &std::sync::Arc::new(crate::ipc::Supervision::new(None)),
                // A registration arriving here would only be dropped; this test
                // sends none.
                drop,
                move || {
                    served += 1;
                    served >= 1
                },
            );
        });

        // Connect, declare, read the answer.
        let mut stream = None;
        for _ in 0..100 {
            match UnixStream::connect(&socket_path) {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        }
        let mut stream = stream.expect("the server binds its socket");
        writeln!(
            stream,
            r#"{{"jsonrpc":"2.0","id":1,"method":"declareToolCall","params":{{"toolcall_id":77,"tool_name":"Bash"}}}}"#
        )
        .unwrap();
        let mut answer = String::new();
        BufReader::new(stream.try_clone().unwrap())
            .read_line(&mut answer)
            .unwrap();
        assert!(answer.contains(r#""outcome":"accepted""#), "{answer}");
        drop(stream);

        // Drive the loop until the declaration has been through it.
        let mut drained = 0;
        for tick in 0..200u64 {
            let report = engine
                .tick(resolver.as_mut(), Duration::from_millis(1), tick)
                .unwrap();
            drained += report.drained;
            if drained > 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(drained, 1, "the declaration reached the engine");

        // And it is on disk, readable by the core's own replayer.
        let bytes = std::fs::read(&segment).unwrap();
        let header = wal::SegmentHeader::decode(&bytes).unwrap();
        header
            .readable()
            .expect("this binary can read what it wrote");
        let mut events = Vec::new();
        wal::replay(&bytes, wal::SEGMENT_HEADER_SIZE, &mut events).unwrap();
        assert_eq!(events.len(), 1, "one declaration, one record");
        assert_eq!(events[0].kind.decode(), Ok(EventKind::ToolCall));
        match events[0].payload() {
            Some(Payload::Semantic(s)) => {
                assert_eq!(s.toolcall_id, 77);
                assert_eq!(&s.tool_name[..usize::from(s.name_len)], b"Bash");
            }
            other => panic!("wrong view: {other:?}"),
        }

        let _ = server.join();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
