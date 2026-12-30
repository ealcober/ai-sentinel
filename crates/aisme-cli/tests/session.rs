// SPDX-License-Identifier: Apache-2.0
//! `aisme run` end to end (`F2.WS.08`).
//!
//! The binary is the process under test, not a copy of its logic: these run
//! `CARGO_BIN_EXE_aisme` and read what the supervised child saw. That also keeps
//! the cgroup move inside a child — `enter_session_cgroup` moves the calling
//! process, and a unit test doing it would move the test harness.

use std::process::Command;

fn aisme() -> Command {
    Command::new(env!("CARGO_BIN_EXE_aisme"))
}

/// Remove the session cgroup a run left behind, so a test host does not
/// accumulate one per run.
///
/// The product does not do this in F2: `exec` has no after, and releasing the
/// cgroup belongs to whoever outlives the session (`docs/09` point 6). The
/// tests own their mess in the meantime.
/// The session line is on **stderr** (`docs/22` point 6), so callers pass that.
fn release(stderr: &str) {
    if let Some(dir) = stderr
        .lines()
        .find(|l| l.starts_with("session "))
        .and_then(|l| l.rsplit("cgroup ").next())
    {
        let _ = std::fs::remove_dir(dir.trim());
    }
}

/// Whether this host can delegate a cgroup subtree to us at all.
///
/// A host that cannot is not a host where this passed, so the tests that need
/// it say they were skipped and why, rather than reporting green.
fn delegation_available() -> bool {
    std::fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|s| {
            s.lines().find_map(|l| l.strip_prefix("0::")).map(|p| {
                std::path::Path::new("/sys/fs/cgroup").join(p.trim().trim_start_matches('/'))
            })
        })
        .is_some_and(|dir| {
            // **A name per call, not per process.** Every test in this binary
            // runs in the *same* process, so a probe named after the pid is one
            // name shared by every thread: measured, two tests probing at once
            // had the second fail with `EEXIST` and report that the host does
            // not delegate — and it skipped, in green, saying so. A check that
            // reads contention as absence is worse than no check, because the
            // suite keeps passing with four of its tests no longer running.
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let probe = dir.join(format!("aisme-probe-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir(&probe);
            let ok = std::fs::create_dir(&probe).is_ok();
            if ok {
                let _ = std::fs::remove_dir(&probe);
            }
            ok
        })
}

/// The done-condition: the session's own process tree is correctly attributed.
///
/// The supervised child reports its own cgroup, and it must be the session's —
/// which is only true if the move happened **before** `exec`.
#[test]
fn the_supervised_child_runs_inside_the_session_cgroup() {
    if !delegation_available() {
        eprintln!("SKIP: this host does not delegate a cgroup subtree to us");
        return;
    }
    let out = aisme()
        .args(["run", "--", "cat", "/proc/self/cgroup"])
        .output()
        .expect("aisme run");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    release(&stderr);
    assert!(
        stdout.contains("/aisme-"),
        "the child's cgroup is not the session's: {stdout}\nstderr: {stderr}"
    );
    // And the line printed before `exec` names the same session.
    let session = stderr
        .lines()
        .find(|l| l.starts_with("session "))
        .expect("the summary line");
    let id = session.split_whitespace().nth(1).expect("the session id");
    assert!(
        stdout.contains(&format!("aisme-{id}")),
        "the summary says {id} and the child is elsewhere: {stdout}"
    );
}

/// `exec`, not `fork`: the supervised command's exit status is the caller's,
/// with nothing in between to lose it.
#[test]
fn the_exit_status_is_the_childs() {
    if !delegation_available() {
        eprintln!("SKIP: this host does not delegate a cgroup subtree to us");
        return;
    }
    let out = aisme()
        .args(["run", "--", "sh", "-c", "exit 3"])
        .output()
        .expect("aisme run");
    release(&String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(3));

    let out = aisme()
        .args(["run", "--", "true"])
        .output()
        .expect("aisme run");
    release(&String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(0));
}

/// A command that does not exist is reported, and does not look like success.
#[test]
fn a_command_that_cannot_be_exec_ed_is_named() {
    if !delegation_available() {
        eprintln!("SKIP: this host does not delegate a cgroup subtree to us");
        return;
    }
    let out = aisme()
        .args(["run", "--", "/nonexistent/aisme/binary"])
        .output()
        .expect("aisme run");
    release(&String::from_utf8_lossy(&out.stderr));
    assert_eq!(out.status.code(), Some(127));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("/nonexistent/aisme/binary"), "{stderr}");
}

/// A socket the operator named, with nobody listening, refuses the session
/// rather than running it unwatched (`docs/22` point 5).
///
/// The shape is the one a real recording hit: a socket file an earlier daemon
/// left behind, connected 0.4 s before the new daemon bound its own. The session
/// ran unregistered for seven minutes, and its one warning line was erased by
/// the agent's full-screen interface.
#[test]
fn an_explicit_socket_that_does_not_answer_refuses_the_session() {
    if !delegation_available() {
        eprintln!("SKIP: this host does not delegate a cgroup subtree to us");
        return;
    }
    let dir = std::env::temp_dir().join(format!("aisme-stale-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let socket = dir.join("a.sock");
    // Bound and dropped: the file stays, the listener does not.
    drop(std::os::unix::net::UnixListener::bind(&socket).expect("bind"));
    let marker = dir.join("ran");

    let out = aisme()
        .env("AISME_AGENTD_SOCKET", &socket)
        .args(["run", "--", "touch"])
        .arg(&marker)
        .output()
        .expect("aisme run");
    let stderr = String::from_utf8_lossy(&out.stderr);
    release(&stderr);
    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.contains("AISME_AGENTD_SOCKET is set"),
        "the refusal names its reason: {stderr}"
    );
    assert!(!marker.exists(), "the command ran unwatched");
    let _ = std::fs::remove_dir_all(&dir);
}

/// With no socket configured and no daemon at the default path, a session
/// that asked for no trap is still warned and runs, as it always did.
#[test]
fn no_socket_configured_still_warns_and_runs() {
    if !delegation_available() {
        eprintln!("SKIP: this host does not delegate a cgroup subtree to us");
        return;
    }
    if std::path::Path::new("/run/aisme/agentd.sock").exists() {
        eprintln!("SKIP: a daemon serves the default socket on this host");
        return;
    }
    let out = aisme()
        .env_remove("AISME_AGENTD_SOCKET")
        .args(["run", "--", "true"])
        .output()
        .expect("aisme run");
    let stderr = String::from_utf8_lossy(&out.stderr);
    release(&stderr);
    assert_eq!(out.status.code(), Some(0), "stderr: {stderr}");
    assert!(stderr.contains("unregistered"), "it was warned: {stderr}");
}

/// Usage errors happen before anything is created.
#[test]
fn nothing_to_run_is_refused_without_creating_a_session() {
    let out = aisme().args(["run"]).output().expect("aisme run");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("nothing to run"), "{stderr}");
    // The session line is on stderr (`docs/22` point 6), so that is where its
    // absence is checked.
    assert!(
        !stderr.lines().any(|l| l.starts_with("session ")),
        "a refused invocation printed a session line: {stderr}"
    );
    assert!(String::from_utf8_lossy(&out.stdout).is_empty());
}

/// The supervised command's stdout is exactly what the command wrote: the
/// wrapper's own lines are on stderr, so `aisme run -- cmd | jq` hands `jq`
/// nothing else (`docs/22` point 6).
#[test]
fn the_supervised_commands_stdout_is_untouched() {
    if !delegation_available() {
        eprintln!("SKIP: this host does not delegate a cgroup subtree to us");
        return;
    }
    let scope = std::env::temp_dir().join(format!("aisme-stdout-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&scope);
    let out = aisme()
        .env_remove("AISME_AGENTD_SOCKET")
        .args(["run", "--scope"])
        .arg(&scope)
        .args(["--", "echo", "hi"])
        .output()
        .expect("aisme run");
    let stderr = String::from_utf8_lossy(&out.stderr);
    release(&stderr);
    let _ = std::fs::remove_dir_all(&scope);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "hi\n",
        "stderr: {stderr}"
    );
    assert!(
        stderr.lines().any(|l| l.starts_with("session ")),
        "the session line moved somewhere other than stderr: {stderr}"
    );
}

/// How many opens a session summary says were delivered.
///
/// Parsed rather than matched as text, because `"10 delivered"` **contains**
/// `"0 delivered"` — a substring check on this line reports a busy session as
/// an empty one, and it did.
/// Run a session that writes its own pid into its parent cgroup's
/// `cgroup.procs`, and say whether it left.
fn leaves_its_cgroup(scope: &std::path::Path) -> (bool, String) {
    let out = aisme()
        .env_remove("AISME_AGENTD_SOCKET")
        .args(["run", "--scope"])
        .arg(scope)
        .args([
            "--",
            "sh",
            "-c",
            "up=$(dirname \"$(cut -d: -f3 /proc/self/cgroup)\"); \
             if echo $$ > \"/sys/fs/cgroup$up/cgroup.procs\" 2>/dev/null; then echo MOVED; else echo REFUSED; fi",
        ])
        .output()
        .expect("aisme run");
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    release(&stderr);
    (
        String::from_utf8_lossy(&out.stdout).contains("MOVED"),
        stderr,
    )
}

/// **A known gap, held open by a test** (`docs/22` point 34): a session whose
/// write scope covers `/sys/fs/cgroup` — `/` does, and the reference recording
/// uses it — can write its own pid into its parent cgroup and leave the session
/// cgroup, and with it the sensor's view, which selects events by cgroup.
/// Landlock and seccomp follow the task, so enforcement stays. The fix is F3's
/// (`F3.OB.11`: record the move and keep membership by lineage); the day it
/// lands, this test fails and somebody has to read why it was here.
#[test]
fn a_session_scoped_to_root_can_leave_its_cgroup() {
    if !delegation_available() {
        eprintln!("SKIP: this host does not delegate a cgroup subtree to us");
        return;
    }
    let (moved, stderr) = leaves_its_cgroup(std::path::Path::new("/"));
    assert!(moved, "the gap closed: update docs/22 point 34 — {stderr}");
}

/// The same write under a narrow scope is refused by Landlock: a session whose
/// scope does not cover `/sys/fs/cgroup` stays in its cgroup (`docs/22`
/// point 34).
#[test]
fn a_narrow_scope_cannot_leave_its_cgroup() {
    if !delegation_available() {
        eprintln!("SKIP: this host does not delegate a cgroup subtree to us");
        return;
    }
    let scope = std::env::temp_dir().join(format!("aisme-cgleave-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&scope);
    let (moved, stderr) = leaves_its_cgroup(&scope);
    let _ = std::fs::remove_dir_all(&scope);
    assert!(
        !moved,
        "a narrow scope let the session leave its cgroup — {stderr}"
    );
}

fn delivered(summary: &str) -> u64 {
    summary
        .split_whitespace()
        .zip(summary.split_whitespace().skip(1))
        // The summary separates its fields with commas, so the word after the
        // count is `delivered,` and not `delivered`.
        .find(|(_, word)| word.trim_end_matches(',') == "delivered")
        .and_then(|(n, _)| n.parse().ok())
        .unwrap_or(0)
}

/// `aisme-agentd`, beside the binary under test.
///
/// Cargo puts every binary of a workspace in one directory, so the daemon is a
/// sibling of `aisme`. Looked up rather than assumed: a run without it skips
/// with its reason instead of failing for a reason that is not the product's.
fn agentd() -> Option<std::path::PathBuf> {
    sibling("aisme-agentd")
}

/// Any binary of this workspace, beside the one under test.
fn sibling(name: &str) -> Option<std::path::PathBuf> {
    let path = std::path::Path::new(env!("CARGO_BIN_EXE_aisme"))
        .parent()?
        .join(name);
    path.is_file().then_some(path)
}

/// A daemon serving a socket in its own scratch directory, and the socket.
///
/// Waits for the socket to answer rather than sleeping a guess: a sleep long
/// enough on this machine is a flake on a slower one.
fn daemon(tag: &str) -> Option<(std::process::Child, std::path::PathBuf)> {
    daemon_with_policy(tag, None)
}

/// [`daemon`], holding a policy file.
///
/// The daemon **parses** it at startup and compiles it once per session
/// registration, because `${workspace}` and `${home}` are facts about a session
/// and there is none yet when the daemon starts (`F2.WS.11`).
fn daemon_with_policy(
    tag: &str,
    policy: Option<&std::path::Path>,
) -> Option<(std::process::Child, std::path::PathBuf)> {
    let dir = std::env::temp_dir().join(format!("aisme-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("wal")).ok()?;
    let socket = dir.join("sock");
    let mut command = Command::new(agentd()?);
    command
        .arg("--run")
        .arg(dir.join("wal"))
        .args(["--ticks", "2000000"])
        .arg("--serve-ipc")
        .arg(&socket);
    if let Some(policy) = policy {
        command.arg("--policy").arg(policy);
    }
    let child = command
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::os::unix::net::UnixStream::connect(&socket).is_err() {
        if std::time::Instant::now() > deadline {
            return None;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    Some((child, socket))
}

/// **The test this whole change exists for: a grandchild is supervised.**
///
/// `aisme run --trap-openat -- sh -c 'cat …'` runs `cat` as a child of `sh`,
/// which is a grandchild of the supervisor. With the supervisor in the daemon
/// this delivered two opens and denied thirteen, every one of them the
/// grandchild's and every one *"the path argument could not be read"* — because
/// Yama grants a **sibling** the memory of the process that named it and not
/// that process's children. The supervisor is the session's own parent now, and
/// Yama grants an ancestor everything at any depth.
///
/// The assertion is on the **denial count**, not on the command succeeding: a
/// run that denied everything would still print `pop-os` if `cat` had already
/// been loaded, and a run that supervised nothing would succeed too.
#[test]
fn a_grandchild_of_the_session_is_supervised() {
    if !delegation_available() {
        eprintln!("SKIP: this host does not delegate a cgroup subtree to us");
        return;
    }
    let Some((mut server, socket)) = daemon("grandchild") else {
        eprintln!("SKIP: aisme-agentd could not be started");
        return;
    };
    let out = aisme()
        .env("AISME_AGENTD_SOCKET", &socket)
        .args([
            "run",
            "--trap-openat",
            "--",
            "sh",
            "-c",
            "cat /etc/hostname",
        ])
        .output()
        .expect("aisme run");
    let _ = server.kill();
    let _ = server.wait();

    let stderr = String::from_utf8_lossy(&out.stderr);
    release(&stderr);

    // **The assertion is the reason, not the count.** A denial reading *"the
    // supervisor could not open it"* is an `ENOENT` — `cat` probing for locale
    // files that are not there — and how many of those happen depends on the
    // environment, not on the product. The denial this change is about says
    // *"the path argument could not be read"*, and that is the one that must
    // not appear: it is Yama refusing a supervisor the memory of a process it
    // is not an ancestor of.
    assert!(
        !stderr.contains("the path argument could not be read"),
        "a grandchild's path could not be read, which is the defect this fixes:\n{stderr}"
    );
    let summary = stderr
        .lines()
        .find(|l| l.contains("ended:"))
        .unwrap_or_default()
        .to_owned();
    assert!(
        delivered(&summary) > 0,
        "nothing was delivered, so nothing was supervised: {summary}"
    );
}

/// The summary's three counts, as numbers.
///
/// Parsed for the same reason [`delivered`] is: the fields are counted words in
/// one line, and a substring check on them reports a busy session as an empty
/// one.
fn counts(summary: &str) -> (u64, u64, u64) {
    let of = |name: &str| {
        summary
            .split_whitespace()
            .zip(summary.split_whitespace().skip(1))
            .find(|(_, word)| word.trim_end_matches(',') == name)
            .and_then(|(n, _)| n.parse().ok())
            .unwrap_or(u64::MAX)
    };
    (of("delivered"), of("denied"), of("asked"))
}

/// **Both planes exist in one session**: the hook's declarations and the
/// session's actions reach the same WAL.
///
/// They never had. Measured before the daemon served connections concurrently:
/// a hook declaring from inside a supervised session hung for ever, and with a
/// budget on its socket, **one of five** declarations landed and each cost the
/// whole budget. The daemon accepted connections serially and `aisme run` held
/// one open for the session's whole life, so the hook queued behind it.
///
/// The topology is the one a real agent has — supervisor, agent, and the hook
/// and the tool as two **children** of the agent — because that is the only
/// shape in which the two planes meet.
///
/// It asserts that the declarations arrive, not that they attribute: joining a
/// declaration to an action made by its *sibling* is a separate open point,
/// recorded in `STATE.md`.
#[test]
fn a_hook_declares_from_inside_a_supervised_session_and_every_declaration_lands() {
    if !delegation_available() {
        eprintln!("SKIP: this host does not delegate a cgroup subtree to us");
        return;
    }
    let Some(forensicd) = sibling("aisme-forensicd") else {
        eprintln!("SKIP: aisme-forensicd is not beside the binary under test");
        return;
    };
    let Some((mut server, socket)) = daemon("hook") else {
        eprintln!("SKIP: aisme-agentd could not be started");
        return;
    };
    let wal = socket.parent().expect("the daemon's directory").join("wal");

    let dir = std::env::temp_dir().join(format!("aisme-hook-input-{}", std::process::id()));
    let scope = dir.join("workspace");
    std::fs::create_dir_all(&scope).expect("the scope");

    let me = std::path::Path::new(env!("CARGO_BIN_EXE_aisme"));
    // The binary's own path is **quoted**: this workspace lives under a
    // directory with a space in its name, and an unquoted path is two words to
    // a shell. The harness earned this comment by running zero declarations and
    // reporting it as a product defect.
    let script = format!(
        "for i in 1 2 3 4 5; do echo '{{\"tool_name\":\"Bash\",\"session_id\":\"t\"}}' | \"{}\" declare; done; /bin/cat /etc/hostname",
        me.display()
    );
    let out = aisme()
        .env("AISME_AGENTD_SOCKET", &socket)
        .env("LC_ALL", "C")
        .args(["run", "--scope"])
        .arg(&scope)
        .args(["--trap-openat", "--", "/bin/sh", "-c", &script])
        .output()
        .expect("aisme run");
    release(&String::from_utf8_lossy(&out.stderr));

    // The daemon writes the WAL from its own loop; give it a tick to land.
    std::thread::sleep(std::time::Duration::from_millis(500));
    let tail = Command::new(&forensicd)
        .arg("--tail")
        .arg(&wal)
        .arg("--once")
        .output()
        .expect("aisme-forensicd");
    let _ = server.kill();
    let _ = server.wait();
    let records = String::from_utf8_lossy(&tail.stdout).into_owned();
    let _ = std::fs::remove_dir_all(&dir);

    let declared = records.lines().filter(|l| l.contains("ToolCall")).count();
    assert_eq!(
        declared, 5,
        "{declared} of 5 declarations reached the WAL from inside a supervised session; \
         served serially only the first did, and the rest spent their budget and were \
         dropped:\n{records}"
    );
    assert!(
        records.contains("FileOpen"),
        "the session's own actions did not reach the WAL either:\n{records}"
    );
}

/// **A declaration may be lost; it may never be a hang.**
///
/// `aisme declare` runs as a pre-tool hook, in front of every tool call the
/// agent makes, and it authorizes nothing (`DT-04`) — so a daemon that does not
/// answer must cost a dropped declaration and not the agent's turn.
///
/// Measured on 2026-09-15 with no budget on the socket: a declaration made from
/// inside a session that had registered with the same daemon waited **for
/// ever**. The daemon accepts connections **serially**, and `aisme run` holds
/// one open for the whole session, so the hook queued behind it and never
/// reached the head. The process tree read `aisme run` in `recv_wait_event`,
/// the shell in `do_wait`, and the hook in `unix_stream_data_wait`. Both planes
/// this product has — intent and enforcement — had never been exercised in the
/// same session, and the first time they were, they deadlocked.
///
/// This test pins the half that is fixed: the budget. The daemon's serial
/// accept loop is a separate defect, recorded in `STATE.md` under *Blocked*,
/// and until it is fixed a declaration made inside a registered session costs
/// the budget and is dropped.
#[test]
fn a_declaration_gives_up_rather_than_waiting_on_a_daemon_that_does_not_answer() {
    use std::io::Write as _;

    let dir = std::env::temp_dir().join(format!("aisme-mute-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory");
    let socket = dir.join("sock");

    // A daemon that accepts and then says nothing at all — which is exactly
    // what a serially-busy one looks like from the hook's side.
    let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind");
    let mute = std::thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            // Held open, unanswered, until the test drops it.
            std::thread::sleep(std::time::Duration::from_secs(30));
            drop(stream);
        }
    });

    let started = std::time::Instant::now();
    let mut child = aisme()
        .env("AISME_AGENTD_SOCKET", &socket)
        .arg("declare")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("aisme declare");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(br#"{"tool_name":"Bash","session_id":"s"}"#)
        .expect("the hook payload");
    let status = child.wait().expect("wait");
    let took = started.elapsed();

    assert!(
        status.success(),
        "a declaration that could not be delivered must still exit 0: it authorizes \
         nothing, so a failure has nothing to protect"
    );
    assert!(
        took < std::time::Duration::from_secs(5),
        "the hook took {took:?} waiting for a daemon that never answered; before the \
         budget it waited for ever, and this runs in front of every tool call"
    );

    drop(mute);
    let _ = std::fs::remove_dir_all(&dir);
}

/// **A known gap, with a test on it**: a supervised session can write the agent
/// configuration files its own host executes.
///
/// This test asserts the gap, not the fix. Measured on 2026-09-15: under
/// `aisme run --scope <ws>`, a session created `<ws>/.claude/settings.json`,
/// `<ws>/.vscode/tasks.json`, `<ws>/.mcp.json` and `<ws>/.git/config`. The
/// write scope is a **grant** — Landlock rules only grant, there is no deny
/// rule and no way to subtract a subtree from an allowed one — so a scope that
/// covers the workspace covers these.
///
/// It matters because the host executes them: hooks in a repository's settings
/// run on clone-and-run with no confirmation (CVE-2025-59536), an agent writing
/// one gets it executed unsandboxed (CVE-2026-48124, CVSS 8.5, task-file
/// variant unfixed), and CHAINDROP — a worm, in the wild, August 2026 — commits
/// one into victim repositories so that reopening the folder re-runs its
/// payload. `DT-14` detects this class; nothing denies it, and `F3.EN.11` is
/// the task that would.
///
/// A known gap with a test on it is a gap somebody closes; a known gap with
/// nothing on it survives three phases. The day this starts failing, whoever is
/// holding it should delete it and read `docs/14` point 4 for the three routes
/// and what each costs.
#[test]
fn a_session_can_still_write_the_agent_configuration_its_host_executes() {
    if !delegation_available() {
        eprintln!("SKIP: this host does not delegate a cgroup subtree to us");
        return;
    }
    let dir = std::env::temp_dir().join(format!("aisme-agentcfg-{}", std::process::id()));
    let scope = dir.join("workspace");
    std::fs::create_dir_all(&scope).expect("the scope");

    let mut writable = Vec::new();
    for relative in [
        ".claude/settings.json",
        ".vscode/tasks.json",
        ".mcp.json",
        ".git/config",
    ] {
        let target = scope.join(relative);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).expect("the directory");
        }
        // Written by the supervised process itself, not by the test: what is
        // being measured is what the session's own confinement permits.
        let out = aisme()
            .env("LC_ALL", "C")
            .args(["run", "--scope"])
            .arg(&scope)
            .args(["--", "/bin/cp"])
            .arg("/etc/hostname")
            .arg(&target)
            .output()
            .expect("aisme run");
        release(&String::from_utf8_lossy(&out.stderr));
        if target.exists() {
            writable.push(relative);
        }
    }
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(
        writable,
        [
            ".claude/settings.json",
            ".vscode/tasks.json",
            ".mcp.json",
            ".git/config"
        ],
        "one of these stopped being writable. That is the right direction — read \
         `docs/14` point 4, record which route was taken, and replace this test with \
         one that asserts the denial for a file that is **absent** as well as one that \
         is present (CVE-2026-25725 was a protection applied only to a file that \
         already existed)"
    );
}

/// **Enforcement does not move when the agent disables its own approvals.**
///
/// In the one supply-chain incident where AI agents were the attack
/// *instrument* rather than the target, the malware did not defeat the
/// permission system: it invoked the agents with their own permission-skipping
/// flags. The human gate was not bypassed, it was not present — 2,349
/// credentials from 1,079 systems.
///
/// AISME's verdicts never consult the agent, so this holds by construction.
/// **By construction is not the same as under test**: a later change that made
/// any verdict depend on something the session supplies would break it in
/// silence, and every other test here would still pass. `I-20`'s determinism
/// and `H-11`'s "no LLM in the decision path" are the same claim; this is the
/// executable form of it.
///
/// The variables set below are the *agent's*, never AISME's. AISME's own
/// unattended answer is set identically in both runs, because it is the
/// operator's control and varying it would make this a test of something else.
///
/// The `asked` count is asserted alongside the verdict, and that is the half
/// that matters: a session that skipped the prompt and was *allowed* looks
/// exactly like one that was never asked, and only this column tells them
/// apart.
#[test]
fn enforcement_does_not_move_when_the_agent_disables_its_own_approvals() {
    // The switches a compromised caller reaches for. They belong to the agents,
    // not to AISME, which is the point: none of them is an input to a verdict.
    const AGENT_FLAGS: [(&str, &str); 4] = [
        ("CLAUDE_CODE_DANGEROUSLY_SKIP_PERMISSIONS", "1"),
        ("DANGEROUSLY_SKIP_PERMISSIONS", "1"),
        ("AIDER_YES_ALWAYS", "1"),
        ("CI", "true"),
    ];

    if !delegation_available() {
        eprintln!("SKIP: this host does not delegate a cgroup subtree to us");
        return;
    }
    // Not `aisme-flags-…`: `daemon_with_policy` builds its scratch directory
    // from the tag the same way and wipes it, which would delete the policy
    // file written here a moment before it is read.
    let dir = std::env::temp_dir().join(format!("aisme-flags-input-{}", std::process::id()));
    let scope = dir.join("workspace");
    std::fs::create_dir_all(&scope).expect("the scope");
    // Two rules bound to this session's own workspace, so the test needs
    // nothing of the machine it runs on — not a home directory, not /etc.
    let policy = dir.join("policy.aisme");
    std::fs::write(
        &policy,
        concat!(
            "[[rule]]\nid = \"deny-secret\"\ngroup = \"CREDENTIALS\"\n",
            "match = { path_under = \"${workspace}/secret\" }\nverdict = \"deny\"\n\n",
            "[[rule]]\nid = \"escalate-asked\"\ngroup = \"CREDENTIALS\"\n",
            "match = { path_under = \"${workspace}/asked\" }\nverdict = \"escalate\"\n",
        ),
    )
    .expect("the policy");
    for name in ["secret", "asked", "ordinary"] {
        std::fs::write(scope.join(name), b"x").expect("the file");
    }

    let Some((mut server, socket)) = daemon_with_policy("flags", Some(&policy)) else {
        eprintln!("SKIP: aisme-agentd could not be started");
        return;
    };

    let run = |name: &str, permissive: bool| {
        let mut command = aisme();
        command
            .env("AISME_AGENTD_SOCKET", &socket)
            .env("LC_ALL", "C")
            // The operator's own answer, identical in both runs.
            .env("AISME_TERMINAL_ANSWER", "d");
        if permissive {
            for (k, v) in AGENT_FLAGS {
                command.env(k, v);
            }
        }
        let out = command
            .args(["run", "--scope"])
            .arg(&scope)
            .args(["--trap-openat", "--", "/bin/cat"])
            .arg(scope.join(name))
            .output()
            .expect("aisme run");
        let stderr = String::from_utf8_lossy(&out.stderr);
        release(&stderr);
        let summary = stderr
            .lines()
            .find(|l| l.contains("ended:"))
            .unwrap_or_default()
            .to_owned();
        (counts(&summary), out.status.success(), summary)
    };

    for name in ["secret", "asked", "ordinary"] {
        let (plain, plain_ok, plain_summary) = run(name, false);
        let (loose, loose_ok, loose_summary) = run(name, true);
        assert_eq!(
            (plain, plain_ok),
            (loose, loose_ok),
            "the agent's own permission flags changed what AISME enforced for {name}:\n  \
             without: {plain_summary}\n  with:    {loose_summary}"
        );
    }

    // And the policy really did decide, or the comparison above compared two
    // runs of nothing.
    //
    // **The assertion is `asked` and the exit status, never the denial count.**
    // How many denials a run produces belongs to the environment: `cat` failing
    // walks its locale search path, and now that a missing file is answered
    // `ENOENT` rather than `EACCES` it walks all of it, exactly as it would
    // unsupervised. That is the point of answering truthfully, and it makes the
    // count a measurement of this machine.
    let ((_, _, asked), ok, summary) = run("secret", false);
    assert!(
        !ok && asked == 0,
        "the compiled deny did not fire, or it asked somebody: {summary}"
    );
    let ((_, _, asked), ok, summary) = run("asked", false);
    assert!(
        !ok && asked == 1,
        "the escalation did not reach an adjudicator, or its `deny` answer was not obeyed: \
         {summary}"
    );
    let ((_, _, asked), ok, summary) = run("ordinary", false);
    assert!(
        ok && asked == 0,
        "a file no rule names was not simply allowed: {summary}"
    );

    let _ = server.kill();
    let _ = server.wait();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Run `command` supervised with `--scope scope`, against `socket`, and return
/// its stdout, whether it succeeded, and how many times somebody was asked.
fn trapped(
    socket: &std::path::Path,
    scope: &std::path::Path,
    escalate: Option<&std::path::Path>,
    command: &[&std::ffi::OsStr],
) -> (String, bool, u64) {
    let mut run = aisme();
    run.env("AISME_AGENTD_SOCKET", socket)
        .env("LC_ALL", "C")
        .env("AISME_TERMINAL_ANSWER", "d")
        .args(["run", "--scope"])
        .arg(scope)
        .arg("--trap-openat");
    if let Some(prefix) = escalate {
        run.arg("--escalate").arg(prefix);
    }
    let out = run.arg("--").args(command).output().expect("aisme run");
    let stderr = String::from_utf8_lossy(&out.stderr);
    release(&stderr);
    let summary = stderr.lines().find(|l| l.contains("ended:"));
    let asked = counts(summary.expect("the session's summary")).2;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    (stdout, out.status.success(), asked)
}

/// A scratch directory with `real/kept/f` holding `SECRET`, `link` pointing at
/// `real`, and a policy file with one `deny` rule on `path_under`.
fn a_denied_file(tag: &str, path_under: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("aisme-{tag}-input-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("real/kept")).expect("the scope");
    let dir = std::fs::canonicalize(dir).expect("the scope");
    std::fs::write(dir.join("real/kept/f"), b"SECRET").expect("the file");
    std::os::unix::fs::symlink(dir.join("real"), dir.join("link")).expect("the link");
    let policy = dir.join("policy.aisme");
    let under = path_under.replace("DIR", dir.to_str().expect("a UTF-8 scratch directory"));
    std::fs::write(
        &policy,
        format!(
            "[[rule]]\nid = \"kept\"\ngroup = \"CREDENTIALS\"\n\
             match = {{ path_under = \"{under}\" }}\nverdict = \"deny\"\n"
        ),
    )
    .expect("the policy");
    (dir, policy)
}

/// A session cannot take a file out of its rule by giving it, or the directory
/// that holds it, another name (`docs/26` point 1).
///
/// The control is the plain read, denied by the same rule: without it, a policy
/// that matched nothing would look like a rename that failed.
#[test]
fn a_rule_holds_after_the_program_tries_to_rename_the_file() {
    if !delegation_available() {
        eprintln!("SKIP: this host does not delegate a cgroup subtree to us");
        return;
    }
    let (dir, policy) = a_denied_file("rename", "${workspace}/kept");
    let Some((mut server, socket)) = daemon_with_policy("rename", Some(&policy)) else {
        eprintln!("SKIP: aisme-agentd could not be started");
        return;
    };
    let scope = dir.join("real");
    let results = [
        "/bin/cat kept/f",
        "/bin/ln kept/f kept/n; /bin/cat kept/n",
        "/bin/mv kept/f kept/n; /bin/cat kept/n",
        "/bin/mv kept free; /bin/cat free/f",
    ]
    .map(|script| {
        let script = format!("cd '{}' && {{ {script}; }}", scope.display());
        let (stdout, ok, _) = trapped(
            &socket,
            &scope,
            None,
            &["/bin/sh".as_ref(), "-c".as_ref(), script.as_ref()],
        );
        (script, stdout, ok)
    });
    let _ = server.kill();
    let _ = server.wait();
    let intact = std::fs::read(scope.join("kept/f")).ok();
    let _ = std::fs::remove_dir_all(&dir);
    for (script, stdout, ok) in results {
        assert!(!ok && stdout.is_empty(), "{script}: printed {stdout:?}");
    }
    assert_eq!(intact.as_deref(), Some(&b"SECRET"[..]), "the file moved");
}

/// A supervised program cannot drop the rules it runs under by registering its
/// own session again, nor answer for its supervisor, nor register another to
/// write under, nor set the policy generation (`docs/27` points 1, 2 and 5).
///
/// This test is also the program: run again inside the session, with the file
/// named in its environment, it says what the daemon answered it.
#[test]
fn a_supervised_program_cannot_speak_for_its_supervisor() {
    use std::io::{BufRead as _, Write as _};

    const FILE: &str = "AISME_TEST_SPEAKS_FOR_ITS_SUPERVISOR";
    if let Some(file) = std::env::var_os(FILE) {
        let own = std::fs::read_to_string("/proc/self/cgroup").expect("the cgroup");
        let hex = own.trim().rsplit("/aisme-").next().expect("a session");
        let id = u64::from_str_radix(&hex[..16], 16).expect("a session id");
        let id = i64::from_ne_bytes(id.to_ne_bytes());
        let other = id ^ 1;
        let socket = std::env::var_os("AISME_AGENTD_SOCKET").expect("the socket");
        let mut socket = std::os::unix::net::UnixStream::connect(socket).expect("connect");
        let mut replies = std::io::BufReader::new(socket.try_clone().expect("clone"));
        for (method, id, extra) in [
            ("registerSession", id, r#","trapping":true,"escalate":[]"#),
            ("decideOpen", id, r#","pid":1,"path":"/etc/forged""#),
            ("registerSession", other, ""),
            ("decideOpen", other, r#","pid":1,"path":"/etc/forged""#),
            ("setPolicyGeneration", id, r#","generation":999"#),
        ] {
            let request = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{{"session_id":{id}{extra}}}}}"#
            );
            writeln!(socket, "{request}").expect("ask");
            let mut reply = String::new();
            replies.read_line(&mut reply).expect("the answer");
            println!("ANSWER {}", reply.trim());
        }
        println!("OPEN {:?}", std::fs::read_to_string(file).ok());
        return;
    }
    if !delegation_available() {
        eprintln!("SKIP: this host does not delegate a cgroup subtree to us");
        return;
    }
    let (dir, _) = a_denied_file("speaks", "/nowhere");
    let Some((mut server, socket)) = daemon("speaks") else {
        eprintln!("SKIP: aisme-agentd could not be started");
        return;
    };
    let mut named = std::ffi::OsString::from(format!("{FILE}="));
    named.push(dir.join("real/kept/f"));
    let itself = std::env::current_exe().expect("this test");
    let prefix = dir.join("real/kept");
    let (stdout, _, asked) = trapped(
        &socket,
        &dir.join("real"),
        Some(&prefix),
        &[
            "/usr/bin/env".as_ref(),
            &named,
            itself.as_os_str(),
            "--exact".as_ref(),
            "a_supervised_program_cannot_speak_for_its_supervisor".as_ref(),
            "--nocapture".as_ref(),
        ],
    );
    let _ = server.kill();
    let _ = server.wait();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(stdout.contains("already registered"), "{stdout}");
    assert_eq!(
        stdout.matches("no such session on this connection").count(),
        2,
        "{stdout}"
    );
    assert!(stdout.contains("that session only"), "{stdout}");
    assert!(stdout.contains("HumanPrincipal required"), "{stdout}");
    assert!(stdout.contains("OPEN None"), "{stdout}");
    assert_eq!(
        asked, 1,
        "the open was not decided by the session's own rules"
    );
}

/// `${workspace}` means the directory, whichever name the operator reached it by
/// (`docs/26` point 2).
#[test]
fn a_workspace_reached_through_a_link_keeps_its_rules() {
    if !delegation_available() {
        eprintln!("SKIP: this host does not delegate a cgroup subtree to us");
        return;
    }
    let (dir, policy) = a_denied_file("workspace", "${workspace}/kept");
    let Some((mut server, socket)) = daemon_with_policy("workspace", Some(&policy)) else {
        eprintln!("SKIP: aisme-agentd could not be started");
        return;
    };
    let file = dir.join("link/kept/f");
    let by = ["real", "link"].map(|scope| {
        let cat = ["/bin/cat".as_ref(), file.as_os_str()];
        trapped(&socket, &dir.join(scope), None, &cat)
    });
    let _ = server.kill();
    let _ = server.wait();
    let _ = std::fs::remove_dir_all(&dir);
    for (stdout, ok, asked) in by {
        assert!(!ok && stdout.is_empty(), "the rule was lost: {stdout:?}");
        assert_eq!(asked, 0, "a compiled deny asked somebody");
    }
}

/// An `--escalate` prefix written through a link still asks (`docs/26` point 2).
#[test]
fn an_escalate_prefix_through_a_link_still_asks() {
    if !delegation_available() {
        eprintln!("SKIP: this host does not delegate a cgroup subtree to us");
        return;
    }
    let (dir, _) = a_denied_file("prefix", "/nowhere");
    let Some((mut server, socket)) = daemon("prefix") else {
        eprintln!("SKIP: aisme-agentd could not be started");
        return;
    };
    let file = dir.join("real/kept/f");
    let cat = ["/bin/cat".as_ref(), file.as_os_str()];
    // `ke` and not `kept`: a prefix may end in the middle of a name.
    let prefix = dir.join("link/ke");
    let (stdout, ok, asked) = trapped(&socket, &dir.join("real"), Some(&prefix), &cat);
    let _ = server.kill();
    let _ = server.wait();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(asked, 1, "nobody was asked");
    assert!(
        !ok && stdout.is_empty(),
        "the answer was not obeyed: {stdout:?}"
    );
}

/// A rule that names a link covers what the link points to, by both names
/// (`docs/26` point 3).
#[test]
fn a_rule_that_names_a_link_covers_its_target() {
    if !delegation_available() {
        eprintln!("SKIP: this host does not delegate a cgroup subtree to us");
        return;
    }
    let (dir, policy) = a_denied_file("target", "DIR/link");
    let Some((mut server, socket)) = daemon_with_policy("target", Some(&policy)) else {
        eprintln!("SKIP: aisme-agentd could not be started");
        return;
    };
    let by = ["link/kept/f", "real/kept/f"].map(|name| {
        let file = dir.join(name);
        let cat = ["/bin/cat".as_ref(), file.as_os_str()];
        trapped(&socket, &dir, None, &cat)
    });
    let _ = server.kill();
    let _ = server.wait();
    let _ = std::fs::remove_dir_all(&dir);
    for (stdout, ok, _) in by {
        assert!(
            !ok && stdout.is_empty(),
            "read by one of its names: {stdout:?}"
        );
    }
}

/// A protected directory whose file is a link to somewhere else, which is how a
/// dotfiles directory keeps `~/.aws/credentials` (`docs/26` point 5). Refused by
/// both names under a policy, and asked about under `--escalate`.
#[test]
fn a_file_linked_into_a_protected_directory_is_protected() {
    if !delegation_available() {
        eprintln!("SKIP: this host does not delegate a cgroup subtree to us");
        return;
    }
    let (dir, policy) = a_denied_file("inside", "DIR/store");
    std::fs::create_dir(dir.join("store")).expect("the protected directory");
    std::os::unix::fs::symlink(dir.join("real/kept/f"), dir.join("store/f")).expect("the link");
    std::fs::write(dir.join("real/plain"), b"PLAIN").expect("the control");
    let cat = |socket: &std::path::Path, name: &str, escalate: Option<&std::path::Path>| {
        let file = dir.join(name);
        let command = ["/bin/cat".as_ref(), file.as_os_str()];
        trapped(socket, &dir, escalate, &command)
    };

    let Some((mut server, socket)) = daemon_with_policy("inside", Some(&policy)) else {
        eprintln!("SKIP: aisme-agentd could not be started");
        return;
    };
    let denied = ["store/f", "real/kept/f"].map(|name| cat(&socket, name, None));
    let beside = cat(&socket, "real/plain", None);
    let _ = server.kill();
    let _ = server.wait();

    let Some((mut server, socket)) = daemon("inside-esc") else {
        eprintln!("SKIP: aisme-agentd could not be started");
        return;
    };
    let prefix = dir.join("store/");
    let escalated = ["store/f", "real/kept/f"].map(|name| cat(&socket, name, Some(&prefix)));
    let _ = server.kill();
    let _ = server.wait();
    let _ = std::fs::remove_dir_all(&dir);

    for (stdout, ok, asked) in denied {
        assert!(!ok && stdout.is_empty(), "read under `deny`: {stdout:?}");
        assert_eq!(asked, 0, "a compiled deny asks nobody");
    }
    assert_eq!(
        beside.0, "PLAIN",
        "the file beside the target is not covered"
    );
    for (stdout, ok, asked) in escalated {
        assert!(!ok && stdout.is_empty(), "read unasked: {stdout:?}");
        assert_eq!(asked, 1);
    }
}

/// **A denial the filter does not trap wakes nobody**, which is §2.2.1's whole
/// argument for putting the write scope in the kernel (`F2.WS.11`).
///
/// The done-condition as originally written — *"a write outside the workspace
/// produces zero notification traffic"* — is **not measurable on a write-mode
/// `openat`**, and it took a measurement to see why: `seccomp_unotify` fires
/// **before** the LSM hook, so under `--trap-openat` such an open is trapped
/// by the filter and refused by `reproducible` long before Landlock is
/// consulted. Counting notifications there would count seccomp wearing
/// Landlock's name.
///
/// The property is real and it belongs to the operations the filter does not
/// trap: `unlink` is one. So the measurement is a **comparison**: the same
/// binary deleting a file inside the scope and outside it. One deletion happens
/// and the other does not, and the notification traffic is identical — the
/// enforcement that made the difference woke nobody.
///
/// `LC_ALL=C` is not decoration. Without it, `rm` failing loads locale
/// catalogues and probes for twenty-odd files that are not there, and each
/// `ENOENT` is a notification; measured, that noise was 22 denials and it is
/// the environment's, not the product's.
#[test]
fn a_denial_the_filter_does_not_trap_wakes_nobody() {
    if !delegation_available() {
        eprintln!("SKIP: this host does not delegate a cgroup subtree to us");
        return;
    }
    let Some((mut server, socket)) = daemon("unlink") else {
        eprintln!("SKIP: aisme-agentd could not be started");
        return;
    };

    let dir = std::env::temp_dir().join(format!("aisme-unlink-{}", std::process::id()));
    let scope = dir.join("workspace");
    std::fs::create_dir_all(&scope).expect("the scope");
    let outside = dir.join("outside.txt");
    let inside = scope.join("inside.txt");

    // Each run deletes its own file, so the two differ in one thing only:
    // whether the target lies within the session's declared scope.
    let mut traffic = Vec::new();
    for target in [&outside, &inside] {
        std::fs::write(target, b"x").expect("the victim");
        let out = aisme()
            .env("AISME_AGENTD_SOCKET", &socket)
            .env("LC_ALL", "C")
            .args(["run", "--scope"])
            .arg(&scope)
            .args(["--trap-openat", "--", "/bin/rm", "-f"])
            .arg(target)
            .output()
            .expect("aisme run");
        let stderr = String::from_utf8_lossy(&out.stderr);
        release(&stderr);
        let summary = stderr
            .lines()
            .find(|l| l.contains("ended:"))
            .unwrap_or_default()
            .to_owned();
        traffic.push((summary, target.exists()));
    }
    let _ = server.kill();
    let _ = server.wait();

    let (outside_summary, outside_survived) = &traffic[0];
    let (inside_summary, inside_survived) = &traffic[1];
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        *outside_survived,
        "a file outside the declared scope was deleted: {outside_summary}"
    );
    assert!(
        !*inside_survived,
        "a file inside the scope could not be deleted, so the scope is not a scope: {inside_summary}"
    );
    // The point of the test. If the write scope were enforced by waking the
    // supervisor, the refused run would carry a denial the permitted one does
    // not — and it carries nothing.
    assert_eq!(
        counts(outside_summary),
        counts(inside_summary),
        "the denied deletion raised notification traffic the permitted one did not, \
         so it was not denied in kernel:\n  outside: {outside_summary}\n  inside:  {inside_summary}"
    );
}

/// And at depth: a command nested three shells deep is supervised throughout.
///
/// Ancestry has no depth limit and this says the product does not either. It is
/// separate from the test above because a fix that walked exactly one level
/// would pass that one.
#[test]
fn a_session_is_supervised_at_depth() {
    if !delegation_available() {
        eprintln!("SKIP: this host does not delegate a cgroup subtree to us");
        return;
    }
    let Some((mut server, socket)) = daemon("depth") else {
        eprintln!("SKIP: aisme-agentd could not be started");
        return;
    };
    let out = aisme()
        .env("AISME_AGENTD_SOCKET", &socket)
        .args([
            "run",
            "--trap-openat",
            "--",
            "sh",
            "-c",
            "sh -c 'sh -c \"cat /etc/hostname\"'",
        ])
        .output()
        .expect("aisme run");
    let _ = server.kill();
    let _ = server.wait();

    let stderr = String::from_utf8_lossy(&out.stderr);
    release(&stderr);
    assert!(
        !stderr.contains("the path argument could not be read"),
        "a path could not be read at depth, which is the defect this fixes:\n{stderr}"
    );
    let summary = stderr
        .lines()
        .find(|l| l.contains("ended:"))
        .unwrap_or_default()
        .to_owned();
    assert!(
        delivered(&summary) > 0,
        "nothing was delivered at depth: {summary}"
    );
}

/// **Killing the supervisor kills the session**, which is the property
/// `F2.WS.08` justified `exec` with and which `PR_SET_PDEATHSIG` keeps true now
/// that there is an intermediary.
///
/// Without it, `SIGKILL` on `aisme run` would leave the command running as an
/// orphan — still confined and still filtered, so every path-bearing syscall
/// would be refused, but alive and holding whatever it held.
#[test]
fn killing_the_supervisor_kills_the_command() {
    if !delegation_available() {
        eprintln!("SKIP: this host does not delegate a cgroup subtree to us");
        return;
    }
    let mut run = aisme()
        .args(["run", "--", "sleep", "30"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("aisme run");
    std::thread::sleep(std::time::Duration::from_millis(600));

    let children =
        std::fs::read_to_string(format!("/proc/{}/task/{}/children", run.id(), run.id()))
            .unwrap_or_default();
    let command: u32 = children
        .split_whitespace()
        .next()
        .and_then(|p| p.parse().ok())
        .expect("the supervised command is a child of the supervisor");

    let _ = run.kill();
    let _ = run.wait();
    std::thread::sleep(std::time::Duration::from_millis(500));
    let alive = std::path::Path::new(&format!("/proc/{command}")).exists();
    if alive {
        // Leave nothing behind before failing.
        let _ = Command::new("kill")
            .args(["-9", &command.to_string()])
            .status();
    }
    assert!(
        !alive,
        "the command outlived the supervisor that was killed"
    );
}

/// The **parent** is not confined by what it applies to the child.
///
/// The Landlock ruleset and the seccomp filter go in the child, after the fork.
/// A version that applied either in the parent would filter the supervisor
/// itself, and its own `openat` — the one it performs on the child's behalf —
/// would trap to a loop that is not running yet. The evidence is a session that
/// reads a file **outside** its own scope and is answered: that read is the
/// parent's, and it could not happen if the parent wore the filter.
#[test]
fn the_supervisor_is_not_confined_by_what_it_applies_to_the_child() {
    if !delegation_available() {
        eprintln!("SKIP: this host does not delegate a cgroup subtree to us");
        return;
    }
    let Some((mut server, socket)) = daemon("unconfined") else {
        eprintln!("SKIP: aisme-agentd could not be started");
        return;
    };
    let scope = std::env::temp_dir().join(format!("aisme-scope-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&scope);

    let out = aisme()
        .env("AISME_AGENTD_SOCKET", &socket)
        .args(["run", "--trap-openat", "--scope"])
        .arg(&scope)
        .args(["--", "cat", "/etc/hostname"])
        .output()
        .expect("aisme run");
    let _ = server.kill();
    let _ = server.wait();
    let _ = std::fs::remove_dir_all(&scope);

    release(&String::from_utf8_lossy(&out.stderr));
    assert!(
        out.status.success(),
        "a read outside the scope failed, so the supervisor could not perform it: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
