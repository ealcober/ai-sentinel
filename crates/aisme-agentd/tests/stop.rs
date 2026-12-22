// SPDX-License-Identifier: Apache-2.0
//! `aisme-agentd --run` as a service: no `--ticks`, alive until a signal, and a
//! clean exit when one comes.
//!
//! The binary is the process under test. A unit test could set the stop flag
//! itself, but what a unit depends on is the **signal**: `systemctl stop` sends
//! `SIGTERM`, a terminal sends `SIGINT`, and only a real process receives
//! either.

use std::io::{BufRead as _, BufReader};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// A daemon this test started. It runs until a signal, so a test that fails
/// before sending one must not leave it running: drop kills and reaps it.
struct Service(Child);

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Start the daemon exactly as `deploy/systemd/aisme-agentd.service` does —
/// a WAL and nothing bounding it — and return once it says it is running.
fn service(tag: &str) -> (Service, BufReader<std::process::ChildStdout>) {
    let dir = std::env::temp_dir().join(format!("aisme-stop-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut child = Service(
        Command::new(env!("CARGO_BIN_EXE_aisme-agentd"))
            .arg("--run")
            .arg(&dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut out = BufReader::new(child.0.stdout.take().unwrap());
    let mut line = String::new();
    loop {
        line.clear();
        assert!(
            out.read_line(&mut line).unwrap() > 0,
            "the daemon exited before running"
        );
        if line.starts_with("run: wal") {
            assert!(line.contains("until SIGTERM or SIGINT"), "{line}");
            return (child, out);
        }
    }
}

/// Send `signal` and wait, bounded, for the exit. The rest of stdout is returned.
fn stop(mut child: Service, mut out: BufReader<std::process::ChildStdout>, signal: i32) -> String {
    let pid = libc::pid_t::try_from(child.0.id()).unwrap();
    // SAFETY: `kill(2)` on a pid this test spawned and has not yet reaped, so
    // the pid cannot have been reused.
    assert_eq!(unsafe { libc::kill(pid, signal) }, 0);
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() <= deadline,
            "the daemon did not stop within 5 s of the signal"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    let mut rest = String::new();
    std::io::Read::read_to_string(&mut out, &mut rest).unwrap();
    assert!(status.success(), "exit {status:?}: {rest}");
    rest
}

/// 1 000 ticks is about 1.1 s, so a daemon still alive at 2 s is not on a
/// hidden bound — and `SIGTERM` then ends it cleanly,
/// with its accounting printed rather than cut off.
#[test]
fn without_ticks_the_daemon_runs_until_sigterm_and_exits_cleanly() {
    let (mut child, out) = service("term");
    std::thread::sleep(Duration::from_secs(2));
    assert!(
        child.0.try_wait().unwrap().is_none(),
        "the daemon exited on its own"
    );
    let rest = stop(child, out, libc::SIGTERM);
    assert!(rest.contains("run: stopped by signal after"), "{rest}");
    assert!(rest.contains("event(s) drained"), "{rest}");
}

/// Ctrl-C in the terminal the daemon was started from is the same clean stop.
#[test]
fn sigint_is_the_same_clean_stop() {
    let (child, out) = service("int");
    let rest = stop(child, out, libc::SIGINT);
    assert!(rest.contains("run: stopped by signal after"), "{rest}");
}

/// `--serve-ipc` without `--run` is refused, and binds nothing (`docs/22`
/// point 24): a control plane with no engine would accept declarations it
/// cannot record.
#[test]
fn serve_ipc_without_run_is_refused() {
    let dir = std::env::temp_dir().join(format!("aisme-serve-alone-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("a.sock");
    let out = Command::new(env!("CARGO_BIN_EXE_aisme-agentd"))
        .arg("--serve-ipc")
        .arg(&socket)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--serve-ipc needs --run"), "{stderr}");
    assert!(!socket.exists(), "nothing was bound");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A clean exit removes the socket this daemon bound, and only that one
/// (`docs/22` point 7).
///
/// A file left behind reads as a ready daemon to anyone polling for it — a
/// real recording ran unregistered because a script did. The second half is
/// the guard that makes removal safe: a different socket now at the same path,
/// as a newer daemon would leave it, survives the exit.
#[test]
fn a_clean_exit_removes_its_own_socket_and_no_other() {
    let dir = std::env::temp_dir().join(format!("aisme-own-socket-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("a.sock");

    // Its own socket: bound, served, removed at the end of a bounded run.
    let status = Command::new(env!("CARGO_BIN_EXE_aisme-agentd"))
        .arg("--run")
        .arg(&dir)
        .arg("--serve-ipc")
        .arg(&socket)
        .args(["--ticks", "200"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
    assert!(!socket.exists(), "the daemon left its own socket behind");

    // Somebody else's: the path is re-bound mid-run, and that socket stays.
    let mut child = Service(
        Command::new(env!("CARGO_BIN_EXE_aisme-agentd"))
            .arg("--run")
            .arg(&dir)
            .arg("--serve-ipc")
            .arg(&socket)
            .args(["--ticks", "3000"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut out = BufReader::new(child.0.stdout.take().unwrap());
    let mut line = String::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !line.starts_with("ipc: serving") {
        line.clear();
        assert!(
            out.read_line(&mut line).unwrap() > 0,
            "the daemon exited before serving"
        );
        assert!(Instant::now() < deadline, "no `ipc: serving` line");
    }
    std::fs::remove_file(&socket).unwrap();
    let newer = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let status = child.0.wait().unwrap();
    assert!(status.success());
    assert!(
        socket.exists(),
        "the daemon removed a socket it did not bind"
    );
    drop(newer);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `ipc: serving` is said after the bind: a client that connects the moment it
/// reads the line is answered (`docs/22` point 14).
///
/// Printed ahead of the bind, the line pointed a client at a socket that did
/// not exist yet — measured, `NotFound` on the first connection — and it is the
/// line every launcher here waits for.
#[test]
fn the_serving_line_comes_after_the_bind() {
    let dir = std::env::temp_dir().join(format!("aisme-serving-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("a.sock");
    let mut child = Service(
        Command::new(env!("CARGO_BIN_EXE_aisme-agentd"))
            .arg("--run")
            .arg(&dir)
            .arg("--serve-ipc")
            .arg(&socket)
            .args(["--ticks", "3000"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut out = BufReader::new(child.0.stdout.take().unwrap());
    let mut line = String::new();
    while !line.starts_with("ipc: serving") {
        line.clear();
        assert!(
            out.read_line(&mut line).unwrap() > 0,
            "the daemon exited before serving"
        );
    }
    let connected = std::os::unix::net::UnixStream::connect(&socket);
    assert!(
        connected.is_ok(),
        "the line said serving and the socket did not answer: {connected:?}"
    );
    drop(connected);
    drop(child);
    let _ = std::fs::remove_dir_all(&dir);
}
