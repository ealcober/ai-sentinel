// SPDX-License-Identifier: Apache-2.0
//! `gate --level` — the composite.
//!
//! Runs one level's members and reports **each member's result**, never a summary
//! (`AGENTS.md` §3). Levels are cumulative: `pr` runs everything `commit` runs.
//! A `PENDING` member does not fail the gate; that is what makes the gate a
//! progress report from the first week (Annex H §H.2).

use crate::annex_h::{phase_name, Command as HCommand, Level, COMMANDS};
use std::process::Command;

pub(crate) fn run(args: &[&str]) -> u8 {
    let level = match parse_level(args) {
        Ok(l) => l,
        Err(msg) => {
            eprintln!("{msg}");
            return 1;
        }
    };

    let members: Vec<&HCommand> = COMMANDS
        .iter()
        .filter(|c| c.level.is_some_and(|l| l <= level))
        .collect();

    println!(
        "gate --level {} — {} members, cumulative\n",
        label(level),
        members.len()
    );

    let exe = std::env::current_exe().ok();
    let (mut pass, mut fail, mut skip, mut pending) = (0, 0, 0, 0);

    for c in &members {
        let code = exe.as_ref().map_or(3, |p| {
            let mut cmd = Command::new(p);
            for word in c.name.split_whitespace() {
                cmd.arg(word);
            }
            cmd.output().map_or(3, |o| {
                u8::try_from(o.status.code().unwrap_or(1)).unwrap_or(1)
            })
        });
        match code {
            0 => {
                pass += 1;
                println!("  PASS            {}", c.name);
            }
            2 => {
                skip += 1;
                println!("  SKIP            {}  (missing prerequisite)", c.name);
            }
            3 => {
                pending += 1;
                println!("  PENDING {:<7} {}  ({})", c.phase, c.name, c.owner);
            }
            _ => {
                fail += 1;
                println!("  FAIL            {}", c.name);
            }
        }
    }

    let (tp, tf, ts) = toolchain_steps(level);
    pass += tp;
    fail += tf;
    skip += ts;

    println!("\n{pass} PASS · {fail} FAIL · {skip} SKIP · {pending} PENDING");
    if pending > 0 {
        let mut phases: Vec<&str> = members
            .iter()
            .map(|c| c.phase)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        phases.retain(|p| *p != "F0");
        if !phases.is_empty() {
            println!(
                "Owed by: {}",
                phases
                    .iter()
                    .map(|p| format!("{p} ({})", phase_name(p)))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }
    if fail > 0 {
        eprintln!(
            "\nGATE FAILS: {fail} member(s) reported FAIL. PENDING and SKIP do not fail a gate."
        );
        return 1;
    }
    println!("\nGATE PASSES at level {}.", label(level));
    0
}

/// The steps §4.12 names that are not `cargo xtask` commands.
///
/// Annex H inventories the `xtask` surface; `cargo fmt`, `cargo clippy` and
/// `cargo deny` are external tools the `commit` cadence also runs, so they have
/// no Annex H row and are listed here instead. `F0.GATE.02` is the two lint
/// steps — the workspace sets `clippy::pedantic`, `unsafe_op_in_unsafe_fn` and
/// `missing_docs`, and `-D warnings` is what turns them into failures.
/// `F0.GATE.03` is `cargo deny`, configured by `deny.toml`.
fn toolchain_steps(level: Level) -> (u32, u32, u32) {
    if level < Level::Commit {
        return (0, 0, 0);
    }
    println!("\ntoolchain steps (not Annex H commands; §4.12)\n");
    let steps: [(&str, &str, Vec<&str>); 3] = [
        (
            "F0.GATE.02",
            "cargo fmt --all --check",
            vec!["fmt", "--all", "--check"],
        ),
        (
            "F0.GATE.02",
            "cargo clippy --workspace --all-targets -- -D warnings",
            vec![
                "clippy",
                "--workspace",
                "--all-targets",
                "--",
                "-D",
                "warnings",
            ],
        ),
        ("F0.GATE.03", "cargo deny check", vec!["deny", "check"]),
    ];
    let (mut pass, mut fail, mut skip) = (0, 0, 0);
    for (owner, label, args) in steps {
        if args[0] == "deny" && !have("cargo-deny") {
            skip += 1;
            println!(
                "  SKIP            {label}  (cargo-deny not installed — cargo install cargo-deny)"
            );
            continue;
        }
        match Command::new("cargo").args(&args).output() {
            Ok(out) if out.status.success() => {
                pass += 1;
                println!("  PASS            {label}");
            }
            Ok(out) => {
                fail += 1;
                println!("  FAIL            {label}  ({owner})");
                for line in String::from_utf8_lossy(&out.stderr).lines().take(6) {
                    println!("      {line}");
                }
            }
            Err(e) => {
                skip += 1;
                println!("  SKIP            {label}  (could not run: {e})");
            }
        }
    }
    // `F0.GATE.09`: no credential leaves this machine (`docs/22` point 9). The
    // repository is public, so the index is scanned at every commit, and every
    // commit on every ref — what a clone already holds — before a merge, with
    // the scanner's own self-test beside it.
    let modes: &[&str] = if level >= Level::Pr {
        &["--history", "--self-test"]
    } else {
        &["--staged"]
    };
    let root = crate::workspace_root();
    for mode in modes {
        let label = format!("tools/secret-scan/secret-scan.sh {mode}");
        match secret_scan(&root, &root, mode) {
            Ok(()) => {
                pass += 1;
                println!("  PASS            {label}");
            }
            Err(found) => {
                fail += 1;
                println!("  FAIL            {label}  (F0.GATE.09)");
                for line in found.lines().take(6) {
                    println!("      {line}");
                }
            }
        }
    }
    (pass, fail, skip)
}

/// Run the secret scanner from `root` in `mode` against the repository at
/// `repo`.
///
/// Exit 0 is `Ok`. Exit 1, a finding, and exit 2, a usage error or no
/// repository, are both `Err` with the scanner's own lines: a scan that could
/// not run has not shown that nothing leaks, so it is never a `SKIP`.
fn secret_scan(root: &std::path::Path, repo: &std::path::Path, mode: &str) -> Result<(), String> {
    let script = root.join("tools/secret-scan/secret-scan.sh");
    let out = Command::new("bash")
        .arg(&script)
        .arg(mode)
        .current_dir(repo)
        .output()
        .map_err(|e| format!("{}: {e}", script.display()))?;
    if out.status.success() {
        return Ok(());
    }
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    Err(text)
}

fn have(tool: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|paths| std::env::split_paths(&paths).any(|dir| dir.join(tool).is_file()))
}

fn parse_level(args: &[&str]) -> Result<Level, String> {
    let mut it = args.iter();
    while let Some(&a) = it.next() {
        if a == "--level" {
            let Some(&value) = it.next() else {
                return Err("error: --level needs a value: commit, pr, nightly or weekly".into());
            };
            return Level::parse(value).ok_or_else(|| {
                format!("error: unknown level `{value}`. Use commit, pr, nightly or weekly.")
            });
        }
        if let Some(value) = a.strip_prefix("--level=") {
            return Level::parse(value).ok_or_else(|| {
                format!("error: unknown level `{value}`. Use commit, pr, nightly or weekly.")
            });
        }
    }
    Err("error: `cargo xtask gate --level <commit|pr|nightly|weekly>`".into())
}

fn label(l: Level) -> &'static str {
    match l {
        Level::Commit => "commit",
        Level::Pr => "pr",
        Level::Nightly => "nightly",
        Level::Weekly => "weekly",
    }
}

#[cfg(test)]
// A panic is the failure report in a test; the gate's own code stays denied.
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::secret_scan;

    fn git(repo: &std::path::Path, args: &[&str]) {
        let ok = std::process::Command::new("git")
            .args(args)
            .current_dir(repo)
            .status()
            .unwrap()
            .success();
        assert!(ok, "git {args:?}");
    }

    /// `F0.GATE.09` fails on a staged credential and passes a clean index
    /// (`docs/22` point 9). The scanner is the real one, run against a
    /// throwaway repository, so this fails if the step stops reading its exit.
    #[test]
    fn the_secret_scan_step_fails_on_a_finding() {
        let root = crate::workspace_root();
        let repo = std::env::temp_dir().join(format!("aisme-gate-scan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&repo);
        std::fs::create_dir_all(&repo).unwrap();
        git(&repo, &["init", "-q", "."]);
        std::fs::write(repo.join("clean.txt"), "nothing here\n").unwrap();
        git(&repo, &["add", "clean.txt"]);
        assert!(
            secret_scan(&root, &repo, "--staged").is_ok(),
            "a clean index failed"
        );

        std::fs::write(repo.join(".env"), "TOKEN=placeholder\n").unwrap();
        git(&repo, &["add", "-f", ".env"]);
        let found = secret_scan(&root, &repo, "--staged").unwrap_err();
        assert!(found.contains("credential-file-name"), "{found}");
        let _ = std::fs::remove_dir_all(&repo);
    }
}
