// SPDX-License-Identifier: Apache-2.0
//! `cargo xtask seal-trace` — the reference-trace fixture, written from a recording
//! (`F0.ASSET.02`, `docs/20` points 7 and 8).
//!
//! One step from a WAL directory to a sealed fixture, so that the provenance a
//! gate reads is written by what ran and not by a person: the trace is recovered
//! by `aisme-agentsim`'s own `record` (the code `--to-trace` runs), the hash by
//! `assets::content_hash` (the function `verify-docs` checks it with), and the
//! manifest's lines are replaced key by key so its comments survive.
//!
//! It **refuses** what would seal and be worthless: a trace with no action, one
//! with no declared tool call (the hook was not firing), one where no action is
//! attributed (the daemon and the session never met, `docs/20` point 9), and a
//! `declared_intent` that is more than a tool name, because the fixture is
//! committed and that column is published (`docs/20` point 8).

use aisme_agentsim::record;
use aisme_agentsim::trace::{self, Action, Trace};
use std::path::Path;

/// Where the fixture lives, relative to the workspace root.
const FIXTURE: &str = "tests/fixtures/reference-trace";

/// What the WAL cannot know, given by the person who ran the session.
pub(crate) struct Meta {
    pub(crate) agent: String,
    pub(crate) model: String,
    pub(crate) commit: String,
    pub(crate) wallclock_seconds: u64,
}

/// The three counts the correlation gate scores against (plan `:1370`).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Counts {
    pub(crate) attributed: u32,
    pub(crate) ambiguous: u32,
    pub(crate) unattributed: u32,
}

/// `cargo xtask seal-trace <wal-dir> --agent <a> --model <m> --wallclock <s> [--commit <sha>] [--out <dir>]`.
pub(crate) fn run(args: &[&str]) -> u8 {
    let (wal, meta, out) = match parse(args) {
        Ok(parsed) => parsed,
        Err(e) => {
            eprintln!("seal-trace: {e}");
            return 2;
        }
    };
    let events = match record::read_wal(Path::new(&wal)) {
        Ok(events) => events,
        Err(e) => {
            eprintln!("seal-trace: {wal}: {e}");
            return 2;
        }
    };
    let recorded = record::from_events(&events);
    let dir = match target_dir(out.as_deref()) {
        Ok(dir) => dir,
        Err(e) => {
            eprintln!("seal-trace: {e}");
            return 2;
        }
    };
    match seal(
        &recorded.trace,
        recorded.unattributed,
        recorded.ambiguous,
        &meta,
        &dir,
    ) {
        Ok((counts, hash)) => {
            println!(
                "PASS seal-trace: {} entries ({} tool calls) · attributed {} · ambiguous {} · \
                 unattributed {} · sha256 {hash}",
                recorded.trace.entries.len(),
                recorded.trace.summary.tool_calls,
                counts.attributed,
                counts.ambiguous,
                counts.unattributed
            );
            if !recorded.skipped.is_empty() {
                println!("  skipped by kind: {:?}", recorded.skipped);
            }
            0
        }
        Err(e) => {
            eprintln!("FAIL seal-trace: {e}");
            1
        }
    }
}

fn parse(args: &[&str]) -> Result<(String, Meta, Option<String>), String> {
    const USAGE: &str = "usage: cargo xtask seal-trace <wal-dir> --agent <name and version> \
                         --model <model> --wallclock <seconds> [--commit <sha>] [--out <dir>]";
    let flag = |name: &str| {
        args.iter()
            .position(|a| *a == name)
            .and_then(|i| args.get(i + 1))
            .map(|v| (*v).to_owned())
    };
    let wal = args
        .first()
        .filter(|a| !a.starts_with("--"))
        .map(|a| (*a).to_owned())
        .ok_or(USAGE)?;
    let agent = flag("--agent").ok_or(USAGE)?;
    let model = flag("--model").ok_or(USAGE)?;
    let wallclock_seconds = flag("--wallclock")
        .and_then(|s| s.parse().ok())
        .filter(|s: &u64| *s > 0)
        .ok_or("--wallclock needs a positive number of seconds")?;
    let commit = match flag("--commit") {
        Some(c) => c,
        None => head()?,
    };
    Ok((
        wal,
        Meta {
            agent,
            model,
            commit,
            wallclock_seconds,
        },
        flag("--out"),
    ))
}

/// Where the trace is sealed: the committed fixture, or `--out`.
///
/// `--out` exists so a guest scenario or a dry run can seal a recording
/// without overwriting the fixture (`docs/22` point 3). `seal` edits the
/// manifest key by key and keeps its comments, so a directory without one
/// gets the fixture's own manifest as its template first.
fn target_dir(out: Option<&str>) -> Result<std::path::PathBuf, String> {
    let fixture = crate::workspace_root().join(FIXTURE);
    let Some(out) = out else {
        return Ok(fixture);
    };
    let dir = std::path::PathBuf::from(out);
    std::fs::create_dir_all(&dir).map_err(|e| format!("--out {out}: {e}"))?;
    let manifest = dir.join("manifest.toml");
    if !manifest.exists() {
        std::fs::copy(fixture.join("manifest.toml"), &manifest)
            .map_err(|e| format!("--out {out}: the manifest template: {e}"))?;
    }
    Ok(dir)
}

/// The commit HEAD names. The binaries that recorded should have been built from
/// it; `--commit` says otherwise when they were not.
fn head() -> Result<String, String> {
    let out = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output()
        .map_err(|e| format!("git rev-parse HEAD: {e}"))?;
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if out.status.success() && !sha.is_empty() {
        Ok(sha)
    } else {
        Err("git rev-parse HEAD gave no commit; pass --commit".to_owned())
    }
}

/// Attributed is every non-declaration action with a token: unattributed and
/// ambiguous ones both carry `0`, so the token is what separates them from it.
pub(crate) fn counts(t: &Trace, unattributed: u32, ambiguous: u32) -> Counts {
    let attributed = t
        .entries
        .iter()
        .filter(|e| e.action != Action::ToolCall && e.correlation_token != 0)
        .count();
    Counts {
        attributed: u32::try_from(attributed).unwrap_or(u32::MAX),
        ambiguous,
        unattributed,
    }
}

/// What may stand in the published intent column: a tool name, or nothing.
fn is_tool_name(s: &str) -> bool {
    s.is_empty()
        || s == "-"
        || (s.len() <= 64
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.:".contains(&b)))
}

/// Every reason this trace must not become the fixture, or `Ok`.
pub(crate) fn refuse(t: &Trace, c: &Counts) -> Result<(), String> {
    if t.entries.is_empty() {
        return Err(
            "no action in the recording: a fixture with nothing in it passes a gate by \
                    having nothing to check"
                .to_owned(),
        );
    }
    if t.summary.tool_calls == 0 {
        return Err(
            "no declared tool call: the hook was not firing, so the correlation gate \
                    would get no ground truth"
                .to_owned(),
        );
    }
    if c.attributed == 0 {
        return Err(format!(
            "no action is attributed ({} unattributed, {} ambiguous): the daemon and the \
             session did not meet (docs/20 point 9), which is a recording problem and not a \
             correlation result",
            c.unattributed, c.ambiguous
        ));
    }
    if let Some(e) = t
        .entries
        .iter()
        .find(|e| e.action == Action::ToolCall && !is_tool_name(&e.declared_intent))
    {
        return Err(format!(
            "declared_intent {:?} at t={} µs is not a tool name: the fixture is committed and \
             that column is published (docs/20 point 8)",
            e.declared_intent, e.t_offset_us
        ));
    }
    Ok(())
}

/// Replace the line that sets `key`, or append one. Every other line, comments
/// included, is kept as it was.
fn set(raw: &str, key: &str, value: &toml::Value) -> String {
    let line = format!("{key} = {value}");
    let mut found = false;
    let mut out: Vec<String> = raw
        .lines()
        .map(|l| {
            let sets_key = l
                .strip_prefix(key)
                .is_some_and(|rest| rest.trim_start().starts_with('='));
            if sets_key && !found {
                found = true;
                line.clone()
            } else {
                l.to_owned()
            }
        })
        .collect();
    if !found {
        out.push(line);
    }
    out.join("\n") + "\n"
}

/// Write `trace.txt` and the manifest into `dir`, and return what was sealed.
pub(crate) fn seal(
    t: &Trace,
    unattributed: u32,
    ambiguous: u32,
    meta: &Meta,
    dir: &Path,
) -> Result<(Counts, String), String> {
    let sealed = counts(t, unattributed, ambiguous);
    refuse(t, &sealed)?;

    let text = trace::write(t);
    // What the gate will parse, parsed before it is sealed.
    trace::parse(&text).map_err(|e| format!("the written trace does not parse back: {e:?}"))?;
    std::fs::write(dir.join("trace.txt"), &text).map_err(|e| format!("trace.txt: {e}"))?;

    let dir_s = dir.to_string_lossy();
    let hash = crate::assets::content_hash(&dir_s).map_err(|e| format!("hash: {e}"))?;
    let manifest = dir.join("manifest.toml");
    let mut raw =
        std::fs::read_to_string(&manifest).map_err(|e| format!("{}: {e}", manifest.display()))?;
    let string = |v: &str| toml::Value::String(v.to_owned());
    let int = |v: u64| toml::Value::Integer(i64::try_from(v).unwrap_or(i64::MAX));
    for (key, value) in [
        ("version", string("1.0.0")),
        ("entry_count", int(t.entries.len() as u64)),
        ("sha256", string(&hash)),
        (
            "produced_by",
            string(
                "aisme run under aisme-agentd --run --sensor (ADR-14, by ADR-11's mechanism), with \
               the declaration hook; sealed by cargo xtask seal-trace",
            ),
        ),
        ("agent", string(&meta.agent)),
        ("model", string(&meta.model)),
        ("repository_commit", string(&meta.commit)),
        ("wallclock_seconds", int(meta.wallclock_seconds)),
        ("attributed", int(u64::from(sealed.attributed))),
        ("ambiguous", int(u64::from(sealed.ambiguous))),
        ("unattributed", int(u64::from(sealed.unattributed))),
    ] {
        raw = set(&raw, key, &value);
    }
    std::fs::write(&manifest, raw).map_err(|e| format!("{}: {e}", manifest.display()))?;

    // The check verify-docs runs, run here: a seal it would reject is not one.
    let checked = crate::assets::read(&dir_s)?;
    if checked.declared_hash != hash
        || !checked.missing_fields.is_empty()
        || !checked.unfilled.is_empty()
    {
        return Err(format!(
            "the manifest written does not pass its own check: hash {}, missing {:?}, unfilled {:?}",
            checked.declared_hash, checked.missing_fields, checked.unfilled
        ));
    }
    Ok((sealed, hash))
}

#[cfg(test)]
mod tests {
    use super::{counts, parse, refuse, seal, set, target_dir, Meta, FIXTURE};
    use aisme_agentsim::record::synthesise;
    use aisme_agentsim::trace::{Action, Trace};

    fn meta() -> Meta {
        Meta {
            agent: "test-agent 0".to_owned(),
            model: "test-model".to_owned(),
            commit: "0000000000000000000000000000000000000000".to_owned(),
            wallclock_seconds: 600,
        }
    }

    /// A scratch copy of the real fixture directory, with its real manifest.
    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("aisme-seal-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::copy(
            crate::workspace_root().join(FIXTURE).join("manifest.toml"),
            dir.join("manifest.toml"),
        )
        .unwrap();
        dir
    }

    fn synthetic() -> Trace {
        synthesise(10)
    }

    /// `--out` seals somewhere else and leaves the committed fixture's bytes
    /// exactly as they were (`docs/22` point 3).
    #[test]
    fn seal_into_another_directory_leaves_the_fixture_alone() {
        let fixture = crate::workspace_root().join(FIXTURE);
        let before: Vec<(String, Vec<u8>)> = ["manifest.toml", "trace.txt"]
            .iter()
            .filter_map(|f| {
                std::fs::read(fixture.join(f))
                    .ok()
                    .map(|b| ((*f).to_owned(), b))
            })
            .collect();

        let out = std::env::temp_dir().join(format!("aisme-seal-out-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&out);
        let out_s = out.to_string_lossy().into_owned();
        let (_, meta, parsed) = parse(&[
            "wal",
            "--agent",
            "a 1",
            "--model",
            "m",
            "--wallclock",
            "1",
            "--commit",
            "0000000000000000000000000000000000000000",
            "--out",
            &out_s,
        ])
        .expect("parse");
        assert_eq!(parsed.as_deref(), Some(out_s.as_str()));
        let dir = target_dir(parsed.as_deref()).expect("target dir");
        assert_eq!(dir, out);
        seal(&synthetic(), 0, 0, &meta, &dir).expect("seal into --out");
        let m = crate::assets::read(&out_s).expect("the sealed manifest passes the check");
        assert!(m.missing_fields.is_empty() && m.unfilled.is_empty());

        for (name, bytes) in before {
            assert_eq!(
                std::fs::read(fixture.join(&name)).unwrap(),
                bytes,
                "the fixture's {name} changed"
            );
        }
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn a_synthetic_recording_seals_and_passes_the_check_verify_docs_runs() {
        let dir = scratch("ok");
        let t = synthetic();
        let (c, hash) = seal(&t, 0, 0, &meta(), &dir).expect("seal");
        assert!(c.attributed > 0);
        assert_eq!(
            crate::assets::content_hash(&dir.to_string_lossy()).unwrap(),
            hash
        );
        let m = crate::assets::read(&dir.to_string_lossy()).unwrap();
        assert!(m.missing_fields.is_empty() && m.unfilled.is_empty());
        assert_eq!(m.entry_count, i64::try_from(t.entries.len()).unwrap());
        let raw = std::fs::read_to_string(dir.join("manifest.toml")).unwrap();
        assert!(
            raw.contains("# Reference-trace fixture manifest"),
            "the manifest's comments were lost"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_empty_recording_is_refused_by_name() {
        let t = Trace {
            summary: synthetic().summary,
            entries: Vec::new(),
        };
        let err = refuse(&t, &counts(&t, 0, 0)).unwrap_err();
        assert!(err.contains("no action"), "{err}");
    }

    #[test]
    fn a_recording_where_nothing_is_attributed_is_refused_rather_than_sealed() {
        let mut t = synthetic();
        for e in &mut t.entries {
            if e.action != Action::ToolCall {
                e.correlation_token = 0;
            }
        }
        let err = refuse(&t, &counts(&t, 5, 0)).unwrap_err();
        assert!(err.contains("no action is attributed"), "{err}");
    }

    #[test]
    fn an_intent_that_is_more_than_a_tool_name_is_refused() {
        let mut t = synthetic();
        let call = t
            .entries
            .iter_mut()
            .find(|e| e.action == Action::ToolCall)
            .unwrap();
        call.declared_intent = "cat ~/.ssh/id_rsa".to_owned();
        let err = refuse(&t, &counts(&t, 0, 0)).unwrap_err();
        assert!(err.contains("is not a tool name"), "{err}");
    }

    /// A manifest that claims entries and leaves its provenance empty is what
    /// verify-docs rejects. The real fixture is sealed and its provenance is
    /// filled, so the scratch copy empties the four fields itself: reading them
    /// from the fixture made this test depend on the fixture's state, and it
    /// failed from the day the fixture was sealed (`docs/24` point 50).
    #[test]
    fn a_manifest_claiming_entries_with_empty_provenance_is_unfilled() {
        let dir = scratch("unfilled");
        let path = dir.join("manifest.toml");
        let mut raw = std::fs::read_to_string(&path).unwrap();
        for key in ["agent", "model", "repository_commit"] {
            raw = set(&raw, key, &toml::Value::String(String::new()));
        }
        raw = set(&raw, "wallclock_seconds", &toml::Value::Integer(0));
        std::fs::write(&path, set(&raw, "entry_count", &toml::Value::Integer(5))).unwrap();
        let m = crate::assets::read(&dir.to_string_lossy()).unwrap();
        assert_eq!(
            m.unfilled,
            ["agent", "model", "repository_commit", "wallclock_seconds"]
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn set_replaces_one_key_keeps_comments_and_appends_what_is_new() {
        let raw = "# keep me\nsha256 = \"old\"   # stale\nsha256x = 1\n";
        let out = set(raw, "sha256", &toml::Value::String("new".to_owned()));
        assert_eq!(out, "# keep me\nsha256 = \"new\"\nsha256x = 1\n");
        let out = set(&out, "ambiguous", &toml::Value::Integer(3));
        assert!(out.ends_with("ambiguous = 3\n"));
    }
}
