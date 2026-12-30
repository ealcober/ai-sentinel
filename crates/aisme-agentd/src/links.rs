// SPDX-License-Identifier: Apache-2.0
//! The files a rule names through a symbolic link inside the directory it
//! covers (`docs/26` point 5).
//!
//! An open is judged by its canonical path. With `~/.aws/credentials` linked to
//! a dotfiles directory, `${home}/.aws/**` matches no open of that file, by
//! either name. So the directory is searched once, when the session registers,
//! and what its links lead to is added to the rule.
//!
//! Only for rules that restrict: the caller passes `deny` and `escalate`.

use std::collections::VecDeque;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use aisme_core::policy::glob_match;

use crate::ipc::{literal_in_a_glob, GLOB_CHARS};

/// How many directory entries are read for one value of a rule. Beyond it the
/// operator is told, and the links not reached are not followed.
///
/// ponytail: a fixed bound, so a rule on a whole home cannot hold up the
/// session. The search is breadth first: what is left out is the deepest.
const MAX_ENTRIES: usize = 10_000;

/// How many values the links behind one value of a rule may add. Every open is
/// compared with each of them, and a session can leave links in its workspace
/// for the next one: measured 2026-12-30, 9 000 of them held a registration for
/// 8 to 77 s in a debug build.
const MAX_FOLLOWED: usize = 256;

/// What the system installs. A rule on `~/.local` with a link into `/usr/lib`
/// would otherwise refuse it to every program, and nothing here is a secret.
const INSTALLED: [&str; 6] = ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/nix/store"];

/// How a value of a rule names files.
#[derive(Clone, Copy)]
pub enum Names {
    /// A path and everything under it.
    Under,
    /// A policy glob.
    Glob,
    /// `--escalate`: every path that starts with these characters.
    Prefix,
}

impl Names {
    /// The directory every path `value` names is in, or `None` when it could be
    /// anywhere.
    fn base(self, value: &str) -> Option<&str> {
        let literal = match self {
            Names::Under => return Some(value),
            Names::Glob => &value[..value.find(GLOB_CHARS).unwrap_or(value.len())],
            Names::Prefix => value,
        };
        match literal.rfind('/')? {
            0 => Some("/"),
            at => Some(&literal[..at]),
        }
    }

    /// Whether `value` names `path`, or can name something below it.
    fn reaches(self, value: &str, path: &str) -> bool {
        match self {
            Names::Under => true,
            Names::Glob => !rests(value, path).is_empty(),
            Names::Prefix => path.starts_with(value),
        }
    }

    /// Whether `value` already names `target`, and all of it if a directory.
    fn covers(self, value: &str, target: &str, is_dir: bool) -> bool {
        match self {
            Names::Under => Path::new(target).starts_with(value),
            Names::Glob => glob_match(value, target) && (!is_dir || value.ends_with("/**")),
            Names::Prefix => target.starts_with(value),
        }
    }

    /// What names at `target` the same files `value` names through `link`.
    fn through(self, value: &str, link: &str, target: String, is_dir: bool) -> Vec<String> {
        match self {
            Names::Prefix if is_dir => vec![format!("{target}/")],
            Names::Under | Names::Prefix => vec![target],
            Names::Glob => {
                let Some(target) = literal_in_a_glob(target) else {
                    return Vec::new();
                };
                if !is_dir {
                    return glob_match(value, link)
                        .then_some(target)
                        .into_iter()
                        .collect();
                }
                rests(value, link)
                    .into_iter()
                    .map(|rest| {
                        if rest.is_empty() {
                            target.clone()
                        } else {
                            format!("{target}/{rest}")
                        }
                    })
                    .collect()
            }
        }
    }
}

/// What is left of `glob` once `path` has matched its beginning: one answer for
/// each way a `**` can be read, none when `path` leads nowhere the glob names.
fn rests(glob: &str, path: &str) -> Vec<String> {
    fn go(pattern: &[&str], path: &[&str], out: &mut Vec<String>) {
        let Some((name, below)) = path.split_first() else {
            out.push(pattern.join("/"));
            return;
        };
        match pattern.split_first() {
            Some((&"**", after)) => {
                go(pattern, below, out);
                go(after, path, out);
            }
            Some((component, after)) if glob_match(component, name) => go(after, below, out),
            _ => {}
        }
    }
    let pattern: Vec<&str> = glob.split('/').collect();
    let path: Vec<&str> = path.split('/').collect();
    let mut out = Vec::new();
    go(&pattern, &path, &mut out);
    out
}

/// The values to add beside `first`, so that it covers what the links inside
/// its directory lead to, and the links inside that.
///
/// `first` is in canonical form. A link the rule's `except` names is left
/// alone. Four kinds of target are not followed: one that does not exist, one
/// that is neither a file nor a directory (`/dev/null` masks a unit, and
/// refusing it would break every program), one the system installs
/// ([`INSTALLED`]), and a directory that contains the one the link is in or the
/// one the rule names, which would turn a rule on one directory into a rule on
/// everything around it.
///
/// Names are printed quoted: whoever made the link chose them, and a line break
/// or an escape sequence in one would write the operator's log.
pub fn values_behind(names: Names, first: &str, excepted: &dyn Fn(&str) -> bool) -> Vec<String> {
    let mut values = vec![first.to_owned()];
    // The values whose directory is still to be searched: `first`, and each one
    // a linked directory adds. A linked file has nothing inside it.
    let mut pending = VecDeque::from([first.to_owned()]);
    let mut left = MAX_ENTRIES;
    while let Some(value) = pending.pop_front() {
        let (Some(base), Some(outer)) = (names.base(&value), names.base(first)) else {
            eprintln!(
                "policy: {value:?} names no directory, so links to its files are not followed"
            );
            continue;
        };
        for link in links_in(Path::new(base), &|p| names.reaches(&value, p), &mut left) {
            if excepted(&link) {
                continue;
            }
            let found = std::fs::canonicalize(&link).and_then(|t| Ok((std::fs::metadata(&t)?, t)));
            let (meta, target) = match found {
                Ok(found) => found,
                Err(e) => {
                    eprintln!("policy: {link:?}: {e}; what it points to is not covered");
                    continue;
                }
            };
            if !meta.is_file() && !meta.is_dir() {
                continue;
            }
            let Some(text) = target.to_str() else {
                eprintln!("policy: {link:?} leads to a name that is not UTF-8; not followed");
                continue;
            };
            if values.iter().any(|v| names.covers(v, text, meta.is_dir())) {
                continue;
            }
            if [base, outer].iter().any(|d| Path::new(d).starts_with(text)) {
                eprintln!("policy: {link:?} leads to {text:?}, which contains it; not followed");
                continue;
            }
            if INSTALLED.iter().any(|d| target.starts_with(d)) {
                eprintln!("policy: {link:?} leads to {text:?}, part of the system; not followed");
                continue;
            }
            for new in names.through(&value, &link, text.to_owned(), meta.is_dir()) {
                if values.contains(&new) {
                    continue;
                }
                if values.len() > MAX_FOLLOWED {
                    eprintln!(
                        "policy: more than {MAX_FOLLOWED} links lead out of {first:?}; the rest are not followed"
                    );
                    return values.split_off(1);
                }
                eprintln!("policy: {link:?} leads to {text:?}; the rule on {first:?} covers it");
                if meta.is_dir() {
                    pending.push_back(new.clone());
                }
                values.push(new);
            }
        }
    }
    values.split_off(1)
}

/// The symbolic links under `base` that `reaches` accepts, nearest first,
/// without leaving its filesystem: a network mount can take minutes to list.
/// `/proc` is not searched: the links there (`cwd`, `exe`, `fd`) are the
/// kernel's account of each process, and lead to any file one happens to use.
fn links_in(base: &Path, reaches: &dyn Fn(&str) -> bool, left: &mut usize) -> Vec<String> {
    let mut links = Vec::new();
    if base.starts_with("/proc") {
        eprintln!(
            "policy: links in {:?} are not followed",
            base.to_string_lossy()
        );
        return links;
    }
    // Absent, or a file: there is nothing inside it to look for.
    let Ok(device) = std::fs::metadata(base).map(|m| m.dev()) else {
        return links;
    };
    let mut pending = VecDeque::from([base.to_owned()]);
    while let Some(dir) = pending.pop_front() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotADirectory => continue,
            Err(e) => {
                eprintln!(
                    "policy: {:?}: {e}; links in it are not followed",
                    dir.to_string_lossy()
                );
                continue;
            }
        };
        for entry in entries {
            if *left == 0 {
                eprintln!(
                    "policy: {:?} holds more than {MAX_ENTRIES} entries; links beyond them are not followed", base.to_string_lossy()
                );
                return links;
            }
            *left -= 1;
            let (path, kind) = match entry.and_then(|e| Ok((e.path(), e.file_type()?))) {
                Ok(found) => found,
                Err(e) => {
                    eprintln!(
                        "policy: an entry of {:?}: {e}; not followed",
                        dir.to_string_lossy()
                    );
                    continue;
                }
            };
            let Some(text) = path.to_str() else {
                eprintln!(
                    "policy: {:?} is not UTF-8; not followed",
                    path.to_string_lossy()
                );
                continue;
            };
            if !reaches(text) {
                continue;
            }
            if kind.is_symlink() {
                links.push(text.to_owned());
            } else if kind.is_dir() {
                if std::fs::symlink_metadata(&path).is_ok_and(|m| m.dev() == device) {
                    pending.push_back(path);
                } else {
                    eprintln!(
                        "policy: {text:?} is another filesystem; links in it are not followed"
                    );
                }
            }
        }
    }
    links
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    /// `kept/` is what a rule names and `out/` is where its links lead. Every
    /// path below is written relative to the scratch directory.
    fn tree(tag: &str) -> (PathBuf, impl Fn(Names, &str, &str) -> Vec<String>) {
        let dir = std::env::temp_dir().join(format!("aisme-links-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("kept/sub")).unwrap();
        std::fs::create_dir_all(dir.join("out/deep")).unwrap();
        let dir = std::fs::canonicalize(dir).unwrap();
        for file in ["out/f", "out/g.pem", "out/deep/h", "far"] {
            std::fs::write(dir.join(file), b"x").unwrap();
        }
        let root = dir.to_str().unwrap().to_owned();
        let behind = move |names, value: &str, except: &str| {
            let except = format!("{root}/{except}");
            let mut found: Vec<String> =
                values_behind(names, &format!("{root}/{value}"), &|p| p == except)
                    .iter()
                    .map(|v| v.strip_prefix(&format!("{root}/")).unwrap().to_owned())
                    .collect();
            found.sort();
            found
        };
        (dir, behind)
    }

    #[test]
    fn a_linked_file_and_a_linked_directory_are_covered_by_every_kind_of_rule() {
        let (dir, behind) = tree("kinds");
        symlink(dir.join("far"), dir.join("kept/sub/file")).unwrap();
        symlink("../out", dir.join("kept/dir")).unwrap();
        assert_eq!(behind(Names::Under, "kept", ""), ["far", "out"]);
        assert_eq!(behind(Names::Glob, "kept/**", ""), ["far", "out/**"]);
        assert_eq!(behind(Names::Prefix, "kept/", ""), ["far", "out/"]);
        assert_eq!(behind(Names::Prefix, "kept/d", ""), ["out/"]);
        // Only what the pattern names through the link, and nothing beside it.
        assert_eq!(behind(Names::Glob, "kept/*/*.pem", ""), ["out/*.pem"]);
        assert_eq!(
            behind(Names::Glob, "kept/**/h", ""),
            ["out/**/h"],
            "`**` goes on below the link, and matches no component too"
        );
        assert!(behind(Names::Glob, "kept/*.pem", "").is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_link_inside_what_a_link_leads_to_is_followed_and_a_loop_ends() {
        let (dir, behind) = tree("nested");
        symlink(dir.join("out"), dir.join("kept/dir")).unwrap();
        symlink(dir.join("far"), dir.join("out/deep/next")).unwrap();
        symlink(dir.join("kept"), dir.join("out/deep/back")).unwrap();
        assert_eq!(behind(Names::Under, "kept", ""), ["far", "out"]);
        assert_eq!(behind(Names::Glob, "kept/**", ""), ["far", "out/**"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A linked file does not make the directory around it one that was already
    /// searched: `out/` is reached last, by a chain, after one of its files.
    #[test]
    fn a_directory_is_followed_after_one_of_its_files() {
        let (dir, behind) = tree("order");
        for (link, target) in [
            ("kept/a", "out/f"),
            ("kept/b", "one"),
            ("one/c", "two"),
            ("two/d", "out"),
        ] {
            let _ = std::fs::create_dir(dir.join(target));
            symlink(dir.join(target), dir.join(link)).unwrap();
        }
        let expect = ["one", "out", "out/f", "two"];
        assert_eq!(behind(Names::Under, "kept", ""), expect);
        assert_eq!(
            behind(Names::Glob, "kept/**", ""),
            ["one/**", "out/**", "out/f", "two/**"]
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Every open is compared with every value, so a directory full of links
    /// cannot add them all.
    #[test]
    fn a_directory_full_of_links_adds_a_bounded_number() {
        let (dir, behind) = tree("many");
        for i in 0..MAX_FOLLOWED + 50 {
            std::fs::write(dir.join(format!("out/{i}")), b"").unwrap();
            symlink(dir.join(format!("out/{i}")), dir.join(format!("kept/{i}"))).unwrap();
        }
        assert_eq!(behind(Names::Under, "kept", "").len(), MAX_FOLLOWED);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The kernel's links under `/proc` name whatever a process is using. This
    /// one's lead to its working directory and its own binary.
    #[test]
    fn the_links_of_a_process_are_not_followed() {
        let own = format!("/proc/{}", std::process::id());
        assert!(
            std::fs::read_link(format!("{own}/cwd")).is_ok(),
            "the control"
        );
        assert!(values_behind(Names::Under, &own, &|_| false).is_empty());
    }

    #[test]
    fn what_would_block_ordinary_programs_is_not_followed() {
        let (dir, behind) = tree("benign");
        symlink("/dev/null", dir.join("kept/masked")).unwrap();
        symlink("/usr/bin/env", dir.join("kept/tool")).unwrap();
        symlink("/usr/lib", dir.join("kept/library")).unwrap();
        symlink("/", dir.join("kept/root")).unwrap();
        symlink("..", dir.join("kept/up")).unwrap();
        symlink("nowhere", dir.join("kept/dangling")).unwrap();
        symlink(dir.join("kept/sub"), dir.join("kept/inside")).unwrap();
        symlink(dir.join("far"), dir.join("kept/excepted")).unwrap();
        for (names, value) in [
            (Names::Under, "kept"),
            (Names::Glob, "kept/**"),
            (Names::Prefix, "kept/"),
        ] {
            assert!(behind(names, value, "kept/excepted").is_empty());
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Nearest first, and the bound is a bound.
    #[test]
    fn the_search_is_bounded_and_takes_the_nearest_first() {
        let (dir, _) = tree("bound");
        symlink(dir.join("far"), dir.join("kept/near")).unwrap();
        symlink(dir.join("far"), dir.join("kept/sub/deeper")).unwrap();
        let search = |mut left| links_in(&dir.join("kept"), &|_| true, &mut left).len();
        assert_eq!(search(3), 2);
        assert_eq!(search(2), 1, "`sub` and `near` use it up");
        assert_eq!(search(0), 0);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
