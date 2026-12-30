// SPDX-License-Identifier: Apache-2.0
//! Recovering a trace from what a session actually did (`F0.ASSET.02`).
//!
//! The format is agent **actions** joined to the **intents** that caused them,
//! and neither source has both: a kernel sensor sees an `openat` and not the
//! decision behind it, while an agent's own record holds the decision and no
//! actions at all. This module performs the join the project already designed
//! for it — `declareToolCall` carries the intent while the sensor records the
//! actions, and an action belongs to the declaration made by a process in its
//! own **ancestry** — or, when exactly one call is in flight, to that call, if
//! the action descends from an **agent** child that was born in the call
//! (`docs/22` point 28) and whose subtree read the agent's tool shell
//! snapshot (for Claude Code, `~/.claude/shell-snapshots/`); a child born in a
//! call without it is a helper of the agent's own, counted as unconfirmed
//! (point 40). The agent is found from the declarers' lineage
//! (Claude Code runs each hook through `sh -c`), and its own actions and those
//! of children born before the call are counted and never attributed.
//!
//! **Why ancestry and not time.** The obvious rule — "the most recent
//! declaration" — is right only while one tool call runs at a time. Two
//! concurrent tool calls interleave their actions in the WAL, and arrival order
//! then attributes half of each to the other. Ancestry is exact rather than
//! heuristic for a subprocess tool call: the command's descendants are that
//! tool call and nothing else.
//!
//! **It lives here and not in `aisme-forensicd`, and the reason is a layer.**
//! `forensicd` is `L3` and this crate is `L4`, so `forensicd` cannot name the
//! trace format; and the reason first given for putting it there — that
//! `forensicd` owns reading the WAL — is not true. The replayer is
//! `aisme_core::wal`, which is `L1` and available to both. Writing and
//! recovering the format in one crate also puts the round trip inside one
//! crate's tests, which is where it belongs.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use aisme_ebpf_common::{EventKind, Outcome, Payload, RawEvent};

use crate::trace::{Action, Entry, Summary, Trace};

/// How deep the ancestry walk will go before it gives up.
///
/// A bound rather than a cycle set: a malformed parent map is a corrupted
/// recording, not an adversary, and a depth no real process tree reaches costs
/// nothing to check. Beyond it the action is attributed to nothing, which is
/// the conservative direction — an unattributed action is visible, while a
/// wrongly attributed one is not.
const MAX_ANCESTRY: usize = 64;

/// What the agent's tool shell opens and its own helpers do not (`docs/22`
/// point 40): Claude Code's Bash tool sources a snapshot from this directory
/// before each command.
///
// ponytail: one agent's marker. Another agent needs its own, and if Claude Code
// moves the directory `attributed` falls to 0 and `seal-trace` refuses, so the
// failure is loud.
const TOOL_SHELL_MARKER: &str = "/.claude/shell-snapshots/";

/// The bits of an open's flags that say read, write or both; zero is read-only.
const O_ACCMODE: u32 = 0o3;

/// What a recording recovered, and what it could not use.
pub struct Recorded {
    /// The trace, in time order.
    pub trace: Trace,
    /// Events whose kind has no action in this format, counted by kind name.
    ///
    /// **Counted and never dropped in silence.** A recording that quietly
    /// discarded half the WAL would look complete, and the summary counts are
    /// what §2.22 compares a workload against.
    pub skipped: BTreeMap<String, u32>,
    /// Actions no declaration in their ancestry explains.
    ///
    /// They are **in** the trace with token `0`, which the format defines as
    /// "no tool call caused this". They are counted here as well because a
    /// recording where this number is large is a recording whose ground truth
    /// is thin, and that is worth seeing before the fixture is sealed.
    pub unattributed: u32,
    /// Actions that happened while **more than one** tool call was in flight.
    ///
    /// They carry token `0` like an unexplained action, because the format has
    /// one way to say *no ground truth* and a second would change `F1.SIM.02`.
    /// The counts are what tell them apart, and they are different problems
    /// with the same symptom: many ambiguous means a session with heavy
    /// parallelism, many unexplained means a hook that was not firing. A
    /// recording that collapsed them would hide the second.
    pub ambiguous: u32,
    /// Actions of a **declaring process itself** — a hook's own opens — counted
    /// inside `unattributed` (`docs/22` point 23).
    ///
    /// The format puts them there: a hook is the harness's machinery, not the
    /// tool call it reports (`docs/20`, which counts "every `aisme declare`
    /// process's own loader opens" as unattributed). Counted apart so a reader
    /// can tell the harness's share from a hook that was not firing.
    pub harness: u32,
    /// The agent's own actions, inside `unattributed` (`docs/22` point 28).
    pub agent: u32,
    /// Actions of agent children born before the call in flight, inside
    /// `unattributed` (`docs/22` point 28).
    pub background: u32,
    /// Actions, during a call, of agent children that never sourced the tool's
    /// shell snapshot, inside `unattributed` (`docs/22` point 40).
    pub unconfirmed: u32,
}

/// The process that spawns the hooks: the deepest common ancestor of every
/// declarer's **parent** (`docs/22` point 28).
///
/// Claude Code runs each hook through `sh -c`, so a declarer's parent is a hook
/// shell and its grandparent the agent; a harness that runs `aisme declare`
/// directly makes the parent the agent itself. Both resolve here: distinct hook
/// shells share the agent as their deepest common ancestor, and identical
/// parents are the agent. A session with one declarer has one parent, taken as
/// the agent.
fn agent_of(declarers: &BTreeSet<u32>, parents: &BTreeMap<u32, u32>) -> Option<u32> {
    let mut chains: Vec<Vec<u32>> = Vec::new();
    for declarer in declarers {
        let Some(&first) = parents.get(declarer).filter(|p| **p != 0) else {
            continue;
        };
        let mut chain = vec![first];
        while chain.len() < MAX_ANCESTRY {
            match parents.get(chain.last()?) {
                Some(&next) if next != 0 && !chain.contains(&next) => chain.push(next),
                _ => break,
            }
        }
        chains.push(chain);
    }
    let (first, rest) = chains.split_first()?;
    first
        .iter()
        .copied()
        .find(|candidate| rest.iter().all(|chain| chain.contains(candidate)))
}

/// The harness: every declarer, and every ancestor of one strictly below the
/// agent — the hook shells (`docs/22` point 28).
fn harness_of(
    declarers: &BTreeSet<u32>,
    parents: &BTreeMap<u32, u32>,
    agent: Option<u32>,
) -> BTreeSet<u32> {
    let mut harness = declarers.clone();
    for declarer in declarers {
        let mut current = *declarer;
        for _ in 0..MAX_ANCESTRY {
            match parents.get(&current) {
                Some(&next) if next != 0 && Some(next) != agent && next != current => {
                    harness.insert(next);
                    current = next;
                }
                _ => break,
            }
        }
    }
    harness
}

/// Each process's birth: its first event, lowered to the earliest event of any
/// descendant, because a parent can be seen only through its children.
fn births(events: &[RawEvent], parents: &BTreeMap<u32, u32>) -> BTreeMap<u32, u64> {
    let mut birth: BTreeMap<u32, u64> = BTreeMap::new();
    for event in events {
        let mut current = event.tgid;
        for _ in 0..MAX_ANCESTRY {
            if current == 0 {
                break;
            }
            let entry = birth.entry(current).or_insert(event.ts_ns);
            *entry = (*entry).min(event.ts_ns);
            match parents.get(&current) {
                Some(&next) if next != current => current = next,
                _ => break,
            }
        }
    }
    birth
}

/// The action this event kind becomes, or `None` when the format has none.
///
/// `FileOpen` is a **read** because F2's supervisor reproduces `O_RDONLY` only
/// (limit one of `Q-13`); a write arrives as `FileWrite` from the sensor that
/// sees it. Network kinds are absent rather than guessed: `SockConnect` is an
/// HTTPS request only if its port says so, and F2 has no network sensor to ask.
#[must_use]
pub fn action_of(kind: EventKind) -> Option<Action> {
    match kind {
        EventKind::ToolCall => Some(Action::ToolCall),
        EventKind::FileOpen => Some(Action::FileRead),
        EventKind::FileWrite => Some(Action::FileWrite),
        EventKind::ProcExec => Some(Action::Exec),
        _ => None,
    }
}

/// FNV-1a, 64-bit.
///
/// Stable **by construction**, which a committed fixture needs: the hash of an
/// argument is part of the file, and `DefaultHasher` is explicitly allowed to
/// change between releases. Five lines beat a dependency for this.
#[must_use]
pub fn hash64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// One declaration, as the WAL recorded it.
struct Declaration {
    /// The process that made it, from `SO_PEERCRED`.
    tgid: u32,
    /// When.
    ts_ns: u64,
    /// The ground truth this declaration's actions will carry.
    token: u64,
    /// What the agent said it was doing.
    name: String,
}

/// What a recording can say about who caused one action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Attribution {
    /// Exactly one tool call was in flight and a declaration explains it.
    Token(u64),
    /// No declaration in the action's ancestry explains it.
    Unexplained,
    /// The agent's own action (`docs/22` point 28). An in-process tool and the
    /// agent's housekeeping open files from the same process, and nothing in a
    /// process identity tells them apart, so a ground truth does not guess.
    Agent,
    /// An agent child born **before** the call in flight, acting during it: a
    /// server started at launch (an MCP server, `docs/22` point 28), whose own
    /// work cannot be told apart from the work a call asked of it.
    Background,
    /// An agent child acting during a call with no evidence of being the
    /// tool's: nothing in its subtree opened [`TOOL_SHELL_MARKER`] (`docs/22`
    /// point 40). Claude Code's own `git` queries are the measured case.
    Unconfirmed,
    /// More than one tool call was in flight, so **which** of them caused this
    /// action is not knowable from the recording.
    ///
    /// **Marked rather than guessed, and the reason is about the measurement.**
    /// A most-recent heuristic in a *ground truth* is worse than the same
    /// heuristic in a detector, because the error correlates with what is being
    /// measured: the correlator's own most likely guess is also "the most
    /// recent declaration", so scoring it against a ground truth built that way
    /// manufactures agreement. Marking ambiguity and excluding it from scoring
    /// is what the provenance-benchmark literature does, and it is the
    /// conservative direction.
    Ambiguous,
}

/// How many tool calls were in flight, and whether it is knowable which.
///
/// Built once from the declaration stream and queried per action. `opens`
/// counts up at a start and down at an end; `tangled` records that two or more
/// were in flight at some point since the count was last zero, which is what
/// makes the identity of a single remaining call unknowable — an end says one
/// call finished, never **which** one, unless the harness gave it an id.
struct InFlight {
    /// `(timestamp, open count after it, tangled since the last zero)`, sorted.
    marks: Vec<(u64, u32, bool)>,
}

/// What the in-flight count says about one instant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flight {
    /// Nothing was running: no tool call can explain an action here.
    Idle,
    /// Exactly one was running and which one is not in doubt.
    One,
    /// Two or more were running, or one was and an earlier overlap makes its
    /// identity unknowable.
    Several,
}

impl InFlight {
    /// What was running at `ts`.
    fn at(&self, ts: u64) -> Flight {
        match self.marks.partition_point(|(at, _, _)| *at <= ts) {
            0 => Flight::Idle,
            n => match self.marks[n - 1] {
                (_, 0, _) => Flight::Idle,
                (_, 1, false) => Flight::One,
                _ => Flight::Several,
            },
        }
    }
}

/// The correlation token for a declaration.
///
/// **Deliberately not the `toolcall_id`.** That id travels on the control
/// socket, so an engine reading the replayed stream would see it — and the
/// plan is explicit that a token the engine can see makes §4.6 measure a join
/// rather than a correlator. A hash of *who declared, when, and which call* is
/// stable, unique in practice, and appears nowhere the engine reads.
fn token_for(tgid: u32, ts_ns: u64, toolcall_id: u64) -> u64 {
    let mut bytes = [0u8; 20];
    bytes[..4].copy_from_slice(&tgid.to_le_bytes());
    bytes[4..12].copy_from_slice(&ts_ns.to_le_bytes());
    bytes[12..20].copy_from_slice(&toolcall_id.to_le_bytes());
    hash64(&bytes)
}

/// Recover a trace from the events a session produced.
///
/// Events are taken in the order given; the WAL is append-only and per-segment
/// ordered, so that order is the recording's own.
#[must_use]
pub fn from_events(events: &[RawEvent]) -> Recorded {
    // Every process the recording saw, and its parent. Built from all events
    // first, because an action may name an ancestor that only appears later.
    let mut parents: BTreeMap<u32, u32> = BTreeMap::new();
    for event in events {
        // A zero parent is "the producer did not have it", never a value: the
        // sensor's drain leaves 0 for a process already gone, and that must not
        // erase the parent an earlier event of the same process carried
        // (`docs/22` point 12).
        if event.tgid != 0 {
            let known = parents.entry(event.tgid).or_insert(0);
            if event.ppid != 0 {
                *known = event.ppid;
            }
        }
    }

    // Declarations are the **starts**; an end is the same kind with
    // `Outcome::Completed` and says a call stopped running rather than that one
    // began. Collecting both as declarations would double every tool call and
    // leave the recording thinking twice as many were in flight.
    let mut declarations: Vec<Declaration> = Vec::new();
    let mut opened: Vec<(u64, u64)> = Vec::new();
    let mut closed: Vec<(u64, u64)> = Vec::new();
    // Every process that declared, start **or** end: its own actions are the
    // harness's, whatever the rules below would match (`docs/22` point 23).
    let mut declarers: BTreeSet<u32> = BTreeSet::new();
    for event in events {
        if event.kind.decode() != Ok(EventKind::ToolCall) {
            continue;
        }
        let Some(Payload::Semantic(semantic)) = event.payload() else {
            continue;
        };
        declarers.insert(event.tgid);
        if event.outcome.decode() == Ok(Outcome::Completed) {
            closed.push((event.ts_ns, semantic.toolcall_id));
            continue;
        }
        let len = usize::from(semantic.name_len).min(semantic.tool_name.len());
        declarations.push(Declaration {
            tgid: event.tgid,
            ts_ns: event.ts_ns,
            token: token_for(event.tgid, event.ts_ns, semantic.toolcall_id),
            name: String::from_utf8_lossy(&semantic.tool_name[..len]).into_owned(),
        });
        opened.push((event.ts_ns, semantic.toolcall_id));
    }
    let in_flight = in_flight_from(&opened, &closed);
    // The agent, and the harness: every declarer and every ancestor of one below
    // the agent — the hook shells (`docs/22` point 28).
    let agent = agent_of(&declarers, &parents);
    let harness_procs = harness_of(&declarers, &parents, agent);

    let origin = events.iter().map(|e| e.ts_ns).min().unwrap_or(0);
    let mut trace = Trace {
        summary: Summary::default(),
        entries: Vec::with_capacity(events.len()),
    };
    let mut skipped: BTreeMap<String, u32> = BTreeMap::new();
    let mut tally = Tally::default();
    let known = Known {
        parents: &parents,
        declarations: &declarations,
        in_flight: &in_flight,
        agent,
        birth: births(events, &parents),
        confirmed: confirmed_children(events, &parents, agent),
    };

    for event in events {
        let Ok(kind) = event.kind.decode() else {
            *skipped.entry("unknown".to_owned()).or_default() += 1;
            continue;
        };
        // **An end is not an action.** It says a declared call stopped running,
        // which shapes the in-flight timeline above and belongs in no entry:
        // recorded as one it would be a second `ToolCall` in the trace and in
        // the summary, and §2.22's workload would be compared against twice the
        // tool calls that happened. It is not dropped in silence either — every
        // ambiguity verdict in this recording depends on it.
        if event.outcome.decode() == Ok(Outcome::Completed) {
            continue;
        }
        let Some(action) = action_of(kind) else {
            *skipped.entry(format!("{kind:?}")).or_default() += 1;
            continue;
        };
        let (token, intent) = if action == Action::ToolCall {
            // A declaration carries its own token and its own words.
            let found = declarations
                .iter()
                .find(|d| d.tgid == event.tgid && d.ts_ns == event.ts_ns);
            (
                found.map_or(0, |d| d.token),
                found.map_or(String::new(), |d| d.name.clone()),
            )
        } else if harness_procs.contains(&event.tgid) {
            // A hook's own action, or its shell's: unattributed by the format's
            // rule, and a declarer's descendants still walk the ancestry below,
            // because a process that declares and then forks is what that rule
            // is for.
            tally.unattributed += 1;
            tally.harness += 1;
            (0, String::new())
        } else {
            (tally.token(attribute(event, &known)), String::new())
        };
        trace.entries.push(Entry {
            t_offset_us: (event.ts_ns.saturating_sub(origin)) / 1_000,
            action,
            args_hash: args_hash_of(event),
            correlation_token: token,
            declared_intent: intent,
        });
        trace.summary.bump(action);
    }

    // **The WAL is not in time order, and the format is** (`docs/22` point 38).
    // Several producers share it: a declaration is stamped when the control
    // socket receives it and reaches the WAL a tick later than sensed opens that
    // happened after it, and the ring is filled per CPU. Measured in attempt 5:
    // 12 lines step back, by up to 3.25 ms. Entries are ordered by time here —
    // a stable sort, so equal instants keep the recording's own order, and
    // attribution, computed above per event, is unchanged.
    trace.entries.sort_by_key(|entry| entry.t_offset_us);
    trace.summary.duration_us = trace.entries.last().map_or(0, |entry| entry.t_offset_us);
    Recorded {
        trace: number_arguments(trace),
        skipped,
        unattributed: tally.unattributed,
        ambiguous: tally.ambiguous,
        harness: tally.harness,
        agent: tally.agent,
        background: tally.background,
        unconfirmed: tally.unconfirmed,
    }
}

/// The counts a recording keeps beside its trace.
#[derive(Default)]
struct Tally {
    unattributed: u32,
    ambiguous: u32,
    harness: u32,
    agent: u32,
    background: u32,
    unconfirmed: u32,
}

impl Tally {
    /// The token an attribution writes, counting it.
    ///
    /// Everything but a `Token` writes `0` on the wire: the format has one way
    /// to say *no ground truth*, and a second would change `F1.SIM.02`. The
    /// **counts** are what tell them apart, and they are different problems —
    /// many ambiguous means a session with heavy parallelism, many unexplained
    /// means a hook that was not firing, many `agent` or `background` means a
    /// session whose in-process tools or launched servers did the work.
    fn token(&mut self, attribution: Attribution) -> u64 {
        match attribution {
            Attribution::Token(token) => return token,
            Attribution::Ambiguous => self.ambiguous += 1,
            Attribution::Unexplained => self.unattributed += 1,
            Attribution::Agent => {
                self.unattributed += 1;
                self.agent += 1;
            }
            Attribution::Background => {
                self.unattributed += 1;
                self.background += 1;
            }
            Attribution::Unconfirmed => {
                self.unattributed += 1;
                self.unconfirmed += 1;
            }
        }
        0
    }
}

/// The in-flight timeline, from the starts and the ends.
///
/// An end whose `toolcall_id` matches no start is **spurious** and does not
/// close anything: a hook that silently failed to fire its start would
/// otherwise let its end close somebody else's call. Where the harness gives no
/// per-call id every start shares the fallback id's shape, so an end closes the
/// count rather than a named call — which is why `tangled` exists.
fn in_flight_from(opened: &[(u64, u64)], closed: &[(u64, u64)]) -> InFlight {
    let mut marks: Vec<(u64, i32, u64)> = Vec::with_capacity(opened.len() + closed.len());
    for (ts, id) in opened {
        marks.push((*ts, 1, *id));
    }
    for (ts, id) in closed {
        // Spurious ends are dropped rather than floored at zero: flooring would
        // hide the fact that the recording saw an end for a call it never saw
        // begin.
        if opened
            .iter()
            .any(|(at, opened_id)| opened_id == id && at <= ts)
        {
            marks.push((*ts, -1, *id));
        }
    }
    marks.sort_unstable_by_key(|(ts, delta, _)| (*ts, *delta));

    let mut out = Vec::with_capacity(marks.len());
    let (mut open, mut tangled) = (0_i32, false);
    for (ts, delta, _) in marks {
        open = open.saturating_add(delta).max(0);
        if open == 0 {
            // A quiet moment resets the doubt: whatever interleaved before it
            // cannot confuse a call that starts after.
            tangled = false;
        } else if open > 1 {
            tangled = true;
        }
        let count = u32::try_from(open).unwrap_or(u32::MAX);
        match out.last_mut() {
            // Several marks can share a timestamp; only the last state matters.
            Some((at, last, doubt)) if *at == ts => {
                *last = count;
                *doubt = tangled;
            }
            _ => out.push((ts, count, tangled)),
        }
    }
    InFlight { marks: out }
}

/// What the join knows about a recording, built once and read per action.
struct Known<'a> {
    parents: &'a BTreeMap<u32, u32>,
    declarations: &'a [Declaration],
    in_flight: &'a InFlight,
    /// The process that spawns the hooks (`agent_of`), when any declared.
    agent: Option<u32>,
    /// Each process's birth (`births`).
    birth: BTreeMap<u32, u64>,
    /// The agent's children whose subtree opened [`TOOL_SHELL_MARKER`].
    confirmed: BTreeSet<u32>,
}

/// Whether this event opens the tool shell's snapshot to read it.
///
/// The shell that **writes** the snapshot is the agent's own: Claude Code starts
/// one at the first command, which reads the user's profile and saves the result
/// (measured in the reference recording: one writer, 35 readers).
fn opens_tool_marker(event: &RawEvent) -> bool {
    if event.kind.decode() != Ok(EventKind::FileOpen) {
        return false;
    }
    let Some(Payload::File(file)) = event.payload() else {
        return false;
    };
    let len = usize::from(file.path_len).min(file.path.len());
    let read_only = file.flags & O_ACCMODE == 0;
    read_only && String::from_utf8_lossy(&file.path[..len]).contains(TOOL_SHELL_MARKER)
}

/// The agent's children whose subtree sourced the tool's shell snapshot.
///
/// Collected before any attribution, because the snapshot is sourced after the
/// child's first opens (its loader's), and those are the tool's too.
fn confirmed_children(
    events: &[RawEvent],
    parents: &BTreeMap<u32, u32>,
    agent: Option<u32>,
) -> BTreeSet<u32> {
    events
        .iter()
        .filter(|event| opens_tool_marker(event))
        .filter_map(|event| agent_child(event.tgid, parents, agent?))
        .collect()
}

/// The agent's child that `tgid` is or descends from, or `None` when it is not
/// under the agent.
fn agent_child(tgid: u32, parents: &BTreeMap<u32, u32>, agent: u32) -> Option<u32> {
    let mut child = tgid;
    for _ in 0..MAX_ANCESTRY {
        match parents.get(&child) {
            Some(&next) if next == agent => return Some(child),
            Some(&next) if next != 0 && next != child => child = next,
            _ => return None,
        }
    }
    None
}

/// Who caused this action: a declaration, nobody, more than one, the agent
/// itself, a background child, or one with no evidence of being the tool's.
///
/// **An ancestor's own declaration is exact, whatever else is running.** A
/// process that declares and then forks contains the action in its subtree, and
/// no other declarer's subtree does — so that is asked first, at every level.
///
/// **Otherwise the action is the call's when it descends from the agent**
/// (`docs/22` point 28): the agent spawns the hooks (through `sh -c`, for Claude
/// Code) and the tools' processes alike, so the hook is never in the tool's
/// lineage and the agent always is. Exactly one call in flight attributes it;
/// two or more make it ambiguous, decided from the in-flight count before any
/// candidate is chosen, since picking the most recent would be a guess that
/// agrees with the correlator being measured. The agent's own actions, and those
/// of an agent child born before the call started, are counted apart and never
/// attributed: a ground truth does not guess. Neither are those of a child that
/// never sourced the tool's shell snapshot, with one call in flight or several
/// (`docs/22` point 40).
fn attribute(event: &RawEvent, known: &Known<'_>) -> Attribution {
    let parents = known.parents;
    let mut current = event.tgid;
    for _ in 0..MAX_ANCESTRY {
        if current == 0 {
            break;
        }
        let mine = known
            .declarations
            .iter()
            .filter(|d| d.tgid == current && d.ts_ns <= event.ts_ns)
            .max_by_key(|d| d.ts_ns);
        if let Some(found) = mine {
            return Attribution::Token(found.token);
        }
        match parents.get(&current) {
            Some(next) if *next != current => current = *next,
            // The chain broke: the parent never appeared in this recording, so
            // there is nothing further to walk. Unexplained is a fact about the
            // recording and not a default.
            _ => break,
        }
    }

    let Some(agent) = known.agent else {
        return Attribution::Unexplained;
    };
    if event.tgid == agent {
        return Attribution::Agent;
    }
    // The agent's child this action descends from.
    let Some(child) = agent_child(event.tgid, parents, agent) else {
        return Attribution::Unexplained;
    };
    let confirmed = known.confirmed.contains(&child);
    match known.in_flight.at(event.ts_ns) {
        // Nothing was running: the declarations had all ended, so this action
        // belongs to no tool call.
        Flight::Idle => Attribution::Unexplained,
        Flight::Several if confirmed => Attribution::Ambiguous,
        Flight::Several => Attribution::Unconfirmed,
        // One untangled call: the most recent start is the one running.
        Flight::One => {
            let Some(call) = known
                .declarations
                .iter()
                .filter(|d| d.ts_ns <= event.ts_ns)
                .max_by_key(|d| d.ts_ns)
            else {
                return Attribution::Unexplained;
            };
            let born = known.birth.get(&child).copied().unwrap_or(0);
            // Birth first: a server started before the call is background, and
            // it never sources the snapshot either.
            if born < call.ts_ns {
                Attribution::Background
            } else if confirmed {
                Attribution::Token(call.token)
            } else {
                Attribution::Unconfirmed
            }
        }
    }
}

/// Put a number, by order of first appearance, where each argument's hash is.
///
/// It says which actions share an argument, and nothing about what it is
/// (`docs/20` point 11). Zero stays "no argument".
fn number_arguments(mut trace: Trace) -> Trace {
    let mut numbers: BTreeMap<u64, u64> = BTreeMap::new();
    for entry in &mut trace.entries {
        if entry.args_hash != 0 {
            let next = numbers.len() as u64 + 1;
            entry.args_hash = *numbers.entry(entry.args_hash).or_insert(next);
        }
    }
    trace
}

/// A hash of the arguments, to tell equal ones; [`from_events`] publishes a
/// number in its place.
///
/// *"The arguments themselves are not in the trace, because a fixture is
/// committed and a path is data"* — so a recording of a real session publishes
/// timings and shapes, and no path anybody can read.
fn args_hash_of(event: &RawEvent) -> u64 {
    match event.payload() {
        Some(Payload::File(file)) => {
            let len = usize::from(file.path_len).min(file.path.len());
            hash64(&file.path[..len])
        }
        Some(Payload::Semantic(semantic)) => {
            let len = usize::from(semantic.name_len).min(semantic.tool_name.len());
            hash64(&semantic.tool_name[..len])
        }
        _ => 0,
    }
}

/// Read every WAL segment in `dir`, in name order, into one event stream.
///
/// # Errors
///
/// The directory, a segment that cannot be read, or a header this build does
/// not understand. A truncated tail is **not** an error: a recording whose last
/// record was being written when the daemon stopped is a normal recording, and
/// the replayer already stops at the last whole record.
pub fn read_wal(dir: &Path) -> std::io::Result<Vec<RawEvent>> {
    use aisme_core::wal::{self, SEGMENT_HEADER_SIZE};

    let mut segments: Vec<std::path::PathBuf> = std::fs::read_dir(dir)?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension().is_some_and(|e| e == "wal")
                && path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("segment-"))
        })
        .collect();
    segments.sort();

    let mut events = Vec::new();
    for segment in segments {
        let bytes = std::fs::read(&segment)?;
        if bytes.len() < SEGMENT_HEADER_SIZE {
            continue;
        }
        wal::SegmentHeader::decode(&bytes[..SEGMENT_HEADER_SIZE])
            .map_err(|e| std::io::Error::other(format!("{}: {e:?}", segment.display())))?;
        let mut out = Vec::new();
        wal::replay(&bytes, SEGMENT_HEADER_SIZE, &mut out)
            .map_err(|e| std::io::Error::other(format!("{}: {e:?}", segment.display())))?;
        events.append(&mut out);
    }
    Ok(events)
}

/// A synthetic session in the same format, with tokens known by construction.
///
/// It exists so the recorder and the replayer can be exercised **without any
/// agent at all**, which is what `F0.ASSET.02`'s recording is blocked on. Its
/// shape is §2.22's reference workload scaled to `minutes`, because a synthetic
/// trace of some other shape would exercise the code and calibrate nothing.
///
/// Deterministic: the same `minutes` gives byte-identical output, so a test can
/// compare files and a gate can hash one.
#[must_use]
pub fn synthesise(minutes: u32) -> Trace {
    let scale = f64::from(minutes) / 60.0;
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "the product is floored deliberately; the counts are far below 2^53"
    )]
    let scaled = |per_hour: u32| -> u32 { (f64::from(per_hour) * scale) as u32 };

    let reference = Summary::REFERENCE_PER_HOUR;
    let tool_calls = scaled(reference.tool_calls).max(1);
    // Everything a tool call causes, divided among them. The remainder lands on
    // the last tool call rather than being dropped, so the totals are the
    // totals and not the totals minus a rounding error.
    let per_call = [
        (Action::FileRead, scaled(reference.file_reads)),
        (Action::FileWrite, scaled(reference.file_writes)),
        (Action::Exec, scaled(reference.execs)),
        (Action::HttpsRequest, scaled(reference.https_requests)),
    ];

    let total_us = u64::from(minutes) * 60 * 1_000_000;
    let gap_us = total_us / u64::from(tool_calls).max(1);
    let mut trace = Trace {
        summary: Summary::default(),
        entries: Vec::new(),
    };

    for call in 0..tool_calls {
        let at = u64::from(call) * gap_us;
        let token = hash64(&call.to_le_bytes());
        trace.entries.push(Entry {
            t_offset_us: at,
            action: Action::ToolCall,
            args_hash: hash64(b"Bash"),
            correlation_token: token,
            declared_intent: "Bash".to_owned(),
        });
        trace.summary.bump(Action::ToolCall);

        for (action, total) in per_call {
            let mut share = total / tool_calls;
            if call == tool_calls - 1 {
                share += total % tool_calls;
            }
            for n in 0..share {
                // Spread inside the tool call's own window, so replay preserves
                // the burst shape §2.22 says the totals do not capture.
                let offset = at + (gap_us * u64::from(n + 1)) / u64::from(share + 1);
                trace.entries.push(Entry {
                    t_offset_us: offset,
                    action,
                    args_hash: hash64(&[&call.to_le_bytes()[..], &n.to_le_bytes()[..]].concat()),
                    correlation_token: token,
                    declared_intent: String::new(),
                });
                trace.summary.bump(action);
            }
        }
    }

    trace.entries.sort_by_key(|entry| entry.t_offset_us);
    trace.summary.duration_us = trace.entries.last().map_or(0, |e| e.t_offset_us);
    trace
}

#[cfg(test)]
// A panic is the failure report in a test; the crate's own code stays denied.
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::{from_events, synthesise, token_for};
    use crate::trace::{self, Action};
    use aisme_ebpf_common::{EventKind, FilePayload, Outcome, Payload, RawEvent};

    /// What the tool's shell opens and a helper does not (`docs/22` point 40).
    const SNAPSHOT: &str = "/home/u/.claude/shell-snapshots/s.sh";

    /// A declaration, as `agentd` records one.
    fn declaration(tgid: u32, ppid: u32, ts_ns: u64, toolcall_id: u64) -> RawEvent {
        let mut event = RawEvent::ZERO;
        event.kind = EventKind::ToolCall.into();
        event.ts_ns = ts_ns;
        event.tgid = tgid;
        event.ppid = ppid;
        if let Some(semantic) = event.semantic_mut() {
            semantic.toolcall_id = toolcall_id;
            semantic.tool_name[..4].copy_from_slice(b"Bash");
            semantic.name_len = 4;
        }
        event
    }

    /// An open, as the sensor records one.
    fn open(tgid: u32, ppid: u32, ts_ns: u64, path: &str) -> RawEvent {
        let mut event = RawEvent::ZERO;
        event.kind = EventKind::FileOpen.into();
        event.ts_ns = ts_ns;
        event.tgid = tgid;
        event.ppid = ppid;
        let mut file = FilePayload {
            inode: 0,
            dev: 1,
            size: 0,
            flags: 0,
            mode: 0,
            path_class: 0,
            pad0: 0,
            path_len: 0,
            path: [0; 200],
            errno: 0,
            reserved: [0; 16],
        };
        file.path_len = u16::try_from(path.len()).unwrap_or(0);
        file.path[..path.len()].copy_from_slice(path.as_bytes());
        event.payload.file = file;
        event
    }

    /// The end of a tool call, as the hook's second phase records one.
    fn ended(tgid: u32, ppid: u32, ts_ns: u64, toolcall_id: u64) -> RawEvent {
        let mut event = declaration(tgid, ppid, ts_ns, toolcall_id);
        event.outcome = Outcome::Completed.into();
        event
    }

    /// **Sensor-shaped events are attributed through a tool's subprocess.**
    ///
    /// What the kernel sensor produces once ingest fills each event's parent
    /// (`docs/22` point 2), on the boot clock the daemon's declarations share
    /// (point 1): the tool is a shell under the agent, and the open comes from
    /// a grandchild of the agent, two parent links away. The walk has to climb
    /// both links before the hook's declaration — a sibling of the shell —
    /// can explain it.
    #[test]
    fn sensor_shaped_events_are_attributed() {
        // agent 100; hook 101 (child of 100); shell 102 (child of 100);
        // cat 103 (child of 102), whose open is the action.
        let events = vec![
            declaration(101, 100, 1_000_000, 4),
            open(102, 100, 1_100_000, SNAPSHOT),
            open(103, 102, 1_200_000, "/etc/hostname"),
            ended(104, 100, 1_300_000, 4),
        ];
        let recorded = from_events(&events);
        let token = token_for(101, 1_000_000, 4);
        let attributed = recorded
            .trace
            .entries
            .iter()
            .filter(|e| e.action != Action::ToolCall && e.correlation_token == token)
            .count();
        assert_eq!(
            attributed, 2,
            "both the shell's and its child's open belong to the declared call"
        );
    }

    /// **An unknown parent does not erase a known one.**
    ///
    /// The sensor's drain gives an event `ppid = 0` when its process exited
    /// before the drain asked `/proc` (`docs/22` point 2). A later such event of
    /// a process whose parent an earlier event carried must not break the
    /// chain: read as a value, it cut `cat`'s link to the shell and left both of
    /// its opens unexplained.
    /// **The trace is in time order even when the WAL is not** (`docs/22`
    /// point 38): a declaration reaches the WAL after an open that happened
    /// later, and the written trace still parses, with the attribution the
    /// WAL order gave.
    #[test]
    fn entries_are_in_time_order_even_when_the_wal_is_not() {
        let events = vec![
            open(120, 100, 12_000, SNAPSHOT),
            declaration(101, 100, 10_000, 7),
            ended(102, 100, 20_000, 7),
        ];
        let recorded = from_events(&events);
        let offsets: Vec<u64> = recorded
            .trace
            .entries
            .iter()
            .map(|e| e.t_offset_us)
            .collect();
        assert!(offsets.windows(2).all(|w| w[0] <= w[1]), "{offsets:?}");
        assert_eq!(
            recorded.trace.summary.duration_us, 2,
            "the latest entry, 12 000 ns from the start"
        );
        let text = crate::trace::write(&recorded.trace);
        assert!(
            crate::trace::parse(&text).is_ok(),
            "the written trace does not parse back"
        );
        assert_ne!(
            recorded.trace.entries[1].correlation_token, 0,
            "the open after the declaration is still the call's"
        );
    }

    /// **A hook run through a shell still explains its tool** (`docs/22` point
    /// 28): Claude Code runs `sh -c '<hook>'`, so the declarer's parent is the
    /// hook shell and its grandparent the agent, and the tool's processes are
    /// the agent's children. Both tool opens are the call's; the hook shells'
    /// and the declarers' opens are the harness's.
    #[test]
    fn a_hook_run_through_a_shell_is_attributed() {
        let events = vec![
            open(110, 100, 9_000, "/bin/sh"),
            declaration(111, 110, 10_000, 7),
            open(120, 100, 11_000, SNAPSHOT),
            open(120, 100, 12_000, "/etc/hostname"),
            open(121, 120, 13_000, "/usr/lib/a.so"),
            open(112, 100, 19_000, "/bin/sh"),
            ended(113, 112, 20_000, 7),
        ];
        let recorded = from_events(&events);
        let token = |path: &str| {
            let i = events
                .iter()
                .position(|e| match e.payload() {
                    Some(Payload::File(f)) => &f.path[..usize::from(f.path_len)] == path.as_bytes(),
                    _ => false,
                })
                .unwrap();
            let action_index = events[..i]
                .iter()
                .filter(|e| e.outcome.decode() != Ok(Outcome::Completed))
                .count();
            recorded.trace.entries[action_index].correlation_token
        };
        assert_ne!(token("/etc/hostname"), 0, "the tool's own open");
        assert_ne!(token("/usr/lib/a.so"), 0, "the tool's child");
        assert_eq!(recorded.harness, 2, "the two hook shells' opens");
        assert_eq!(recorded.agent, 0);
        assert_eq!(recorded.unattributed, 2);
    }

    /// **A child born before the call is background** (`docs/22` point 28): a
    /// server the agent started at launch acts during a call, and its action is
    /// counted, never attributed.
    #[test]
    fn a_child_born_before_the_call_is_background() {
        let events = vec![
            open(130, 100, 5_000, "/srv/start"),
            declaration(101, 100, 10_000, 7),
            open(130, 100, 15_000, "/srv/during"),
            open(120, 100, 16_000, SNAPSHOT),
            ended(102, 100, 20_000, 7),
        ];
        let recorded = from_events(&events);
        assert_eq!(recorded.background, 1, "the server's open during the call");
        let tokens: Vec<u64> = recorded
            .trace
            .entries
            .iter()
            .map(|e| e.correlation_token)
            .collect();
        // [server before, declaration, server during, tool]
        assert_eq!(tokens[0], 0, "before any call: unexplained");
        assert_eq!(tokens[2], 0, "the server during the call: background");
        assert_ne!(tokens[3], 0, "the tool born in the call");
    }

    /// **A helper the agent spawns during a call is not the call's** (`docs/22`
    /// point 40): it never sources the tool's shell snapshot. The tool's opens
    /// before the snapshot, its loader's, are still the call's.
    #[test]
    fn a_child_born_during_a_call_without_the_tool_marker_is_unconfirmed() {
        let events = vec![
            declaration(101, 100, 10_000, 7),
            open(120, 100, 11_000, "/lib/libc.so.6"),
            open(120, 100, 12_000, SNAPSHOT),
            open(130, 100, 13_000, "/repo/.git/HEAD"),
            open(131, 130, 14_000, "/repo/.git/config"),
            ended(102, 100, 20_000, 7),
        ];
        let recorded = from_events(&events);
        let call = token_for(101, 10_000, 7);
        let tokens: Vec<u64> = recorded
            .trace
            .entries
            .iter()
            .map(|e| e.correlation_token)
            .collect();
        assert_eq!(tokens, vec![call, call, call, 0, 0]);
        assert_eq!((recorded.unconfirmed, recorded.unattributed), (2, 2));
        assert_eq!(recorded.background, 0);
    }

    /// The shell that writes the snapshot is not a tool's (`docs/22` point 40): the
    /// agent starts it during the first call, and it opens the same path.
    #[test]
    fn the_shell_that_writes_the_snapshot_is_unconfirmed() {
        let mut write = open(120, 100, 12_000, SNAPSHOT);
        // `O_WRONLY | O_CREAT | O_TRUNC`, and `O_APPEND` after: as recorded.
        write.payload.file.flags = 0o1101;
        let mut append = open(120, 100, 13_000, SNAPSHOT);
        append.payload.file.flags = 0o2101;
        let events = vec![
            declaration(101, 100, 10_000, 7),
            open(120, 100, 11_000, "/home/u/.profile"),
            write,
            append,
            open(130, 100, 14_000, SNAPSHOT),
            ended(102, 100, 20_000, 7),
        ];
        let recorded = from_events(&events);
        assert_eq!((recorded.unconfirmed, recorded.unattributed), (3, 3));
    }

    /// With several calls in flight only a tool shell is ambiguous: a helper is
    /// no call's, whichever were running (`docs/22` point 40).
    #[test]
    fn a_helper_beside_two_calls_is_unconfirmed_and_not_ambiguous() {
        let events = vec![
            declaration(101, 100, 10_000, 7),
            declaration(102, 100, 11_000, 9),
            open(103, 100, 20_000, SNAPSHOT),
            open(130, 100, 21_000, "/repo/.git/HEAD"),
        ];
        let recorded = from_events(&events);
        assert_eq!((recorded.ambiguous, recorded.unconfirmed), (1, 1));
    }

    /// **The trace depends on which actions share a path, and not on the paths**
    /// (`docs/20` point 11): the same recording with every path changed writes
    /// the same bytes.
    #[test]
    fn a_trace_says_nothing_about_a_path_but_which_actions_share_it() {
        let written = |a: &str, b: &str| {
            trace::write(
                &from_events(&[
                    declaration(101, 100, 10_000, 7),
                    open(120, 100, 11_000, a),
                    open(120, 100, 12_000, b),
                    open(120, 100, 13_000, a),
                ])
                .trace,
            )
        };
        let first = written("/etc/passwd", "/etc/hostname");
        assert_eq!(first, written("/srv/one", "/srv/two"));
        assert_ne!(first, written("/srv/one", "/srv/one"), "the control");
    }

    /// The snapshot sourced by the tool shell's child confirms the shell, and
    /// every process under it (`docs/22` point 40).
    #[test]
    fn the_marker_in_a_grandchild_confirms_its_agent_child() {
        let events = vec![
            declaration(101, 100, 10_000, 7),
            open(120, 100, 12_000, "/bin/sh"),
            open(121, 120, 13_000, SNAPSHOT),
            open(122, 120, 14_000, "/etc/hostname"),
            ended(102, 100, 20_000, 7),
        ];
        let recorded = from_events(&events);
        assert_eq!((recorded.unconfirmed, recorded.unattributed), (0, 0));
    }

    /// **The agent's own action is the agent's** (`docs/22` point 28): an
    /// in-process tool and the agent's housekeeping cannot be told apart.
    #[test]
    fn the_agents_own_open_is_counted_as_the_agent() {
        let events = vec![
            declaration(101, 100, 10_000, 7),
            open(100, 1, 15_000, "/repo/src/main.rs"),
            ended(102, 100, 20_000, 7),
        ];
        let recorded = from_events(&events);
        assert_eq!(recorded.agent, 1);
        assert_eq!(recorded.trace.entries[1].correlation_token, 0);
    }

    /// **A hook's own actions are the harness's** (`docs/22` point 23): the
    /// start hook's and the end hook's opens are unattributed and counted as
    /// such, while a child of the declaring process is still the call's.
    #[test]
    fn a_hooks_own_action_is_never_attributed() {
        let events = vec![
            declaration(101, 100, 10_000, 7),
            open(101, 100, 15_000, "/proc/self/maps"),
            open(105, 101, 16_000, "/child"),
            open(103, 100, 25_000, "/proc/self/maps"),
            ended(103, 100, 30_000, 7),
        ];
        let recorded = from_events(&events);
        let tokens: Vec<u64> = recorded
            .trace
            .entries
            .iter()
            .skip(1)
            .map(|e| e.correlation_token)
            .collect();
        assert_eq!(tokens[0], 0, "the start hook's own open");
        assert_ne!(tokens[1], 0, "the declaring process's child is the call's");
        assert_eq!(tokens[2], 0, "the end hook's own open");
        assert_eq!(recorded.harness, 2);
        assert_eq!(recorded.unattributed, 2);
    }

    #[test]
    fn an_unknown_parent_does_not_erase_a_known_one() {
        let events = vec![
            declaration(101, 100, 1_000_000, 4),
            open(102, 100, 1_100_000, SNAPSHOT),
            open(103, 102, 1_200_000, "/etc/hostname"),
            open(103, 0, 1_250_000, "/etc/passwd"),
            ended(104, 100, 1_300_000, 4),
        ];
        let recorded = from_events(&events);
        let token = token_for(101, 1_000_000, 4);
        let attributed = recorded
            .trace
            .entries
            .iter()
            .filter(|e| e.action != Action::ToolCall && e.correlation_token == token)
            .count();
        assert_eq!(attributed, 3, "every open inside the call is attributed");
    }

    /// **A pre-tool hook explains its sibling's actions.**
    ///
    /// The topology of a harness that runs `aisme declare` directly: the hook
    /// and the tool are two **children** of the agent, and the hook is never an
    /// ancestor of the process its tool spawns, so ancestry alone attributes
    /// nothing here and the agent rule does. Claude Code adds a hook shell
    /// between the agent and the declarer, covered by
    /// `a_hook_run_through_a_shell_is_attributed`.
    #[test]
    fn a_hooks_declaration_explains_the_actions_of_its_sibling() {
        let events = vec![
            // agent 100, hook 101 (child of 100), tool 102 (child of 100).
            declaration(101, 100, 10_000, 7),
            open(102, 100, 20_000, SNAPSHOT),
            ended(103, 100, 30_000, 7),
        ];
        let recorded = from_events(&events);

        let token = token_for(101, 10_000, 7);
        let actions: Vec<u64> = recorded
            .trace
            .entries
            .iter()
            .filter(|e| e.action != Action::ToolCall)
            .map(|e| e.correlation_token)
            .collect();
        assert_eq!(
            actions,
            vec![token],
            "the hook's declaration did not reach its sibling's action"
        );
        assert_eq!((recorded.unattributed, recorded.ambiguous), (0, 0));
    }

    /// **Two calls in flight make their siblings' actions ambiguous, not
    /// wrong.**
    ///
    /// Written so that "attribute to the most recent declaration" fails it:
    /// that rule would hand this action the second hook's token, and every
    /// summary count would still come out right. A guessed ground truth is
    /// worse than a marked one, because the correlator being measured will
    /// guess the same way and the agreement would be manufactured.
    #[test]
    fn two_calls_in_flight_make_a_siblings_action_ambiguous() {
        let events = vec![
            declaration(101, 100, 10_000, 7),
            declaration(102, 100, 11_000, 9),
            // A tool shell the agent spawned while both were running.
            open(103, 100, 20_000, SNAPSHOT),
        ];
        let recorded = from_events(&events);

        let entry = recorded
            .trace
            .entries
            .iter()
            .find(|e| e.action != Action::ToolCall)
            .expect("the action");
        assert_eq!(
            entry.correlation_token, 0,
            "an ambiguous action was given a token"
        );
        assert_ne!(
            entry.correlation_token,
            token_for(102, 11_000, 9),
            "the most recent declaration was guessed"
        );
        assert_eq!(
            (recorded.ambiguous, recorded.unattributed),
            (1, 0),
            "ambiguous and unexplained were collapsed, and they are different problems"
        );
    }

    /// Sequential calls are **not** ambiguous: the first ends before the second
    /// begins, so only one was ever in flight.
    ///
    /// This is the case the naive "more than one candidate" reading gets wrong —
    /// both declarations still match by timestamp, and only the end marker says
    /// the first is over.
    #[test]
    fn sequential_calls_are_attributed_exactly() {
        let events = vec![
            declaration(101, 100, 10_000, 7),
            ended(101, 100, 11_000, 7),
            declaration(102, 100, 12_000, 9),
            open(103, 100, 13_000, SNAPSHOT),
            ended(102, 100, 14_000, 9),
        ];
        let recorded = from_events(&events);

        let actions: Vec<u64> = recorded
            .trace
            .entries
            .iter()
            .filter(|e| e.action != Action::ToolCall)
            .map(|e| e.correlation_token)
            .collect();
        assert_eq!(
            actions,
            vec![token_for(102, 12_000, 9)],
            "a sequential pair was read as concurrent, or attributed to the wrong call"
        );
        assert_eq!((recorded.ambiguous, recorded.unattributed), (0, 0));
    }

    /// An action while **nothing** is running is unexplained, not attributed to
    /// the last call that finished.
    #[test]
    fn an_action_between_tool_calls_belongs_to_none_of_them() {
        let events = vec![
            declaration(101, 100, 10_000, 7),
            ended(101, 100, 11_000, 7),
            open(103, 100, 12_000, "/a"),
        ];
        let recorded = from_events(&events);
        assert_eq!(
            (recorded.unattributed, recorded.ambiguous),
            (1, 0),
            "an action after every call had ended was given one of their tokens"
        );
    }

    /// An end for a call that was never seen to start closes **nothing**.
    ///
    /// A hook that silently failed to fire its start would otherwise let its
    /// end close somebody else's call — and hooks silently not firing is a
    /// documented class, not a hypothetical.
    #[test]
    fn a_spurious_end_does_not_close_another_call() {
        let events = vec![
            declaration(101, 100, 10_000, 7),
            // An end for a call this recording never saw begin.
            ended(199, 100, 11_000, 12_345),
            open(103, 100, 12_000, SNAPSHOT),
        ];
        let recorded = from_events(&events);
        let actions: Vec<u64> = recorded
            .trace
            .entries
            .iter()
            .filter(|e| e.action != Action::ToolCall)
            .map(|e| e.correlation_token)
            .collect();
        assert_eq!(
            actions,
            vec![token_for(101, 10_000, 7)],
            "a stray end closed a call that was still running"
        );
    }

    /// An end is **not** a declaration: counting it as one would double every
    /// tool call and leave the recording thinking twice as many were in flight.
    #[test]
    fn an_end_is_not_counted_as_a_second_tool_call() {
        let events = vec![declaration(101, 100, 10_000, 7), ended(101, 100, 11_000, 7)];
        let recorded = from_events(&events);
        assert_eq!(
            recorded.trace.summary.tool_calls, 1,
            "the end was counted as a second tool call"
        );
    }

    /// **The test this module exists for.** Two tool calls run at once and
    /// their actions interleave; each action must be attributed by **ancestry**
    /// and not by which declaration was most recent.
    ///
    /// It is built so the obvious implementation fails it. At the moment the
    /// first tool call's action happens, the *most recent* declaration is the
    /// second one — so "attribute to the latest declaration" hands half of each
    /// tool call's work to the other, and every summary count still comes out
    /// right. A test that only checked the counts would pass with that defect
    /// in place.
    #[test]
    fn actions_are_attributed_by_ancestry_and_not_by_arrival_order() {
        let events = vec![
            declaration(100, 1, 10_000, 7),
            declaration(200, 1, 20_000, 9),
            // A child of the first tool call, acting after the second declared.
            open(101, 100, 30_000, "/a"),
            // A child of the second.
            open(201, 200, 31_000, "/b"),
            // A grandchild of the first: 102 -> 101 -> 100.
            open(102, 101, 32_000, "/c"),
        ];
        let recorded = from_events(&events);

        let first = token_for(100, 10_000, 7);
        let second = token_for(200, 20_000, 9);
        assert_ne!(first, second);

        let tokens: Vec<u64> = recorded
            .trace
            .entries
            .iter()
            .filter(|e| e.action != Action::ToolCall)
            .map(|e| e.correlation_token)
            .collect();
        assert_eq!(
            tokens,
            vec![first, second, first],
            "the third action is a grandchild of the first tool call, and the second \
             declaration is the more recent one — arrival order gets this backwards"
        );
        assert_eq!(recorded.unattributed, 0);
    }

    /// The token is **not** the `toolcall_id`.
    ///
    /// That id travels on the control socket, so an engine reading the replayed
    /// stream would see it — and a token the engine can see makes §4.6 measure
    /// a join rather than a correlator.
    #[test]
    fn the_ground_truth_token_is_not_a_value_the_engine_can_see() {
        let events = vec![declaration(100, 1, 10_000, 7), open(101, 100, 20_000, "/a")];
        let recorded = from_events(&events);
        for entry in &recorded.trace.entries {
            assert_ne!(
                entry.correlation_token, 7,
                "the declared toolcall_id reached the ground truth, so the engine could join on it"
            );
            assert_ne!(entry.correlation_token, 0);
        }
    }

    /// An action no declaration explains is kept, marked `0`, and **counted**.
    ///
    /// Dropping it would make a partial recording look complete, and a summary
    /// that §2.22 compares against would be short by exactly the actions nobody
    /// could explain.
    #[test]
    fn an_unexplained_action_is_zero_and_counted_rather_than_dropped() {
        let events = vec![
            declaration(100, 1, 10_000, 7),
            open(999, 0, 20_000, "/orphan"),
        ];
        let recorded = from_events(&events);
        assert_eq!(recorded.unattributed, 1);
        assert_eq!(
            recorded.trace.summary.file_reads, 1,
            "it is still an action"
        );
        let orphan = recorded
            .trace
            .entries
            .iter()
            .find(|e| e.action == Action::FileRead)
            .unwrap();
        assert_eq!(orphan.correlation_token, 0);
    }

    /// An event kind this format has no action for is counted, never dropped in
    /// silence.
    #[test]
    fn a_kind_with_no_action_is_counted_by_name() {
        let mut other = RawEvent::ZERO;
        other.kind = EventKind::ProcExit.into();
        other.tgid = 100;
        let events = vec![declaration(100, 1, 10_000, 7), other];
        let recorded = from_events(&events);
        assert_eq!(recorded.skipped.get("ProcExit"), Some(&1));
        assert_eq!(recorded.trace.entries.len(), 1, "only the declaration");
    }

    /// The round trip: what is written is what is read back.
    ///
    /// A recorder that lost the attribution would still produce a file that
    /// parses, so the assertion is on the tokens and the summary rather than on
    /// the parse succeeding.
    #[test]
    fn a_synthetic_trace_survives_being_written_and_read_back() {
        let made = synthesise(30);
        let text = trace::write(&made);
        let read = trace::parse(&text).expect("what we wrote must parse");
        assert_eq!(read.summary, made.summary);
        assert_eq!(read.entries.len(), made.entries.len());
        for (a, b) in read.entries.iter().zip(made.entries.iter()) {
            assert_eq!(a.correlation_token, b.correlation_token);
            assert_eq!(a.action, b.action);
            assert_eq!(a.t_offset_us, b.t_offset_us);
            assert_eq!(a.args_hash, b.args_hash);
        }
        // Deterministic: the same input gives the same bytes, which a committed
        // fixture and a hash both need.
        assert_eq!(text, trace::write(&synthesise(30)));
    }

    /// The synthetic session has §2.22's shape, because a synthetic trace of
    /// some other shape would exercise the code and calibrate nothing.
    #[test]
    fn the_synthetic_session_is_the_reference_workload_scaled() {
        let half_hour = synthesise(30);
        let reference = crate::trace::Summary::REFERENCE_PER_HOUR;
        assert_eq!(half_hour.summary.file_reads, reference.file_reads / 2);
        assert_eq!(half_hour.summary.file_writes, reference.file_writes / 2);
        assert_eq!(half_hour.summary.execs, reference.execs / 2);
        assert_eq!(
            half_hour.summary.https_requests,
            reference.https_requests / 2
        );
        assert_eq!(half_hour.summary.tool_calls, reference.tool_calls / 2);
    }
}
