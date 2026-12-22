// SPDX-License-Identifier: Apache-2.0
//! `WalSink`: the hot loop's durable end (`F2.WS.02`, `F1.RT.05`).
//!
//! The record format, the segment header and the replay reader live in
//! `aisme-core::wal`, which has no I/O by `A-01`. What lives here is the file:
//! opening a segment, appending to it, fsyncing it and rolling to the next one.
//! `forensicd` reads what this writes, by offset, which is `F2.WS.07`.
//!
//! **Durability is a policy, and the default keeps the disk off the hot loop**
//! (`ADR-13`, `F1.RT.05`). Under [`FsyncPolicy::Group`] the loop writes each
//! tick's batch to the page cache — microseconds — and a flusher thread syncs
//! whatever was written since its last sync, back to back, so syncs coalesce
//! under load and stop when idle. A crash loses at most what the flusher had
//! not yet synced; a clean stop syncs everything before the file closes; a
//! failed sync is returned by the next `append`, so the loop still stops on it.
//! Under [`FsyncPolicy::Tick`] each non-empty batch is fsynced on the loop
//! before the next tick: a crash loses at most one tick, and every tick waits
//! for the disk — measured at 17 ms on a host and 296 ms on a guest's fresh
//! disk, against a 1 ms budget (`docs/22` point 20).

use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use aisme_core::error::{Error, Result};
use aisme_core::policy::PolicyGeneration;
use aisme_core::sensor::{EventBatch, EventSink};
use aisme_core::wal::{self, SEGMENT_BYTES};
use aisme_ebpf_common::RAW_EVENT_SIZE;

/// How the WAL reaches the disk (`ADR-13`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsyncPolicy {
    /// Fsync every non-empty batch on the loop: a one-tick crash window, and
    /// a disk round trip in every tick.
    Tick,
    /// A flusher thread group-commits off the loop. The default.
    Group,
}

/// What the loop and the flusher share.
#[derive(Default)]
struct FlushState {
    /// The open segment. Replaced at each roll; shared, never cloned per sync.
    file: Option<std::sync::Arc<File>>,
    /// Written since the flusher's last sync.
    dirty: bool,
    /// The sink is closing.
    stop: bool,
    /// Syncs completed, for the tests.
    synced: u64,
    /// A failed sync, handed to the next `append`.
    failed: Option<String>,
}

type Flush = std::sync::Arc<(std::sync::Mutex<FlushState>, std::sync::Condvar)>;

/// Sync whatever was written since the last sync, until told to stop.
///
/// The lock is held only to read and clear the flags, never across the sync,
/// so the loop's `append` never waits for the disk.
fn flusher(flush: &Flush) {
    let (lock, ready) = &**flush;
    loop {
        let file = {
            let Ok(mut state) = lock.lock() else {
                return;
            };
            while !state.dirty && !state.stop {
                state = match ready.wait(state) {
                    Ok(state) => state,
                    Err(_) => return,
                };
            }
            // A stop ends here; anything still pending is synced by `Drop`
            // after the join, on the same file.
            if state.stop {
                return;
            }
            state.dirty = false;
            state.file.clone()
        };
        let Some(file) = file else {
            continue;
        };
        let result = file.sync_data();
        if let Ok(mut state) = lock.lock() {
            match result {
                Ok(()) => state.synced += 1,
                Err(e) => state.failed = Some(format!("wal fsync: {e}")),
            }
        }
    }
}

/// Appends events to a segment file, rolling when it is full.
pub struct WalSink {
    dir: PathBuf,
    file: File,
    /// Which segment is open; the file is `segment-<index>.wal`.
    index: u64,
    /// Bytes written to the open segment, header included.
    written: usize,
    /// The `seq` the next segment's header will declare as its first.
    next_seq: u64,
    /// The policy generation the header records, so a reader knows which
    /// policy was in force for the events in it.
    /// Shared with the control plane, and **read at each segment roll** rather
    /// than captured once. The loader publishes and then tells the daemon; a
    /// sink that had copied the value at startup would stamp `None` on every
    /// segment for the life of the process.
    generation: crate::ipc::GenerationCell,
    /// Reused across batches: a sink that allocated per tick would break the
    /// hot loop's invariant (`I-22`) from the far end.
    buf: Vec<u8>,
    /// Batches written: fsynced on the loop under `Tick`, handed to the
    /// flusher under `Group`.
    pub batches: u64,
    /// Events written.
    pub events: u64,
    /// Segments rolled.
    pub rolls: u64,
    /// The flusher, under `Group`; `None` under `Tick`.
    flush: Option<(Flush, std::thread::JoinHandle<()>)>,
}

impl WalSink {
    /// Open `dir`, starting a fresh segment.
    ///
    /// # Errors
    ///
    /// `Failed` with the path when the directory or the file cannot be made.
    pub fn create(
        dir: &Path,
        generation: Option<PolicyGeneration>,
        policy: FsyncPolicy,
    ) -> Result<WalSink> {
        std::fs::create_dir_all(dir)
            .map_err(|e| Error::failed(format!("wal dir {}: {e}", dir.display())))?;
        let mut sink = WalSink {
            dir: dir.to_path_buf(),
            // Replaced by `open_segment` before anything is written; a `File`
            // has no meaningful empty value, so the first one is opened here.
            file: Self::open_file(dir, 0)?,
            index: 0,
            written: 0,
            next_seq: 0,
            generation: std::sync::Arc::new(std::sync::Mutex::new(generation)),
            // One tick's worth of records, so a full batch is one `write_all`.
            buf: Vec::with_capacity(512 * RAW_EVENT_SIZE),
            batches: 0,
            events: 0,
            rolls: 0,
            flush: None,
        };
        sink.write_header()?;
        if policy == FsyncPolicy::Group {
            let flush: Flush = std::sync::Arc::default();
            if let Ok(mut state) = flush.0.lock() {
                state.file = Some(std::sync::Arc::new(sink.shared_file()?));
            }
            let theirs = std::sync::Arc::clone(&flush);
            let handle = std::thread::Builder::new()
                .name("aisme-wal-flush".to_owned())
                .spawn(move || flusher(&theirs))
                .map_err(|e| Error::failed(format!("wal flusher: {e}")))?;
            sink.flush = Some((flush, handle));
        }
        Ok(sink)
    }

    /// A second handle on the open segment, for the flusher.
    fn shared_file(&self) -> Result<File> {
        self.file
            .try_clone()
            .map_err(|e| Error::failed(format!("wal flusher handle: {e}")))
    }

    /// Syncs the flusher has completed, under `Group`.
    #[cfg(test)]
    fn synced(&self) -> Option<u64> {
        let (flush, _) = self.flush.as_ref()?;
        flush.0.lock().ok().map(|state| state.synced)
    }

    /// The path of segment `index` under `dir`.
    #[must_use]
    pub fn segment_path(dir: &Path, index: u64) -> PathBuf {
        dir.join(format!("segment-{index:012}.wal"))
    }

    fn open_file(dir: &Path, index: u64) -> Result<File> {
        let path = Self::segment_path(dir, index);
        OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&path)
            .map_err(|e| Error::failed(format!("wal segment {}: {e}", path.display())))
    }

    /// Write the current segment's header. Every segment starts with one, so a
    /// reader that opens any file knows the wire version, the schema hash and
    /// the policy generation before it reads a record.
    fn write_header(&mut self) -> Result<()> {
        // A poisoned lock is taken anyway: the alternative is refusing to open
        // a segment because a control-plane request panicked, which loses
        // events over a number.
        let told = match self.generation.lock() {
            Ok(g) => *g,
            Err(poisoned) => *poisoned.into_inner(),
        };
        let header = wal::SegmentHeader::local(self.index, self.next_seq, told);
        let bytes = header.encode();
        self.file
            .write_all(&bytes)
            .map_err(|e| Error::failed(format!("wal header: {e}")))?;
        self.written = bytes.len();
        Ok(())
    }

    /// Close the open segment and start the next one.
    fn roll(&mut self) -> Result<()> {
        // The finished segment is fsynced before the next is opened: a reader
        // that sees segment N+1 must be able to trust segment N is complete.
        self.file
            .sync_all()
            .map_err(|e| Error::failed(format!("wal fsync on roll: {e}")))?;
        self.index += 1;
        self.rolls += 1;
        self.file = Self::open_file(&self.dir, self.index)?;
        self.write_header()?;
        // The flusher follows the new segment. Rare — one roll per 64 MB — so
        // the allocation is outside the steady state `I-22` measures.
        if let Some((flush, _)) = &self.flush {
            let file = std::sync::Arc::new(self.shared_file()?);
            if let Ok(mut state) = flush.0.lock() {
                state.file = Some(file);
            }
        }
        Ok(())
    }

    /// The cell the control plane writes when the loader publishes.
    #[must_use]
    pub fn generation_cell(&self) -> crate::ipc::GenerationCell {
        std::sync::Arc::clone(&self.generation)
    }

    /// The segment file currently being appended to.
    #[must_use]
    pub fn current_segment(&self) -> PathBuf {
        Self::segment_path(&self.dir, self.index)
    }
}

impl EventSink for WalSink {
    fn append(&mut self, batch: &EventBatch) -> Result<()> {
        let events = batch.as_slice();
        if events.is_empty() {
            // Nothing to write, and nothing to fsync: an empty tick must not
            // cost a disk round trip, or an idle daemon would fsync forever.
            return Ok(());
        }
        if self.written + events.len() * RAW_EVENT_SIZE > SEGMENT_BYTES {
            self.roll()?;
        }
        self.buf.clear();
        for event in events {
            wal::append(&mut self.buf, event);
        }
        self.file
            .write_all(&self.buf)
            .map_err(|e| Error::failed(format!("wal append: {e}")))?;
        match &self.flush {
            // Off the loop: mark the segment dirty and wake the flusher. A
            // sync that failed since the last append is returned here, so the
            // loop stops on it exactly as it did when the sync was its own.
            Some((flush, _)) => {
                let (lock, ready) = &**flush;
                let mut state = lock
                    .lock()
                    .map_err(|_| Error::failed("wal flusher: a holder panicked"))?;
                if let Some(failed) = state.failed.take() {
                    return Err(Error::failed(failed));
                }
                state.dirty = true;
                ready.notify_one();
            }
            // Per batch, which is per tick: the one-tick crash window.
            None => self
                .file
                .sync_all()
                .map_err(|e| Error::failed(format!("wal fsync: {e}")))?,
        }
        self.written += self.buf.len();
        self.batches += 1;
        self.events += events.len() as u64;
        if let Some(last) = events.last() {
            self.next_seq = last.seq.saturating_add(1);
        }
        Ok(())
    }
}

impl Drop for WalSink {
    /// Stop the flusher and sync once more, so a clean stop is as durable as a
    /// per-tick sync whatever the policy.
    fn drop(&mut self) {
        if let Some((flush, handle)) = self.flush.take() {
            if let Ok(mut state) = flush.0.lock() {
                state.stop = true;
            }
            flush.1.notify_one();
            let _ = handle.join();
            // `Drop` cannot return an error, so it says one: a sync that failed
            // after the last `append`, or this last one, means the newest
            // events may not be on the disk, and a silent stop would claim
            // they are.
            if let Some(failed) = flush
                .0
                .lock()
                .ok()
                .and_then(|mut state| state.failed.take())
            {
                eprintln!(
                    "wal: {failed}; events written since the last good sync may not be durable"
                );
            }
            if let Err(e) = self.file.sync_all() {
                eprintln!("wal: final fsync failed: {e}; the last events may not be durable");
            }
        }
    }
}

#[cfg(test)]
// A panic is the failure report in a test; the daemon's code stays denied.
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use aisme_ebpf_common::{EventKind, RawEvent};

    fn tmpdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("aisme-wal-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn batch_of(seqs: &[u64]) -> EventBatch {
        let mut batch = EventBatch::with_capacity(seqs.len().max(1));
        for seq in seqs {
            let mut event = RawEvent::ZERO;
            event.kind = EventKind::FileOpen.into();
            event.seq = *seq;
            batch.push(event).unwrap();
        }
        batch
    }

    /// What the sink writes, the core's own reader reads back — the same
    /// records, in order. Anything less means the two halves of the WAL agree
    /// only by inspection.
    #[test]
    fn what_the_sink_writes_the_replayer_reads_back() {
        let dir = tmpdir("roundtrip");
        let mut sink = WalSink::create(&dir, Some(PolicyGeneration(7)), FsyncPolicy::Tick).unwrap();
        sink.append(&batch_of(&[1, 2, 3])).unwrap();
        sink.append(&batch_of(&[4, 5])).unwrap();

        let bytes = std::fs::read(sink.current_segment()).unwrap();
        let header = wal::SegmentHeader::decode(&bytes).unwrap();
        header
            .readable()
            .expect("this binary can read what it wrote");
        assert_eq!(header.generation, Some(PolicyGeneration(7)));

        // A segment opened before any publication says it does not know, and
        // decodes as unknown rather than as generation 0 — the two are
        // different answers and a forensic reader needs them to stay different.
        let unknown = aisme_core::wal::SegmentHeader::local(1, 0, None);
        let decoded = aisme_core::wal::SegmentHeader::decode(&unknown.encode()).unwrap();
        assert_eq!(decoded.generation, None);
        assert_ne!(decoded.generation, Some(PolicyGeneration(0)));

        let mut out = Vec::new();
        let resume = wal::replay(&bytes, wal::SEGMENT_HEADER_SIZE, &mut out).unwrap();
        assert_eq!(
            out.iter().map(|e| e.seq).collect::<Vec<_>>(),
            [1, 2, 3, 4, 5],
            "every record, in the order it was appended"
        );
        assert_eq!(
            resume.next_offset,
            bytes.len(),
            "the reader consumed all of it"
        );
        assert!(
            resume.torn.is_none(),
            "a fsynced batch is never a torn tail"
        );
        assert_eq!(sink.events, 5);
        assert_eq!(sink.batches, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// **Group commit keeps the loop off the disk and loses nothing on a clean
    /// stop** (`docs/22` point 20, `ADR-13`). The flusher syncs what was
    /// appended, follows the segment across a roll, and after the sink closes
    /// both segments replay every event.
    #[test]
    fn a_group_commit_is_synced_before_the_sink_closes() {
        let dir = tmpdir("group");
        let mut sink = WalSink::create(&dir, None, FsyncPolicy::Group).unwrap();
        sink.append(&batch_of(&[1, 2, 3])).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while sink.synced() == Some(0) && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(
            sink.synced().unwrap() >= 1,
            "the flusher synced nothing in 5 s"
        );
        sink.roll().unwrap();
        sink.append(&batch_of(&[4])).unwrap();
        drop(sink);

        let seqs = |index| {
            let bytes = std::fs::read(WalSink::segment_path(&dir, index)).unwrap();
            let mut out = Vec::new();
            wal::replay(&bytes, wal::SEGMENT_HEADER_SIZE, &mut out).unwrap();
            out.iter().map(|e| e.seq).collect::<Vec<_>>()
        };
        assert_eq!(seqs(0), [1, 2, 3]);
        assert_eq!(seqs(1), [4], "the batch after the roll reached its segment");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Under `Tick` there is no flusher: every batch is synced on the loop.
    #[test]
    fn the_tick_policy_still_syncs_inline() {
        let dir = tmpdir("tick");
        let mut sink = WalSink::create(&dir, None, FsyncPolicy::Tick).unwrap();
        sink.append(&batch_of(&[1])).unwrap();
        sink.append(&batch_of(&[2])).unwrap();
        assert_eq!(sink.synced(), None, "no flusher under Tick");
        assert_eq!(sink.batches, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An empty tick costs no disk round trip. An idle daemon fsyncing on every
    /// tick would spend its budget on nothing.
    #[test]
    fn an_empty_batch_writes_nothing_and_does_not_fsync() {
        let dir = tmpdir("empty");
        let mut sink = WalSink::create(&dir, Some(PolicyGeneration(1)), FsyncPolicy::Tick).unwrap();
        let before = std::fs::metadata(sink.current_segment()).unwrap().len();
        sink.append(&batch_of(&[])).unwrap();
        let after = std::fs::metadata(sink.current_segment()).unwrap().len();
        assert_eq!(before, after, "the header and nothing else");
        assert_eq!(sink.batches, 0, "an empty tick is not a batch");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every segment opens with a header, so a reader that picks up any file
    /// knows the wire version, the schema hash and the policy generation before
    /// it reads a record.
    #[test]
    fn a_rolled_segment_starts_with_its_own_header_and_the_next_seq() {
        let dir = tmpdir("roll");
        let mut sink = WalSink::create(&dir, Some(PolicyGeneration(3)), FsyncPolicy::Tick).unwrap();
        sink.append(&batch_of(&[10, 11])).unwrap();
        sink.roll().unwrap();
        sink.append(&batch_of(&[12])).unwrap();

        assert_eq!(sink.rolls, 1);
        let first = std::fs::read(WalSink::segment_path(&dir, 0)).unwrap();
        let second = std::fs::read(WalSink::segment_path(&dir, 1)).unwrap();
        let h0 = wal::SegmentHeader::decode(&first).unwrap();
        let h1 = wal::SegmentHeader::decode(&second).unwrap();
        assert_eq!(h0.first_seq, 0);
        assert_eq!(
            h1.first_seq, 12,
            "the new segment declares the seq it starts at, not zero"
        );
        assert_eq!(
            h1.generation,
            Some(PolicyGeneration(3)),
            "the policy carries over"
        );

        let mut out = Vec::new();
        wal::replay(&second, wal::SEGMENT_HEADER_SIZE, &mut out).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].seq, 12);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
