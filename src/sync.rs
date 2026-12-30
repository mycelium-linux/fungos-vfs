//! Anti-entropy between two stores.
//!
//! The op log already records who wrote, when, in what order, against which
//! head, and for which worktree. This module is what uses that to move work
//! between stores, and it is deliberately transport-free: a peer session hands
//! ops and bytes back and forth in memory so the protocol can be tested without
//! a network, and Unibus becomes a carrier rather than the design.
//!
//! Three failures matter, and each has one answer here:
//!
//! - **Duplicates.** A sender that retries must not apply an op twice. Every
//!   applied remote op is recorded by `(origin, hlc)`, which is what the cursor
//!   is built from, so a second delivery is recognised before any work is done.
//! - **Divergence.** An op carries the head it was written against. If the
//!   receiver's head has moved, applying it would discard the intervening
//!   write, so the op is reported as diverged instead — never merged silently.
//! - **Missing content.** An op names content the receiver may not hold. The
//!   receiver asks for it by content id, and what arrives is verified against
//!   that id before it is stored, so a corrupted transfer cannot poison the
//!   store.
//! - **Truncation.** A log that only ever grows is a log that eventually takes
//!   longer to scan than the work it describes, so rows older than a cutoff are
//!   dropped. Dropping them is the easy half. The honest half is that a peer
//!   whose cursor now sits behind what was dropped can no longer be caught up
//!   from the log at all: the ops that would have filled its gap are exactly
//!   the ones that are gone. Such a peer is told so and handed a snapshot of
//!   the live namespace at a watermark instead of a short delta it would have
//!   no way to recognise as short.
//!
//! The horizon is a watermark, not a set of operations. It says "nothing at or
//! below this clock is still here", which is enough to recognise a redelivery
//! and enough to know when to snapshot; it is not a claim about every op that
//! ever passed below it. This store does not persist its last clock reading — it
//! restarts from the wall clock — so a clock that steps back across a restart
//! can put a later op underneath a horizon it has already passed. Persisting the
//! reading is the fix, and it belongs to the clock rather than to compaction.
//!
//! It is also capped by any divergence this store is still holding. A diverged
//! op records no receipt, so the horizon is the only thing that could still
//! turn away its next offer — which means the horizon must never reach it, or a
//! retried write would come back as a duplicate of a write this store does not
//! have. Compaction therefore stops short of the earliest unresolved divergence
//! for a store and leaves the rows above it in place. That is the cost, and it
//! is the right one to pay: an unresolved divergence is unfinalised state, and
//! a log that stays too long is a smaller problem than a write that disappears.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::{ContentId, Hlc, Hydration, SyncOpKind, Vfs, VfsError, normalize_path, vfs::now_ms};

/// Attribution for versions that arrived as wholesale state rather than as an
/// authored op. A snapshot does not say who wrote each path, and inventing an
/// author would be worse than saying plainly that nobody is named.
const SNAPSHOT_ACTOR: &str = "snapshot";

/// The highest clock reading this store has seen from each peer store.
///
/// Sending this to a peer is the whole request: "tell me what happened after
/// these points". It is per store rather than a single number because two
/// devices advancing independently produce interleaved clocks that no single
/// high-water mark describes.
///
/// Keyed by (store, origin), encoded `store\u{1}origin` in the one map the
/// wire already carries, so the message format does not change. Store alone
/// is not an identity across hosts: the store id is a hash of the root path,
/// so the same desktop at the same path on two hosts shares it, and a local
/// write then covered peer ops at or below its clock that were never
/// received. Origin alone is not one either: two stores on one host share
/// it. A bare `store` key is the legacy form and is a wildcard for that
/// store; it is only produced from applied receipts written before origin
/// was recorded (and from horizons), never from local queue rows. An old
/// peer receiving composite keys finds no bare-store entry and resends;
/// duplicate receipts absorb that, so mixed versions degrade to resends,
/// never to loss.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncCursor {
    seen: BTreeMap<String, Hlc>,
}

impl SyncCursor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, origin: &str) -> Option<Hlc> {
        self.seen.get(origin).copied()
    }

    pub fn observe(&mut self, origin: &str, hlc: Hlc) {
        let entry = self.seen.entry(origin.to_string()).or_default();
        if hlc > *entry {
            *entry = hlc;
        }
    }

    /// Record having seen `store`'s ops from one origin host only.
    pub fn observe_origin(&mut self, store: &str, origin: &str, hlc: Hlc) {
        self.observe(&cursor_key(store, origin), hlc);
    }

    pub fn origins(&self) -> impl Iterator<Item = (&str, Hlc)> {
        self.seen
            .iter()
            .map(|(origin, hlc)| (origin.as_str(), *hlc))
    }

    /// Whether this peer has seen nothing at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Whether `op` is already covered by this cursor: same store and same
    /// origin at or past its clock, or a legacy bare-store wildcard (applied
    /// receipts from before origin was recorded, and horizons).
    pub fn covers(&self, op: &crate::SyncOp) -> bool {
        self.get(&cursor_key(&op.store, &op.origin))
            .is_some_and(|hlc| hlc >= op.hlc)
            || self.get(&op.store).is_some_and(|hlc| hlc >= op.hlc)
    }
}

/// The composite cursor/horizon key for one (store, origin) pair.
pub(crate) fn cursor_key(store: &str, origin: &str) -> String {
    format!("{store}\u{1}{origin}")
}

/// The store part of a cursor/horizon key, composite or legacy bare.
pub(crate) fn cursor_key_store(key: &str) -> &str {
    key.split('\u{1}').next().unwrap_or(key)
}

/// Whether a horizon map covers `op`: its exact (store, origin) entry, or a
/// legacy bare-store horizon, which claims every origin below it was dropped.
fn horizon_covers(horizons: &BTreeMap<String, Hlc>, op: &crate::SyncOp) -> bool {
    horizons
        .get(&cursor_key(&op.store, &op.origin))
        .is_some_and(|hlc| *hlc >= op.hlc)
        || horizons.get(&op.store).is_some_and(|hlc| *hlc >= op.hlc)
}

/// Whether `cursor` sits below `horizons` for any store it names.
///
/// One store behind is all it takes: the log has a gap the peer would fall
/// into, and no page of it can close that gap.
fn behind_horizon(cursor: &SyncCursor, horizons: &BTreeMap<String, Hlc>) -> bool {
    cursor.origins().any(|(key, seen)| {
        // Exact key, or a legacy bare-store horizon over a composite cursor
        // entry: both claim ops the cursor has not reached were dropped.
        horizons.get(key).is_some_and(|hlc| *hlc > seen)
            || horizons
                .get(cursor_key_store(key))
                .is_some_and(|hlc| *hlc > seen)
    })
}

/// The version of the whole-message exchange: one `SyncRequest` in, one
/// `SyncResponse` out, each a single JSON document.
///
/// This is the format ssh carries, and it stays the format ssh carries: an ssh
/// pipe is one stdin and one stdout, so it has no way to interleave the frames
/// [`crate::stream`] uses and no way to resume a transfer that was cut off. The
/// number is stated rather than assumed so a peer that speaks the framed format
/// fails with an error that says so, instead of in a deserialiser.
pub const MESSAGE_VERSION: u16 = 1;

fn message_version() -> u16 {
    MESSAGE_VERSION
}

/// The default for a peer that predates `content`: it wants the bytes.
fn wants_content() -> bool {
    true
}

/// A sync request, as it travels.
///
/// The wire is deliberately plain: a carrier only has to move these bytes, so
/// ssh today and a peer session later are the same protocol over a different
/// pipe.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SyncRequest {
    /// The whole-message wire this request is written in.
    #[serde(default = "message_version")]
    pub version: u16,
    pub cursor: SyncCursor,
    pub limit: usize,
    /// Whether the answer should carry the bytes its ops name.
    ///
    /// A machine that is going to read everything it holds wants them. One that
    /// holds a copy it may never open wants the names and sizes, so the entry
    /// can be a placeholder and the bytes can be asked for when a file is
    /// actually touched. Defaults to `true` so a peer that has never heard of
    /// this field keeps getting what it always got.
    #[serde(default = "wants_content")]
    pub content: bool,
    /// Whether the requester holds nothing and wants this store's state rather
    /// than a delta of it.
    ///
    /// An empty cursor cannot say this. [`answer_sync`](crate::Vfs::answer_sync)
    /// reads an empty cursor as "start at the beginning of the log", and the log
    /// is not the namespace, so a store whose writes were all acknowledged answers
    /// such a peer with nothing and the peer stays empty. The requester is the
    /// only side that knows it is new. Defaults to `false` so a peer that has
    /// never heard of this field gets what it always got.
    #[serde(default)]
    pub state: bool,
}

impl SyncRequest {
    pub fn new(cursor: SyncCursor, limit: usize) -> Self {
        Self {
            version: MESSAGE_VERSION,
            cursor,
            limit,
            content: true,
            state: false,
        }
    }

    /// A request for the state itself: what a peer that holds nothing asks for.
    #[must_use]
    pub fn state(cursor: SyncCursor, limit: usize) -> Self {
        Self {
            state: true,
            ..Self::new(cursor, limit)
        }
    }
}

/// A responder's answer, with the content the requester cannot supply itself.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SyncResponse {
    pub ops: Vec<crate::SyncOp>,
    /// Present instead of a delta when the requester's cursor is behind this
    /// store's horizon: the ops the requester is missing were dropped, so the
    /// live state is the only complete answer left.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<Snapshot>,
    pub content: Vec<ContentBlob>,
    /// Ops (or, for a snapshot whose content exceeded the byte budget,
    /// entries) held back by the content byte budget. The receiver applies
    /// what arrived; its advanced cursor makes the next pull continue where
    /// this one stopped. Absent when nothing was held back, so an old peer
    /// sees the message it always saw.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub remaining: usize,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

/// Raw content bytes one whole-message answer may carry. Content travels
/// hex-encoded, so this bounds the message at about twice this; the point
/// is that serving a delta never materialises an unbounded namespace in RAM
/// (a 289-op personal delta was 4.83 GB against a 2 GB serve cap).
pub(crate) const MAX_SYNC_CONTENT_BYTES: u64 = 128 * 1024 * 1024;

/// How many leading ops fit `budget`, given each op's new-content cost.
/// The first op always fits: refusing it would stall the delta forever on
/// one large blob, and one blob is bounded by what a single write held.
fn budget_prefix(costs: &[u64], budget: u64) -> usize {
    let mut spent = 0u64;
    for (index, cost) in costs.iter().enumerate() {
        if index > 0 && spent.saturating_add(*cost) > budget {
            return index;
        }
        spent = spent.saturating_add(*cost);
    }
    costs.len()
}

/// The live namespace, for a peer that cannot be caught up from the log.
///
/// Deliberately not stored anywhere. A stored snapshot would be a second copy
/// of the state that could drift from the first, and a watermark recorded
/// beside it would then describe a state that no longer exists. Read at shoot
/// time, the entries and the watermark are the same instant by construction.
///
/// Entries name content by id rather than carrying bytes: the blobs travel the
/// same verified path ops already use, so a snapshot cannot smuggle in content
/// that does not match its name.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Snapshot {
    /// One entry per live path.
    pub entries: Vec<SnapshotEntry>,
    /// Everything this store had seen when the entries were read, per store.
    /// A receiver adopts this as its horizon: below it, the entries are the
    /// state; above it, the log still has the ops.
    pub watermark: SyncCursor,
}

/// The identity of one snapshot transfer.
///
/// A digest of the snapshot's watermark and of every entry in it, never a random
/// id and never a value the peer has to remember. A receiver that was cut off
/// sends this back; the sender recomputes it from its own store and compares, so
/// "continue where I left off" is only honoured when the state on both ends is
/// still the one the first attempt described. A store that changed in the
/// meantime produces a different session, and the receiver starts from zero
/// instead of splicing two different states together.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionId(pub String);

impl std::fmt::Display for SessionId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// What one exchange cost, whichever carrier moved it.
///
/// Reported rather than logged because the numbers are the point: a snapshot's
/// wire size should be about the content in it, and an exchange that resumed
/// should cost less than one that started over.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TransferReport {
    /// Set when this exchange streamed a snapshot, absent for a delta.
    pub session: Option<SessionId>,
    /// Bytes the carrier moved, counted at the frame boundary.
    pub bytes: u64,
    /// Snapshot entries applied, or ops, depending on what the answer was.
    pub entries: u64,
    /// Content bytes those entries carried.
    pub content_bytes: u64,
    /// Entries an earlier, interrupted attempt had already delivered and this
    /// one did not have to send again.
    pub resumed_from: u64,
    /// Connections this exchange took.
    pub attempts: u32,
}

impl Snapshot {
    /// This snapshot's transfer identity; see [`SessionId`].
    pub fn session(&self) -> SessionId {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"fungos-vfs snapshot session\0");
        for (store, hlc) in self.watermark.origins() {
            hasher.update(store.as_bytes());
            hasher.update(&[0]);
            hasher.update(&hlc.ms.to_be_bytes());
            hasher.update(&hlc.counter.to_be_bytes());
            hasher.update(&[0xff]);
        }
        for entry in &self.entries {
            hasher.update(entry.path.as_bytes());
            hasher.update(&[0]);
            hasher.update(&[match entry.kind {
                SnapshotKind::File => b'f',
                SnapshotKind::Directory => b'd',
            }]);
            hasher.update(
                entry
                    .content_id
                    .as_ref()
                    .map_or("", |id| id.0.as_str())
                    .as_bytes(),
            );
            hasher.update(&[0]);
            hasher.update(entry.media_type.as_deref().unwrap_or("").as_bytes());
            hasher.update(&[0xff]);
        }
        SessionId(hasher.finalize().to_hex().to_string())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnapshotEntry {
    pub path: String,
    pub kind: SnapshotKind,
    /// The blob this path holds. Absent for a directory, which has no content
    /// of its own — it exists so an empty directory survives the trip.
    pub content_id: Option<ContentId>,
    /// Carried because a media type is namespace metadata, not something the
    /// bytes imply: a snapshot that dropped it would silently retype every
    /// file it restored.
    pub media_type: Option<String>,
    /// The size the sender holds. A metadata-only snapshot has no bytes to
    /// measure, so the receiver still gets the size it will later fetch.
    #[serde(default)]
    pub size: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotKind {
    File,
    Directory,
}

/// What one compaction pass dropped, and where the log now starts.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CompactionReport {
    /// Rows strictly older than this clock reading were eligible to be dropped.
    pub cutoff_ms: i64,
    /// Outbound ops dropped, per store.
    pub dropped_ops: BTreeMap<String, u64>,
    /// Applied-op receipts dropped, per store.
    pub dropped_receipts: BTreeMap<String, u64>,
    /// Stores where the pass stopped short of the cutoff because an unresolved
    /// divergence sits below it, with the reading that held it back. Empty when
    /// nothing is pinned, which is the answer to "why is the log still here?".
    pub pinned: BTreeMap<String, Hlc>,
    /// Divergences forgotten because their bytes were already on disk, per
    /// store. A forgotten divergence no longer pins the log: what it cost was
    /// disk, paid at the moment of refusal, and that cost is still there.
    pub expired_divergences: BTreeMap<String, u64>,
    /// The horizon per store after this pass: the highest reading this store
    /// no longer keeps. Reported even when nothing was dropped, so a caller
    /// can see the point a peer would have to be behind to get a snapshot.
    pub horizons: BTreeMap<String, Hlc>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContentBlob {
    pub id: String,
    /// Hex, not base64: this crate has no encoder and hex needs no dependency.
    pub data: String,
}

impl ContentBlob {
    pub fn from_bytes(id: &ContentId, bytes: &[u8]) -> Self {
        Self {
            id: id.to_string(),
            data: hex_encode(bytes),
        }
    }

    pub fn decode(&self) -> Result<Vec<u8>, VfsError> {
        hex_decode(&self.data)
    }
}

/// What happened to one remote op.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyOutcome {
    /// The write landed here.
    Applied,
    /// Already applied; nothing to do.
    Duplicate,
    /// The head moved under the op, so applying it would discard that write.
    Diverged,
    /// A whole state replaced this store's namespace instead of a delta.
    Snapshot,
}

/// An op this store refused because the head had moved, and has not resolved.
///
/// Kept rather than forgotten so that compaction knows where it must stop. The
/// record is what distinguishes a write this store deliberately deferred from
/// one it never saw, and only the second is safe to compact away.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Divergence {
    pub store: String,
    pub hlc: Hlc,
    /// The path the op wanted to write, so the record can be explained.
    pub path: String,
    pub detected_at_ms: i64,
}

impl Divergence {
    /// Where the refused op's bytes were kept.
    ///
    /// Derived rather than stored: the name is a function of the path, the
    /// store and the moment the refusal was detected, so there is no second
    /// copy of the fact to keep in step with this one.
    #[must_use]
    pub fn copy_path(&self) -> String {
        conflict_path(&self.path, &self.store, self.detected_at_ms)
    }
}

/// Name for the visible copy of a write that was refused.
///
/// Deliberately in the same directory and not hidden: a divergence costs disk
/// so that it does not cost the log, and a cost nobody can see is one nobody
/// manages. The name is Drive's conflicted-copy shape rather than a hashed
/// path, because the person who has to decide between the two files is a
/// person, not a program.
#[must_use]
pub fn conflict_path(path: &str, store: &str, detected_at_ms: i64) -> String {
    let (parent, name) = match path.rfind('/') {
        Some(index) => (&path[..index], &path[index + 1..]),
        None => ("", path),
    };
    // A leading dot is part of the name, not an extension separator: `.env`
    // does not have the extension `env`.
    let (stem, extension) = match name.rfind('.') {
        Some(index) if index > 0 => (&name[..index], &name[index..]),
        _ => (name, ""),
    };
    let copy = format!(
        "{stem} (diverged from {store} {}){extension}",
        utc_date(detected_at_ms)
    );
    if parent.is_empty() {
        copy
    } else {
        format!("{parent}/{copy}")
    }
}

/// `YYYY-MM-DD` in UTC from a Unix timestamp in milliseconds.
///
/// No date library: the crate has none, and the copy's name needs a day, not a
/// timezone database. Civil-from-days is the standard conversion (Howard
/// Hinnant's algorithm), which is short enough to verify by reading it.
fn utc_date(ms: i64) -> String {
    let days = ms.div_euclid(86_400_000);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    format!("{year:04}-{month:02}-{day:02}")
}

/// One store's answer to a sync request.
pub struct SyncBatch {
    pub ops: Vec<crate::SyncOp>,
    /// Content the sender must be asked for before these ops can be applied.
    pub missing_content: Vec<ContentId>,
    /// Set when `ops` is empty because a delta would have had a hole in it.
    pub snapshot: Option<Snapshot>,
}

impl Vfs {
    /// Build the answer a carrier sends back: the ops the requester lacks, and
    /// the bytes they carry.
    ///
    /// This is the whole-message exchange, for a carrier with one pipe and no
    /// way to resume. It materialises the answer as one value, which is why a
    /// snapshot that goes through here is bounded by what a single message can
    /// be; [`crate::stream`] is the framed path that does not.
    pub fn serve_sync(&mut self, request: &SyncRequest) -> Result<SyncResponse, VfsError> {
        if request.version != MESSAGE_VERSION {
            return Err(VfsError::Transport(format!(
                "peer speaks sync wire version {}, this store speaks {MESSAGE_VERSION}",
                request.version
            )));
        }
        let batch = if request.state {
            self.answer_state()?
        } else {
            self.answer_sync(&request.cursor, request.limit)?
        };
        self.pack_content(batch, request.content)
    }

    /// Attach the bytes a batch names, each blob once.
    ///
    /// One blob may serve several paths, and a snapshot names every path it
    /// has: sending the same bytes twice would make the answer grow with
    /// the namespace rather than with the content in it.
    pub(crate) fn pack_content(
        &self,
        batch: SyncBatch,
        with_content: bool,
    ) -> Result<SyncResponse, VfsError> {
        self.pack_content_budget(batch, with_content, MAX_SYNC_CONTENT_BYTES)
    }

    fn pack_content_budget(
        &self,
        batch: SyncBatch,
        with_content: bool,
        budget: u64,
    ) -> Result<SyncResponse, VfsError> {
        // Every op leaves with the size and media type of the path it names, so
        // a receiver that was told not to take the bytes can still write an
        // entry that describes the file it will hydrate later.
        let SyncBatch {
            mut ops,
            snapshot,
            missing_content: _,
        } = batch;
        for op in &mut ops {
            if let Ok(Some(entry)) = self.file(&op.path) {
                op.size = Some(entry.size);
                op.media_type = Some(entry.media_type);
            }
        }
        if !with_content {
            return Ok(SyncResponse {
                ops,
                snapshot,
                content: Vec::new(),
                remaining: 0,
            });
        }
        // Size every blob from metadata before reading any of them: deciding
        // what fits must not itself load the namespace into RAM.
        let blob_size = |id: &ContentId| self.blobs.size(id).unwrap_or(0);
        let mut remaining = 0usize;
        if let Some(snapshot) = &snapshot {
            // A snapshot is all-or-nothing state; it cannot be paged by
            // truncating entries. Over budget it travels as names only:
            // a placeholder receiver installs entries and hydrates on
            // fetch, a content receiver refuses typed (NotHydrated)
            // instead of the sender OOMing.
            let mut seen: BTreeSet<&ContentId> = BTreeSet::new();
            let mut total = 0u64;
            for entry in &snapshot.entries {
                if let Some(id) = &entry.content_id
                    && seen.insert(id)
                {
                    total = total.saturating_add(entry.size.max(blob_size(id)));
                }
            }
            if total > budget {
                return Ok(SyncResponse {
                    ops,
                    remaining: snapshot.entries.len(),
                    snapshot: Some(snapshot.clone()),
                    content: Vec::new(),
                });
            }
        } else {
            // Page the delta: keep the longest op prefix whose unique new
            // content fits the budget, hold the rest for the next pull.
            let mut seen: BTreeSet<&ContentId> = BTreeSet::new();
            let mut costs = Vec::with_capacity(ops.len());
            for op in &ops {
                let cost = match &op.content_id {
                    Some(id) if seen.insert(id) => blob_size(id).max(op.size.unwrap_or(0)),
                    _ => 0,
                };
                costs.push(cost);
            }
            let keep = budget_prefix(&costs, budget);
            remaining = ops.len() - keep;
            ops.truncate(keep);
        }
        let content = {
            let mut wanted: BTreeSet<&ContentId> = BTreeSet::new();
            wanted.extend(ops.iter().filter_map(|op| op.content_id.as_ref()));
            if let Some(snapshot) = &snapshot {
                wanted.extend(
                    snapshot
                        .entries
                        .iter()
                        .filter_map(|entry| entry.content_id.as_ref()),
                );
            }
            let mut content = Vec::new();
            for content_id in wanted {
                // Read by content id, not by path: the path may have moved on since
                // the op was written, but the blob it names has not.
                match self.content(content_id) {
                    Ok(bytes) => content.push(ContentBlob::from_bytes(content_id, &bytes)),
                    Err(_) => continue,
                }
            }
            content
        };
        Ok(SyncResponse {
            ops,
            snapshot,
            content,
            remaining,
        })
    }

    /// Apply a response, returning one outcome per op in order.
    ///
    /// A response that carries a snapshot yields a single `Snapshot` outcome
    /// and no per-op outcomes: the state was replaced, not replayed.
    pub fn apply_sync(&mut self, response: &SyncResponse) -> Result<Vec<ApplyOutcome>, VfsError> {
        self.apply_sync_with(response, false)
    }

    /// Apply a response, writing placeholders for ops whose bytes were not sent.
    ///
    /// A peer that asked for names without content gets entries it can list,
    /// stat and later `fetch`. `apply_sync` refuses that response; this is the
    /// call that accepts it, and it is a separate name because accepting it is
    /// a choice: a store that promised to hold bytes should not quietly hold
    /// names instead.
    pub fn apply_sync_with(
        &mut self,
        response: &SyncResponse,
        placeholders: bool,
    ) -> Result<Vec<ApplyOutcome>, VfsError> {
        let mut blobs = BTreeMap::new();
        for blob in &response.content {
            blobs.insert(blob.id.clone(), blob.decode()?);
        }
        let mut outcomes = Vec::with_capacity(response.ops.len());
        if let Some(snapshot) = &response.snapshot {
            self.apply_snapshot_with(snapshot, &blobs, placeholders)?;
            outcomes.push(ApplyOutcome::Snapshot);
        }
        for op in &response.ops {
            let bytes = op
                .content_id
                .as_ref()
                .and_then(|id| blobs.get(&id.to_string()))
                .map(Vec::as_slice);
            if bytes.is_none() && placeholders {
                outcomes.push(self.apply_placeholder_op(op)?);
                continue;
            }
            outcomes.push(self.apply_remote(op, bytes)?);
        }
        Ok(outcomes)
    }

    /// Everything this store has seen, expressed as a cursor.
    pub fn sync_cursor(&self) -> Result<SyncCursor, VfsError> {
        let mut cursor = SyncCursor::new();
        // Local queue rows cover only their own (store, origin): a local
        // write says nothing about peer ops from another host at or below
        // its clock, and keying it by store alone masked exactly those.
        let mut statement = self
            .db
            .prepare("SELECT store, origin, hlc_ms, hlc_counter FROM sync_queue")?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                Hlc {
                    ms: row.get(2)?,
                    counter: row.get::<_, i64>(3)? as u32,
                },
            ))
        })?;
        for row in rows {
            let (store, origin, hlc) = row?;
            cursor.observe_origin(&store, &origin, hlc);
        }
        for (key, hlc) in self
            .applied_cursor()?
            .origins()
            .map(|(s, h)| (s.to_string(), h))
        {
            cursor.observe(&key, hlc);
        }
        // A truncated prefix still counts as seen. Reporting a lower reading
        // here would ask peers to resend ops this store has decided not to
        // keep, and — worse — would let a peer that is genuinely behind look
        // caught up for the stores it was compacted against. Horizon keys
        // travel verbatim: composite stays origin-scoped, legacy bare-store
        // stays the wildcard it was recorded as.
        for (key, hlc) in self.horizons()? {
            cursor.observe(&key, hlc);
        }
        Ok(cursor)
    }

    /// Ops this store holds that `cursor` has not seen, in replay order.
    ///
    /// Filtered in the store rather than in SQL because "after this clock, for
    /// this origin" is a two-column comparison that a cursor map expresses more
    /// clearly than a growing `OR` clause.
    pub fn ops_after(
        &self,
        cursor: &SyncCursor,
        limit: usize,
    ) -> Result<Vec<crate::SyncOp>, VfsError> {
        // Page the whole queue until `limit` uncovered ops are found or it
        // is exhausted. Filtering one oldest window first returned zero
        // forever once the covered prefix outgrew the window, however many
        // unseen ops sat behind it.
        let page = limit.max(1024);
        let mut ops = Vec::new();
        let mut offset = 0usize;
        while ops.len() < limit {
            let batch = self.pending_page(offset, page)?;
            let exhausted = batch.len() < page;
            offset += batch.len();
            ops.extend(batch.into_iter().filter(|op| !cursor.covers(op)));
            if exhausted {
                break;
            }
        }
        ops.truncate(limit);
        Ok(ops)
    }

    /// Build the answer to a peer's request: the ops it lacks, and which of
    /// their content ids this store cannot supply either.
    /// The ops a peer lacks, or the state itself when the log can no longer reach
    /// it.
    pub fn answer_sync(
        &mut self,
        cursor: &SyncCursor,
        limit: usize,
    ) -> Result<SyncBatch, VfsError> {
        // A peer behind the horizon is missing ops this store has dropped, and
        // no amount of paging will produce them. Handing it the rest of the log
        // would look like a complete delta and leave it silently short of the
        // truth, so it gets the state itself instead. `limit` does not apply:
        // a snapshot is not a page, it is the answer.
        if behind_horizon(cursor, &self.horizons()?) {
            return self.answer_state();
        }
        let ops = self.ops_after(cursor, limit)?;
        let mut missing_content = Vec::new();
        for op in &ops {
            let Some(content_id) = &op.content_id else {
                continue;
            };
            if !self.has_content(content_id)? {
                missing_content.push(content_id.clone());
            }
        }
        Ok(SyncBatch {
            ops,
            missing_content,
            snapshot: None,
        })
    }

    /// Everything this store holds, as state rather than as ops.
    ///
    /// This is what a peer that holds nothing has to be given. An empty cursor
    /// cannot ask for it: [`ops_after`](Self::ops_after) reads an empty cursor as
    /// "start at the beginning of the log", and the log is not the namespace —
    /// the queue only holds writes no peer has acknowledged, and a root populated
    /// by an ingest or a migration never queued anything at all. Such a store
    /// would answer with an empty batch, which the peer cannot tell from being
    /// current; it would stay empty and report success. That is also the only way
    /// a machine joining with a desktop already on it ever catches up.
    pub fn answer_state(&self) -> Result<SyncBatch, VfsError> {
        let snapshot = self.snapshot()?;
        let mut missing_content = Vec::new();
        for entry in &snapshot.entries {
            let Some(content_id) = &entry.content_id else {
                continue;
            };
            if !self.has_content(content_id)? {
                missing_content.push(content_id.clone());
            }
        }
        Ok(SyncBatch {
            ops: Vec::new(),
            missing_content,
            snapshot: Some(snapshot),
        })
    }

    /// Apply one remote op whose bytes were deliberately not sent.
    ///
    /// The entry is written as a placeholder: the path, the content id it will
    /// hydrate from, and the size and media type the sender stated. A file the
    /// receiver has not fetched is still a file it can list and describe, which
    /// is the whole difference between a copy that costs disk and one that costs
    /// a row.
    ///
    /// Divergence is still refused, and still recorded — but with no bytes to
    /// keep, so a later resolution can take the newer write or ask for the
    /// content again; it cannot hand back the losing version it never had.
    fn apply_placeholder_op(&mut self, op: &crate::SyncOp) -> Result<ApplyOutcome, VfsError> {
        if horizon_covers(&self.horizons()?, op) {
            return Ok(ApplyOutcome::Duplicate);
        }
        if self.mark_applied(&op.store, &op.origin, op.hlc)? == 0 {
            return Ok(ApplyOutcome::Duplicate);
        }
        if !matches!(op.kind, SyncOpKind::Upsert) {
            // A removal, a directory: nothing to hold bytes for.
            return self.apply_remote(op, None);
        }
        let content_id = op
            .content_id
            .as_ref()
            .ok_or_else(|| VfsError::InvalidContentId(op.path.clone()))?;
        let current = self.file(&op.path)?;
        let current_id = current.as_ref().map(|entry| &entry.content_id);
        if current_id != op.base_content_id.as_ref() {
            self.mark_diverged(&op.store, op.hlc, &op.path, &[], &op.actor, &op.origin)?;
            return Ok(ApplyOutcome::Diverged);
        }
        self.register_placeholder(
            &op.path,
            content_id.clone(),
            op.size.unwrap_or(0),
            op.media_type
                .as_deref()
                .unwrap_or("application/octet-stream"),
        )?;
        Ok(ApplyOutcome::Applied)
    }

    /// Apply one remote op, with its bytes if the op carries content.
    ///
    /// Idempotent: a duplicate is recognised from `(origin, hlc)` before any
    /// write, so a retrying sender costs nothing after the first delivery.
    pub fn apply_remote(
        &mut self,
        op: &crate::SyncOp,
        bytes: Option<&[u8]>,
    ) -> Result<ApplyOutcome, VfsError> {
        // Truncation removed the receipt, so the horizon is what stands in for
        // it: anything at or below what was dropped is already reflected in
        // this store's state, and re-applying it would either duplicate a write
        // or read as a divergence from a head this store never lost.
        if horizon_covers(&self.horizons()?, op) {
            return Ok(ApplyOutcome::Duplicate);
        }
        if self.mark_applied(&op.store, &op.origin, op.hlc)? == 0 {
            return Ok(ApplyOutcome::Duplicate);
        }

        match op.kind {
            SyncOpKind::Upsert => {
                let content_id = op
                    .content_id
                    .as_ref()
                    .ok_or_else(|| VfsError::InvalidContentId(op.path.clone()))?;
                let bytes = bytes.ok_or_else(|| VfsError::NotHydrated(content_id.to_string()))?;
                if &ContentId::from_bytes(bytes) != content_id {
                    return Err(VfsError::InvalidContentId(content_id.to_string()));
                }
                // The op says what it was built on. If this store has moved on,
                // the write is refused rather than reordered into a silent
                // overwrite — the caller decides what to do about divergence.
                let current = self.file(&op.path)?;
                let current_id = current.as_ref().map(|entry| &entry.content_id);
                if current_id != op.base_content_id.as_ref() {
                    // The bytes are handed over so the refusal can keep them:
                    // the receipt for this op is deleted in the same breath, so
                    // a copy is the only thing between "deferred" and "lost".
                    self.mark_diverged(&op.store, op.hlc, &op.path, bytes, &op.actor, &op.origin)?;
                    return Ok(ApplyOutcome::Diverged);
                }
                self.apply_put(
                    &op.path,
                    bytes,
                    current.as_ref(),
                    op.media_type.as_deref(),
                    &op.actor,
                    &op.origin,
                    &op.worktree,
                )?;
            }
            SyncOpKind::Remove => {
                if self.file(&op.path)?.is_some() {
                    self.apply_remove(&op.path, &op.actor, &op.origin, &op.worktree)?;
                }
            }
            SyncOpKind::Mkdir => {
                if matches!(self.is_directory(&op.path), Ok(false)) {
                    self.apply_mkdir(&op.path, &op.actor, &op.origin, &op.worktree)?;
                }
            }
            SyncOpKind::Rmdir => {
                if matches!(self.is_directory(&op.path), Ok(true)) {
                    self.apply_rmdir(&op.path, &op.actor, &op.origin, &op.worktree)?;
                }
            }
        }
        // If this op was deferred before and fits now, the deferral is over: a
        // record that outlived it would keep pinning the log on a difference
        // nobody has to reconcile any more.
        self.resolve_divergence(&op.store, op.hlc)?;
        Ok(ApplyOutcome::Applied)
    }

    /// The highest clock this store has dropped from its log, per store.
    ///
    /// Keyed exactly like the cursor, because it answers the same kind of
    /// question: what do you already know about this store? The difference is
    /// what it costs to be wrong. A cursor that is too high asks a peer for ops
    /// it has already seen; a horizon that is too high tells a peer it is
    /// caught up when it is not, so a horizon only ever moves forward and only
    /// to something that was actually dropped.
    pub fn horizons(&self) -> Result<BTreeMap<String, Hlc>, VfsError> {
        let mut statement = self
            .db
            .prepare("SELECT store, hlc_ms, hlc_counter FROM horizon")?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                Hlc {
                    ms: row.get(1)?,
                    counter: row.get::<_, i64>(2)? as u32,
                },
            ))
        })?;
        let mut horizons = BTreeMap::new();
        for row in rows {
            let (store, hlc) = row?;
            horizons.insert(store, hlc);
        }
        Ok(horizons)
    }

    /// Drop log rows older than `older_than`, and record how far the log now
    /// starts.
    ///
    /// Both halves of the log go together. The outbound ops are what peers can
    /// still be caught up from; the receipts are what tells this store it has
    /// already seen an op. Dropping either without raising the horizon would be
    /// the quiet lie this whole module exists to avoid: the rows would be gone,
    /// and nothing would say so, so a peer would be handed the delta that
    /// follows the gap as if it were the whole story.
    ///
    /// Nothing at or above the cutoff is touched, so a writer that is running
    /// right now cannot lose the ops it has not yet told anyone about. Running
    /// it twice with the same cutoff drops nothing the second time, because the
    /// horizon it raised is what would have been dropped.
    ///
    /// One thing holds compaction back: an unresolved divergence. A diverged op
    /// has no receipt, so if the horizon passed its clock its next offer would
    /// read as a duplicate of a write this store does not hold — the write would
    /// be swallowed, which is the failure the divergence report exists to avoid.
    /// The horizon is therefore capped below the earliest unresolved divergence
    /// for each store, and the rows above that point stay where they are until
    /// the divergence is resolved. A divergence nobody ever resolves pins
    /// compaction for its store; that log growing again is cheaper than the
    /// write it would have bought.
    pub fn compact(&mut self, older_than: Duration) -> Result<CompactionReport, VfsError> {
        // A cutoff is a boundary, not a duration, once it is compared against a
        // reading: `(ms, counter) < (cutoff, 0)` is the tuple form of
        // "older than the cutoff in milliseconds".
        let cutoff = Hlc {
            ms: now_ms().saturating_sub(i64::try_from(older_than.as_millis()).unwrap_or(i64::MAX)),
            counter: 0,
        };

        // Expiry runs before the pins are read, so a divergence the pass is
        // old enough to cover stops holding it back in this same pass.
        //
        // Expiry and pinning are the two halves of one decision, keyed on the
        // same clock: an op below the cutoff is either forgotten because its
        // bytes are on disk, or reported as a pin because they are not. A
        // divergence used to pin unconditionally, which meant a log could only
        // ever be compacted by a person deciding.
        //
        // Only a divergence whose copy is on disk may be forgotten. The copy is
        // the whole of the guarantee: `mark_diverged` deletes the receipt for
        // the op, so once the horizon passes an op that never landed, a retry
        // reads as `duplicate` and the write is gone without anyone being told.
        // With the bytes kept, the horizon can advance honestly.
        let mut expired_divergences: BTreeMap<String, u64> = BTreeMap::new();
        for divergence in self.divergences()? {
            if divergence.hlc >= cutoff {
                continue;
            }
            if self.file(&divergence.copy_path())?.is_none() {
                continue;
            }
            if self.resolve_divergence(&divergence.store, divergence.hlc)? {
                *expired_divergences
                    .entry(divergence.store.clone())
                    .or_default() += 1;
            }
        }

        let pins = self.divergence_pins()?;
        let ops = self.rows_older_than("sync_queue", cutoff, &pins)?;
        let receipts = self.rows_older_than("applied", cutoff, &pins)?;

        let tx = self.db.transaction()?;
        for (store, dropped) in &ops {
            tx.execute(
                "DELETE FROM sync_queue WHERE store=?1 AND (hlc_ms,hlc_counter)<(?2,?3)",
                params![
                    store,
                    dropped.boundary.ms,
                    i64::from(dropped.boundary.counter)
                ],
            )?;
            raise_horizon(&tx, store, dropped.newest)?;
        }
        for (store, dropped) in &receipts {
            tx.execute(
                "DELETE FROM applied WHERE store=?1 AND (hlc_ms,hlc_counter)<(?2,?3)",
                params![
                    store,
                    dropped.boundary.ms,
                    i64::from(dropped.boundary.counter)
                ],
            )?;
            raise_horizon(&tx, store, dropped.newest)?;
        }
        tx.commit()?;

        Ok(CompactionReport {
            cutoff_ms: cutoff.ms,
            dropped_ops: ops
                .iter()
                .map(|(store, dropped)| (store.clone(), dropped.count))
                .collect(),
            dropped_receipts: receipts
                .iter()
                .map(|(store, dropped)| (store.clone(), dropped.count))
                .collect(),
            // Only a divergence older than the cutoff is holding the pass back:
            // one above it was never going to be reached anyway.
            pinned: pins.into_iter().filter(|(_, pin)| *pin < cutoff).collect(),
            expired_divergences,
            horizons: self.horizons()?,
        })
    }

    /// The divergences this store is still holding, oldest first.
    ///
    /// A caller needs to see these to resolve them, and needs to resolve them
    /// for compaction to get past their clocks.
    pub fn divergences(&self) -> Result<Vec<Divergence>, VfsError> {
        let mut statement = self.db.prepare(
            "SELECT store, hlc_ms, hlc_counter, path, detected_at_ms FROM diverged
             ORDER BY store, hlc_ms, hlc_counter",
        )?;
        let rows = statement.query_map([], |row| {
            Ok(Divergence {
                store: row.get(0)?,
                hlc: Hlc {
                    ms: row.get(1)?,
                    counter: row.get::<_, i64>(2)? as u32,
                },
                path: row.get(3)?,
                detected_at_ms: row.get(4)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>().map_err(VfsError::from)
    }

    /// Settle one divergence without the op ever being applied.
    ///
    /// For the case where the local head wins: once the difference is decided,
    /// the op is no longer unfinalised, and compaction may pass its clock. A
    /// peer that keeps re-offering it will diverge again and record a fresh
    /// record, which is correct — that divergence is still real until the two
    /// sides agree on content.
    pub fn resolve_divergence(&self, store: &str, hlc: Hlc) -> Result<bool, VfsError> {
        let removed = self.db.execute(
            "DELETE FROM diverged WHERE store=?1 AND hlc_ms=?2 AND hlc_counter=?3",
            params![store, hlc.ms, i64::from(hlc.counter)],
        )?;
        Ok(removed > 0)
    }

    /// The earliest unresolved divergence per store, which is where compaction
    /// has to stop for that store.
    fn divergence_pins(&self) -> Result<BTreeMap<String, Hlc>, VfsError> {
        let mut pins: BTreeMap<String, Hlc> = BTreeMap::new();
        for divergence in self.divergences()? {
            let entry = pins.entry(divergence.store).or_insert(divergence.hlc);
            if divergence.hlc < *entry {
                *entry = divergence.hlc;
            }
        }
        Ok(pins)
    }

    /// The live namespace, as a replacement for a log a peer can no longer use.
    ///
    /// Computed when it is asked for, never stored. Both reads happen in one
    /// read transaction, watermark first and state second, so no write can land
    /// between them even from another process: everything at or below the
    /// watermark is already in the entries, and anything newer is still in the
    /// log for the receiver to replay. A stored snapshot would have to prove the
    /// same thing about a past instant, and would by then describe state that
    /// has moved on.
    pub fn snapshot(&self) -> Result<Snapshot, VfsError> {
        let tx = self.db.unchecked_transaction()?;
        let mut watermark = self.sync_cursor()?;
        // The state is a reading of this store even when it holds no log at all.
        // The receiver adopts the watermark as its horizon, so an empty one would
        // leave it new again on its next pull and it would ask for the whole state
        // every time. Zero is the honest reading for a store with nothing to name —
        // and the safe one: a reading fabricated from the clock could sit above an
        // op written in the same millisecond, and every op at or below a watermark
        // is one the receiver is told it need not be sent.
        if watermark.is_empty() {
            watermark.observe(self.store(), Hlc::default());
        }
        let mut entries = Vec::new();
        let mut statement = self
            .db
            .prepare("SELECT path, content_id, media_type, size FROM files ORDER BY path")?;
        let rows = statement.query_map([], |row| {
            Ok(SnapshotEntry {
                path: row.get(0)?,
                kind: SnapshotKind::File,
                content_id: Some(ContentId(row.get(1)?)),
                media_type: Some(row.get(2)?),
                size: u64::try_from(row.get::<_, i64>(3)?).unwrap_or(0),
            })
        })?;
        for row in rows {
            entries.push(row?);
        }
        let mut statement = self
            .db
            .prepare("SELECT path FROM directories ORDER BY path")?;
        let rows = statement.query_map([], |row| {
            Ok(SnapshotEntry {
                path: row.get(0)?,
                kind: SnapshotKind::Directory,
                content_id: None,
                media_type: None,
                size: 0,
            })
        })?;
        for row in rows {
            entries.push(row?);
        }
        tx.commit()?;
        Ok(Snapshot { entries, watermark })
    }

    /// Replace this store's namespace with a peer's, and adopt its watermark.
    ///
    /// Destructive by definition — the state is made to match, so anything not
    /// in the snapshot goes — which is why it refuses when the local log still
    /// holds ops no peer has acknowledged. Those writes exist nowhere else yet;
    /// dropping them here would be the one failure this module cannot report
    /// after the fact.
    pub fn apply_snapshot(
        &mut self,
        snapshot: &Snapshot,
        content: &[ContentBlob],
    ) -> Result<(), VfsError> {
        let mut blobs = BTreeMap::new();
        for blob in content {
            blobs.insert(blob.id.clone(), blob.decode()?);
        }
        self.apply_snapshot_with(snapshot, &blobs, false)
    }

    fn apply_snapshot_with(
        &mut self,
        snapshot: &Snapshot,
        blobs: &BTreeMap<String, Vec<u8>>,
        placeholders: bool,
    ) -> Result<(), VfsError> {
        // The refusal is checked before anything is written, which is the only
        // moment at which it is still a refusal rather than a repair.
        let mut staging = self.begin_snapshot(&snapshot.watermark)?;
        for entry in &snapshot.entries {
            let content = entry
                .content_id
                .as_ref()
                .and_then(|id| blobs.get(&id.to_string()))
                .map(Vec::as_slice);
            match content {
                Some(bytes) => staging.stage(self, entry, Some(bytes))?,
                None if placeholders => staging.stage_placeholder(self, entry)?,
                None => staging.stage(self, entry, None)?,
            }
        }
        staging.commit(self)
    }

    /// Decide whether a snapshot may replace this store, before any content is
    /// written.
    ///
    /// A snapshot is destructive by definition — the state is made to match, so
    /// anything not in it goes — which is why it refuses when the local log
    /// still holds ops no peer has acknowledged. Those writes exist nowhere else
    /// yet; dropping them would be the one failure this module cannot report
    /// after the fact. Separated from the writes so a streaming receiver can
    /// refuse on the header, before a single byte of content has crossed.
    pub fn begin_snapshot(&self, watermark: &SyncCursor) -> Result<SnapshotStaging, VfsError> {
        let pending: i64 = self
            .db
            .query_row("SELECT COUNT(*) FROM sync_queue", [], |row| row.get(0))?;
        if pending > 0 {
            return Err(VfsError::SnapshotRefused {
                pending: pending as usize,
            });
        }
        Ok(SnapshotStaging {
            watermark: watermark.clone(),
            files: Vec::new(),
            directories: Vec::new(),
            content_bytes: 0,
        })
    }
}

/// One file in a staged snapshot, with the bytes already verified.
struct StagedFile {
    path: String,
    content_id: ContentId,
    size: i64,
    media_type: String,
    hydration: Hydration,
}

/// A snapshot's entries, staged as they arrive and committed in one step.
///
/// The order matters and is the whole design. The refusal is decided before
/// this exists, each entry is verified and its blob stored as it arrives, and
/// the namespace is touched exactly once, at [`SnapshotStaging::commit`]. A
/// transfer that dies part way through therefore leaves two things behind: a
/// store whose visible state never changed, and some blobs nobody references
/// yet. The second is free — content is addressed by hash, so writing a blob is
/// idempotent and a blob that is never referenced is what `gc` exists for.
///
/// Staging also means peak memory follows one entry rather than the store: the
/// caller hands each entry over as it learns about it and never holds the whole
/// snapshot.
pub struct SnapshotStaging {
    watermark: SyncCursor,
    files: Vec<StagedFile>,
    directories: Vec<String>,
    content_bytes: u64,
}

impl SnapshotStaging {
    pub fn entries(&self) -> u64 {
        (self.files.len() + self.directories.len()) as u64
    }

    pub fn content_bytes(&self) -> u64 {
        self.content_bytes
    }

    /// Verify one entry and store its blob, without touching the namespace.
    ///
    /// `content` is `None` when the caller has no bytes for the entry, which is
    /// an error for a file and the normal case for a directory.
    pub fn stage(
        &mut self,
        vfs: &Vfs,
        entry: &SnapshotEntry,
        content: Option<&[u8]>,
    ) -> Result<(), VfsError> {
        let path = normalize_path(&entry.path)?;
        match entry.kind {
            // A directory has no content of its own; it is here so an empty one
            // survives the trip.
            SnapshotKind::Directory => self.directories.push(path),
            SnapshotKind::File => {
                let content_id = entry
                    .content_id
                    .clone()
                    .ok_or_else(|| VfsError::InvalidContentId(path.clone()))?;
                let bytes = content.ok_or_else(|| VfsError::NotHydrated(content_id.to_string()))?;
                // Verified against the name it travelled under, before anything
                // is written: a transfer that corrupts a byte is refused here
                // rather than poisoning the store.
                if ContentId::from_bytes(bytes) != content_id {
                    return Err(VfsError::InvalidContentId(content_id.to_string()));
                }
                // Content-addressed and already verified, so storing the blob
                // now costs nothing a later failure would have to undo.
                vfs.blobs.put(bytes)?;
                self.content_bytes += bytes.len() as u64;
                self.files.push(StagedFile {
                    path,
                    content_id,
                    size: bytes.len() as i64,
                    media_type: entry
                        .media_type
                        .clone()
                        .unwrap_or_else(|| "application/octet-stream".to_string()),
                    hydration: Hydration::Present,
                });
            }
        }
        Ok(())
    }

    /// Stage an entry whose verified blob is already in CAS.
    ///
    /// The streamed receiver hashes into a temporary file and publishes it with
    /// [`ContentStore::put_verified_file`], then records the metadata here. This
    /// is the path that keeps peak memory bounded by a chunk rather than by the
    /// largest file in the snapshot.
    pub fn stage_stored(
        &mut self,
        vfs: &Vfs,
        entry: &SnapshotEntry,
        size: u64,
    ) -> Result<(), VfsError> {
        let path = normalize_path(&entry.path)?;
        match entry.kind {
            SnapshotKind::Directory => self.directories.push(path),
            SnapshotKind::File => {
                let content_id = entry
                    .content_id
                    .clone()
                    .ok_or_else(|| VfsError::InvalidContentId(path.clone()))?;
                if !vfs.blobs.has(&content_id) {
                    return Err(VfsError::NotHydrated(content_id.to_string()));
                }
                self.content_bytes += size;
                self.files.push(StagedFile {
                    path,
                    content_id,
                    size: i64::try_from(size).unwrap_or(i64::MAX),
                    media_type: entry
                        .media_type
                        .clone()
                        .unwrap_or_else(|| "application/octet-stream".to_string()),
                    hydration: Hydration::Present,
                });
            }
        }
        Ok(())
    }

    /// Stage one metadata-only entry without a blob.
    ///
    /// The entry is still verified structurally (it must name content), but no
    /// bytes are written to CAS. The namespace will say `placeholder`, which is
    /// the fact a later `fetch` uses to hydrate it.
    pub fn stage_placeholder(&mut self, _vfs: &Vfs, entry: &SnapshotEntry) -> Result<(), VfsError> {
        let path = normalize_path(&entry.path)?;
        match entry.kind {
            SnapshotKind::Directory => self.directories.push(path),
            SnapshotKind::File => {
                let content_id = entry
                    .content_id
                    .clone()
                    .ok_or_else(|| VfsError::InvalidContentId(path.clone()))?;
                self.files.push(StagedFile {
                    path,
                    content_id,
                    size: i64::try_from(entry.size).unwrap_or(i64::MAX),
                    media_type: entry
                        .media_type
                        .clone()
                        .unwrap_or_else(|| "application/octet-stream".to_string()),
                    hydration: Hydration::Placeholder,
                });
            }
        }
        Ok(())
    }

    /// Replace the namespace, adopt the watermark, and drop what both make
    /// redundant — in one transaction.
    ///
    /// One transaction is the property that survives streaming: a receiver that
    /// staged ten thousand entries and then died has changed nothing it can
    /// half-show, because nothing was committed until every entry had arrived.
    pub fn commit(self, vfs: &mut Vfs) -> Result<(), VfsError> {
        let now = now_ms();
        let tx = vfs.db.transaction()?;
        let keep_files: BTreeSet<&str> = self.files.iter().map(|file| file.path.as_str()).collect();
        let keep_dirs: BTreeSet<&str> = self.directories.iter().map(String::as_str).collect();
        for path in table_paths(&tx, "files")? {
            if !keep_files.contains(path.as_str()) {
                tx.execute("DELETE FROM files WHERE path=?1", params![path])?;
            }
        }
        for path in table_paths(&tx, "directories")? {
            if !keep_dirs.contains(path.as_str()) {
                tx.execute("DELETE FROM directories WHERE path=?1", params![path])?;
            }
        }
        for path in &self.directories {
            tx.execute(
                "INSERT OR IGNORE INTO directories(path,created_at_ms) VALUES(?1,?2)",
                params![path, now],
            )?;
        }
        for file in &self.files {
            let StagedFile {
                path,
                content_id,
                size,
                media_type,
                hydration: _,
            } = file;
            let hydration_name = match file.hydration {
                Hydration::Present => "present",
                Hydration::Placeholder => "placeholder",
            };
            let existing: Option<(i64, String, String, String)> = tx
                .query_row(
                    "SELECT version,content_id,media_type,hydration FROM files WHERE path=?1",
                    params![path],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .optional()?;
            // Already matching: rewriting it would bump a version for a change
            // that did not happen.
            if let Some((_, current_id, current_media, hydration)) = &existing
                && current_id == &content_id.0
                && current_media == media_type
                && (hydration == "present" || hydration == hydration_name)
            {
                continue;
            }
            let version = existing.as_ref().map_or(1, |(version, ..)| version + 1);
            tx.execute(
                "INSERT INTO files(path,content_id,size,media_type,version,hydration,pinned,updated_at_ms)
                 VALUES(?1,?2,?3,?4,?5,?6,0,?7)
                 ON CONFLICT(path) DO UPDATE SET content_id=excluded.content_id,size=excluded.size,
                   media_type=excluded.media_type,version=excluded.version,hydration=excluded.hydration,
                   updated_at_ms=excluded.updated_at_ms",
                params![path, content_id.0, size, media_type, version, hydration_name, now],
            )?;
            // The history has to say where the version came from, even when the
            // answer is "it arrived as state, with no author named".
            tx.execute(
                "INSERT OR REPLACE INTO versions(path,version,content_id,size,created_at_ms,actor,origin)
                 VALUES(?1,?2,?3,?4,?5,?6,?6)",
                params![path, version, content_id.0, size, now, SNAPSHOT_ACTOR],
            )?;
        }

        // The watermark becomes this store's horizon: every write at or below it
        // is in the state just installed, so a later redelivery of one of them
        // is a duplicate, and the receipts that said so individually are now
        // redundant — keeping them would regrow the record the snapshot exists
        // to make unnecessary.
        for (key, hlc) in self.watermark.origins() {
            // Watermark keys are (store, origin) composites or legacy bare
            // store; the diverged/applied tables key on the bare store,
            // while the horizon keeps the key verbatim so an origin-scoped
            // watermark does not become a wildcard claim.
            let store = cursor_key_store(key);
            // A divergence at or below the watermark stops being a divergence
            // here: the write it deferred is the state that was just installed.
            // One above the watermark is still open, and stays above the horizon
            // exactly as it would after a compaction pass.
            tx.execute(
                "DELETE FROM diverged WHERE store=?1 AND (hlc_ms,hlc_counter)<=(?2,?3)",
                params![store, hlc.ms, i64::from(hlc.counter)],
            )?;
            raise_horizon(&tx, key, hlc)?;
            tx.execute(
                "DELETE FROM applied WHERE store=?1 AND (hlc_ms,hlc_counter)<=(?2,?3)",
                params![store, hlc.ms, i64::from(hlc.counter)],
            )?;
        }
        tx.commit()?;
        Ok(())
    }
}

impl Vfs {
    /// Rows older than one cutoff in a log table, counted and dated per store.
    ///
    /// The table name is a compile-time constant, never user input; the cutoff
    /// travels as a parameter. Each store gets its own boundary — the cutoff,
    /// unless an unresolved divergence sits below it — and the boundary is
    /// returned with the count so the delete and the horizon agree about exactly
    /// what was removed.
    fn rows_older_than(
        &self,
        table: &str,
        cutoff: Hlc,
        pins: &BTreeMap<String, Hlc>,
    ) -> Result<BTreeMap<String, Dropped>, VfsError> {
        let mut statement = self.db.prepare(&format!(
            "SELECT store, hlc_ms, hlc_counter FROM {table} WHERE (hlc_ms,hlc_counter)<(?1,?2)"
        ))?;
        let rows = statement.query_map(params![cutoff.ms, i64::from(cutoff.counter)], |row| {
            Ok((
                row.get::<_, String>(0)?,
                Hlc {
                    ms: row.get(1)?,
                    counter: row.get::<_, i64>(2)? as u32,
                },
            ))
        })?;
        let mut dropped: BTreeMap<String, Dropped> = BTreeMap::new();
        for row in rows {
            let (store, hlc) = row?;
            let boundary = pins.get(&store).map_or(cutoff, |pin| cutoff.min(*pin));
            if hlc >= boundary {
                continue;
            }
            let entry = dropped.entry(store).or_insert(Dropped {
                count: 0,
                newest: hlc,
                boundary,
            });
            entry.count += 1;
            if hlc > entry.newest {
                entry.newest = hlc;
            }
        }
        Ok(dropped)
    }
}

/// What one table is about to lose for one store.
struct Dropped {
    count: u64,
    newest: Hlc,
    /// The reading the drop stops short of: the cutoff, or an unresolved
    /// divergence below it.
    boundary: Hlc,
}

/// Raise `store`'s horizon to `hlc`, never lowering it.
///
/// A horizon is a claim that nothing at or below this reading is still kept.
/// Letting it retreat would let a later redelivery be applied twice, which is
/// the one thing the receipt it replaced existed to prevent.
fn raise_horizon(tx: &Connection, store: &str, hlc: Hlc) -> Result<(), VfsError> {
    tx.execute(
        "INSERT INTO horizon(store,hlc_ms,hlc_counter) VALUES(?1,?2,?3)
         ON CONFLICT(store) DO UPDATE SET hlc_ms=excluded.hlc_ms, hlc_counter=excluded.hlc_counter
         WHERE (excluded.hlc_ms,excluded.hlc_counter)>(hlc_ms,hlc_counter)",
        params![store, hlc.ms, i64::from(hlc.counter)],
    )?;
    Ok(())
}

/// Every path in one namespace table. The table name is a compile-time constant.
fn table_paths(tx: &Connection, table: &str) -> Result<Vec<String>, VfsError> {
    let mut statement = tx.prepare(&format!("SELECT path FROM {table}"))?;
    let rows = statement.query_map([], |row| row.get(0))?;
    rows.collect::<Result<Vec<_>, _>>().map_err(VfsError::from)
}

/// Build the request a pull sends, whichever bytes it wants.
///
/// A store that holds nothing asks for the state: an empty cursor would
/// otherwise be read as "the whole log", which a store whose writes were all
/// acknowledged answers with nothing at all. That holds for a metadata-only
/// join too — the snapshot's entries are installed as placeholders
/// (path, content id, size, media type; no bytes), and a later `fetch`
/// hydrates the ones actually opened. Asking only for a delta there was the
/// gap that left a fresh `--content none` store with just the unacknowledged
/// tail of the log instead of the namespace.
///
/// A store that already holds placeholders also needs the state when content
/// is requested: its cursor may already cover the metadata-only pull that
/// created them, so a delta would never carry the missing bytes. A
/// metadata-only pull from a store that has joined stays a delta, so new
/// writes still arrive as placeholder ops without re-sending the namespace.
fn pull_request(
    cursor: SyncCursor,
    limit: usize,
    want_content: bool,
    has_placeholders: bool,
) -> SyncRequest {
    let needs_state = cursor.is_empty() || (want_content && has_placeholders);
    let mut request = if needs_state {
        SyncRequest::state(cursor, limit)
    } else {
        SyncRequest::new(cursor, limit)
    };
    request.content = want_content;
    request
}

/// Ask a peer over ssh and apply the answer.
///
/// A carrier, not a protocol: the request and response are the same
/// structures a peer session carries, so this is one of several wires that
/// can move them. It lives in the library rather than a binary because the
/// shell and the VFS are two callers of the same exchange.
///
/// Deliberately still the whole-message format. An ssh command is one stdin and
/// one stdout with nothing to negotiate over, so it cannot interleave frames
/// and cannot ask a sender to continue where it left off; the price is that
/// nothing it moves may exceed a single message. The framed format is
/// [`crate::stream`], and the two are told apart by [`MESSAGE_VERSION`] rather
/// than by hoping a peer notices.
pub fn pull_over_ssh(
    vfs: &mut Vfs,
    remote: &str,
    remote_root: &str,
    remote_bin: &str,
    remote_role: Option<&str>,
    want_content: bool,
    limit: usize,
) -> Result<(Vec<ApplyOutcome>, TransferReport), VfsError> {
    let cursor = vfs.sync_cursor()?;
    let has_placeholders = want_content && !cursor.is_empty() && !vfs.placeholders("")?.is_empty();
    let request = pull_request(cursor, limit, want_content, has_placeholders);
    // The peer opens its root in the role that root was created with, and the
    // two ends do not have to agree: a full store pulling from a laptop's cache
    // copy is the ordinary case, and it fails if both are told `full`.
    let role = remote_role
        .map(|role| format!(" --role {}", shell_quote(role)))
        .unwrap_or_default();
    let root = shell_quote(remote_root);
    let command = format!(
        "if [ ! -d {root} ]; then echo 'remote VFS root does not exist: {root}' >&2; exit 66; fi; {} --root {root} sync serve{}",
        shell_quote(remote_bin),
        role
    );
    let mut child = ssh_command()
        .arg(remote)
        .arg(&command)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|error| VfsError::Transport(format!("ssh {remote}: {error}")))?;
    if let Some(stdin) = child.stdin.as_mut() {
        use std::io::Write;
        let body = serde_json::to_vec(&request)
            .map_err(|error| VfsError::Transport(format!("encode request: {error}")))?;
        stdin
            .write_all(&body)
            .map_err(|error| VfsError::Transport(format!("send request: {error}")))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|error| VfsError::Transport(format!("ssh {remote}: {error}")))?;
    if !output.status.success() {
        return Err(VfsError::Transport(format!(
            "sync from {remote} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let response: SyncResponse = serde_json::from_slice(&output.stdout)
        .map_err(|error| VfsError::Transport(format!("decode response: {error}")))?;
    let report = TransferReport {
        session: response.snapshot.as_ref().map(Snapshot::session),
        bytes: output.stdout.len() as u64,
        entries: response
            .snapshot
            .as_ref()
            .map_or(response.ops.len() as u64, |snapshot| {
                snapshot.entries.len() as u64
            }),
        content_bytes: response
            .content
            .iter()
            .map(|blob| blob.data.len() as u64 / 2)
            .sum(),
        resumed_from: 0,
        attempts: 1,
    };
    let outcomes = vfs.apply_sync_with(&response, !want_content)?;
    Ok((outcomes, report))
}

/// Ask a peer to pull from this store.
///
/// This is the notification half of a live exchange. A watcher on this machine
/// sees a local write, then sends the peer the command that makes the peer pull
/// the new ops and content. The peer needs no listener: `ssh` carries the
/// request, and the pull itself runs there with this store as its remote.
///
/// It is deliberately a *pull*, not a push. The peer still decides what it
/// accepts and still reports divergence; the sender has only said that there is
/// something new to ask for.
pub fn request_pull(
    remote: &str,
    remote_root: &str,
    remote_bin: &str,
    local_remote: &str,
    local_root: &str,
    local_bin: &str,
) -> Result<String, VfsError> {
    let command = peer_pull_command(remote_root, remote_bin, local_remote, local_root, local_bin);
    let output = ssh_command()
        .arg(remote)
        .arg(&command)
        .output()
        .map_err(|error| VfsError::Transport(format!("ssh {remote}: {error}")))?;
    if !output.status.success() {
        return Err(VfsError::Transport(format!(
            "{remote} could not pull: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// The command `request_pull` runs on the peer.
///
/// Every path is quoted once, for the one shell that will read it. The remote
/// binary is quoted too: it is usually an absolute path under a home directory,
/// and a space in that path must not turn into two arguments.
#[must_use]
fn peer_pull_command(
    remote_root: &str,
    remote_bin: &str,
    local_remote: &str,
    local_root: &str,
    local_bin: &str,
) -> String {
    format!(
        "{} --root {} sync pull --remote {} --remote-root {} --remote-bin {}",
        shell_quote(remote_bin),
        shell_quote(remote_root),
        shell_quote(local_remote),
        shell_quote(local_root),
        shell_quote(local_bin)
    )
}

/// The carrier that reaches a peer, when it is not plain `ssh`.
///
/// `FUNGOS_VFS_SSH` names it -- the same idea as bob's `BOB_SSH` -- because a
/// sandbox reached with `boat-ssh <id> <command>` takes the same two arguments
/// `ssh <host> <command>` does and none of its options. Hard-coding `ssh` meant
/// the only peers this could pull from were peers holding a keychain, and a VM
/// that holds no keys for anything is exactly the machine worth pulling from.
fn ssh_command() -> std::process::Command {
    match std::env::var("FUNGOS_VFS_SSH") {
        Ok(transport) if !transport.trim().is_empty() => {
            let mut parts = transport.split_whitespace();
            let program = parts.next().unwrap_or("ssh").to_string();
            let mut command = std::process::Command::new(program);
            command.args(parts);
            command
        }
        _ => {
            let mut command = std::process::Command::new("ssh");
            // A watcher must not sit on a peer that is asleep for minutes: the
            // retry is only useful if a failed notification comes back quickly.
            command.args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]);
            command
        }
    }
}

/// Quote one argument for the remote shell.
///
/// Single quotes around the value, and an embedded quote closed, escaped and
/// reopened — `'it'\''s'` is the whole of the POSIX rule, and a shell reads it
/// back as one word. The value is not otherwise escaped, because inside single
/// quotes there is nothing to escape.
///
/// This was `'''{}'''`: three quotes on each side. A shell concatenates the
/// pieces, so `ssh` itself was fine — but anything that reads the command string
/// without being a shell (a forced-command guard, which is exactly what a
/// restricted key needs) saw the quotes as part of the path.
#[must_use]
fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0'));
    }
    out
}

fn hex_decode(text: &str) -> Result<Vec<u8>, VfsError> {
    if !text.len().is_multiple_of(2) {
        return Err(VfsError::InvalidContentId(text.to_string()));
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| VfsError::InvalidContentId(text.to_string()))?;
        let lo = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| VfsError::InvalidContentId(text.to_string()))?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Expect, NodeRole, Vfs};

    /// Two stores on one host, which is the harder case: they infer the same
    /// origin from the environment and only their store identity separates them.
    ///
    /// They share the content store under `dir`, which is the test's own: a test
    /// that let the machine's default store answer would write to a shared
    /// location outside itself.
    fn pair(dir: &std::path::Path) -> (Vfs, Vfs) {
        let cas = dir.join("cas");
        (
            Vfs::open_with(dir.join("a"), NodeRole::Full, Some(&cas)).unwrap(),
            Vfs::open_with(dir.join("b"), NodeRole::Full, Some(&cas)).unwrap(),
        )
    }

    /// The carrier only moves bytes: everything that matters has to survive
    /// being serialised, because that is what crosses the wire.
    #[test]
    fn a_quoted_argument_round_trips_through_a_shell_in_one_layer() {
        // `ssh` hands the remote a command line, and the remote shell splits it —
        // but a restricted key puts a forced command in front, and that guard is
        // not a shell. It has to be able to take the quoting off, so there is one
        // layer of it and no more.
        use std::process::Command;

        assert_eq!(shell_quote("/srv/fungos"), "'/srv/fungos'");
        for value in ["/srv/fungos", "/home/me/some root/vfs", "/tmp/it's here"] {
            let quoted = shell_quote(value);
            let out = Command::new("sh")
                .arg("-c")
                .arg(format!("printf '%s' {quoted}"))
                .output()
                .unwrap();
            assert!(out.status.success());
            assert_eq!(String::from_utf8_lossy(&out.stdout), value, "{quoted}");
        }
    }

    #[test]
    fn a_peer_is_told_to_pull_from_this_store_once() {
        let command = peer_pull_command(
            "/Users/me/fungos root",
            "/Users/me/.local/bin/fungos-vfs",
            "averys-mac-studio",
            "/Users/me/.local/share/fungos/vfs",
            "/Users/me/.local/bin/fungos-vfs",
        );
        assert_eq!(
            command,
            "'/Users/me/.local/bin/fungos-vfs' --root '/Users/me/fungos root' sync pull \
             --remote 'averys-mac-studio' --remote-root '/Users/me/.local/share/fungos/vfs' \
             --remote-bin '/Users/me/.local/bin/fungos-vfs'"
        );
    }

    #[test]
    fn a_request_and_response_survive_the_wire() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b) = pair(dir.path());
        a.put("notes/one.md", b"one", "text/markdown", Expect::Any)
            .unwrap();
        a.put("notes/two.md", b"two", "text/markdown", Expect::Any)
            .unwrap();

        let request = SyncRequest::new(b.sync_cursor().unwrap(), 100);
        let wire = serde_json::to_string(&request).unwrap();
        let decoded: SyncRequest = serde_json::from_str(&wire).unwrap();

        let response = a.serve_sync(&decoded).unwrap();
        assert_eq!(response.ops.len(), 2);
        assert_eq!(response.content.len(), 2);

        let wire = serde_json::to_string(&response).unwrap();
        let decoded: SyncResponse = serde_json::from_str(&wire).unwrap();
        let outcomes = b.apply_sync(&decoded).unwrap();
        assert_eq!(outcomes, vec![ApplyOutcome::Applied; 2]);
        assert_eq!(b.get("notes/one.md").unwrap(), b"one");
        assert_eq!(b.get("notes/two.md").unwrap(), b"two");

        // The second round trip has nothing left to send.
        let request = SyncRequest::new(b.sync_cursor().unwrap(), 100);
        let response = a.serve_sync(&request).unwrap();
        assert!(response.ops.is_empty());
    }

    #[test]
    fn a_peer_that_holds_nothing_is_given_the_state_not_an_empty_delta() {
        // The case a desktop on another machine runs into: a root whose writes were
        // all acknowledged is a root with an empty log and a full namespace. Asked
        // for a delta it answers with nothing, and the new peer cannot tell that
        // from being up to date — it would stay empty and report success.
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b) = pair(dir.path());
        a.put("notes/one.md", b"one", "text/markdown", Expect::Any)
            .unwrap();
        a.put("notes/two.md", b"two", "text/markdown", Expect::Any)
            .unwrap();
        let queued: Vec<i64> = a.pending(100).unwrap().iter().map(|op| op.id).collect();
        a.ack(&queued).unwrap();
        assert!(a.pending(100).unwrap().is_empty(), "nothing left to send");

        let delta = a
            .serve_sync(&SyncRequest::new(b.sync_cursor().unwrap(), 100))
            .unwrap();
        assert!(
            delta.ops.is_empty() && delta.snapshot.is_none(),
            "an empty log answers a delta with nothing"
        );

        let state = a
            .serve_sync(&SyncRequest::state(b.sync_cursor().unwrap(), 100))
            .unwrap();
        assert_eq!(b.apply_sync(&state).unwrap(), vec![ApplyOutcome::Snapshot]);
        assert_eq!(b.get("notes/one.md").unwrap(), b"one");
        assert_eq!(b.get("notes/two.md").unwrap(), b"two");
        assert!(
            !b.sync_cursor().unwrap().is_empty(),
            "taking the state is a reading: every later answer can be a delta"
        );
    }

    #[test]
    fn a_metadata_only_join_asks_for_state_and_installs_placeholders() {
        // The edge join: a fresh cache store pulling `--content none` from a
        // peer whose writes were all acknowledged. The request must ask for
        // the state with content off, the answer must carry no bytes, and
        // every entry must land as a placeholder that a later fetch hydrates.
        let dir = tempfile::tempdir().unwrap();
        let mut a = Vfs::open_with(
            dir.path().join("a"),
            NodeRole::Full,
            Some(&dir.path().join("cas-a")),
        )
        .unwrap();
        let mut b = Vfs::open_with(
            dir.path().join("b"),
            NodeRole::Cache,
            Some(&dir.path().join("cas-b")),
        )
        .unwrap();
        a.put("notes/one.md", b"one", "text/markdown", Expect::Any)
            .unwrap();
        a.put(
            "brand/logo.bin",
            b"\x00\x01\x02",
            "application/octet-stream",
            Expect::Any,
        )
        .unwrap();
        let queued: Vec<i64> = a.pending(100).unwrap().iter().map(|op| op.id).collect();
        a.ack(&queued).unwrap();

        let request = pull_request(b.sync_cursor().unwrap(), 100, false, false);
        assert!(request.state, "an empty store asks for the state");
        assert!(!request.content, "and asks for no bytes with it");

        let response = a.serve_sync(&request).unwrap();
        let snapshot = response.snapshot.as_ref().expect("state, not a delta");
        assert_eq!(snapshot.entries.len(), 2);
        assert!(response.content.is_empty(), "no content bytes on the wire");
        assert_eq!(
            b.apply_sync_with(&response, true).unwrap(),
            vec![ApplyOutcome::Snapshot]
        );

        let placeholders = b.placeholders("").unwrap();
        assert_eq!(placeholders.len(), 2, "the whole namespace, as names");
        let entry = b.file("notes/one.md").unwrap().unwrap();
        assert_eq!(entry.hydration, Hydration::Placeholder);
        assert_eq!(entry.size, 3);
        assert_eq!(entry.media_type, "text/markdown");
        assert!(matches!(
            b.get("notes/one.md"),
            Err(VfsError::NotHydrated(_))
        ));

        // Hydrate-on-fetch: the bytes a replica would return fill the entry.
        b.hydrate("notes/one.md", b"one").unwrap();
        assert_eq!(b.get("notes/one.md").unwrap(), b"one");
        assert_eq!(
            b.file("notes/one.md").unwrap().unwrap().hydration,
            Hydration::Present
        );
        assert_eq!(b.placeholders("").unwrap().len(), 1);

        // The join is a reading: the next metadata pull is a delta, and a
        // content pull still asks for state to fill the remaining placeholder.
        let cursor = b.sync_cursor().unwrap();
        assert!(!cursor.is_empty());
        let delta = pull_request(cursor.clone(), 100, false, true);
        assert!(!delta.state && !delta.content);
        let fill = pull_request(cursor, 100, true, true);
        assert!(fill.state && fill.content);
    }

    #[test]
    fn pull_request_state_matrix() {
        let empty = SyncCursor::new();
        let mut joined = SyncCursor::new();
        joined.observe("store-a", Hlc { ms: 1, counter: 0 });
        // Fresh store: state either way.
        assert!(pull_request(empty.clone(), 100, true, false).state);
        assert!(pull_request(empty, 100, false, false).state);
        // Joined, no placeholders: delta either way.
        assert!(!pull_request(joined.clone(), 100, true, false).state);
        assert!(!pull_request(joined.clone(), 100, false, false).state);
        // Joined with placeholders: only a content pull re-asks for state.
        assert!(pull_request(joined.clone(), 100, true, true).state);
        assert!(!pull_request(joined, 100, false, true).state);
    }

    #[test]
    fn a_request_in_the_framed_version_is_refused_by_the_whole_message_path() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, b) = pair(dir.path());
        // The two formats are told apart by number rather than by hoping a peer
        // notices: a framed request is not something this path can answer.
        let mut request = SyncRequest::new(b.sync_cursor().unwrap(), 100);
        request.version = crate::STREAM_VERSION;
        let error = a.serve_sync(&request).unwrap_err();
        assert!(error.to_string().contains("wire version"), "{error}");
    }

    #[test]
    fn two_stores_on_one_host_are_distinct_peers() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b) = pair(dir.path());

        // Same machine, so the same origin; the cursor must not rely on it.
        assert_eq!(a.writer().origin, b.writer().origin);
        assert_ne!(a.store(), b.store());

        // The store id survives reopening.
        let reopened = Vfs::open_with(
            dir.path().join("a"),
            NodeRole::Full,
            Some(&dir.path().join("cas")),
        )
        .unwrap();
        assert_eq!(reopened.store(), a.store());

        // Each store's op is in the other's future, which is what the cursor
        // keyed on origin could not express.
        a.put("a.md", b"a", "text/markdown", Expect::Any).unwrap();
        b.put("b.md", b"b", "text/markdown", Expect::Any).unwrap();

        let from_a = a.answer_sync(&b.sync_cursor().unwrap(), 100).unwrap();
        assert_eq!(from_a.ops.len(), 1, "b must still see a's write");
        let from_b = b.answer_sync(&a.sync_cursor().unwrap(), 100).unwrap();
        assert_eq!(from_b.ops.len(), 1, "a must still see b's write");
    }

    fn drain(reader: &mut Vfs, writer: &mut Vfs) -> Vec<ApplyOutcome> {
        let cursor = reader.sync_cursor().unwrap();
        let batch = writer.answer_sync(&cursor, 100).unwrap();
        assert!(
            batch.missing_content.is_empty(),
            "the writer holds its own content"
        );
        batch
            .ops
            .iter()
            .map(|op| {
                let bytes = writer.get(&op.path).unwrap();
                reader.apply_remote(op, Some(&bytes)).unwrap()
            })
            .collect()
    }

    #[test]
    fn a_peer_receives_each_op_once_and_does_not_rebroadcast_it() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b) = pair(dir.path());
        a.put("notes/one.md", b"one", "text/markdown", Expect::Any)
            .unwrap();
        a.put("notes/two.md", b"two", "text/markdown", Expect::Any)
            .unwrap();

        let outcomes = drain(&mut b, &mut a);
        assert_eq!(outcomes, vec![ApplyOutcome::Applied; 2]);
        assert_eq!(b.get("notes/one.md").unwrap(), b"one");
        assert_eq!(b.get("notes/two.md").unwrap(), b"two");

        // Applied ops are recorded, not re-queued: an echo would make every
        // store's log grow with other stores' history.
        assert!(b.pending(10).unwrap().is_empty());

        // The cursor now covers them, so the same request returns nothing.
        let again = a.answer_sync(&b.sync_cursor().unwrap(), 100).unwrap();
        assert!(again.ops.is_empty(), "{:?}", again.ops.len());
    }

    #[test]
    fn redelivery_of_an_applied_op_is_a_duplicate_not_a_second_write() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b) = pair(dir.path());
        a.put("f.md", b"v1", "text/markdown", Expect::Any).unwrap();

        let cursor = b.sync_cursor().unwrap();
        let batch = a.answer_sync(&cursor, 100).unwrap();
        let op = &batch.ops[0];
        assert_eq!(
            b.apply_remote(op, Some(b"v1")).unwrap(),
            ApplyOutcome::Applied
        );
        assert_eq!(
            b.apply_remote(op, Some(b"v1")).unwrap(),
            ApplyOutcome::Duplicate
        );
        assert_eq!(b.history("f.md").unwrap().len(), 1, "one write, not two");
    }

    #[test]
    fn a_remote_put_keeps_the_senders_media_type() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b) = pair(dir.path());
        a.put("notes/asset.txt", b"plain text", "text/plain", Expect::Any)
            .unwrap();

        let request = SyncRequest::new(b.sync_cursor().unwrap(), 100);
        let response = a.serve_sync(&request).unwrap();
        assert_eq!(response.ops.len(), 1);
        assert_eq!(response.ops[0].media_type.as_deref(), Some("text/plain"));
        assert_eq!(b.apply_sync(&response).unwrap().len(), 1);
        assert_eq!(
            b.file("notes/asset.txt")
                .unwrap()
                .expect("synced file")
                .media_type,
            "text/plain"
        );
    }

    #[test]
    fn an_op_built_on_a_head_that_moved_is_diverged_not_applied() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b) = pair(dir.path());

        // Both stores start from the same content.
        a.put("f.md", b"v1", "text/markdown", Expect::Any).unwrap();
        drain(&mut b, &mut a);

        // Each edits it independently.
        a.put("f.md", b"from-a", "text/markdown", Expect::Any)
            .unwrap();
        b.put("f.md", b"from-b", "text/markdown", Expect::Any)
            .unwrap();

        let cursor = b.sync_cursor().unwrap();
        let batch = a.answer_sync(&cursor, 100).unwrap();
        let op = &batch.ops[0];
        assert_eq!(
            b.apply_remote(op, Some(b"from-a")).unwrap(),
            ApplyOutcome::Diverged,
            "applying would have discarded b's own write"
        );
        assert_eq!(b.get("f.md").unwrap(), b"from-b", "nothing overwritten");

        // Divergence is not a receipt: the op can be retried once the
        // divergence is resolved rather than being silently dropped.
        assert!(!b.sync_cursor().unwrap().covers(op));
    }

    #[test]
    fn content_that_does_not_match_its_name_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b) = pair(dir.path());
        a.put("f.md", b"real", "text/markdown", Expect::Any)
            .unwrap();

        let cursor = b.sync_cursor().unwrap();
        let batch = a.answer_sync(&cursor, 100).unwrap();
        let op = &batch.ops[0];
        let error = b.apply_remote(op, Some(b"forged")).unwrap_err();
        assert!(matches!(error, VfsError::InvalidContentId(_)), "{error:?}");
        assert!(b.file("f.md").unwrap().is_none());
    }

    #[test]
    fn ops_are_ordered_by_clock_across_two_writers() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, _) = pair(dir.path());
        a.set_writer(crate::Writer::new("alice", "studio"));
        a.put("a.md", b"a", "text/markdown", Expect::Any).unwrap();
        a.set_writer(crate::Writer::new("carol", "studio"));
        a.put("b.md", b"b", "text/markdown", Expect::Any).unwrap();

        let cursor = SyncCursor::new();
        let batch = a.answer_sync(&cursor, 100).unwrap();
        assert_eq!(batch.ops.len(), 2);
        assert!(batch.ops[0].hlc < batch.ops[1].hlc);
        assert_eq!(batch.ops[0].actor, "alice");
        assert_eq!(batch.ops[1].actor, "carol");
    }

    /// Wait until the wall clock has moved past `hlc`.
    ///
    /// `older_than` is a grace window, so a zero-width one can only drop a row
    /// written in an earlier millisecond. Sleeping is what makes that true
    /// rather than likely.
    fn wait_past(hlc: Hlc) {
        while now_ms() <= hlc.ms {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// The newest op this store has queued, which is the one a drop has to
    /// wait for.
    fn newest(vfs: &Vfs) -> Hlc {
        vfs.pending(100).unwrap().last().unwrap().hlc
    }

    fn snapshot_content(vfs: &Vfs, snapshot: &Snapshot) -> Vec<ContentBlob> {
        snapshot
            .entries
            .iter()
            .filter_map(|entry| {
                let content_id = entry.content_id.as_ref()?;
                Some(ContentBlob::from_bytes(
                    content_id,
                    &vfs.content(content_id).unwrap(),
                ))
            })
            .collect()
    }

    #[test]
    fn a_peer_behind_the_horizon_is_given_a_snapshot_not_a_short_delta() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b) = pair(dir.path());

        // b sees one write, so its cursor is a real reading that can later be
        // left behind rather than an empty one that was never caught up.
        a.put("notes/one.md", b"one", "text/markdown", Expect::Any)
            .unwrap();
        drain(&mut b, &mut a);
        a.put("notes/two.md", b"two", "text/markdown", Expect::Any)
            .unwrap();

        wait_past(newest(&a));
        let report = a.compact(std::time::Duration::ZERO).unwrap();
        assert_eq!(report.dropped_ops.values().sum::<u64>(), 2);
        assert!(report.horizons.contains_key(a.store()));

        // The delta b would get starts after the hole and looks complete, which
        // is precisely the failure being replaced: it is told the log cannot
        // reach it and handed the state instead.
        let cursor = b.sync_cursor().unwrap();
        let batch = a.answer_sync(&cursor, 100).unwrap();
        assert!(batch.ops.is_empty(), "{:?}", batch.ops);
        assert!(
            batch.snapshot.is_some(),
            "a gap must be answered with state"
        );

        let request = SyncRequest::new(b.sync_cursor().unwrap(), 100);
        let response = a.serve_sync(&request).unwrap();
        assert!(response.ops.is_empty());
        assert_eq!(
            b.apply_sync(&response).unwrap(),
            vec![ApplyOutcome::Snapshot]
        );

        // The point of the trip: both writes are here, including the one whose
        // op was dropped before b could ever see it.
        assert_eq!(b.get("notes/one.md").unwrap(), b"one");
        assert_eq!(b.get("notes/two.md").unwrap(), b"two");
    }

    #[test]
    fn a_store_with_unsynced_work_refuses_a_snapshot_and_loses_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b) = pair(dir.path());
        a.put("shared.md", b"from-a", "text/markdown", Expect::Any)
            .unwrap();
        b.put("local.md", b"from-b", "text/markdown", Expect::Any)
            .unwrap();

        let snapshot = a.snapshot().unwrap();
        let content = snapshot_content(&a, &snapshot);

        // b's write exists nowhere else yet. Replacing the namespace would
        // delete the only copy, so the snapshot is refused instead.
        let error = b.apply_snapshot(&snapshot, &content).unwrap_err();
        assert!(
            matches!(error, VfsError::SnapshotRefused { pending: 1 }),
            "{error:?}"
        );
        assert_eq!(b.get("local.md").unwrap(), b"from-b");
        assert!(
            b.file("shared.md").unwrap().is_none(),
            "refused means untouched, not half applied"
        );

        // Once the local op has been acknowledged there is nothing left to
        // lose, and the snapshot goes through.
        let ids: Vec<i64> = b.pending(10).unwrap().iter().map(|op| op.id).collect();
        b.ack(&ids).unwrap();
        b.apply_snapshot(&snapshot, &content).unwrap();
        assert_eq!(b.get("shared.md").unwrap(), b"from-a");
        assert!(
            b.file("local.md").unwrap().is_none(),
            "a snapshot is the state, not a merge into it"
        );
    }

    #[test]
    fn incremental_sync_resumes_after_a_snapshot_without_redelivering_it() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b) = pair(dir.path());
        a.put("notes/one.md", b"one", "text/markdown", Expect::Any)
            .unwrap();
        drain(&mut b, &mut a);
        a.put("notes/two.md", b"two", "text/markdown", Expect::Any)
            .unwrap();
        wait_past(newest(&a));
        a.compact(std::time::Duration::ZERO).unwrap();

        let request = SyncRequest::new(b.sync_cursor().unwrap(), 100);
        let response = a.serve_sync(&request).unwrap();
        assert!(response.snapshot.is_some());
        assert_eq!(
            b.apply_sync(&response).unwrap(),
            vec![ApplyOutcome::Snapshot]
        );
        assert!(
            b.horizons().unwrap().contains_key(a.store()),
            "adopting the watermark is what makes the next answer a delta"
        );

        // Everything up to the watermark is now b's own horizon, so the next
        // answer is the write that follows it and nothing else: no replay of
        // what the snapshot already carried, no duplicate writes.
        a.put("notes/three.md", b"three", "text/markdown", Expect::Any)
            .unwrap();
        let request = SyncRequest::new(b.sync_cursor().unwrap(), 100);
        let response = a.serve_sync(&request).unwrap();
        assert!(response.snapshot.is_none(), "b is past the horizon now");
        assert_eq!(response.ops.len(), 1);
        assert_eq!(response.ops[0].path, "notes/three.md");
        assert_eq!(
            b.apply_sync(&response).unwrap(),
            vec![ApplyOutcome::Applied]
        );
        assert_eq!(b.get("notes/three.md").unwrap(), b"three");
        assert_eq!(b.get("notes/one.md").unwrap(), b"one");
    }

    #[test]
    fn compaction_never_drops_an_op_newer_than_the_cutoff() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, _) = pair(dir.path());
        a.put("recent.md", b"recent", "text/markdown", Expect::Any)
            .unwrap();

        // A grace window is a threshold, not a trigger: a write made now is
        // newer than a cutoff an hour in the past, so it survives untouched.
        let report = a.compact(std::time::Duration::from_secs(3600)).unwrap();
        assert!(report.dropped_ops.is_empty(), "{:?}", report.dropped_ops);
        assert!(
            report.horizons.is_empty(),
            "nothing dropped means no horizon to raise"
        );
        assert_eq!(a.pending(10).unwrap().len(), 1);

        // Only once the clock has moved past it does a zero-width window see it
        // as old, which is the boundary the first assertion was guarding.
        wait_past(newest(&a));
        let report = a.compact(std::time::Duration::ZERO).unwrap();
        assert_eq!(report.dropped_ops.values().sum::<u64>(), 1);
        assert!(a.pending(10).unwrap().is_empty());
    }

    #[test]
    fn an_op_redelivered_below_the_applied_horizon_is_a_duplicate() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b) = pair(dir.path());
        a.put("f.md", b"v1", "text/markdown", Expect::Any).unwrap();

        let cursor = b.sync_cursor().unwrap();
        let op = a.answer_sync(&cursor, 100).unwrap().ops[0].clone();
        assert_eq!(
            b.apply_remote(&op, Some(b"v1")).unwrap(),
            ApplyOutcome::Applied
        );

        // Truncation takes the per-op receipt with it, so the receipt can no
        // longer be what recognises the redelivery.
        wait_past(op.hlc);
        let report = b.compact(std::time::Duration::ZERO).unwrap();
        assert_eq!(report.dropped_receipts.get(&op.store), Some(&1));
        assert!(
            report.horizons.get(&op.store).is_some_and(|h| *h >= op.hlc),
            "the horizon is what is left of the receipt"
        );
        assert!(!b.applied_cursor().unwrap().covers(&op));

        // Horizon membership replaces it: already reflected in this store's
        // state, so not a second write — and not a divergence from a head this
        // store never lost.
        assert_eq!(
            b.apply_remote(&op, Some(b"v1")).unwrap(),
            ApplyOutcome::Duplicate
        );
        assert_eq!(b.history("f.md").unwrap().len(), 1, "one write, not two");

        // And the horizon cannot be walked back by a later snapshot whose
        // watermark is older: a claim about what was dropped is not something a
        // peer gets to lower, or the duplicate above would be applied twice.
        let mut older = SyncCursor::new();
        older.observe(
            &op.store,
            Hlc {
                ms: op.hlc.ms - 1,
                ..Hlc::default()
            },
        );
        b.apply_snapshot(
            &Snapshot {
                entries: Vec::new(),
                watermark: older,
            },
            &[],
        )
        .unwrap();
        assert_eq!(
            b.horizons().unwrap().get(&op.store),
            report.horizons.get(&op.store)
        );
    }

    #[test]
    fn an_unresolved_divergence_pins_compaction_so_the_op_stays_deferred() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b) = pair(dir.path());

        // Both stores start from the same content, then each edits it.
        a.put("f.md", b"v1", "text/markdown", Expect::Any).unwrap();
        drain(&mut b, &mut a);
        a.put("f.md", b"from-a", "text/markdown", Expect::Any)
            .unwrap();
        b.put("f.md", b"from-b", "text/markdown", Expect::Any)
            .unwrap();

        let cursor = b.sync_cursor().unwrap();
        let op = a.answer_sync(&cursor, 100).unwrap().ops[0].clone();
        assert_eq!(
            b.apply_remote(&op, Some(b"from-a")).unwrap(),
            ApplyOutcome::Diverged
        );

        // The refusal is recorded rather than forgotten. Without the record
        // compaction has nothing to stop at, and the retry below would be
        // swallowed as a duplicate of a write this store does not hold.
        let divergences = b.divergences().unwrap();
        assert_eq!(divergences.len(), 1);
        assert_eq!(divergences[0].store, op.store);
        assert_eq!(divergences[0].hlc, op.hlc);
        assert_eq!(divergences[0].path, "f.md");

        // Compaction is asked to take everything, and the clock has moved past
        // the op — but the horizon must not reach a divergence whose bytes are
        // gone. This is the case expiry cannot rescue: nothing is on disk to
        // keep, so forgetting the record would swallow the write below.
        b.apply_remove(&divergences[0].copy_path(), "test", "test", "")
            .unwrap();
        wait_past(op.hlc);
        let report = b.compact(std::time::Duration::ZERO).unwrap();
        assert!(
            report.horizons.get(&op.store).is_none_or(|h| *h < op.hlc),
            "{:?}",
            report.horizons
        );
        assert_eq!(
            report.pinned.get(&op.store),
            Some(&op.hlc),
            "the pass is held at the divergence, and the report says so"
        );
        assert!(
            report.expired_divergences.is_empty(),
            "nothing was forgotten, because nothing was kept"
        );

        // The retry is deferred again, not counted as already applied, and the
        // local head is still the one b wrote.
        assert_eq!(
            b.apply_remote(&op, Some(b"from-a")).unwrap(),
            ApplyOutcome::Diverged
        );
        assert_eq!(b.get("f.md").unwrap(), b"from-b");
    }

    #[test]
    fn resolving_a_divergence_lets_the_horizon_move_past_it() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b) = pair(dir.path());
        a.put("f.md", b"v1", "text/markdown", Expect::Any).unwrap();
        drain(&mut b, &mut a);
        a.put("f.md", b"from-a", "text/markdown", Expect::Any)
            .unwrap();
        b.put("f.md", b"from-b", "text/markdown", Expect::Any)
            .unwrap();

        let cursor = b.sync_cursor().unwrap();
        let op = a.answer_sync(&cursor, 100).unwrap().ops[0].clone();
        assert_eq!(
            b.apply_remote(&op, Some(b"from-a")).unwrap(),
            ApplyOutcome::Diverged
        );
        wait_past(op.hlc);

        // A human decides the local head wins, which is the only thing that can
        // settle a difference the store cannot settle itself.
        assert!(b.resolve_divergence(&op.store, op.hlc).unwrap());
        assert!(b.divergences().unwrap().is_empty());
        assert!(
            !b.resolve_divergence(&op.store, op.hlc).unwrap(),
            "resolving is not something that happens twice"
        );

        // With nothing open, a later write can be dropped on the next pass and
        // the horizon passes the old divergence clock.
        a.put("g.md", b"g", "text/markdown", Expect::Any).unwrap();
        let cursor = b.sync_cursor().unwrap();
        let batch = a.answer_sync(&cursor, 100).unwrap();
        let later = batch
            .ops
            .iter()
            .find(|candidate| candidate.path == "g.md")
            .cloned()
            .unwrap();
        assert_eq!(
            b.apply_remote(&later, Some(b"g")).unwrap(),
            ApplyOutcome::Applied
        );

        wait_past(later.hlc);
        let report = b.compact(std::time::Duration::ZERO).unwrap();
        assert!(report.pinned.is_empty());
        assert!(
            report.horizons.get(&op.store).is_some_and(|h| *h > op.hlc),
            "{:?}",
            report.horizons
        );

        // And the op that was deferred is now genuinely moot rather than
        // pending: the resolution is what makes that difference.
        assert_eq!(
            b.apply_remote(&op, Some(b"from-a")).unwrap(),
            ApplyOutcome::Duplicate
        );
    }

    #[test]
    fn a_snapshot_settles_the_divergences_its_watermark_covers() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b) = pair(dir.path());
        a.put("f.md", b"v1", "text/markdown", Expect::Any).unwrap();
        drain(&mut b, &mut a);
        a.put("f.md", b"from-a", "text/markdown", Expect::Any)
            .unwrap();
        b.put("f.md", b"from-b", "text/markdown", Expect::Any)
            .unwrap();

        let cursor = b.sync_cursor().unwrap();
        let op = a.answer_sync(&cursor, 100).unwrap().ops[0].clone();
        assert_eq!(
            b.apply_remote(&op, Some(b"from-a")).unwrap(),
            ApplyOutcome::Diverged
        );

        // A snapshot replaces the state the divergence was a difference about,
        // so it settles the record rather than leaving a stale pin behind.
        let ids: Vec<i64> = b.pending(10).unwrap().iter().map(|op| op.id).collect();
        b.ack(&ids).unwrap();
        let snapshot = a.snapshot().unwrap();
        let content = snapshot_content(&a, &snapshot);
        b.apply_snapshot(&snapshot, &content).unwrap();

        assert!(b.divergences().unwrap().is_empty());
        assert_eq!(b.get("f.md").unwrap(), b"from-a");
        assert!(
            horizon_covers(&b.horizons().unwrap(), &op),
            "watermark horizon is origin-scoped, not bare-store"
        );
        assert_eq!(
            b.apply_remote(&op, Some(b"from-a")).unwrap(),
            ApplyOutcome::Duplicate,
            "the state now holds the write the op wanted"
        );
    }

    #[test]
    fn a_divergence_that_finally_fits_is_settled_and_stops_pinning() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b) = pair(dir.path());
        a.put("f.md", b"v1", "text/markdown", Expect::Any).unwrap();
        drain(&mut b, &mut a);

        // b edits the path, so a's next write was based on a head b no longer
        // has: the write is deferred rather than overwriting b's work.
        b.put("f.md", b"from-b", "text/markdown", Expect::Any)
            .unwrap();
        a.put("f.md", b"from-a", "text/markdown", Expect::Any)
            .unwrap();
        let cursor = b.sync_cursor().unwrap();
        let op = a.answer_sync(&cursor, 100).unwrap().ops[0].clone();
        assert_eq!(
            b.apply_remote(&op, Some(b"from-a")).unwrap(),
            ApplyOutcome::Diverged
        );
        assert_eq!(b.divergences().unwrap().len(), 1);

        // b puts its head back to what a's write was built on. The retry now
        // fits, so the deferral is settled by the write itself and the record
        // must not linger.
        b.put("f.md", b"v1", "text/markdown", Expect::Any).unwrap();
        assert_eq!(
            b.apply_remote(&op, Some(b"from-a")).unwrap(),
            ApplyOutcome::Applied
        );
        assert!(
            b.divergences().unwrap().is_empty(),
            "a resolved divergence must not keep pinning compaction"
        );
        assert_eq!(b.get("f.md").unwrap(), b"from-a");
    }

    #[test]
    fn a_restart_does_not_let_a_new_write_land_under_a_horizon() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("a");
        let cas = dir.path().join("cas");

        let mut store = Vfs::open_with(&root, NodeRole::Full, Some(&cas)).unwrap();
        store
            .put("one.md", b"one", "text/markdown", Expect::Any)
            .unwrap();
        let dropped = store.pending(10).unwrap().last().unwrap().clone();
        wait_past(dropped.hlc);
        let report = store.compact(Duration::ZERO).unwrap();
        assert!(
            report
                .horizons
                .get(store.store())
                .is_some_and(|horizon| *horizon >= dropped.hlc),
            "the op is gone and the horizon says so"
        );
        drop(store);

        // The clock the reopened store reads is an hour behind the reading it
        // already used, which is what a restored VM or a corrected RTC looks
        // like. A store that restarted at zero would stamp under its own
        // horizon here.
        crate::vfs::set_stored_hlc(
            &root,
            Hlc {
                ms: now_ms() + 3_600_000,
                counter: 0,
            },
        );
        let mut store = Vfs::open_with(&root, NodeRole::Full, Some(&cas)).unwrap();

        // The horizon, not the clock, is what turns an old op away.
        assert_eq!(
            store.apply_remote(&dropped, Some(b"one")).unwrap(),
            ApplyOutcome::Duplicate
        );

        // And the write made after the restart is above that horizon, so no peer
        // can mistake it for one it has already seen.
        store
            .put("two.md", b"two", "text/markdown", Expect::Any)
            .unwrap();
        let fresh = store.pending(10).unwrap().last().unwrap().hlc;
        assert!(fresh > dropped.hlc);
        assert!(
            store
                .horizons()
                .unwrap()
                .get(store.store())
                .is_some_and(|horizon| fresh > *horizon)
        );
    }

    #[test]
    fn compacting_twice_reports_nothing_the_second_time() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b) = pair(dir.path());
        a.put("notes/one.md", b"one", "text/markdown", Expect::Any)
            .unwrap();
        a.put("notes/two.md", b"two", "text/markdown", Expect::Any)
            .unwrap();
        drain(&mut b, &mut a);

        wait_past(newest(&a));
        let first = a.compact(std::time::Duration::ZERO).unwrap();
        assert_eq!(first.dropped_ops.values().sum::<u64>(), 2);
        assert!(
            first.dropped_receipts.is_empty(),
            "a wrote these; it received nothing"
        );

        // Nothing is left to drop, and the horizon has not moved: the second
        // pass is the same answer, not a second round of truncation.
        let second = a.compact(std::time::Duration::ZERO).unwrap();
        assert!(second.dropped_ops.is_empty(), "{:?}", second.dropped_ops);
        assert!(second.dropped_receipts.is_empty());
        assert_eq!(second.horizons, first.horizons);
    }

    #[test]
    fn a_conflict_copy_keeps_the_directory_and_takes_the_extension() {
        assert_eq!(
            conflict_path("docs/report.pdf", "agora", 1_760_000_000_000),
            "docs/report (diverged from agora 2025-10-09).pdf"
        );
        assert_eq!(
            conflict_path("README", "studio", 0),
            "README (diverged from studio 1970-01-01)"
        );
        // A leading dot is part of the name; `.env` has no extension to keep.
        assert_eq!(
            conflict_path("a/.env", "studio", 0),
            "a/.env (diverged from studio 1970-01-01)"
        );
        assert_eq!(
            conflict_path("lib.tar.gz", "studio", 0),
            "lib.tar (diverged from studio 1970-01-01).gz"
        );
    }

    #[test]
    fn a_refused_write_is_kept_as_a_visible_file() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b) = pair(dir.path());
        a.put("f.md", b"v1", "text/markdown", Expect::Any).unwrap();
        drain(&mut b, &mut a);
        a.put("f.md", b"from-a", "text/markdown", Expect::Any)
            .unwrap();
        b.put("f.md", b"from-b", "text/markdown", Expect::Any)
            .unwrap();

        let cursor = b.sync_cursor().unwrap();
        let op = a.answer_sync(&cursor, 100).unwrap().ops[0].clone();
        assert_eq!(
            b.apply_remote(&op, Some(b"from-a")).unwrap(),
            ApplyOutcome::Diverged
        );

        // Ours keeps the path, theirs becomes a file a person can see.
        assert_eq!(b.get("f.md").unwrap(), b"from-b");
        let divergence = b.divergences().unwrap().remove(0);
        let copy = divergence.copy_path();
        assert!(copy.starts_with("f (diverged from "), "{copy}");
        assert_eq!(b.get(&copy).unwrap(), b"from-a");
    }

    #[test]
    fn taking_the_copy_replaces_the_file_and_forgets_the_refusal() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b) = pair(dir.path());
        a.put("f.md", b"v1", "text/markdown", Expect::Any).unwrap();
        drain(&mut b, &mut a);
        a.put("f.md", b"from-a", "text/markdown", Expect::Any)
            .unwrap();
        b.put("f.md", b"from-b", "text/markdown", Expect::Any)
            .unwrap();
        let cursor = b.sync_cursor().unwrap();
        let op = a.answer_sync(&cursor, 100).unwrap().ops[0].clone();
        assert_eq!(
            b.apply_remote(&op, Some(b"from-a")).unwrap(),
            ApplyOutcome::Diverged
        );
        let divergence = b.divergences().unwrap().remove(0);
        let copy = divergence.copy_path();

        assert!(
            b.accept_divergence(&divergence.store, divergence.hlc)
                .unwrap()
        );
        assert_eq!(b.get("f.md").unwrap(), b"from-a");
        assert!(
            b.file(&copy).unwrap().is_none(),
            "the copy is redundant now"
        );
        assert!(b.divergences().unwrap().is_empty());
    }

    #[test]
    fn keeping_ours_leaves_the_copy_as_the_record_of_what_arrived() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b) = pair(dir.path());
        a.put("f.md", b"v1", "text/markdown", Expect::Any).unwrap();
        drain(&mut b, &mut a);
        a.put("f.md", b"from-a", "text/markdown", Expect::Any)
            .unwrap();
        b.put("f.md", b"from-b", "text/markdown", Expect::Any)
            .unwrap();
        let cursor = b.sync_cursor().unwrap();
        let op = a.answer_sync(&cursor, 100).unwrap().ops[0].clone();
        assert_eq!(
            b.apply_remote(&op, Some(b"from-a")).unwrap(),
            ApplyOutcome::Diverged
        );
        let divergence = b.divergences().unwrap().remove(0);
        let copy = divergence.copy_path();

        assert!(
            b.resolve_divergence(&divergence.store, divergence.hlc)
                .unwrap()
        );
        assert_eq!(b.get("f.md").unwrap(), b"from-b");
        assert_eq!(b.get(&copy).unwrap(), b"from-a");
        assert!(b.divergences().unwrap().is_empty());
    }

    #[test]
    fn compaction_forgets_a_divergence_only_once_its_bytes_are_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b) = pair(dir.path());
        a.put("f.md", b"v1", "text/markdown", Expect::Any).unwrap();
        drain(&mut b, &mut a);
        a.put("f.md", b"from-a", "text/markdown", Expect::Any)
            .unwrap();
        b.put("f.md", b"from-b", "text/markdown", Expect::Any)
            .unwrap();
        let cursor = b.sync_cursor().unwrap();
        let op = a.answer_sync(&cursor, 100).unwrap().ops[0].clone();
        assert_eq!(
            b.apply_remote(&op, Some(b"from-a")).unwrap(),
            ApplyOutcome::Diverged
        );
        let divergence = b.divergences().unwrap().remove(0);
        let copy = divergence.copy_path();

        // Without the bytes there is nothing to keep, so the record must go on
        // pinning rather than being expired into the void.
        b.apply_remove(&copy, "test", "test", "").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let pinned = b.compact(std::time::Duration::from_millis(1)).unwrap();
        assert!(pinned.expired_divergences.is_empty());
        assert_eq!(b.divergences().unwrap().len(), 1);

        // With the copy back, the same pass forgets it and says so.
        b.put(&copy, b"from-a", "text/markdown", Expect::Any)
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let expired = b.compact(std::time::Duration::from_millis(1)).unwrap();
        assert_eq!(expired.expired_divergences.get(&divergence.store), Some(&1));
        assert!(b.divergences().unwrap().is_empty());
        assert_eq!(
            b.get(&copy).unwrap(),
            b"from-a",
            "forgetting the refusal must not delete what arrived"
        );
    }

    #[test]
    fn ops_after_pages_past_a_covered_prefix_larger_than_the_window() {
        // Regression: filtering one oldest window (limit*4) returned zero
        // forever once 10k covered ops preceded 5 unseen ones.
        let dir = tempfile::tempdir().unwrap();
        let (a, _b) = pair(dir.path());
        {
            let tx = a.db.unchecked_transaction().unwrap();
            for i in 0..10_005i64 {
                tx.execute(
                    "INSERT INTO sync_queue(op,path,version,created_at_ms,actor,origin,hlc_ms,hlc_counter,worktree,store)
                     VALUES('upsert',?1,1,?2,'t','host-a',?2,0,'','store-x')",
                    params![format!("f{i}.md"), 1_000_000 + i],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        }
        let mut cursor = SyncCursor::new();
        cursor.observe_origin(
            "store-x",
            "host-a",
            Hlc {
                ms: 1_000_000 + 9_999,
                counter: 0,
            },
        );
        let ops = a.ops_after(&cursor, 2000).unwrap();
        assert_eq!(ops.len(), 5);
        assert_eq!(ops[0].path, "f10000.md");
    }

    #[test]
    fn a_local_write_does_not_cover_a_peer_op_from_another_origin() {
        // Fleet fixture: same desktop path on two hosts means same store
        // id, different origin. The receiver's newer local write must not
        // mask the sender's older, never-received op.
        let dir = tempfile::tempdir().unwrap();
        let (mut a, mut b) = pair(dir.path());
        a.put("peer.md", b"from-peer", "text/markdown", Expect::Any)
            .unwrap();
        // Restamp a's op as the same store b holds, from another host, older
        // than the local write b is about to make.
        a.db.execute(
            "UPDATE sync_queue SET store=?1, origin='host-a', hlc_ms=1000, hlc_counter=0",
            params![b.store()],
        )
        .unwrap();
        b.put("local.md", b"local", "text/markdown", Expect::Any)
            .unwrap();
        let cursor = b.sync_cursor().unwrap();
        let batch = a.answer_sync(&cursor, 100).unwrap();
        assert_eq!(batch.ops.len(), 1, "peer op masked by local write");
        assert_eq!(batch.ops[0].path, "peer.md");
        assert!(!cursor.covers(&batch.ops[0]));

        // Applying records the real origin, and the receipt then covers
        // that origin only, not a third host at the same clock.
        let op = batch.ops[0].clone();
        assert_eq!(
            b.apply_remote(&op, Some(b"from-peer")).unwrap(),
            ApplyOutcome::Applied
        );
        let recorded: String =
            b.db.query_row("SELECT origin FROM applied", [], |row| row.get(0))
                .unwrap();
        assert_eq!(recorded, "host-a");
        assert!(b.sync_cursor().unwrap().covers(&op));
        let mut third = op.clone();
        third.origin = "host-c".to_string();
        assert!(!b.applied_cursor().unwrap().covers(&third));
    }

    #[test]
    fn a_legacy_applied_receipt_still_covers_as_a_wildcard() {
        let dir = tempfile::tempdir().unwrap();
        let (mut a, b) = pair(dir.path());
        a.put("f.md", b"v1", "text/markdown", Expect::Any).unwrap();
        let op = a.pending(1).unwrap().remove(0);
        // Pre-fix receipt shape: origin column holds the store.
        b.db.execute(
            "INSERT INTO applied(store,origin,hlc_ms,hlc_counter) VALUES(?1,?1,?2,?3)",
            params![op.store, op.hlc.ms, i64::from(op.hlc.counter)],
        )
        .unwrap();
        assert!(b.applied_cursor().unwrap().covers(&op));
        assert!(b.sync_cursor().unwrap().covers(&op));
    }

    #[test]
    fn pack_content_pages_a_delta_to_the_byte_budget() {
        assert_eq!(budget_prefix(&[10, 10, 10], 25), 2);
        assert_eq!(budget_prefix(&[100, 1], 25), 1, "first op always fits");
        assert_eq!(budget_prefix(&[], 25), 0);
        let dir = tempfile::tempdir().unwrap();
        let (mut a, b) = pair(dir.path());
        for (name, byte) in [("a.bin", 7u8), ("b.bin", 8), ("c.bin", 9)] {
            a.put(name, &[byte; 100], "application/octet-stream", Expect::Any)
                .unwrap();
        }
        let batch = a.answer_sync(&b.sync_cursor().unwrap(), 100).unwrap();
        let response = a.pack_content_budget(batch, true, 250).unwrap();
        assert_eq!(response.ops.len(), 2);
        assert_eq!(response.remaining, 1);
        let carried: usize = response
            .content
            .iter()
            .map(|blob| blob.data.len() / 2)
            .sum();
        assert!(carried <= 250, "carried {carried}");
        // The held-back op is exactly what the next pull asks for.
        let mut b = b;
        b.apply_sync(&response).unwrap();
        let next = a
            .serve_sync(&SyncRequest::new(b.sync_cursor().unwrap(), 100))
            .unwrap();
        assert_eq!(next.ops.len(), 1);
        assert_eq!(next.remaining, 0);
    }
}
