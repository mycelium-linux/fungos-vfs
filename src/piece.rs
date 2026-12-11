//! Pieces: one blob, many holders.
//!
//! This is the one idea from BitTorrent (and so from Resilio Sync) worth taking.
//! Their protocol splits a file into hashed pieces and fetches whichever pieces
//! it is missing from whichever peers have them; ours asked a single source for
//! a whole `Vec<u8>` and failed if that source did not answer. The difference is
//! not speed on a good day — it is whether a machine holding *half* of something
//! is useful to a machine holding the other half.
//!
//! The wire already carries ranges (`unibus.content.fetch.v1` bounded by
//! `MAX_RANGE_BYTES`); what was missing is a manifest that makes each range
//! independently verifiable, so pieces can come from anyone rather than being
//! concatenated from one provider.
//!
//! Piece size is 256 KiB, which is what UnixFS chunks by. That is deliberate:
//! the identity layer is already IPFS-compatible (a raw blake3 CIDv1's digest is
//! our `ContentId` byte for byte), and matching the chunk size means a UnixFS
//! producer could become one more [`PieceSource`] without changing this module.

use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};

use crate::ContentId;

/// Bytes in one piece. 256 KiB, the UnixFS default.
pub const PIECE_SIZE: u32 = 256 * 1024;

/// One verifiable slice of a blob.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Piece {
    pub offset: u64,
    pub length: u32,
    /// blake3 of this slice alone, so it can be checked without its neighbours.
    pub content_id: ContentId,
}

/// What a blob is made of, and the id the whole thing answers to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub content_id: ContentId,
    pub size: u64,
    pub piece_size: u32,
    pub pieces: Vec<Piece>,
}

/// Why a blob could not be assembled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PieceError {
    /// A source answered with bytes of the wrong length for the piece.
    WrongLength { expected: u32, got: usize },
    /// A source answered with bytes that do not hash to the piece id.
    WrongBytes { piece: ContentId },
    /// No source answered for this piece.
    NoSource { piece: ContentId },
    /// Every piece arrived but the whole does not match the blob id.
    WholeBlobMismatch { expected: ContentId },
}

impl std::fmt::Display for PieceError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WrongLength { expected, got } => {
                write!(formatter, "piece was {got} bytes, not {expected}")
            }
            Self::WrongBytes { piece } => write!(formatter, "piece {piece} does not match its id"),
            Self::NoSource { piece } => write!(formatter, "no source has piece {piece}"),
            Self::WholeBlobMismatch { expected } => {
                write!(formatter, "assembled bytes are not {expected}")
            }
        }
    }
}

impl std::error::Error for PieceError {}

impl Manifest {
    /// The manifest for these bytes.
    ///
    /// Empty input is one empty piece rather than zero pieces, so a manifest
    /// always describes a blob that can be fetched rather than one that is
    /// trivially complete.
    #[must_use]
    pub fn of(bytes: &[u8]) -> Self {
        let mut pieces = Vec::new();
        let mut offset = 0usize;
        loop {
            let end = (offset + PIECE_SIZE as usize).min(bytes.len());
            let slice = &bytes[offset..end.max(offset)];
            pieces.push(Piece {
                offset: offset as u64,
                length: (slice.len()) as u32,
                content_id: ContentId::from_bytes(slice),
            });
            if end >= bytes.len() {
                break;
            }
            offset = end;
        }
        Self {
            content_id: ContentId::from_bytes(bytes),
            size: bytes.len() as u64,
            piece_size: PIECE_SIZE,
            pieces,
        }
    }

    /// The piece covering `offset`, if any.
    #[must_use]
    pub fn piece_at(&self, offset: u64) -> Option<&Piece> {
        self.pieces
            .iter()
            .find(|piece| offset >= piece.offset && offset < piece.offset + u64::from(piece.length))
    }

    /// Assemble and check a complete set of pieces.
    pub fn verify(&self, bytes: &[u8]) -> Result<(), PieceError> {
        if ContentId::from_bytes(bytes) != self.content_id {
            return Err(PieceError::WholeBlobMismatch {
                expected: self.content_id.clone(),
            });
        }
        Ok(())
    }
}

/// Somewhere pieces can be asked for.
///
/// Deliberately per-piece rather than per-file: a source may hold only part of a
/// blob, which is the whole point.
pub trait PieceSource: Send + Sync {
    fn name(&self) -> &str {
        "source"
    }

    /// A hint for rarest-first ordering. It is never authority: every returned
    /// piece is still length- and BLAKE3-checked against the manifest.
    fn has(&self, _piece: &Piece) -> bool {
        true
    }

    fn piece(&self, piece: &Piece) -> Result<Vec<u8>, String>;
}

/// Which pieces are already held, in manifest order.
pub type Have = Vec<Option<Vec<u8>>>;

/// A fresh `Have` for a manifest: nothing held yet.
#[must_use]
pub fn empty_have(manifest: &Manifest) -> Have {
    vec![None; manifest.pieces.len()]
}

/// Fill whatever is missing from the sources, cheapest-first and in order.
///
/// A source that answers with the wrong bytes is retried against the next one
/// rather than accepted — a piece is verifiable on its own, which is what makes
/// trusting no single peer acceptable here.
///
/// `have` is taken by `&mut` so an interrupted fill keeps what it already
/// verified: resumption is a consequence of the representation rather than a
/// separate feature.
pub fn fetch(
    manifest: &Manifest,
    sources: &[&dyn PieceSource],
    have: &mut Have,
) -> Result<Vec<u8>, PieceError> {
    if have.len() != manifest.pieces.len() {
        *have = empty_have(manifest);
    }
    let mut cursor = 0usize;
    for (index, piece) in manifest.pieces.iter().enumerate() {
        if have[index].is_some() {
            continue;
        }
        let mut found = None;
        for attempt in 0..sources.len() {
            let source = sources[(cursor + attempt) % sources.len()];
            let Ok(bytes) = source.piece(piece) else {
                continue;
            };
            if bytes.len() != piece.length as usize {
                continue;
            }
            if ContentId::from_bytes(&bytes) != piece.content_id {
                continue;
            }
            found = Some(bytes);
            // Start from the source that worked last time: it is the one most
            // likely to hold the next piece too.
            cursor = (cursor + attempt) % sources.len();
            break;
        }
        match found {
            Some(bytes) => have[index] = Some(bytes),
            None => {
                return Err(PieceError::NoSource {
                    piece: piece.content_id.clone(),
                });
            }
        }
    }
    let mut out = Vec::with_capacity(manifest.size as usize);
    for piece in have.iter().flatten() {
        out.extend_from_slice(piece);
    }
    manifest.verify(&out)?;
    Ok(out)
}

/// Persisted bitset of pieces that have been independently verified.
///
/// The bitmap is metadata only; the caller keeps the bytes (`Have`) separately.
/// It is serializable so a later process can resume without re-fetching pieces
/// that already passed their per-piece digest check.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifiedRanges {
    pub content_id: ContentId,
    pub size: u64,
    pub piece_size: u32,
    bits: Vec<u8>,
}

impl VerifiedRanges {
    #[must_use]
    pub fn for_manifest(manifest: &Manifest) -> Self {
        Self {
            content_id: manifest.content_id.clone(),
            size: manifest.size,
            piece_size: manifest.piece_size,
            bits: vec![0u8; manifest.pieces.len().div_ceil(8)],
        }
    }

    pub fn from_have(manifest: &Manifest, have: &Have) -> Self {
        let mut ranges = Self::for_manifest(manifest);
        for (index, piece) in have.iter().enumerate() {
            if piece.is_some() {
                ranges.mark(index);
            }
        }
        ranges
    }

    pub fn is_verified(&self, index: usize) -> bool {
        self.bits
            .get(index / 8)
            .is_some_and(|byte| byte & (1 << (index % 8)) != 0)
    }

    pub fn mark(&mut self, index: usize) {
        if let Some(byte) = self.bits.get_mut(index / 8) {
            *byte |= 1 << (index % 8);
        }
    }

    pub fn marked(&self) -> usize {
        self.bits
            .iter()
            .map(|byte| byte.count_ones() as usize)
            .sum()
    }
}

/// Bounds for a multi-source piece fetch.
#[derive(Clone, Copy, Debug)]
pub struct FetchPolicy {
    /// Maximum pieces in flight across all peers.
    pub max_inflight: usize,
    /// Maximum in-flight pieces against one peer.
    pub max_per_source: usize,
    /// Attempts per piece across sources before it is reported missing.
    pub max_retries: usize,
    /// Base delay between failed attempts. A peer that is restarting needs a
    /// little time to come back; retrying with no gap burns the budget first.
    pub retry_delay: Duration,
}

impl Default for FetchPolicy {
    fn default() -> Self {
        Self {
            max_inflight: 8,
            max_per_source: 2,
            max_retries: 3,
            retry_delay: Duration::from_millis(25),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct SourceStats {
    bytes: u64,
    micros: u64,
    inflight: usize,
    failures: usize,
}

fn try_acquire(stats: &[Mutex<SourceStats>], index: usize, max: usize) -> bool {
    let Ok(mut stats) = stats[index].lock() else {
        return false;
    };
    if stats.inflight >= max {
        return false;
    }
    stats.inflight += 1;
    true
}

fn release(
    stats: &[Mutex<SourceStats>],
    index: usize,
    bytes: usize,
    elapsed: Duration,
    valid: bool,
) {
    if let Ok(mut stats) = stats[index].lock() {
        stats.inflight = stats.inflight.saturating_sub(1);
        if valid {
            stats.bytes = stats.bytes.saturating_add(bytes as u64);
            stats.micros = stats
                .micros
                .saturating_add(elapsed.as_micros().try_into().unwrap_or(u64::MAX));
        } else {
            stats.failures = stats.failures.saturating_add(1);
        }
    }
}

fn throughput(stats: &SourceStats) -> u64 {
    if stats.micros == 0 {
        0
    } else {
        stats.bytes.saturating_mul(1_000_000) / stats.micros
    }
}

/// Fetch verified pieces concurrently from multiple sources.
///
/// Pieces are ordered rarest-first using [`PieceSource::has`] hints. A source
/// is selected by measured throughput (initial ties fall back to least in-flight
/// and stable source order), and per-source in-flight work is capped by
/// `FetchPolicy::max_per_source`. Every returned piece is length/BLAKE3 checked;
/// a corrupt or vanished source is skipped, not trusted. Verified pieces are
/// written into `verified` as they complete, and the whole blob is checked again
/// before it is returned.
pub fn fetch_multi(
    manifest: &Manifest,
    sources: &[Arc<dyn PieceSource>],
    have: &mut Have,
    verified: &mut VerifiedRanges,
    policy: FetchPolicy,
) -> Result<Vec<u8>, PieceError> {
    if have.len() != manifest.pieces.len() {
        *have = empty_have(manifest);
    }
    if verified.content_id != manifest.content_id
        || verified.bits.len() != manifest.pieces.len().div_ceil(8)
    {
        *verified = VerifiedRanges::for_manifest(manifest);
        for (index, piece) in have.iter().enumerate() {
            if piece.is_some() {
                verified.mark(index);
            }
        }
    }
    let sources = sources.to_vec();
    if sources.is_empty() {
        return Err(PieceError::NoSource {
            piece: manifest.pieces[0].content_id.clone(),
        });
    }
    let stats: Arc<Vec<Mutex<SourceStats>>> = Arc::new(
        (0..sources.len())
            .map(|_| Mutex::new(SourceStats::default()))
            .collect(),
    );
    let availability: Vec<usize> = manifest
        .pieces
        .iter()
        .map(|piece| sources.iter().filter(|source| source.has(piece)).count())
        .collect();
    let mut order: Vec<usize> = (0..manifest.pieces.len())
        .filter(|index| have[*index].is_none())
        .collect();
    order.sort_by_key(|index| (availability[*index], *index));
    if order.is_empty() {
        let mut out = Vec::with_capacity(manifest.size as usize);
        for piece in have.iter().flatten() {
            out.extend_from_slice(piece);
        }
        manifest.verify(&out)?;
        return Ok(out);
    }
    let queue = Arc::new(Mutex::new(VecDeque::from(order)));
    let have_state = Arc::new(Mutex::new(have.clone()));
    let verified_state = Arc::new(Mutex::new(verified.clone()));
    let failures = Arc::new(Mutex::new(Vec::new()));
    let cancel = Arc::new(AtomicBool::new(false));
    let workers = policy.max_inflight.max(1).min(manifest.pieces.len());
    let max_per_source = policy.max_per_source.max(1);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            let queue = Arc::clone(&queue);
            let stats = Arc::clone(&stats);
            let sources = sources.clone();
            let have_state = Arc::clone(&have_state);
            let verified_state = Arc::clone(&verified_state);
            let failures = Arc::clone(&failures);
            let cancel = Arc::clone(&cancel);
            scope.spawn(move || {
                loop {
                    if cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    let Some(index) = queue.lock().ok().and_then(|mut queue| queue.pop_front())
                    else {
                        break;
                    };
                    let piece = &manifest.pieces[index];
                    let mut completed = false;
                    let mut attempts = 0usize;
                    while attempts < policy.max_retries.max(1) {
                        if !sources.iter().any(|source| source.has(piece)) {
                            break;
                        }
                        // Pick the available source with the best measured
                        // throughput; break ties by fewer in-flight pieces.
                        // Waiting for a slot is backpressure, not a failed
                        // attempt: consuming the retry budget here would report
                        // NoSource while a healthy provider is merely full.
                        // A source that has already lied or failed must not
                        // win merely because the healthy sources are busy. Pick
                        // the least-failed cohort first, and wait for a slot in
                        // that cohort rather than consuming a retry against a
                        // source we already know to be bad.
                        let mut least_failures = usize::MAX;
                        for (source_index, source) in sources.iter().enumerate() {
                            if !source.has(piece) {
                                continue;
                            }
                            if let Ok(source_stats) = stats[source_index].lock() {
                                least_failures = least_failures.min(source_stats.failures);
                            }
                        }
                        let mut candidate: Option<(usize, usize, u64, usize)> = None;
                        for (source_index, source) in sources.iter().enumerate() {
                            if !source.has(piece) {
                                continue;
                            }
                            let Ok(source_stats) = stats[source_index].lock() else {
                                continue;
                            };
                            if source_stats.failures != least_failures
                                || source_stats.inflight >= max_per_source
                            {
                                continue;
                            }
                            let score = throughput(&source_stats);
                            let key = (
                                source_index,
                                source_stats.failures,
                                score,
                                source_stats.inflight,
                            );
                            if candidate.is_none_or(|(best_index, _, best_score, best_inflight)| {
                                score > best_score
                                    || (score == best_score
                                        && (key.3 < best_inflight
                                            || (key.3 == best_inflight && key.0 < best_index)))
                            }) {
                                candidate = Some(key);
                            }
                        }
                        let Some((source_index, _, _, _)) = candidate else {
                            std::thread::sleep(Duration::from_millis(2));
                            continue;
                        };
                        if !try_acquire(&stats, source_index, max_per_source) {
                            std::thread::sleep(Duration::from_millis(2));
                            continue;
                        }
                        attempts += 1;
                        let started = Instant::now();
                        let outcome = sources[source_index].piece(piece);
                        let elapsed = started.elapsed();
                        let valid = outcome.as_ref().is_ok_and(|bytes| {
                            bytes.len() == piece.length as usize
                                && ContentId::from_bytes(bytes) == piece.content_id
                        });
                        let bytes = outcome.as_ref().map_or(0, Vec::len);
                        release(&stats, source_index, bytes, elapsed, valid);
                        let Ok(bytes) = outcome else {
                            std::thread::sleep(
                                policy
                                    .retry_delay
                                    .saturating_mul(u32::try_from(attempts).unwrap_or(u32::MAX))
                                    .min(Duration::from_secs(1)),
                            );
                            continue;
                        };
                        if !valid {
                            continue;
                        }
                        if let Ok(mut have) = have_state.lock() {
                            have[index] = Some(bytes);
                        }
                        if let Ok(mut verified) = verified_state.lock() {
                            verified.mark(index);
                        }
                        completed = true;
                        break;
                    }
                    if !completed {
                        if let Ok(mut failures) = failures.lock() {
                            failures.push(index);
                        }
                    }
                }
            });
        }
    });
    let final_have = have_state
        .lock()
        .map_err(|_| PieceError::NoSource {
            piece: manifest.pieces[0].content_id.clone(),
        })?
        .clone();
    *have = final_have.clone();
    *verified = verified_state
        .lock()
        .map(|value| value.clone())
        .unwrap_or_else(|_| verified.clone());
    let failed = failures
        .lock()
        .map(|value| value.clone())
        .unwrap_or_default();
    if let Some(index) = failed.first() {
        return Err(PieceError::NoSource {
            piece: manifest.pieces[*index].content_id.clone(),
        });
    }
    let mut out = Vec::with_capacity(manifest.size as usize);
    for piece in final_have.iter().flatten() {
        out.extend_from_slice(piece);
    }
    manifest.verify(&out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn blob(pieces: usize) -> Vec<u8> {
        // Deterministic and incompressible enough that pieces differ.
        (0..pieces * PIECE_SIZE as usize)
            .map(|index| (index.wrapping_mul(31) % 251) as u8)
            .collect()
    }

    struct Holder {
        pieces: Vec<(ContentId, Vec<u8>)>,
        answered: AtomicUsize,
        lie: bool,
    }

    impl Holder {
        fn with(pieces: &[Piece], bytes: &[u8], lie: bool) -> Self {
            Self {
                pieces: pieces
                    .iter()
                    .map(|piece| {
                        let start = piece.offset as usize;
                        let end = start + piece.length as usize;
                        (piece.content_id.clone(), bytes[start..end].to_vec())
                    })
                    .collect(),
                answered: AtomicUsize::new(0),
                lie,
            }
        }
    }

    impl PieceSource for Holder {
        fn name(&self) -> &str {
            "holder"
        }

        fn has(&self, piece: &Piece) -> bool {
            self.pieces.iter().any(|(id, _)| id == &piece.content_id)
        }

        fn piece(&self, piece: &Piece) -> Result<Vec<u8>, String> {
            self.answered.fetch_add(1, Ordering::SeqCst);
            let found = self
                .pieces
                .iter()
                .find(|(id, _)| id == &piece.content_id)
                .map(|(_, bytes)| bytes.clone())
                .ok_or_else(|| format!("missing {}", piece.content_id))?;
            Ok(if self.lie {
                vec![0u8; found.len()]
            } else {
                found
            })
        }
    }

    #[test]
    fn a_manifest_covers_the_whole_blob_and_the_last_piece_may_be_short() {
        let data = blob(3);
        let short = &data[..data.len() - 7];
        let manifest = Manifest::of(short);
        assert_eq!(manifest.pieces.len(), 3);
        assert_eq!(manifest.size, short.len() as u64);
        assert_eq!(manifest.pieces[0].offset, 0);
        assert_eq!(manifest.pieces[1].offset, u64::from(PIECE_SIZE));
        assert_eq!(
            manifest.pieces.last().unwrap().length as usize,
            PIECE_SIZE as usize - 7,
            "the tail is whatever is left"
        );
        assert_eq!(manifest.content_id, ContentId::from_bytes(short));
    }

    #[test]
    fn an_empty_blob_still_has_one_piece() {
        let manifest = Manifest::of(b"");
        assert_eq!(manifest.pieces.len(), 1);
        assert_eq!(manifest.pieces[0].length, 0);
        assert!(manifest.verify(b"").is_ok());
    }

    #[test]
    fn two_holders_split_the_work() {
        let data = blob(4);
        let manifest = Manifest::of(&data);
        let first = Holder::with(&manifest.pieces[..2], &data, false);
        let second = Holder::with(&manifest.pieces[2..], &data, false);
        let mut have = empty_have(&manifest);

        let assembled = fetch(&manifest, &[&first, &second], &mut have).unwrap();
        assert_eq!(assembled, data);
        assert!(first.answered.load(Ordering::SeqCst) >= 2);
        assert!(second.answered.load(Ordering::SeqCst) >= 2);
    }

    #[test]
    fn a_lying_source_is_skipped_for_one_that_tells_the_truth() {
        let data = blob(2);
        let manifest = Manifest::of(&data);
        let liar = Holder::with(&manifest.pieces, &data, true);
        let honest = Holder::with(&manifest.pieces, &data, false);
        let mut have = empty_have(&manifest);

        // Bytes that do not hash to the piece id are not accepted, so the liar
        // contributes nothing even though it answered.
        let assembled = fetch(&manifest, &[&liar, &honest], &mut have).unwrap();
        assert_eq!(assembled, data);
        assert!(
            liar.answered.load(Ordering::SeqCst) >= 1,
            "the liar is asked, refused, and not asked again once another source answered"
        );
    }

    #[test]
    fn a_piece_nobody_has_is_an_error_not_a_short_blob() {
        let data = blob(2);
        let manifest = Manifest::of(&data);
        let half = Holder::with(&manifest.pieces[..1], &data, false);
        let mut have = empty_have(&manifest);
        let error = fetch(&manifest, &[&half], &mut have).unwrap_err();
        assert!(matches!(error, PieceError::NoSource { .. }));
        // What did arrive is kept, so a later attempt resumes instead of
        // starting again.
        assert!(have[0].is_some());
        assert!(have[1].is_none());
    }

    #[test]
    fn a_resumed_fill_asks_only_for_what_is_missing() {
        let data = blob(3);
        let manifest = Manifest::of(&data);
        let everything = Holder::with(&manifest.pieces, &data, false);
        let mut have = empty_have(&manifest);
        have[0] = Some(data[..PIECE_SIZE as usize].to_vec());

        let assembled = fetch(&manifest, &[&everything], &mut have).unwrap();
        assert_eq!(assembled, data);
        assert_eq!(
            everything.answered.load(Ordering::SeqCst),
            2,
            "the piece already held is not asked for again"
        );
    }

    #[test]
    fn bytes_that_assemble_to_the_wrong_blob_are_refused() {
        let data = blob(2);
        let manifest = Manifest::of(&data);
        let mut have = empty_have(&manifest);
        // A complete, individually valid set in the wrong order.
        have[0] = Some(data[PIECE_SIZE as usize..].to_vec());
        have[1] = Some(data[..PIECE_SIZE as usize].to_vec());
        let error = fetch(&manifest, &[], &mut have).unwrap_err();
        assert!(matches!(error, PieceError::WholeBlobMismatch { .. }));
    }
    #[test]
    fn multi_source_uses_disjoint_peers_and_persists_verified_ranges() {
        let data = blob(6);
        let manifest = Manifest::of(&data);
        let first = Holder::with(&manifest.pieces[..3], &data, false);
        let second = Holder::with(&manifest.pieces[3..], &data, false);
        let mut have = empty_have(&manifest);
        // Pretend one piece was fetched by an earlier process.
        have[0] = Some(data[..PIECE_SIZE as usize].to_vec());
        let mut verified = VerifiedRanges::from_have(&manifest, &have);
        let assembled = fetch_multi(
            &manifest,
            &[Arc::new(first), Arc::new(second)],
            &mut have,
            &mut verified,
            FetchPolicy {
                max_inflight: 4,
                max_per_source: 2,
                max_retries: 2,
                retry_delay: Duration::ZERO,
            },
        )
        .unwrap();
        assert_eq!(assembled, data);
        assert_eq!(verified.marked(), manifest.pieces.len());
        assert!(have.iter().all(Option::is_some));
    }

    #[test]
    fn waiting_for_a_per_source_slot_does_not_consume_the_retry_budget() {
        let data = blob(8);
        let manifest = Manifest::of(&data);
        let holder = Arc::new(Holder::with(&manifest.pieces, &data, false));
        let mut have = empty_have(&manifest);
        let mut verified = VerifiedRanges::for_manifest(&manifest);
        let assembled = fetch_multi(
            &manifest,
            &[holder],
            &mut have,
            &mut verified,
            FetchPolicy {
                max_inflight: 8,
                max_per_source: 1,
                max_retries: 1,
                retry_delay: Duration::ZERO,
            },
        )
        .unwrap();
        assert_eq!(assembled, data);
        assert_eq!(verified.marked(), manifest.pieces.len());
    }

    #[test]
    fn a_transient_source_failure_is_retried_before_it_is_called_missing() {
        struct Flaky {
            holder: Holder,
            failures: AtomicUsize,
            fail_first: usize,
        }
        impl PieceSource for Flaky {
            fn name(&self) -> &str {
                "flaky"
            }
            fn has(&self, piece: &Piece) -> bool {
                self.holder.has(piece)
            }
            fn piece(&self, piece: &Piece) -> Result<Vec<u8>, String> {
                if self.failures.fetch_add(1, Ordering::SeqCst) < self.fail_first {
                    return Err("temporarily unavailable".to_owned());
                }
                self.holder.piece(piece)
            }
        }
        let data = blob(4);
        let manifest = Manifest::of(&data);
        let flaky = Arc::new(Flaky {
            holder: Holder::with(&manifest.pieces, &data, false),
            failures: AtomicUsize::new(0),
            fail_first: 2,
        });
        let mut have = empty_have(&manifest);
        let mut verified = VerifiedRanges::for_manifest(&manifest);
        fetch_multi(
            &manifest,
            &[flaky],
            &mut have,
            &mut verified,
            FetchPolicy {
                max_inflight: 2,
                max_per_source: 1,
                max_retries: 4,
                retry_delay: Duration::ZERO,
            },
        )
        .unwrap();
        assert_eq!(verified.marked(), manifest.pieces.len());
    }
    #[test]
    fn multi_source_refuses_a_lying_peer_and_keeps_the_bitmap_honest() {
        let data = blob(3);
        let manifest = Manifest::of(&data);
        let liar = Holder::with(&manifest.pieces, &data, true);
        let honest = Holder::with(&manifest.pieces, &data, false);
        let mut have = empty_have(&manifest);
        let mut verified = VerifiedRanges::for_manifest(&manifest);
        let assembled = fetch_multi(
            &manifest,
            &[Arc::new(liar), Arc::new(honest)],
            &mut have,
            &mut verified,
            FetchPolicy::default(),
        )
        .unwrap();
        assert_eq!(assembled, data);
        assert_eq!(verified.marked(), manifest.pieces.len());
    }
}
