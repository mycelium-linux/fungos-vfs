//! Content-defined chunking for revision storage.
//!
//! Whole-file content ids stay the identity. A large object may be stored as a
//! manifest naming immutable content-addressed chunks, so a new revision of a
//! file reuses every unchanged chunk instead of copying the whole file into the
//! shared store again.

use std::sync::OnceLock;

/// Smallest chunk emitted. Edits inside a chunk only disturb that chunk.
pub const MIN_CHUNK: usize = 64 * 1024;
/// Average target chunk size: a boundary is taken when the low 18 gear bits are
/// zero, so the expected chunk length is 256 KiB.
pub const AVG_CHUNK: usize = 256 * 1024;
/// Hard cap on one chunk, keeping manifests and range reads bounded.
pub const MAX_CHUNK: usize = 1024 * 1024;
const MASK: u64 = (AVG_CHUNK as u64) - 1;

/// Deterministic gear table derived from a fixed seed. No external chunker crate
/// is needed, and the same bytes always produce the same manifest.
fn gear() -> &'static [u64; 256] {
    static TABLE: OnceLock<[u64; 256]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut table = [0u64; 256];
        for slot in &mut table {
            // splitmix64: reproducible, well distributed, and tiny.
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            *slot = z ^ (z >> 31);
        }
        table
    })
}

/// Split bytes on content-defined boundaries.
///
/// A file small enough to fit in [`MIN_CHUNK`] is one chunk; the empty file has
/// no chunks and an empty manifest.
pub fn split(bytes: &[u8]) -> Vec<&[u8]> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let table = gear();
    let mut chunks = Vec::new();
    let mut start = 0usize;
    while start < bytes.len() {
        let remaining = bytes.len() - start;
        if remaining <= MIN_CHUNK {
            chunks.push(&bytes[start..]);
            break;
        }
        let end = start + remaining.min(MAX_CHUNK);
        let mut hash = 0u64;
        let mut cut = end;
        for (offset, byte) in bytes[start..end].iter().enumerate() {
            hash = hash.rotate_left(1).wrapping_add(table[usize::from(*byte)]);
            let length = offset + 1;
            if length >= MIN_CHUNK && (hash & MASK) == 0 {
                cut = start + length;
                break;
            }
        }
        chunks.push(&bytes[start..cut]);
        start = cut;
    }
    chunks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitting_is_deterministic_and_bounded() {
        let bytes: Vec<u8> = (0..(3 * 1024 * 1024))
            .map(|n| ((n * 31 + (n >> 7)) % 251) as u8)
            .collect();
        let a = split(&bytes);
        let b = split(&bytes);
        assert_eq!(a, b);
        assert!(a.len() > 1);
        assert_eq!(
            a.iter().map(|chunk| chunk.len()).sum::<usize>(),
            bytes.len()
        );
        for chunk in &a {
            assert!(!chunk.is_empty());
            assert!(chunk.len() <= MAX_CHUNK);
        }
        assert!(split(b"").is_empty());
    }

    #[test]
    fn an_edit_preserves_unchanged_chunks() {
        let mut first: Vec<u8> = (0..(2 * 1024 * 1024))
            .map(|n| ((n * 17 + (n >> 5)) % 253) as u8)
            .collect();
        let old = split(&first)
            .into_iter()
            .map(|chunk| blake3::hash(chunk).to_hex().to_string())
            .collect::<Vec<_>>();
        let middle = first.len() / 2;
        first[middle] ^= 0xff;
        let new = split(&first)
            .into_iter()
            .map(|chunk| blake3::hash(chunk).to_hex().to_string())
            .collect::<Vec<_>>();
        let shared = old.iter().filter(|id| new.contains(id)).count();
        assert!(shared > 0, "unchanged regions keep their chunk ids");
    }
}
