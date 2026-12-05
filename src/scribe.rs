//! Scribe meeting/audio transcripts: immutable audio chunks, stable segments,
//! independent correction revisions and a derived human transcript.
//!
//! This is a VFS projection over the existing CAS and transcript path. Audio and
//! segment text are content ids; a correction writes a revision and a derived
//! transcript, never a second copy of the recording. Capture, ASR, diarization
//! and Omi ingestion are external producers: this module only defines the
//! durable shape they write.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{ContentId, Expect, Vfs};

pub const SCRIBE_SCHEMA: &str = "fungos.scribe.recording.v1";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RecordingScope {
    pub principal: String,
    pub desktop: String,
    pub scope: String,
    pub purpose: String,
    pub consent: String,
    pub retention_until_ms: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AudioChunk {
    pub sequence: u32,
    pub start_ms: u64,
    pub end_ms: u64,
    pub content_id: ContentId,
    pub path: String,
    pub media_type: String,
    pub sample_rate: u32,
    pub channels: u16,
    pub size: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Segment {
    pub id: String,
    pub start_ms: u64,
    pub end_ms: u64,
    pub speaker_id: String,
    pub speaker_label: String,
    pub speaker_confidence: f32,
    pub text: ContentId,
    pub confidence: f32,
    pub model: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Correction {
    pub id: String,
    pub segment: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<ContentId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speaker_label: Option<String>,
    pub author: String,
    pub reason: String,
    pub at_ms: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Revision {
    pub revision: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<u32>,
    pub corrections: Vec<Correction>,
    pub derived_text: ContentId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<ContentId>,
    pub created_at_ms: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RecordingIndex {
    pub schema: String,
    pub session: String,
    pub scope: RecordingScope,
    pub chunks: Vec<AudioChunk>,
    pub segments: Vec<Segment>,
    pub revisions: Vec<Revision>,
    pub head_revision: u32,
    pub updated_at_ms: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct ScribeAppend {
    pub session: String,
    pub chunks: usize,
    pub segments: usize,
    pub revision: u32,
    pub audio_bytes_transferred: u64,
    pub index_rewritten: bool,
}

#[must_use]
pub fn recording_root(session: &str) -> String {
    format!("artifacts/transcripts/{session}/scribe")
}

#[must_use]
pub fn recording_key(session: &str) -> String {
    format!("{}/recording.json", recording_root(session))
}

#[must_use]
pub fn audio_key(session: &str, id: &ContentId, media_type: &str) -> String {
    let ext = match media_type {
        "audio/wav" | "audio/x-wav" => "wav",
        "audio/ogg" | "audio/opus" => "ogg",
        "audio/mpeg" => "mp3",
        "audio/flac" => "flac",
        _ => "bin",
    };
    format!("{}/audio/{}.{}", recording_root(session), id.hex(), ext)
}

#[must_use]
pub fn segment_key(session: &str, id: &str) -> String {
    let safe: String = id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    format!("{}/segments/{safe}.json", recording_root(session))
}

#[must_use]
pub fn revision_key(session: &str, revision: u32) -> String {
    format!("{}/revisions/{revision:08}.json", recording_root(session))
}

fn sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

fn put_if_changed(
    vfs: &mut Vfs,
    key: &str,
    bytes: &[u8],
    media: &str,
) -> Result<(ContentId, bool)> {
    let id = ContentId::from_bytes(bytes);
    if vfs.file(key)?.map(|entry| entry.content_id).as_ref() == Some(&id) {
        return Ok((id, false));
    }
    vfs.put(key, bytes, media, Expect::Any)?;
    Ok((id, true))
}

fn read_index(vfs: &Vfs, session: &str) -> Result<Option<RecordingIndex>> {
    let Some(entry) = vfs.file(&recording_key(session))? else {
        return Ok(None);
    };
    let bytes = vfs.content(&entry.content_id)?;
    let index: RecordingIndex = serde_json::from_slice(&bytes)
        .with_context(|| format!("decode scribe recording {session}"))?;
    if index.schema != SCRIBE_SCHEMA {
        bail!("unsupported scribe schema {} for {session}", index.schema);
    }
    Ok(Some(index))
}

pub fn load_recording(vfs: &Vfs, session: &str) -> Result<Option<RecordingIndex>> {
    read_index(vfs, session)
}

pub fn load_segment(vfs: &Vfs, session: &str, id: &str) -> Result<Option<Segment>> {
    let Some(entry) = vfs.file(&segment_key(session, id))? else {
        return Ok(None);
    };
    Ok(Some(serde_json::from_slice(
        &vfs.content(&entry.content_id)?,
    )?))
}

/// Create or advance the recording metadata. Consent/scope/retention are
/// provenance fields; authorization remains with the existing outer boundary.
pub fn open_recording(vfs: &mut Vfs, session: &str, scope: RecordingScope) -> Result<ContentId> {
    let now = now_ms();
    let index = RecordingIndex {
        schema: SCRIBE_SCHEMA.into(),
        session: session.into(),
        scope,
        chunks: Vec::new(),
        segments: Vec::new(),
        revisions: Vec::new(),
        head_revision: 0,
        updated_at_ms: now,
    };
    let bytes = serde_json::to_vec_pretty(&index)?;
    let (cid, _) = put_if_changed(vfs, &recording_key(session), &bytes, "application/json")?;
    Ok(cid)
}

/// Append one bounded audio chunk. The chunk is immutable and addressed by its
/// content id; re-sending the same bytes is a no-op, including across restarts.
#[allow(clippy::too_many_arguments)]
pub fn append_audio(
    vfs: &mut Vfs,
    session: &str,
    sequence: u32,
    start_ms: u64,
    end_ms: u64,
    content_id: ContentId,
    media_type: &str,
    sample_rate: u32,
    channels: u16,
) -> Result<(AudioChunk, bool)> {
    if end_ms <= start_ms {
        bail!("audio chunk has an empty or reversed time range");
    }
    let mut index =
        load_recording(vfs, session)?.with_context(|| format!("no scribe recording {session}"))?;
    let bytes = vfs.content(&content_id)?;
    let path = audio_key(session, &content_id, media_type);
    let (_, written) = put_if_changed(vfs, &path, &bytes, media_type)?;
    let chunk = AudioChunk {
        sequence,
        start_ms,
        end_ms,
        content_id: content_id.clone(),
        path,
        media_type: media_type.into(),
        sample_rate,
        channels,
        size: bytes.len() as u64,
        sha256: sha256(&bytes),
    };
    if !index
        .chunks
        .iter()
        .any(|existing| existing.path == chunk.path && existing.sequence == sequence)
    {
        index.chunks.push(chunk.clone());
        index.chunks.sort_by_key(|chunk| chunk.sequence);
        index.updated_at_ms = now_ms();
        let bytes = serde_json::to_vec_pretty(&index)?;
        put_if_changed(vfs, &recording_key(session), &bytes, "application/json")?;
    }
    Ok((chunk, written))
}

/// Append a transcript segment with a stable ID. A repeated ID is a no-op if the
/// bytes match; corrections never rewrite the segment manifest.
pub fn append_segment(vfs: &mut Vfs, session: &str, segment: Segment) -> Result<bool> {
    let mut index =
        load_recording(vfs, session)?.with_context(|| format!("no scribe recording {session}"))?;
    let bytes = serde_json::to_vec_pretty(&segment)?;
    let (_, written) = put_if_changed(
        vfs,
        &segment_key(session, &segment.id),
        &bytes,
        "application/json",
    )?;
    if !index
        .segments
        .iter()
        .any(|existing| existing.id == segment.id)
    {
        index.segments.push(segment);
        index
            .segments
            .sort_by_key(|segment| (segment.start_ms, segment.end_ms, segment.id.clone()));
        index.updated_at_ms = now_ms();
        let bytes = serde_json::to_vec_pretty(&index)?;
        put_if_changed(vfs, &recording_key(session), &bytes, "application/json")?;
    }
    Ok(written)
}

/// Append an independent correction revision. Audio and segment manifests are
/// untouched; only the revision and derived human transcript are written.
pub fn append_correction(
    vfs: &mut Vfs,
    session: &str,
    parent: Option<u32>,
    corrections: Vec<Correction>,
    summary: Option<ContentId>,
) -> Result<Revision> {
    let mut index =
        load_recording(vfs, session)?.with_context(|| format!("no scribe recording {session}"))?;
    for correction in &corrections {
        if !index
            .segments
            .iter()
            .any(|segment| segment.id == correction.segment)
        {
            bail!("correction names unknown segment {}", correction.segment);
        }
    }
    let revision_number = parent.map_or(index.head_revision + 1, |parent| parent + 1);
    // Derived text is rendered from the current segment text CIDs plus this
    // revision's corrections. It is stored as a new CID, never by rewriting audio.
    let mut text = String::new();
    for segment in &index.segments {
        let correction = corrections.iter().find(|c| c.segment == segment.id);
        let content_id = correction
            .and_then(|c| c.text.as_ref())
            .unwrap_or(&segment.text);
        let speaker = correction
            .and_then(|c| c.speaker_label.as_deref())
            .unwrap_or(&segment.speaker_label);
        let start = segment.start_ms / 1000;
        text.push_str(&format!(
            "[{:02}:{:02}] {speaker}: {}\n",
            start / 60,
            start % 60,
            String::from_utf8_lossy(&vfs.content(content_id)?)
        ));
    }
    let derived_text = vfs.put_blob(text.as_bytes())?;
    let revision = Revision {
        revision: revision_number,
        parent,
        corrections,
        derived_text,
        summary,
        created_at_ms: now_ms(),
    };
    let bytes = serde_json::to_vec_pretty(&revision)?;
    put_if_changed(
        vfs,
        &revision_key(session, revision_number),
        &bytes,
        "application/json",
    )?;
    let derived_key = format!(
        "{}/derived/human-{revision_number:08}.txt",
        recording_root(session)
    );
    put_if_changed(vfs, &derived_key, text.as_bytes(), "text/plain")?;
    index.revisions.push(revision.clone());
    index.head_revision = revision_number;
    index.updated_at_ms = now_ms();
    let bytes = serde_json::to_vec_pretty(&index)?;
    put_if_changed(vfs, &recording_key(session), &bytes, "application/json")?;
    Ok(revision)
}

/// Search only within one recording. There is no global transcript index here;
/// an outer authorization boundary decides whether the caller may open it.
pub fn search_recording(vfs: &Vfs, session: &str, needle: &str) -> Result<Vec<Segment>> {
    let index =
        load_recording(vfs, session)?.with_context(|| format!("no scribe recording {session}"))?;
    let needle = needle.to_lowercase();
    let mut found = Vec::new();
    for segment in index.segments {
        let text = String::from_utf8_lossy(&vfs.content(&segment.text)?).to_lowercase();
        if text.contains(&needle) {
            found.push(segment);
        }
    }
    Ok(found)
}

/// Delete one recording namespace. The outer authorization boundary must decide
/// whether the caller may do this; the operation does not touch another session.
pub fn delete_recording(vfs: &mut Vfs, session: &str) -> Result<usize> {
    let prefix = recording_root(session);
    let paths: Vec<String> = vfs
        .list(&prefix)?
        .into_iter()
        .map(|entry| entry.path)
        .collect();
    for path in &paths {
        vfs.remove(path)?;
    }
    Ok(paths.len())
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NodeRole, Vfs};
    use std::path::Path;

    fn open(dir: &Path) -> Vfs {
        Vfs::open_with(dir.join("vfs"), NodeRole::Full, Some(&dir.join("cas"))).unwrap()
    }

    fn scope(principal: &str) -> RecordingScope {
        RecordingScope {
            principal: principal.into(),
            desktop: "fpl".into(),
            scope: "personal".into(),
            purpose: "meeting".into(),
            consent: "granted".into(),
            retention_until_ms: 4_102_444_800_000,
        }
    }

    fn segment(id: &str, text: ContentId, start: u64) -> Segment {
        Segment {
            id: id.into(),
            start_ms: start,
            end_ms: start + 1000,
            speaker_id: "spk-1".into(),
            speaker_label: "Avery".into(),
            speaker_confidence: 0.91,
            text,
            confidence: 0.87,
            model: "asr-fixture".into(),
        }
    }

    #[test]
    fn audio_chunks_segments_corrections_and_restart() {
        let dir = tempfile::tempdir().unwrap();
        let mut vfs = open(dir.path());
        let audio = vfs.put_blob(b"immutable audio chunk").unwrap();
        let text1 = vfs.put_blob(b"hello everyone").unwrap();
        let text2 = vfs.put_blob(b"we should ship").unwrap();
        let fixed = vfs.put_blob(b"we should ship today").unwrap();
        open_recording(&mut vfs, "meeting-1", scope("avery@example.test")).unwrap();
        let (chunk, wrote) = append_audio(
            &mut vfs,
            "meeting-1",
            0,
            0,
            1000,
            audio.clone(),
            "audio/wav",
            16000,
            1,
        )
        .unwrap();
        assert!(wrote);
        let (_, again) = append_audio(
            &mut vfs,
            "meeting-1",
            0,
            0,
            1000,
            audio.clone(),
            "audio/wav",
            16000,
            1,
        )
        .unwrap();
        assert!(!again, "same chunk is not re-filed");
        append_segment(&mut vfs, "meeting-1", segment("seg-1", text1, 0)).unwrap();
        append_segment(&mut vfs, "meeting-1", segment("seg-2", text2.clone(), 1000)).unwrap();
        let correction = Correction {
            id: "corr-1".into(),
            segment: "seg-2".into(),
            text: Some(fixed.clone()),
            speaker_label: None,
            author: "avery@example.test".into(),
            reason: "human correction".into(),
            at_ms: 5,
        };
        let revision =
            append_correction(&mut vfs, "meeting-1", None, vec![correction], None).unwrap();
        assert_eq!(revision.revision, 1);
        assert_ne!(revision.derived_text, text2);
        assert_eq!(vfs.content(&audio).unwrap(), b"immutable audio chunk");
        assert_eq!(
            load_recording(&vfs, "meeting-1")
                .unwrap()
                .unwrap()
                .head_revision,
            1
        );
        assert_eq!(
            load_segment(&vfs, "meeting-1", "seg-2")
                .unwrap()
                .unwrap()
                .text,
            text2
        );
        let found = search_recording(&vfs, "meeting-1", "ship").unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "seg-2");

        // Reopen/restart retains the same audio CID and correction head.
        let mut reopened = open(dir.path());
        let index = load_recording(&reopened, "meeting-1").unwrap().unwrap();
        assert_eq!(index.chunks[0].content_id, audio);
        assert_eq!(index.head_revision, 1);
        assert_eq!(
            reopened.content(&index.chunks[0].content_id).unwrap(),
            b"immutable audio chunk"
        );

        // Delete one recording; another recording and its blobs remain.
        open_recording(&mut reopened, "meeting-2", scope("other@example.test")).unwrap();
        let other = reopened.put_blob(b"other audio").unwrap();
        append_audio(
            &mut reopened,
            "meeting-2",
            0,
            0,
            500,
            other.clone(),
            "audio/wav",
            16000,
            1,
        )
        .unwrap();
        delete_recording(&mut reopened, "meeting-1").unwrap();
        assert!(load_recording(&reopened, "meeting-1").unwrap().is_none());
        assert!(load_recording(&reopened, "meeting-2").unwrap().is_some());
        reopened.gc().unwrap();
        assert_eq!(reopened.content(&other).unwrap(), b"other audio");
        assert_eq!(chunk.content_id, audio);
        assert_eq!(vfs.content(&audio).unwrap(), b"immutable audio chunk");
    }
}
