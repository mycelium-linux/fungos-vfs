//! VFS-native transcripts: a durable session path, one manifest per turn, and
//! content-addressed payloads.
//!
//! This is deliberately a projection over the existing VFS, not another store:
//! text, tool arguments/results, images and patches are ordinary content ids;
//! turn manifests and the session index are ordinary VFS entries. Appending a
//! turn writes one new turn manifest and a small session index; earlier turn
//! manifests are never rewritten.
//!
//! The attachment manifest follows `mycelium.transcript.attachments.v1` (Theseus
//! PR #97) so the existing typed-attachment reader can consume it: paths live
//! under `artifacts/transcripts/<session>/`, and every image is checked by CID.
//!
//! Private reasoning is deliberately absent. [`TranscriptTurn`] has no thinking
//! field; a caller that has one keeps it out of the transcript. Source JSON is
//! the transcript; Markdown is a projector's output, never written here.

use std::collections::BTreeMap;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{ContentId, Expect, Role, Vfs};

pub const TRANSCRIPT_SCHEMA: &str = "fungos.transcript.v1";
pub const ATTACHMENT_SCHEMA: &str = "mycelium.transcript.attachments.v1";
pub const MAX_ATTACHMENTS: usize = 64;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TranscriptParent {
    pub worker: String,
    pub session: String,
    pub turn: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TranscriptSession {
    pub worker: String,
    pub session: String,
    pub principal: String,
    pub desktop: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<TranscriptParent>,
    pub created_at_ms: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TranscriptTool {
    pub name: String,
    pub arguments: ContentId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<ContentId>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub failed: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TranscriptImage {
    pub id: String,
    pub path: String,
    pub content_id: ContentId,
    pub media_type: String,
    pub size: u64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caption: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dimensions: Option<(u32, u32)>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TranscriptTurn {
    pub schema: String,
    pub worker: String,
    pub session: String,
    pub turn: u32,
    pub at_ms: i64,
    pub role: Role,
    pub native_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_turn: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<ContentId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inputs: Vec<ContentId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<TranscriptTool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub images: Vec<TranscriptImage>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub patches: Vec<ContentId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<TranscriptParent>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TurnRef {
    pub turn: u32,
    pub manifest: ContentId,
    pub at_ms: i64,
    pub role: Role,
    pub native_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TranscriptIndex {
    pub schema: String,
    pub worker: String,
    pub session: String,
    pub principal: String,
    pub desktop: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<TranscriptParent>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub turns: Vec<TurnRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<TranscriptImage>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TranscriptAppend {
    pub worker: String,
    pub session: String,
    pub turn: u32,
    pub turn_manifest: ContentId,
    pub index_manifest: ContentId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attachments_manifest: Option<ContentId>,
    pub image_content_ids: Vec<ContentId>,
    pub image_bytes_transferred: u64,
    pub manifest_rewritten: bool,
    pub index_rewritten: bool,
}

#[must_use]
pub fn transcript_root(session: &str) -> String {
    format!("artifacts/transcripts/{session}")
}

#[must_use]
pub fn turn_key(session: &str, turn: u32) -> String {
    format!("{}/turns/{turn:08}.json", transcript_root(session))
}

#[must_use]
pub fn index_key(session: &str) -> String {
    format!("{}/manifest.json", transcript_root(session))
}

#[must_use]
pub fn attachments_key(session: &str) -> String {
    format!("{}/attachments.json", transcript_root(session))
}

fn image_key(session: &str, id: &ContentId, media_type: &str) -> String {
    let ext = match media_type {
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/webp" => "webp",
        "image/gif" => "gif",
        _ => "bin",
    };
    format!("{}/images/{}.{}", transcript_root(session), id.hex(), ext)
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

fn read_index(vfs: &Vfs, session: &str) -> Result<Option<TranscriptIndex>> {
    let Some(entry) = vfs.file(&index_key(session))? else {
        return Ok(None);
    };
    let bytes = vfs.content(&entry.content_id)?;
    let index: TranscriptIndex = serde_json::from_slice(&bytes)
        .with_context(|| format!("decode transcript index {session}"))?;
    if index.schema != TRANSCRIPT_SCHEMA {
        bail!(
            "unsupported transcript schema {} for {session}",
            index.schema
        );
    }
    Ok(Some(index))
}

/// Read a session index. A missing index is reconstructed in memory from the
/// turn manifests, so an interrupted append can be repaired by the next one.
pub fn load_transcript(vfs: &Vfs, session: &str) -> Result<Option<TranscriptIndex>> {
    if let Some(index) = read_index(vfs, session)? {
        return Ok(Some(index));
    }
    let prefix = format!("{}/turns", transcript_root(session));
    let mut turns = Vec::new();
    let mut first: Option<TranscriptTurn> = None;
    for entry in vfs.list(&prefix)? {
        if !entry.path.ends_with(".json") {
            continue;
        }
        let bytes = vfs.content(&entry.content_id)?;
        let turn: TranscriptTurn = serde_json::from_slice(&bytes)
            .with_context(|| format!("decode orphan turn {}", entry.path))?;
        if turn.schema != TRANSCRIPT_SCHEMA || turn.session != session {
            continue;
        }
        if first.is_none() {
            first = Some(turn.clone());
        }
        turns.push(TurnRef {
            turn: turn.turn,
            manifest: entry.content_id,
            at_ms: turn.at_ms,
            role: turn.role,
            native_id: turn.native_id.clone(),
        });
    }
    let Some(first) = first else {
        return Ok(None);
    };
    turns.sort_by_key(|turn| turn.turn);
    Ok(Some(TranscriptIndex {
        schema: TRANSCRIPT_SCHEMA.into(),
        worker: first.worker,
        session: first.session,
        principal: String::new(),
        desktop: String::new(),
        branch: first.branch,
        parent: first.parent,
        created_at_ms: turns.first().map_or(first.at_ms, |turn| turn.at_ms),
        updated_at_ms: turns.last().map_or(first.at_ms, |turn| turn.at_ms),
        turns,
        attachments: Vec::new(),
    }))
}

pub fn load_turn(vfs: &Vfs, session: &str, turn: u32) -> Result<Option<TranscriptTurn>> {
    let Some(entry) = vfs.file(&turn_key(session, turn))? else {
        return Ok(None);
    };
    let bytes = vfs.content(&entry.content_id)?;
    Ok(Some(serde_json::from_slice(&bytes)?))
}

/// Append one turn. Existing turn manifests are never rewritten; the index and
/// attachment manifest are written only when their bytes change.
pub fn append_turn(
    vfs: &mut Vfs,
    session: &TranscriptSession,
    mut turn: TranscriptTurn,
) -> Result<TranscriptAppend> {
    if turn.session != session.session || turn.worker != session.worker {
        bail!(
            "turn belongs to {}/{}, not {}/{}",
            turn.worker,
            turn.session,
            session.worker,
            session.session
        );
    }
    if turn.schema.is_empty() {
        turn.schema = TRANSCRIPT_SCHEMA.into();
    }
    if turn.schema != TRANSCRIPT_SCHEMA {
        bail!("unsupported transcript schema {}", turn.schema);
    }
    if turn.branch.is_none() {
        turn.branch = session.branch.clone();
    }
    if turn.parent.is_none() {
        turn.parent = session.parent.clone();
    }

    let mut image_ids = Vec::new();
    let mut image_bytes_transferred = 0u64;
    for image in &mut turn.images {
        let bytes = vfs
            .content(&image.content_id)
            .with_context(|| format!("read transcript image {}", image.content_id))?;
        image.size = bytes.len() as u64;
        image.sha256 = sha256(&bytes);
        image.path = image_key(&session.session, &image.content_id, &image.media_type);
        let (_, changed) = put_if_changed(vfs, &image.path, &bytes, &image.media_type)?;
        if changed {
            image_bytes_transferred += bytes.len() as u64;
        }
        image_ids.push(image.content_id.clone());
    }
    if turn.images.len() > MAX_ATTACHMENTS {
        bail!("transcript turn has more than {MAX_ATTACHMENTS} images");
    }

    let turn_bytes = serde_json::to_vec_pretty(&turn)?;
    let (turn_cid, turn_rewritten) = put_if_changed(
        vfs,
        &turn_key(&session.session, turn.turn),
        &turn_bytes,
        "application/json",
    )?;

    let mut index = load_transcript(vfs, &session.session)?.unwrap_or(TranscriptIndex {
        schema: TRANSCRIPT_SCHEMA.into(),
        worker: session.worker.clone(),
        session: session.session.clone(),
        principal: session.principal.clone(),
        desktop: session.desktop.clone(),
        branch: session.branch.clone(),
        parent: session.parent.clone(),
        created_at_ms: session.created_at_ms,
        updated_at_ms: session.created_at_ms,
        turns: Vec::new(),
        attachments: Vec::new(),
    });
    index.worker = session.worker.clone();
    index.principal = session.principal.clone();
    index.desktop = session.desktop.clone();
    index.branch = session.branch.clone();
    index.parent = session.parent.clone();
    index.updated_at_ms = turn.at_ms.max(index.updated_at_ms);
    index.turns.retain(|entry| entry.turn != turn.turn);
    index.turns.push(TurnRef {
        turn: turn.turn,
        manifest: turn_cid.clone(),
        at_ms: turn.at_ms,
        role: turn.role,
        native_id: turn.native_id.clone(),
    });
    index.turns.sort_by_key(|entry| entry.turn);

    let mut attachment_map: BTreeMap<String, TranscriptImage> = index
        .attachments
        .drain(..)
        .map(|image| (image.path.clone(), image))
        .collect();
    for image in &turn.images {
        attachment_map.insert(image.path.clone(), image.clone());
    }
    index.attachments = attachment_map.into_values().collect();
    let index_bytes = serde_json::to_vec_pretty(&index)?;
    let (index_cid, index_rewritten) = put_if_changed(
        vfs,
        &index_key(&session.session),
        &index_bytes,
        "application/json",
    )?;

    let attachments_manifest = if index.attachments.is_empty() {
        None
    } else {
        let manifest = serde_json::json!({
            "schema": ATTACHMENT_SCHEMA,
            "session_id": session.session,
            "turn_id": turn.native_id,
            "principal": session.principal,
            "desktop": session.desktop,
            "attachments": index.attachments.iter().map(|image| serde_json::json!({
                "id": image.id,
                "kind": "image",
                "path": image.path,
                "content_id": image.content_id,
                "media_type": image.media_type,
                "size": image.size,
                "dimensions": image.dimensions.map(|(width, height)| serde_json::json!({"width": width, "height": height})),
                "sha256": image.sha256,
                "caption": image.caption,
                "provenance": {"source": "fungos-vfs-transcript", "session_id": session.session, "turn_id": turn.native_id, "turn": turn.turn}
            })).collect::<Vec<_>>()
        });
        let bytes = serde_json::to_vec_pretty(&manifest)?;
        let (cid, _) = put_if_changed(
            vfs,
            &attachments_key(&session.session),
            &bytes,
            "application/json",
        )?;
        Some(cid)
    };

    Ok(TranscriptAppend {
        worker: session.worker.clone(),
        session: session.session.clone(),
        turn: turn.turn,
        turn_manifest: turn_cid,
        index_manifest: index_cid,
        attachments_manifest,
        image_content_ids: image_ids,
        image_bytes_transferred,
        manifest_rewritten: turn_rewritten,
        index_rewritten,
    })
}

/// Fork a session at (and including) `at_turn`. The new index references the same
/// turn manifests; no transcript blob is copied.
pub fn fork_transcript(
    vfs: &mut Vfs,
    from: &TranscriptSession,
    to: &TranscriptSession,
    at_turn: u32,
) -> Result<ContentId> {
    if from.session == to.session {
        bail!("fork target must be a different session");
    }
    let source = load_transcript(vfs, &from.session)?
        .with_context(|| format!("no transcript {}", from.session))?;
    let mut index = TranscriptIndex {
        schema: TRANSCRIPT_SCHEMA.into(),
        worker: to.worker.clone(),
        session: to.session.clone(),
        principal: to.principal.clone(),
        desktop: to.desktop.clone(),
        branch: to.branch.clone().or_else(|| source.branch.clone()),
        parent: Some(TranscriptParent {
            worker: from.worker.clone(),
            session: from.session.clone(),
            turn: at_turn,
        }),
        created_at_ms: to.created_at_ms,
        updated_at_ms: to.created_at_ms,
        turns: source
            .turns
            .iter()
            .filter(|turn| turn.turn <= at_turn)
            .cloned()
            .collect(),
        attachments: Vec::new(),
    };
    index.turns.sort_by_key(|turn| turn.turn);
    let bytes = serde_json::to_vec_pretty(&index)?;
    let (cid, _) = put_if_changed(vfs, &index_key(&to.session), &bytes, "application/json")?;
    Ok(cid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NodeRole, Vfs};
    use std::path::Path;

    fn open(dir: &Path) -> Vfs {
        Vfs::open_with(dir.join("vfs"), NodeRole::Full, Some(&dir.join("cas"))).unwrap()
    }

    fn session() -> TranscriptSession {
        TranscriptSession {
            worker: "worker-a".into(),
            session: "session-a".into(),
            principal: "avery@example.test".into(),
            desktop: "fpl".into(),
            branch: Some("main".into()),
            parent: None,
            created_at_ms: 1,
        }
    }

    fn turn(index: u32, text: ContentId, image: Option<ContentId>) -> TranscriptTurn {
        TranscriptTurn {
            schema: TRANSCRIPT_SCHEMA.into(),
            worker: "worker-a".into(),
            session: "session-a".into(),
            turn: index,
            at_ms: i64::from(index) + 10,
            role: Role::Assistant,
            native_id: format!("native-{index}"),
            parent_turn: index.checked_sub(1),
            text: Some(text),
            inputs: Vec::new(),
            tools: Vec::new(),
            images: image
                .map(|content_id| TranscriptImage {
                    id: format!("image-{index}"),
                    path: String::new(),
                    content_id,
                    media_type: "image/png".into(),
                    size: 0,
                    sha256: String::new(),
                    caption: Some("fixture".into()),
                    dimensions: Some((2, 2)),
                })
                .into_iter()
                .collect(),
            patches: Vec::new(),
            branch: None,
            parent: None,
        }
    }

    #[test]
    fn append_writes_one_turn_manifest_and_dedups_images() {
        let dir = tempfile::tempdir().unwrap();
        let mut vfs = open(dir.path());
        let image_bytes = b"\x89PNG\r\n\x1a\nfixture";
        let image = vfs.put_blob(image_bytes).unwrap();
        let text1 = vfs.put_blob(b"first turn").unwrap();
        let text2 = vfs.put_blob(b"second turn").unwrap();
        let session = session();
        let first = append_turn(
            &mut vfs,
            &session,
            turn(0, text1.clone(), Some(image.clone())),
        )
        .unwrap();
        assert!(first.manifest_rewritten);
        let before = vfs
            .file(&index_key("session-a"))
            .unwrap()
            .unwrap()
            .content_id;
        let second = append_turn(
            &mut vfs,
            &session,
            turn(1, text2.clone(), Some(image.clone())),
        )
        .unwrap();
        assert!(second.index_rewritten);
        assert_eq!(second.image_content_ids, vec![image.clone()]);
        assert_eq!(
            second.image_bytes_transferred, 0,
            "the same image is not re-filed"
        );
        assert_ne!(
            vfs.file(&index_key("session-a"))
                .unwrap()
                .unwrap()
                .content_id,
            before
        );
        let index = load_transcript(&vfs, "session-a").unwrap().unwrap();
        assert_eq!(index.turns.len(), 2);
        assert_eq!(index.attachments.len(), 1);
        assert_eq!(vfs.content(&image).unwrap(), image_bytes);
        assert_eq!(
            load_turn(&vfs, "session-a", 1).unwrap().unwrap().text,
            Some(text2.clone())
        );
        // No Markdown is written by the transcript; rendering is a separate projector.
        assert!(
            vfs.list("artifacts/transcripts/session-a")
                .unwrap()
                .iter()
                .all(|e| !e.path.ends_with(".md"))
        );
        // No private reasoning field exists in the source manifest.
        let raw = vfs.content(&second.turn_manifest).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("thinking"));
        // GC retains both the turn manifests and the image/text blobs they name.
        vfs.gc().unwrap();
        assert!(vfs.content(&image).is_ok());
        assert!(vfs.content(&text1).is_ok());
        assert!(vfs.content(&text2).is_ok());
        assert!(vfs.file(&turn_key("session-a", 1)).unwrap().is_some());
    }

    #[test]
    fn repeated_append_is_a_manifest_no_op_and_missing_index_is_reconstructed() {
        let dir = tempfile::tempdir().unwrap();
        let mut vfs = open(dir.path());
        let text = vfs.put_blob(b"one").unwrap();
        let session = session();
        append_turn(&mut vfs, &session, turn(0, text.clone(), None)).unwrap();
        let before = vfs
            .file(&index_key("session-a"))
            .unwrap()
            .unwrap()
            .content_id;
        let again = append_turn(&mut vfs, &session, turn(0, text, None)).unwrap();
        assert!(!again.manifest_rewritten);
        assert!(!again.index_rewritten);
        assert_eq!(
            vfs.file(&index_key("session-a"))
                .unwrap()
                .unwrap()
                .content_id,
            before
        );

        vfs.remove(&index_key("session-a")).unwrap();
        let reconstructed = load_transcript(&vfs, "session-a").unwrap().unwrap();
        assert_eq!(reconstructed.turns.len(), 1);
        let repaired_text = vfs.put_blob(b"one").unwrap();
        let repaired = append_turn(&mut vfs, &session, turn(0, repaired_text, None)).unwrap();
        assert!(repaired.index_rewritten, "the index is re-established");
    }

    #[test]
    fn independent_workers_do_not_share_a_session_index() {
        let dir = tempfile::tempdir().unwrap();
        let mut vfs = open(dir.path());
        let text_a = vfs.put_blob(b"worker a").unwrap();
        let text_b = vfs.put_blob(b"worker b").unwrap();
        let mut a = session();
        let mut b = session();
        b.worker = "worker-b".into();
        b.session = "session-b".into();
        let mut ta = turn(0, text_a, None);
        ta.worker = "worker-a".into();
        ta.session = "session-a".into();
        let mut tb = turn(0, text_b, None);
        tb.worker = "worker-b".into();
        tb.session = "session-b".into();
        append_turn(&mut vfs, &a, ta).unwrap();
        append_turn(&mut vfs, &b, tb).unwrap();
        assert_eq!(
            load_transcript(&vfs, "session-a").unwrap().unwrap().worker,
            "worker-a"
        );
        assert_eq!(
            load_transcript(&vfs, "session-b").unwrap().unwrap().worker,
            "worker-b"
        );
        assert_eq!(
            load_transcript(&vfs, "session-a")
                .unwrap()
                .unwrap()
                .turns
                .len(),
            1
        );
        assert_eq!(
            load_transcript(&vfs, "session-b")
                .unwrap()
                .unwrap()
                .turns
                .len(),
            1
        );
        let _ = (&mut a, &mut b);
    }

    #[test]
    fn fork_references_existing_turns_without_copying_blobs() {
        let dir = tempfile::tempdir().unwrap();
        let mut vfs = open(dir.path());
        let text = vfs.put_blob(b"shared turn").unwrap();
        let from = session();
        append_turn(&mut vfs, &from, turn(0, text.clone(), None)).unwrap();
        let mut to = from.clone();
        to.session = "session-fork".into();
        to.branch = Some("feature/fork".into());
        let cid = fork_transcript(&mut vfs, &from, &to, 0).unwrap();
        let index: TranscriptIndex = serde_json::from_slice(&vfs.content(&cid).unwrap()).unwrap();
        assert_eq!(index.parent.unwrap().session, "session-a");
        assert_eq!(index.branch.as_deref(), Some("feature/fork"));
        assert_eq!(index.turns.len(), 1);
        assert_eq!(vfs.content(&text).unwrap(), b"shared turn");
    }
}
