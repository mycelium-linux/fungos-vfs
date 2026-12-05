//! Actual two-store append: only the new turn manifest/index and new payloads
//! travel over QUIC; a repeated image stays one CID and is not re-sent.

use std::{
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use fungos_vfs::{
    ContentId, NodeRole, Role, SyncServer, TranscriptImage, TranscriptSession, TranscriptTurn, Vfs,
    append_transcript_turn, load_transcript, load_transcript_turn, pull_over_quic,
    transcript_attachments_key, transcript_index_key,
};

fn open(root: &std::path::Path, cas: &std::path::Path) -> Vfs {
    Vfs::open_with(root, NodeRole::Full, Some(cas)).unwrap()
}

fn turn(
    index: u32,
    text: ContentId,
    image: ContentId,
    session: &TranscriptSession,
) -> TranscriptTurn {
    TranscriptTurn {
        schema: "fungos.transcript.v1".into(),
        worker: session.worker.clone(),
        session: session.session.clone(),
        turn: index,
        at_ms: 100 + i64::from(index),
        role: Role::Assistant,
        native_id: format!("turn-{index}"),
        parent_turn: index.checked_sub(1),
        text: Some(text),
        inputs: vec![],
        tools: vec![],
        images: vec![TranscriptImage {
            id: "shot".into(),
            path: String::new(),
            content_id: image,
            media_type: "image/png".into(),
            size: 0,
            sha256: String::new(),
            caption: Some("fixture".into()),
            dimensions: Some((2, 2)),
        }],
        patches: vec![],
        branch: None,
        parent: None,
    }
}

fn wait_served(served: &Arc<Mutex<usize>>, n: usize) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while *served.lock().unwrap() < n && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn one_new_turn_only_moves_new_manifests_and_dedups_image() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = open(&dir.path().join("a"), &dir.path().join("cas-a"));
    let mut b = open(&dir.path().join("b"), &dir.path().join("cas-b"));
    let session = TranscriptSession {
        worker: "worker-a".into(),
        session: "session-sync".into(),
        principal: "avery@example.test".into(),
        desktop: "fpl".into(),
        branch: Some("main".into()),
        parent: None,
        created_at_ms: 1,
    };
    let image_bytes: Vec<u8> = [
        b"\x89PNG\r\n\x1a\nsame-image".as_slice(),
        &vec![0x42; 1_000_000],
    ]
    .concat();
    let image = a.put_blob(&image_bytes).unwrap();
    let text0 = a.put_blob(b"turn zero").unwrap();
    append_transcript_turn(&mut a, &session, turn(0, text0, image.clone(), &session)).unwrap();
    let old_turn = a
        .file(&fungos_vfs::transcript_turn_key("session-sync", 0))
        .unwrap()
        .unwrap()
        .content_id;

    let server = SyncServer::bind("127.0.0.1:0").unwrap();
    let addr = server.local_addr().unwrap().to_string();
    let fingerprint = server.fingerprint();
    let served = Arc::new(Mutex::new(0usize));
    let count = Arc::clone(&served);
    let mut server_store = a;
    let session_for_callback = session.clone();
    let image_for_callback = image.clone();
    thread::spawn(move || {
        for completed in 0..2 {
            let _ = server.accept_one(&mut server_store);
            *count.lock().unwrap() = completed + 1;
            if completed == 0 {
                let text1 = server_store.put_blob(b"turn one").unwrap();
                append_transcript_turn(
                    &mut server_store,
                    &session_for_callback,
                    turn(1, text1, image_for_callback.clone(), &session_for_callback),
                )
                .unwrap();
            }
        }
    });

    let (_, first) = pull_over_quic(&mut b, &addr, &fingerprint, 100).unwrap();
    assert!(
        first.entries >= 3,
        "first snapshot carries the transcript: {first:?}"
    );
    wait_served(&served, 1);
    let (_, second) = pull_over_quic(&mut b, &addr, &fingerprint, 100).unwrap();
    println!("first={first:?} second={second:?}");
    assert!(
        second.entries <= 4,
        "only the new turn/index travel: {second:?}"
    );
    assert!(
        second.content_bytes < 64 * 1024,
        "the repeated image is not re-sent: {second:?}"
    );
    assert!(second.entries >= 2, "new turn manifest + index: {second:?}");

    let index = load_transcript(&b, "session-sync").unwrap().unwrap();
    assert_eq!(index.turns.len(), 2);
    assert_eq!(index.attachments.len(), 1);
    assert_eq!(b.content(&image).unwrap(), image_bytes);
    assert!(
        load_transcript_turn(&b, "session-sync", 1)
            .unwrap()
            .unwrap()
            .text
            .is_some()
    );
    assert_eq!(
        b.file(&fungos_vfs::transcript_turn_key("session-sync", 0))
            .unwrap()
            .unwrap()
            .content_id,
        old_turn,
        "the old turn manifest was not rewritten"
    );
    assert!(
        b.file(&transcript_attachments_key("session-sync"))
            .unwrap()
            .is_some()
    );
    assert!(
        b.file(&transcript_index_key("session-sync"))
            .unwrap()
            .is_some()
    );
    assert!(
        !b.list("artifacts/transcripts/session-sync")
            .unwrap()
            .iter()
            .any(|e| e.path.ends_with(".md"))
    );

    // Restart: reopen the same roots and read the same CIDs.
    b = open(&dir.path().join("b"), &dir.path().join("cas-b"));
    let restarted = load_transcript(&b, "session-sync").unwrap().unwrap();
    assert_eq!(restarted.turns.len(), 2);
    assert_eq!(b.content(&image).unwrap(), image_bytes);
    // GC retains the transcript and its payloads.
    b.gc().unwrap();
    assert_eq!(b.content(&image).unwrap(), image_bytes);
    assert!(
        b.file(&fungos_vfs::transcript_turn_key("session-sync", 1))
            .unwrap()
            .is_some()
    );
}
