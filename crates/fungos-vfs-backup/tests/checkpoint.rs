//! End-to-end tests for the smallest encrypted joint checkpoint.
//!
//! The S3 server is an in-process fixture: it speaks the path-style PUT/HEAD/GET
//! requests `R2Replica` already sends. No real bucket, credential or customer
//! data is used.

use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use anyhow::Result;
use fungos_vfs::{Expect, NodeRole, Vfs};
use fungos_vfs_backup::{
    BackupKey, CheckpointOptions, CheckpointReceipt, RestoreOptions, S3Config, create_checkpoint,
    restore_checkpoint,
};
use rusqlite::Connection;

struct FakeS3 {
    addr: String,
    bucket: String,
    objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    running: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl FakeS3 {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let bucket = "test-bucket".to_string();
        let objects = Arc::new(Mutex::new(BTreeMap::new()));
        let running = Arc::new(AtomicBool::new(true));
        let state = Arc::clone(&objects);
        let stop = Arc::clone(&running);
        let bucket_for_thread = bucket.clone();
        let thread = thread::spawn(move || {
            while stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => handle(stream, &state, &bucket_for_thread),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            bucket,
            objects,
            running,
            thread: Some(thread),
        }
    }

    fn endpoint(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn s3(&self) -> S3Config {
        S3Config {
            endpoint: self.endpoint(),
            bucket: self.bucket.clone(),
            access_key: "test-access".into(),
            secret_key: "test-secret".into(),
            region: "auto".into(),
        }
    }

    fn object_path(&self, content_id: &str) -> String {
        let hex = content_id.strip_prefix("blake3:").expect("content id");
        format!("/{}/{}/{}", self.bucket, &hex[..2], hex)
    }

    fn corrupt(&self, content_id: &str) {
        let path = self.object_path(content_id);
        let mut objects = self.objects.lock().unwrap();
        let bytes = objects.get_mut(&path).expect("fixture object");
        if let Some(last) = bytes.last_mut() {
            *last ^= 0xff;
        }
    }

    fn delete(&self, content_id: &str) {
        let path = self.object_path(content_id);
        self.objects.lock().unwrap().remove(&path);
    }

    fn stop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for FakeS3 {
    fn drop(&mut self) {
        self.stop();
    }
}

fn handle(mut stream: TcpStream, objects: &Mutex<BTreeMap<String, Vec<u8>>>, bucket: &str) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        if let Some(position) = find_header_end(&buffer) {
            break position;
        }
        match stream.read(&mut chunk) {
            Ok(0) => return,
            Ok(read) => buffer.extend_from_slice(&chunk[..read]),
            Err(_) => return,
        }
    };
    let header = String::from_utf8_lossy(&buffer[..header_end]).to_string();
    let mut lines = header.lines();
    let Some(request_line) = lines.next() else {
        return;
    };
    let mut request_parts = request_line.split_whitespace();
    let method = request_parts.next().unwrap_or("");
    let path = request_parts.next().unwrap_or("");
    let mut content_length = 0usize;
    let mut expect_continue = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("content-length") {
            content_length = value.trim().parse().unwrap_or(0);
        }
        if name.eq_ignore_ascii_case("expect") && value.trim().eq_ignore_ascii_case("100-continue")
        {
            expect_continue = true;
        }
    }
    if expect_continue {
        let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
    }
    let body_start = header_end + 4;
    let mut body = buffer[body_start..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => body.extend_from_slice(&chunk[..read]),
            Err(_) => break,
        }
    }
    body.truncate(content_length);
    let key_prefix = format!("/{bucket}/");
    if !path.starts_with(&key_prefix) {
        respond(&mut stream, 404, &[]);
        return;
    }
    match method {
        "PUT" => {
            objects.lock().unwrap().insert(path.to_string(), body);
            respond(&mut stream, 200, &[]);
        }
        "HEAD" => {
            if objects.lock().unwrap().contains_key(path) {
                respond(&mut stream, 200, &[]);
            } else {
                respond(&mut stream, 404, &[]);
            }
        }
        "GET" => {
            if let Some(bytes) = objects.lock().unwrap().get(path).cloned() {
                respond(&mut stream, 200, &bytes);
            } else {
                respond(&mut stream, 404, &[]);
            }
        }
        _ => respond(&mut stream, 405, &[]),
    }
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

fn respond(stream: &mut TcpStream, status: u16, body: &[u8]) {
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
}

struct Fixture {
    _dir: tempfile::TempDir,
    fake: FakeS3,
    receipt: CheckpointReceipt,
    key: [u8; 32],
}

fn fixture() -> Result<Fixture> {
    let dir = tempfile::tempdir()?;
    let source_cas = dir.path().join("source-cas");
    let source_root = dir.path().join("source-vfs");
    {
        let mut vfs = Vfs::open_with(&source_root, NodeRole::Full, Some(&source_cas))?;
        vfs.put("docs/a.txt", b"alpha", "text/plain", Expect::Any)?;
        vfs.put("notes/b.md", b"beta", "text/markdown", Expect::Any)?;
    }
    let records = dir.path().join("records.sqlite3");
    {
        let conn = Connection::open(&records)?;
        conn.execute_batch(
            "CREATE TABLE records(id TEXT PRIMARY KEY, body TEXT NOT NULL);
             INSERT INTO records(id, body) VALUES ('a', 'alpha'), ('b', 'beta');",
        )?;
    }
    let key = [0x42u8; 32];
    let key_file = dir.path().join("backup.key");
    std::fs::write(&key_file, key)?;
    let fake = FakeS3::start();
    let receipt = create_checkpoint(&CheckpointOptions {
        vfs_root: source_root,
        cas: Some(source_cas),
        records_db: records,
        s3: fake.s3(),
        key: BackupKey::from_file(&key_file)?,
        namespace: "test".to_string(),
    })?;
    Ok(Fixture {
        _dir: dir,
        fake,
        receipt,
        key,
    })
}

fn restore(
    fixture: &Fixture,
    key: [u8; 32],
    vfs_root: PathBuf,
    records_out: PathBuf,
) -> Result<()> {
    restore_checkpoint(&RestoreOptions {
        backup_id: fixture.receipt.backup_id.clone(),
        s3: fixture.fake.s3(),
        key: BackupKey::from_bytes(key),
        vfs_root,
        cas: Some(fixture._dir.path().join("restore-cas")),
        records_out,
    })?;
    Ok(())
}

#[test]
fn encrypted_joint_checkpoint_restores_to_fresh_storage() -> Result<()> {
    let fixture = fixture()?;
    let restore_root = fixture._dir.path().join("restore-vfs");
    let restore_records = fixture._dir.path().join("restore-records.sqlite3");
    restore(
        &fixture,
        fixture.key,
        restore_root.clone(),
        restore_records.clone(),
    )?;

    let mut restored = Vfs::open_with(
        &restore_root,
        NodeRole::Full,
        Some(&fixture._dir.path().join("restore-cas")),
    )?;
    assert_eq!(restored.get("docs/a.txt")?, b"alpha");
    assert_eq!(restored.get("notes/b.md")?, b"beta");
    let conn = Connection::open(&restore_records)?;
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM records", [], |row| row.get(0))?;
    assert_eq!(count, 2);
    assert_eq!(
        conn.query_row("SELECT body FROM records WHERE id='a'", [], |row| row
            .get::<_, String>(0))?,
        "alpha"
    );
    Ok(())
}

#[test]
fn wrong_key_is_refused() -> Result<()> {
    let fixture = fixture()?;
    let error = restore(
        &fixture,
        [0x43; 32],
        fixture._dir.path().join("restore-vfs"),
        fixture._dir.path().join("restore-records.sqlite3"),
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("wrong key") || format!("{error:#}").contains("decrypt"));
    Ok(())
}

#[test]
fn tampered_object_is_refused() -> Result<()> {
    let fixture = fixture()?;
    let object = fixture.receipt.vfs_objects[0].clone();
    fixture.fake.corrupt(&object);
    let error = restore(
        &fixture,
        fixture.key,
        fixture._dir.path().join("restore-vfs"),
        fixture._dir.path().join("restore-records.sqlite3"),
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("hash") || format!("{error:#}").contains("content"));
    Ok(())
}

#[test]
fn missing_object_is_refused() -> Result<()> {
    let fixture = fixture()?;
    let object = fixture.receipt.vfs_objects[0].clone();
    fixture.fake.delete(&object);
    let error = restore(
        &fixture,
        fixture.key,
        fixture._dir.path().join("restore-vfs"),
        fixture._dir.path().join("restore-records.sqlite3"),
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("fetch") || format!("{error:#}").contains("not"));
    Ok(())
}

#[test]
fn replay_into_an_existing_target_is_refused() -> Result<()> {
    let fixture = fixture()?;
    let restore_root = fixture._dir.path().join("restore-vfs");
    let restore_records = fixture._dir.path().join("restore-records.sqlite3");
    restore(
        &fixture,
        fixture.key,
        restore_root.clone(),
        restore_records.clone(),
    )?;
    let error = restore(&fixture, fixture.key, restore_root, restore_records).unwrap_err();
    assert!(format!("{error:#}").contains("fresh"));
    Ok(())
}

#[test]
fn provider_offline_fails_without_touching_fresh_target() -> Result<()> {
    let mut fixture = fixture()?;
    fixture.fake.stop();
    let restore_root = fixture._dir.path().join("restore-vfs");
    let restore_records = fixture._dir.path().join("restore-records.sqlite3");
    let error = restore(&fixture, fixture.key, restore_root.clone(), restore_records).unwrap_err();
    assert!(format!("{error:#}").contains("fetch") || format!("{error:#}").contains("connect"));
    assert!(!restore_root.exists() || std::fs::read_dir(&restore_root)?.next().is_none());
    Ok(())
}

#[test]
fn fresh_target_must_be_fresh() -> Result<()> {
    let fixture = fixture()?;
    let restore_root = fixture._dir.path().join("restore-vfs");
    std::fs::create_dir_all(&restore_root)?;
    std::fs::write(restore_root.join("already-here"), b"x")?;
    let error = restore(
        &fixture,
        fixture.key,
        restore_root,
        fixture._dir.path().join("restore-records.sqlite3"),
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("fresh") || format!("{error:#}").contains("already exists")
    );
    Ok(())
}

#[test]
fn tampered_manifest_is_refused() -> Result<()> {
    let fixture = fixture()?;
    fixture.fake.corrupt(&fixture.receipt.backup_id);
    let error = restore(
        &fixture,
        fixture.key,
        fixture._dir.path().join("restore-vfs"),
        fixture._dir.path().join("restore-records.sqlite3"),
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("hash") || format!("{error:#}").contains("content"));
    Ok(())
}

#[test]
fn missing_records_object_is_refused() -> Result<()> {
    let fixture = fixture()?;
    fixture.fake.delete(&fixture.receipt.records_content_id);
    let error = restore(
        &fixture,
        fixture.key,
        fixture._dir.path().join("restore-vfs"),
        fixture._dir.path().join("restore-records.sqlite3"),
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("fetch") || format!("{error:#}").contains("Records"));
    Ok(())
}
