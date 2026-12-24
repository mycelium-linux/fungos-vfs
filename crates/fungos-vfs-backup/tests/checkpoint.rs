//! End-to-end tests for the smallest encrypted joint checkpoint.
//!
//! The S3 server is an in-process fixture: it speaks the path-style PUT/HEAD/GET
//! requests `R2Replica` already sends. No real bucket, credential or customer
//! data is used.

use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::Command,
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
    BackupKey, CheckpointOptions, CheckpointReceipt, ContinuationOptions, DEFAULT_CONTINUATION_KEY,
    RestoreOptions, S3Config, adopt_continuation, commit_continuation, create_checkpoint,
    read_continuation, restore_checkpoint,
};
use rusqlite::Connection;

struct FakeS3 {
    addr: String,
    bucket: String,
    objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    running: Arc<AtomicBool>,
    fail_get: Arc<AtomicBool>,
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
        let fail_get = Arc::new(AtomicBool::new(false));
        let state = Arc::clone(&objects);
        let stop = Arc::clone(&running);
        let fail = Arc::clone(&fail_get);
        let bucket_for_thread = bucket.clone();
        let thread = thread::spawn(move || {
            while stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => handle(stream, &state, &bucket_for_thread, &fail),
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
            fail_get,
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

    fn fail_gets(&self) {
        self.fail_get.store(true, Ordering::SeqCst);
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

fn handle(
    mut stream: TcpStream,
    objects: &Mutex<BTreeMap<String, Vec<u8>>>,
    bucket: &str,
    fail_get: &AtomicBool,
) {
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
            if fail_get.load(Ordering::SeqCst) {
                respond(&mut stream, 404, &[]);
            } else if let Some(bytes) = objects.lock().unwrap().get(path).cloned() {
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
        continuation: None,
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

/// A source tree plus a canonical Records DB, wired for the real CLI rather than
/// the library, so the crash points run in a separate process.
struct CliFixture {
    dir: tempfile::TempDir,
    fake: FakeS3,
    vfs_root: PathBuf,
    cas: PathBuf,
    records: PathBuf,
    key_file: PathBuf,
}

fn cli_fixture() -> Result<CliFixture> {
    let dir = tempfile::tempdir()?;
    let vfs_root = dir.path().join("source-vfs");
    let cas = dir.path().join("source-cas");
    {
        let mut vfs = Vfs::open_with(&vfs_root, NodeRole::Full, Some(&cas))?;
        vfs.put("base.txt", b"base", "text/plain", Expect::Any)?;
    }
    let records = dir.path().join("records.sqlite3");
    {
        let conn = Connection::open(&records)?;
        conn.execute_batch(
            "CREATE TABLE records(id TEXT PRIMARY KEY, body TEXT NOT NULL);
             INSERT INTO records(id, body) VALUES ('base', 'base');",
        )?;
    }
    let key = [0x42u8; 32];
    let key_file = dir.path().join("backup.key");
    std::fs::write(&key_file, key)?;
    Ok(CliFixture {
        dir,
        fake: FakeS3::start(),
        vfs_root,
        cas,
        records,
        key_file,
    })
}

fn cli(_fixture: &CliFixture, args: &[&str], crash: Option<&str>) -> Result<std::process::Output> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_fungos-vfs-backup"));
    command.args(args);
    if let Some(point) = crash {
        command.env("FUNGOS_VFS_BACKUP_CRASH", point);
    }
    Ok(command.output()?)
}

fn create_args(fixture: &CliFixture, continuation: bool, expect: Option<u64>) -> Vec<String> {
    let mut args = vec![
        "create".to_string(),
        "--vfs-root".into(),
        fixture.vfs_root.to_string_lossy().into_owned(),
        "--cas".into(),
        fixture.cas.to_string_lossy().into_owned(),
        "--records-db".into(),
        fixture.records.to_string_lossy().into_owned(),
        "--endpoint".into(),
        fixture.fake.endpoint(),
        "--bucket".into(),
        fixture.fake.bucket.clone(),
        "--access-key".into(),
        "test-access".into(),
        "--secret-key".into(),
        "test-secret".into(),
        "--key-file".into(),
        fixture.key_file.to_string_lossy().into_owned(),
        "--namespace".into(),
        "test".into(),
    ];
    if continuation {
        args.extend([
            "--continuation".into(),
            "--continuation-key".into(),
            DEFAULT_CONTINUATION_KEY.into(),
        ]);
    }
    if let Some(expect) = expect {
        args.extend(["--expect-generation".into(), expect.to_string()]);
    }
    args
}

fn modify_source(fixture: &CliFixture) -> Result<()> {
    {
        let mut vfs = Vfs::open_with(&fixture.vfs_root, NodeRole::Full, Some(&fixture.cas))?;
        vfs.put("new.txt", b"new", "text/plain", Expect::Any)?;
    }
    let conn = Connection::open(&fixture.records)?;
    conn.execute("INSERT INTO records(id, body) VALUES ('new', 'new')", [])?;
    Ok(())
}

fn resume_args(fixture: &CliFixture, root: &Path, records: &Path) -> Vec<String> {
    vec![
        "resume".to_string(),
        "--records-db".into(),
        fixture.records.to_string_lossy().into_owned(),
        "--continuation-key".into(),
        DEFAULT_CONTINUATION_KEY.into(),
        "--endpoint".into(),
        fixture.fake.endpoint(),
        "--bucket".into(),
        fixture.fake.bucket.clone(),
        "--access-key".into(),
        "test-access".into(),
        "--secret-key".into(),
        "test-secret".into(),
        "--key-file".into(),
        fixture.key_file.to_string_lossy().into_owned(),
        "--vfs-root".into(),
        root.to_string_lossy().into_owned(),
        "--cas".into(),
        fixture
            .dir
            .path()
            .join("restore-cas")
            .to_string_lossy()
            .into_owned(),
        "--records-out".into(),
        records.to_string_lossy().into_owned(),
    ]
}

#[test]
fn crash_before_pointer_resumes_previous_checkpoint() -> Result<()> {
    let fixture = cli_fixture()?;
    let base_args = create_args(&fixture, true, None);
    let base = cli(
        &fixture,
        &base_args.iter().map(String::as_str).collect::<Vec<_>>(),
        None,
    )?;
    assert!(
        base.status.success(),
        "{}",
        String::from_utf8_lossy(&base.stderr)
    );
    let p0 = read_continuation(&fixture.records, DEFAULT_CONTINUATION_KEY)?.expect("base pointer");
    assert_eq!(p0.cut.kind, "checkpoint-boundary");
    assert!(!p0.cut.cross_store_atomic);
    assert!(p0.content_ids.contains(&p0.backup_id));
    modify_source(&fixture)?;
    let crash_args = create_args(&fixture, true, None);
    let crash = cli(
        &fixture,
        &crash_args.iter().map(String::as_str).collect::<Vec<_>>(),
        Some("before-pointer"),
    )?;
    assert_eq!(crash.status.code(), Some(86));
    let after = read_continuation(&fixture.records, DEFAULT_CONTINUATION_KEY)?.expect("pointer");
    assert_eq!(after.backup_id, p0.backup_id);
    assert_eq!(after.generation, p0.generation);

    let root = fixture.dir.path().join("restore-before");
    let records = fixture.dir.path().join("restore-before.sqlite3");
    let args = resume_args(&fixture, &root, &records);
    let resumed = cli(
        &fixture,
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
        None,
    )?;
    assert!(
        resumed.status.success(),
        "{}",
        String::from_utf8_lossy(&resumed.stderr)
    );
    let mut vfs = Vfs::open_with(
        &root,
        NodeRole::Full,
        Some(&fixture.dir.path().join("restore-cas")),
    )?;
    assert_eq!(vfs.get("base.txt")?, b"base");
    assert!(vfs.get("new.txt").is_err());
    let conn = Connection::open(records)?;
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM records", [], |row| row.get(0))?;
    assert_eq!(count, 1);

    // The killed worker left a staging directory. A later create reaps it by
    // PID rather than by a timer or a cron job.
    let staging = fixture
        .records
        .parent()
        .unwrap()
        .join(".fpl-backup-staging");
    assert!(std::fs::read_dir(&staging)?.next().is_some());
    let clean_args = create_args(&fixture, true, None);
    let clean = cli(
        &fixture,
        &clean_args.iter().map(String::as_str).collect::<Vec<_>>(),
        None,
    )?;
    assert!(
        clean.status.success(),
        "{}",
        String::from_utf8_lossy(&clean.stderr)
    );
    assert_eq!(std::fs::read_dir(&staging)?.count(), 0);
    Ok(())
}

#[test]
fn crash_during_pointer_leaves_previous_checkpoint() -> Result<()> {
    let fixture = cli_fixture()?;
    let base_args = create_args(&fixture, true, None);
    let base = cli(
        &fixture,
        &base_args.iter().map(String::as_str).collect::<Vec<_>>(),
        None,
    )?;
    assert!(
        base.status.success(),
        "{}",
        String::from_utf8_lossy(&base.stderr)
    );
    let p0 = read_continuation(&fixture.records, DEFAULT_CONTINUATION_KEY)?.expect("base pointer");
    modify_source(&fixture)?;
    let crash_args = create_args(&fixture, true, None);
    let crash = cli(
        &fixture,
        &crash_args.iter().map(String::as_str).collect::<Vec<_>>(),
        Some("during-pointer"),
    )?;
    assert_eq!(crash.status.code(), Some(86));
    let after = read_continuation(&fixture.records, DEFAULT_CONTINUATION_KEY)?.expect("pointer");
    assert_eq!(after.backup_id, p0.backup_id);
    assert_eq!(after.generation, p0.generation);

    let root = fixture.dir.path().join("restore-during");
    let records = fixture.dir.path().join("restore-during.sqlite3");
    let args = resume_args(&fixture, &root, &records);
    let resumed = cli(
        &fixture,
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
        None,
    )?;
    assert!(
        resumed.status.success(),
        "{}",
        String::from_utf8_lossy(&resumed.stderr)
    );
    let mut vfs = Vfs::open_with(
        &root,
        NodeRole::Full,
        Some(&fixture.dir.path().join("restore-cas")),
    )?;
    assert_eq!(vfs.get("base.txt")?, b"base");
    assert!(vfs.get("new.txt").is_err());
    Ok(())
}

#[test]
fn crash_after_pointer_resumes_new_checkpoint() -> Result<()> {
    let fixture = cli_fixture()?;
    let base_args = create_args(&fixture, true, None);
    let base = cli(
        &fixture,
        &base_args.iter().map(String::as_str).collect::<Vec<_>>(),
        None,
    )?;
    assert!(
        base.status.success(),
        "{}",
        String::from_utf8_lossy(&base.stderr)
    );
    let p0 = read_continuation(&fixture.records, DEFAULT_CONTINUATION_KEY)?.expect("base pointer");
    modify_source(&fixture)?;
    let crash_args = create_args(&fixture, true, None);
    let crash = cli(
        &fixture,
        &crash_args.iter().map(String::as_str).collect::<Vec<_>>(),
        Some("after-pointer"),
    )?;
    assert_eq!(crash.status.code(), Some(86));
    let p1 = read_continuation(&fixture.records, DEFAULT_CONTINUATION_KEY)?.expect("new pointer");
    assert_ne!(p1.backup_id, p0.backup_id);
    assert_eq!(p1.generation, p0.generation + 1);
    assert_eq!(
        p1.previous_backup_id.as_deref(),
        Some(p0.backup_id.as_str())
    );

    let root = fixture.dir.path().join("restore-after");
    let records = fixture.dir.path().join("restore-after.sqlite3");
    let args = resume_args(&fixture, &root, &records);
    let resumed = cli(
        &fixture,
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
        None,
    )?;
    assert!(
        resumed.status.success(),
        "{}",
        String::from_utf8_lossy(&resumed.stderr)
    );
    let mut vfs = Vfs::open_with(
        &root,
        NodeRole::Full,
        Some(&fixture.dir.path().join("restore-cas")),
    )?;
    assert_eq!(vfs.get("new.txt")?, b"new");
    let conn = Connection::open(records)?;
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM records", [], |row| row.get(0))?;
    assert_eq!(count, 2);
    Ok(())
}

#[test]
fn stale_worker_is_fenced_by_generation() -> Result<()> {
    let fixture = cli_fixture()?;
    let base_args = create_args(&fixture, true, None);
    let base = cli(
        &fixture,
        &base_args.iter().map(String::as_str).collect::<Vec<_>>(),
        None,
    )?;
    assert!(
        base.status.success(),
        "{}",
        String::from_utf8_lossy(&base.stderr)
    );
    let p0 = read_continuation(&fixture.records, DEFAULT_CONTINUATION_KEY)?.expect("pointer");
    modify_source(&fixture)?;
    let args = create_args(&fixture, true, Some(0));
    let out = cli(
        &fixture,
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
        None,
    )?;
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("fenced"));
    let after = read_continuation(&fixture.records, DEFAULT_CONTINUATION_KEY)?.expect("pointer");
    assert_eq!(after.backup_id, p0.backup_id);
    Ok(())
}

#[test]
fn same_pointer_commit_is_idempotent() -> Result<()> {
    let fixture = cli_fixture()?;
    let args = create_args(&fixture, true, None);
    let out = cli(
        &fixture,
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
        None,
    )?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pointer = read_continuation(&fixture.records, DEFAULT_CONTINUATION_KEY)?.expect("pointer");
    let commit = commit_continuation(
        &fixture.records,
        DEFAULT_CONTINUATION_KEY,
        pointer.clone(),
        pointer.generation,
        || Ok(()),
    )?;
    assert!(commit.already_committed);
    assert_eq!(commit.pointer.backup_id, pointer.backup_id);
    Ok(())
}

#[test]
fn missing_content_never_commits_pointer() -> Result<()> {
    let fixture = fixture()?;
    fixture.fake.fail_gets();
    let error = create_checkpoint(&CheckpointOptions {
        vfs_root: fixture._dir.path().join("source-vfs"),
        cas: Some(fixture._dir.path().join("source-cas")),
        records_db: fixture._dir.path().join("records.sqlite3"),
        s3: fixture.fake.s3(),
        key: BackupKey::from_bytes(fixture.key),
        namespace: "test".to_string(),
        continuation: Some(ContinuationOptions {
            key: DEFAULT_CONTINUATION_KEY.to_string(),
            expected_generation: None,
        }),
    })
    .unwrap_err();
    assert!(format!("{error:#}").contains("verify") || format!("{error:#}").contains("fetch"));
    assert!(
        read_continuation(
            &fixture._dir.path().join("records.sqlite3"),
            DEFAULT_CONTINUATION_KEY
        )?
        .is_none()
    );
    Ok(())
}

#[test]
fn adopted_pointer_is_exact_and_never_downgraded() -> Result<()> {
    let fixture = cli_fixture()?;
    let args = create_args(&fixture, true, None);
    let out = cli(
        &fixture,
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
        None,
    )?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let p0 = read_continuation(&fixture.records, DEFAULT_CONTINUATION_KEY)?.expect("pointer");
    let restored = fixture.dir.path().join("restored-pointers.sqlite3");
    let first = adopt_continuation(&restored, DEFAULT_CONTINUATION_KEY, p0.clone(), || Ok(()))?;
    assert!(!first.already_committed);
    assert_eq!(first.pointer.generation, p0.generation);
    assert_eq!(
        read_continuation(&restored, DEFAULT_CONTINUATION_KEY)?.unwrap(),
        p0
    );

    let mut p1 = p0.clone();
    p1.generation += 1;
    p1.backup_id = "blake3:next".to_string();
    adopt_continuation(&restored, DEFAULT_CONTINUATION_KEY, p1.clone(), || Ok(()))?;
    assert_eq!(
        read_continuation(&restored, DEFAULT_CONTINUATION_KEY)?.unwrap(),
        p1
    );
    let error = adopt_continuation(&restored, DEFAULT_CONTINUATION_KEY, p0, || Ok(())).unwrap_err();
    assert!(format!("{error:#}").contains("fenced"));
    Ok(())
}
