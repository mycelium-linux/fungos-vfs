//! Smallest real encrypted joint VFS + Records checkpoint.
//!
//! This is an orchestration layer over existing primitives, not a second backup
//! engine:
//!
//! - the VFS live namespace comes from `Vfs::snapshot()` and `Vfs::content()`;
//! - the Records book is a SQLite `VACUUM INTO` snapshot, the same primitive
//!   Marbles uses;
//! - the S3-compatible object store is the existing `R2Replica` (SigV4, digest
//!   checked);
//! - encryption and authentication are an AES-256-GCM envelope over the manifest
//!   and every object, using a key file independent of the S3 credentials.
//!
//! It does not restore identity, grants, revocations or authorization state. A
//! backup is data; authority remains with the canonical identity/grant owners.

use std::{
    fs,
    path::{Path, PathBuf},
    process,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail};
use fungos_vfs::{ContentBlob, ContentId, NodeRole, Replica, Snapshot, SyncCursor, Vfs};
use fungos_vfs_r2::{Credentials, R2Replica};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

pub const CHECKPOINT_SCHEMA: &str = "fpl.backup.checkpoint.v1";
pub const CONTINUATION_SCHEMA: &str = "fpl.backup.continuation.v1";
pub const DEFAULT_CONTINUATION_KEY: &str = "fpl.backup.continuation.v1";
pub const CUT_KIND: &str = "checkpoint-boundary";
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const STAGING_DIR: &str = ".fpl-backup-staging";

#[derive(Clone, Debug)]
pub struct BackupKey {
    bytes: [u8; KEY_LEN],
}

impl BackupKey {
    pub fn from_file(path: &Path) -> Result<Self> {
        let bytes =
            fs::read(path).with_context(|| format!("read backup key {}", path.display()))?;
        if bytes.len() != KEY_LEN {
            bail!(
                "backup key {} is {} bytes; expected {KEY_LEN}",
                path.display(),
                bytes.len()
            );
        }
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(&bytes);
        Ok(Self { bytes: key })
    }

    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self { bytes }
    }

    pub fn key_id(&self) -> String {
        ContentId::from_bytes(&self.bytes).to_string()
    }

    fn aead(&self) -> Result<LessSafeKey> {
        let key = UnboundKey::new(&AES_256_GCM, &self.bytes)
            .map_err(|_| anyhow!("invalid AES-256-GCM key length"))?;
        Ok(LessSafeKey::new(key))
    }
}

#[derive(Clone, Debug)]
pub struct S3Config {
    pub endpoint: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
    pub region: String,
}

impl S3Config {
    pub fn replica(&self) -> R2Replica {
        R2Replica::new(
            "backup",
            self.endpoint.clone(),
            self.bucket.clone(),
            Credentials {
                access_key: self.access_key.clone(),
                secret_key: self.secret_key.clone(),
                region: self.region.clone(),
            },
        )
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EncryptedObject {
    /// `contents` or `records`.
    pub kind: String,
    /// Plaintext BLAKE3 name; for VFS objects this is the canonical ContentId.
    pub plaintext_content_id: String,
    /// Ciphertext BLAKE3 name used as the S3 object key.
    pub ciphertext_content_id: String,
    /// Hex nonce; the AEAD tag is appended to the ciphertext.
    pub nonce: String,
    pub size: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VfsCheckpoint {
    pub namespace: String,
    pub snapshot: Snapshot,
    pub objects: Vec<EncryptedObject>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RecordsCheckpoint {
    pub object: EncryptedObject,
    pub integrity: String,
    pub size: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthorityNote {
    pub included: bool,
    pub note: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckpointCut {
    /// This is a checkpoint boundary, not a transaction spanning two stores.
    pub kind: String,
    /// Always false. VFS and Records are independent stores; the manifest
    /// commits only after both snapshots are taken and all content is verified.
    pub cross_store_atomic: bool,
    /// The VFS snapshot watermark this cut belongs to.
    pub vfs_watermark: SyncCursor,
    /// Plaintext ContentId of the Records snapshot.
    pub records_snapshot_content_id: String,
    pub records_integrity: String,
    pub note: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CheckpointManifest {
    pub schema: String,
    pub created_at_ms: i64,
    pub vfs: VfsCheckpoint,
    pub records: RecordsCheckpoint,
    pub authority: AuthorityNote,
    /// Present on new checkpoints. Older manifests decode with `None`; the
    /// restore path does not pretend an old manifest had a cut it never had.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cut: Option<CheckpointCut>,
}

/// The canonical-Records continuation pointer.
///
/// It lives in the Records `meta` table, not in a new database. A pointer is
/// committed only after every ciphertext named by the checkpoint manifest has
/// been fetched and hash-verified. A previous pointer is never deleted or
/// overwritten by a stale worker: `generation` and the expected generation are
/// the compare-and-swap fence.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContinuationPointer {
    pub schema: String,
    pub key: String,
    pub generation: u64,
    pub previous_backup_id: Option<String>,
    pub backup_id: String,
    pub key_id: String,
    pub vfs_namespace: String,
    /// Every ciphertext object the manifest names, including the manifest.
    pub content_ids: Vec<String>,
    pub cut: CheckpointCut,
    pub committed_at_ms: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContinuationCommit {
    pub pointer: ContinuationPointer,
    pub already_committed: bool,
}

#[derive(Clone, Debug)]
pub struct ContinuationOptions {
    pub key: String,
    /// The generation this worker read before uploading. `None` means "expect
    /// no pointer"; `Some(n)` means "expect exactly generation n". A different
    /// current generation fences this attempt instead of silently overwriting.
    pub expected_generation: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CheckpointReceipt {
    pub schema: String,
    pub backup_id: String,
    pub manifest_nonce: String,
    pub vfs_namespace: String,
    pub vfs_entries: usize,
    pub vfs_objects: Vec<String>,
    pub records_content_id: String,
    pub records_bytes: u64,
    pub records_integrity: String,
    pub key_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continuation: Option<ContinuationCommit>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RestoreReceipt {
    pub schema: String,
    pub backup_id: String,
    pub vfs_entries: usize,
    pub vfs_objects: usize,
    pub records_bytes: u64,
    pub records_integrity: String,
    pub key_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continuation: Option<ContinuationCommit>,
}

#[derive(Clone, Debug)]
pub struct CheckpointOptions {
    pub vfs_root: PathBuf,
    pub cas: Option<PathBuf>,
    pub records_db: PathBuf,
    pub s3: S3Config,
    pub key: BackupKey,
    pub namespace: String,
    /// `None` keeps the old create-only behaviour. The product path passes
    /// `Some(..)` so the durable checkpoint is acknowledged in canonical
    /// Records only after verification.
    pub continuation: Option<ContinuationOptions>,
}

pub fn create_checkpoint(options: &CheckpointOptions) -> Result<CheckpointReceipt> {
    // Read the continuation generation before uploading. If another worker
    // commits while this one is uploading, the compare-and-swap at commit time
    // fences this attempt rather than overwriting a newer continuation.
    let expected_generation = match &options.continuation {
        Some(continuation) => Some(match continuation.expected_generation {
            Some(generation) => generation,
            None => read_continuation(&options.records_db, &continuation.key)?
                .map_or(0, |pointer| pointer.generation),
        }),
        None => None,
    };

    // The Records `VACUUM INTO` is staged in a tool-owned directory. A normal
    // return removes it; a crash leaves it for the next create to reap by PID.
    let staging = StagingDir::new(&options.records_db)?;

    let vfs = Vfs::open_with(&options.vfs_root, NodeRole::Full, options.cas.as_deref())
        .with_context(|| format!("open VFS root {}", options.vfs_root.display()))?;
    let snapshot = vfs.snapshot().context("read VFS snapshot")?;
    let mut objects = Vec::new();
    for entry in &snapshot.entries {
        let Some(content_id) = &entry.content_id else {
            continue;
        };
        let bytes = vfs
            .content(content_id)
            .with_context(|| format!("read VFS content {content_id}"))?;
        let (object, ciphertext) = encrypt_object(&options.key, "contents", content_id, &bytes)?;
        upload(&options.s3, &object, &ciphertext)?;
        objects.push(object);
    }

    let records = backup_records_db(&options.records_db, staging.path())?;
    let records_id = ContentId::from_bytes(&records.bytes);
    let (records_object, records_ciphertext) =
        encrypt_object(&options.key, "records", &records_id, &records.bytes)?;
    upload(&options.s3, &records_object, &records_ciphertext)?;

    let cut = CheckpointCut {
        kind: CUT_KIND.to_string(),
        cross_store_atomic: false,
        vfs_watermark: snapshot.watermark.clone(),
        records_snapshot_content_id: records_id.to_string(),
        records_integrity: records.integrity.clone(),
        note: "A checkpoint boundary, not a transaction spanning VFS and Records.                Each snapshot is internally consistent; the manifest and continuation                pointer commit only after every named ciphertext has been verified.                There is no cross-store ACID claim."
            .to_string(),
    };

    let manifest = CheckpointManifest {
        schema: CHECKPOINT_SCHEMA.to_string(),
        created_at_ms: now_ms(),
        vfs: VfsCheckpoint {
            namespace: options.namespace.clone(),
            snapshot,
            objects: objects.clone(),
        },
        records: RecordsCheckpoint {
            object: records_object.clone(),
            integrity: records.integrity.clone(),
            size: records.bytes.len() as u64,
        },
        authority: AuthorityNote {
            included: false,
            note: "Backup carries VFS content and Records data only. Identity, fleet membership, grants and revocations remain with the canonical authority owners and are not restored by this tool.".to_string(),
        },
        cut: Some(cut.clone()),
    };
    let manifest_bytes = serde_json::to_vec(&manifest).context("encode checkpoint manifest")?;
    let (manifest_object, manifest_ciphertext) = encrypt_object(
        &options.key,
        "manifest",
        &ContentId::from_bytes(&manifest_bytes),
        &manifest_bytes,
    )?;
    upload(&options.s3, &manifest_object, &manifest_ciphertext)?;

    let replica = options.s3.replica();
    let mut all_objects: Vec<&EncryptedObject> = objects.iter().collect();
    all_objects.push(&records_object);
    all_objects.push(&manifest_object);
    verify_available(&replica, &options.key, &all_objects)?;
    maybe_crash("before-pointer");

    let continuation = match &options.continuation {
        Some(continuation) => {
            let pointer = ContinuationPointer {
                schema: CONTINUATION_SCHEMA.to_string(),
                key: continuation.key.clone(),
                generation: 0,
                previous_backup_id: None,
                backup_id: manifest_object.ciphertext_content_id.clone(),
                key_id: options.key.key_id(),
                vfs_namespace: options.namespace.clone(),
                content_ids: all_objects
                    .iter()
                    .map(|object| object.ciphertext_content_id.clone())
                    .collect(),
                cut,
                committed_at_ms: now_ms(),
            };
            let commit = commit_continuation(
                &options.records_db,
                &continuation.key,
                pointer,
                expected_generation.unwrap_or(0),
                || verify_available(&replica, &options.key, &all_objects),
            )?;
            Some(commit)
        }
        None => None,
    };

    Ok(CheckpointReceipt {
        schema: CHECKPOINT_SCHEMA.to_string(),
        backup_id: manifest_object.ciphertext_content_id.clone(),
        manifest_nonce: manifest_object.nonce.clone(),
        vfs_namespace: options.namespace.clone(),
        vfs_entries: manifest.vfs.snapshot.entries.len(),
        vfs_objects: objects
            .iter()
            .map(|object| object.ciphertext_content_id.clone())
            .collect(),
        records_content_id: records_object.ciphertext_content_id.clone(),
        records_bytes: records.bytes.len() as u64,
        records_integrity: records.integrity,
        key_id: options.key.key_id(),
        continuation,
    })
}

#[derive(Clone, Debug)]
pub struct RestoreOptions {
    pub backup_id: String,
    pub s3: S3Config,
    pub key: BackupKey,
    pub vfs_root: PathBuf,
    pub cas: Option<PathBuf>,
    pub records_out: PathBuf,
}

pub fn restore_checkpoint(options: &RestoreOptions) -> Result<RestoreReceipt> {
    ensure_fresh(&options.vfs_root, "VFS restore root")?;
    ensure_fresh(&options.records_out, "Records restore file")?;

    let replica = options.s3.replica();
    let manifest_id = ContentId::parse(&options.backup_id)
        .with_context(|| format!("parse backup id {}", options.backup_id))?;
    let manifest_ciphertext = replica
        .fetch(&manifest_id, 0)
        .context("fetch encrypted checkpoint manifest")?;
    let manifest_plaintext = decrypt_object(&options.key, "manifest", &manifest_ciphertext)?;
    let manifest: CheckpointManifest =
        serde_json::from_slice(&manifest_plaintext).context("decode checkpoint manifest")?;
    if manifest.schema != CHECKPOINT_SCHEMA {
        bail!("unsupported checkpoint schema {}", manifest.schema);
    }

    let mut blobs = Vec::with_capacity(manifest.vfs.objects.len());
    for object in &manifest.vfs.objects {
        let ciphertext_id = ContentId::parse(&object.ciphertext_content_id)?;
        let ciphertext = replica
            .fetch(&ciphertext_id, 0)
            .with_context(|| format!("fetch VFS object {}", object.ciphertext_content_id))?;
        let plaintext = decrypt_object(&options.key, &object.kind, &ciphertext)?;
        let expected = ContentId::parse(&object.plaintext_content_id)?;
        let actual = ContentId::from_bytes(&plaintext);
        if actual != expected {
            bail!(
                "VFS object {} decrypted to {}, expected {}",
                object.ciphertext_content_id,
                actual,
                expected
            );
        }
        blobs.push(ContentBlob::from_bytes(&actual, &plaintext));
    }

    let records_ciphertext_id = ContentId::parse(&manifest.records.object.ciphertext_content_id)?;
    let records_ciphertext = replica
        .fetch(&records_ciphertext_id, 0)
        .context("fetch encrypted Records checkpoint")?;
    let records_plaintext = decrypt_object(
        &options.key,
        &manifest.records.object.kind,
        &records_ciphertext,
    )?;
    if ContentId::from_bytes(&records_plaintext).to_string()
        != manifest.records.object.plaintext_content_id
    {
        bail!("Records checkpoint plaintext hash does not match the manifest");
    }
    let records_integrity = verify_records_snapshot(&records_plaintext)?;

    // A fresh target only. Re-running the same backup into an existing target is
    // refused rather than treated as an overwrite/downgrade.
    let mut vfs = Vfs::open_with(&options.vfs_root, NodeRole::Full, options.cas.as_deref())
        .with_context(|| format!("open fresh VFS root {}", options.vfs_root.display()))?;
    vfs.apply_snapshot(&manifest.vfs.snapshot, &blobs)
        .context("apply VFS snapshot to fresh root")?;

    if let Some(parent) = options.records_out.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&options.records_out, &records_plaintext)
        .with_context(|| format!("write Records snapshot {}", options.records_out.display()))?;
    verify_records_file(&options.records_out)?;

    Ok(RestoreReceipt {
        schema: CHECKPOINT_SCHEMA.to_string(),
        backup_id: options.backup_id.clone(),
        vfs_entries: manifest.vfs.snapshot.entries.len(),
        vfs_objects: blobs.len(),
        records_bytes: records_plaintext.len() as u64,
        records_integrity,
        key_id: options.key.key_id(),
        continuation: None,
    })
}

/// Adopt the canonical pointer into a freshly restored Records database.
///
/// `resume` restores a checkpoint into a fresh Records file, which may itself
/// contain an older pointer from the snapshot. The canonical pointer is newer;
/// copying it exactly (never incrementing, never downgrading a newer one)
/// makes the restored database safe to use as the next canonical store.
pub fn adopt_continuation<F>(
    records_db: &Path,
    key: &str,
    pointer: ContinuationPointer,
    verify: F,
) -> Result<ContinuationCommit>
where
    F: FnOnce() -> Result<()>,
{
    if pointer.key != key {
        bail!("pointer key {} does not match adopt key {key}", pointer.key);
    }
    let mut conn = Connection::open(records_db)
        .with_context(|| format!("open restored Records {}", records_db.display()))?;
    conn.busy_timeout(Duration::from_secs(10))?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);",
    )?;
    let current = read_continuation_from(&tx, key)?;
    if let Some(current) = &current {
        if current.backup_id == pointer.backup_id && current.generation == pointer.generation {
            return Ok(ContinuationCommit {
                pointer: current.clone(),
                already_committed: true,
            });
        }
        if current.generation > pointer.generation {
            bail!(
                "continuation adopt fenced: restored Records has generation {}, canonical pointer is {}",
                current.generation,
                pointer.generation
            );
        }
        if current.generation == pointer.generation && current.backup_id != pointer.backup_id {
            bail!(
                "continuation adopt fenced: same generation {} but a different backup",
                current.generation
            );
        }
    }
    verify()?;
    // Adopt the canonical pointer exactly. Its generation, previous link and
    // commit time are facts from the canonical store; rewriting them here would
    // make two databases disagree about the same continuation.
    let value = serde_json::to_string(&pointer).context("encode adopted continuation pointer")?;
    tx.execute(
        "INSERT INTO meta(key,value) VALUES(?1,?2)
         ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        params![key, value],
    )?;
    tx.commit()?;
    Ok(ContinuationCommit {
        pointer,
        already_committed: false,
    })
}

fn upload(s3: &S3Config, object: &EncryptedObject, ciphertext: &[u8]) -> Result<()> {
    if ContentId::from_bytes(ciphertext).to_string() != object.ciphertext_content_id {
        bail!("ciphertext hash changed while uploading");
    }
    let id = ContentId::parse(&object.ciphertext_content_id)?;
    // Stage the ciphertext so the R2 adapter can use bounded multipart upload
    // and independently read the exact CID back. A local HTTP success alone is
    // not a durable acknowledgment.
    let staged = tempfile::NamedTempFile::new().context("stage encrypted object")?;
    std::fs::write(staged.path(), ciphertext).context("write encrypted staging file")?;
    let journal = staged.path().with_extension("upload-journal");
    let receipt = s3
        .replica()
        .put_verified_from_path(&id, staged.path(), &journal)
        .map_err(|error| anyhow!("upload {}: {error}", object.ciphertext_content_id))?;
    if receipt.readback_content_id != id {
        bail!(
            "readback for {} did not match its CID",
            object.ciphertext_content_id
        );
    }
    Ok(())
}

fn encrypt_object(
    key: &BackupKey,
    kind: &str,
    plaintext_id: &ContentId,
    plaintext: &[u8],
) -> Result<(EncryptedObject, Vec<u8>)> {
    let (ciphertext, nonce) = encrypt(key, kind, plaintext)?;
    let object = EncryptedObject {
        kind: kind.to_string(),
        plaintext_content_id: plaintext_id.to_string(),
        ciphertext_content_id: ContentId::from_bytes(&ciphertext).to_string(),
        nonce,
        size: ciphertext.len() as u64,
    };
    Ok((object, ciphertext))
}

fn encrypt(key: &BackupKey, kind: &str, plaintext: &[u8]) -> Result<(Vec<u8>, String)> {
    let mut nonce_bytes = [0u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce_bytes)
        .map_err(|_| anyhow!("generate nonce"))?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut in_out = plaintext.to_vec();
    key.aead()?
        .seal_in_place_append_tag(nonce, Aad::from(kind.as_bytes()), &mut in_out)
        .map_err(|_| anyhow!("encrypt {kind}"))?;
    let mut framed = Vec::with_capacity(NONCE_LEN + in_out.len());
    framed.extend_from_slice(&nonce_bytes);
    framed.extend_from_slice(&in_out);
    Ok((framed, hex(&nonce_bytes)))
}

fn decrypt_object(key: &BackupKey, kind: &str, ciphertext: &[u8]) -> Result<Vec<u8>> {
    if ciphertext.len() <= NONCE_LEN {
        bail!("ciphertext is too short for a nonce");
    }
    let (nonce_bytes, body) = ciphertext.split_at(NONCE_LEN);
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(nonce_bytes);
    let mut in_out = body.to_vec();
    let plaintext = key
        .aead()?
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(kind.as_bytes()),
            &mut in_out,
        )
        .map_err(|_| {
            anyhow!("decrypt {kind}: wrong key, tampered ciphertext, or wrong object type")
        })?;
    Ok(plaintext.to_vec())
}

/// Fetch every ciphertext the manifest names and verify its content id.
///
/// This runs before the pointer commit and again inside the commit transaction.
/// The second check is deliberately before the canonical Records write: a
/// pointer must not name content this worker has not just seen from the replica.
fn verify_available(
    replica: &R2Replica,
    key: &BackupKey,
    objects: &[&EncryptedObject],
) -> Result<()> {
    for object in objects {
        let expected = ContentId::parse(&object.ciphertext_content_id)
            .with_context(|| format!("parse content id {}", object.ciphertext_content_id))?;
        let bytes = replica
            .fetch(&expected, object.size)
            .with_context(|| format!("verify available {}", object.ciphertext_content_id))?;
        let actual = ContentId::from_bytes(&bytes);
        if actual != expected {
            bail!(
                "checkpoint object {} fetched as {}",
                object.ciphertext_content_id,
                actual
            );
        }
        let plaintext = decrypt_object(key, &object.kind, &bytes)
            .with_context(|| format!("decrypt verify {}", object.ciphertext_content_id))?;
        let plaintext_id = ContentId::from_bytes(&plaintext);
        if plaintext_id.to_string() != object.plaintext_content_id {
            bail!(
                "checkpoint object {} decrypts to {}, expected {}",
                object.ciphertext_content_id,
                plaintext_id,
                object.plaintext_content_id
            );
        }
    }
    Ok(())
}

/// Read the continuation pointer from the canonical Records `meta` table.
///
/// A Records database without a `meta` table has no pointer. That is not an
/// error: it is a store that has never committed a checkpoint.
pub fn read_continuation(records_db: &Path, key: &str) -> Result<Option<ContinuationPointer>> {
    if !records_db.is_file() {
        return Ok(None);
    }
    let conn = Connection::open(records_db)
        .with_context(|| format!("open canonical Records {}", records_db.display()))?;
    read_continuation_from(&conn, key)
}

fn read_continuation_from(conn: &Connection, key: &str) -> Result<Option<ContinuationPointer>> {
    let has_meta: Option<String> = conn
        .query_row(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='meta'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    if has_meta.is_none() {
        return Ok(None);
    }
    let value: Option<String> = conn
        .query_row("SELECT value FROM meta WHERE key=?1", params![key], |row| {
            row.get(0)
        })
        .optional()?;
    let Some(value) = value else {
        return Ok(None);
    };
    let pointer: ContinuationPointer =
        serde_json::from_str(&value).context("decode continuation pointer")?;
    if pointer.schema != CONTINUATION_SCHEMA {
        bail!(
            "unsupported continuation schema {} for key {key}",
            pointer.schema
        );
    }
    if pointer.key != key {
        bail!(
            "continuation pointer key {} does not match requested key {key}",
            pointer.key
        );
    }
    Ok(Some(pointer))
}

/// Atomically advance the canonical-Records continuation pointer.
///
/// This is a compare-and-swap, not a blind overwrite:
/// * the transaction starts `IMMEDIATE`, so SQLite serialises writers;
/// * the current generation must equal `expected_generation`;
/// * `verify` runs inside the transaction, immediately before the write;
/// * a same-backup replay is an idempotent no-op;
/// * a crash before or during the write leaves the previous pointer, a crash
///   after commit leaves the new one.
pub fn commit_continuation<F>(
    records_db: &Path,
    key: &str,
    mut pointer: ContinuationPointer,
    expected_generation: u64,
    verify: F,
) -> Result<ContinuationCommit>
where
    F: FnOnce() -> Result<()>,
{
    if pointer.key != key {
        bail!(
            "pointer key {} does not match commit key {key}",
            pointer.key
        );
    }
    let mut conn = Connection::open(records_db)
        .with_context(|| format!("open canonical Records {}", records_db.display()))?;
    conn.busy_timeout(Duration::from_secs(10))?;
    conn.pragma_update(None, "synchronous", "FULL")?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);",
    )?;
    let current = read_continuation_from(&tx, key)?;
    if let Some(current) = &current
        && current.backup_id == pointer.backup_id
    {
        return Ok(ContinuationCommit {
            pointer: current.clone(),
            already_committed: true,
        });
    }
    let current_generation = current.as_ref().map_or(0, |pointer| pointer.generation);
    if current_generation != expected_generation {
        bail!(
            "continuation fenced: expected generation {expected_generation}, canonical Records has {current_generation}"
        );
    }
    verify()?;
    maybe_crash("during-pointer");
    pointer.generation = current_generation + 1;
    pointer.previous_backup_id = current.as_ref().map(|pointer| pointer.backup_id.clone());
    pointer.committed_at_ms = now_ms();
    let value = serde_json::to_string(&pointer).context("encode continuation pointer")?;
    tx.execute(
        "INSERT INTO meta(key,value) VALUES(?1,?2)
         ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        params![key, value],
    )?;
    tx.commit()?;
    maybe_crash("after-pointer");
    Ok(ContinuationCommit {
        pointer,
        already_committed: false,
    })
}

/// A normal return removes the staging directory. A killed process leaves it
/// behind; the next create removes directories whose owning PID is gone.
struct StagingDir {
    path: PathBuf,
}

impl StagingDir {
    fn new(records_db: &Path) -> Result<Self> {
        let parent = records_db.parent().unwrap_or_else(|| Path::new("."));
        let root = parent.join(STAGING_DIR);
        fs::create_dir_all(&root)
            .with_context(|| format!("create staging root {}", root.display()))?;
        cleanup_stale_staging(&root)?;
        let mut nonce = [0u8; 8];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| anyhow!("generate staging nonce"))?;
        let path = root.join(format!("{}-{}", process::id(), hex(&nonce)));
        fs::create_dir(&path).with_context(|| format!("create staging {}", path.display()))?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn cleanup_stale_staging(root: &Path) -> Result<()> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some(pid) = name
            .split('-')
            .next()
            .and_then(|pid| pid.parse::<u32>().ok())
        else {
            continue;
        };
        // A PID that no longer exists cannot still own this staging directory.
        if pid != process::id() && !Path::new("/proc").join(pid.to_string()).exists() {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
    Ok(())
}

#[cfg(debug_assertions)]
fn maybe_crash(point: &str) {
    if std::env::var("FUNGOS_VFS_BACKUP_CRASH")
        .ok()
        .is_some_and(|value| value == point)
    {
        std::process::exit(86);
    }
}

#[cfg(not(debug_assertions))]
fn maybe_crash(_point: &str) {}

fn backup_records_db(path: &Path, staging: &Path) -> Result<RecordsBackup> {
    if !path.is_file() {
        bail!("Records database {} does not exist", path.display());
    }
    let conn = Connection::open(path).with_context(|| format!("open {}", path.display()))?;
    let integrity: String = conn
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .context("Records integrity_check")?;
    if integrity != "ok" {
        bail!("refusing to back up Records with integrity_check={integrity}");
    }
    let snapshot = staging.join("records.sqlite3");
    let escaped = snapshot.to_string_lossy().replace('\'', "''");
    conn.execute_batch(&format!("VACUUM INTO '{escaped}'"))
        .context("VACUUM INTO Records snapshot")?;
    drop(conn);
    let bytes = fs::read(&snapshot).context("read Records snapshot")?;
    Ok(RecordsBackup { bytes, integrity })
}

struct RecordsBackup {
    bytes: Vec<u8>,
    integrity: String,
}

fn verify_records_snapshot(bytes: &[u8]) -> Result<String> {
    let temp = tempfile::tempdir().context("create Records verify tempdir")?;
    let path = temp.path().join("records.sqlite3");
    fs::write(&path, bytes)?;
    verify_records_file(&path)
}

fn verify_records_file(path: &Path) -> Result<String> {
    let conn = Connection::open(path).with_context(|| format!("open {}", path.display()))?;
    let integrity: String = conn
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .context("restored Records integrity_check")?;
    if integrity != "ok" {
        bail!("restored Records integrity_check={integrity}");
    }
    Ok(integrity)
}

fn ensure_fresh(path: &Path, label: &str) -> Result<()> {
    if path.exists() {
        let empty = path.is_dir()
            && fs::read_dir(path)
                .map(|mut entries| entries.next().is_none())
                .unwrap_or(false);
        if !empty {
            bail!(
                "{label} {} already exists; restore requires fresh storage",
                path.display()
            );
        }
    }
    Ok(())
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}
