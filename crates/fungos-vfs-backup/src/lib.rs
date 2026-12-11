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
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail};
use fungos_vfs::{ContentBlob, ContentId, NodeRole, Replica, Snapshot, Vfs};
use fungos_vfs_r2::{Credentials, R2Replica};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};

pub const CHECKPOINT_SCHEMA: &str = "fpl.backup.checkpoint.v1";
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;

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

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CheckpointManifest {
    pub schema: String,
    pub created_at_ms: i64,
    pub vfs: VfsCheckpoint,
    pub records: RecordsCheckpoint,
    pub authority: AuthorityNote,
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
}

#[derive(Clone, Debug)]
pub struct CheckpointOptions {
    pub vfs_root: PathBuf,
    pub cas: Option<PathBuf>,
    pub records_db: PathBuf,
    pub s3: S3Config,
    pub key: BackupKey,
    pub namespace: String,
}

pub fn create_checkpoint(options: &CheckpointOptions) -> Result<CheckpointReceipt> {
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

    let records = backup_records_db(&options.records_db)?;
    let records_id = ContentId::from_bytes(&records.bytes);
    let (records_object, records_ciphertext) =
        encrypt_object(&options.key, "records", &records_id, &records.bytes)?;
    upload(&options.s3, &records_object, &records_ciphertext)?;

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
    };
    let manifest_bytes = serde_json::to_vec(&manifest).context("encode checkpoint manifest")?;
    let (manifest_object, manifest_ciphertext) = encrypt_object(
        &options.key,
        "manifest",
        &ContentId::from_bytes(&manifest_bytes),
        &manifest_bytes,
    )?;
    upload(&options.s3, &manifest_object, &manifest_ciphertext)?;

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

fn backup_records_db(path: &Path) -> Result<RecordsBackup> {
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
    let temp = tempfile::tempdir().context("create Records snapshot tempdir")?;
    let snapshot = temp.path().join("records.sqlite3");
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
