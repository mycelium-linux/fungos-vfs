//! The machine's content-addressed store.
//!
//! One store holds the bytes for every VFS root on the machine. A root keeps only
//! what is per-root — its namespace (`path -> content id`), its op log, versions,
//! cursor, horizon and diverged records — so a hundred worktrees naming the same
//! content cost one copy of it rather than a hundred.
//!
//! Two things live here that are not objects:
//!
//! - `roots/`: one marker per root that references this store's content. `gc`
//!   collects across every registered root, so a root that is not registered is a
//!   root whose content would be collected.
//! - A root's legacy `objects/` directory, left by the layout that kept a store
//!   per checkout. It is read while it is there and emptied by
//!   [`ContentStore::migrate_legacy`].

use std::{
    collections::HashSet,
    ffi::OsString,
    fs,
    io::{self, Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use serde::{Deserialize, Serialize};

use crate::{
    ContentId, VfsError,
    chunk::{MAX_CHUNK, split},
};

/// This application's directory under the platform data directory.
const APP_DIR: &str = "fungos-vfs";
/// Objects, sharded by the first two hex characters of their content id.
const OBJECTS: &str = "objects";
/// Content-defined chunks referenced by chunked object manifests.
const CHUNKS: &str = "chunks";
/// Markers naming the roots that reference this store.
const ROOTS: &str = "roots";
/// GC/apply receipts live outside the object namespace.
pub const RECEIPTS: &str = "receipts";
/// Staging files that have been admitted but not yet published.
pub const INCOMING: &str = "incoming";
/// Header distinguishing a chunk manifest from raw object bytes.
pub const MANIFEST_MAGIC: &[u8] = b"FUNGOS-CHUNK-MANIFEST-V1\n";
/// Point this at a directory to override where content lives.
const CAS_ENV: &str = "FUNGOS_VFS_CAS";

/// Where this machine keeps VFS content.
///
/// `$FUNGOS_VFS_CAS` wins, so a service, a test, or a user with an unusual disk
/// layout can name the directory outright. Otherwise the XDG data home is used —
/// machine-wide content belongs in the machine's data directory, not in whichever
/// checkout happens to be writing it — falling back to the platform convention
/// when `XDG_DATA_HOME` is unset.
pub fn default_data_dir() -> Result<PathBuf, VfsError> {
    data_dir_from(|name| std::env::var_os(name))
}

/// The precedence, as a function of an environment rather than of this process's
/// copy of it.
///
/// A test that wanted to pin the ordering by setting the variables would be
/// mutating state every other test in the process shares; passing the environment
/// in keeps the rule testable and the process untouched.
fn data_dir_from(env: impl Fn(&str) -> Option<OsString>) -> Result<PathBuf, VfsError> {
    let env = |name: &str| env(name).filter(|value| !value.is_empty());
    if let Some(dir) = env(CAS_ENV) {
        return Ok(PathBuf::from(dir));
    }
    if let Some(dir) = env("XDG_DATA_HOME") {
        return Ok(PathBuf::from(dir).join(APP_DIR));
    }
    if cfg!(windows) {
        if let Some(dir) = env("LOCALAPPDATA") {
            return Ok(PathBuf::from(dir).join(APP_DIR));
        }
    } else if let Some(home) = env("HOME") {
        return Ok(PathBuf::from(home).join(".local/share").join(APP_DIR));
    }
    Err(VfsError::NoDataDirectory)
}

static STAGING_NONCE: AtomicU64 = AtomicU64::new(0);

/// A sibling of `path` to write first and rename into place.
///
/// The name has to be unique per write, not just per process: the store is
/// shared, so two threads or two roots can be filing the same object at the same
/// moment, and a name they both pick makes one of the two renames fail on a file
/// the other has already moved.
fn temporary_path(path: &Path) -> PathBuf {
    let nonce = STAGING_NONCE.fetch_add(1, Ordering::Relaxed);
    path.with_extension(format!("tmp-{}-{nonce}", std::process::id()))
}

/// What a root's legacy object directory held when it moved.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct LegacyMigration {
    /// Objects written into the shared store.
    pub moved: usize,
    /// Objects already there, which therefore cost nothing.
    pub already_shared: usize,
    /// Files left behind because they are not objects.
    pub left_behind: usize,
}

/// One immutable chunk referenced by a chunked object manifest.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChunkPart {
    pub id: String,
    pub len: u64,
}

/// A manifest stored under a whole-file content id.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChunkManifest {
    pub version: u32,
    pub size: u64,
    pub chunks: Vec<ChunkPart>,
}

impl ChunkManifest {
    pub fn to_bytes(&self) -> Result<Vec<u8>, VfsError> {
        let mut bytes = MANIFEST_MAGIC.to_vec();
        serde_json::to_writer(&mut bytes, self)
            .map_err(|error| VfsError::Config(format!("encode chunk manifest: {error}")))?;
        Ok(bytes)
    }
}

/// One object file on disk, with both physical and logical accounting.
#[derive(Clone, Debug, Serialize)]
pub struct ObjectEntry {
    pub content_id: ContentId,
    pub file_bytes: u64,
    pub allocated_bytes: u64,
    pub logical_bytes: u64,
    pub modified_ms: i64,
    pub is_manifest: bool,
    pub chunk_count: usize,
}

/// One chunk file on disk.
#[derive(Clone, Debug, Serialize)]
pub struct ChunkEntry {
    pub content_id: ContentId,
    pub file_bytes: u64,
    pub allocated_bytes: u64,
    pub modified_ms: i64,
}

fn modified_ms(metadata: &fs::Metadata) -> i64 {
    metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|duration| i64::try_from(duration.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn allocated_bytes(metadata: &fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        metadata.blocks().saturating_mul(512)
    }
    #[cfg(not(unix))]
    {
        metadata.len()
    }
}

fn read_manifest_at(path: &Path) -> Result<Option<ChunkManifest>, VfsError> {
    let mut file = fs::File::open(path)?;
    let mut magic = vec![0u8; MANIFEST_MAGIC.len()];
    let mut read = 0usize;
    while read < magic.len() {
        let n = file.read(&mut magic[read..])?;
        if n == 0 {
            break;
        }
        read += n;
    }
    if read < MANIFEST_MAGIC.len() || magic != MANIFEST_MAGIC {
        return Ok(None);
    }
    let mut body = Vec::new();
    file.read_to_end(&mut body)?;
    let manifest: ChunkManifest = serde_json::from_slice(&body).map_err(|error| {
        VfsError::Config(format!("decode chunk manifest {}: {error}", path.display()))
    })?;
    if manifest.version != 1 {
        return Err(VfsError::Config(format!(
            "unsupported chunk manifest version {} in {}",
            manifest.version,
            path.display()
        )));
    }
    if manifest.size > 0 && manifest.chunks.is_empty() {
        return Err(VfsError::Config(format!(
            "chunk manifest {} has size {} but no chunks",
            path.display(),
            manifest.size
        )));
    }
    let mut total = 0u64;
    for part in &manifest.chunks {
        if part.len == 0 || part.len > MAX_CHUNK as u64 {
            return Err(VfsError::Config(format!(
                "chunk manifest {} has invalid part length {}",
                path.display(),
                part.len
            )));
        }
        total = total.saturating_add(part.len);
    }
    if total != manifest.size {
        return Err(VfsError::Config(format!(
            "chunk manifest {} size {} does not match parts {}",
            path.display(),
            manifest.size,
            total
        )));
    }
    Ok(Some(manifest))
}

fn write_new_file(path: &Path, bytes: &[u8]) -> Result<(), VfsError> {
    let Some(parent) = path.parent() else {
        return Err(VfsError::InvalidPath(path.display().to_string()));
    };
    fs::create_dir_all(parent)?;
    let temporary = temporary_path(path);
    fs::write(&temporary, bytes)?;
    fs::rename(temporary, path)?;
    Ok(())
}

/// The content store every VFS root on this machine shares.
/// Stable-enough identity of one immutable object file.
///
/// The digest is the authority. This is the cheap identity check used while a
/// descriptor is open: if the object file has not been replaced or rewritten,
/// a previously verified digest does not need to be recomputed on every read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectIdentity {
    pub device: u64,
    pub inode: u64,
    pub size: u64,
    pub modified_ns: i128,
}

pub struct ContentStore {
    /// The data directory: `objects/` and `roots/` live under it.
    data: PathBuf,
    /// A root's old per-root object directory, read while it is still there.
    legacy: Option<PathBuf>,
}

impl ContentStore {
    /// Open the store, registering `legacy` as a second place to read from.
    pub fn open(data: impl Into<PathBuf>, legacy: Option<PathBuf>) -> Result<Self, VfsError> {
        let data = data.into();
        fs::create_dir_all(data.join(OBJECTS))?;
        fs::create_dir_all(data.join(CHUNKS))?;
        fs::create_dir_all(data.join(ROOTS))?;
        Ok(Self { data, legacy })
    }

    pub fn data_dir(&self) -> &Path {
        &self.data
    }

    fn objects(&self) -> PathBuf {
        self.data.join(OBJECTS)
    }

    fn chunks(&self) -> PathBuf {
        self.data.join(CHUNKS)
    }

    pub fn receipts_dir(&self) -> PathBuf {
        self.data.join(RECEIPTS)
    }

    pub fn chunk_path_for(&self, id: &ContentId) -> PathBuf {
        let hex = id.hex();
        self.chunks().join(&hex[..2]).join(hex)
    }

    pub fn path_for(&self, id: &ContentId) -> PathBuf {
        let hex = id.hex();
        self.objects().join(&hex[..2]).join(hex)
    }

    /// The existing object path, including a legacy root copy.
    #[must_use]
    pub fn object_path(&self, id: &ContentId) -> Option<PathBuf> {
        let path = self.path_for(id);
        if path.is_file() {
            Some(path)
        } else {
            self.legacy_path_for(id).filter(|path| path.is_file())
        }
    }

    fn legacy_path_for(&self, id: &ContentId) -> Option<PathBuf> {
        let legacy = self.legacy.as_deref()?;
        let hex = id.hex();
        Some(legacy.join(&hex[..2]).join(hex))
    }

    pub fn put(&self, bytes: &[u8]) -> Result<ContentId, VfsError> {
        let id = ContentId::from_bytes(bytes);
        let path = self.path_for(&id);
        if path.exists() {
            return Ok(id);
        }
        let Some(parent) = path.parent() else {
            return Err(VfsError::InvalidPath(path.display().to_string()));
        };
        fs::create_dir_all(parent)?;
        let temporary = temporary_path(&path);
        fs::write(&temporary, bytes)?;
        fs::rename(temporary, &path)?;
        Ok(id)
    }

    /// Store bytes as content-defined chunks plus a manifest under the same
    /// whole-file content id.
    ///
    /// Duplicate chunks already present in the shared store are not written
    /// again, which is what makes a revision of a large file cost only its
    /// changed chunks. The object path is still keyed by the whole-file blake3
    /// id, so existing metadata, sync, and reachability rules keep working.
    pub fn put_chunked(&self, bytes: &[u8]) -> Result<ContentId, VfsError> {
        let id = ContentId::from_bytes(bytes);
        let path = self.path_for(&id);
        if path.exists() {
            return Ok(id);
        }
        let mut parts = Vec::new();
        for piece in split(bytes) {
            let chunk_id = ContentId::from_bytes(piece);
            let chunk_path = self.chunk_path_for(&chunk_id);
            if !chunk_path.is_file() {
                write_new_file(&chunk_path, piece)?;
            }
            parts.push(ChunkPart {
                id: chunk_id.to_string(),
                len: piece.len() as u64,
            });
        }
        let manifest = ChunkManifest {
            version: 1,
            size: bytes.len() as u64,
            chunks: parts,
        };
        let encoded = manifest.to_bytes()?;
        write_new_file(&path, &encoded)?;
        Ok(id)
    }

    /// Parse the manifest for `id`, if its local object is chunked.
    pub fn manifest_for(&self, id: &ContentId) -> Result<Option<ChunkManifest>, VfsError> {
        let Some(path) = self.object_path(id) else {
            return Ok(None);
        };
        read_manifest_at(&path)
    }

    /// Every object file in the shared store, with its physical and logical size.
    pub fn object_entries(&self) -> Result<Vec<ObjectEntry>, VfsError> {
        let mut entries = Vec::new();
        let objects = self.objects();
        if !objects.is_dir() {
            return Ok(entries);
        }
        let chunks = self.chunks();
        let has_chunks = chunks.is_dir()
            && fs::read_dir(&chunks)?.flatten().any(|shard| {
                shard.file_type().map(|kind| kind.is_dir()).unwrap_or(false)
                    && fs::read_dir(shard.path())
                        .map(|entries| entries.flatten().any(|entry| entry.path().is_file()))
                        .unwrap_or(false)
            });
        for shard in fs::read_dir(&objects)? {
            let shard = shard?;
            if !shard.file_type()?.is_dir() {
                continue;
            }
            for entry in fs::read_dir(shard.path())? {
                let entry = entry?;
                if !entry.file_type()?.is_file() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_string();
                let Ok(id) = ContentId::parse(&format!("blake3:{name}")) else {
                    continue;
                };
                let path = entry.path();
                let metadata = entry.metadata()?;
                let file_bytes = metadata.len();
                let manifest = if has_chunks {
                    read_manifest_at(&path)?
                } else {
                    None
                };
                let (logical_bytes, chunk_count, is_manifest) = match manifest {
                    Some(manifest) => (manifest.size, manifest.chunks.len(), true),
                    None => (file_bytes, 0, false),
                };
                entries.push(ObjectEntry {
                    content_id: id,
                    file_bytes,
                    allocated_bytes: allocated_bytes(&metadata),
                    logical_bytes,
                    modified_ms: modified_ms(&metadata),
                    is_manifest,
                    chunk_count,
                });
            }
        }
        Ok(entries)
    }

    /// Every chunk file in the shared store.
    pub fn chunk_entries(&self) -> Result<Vec<ChunkEntry>, VfsError> {
        let mut entries = Vec::new();
        let chunks = self.chunks();
        if !chunks.is_dir() {
            return Ok(entries);
        }
        for shard in fs::read_dir(&chunks)? {
            let shard = shard?;
            if !shard.file_type()?.is_dir() {
                continue;
            }
            for entry in fs::read_dir(shard.path())? {
                let entry = entry?;
                if !entry.file_type()?.is_file() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_string();
                let Ok(id) = ContentId::parse(&format!("blake3:{name}")) else {
                    continue;
                };
                let metadata = entry.metadata()?;
                entries.push(ChunkEntry {
                    content_id: id,
                    file_bytes: metadata.len(),
                    allocated_bytes: allocated_bytes(&metadata),
                    modified_ms: modified_ms(&metadata),
                });
            }
        }
        Ok(entries)
    }

    /// Delete one object file, returning whether it existed.
    pub fn remove_object(&self, id: &ContentId) -> Result<bool, VfsError> {
        let path = self.path_for(id);
        match fs::remove_file(&path) {
            Ok(()) => {
                if let Some(parent) = path.parent() {
                    let _ = fs::remove_dir(parent);
                }
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(VfsError::Io(error)),
        }
    }

    /// Delete one chunk file, returning whether it existed.
    pub fn remove_chunk(&self, id: &ContentId) -> Result<bool, VfsError> {
        let path = self.chunk_path_for(id);
        match fs::remove_file(&path) {
            Ok(()) => {
                if let Some(parent) = path.parent() {
                    let _ = fs::remove_dir(parent);
                }
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(VfsError::Io(error)),
        }
    }

    /// A private temporary path on the same filesystem as the objects.
    ///
    /// Streamed transfers write here while they hash and verify, then hand the
    /// path to [`Self::put_verified_file`]. Keeping it under the CAS data
    /// directory means the final publish is a rename, not a second copy.
    pub fn staging_path(&self) -> Result<PathBuf, VfsError> {
        let dir = self.data.join("incoming");
        fs::create_dir_all(&dir)?;
        Ok(dir.join(format!(
            "stream-{}-{}",
            std::process::id(),
            STAGING_NONCE.fetch_add(1, Ordering::Relaxed)
        )))
    }

    /// Hash a staged file and publish it under its content id.
    ///
    /// The bytes are read once, in a bounded buffer, so a 119 MB object does
    /// not become a 119 MB allocation. The digest is checked before the rename:
    /// a temporary file is never installed under a name it does not hash to.
    pub fn put_verified_file(&self, path: &Path, id: &ContentId) -> Result<(), VfsError> {
        let mut file = fs::File::open(path)?;
        let mut hasher = blake3::Hasher::new();
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        let actual = ContentId::parse(&format!("blake3:{}", hasher.finalize().to_hex()))?;
        if actual != *id {
            let _ = fs::remove_file(path);
            return Err(VfsError::InvalidContentId(id.to_string()));
        }
        let target = self.path_for(id);
        if target.is_file() {
            if self.verify(id)? {
                let _ = fs::remove_file(path);
                return Ok(());
            }
            // An existing object that no longer hashes to its name must not
            // make a freshly verified staged copy disappear.
            let _ = fs::remove_file(&target);
        }
        let Some(parent) = target.parent() else {
            return Err(VfsError::InvalidPath(target.display().to_string()));
        };
        fs::create_dir_all(parent)?;
        fs::rename(path, &target)?;
        Ok(())
    }

    /// A stable staging path for one content id.
    ///
    /// A cold hydration can be interrupted and retried by the same or another
    /// process. The path is derived from the CID, so the next attempt can resume
    /// the verified prefix instead of allocating a second partial object.
    pub fn staging_path_for(&self, id: &ContentId) -> Result<PathBuf, VfsError> {
        let dir = self.data.join("incoming");
        fs::create_dir_all(&dir)?;
        Ok(dir.join(format!("{}.part", id.hex())))
    }

    /// Verify a local object without materialising it in memory.
    ///
    /// Returns `false` for a missing object or one whose bytes do not hash to
    /// `id`; neither is a successful local hit.
    pub fn verify(&self, id: &ContentId) -> Result<bool, VfsError> {
        let path = self.path_for(id);
        let path = if path.is_file() {
            path
        } else if let Some(path) = self.legacy_path_for(id) {
            path
        } else {
            return Ok(false);
        };
        if let Some(manifest) = read_manifest_at(&path)? {
            let mut hasher = blake3::Hasher::new();
            let mut total = 0u64;
            for part in &manifest.chunks {
                let chunk_id = match ContentId::parse(&part.id) {
                    Ok(id) => id,
                    Err(_) => return Ok(false),
                };
                let chunk_path = self.chunk_path_for(&chunk_id);
                let bytes = match fs::read(&chunk_path) {
                    Ok(bytes) => bytes,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
                    Err(error) => return Err(VfsError::Io(error)),
                };
                if bytes.len() as u64 != part.len || ContentId::from_bytes(&bytes) != chunk_id {
                    return Ok(false);
                }
                hasher.update(&bytes);
                total = total.saturating_add(bytes.len() as u64);
            }
            if total != manifest.size {
                return Ok(false);
            }
            return Ok(ContentId::parse(&format!("blake3:{}", hasher.finalize().to_hex()))? == *id);
        }
        let mut file = fs::File::open(path)?;
        let mut hasher = blake3::Hasher::new();
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        Ok(ContentId::parse(&format!("blake3:{}", hasher.finalize().to_hex()))? == *id)
    }

    /// Identity of the object file, if a local copy exists.
    pub fn object_identity(&self, id: &ContentId) -> Option<ObjectIdentity> {
        use std::os::unix::fs::MetadataExt;
        let path = self.path_for(id);
        let path = if path.is_file() {
            path
        } else {
            self.legacy_path_for(id)?
        };
        let metadata = fs::metadata(path).ok()?;
        let modified_ns = metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|duration| duration.as_nanos() as i128)
            .unwrap_or(0);
        Some(ObjectIdentity {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.len(),
            modified_ns,
        })
    }

    /// Read only the requested byte range from the local immutable object.
    ///
    /// This deliberately does not hash the whole object: callers use
    /// `object_identity` to decide whether a prior verification is still valid.
    pub fn read_range(
        &self,
        id: &ContentId,
        offset: u64,
        length: u32,
    ) -> Result<Vec<u8>, VfsError> {
        let path = self
            .object_path(id)
            .ok_or_else(|| VfsError::NotHydrated(id.to_string()))?;
        if let Some(manifest) = read_manifest_at(&path)? {
            let end = offset.saturating_add(u64::from(length)).min(manifest.size);
            if offset >= end {
                return Ok(Vec::new());
            }
            let mut out = Vec::with_capacity((end - offset) as usize);
            let mut cursor = 0u64;
            for part in &manifest.chunks {
                let part_end = cursor.saturating_add(part.len);
                if part_end <= offset {
                    cursor = part_end;
                    continue;
                }
                if cursor >= end {
                    break;
                }
                let chunk_id = ContentId::parse(&part.id)?;
                let mut file = fs::File::open(self.chunk_path_for(&chunk_id))?;
                let within_start = offset.saturating_sub(cursor);
                let within_end = part.len.min(end - cursor);
                file.seek(SeekFrom::Start(within_start))?;
                let want = (within_end - within_start) as usize;
                let mut bytes = Vec::with_capacity(want);
                file.take(want as u64).read_to_end(&mut bytes)?;
                out.extend_from_slice(&bytes);
                cursor = part_end;
            }
            return Ok(out);
        }
        let mut file = fs::File::open(path)?;
        file.seek(SeekFrom::Start(offset))?;
        let mut bytes = Vec::with_capacity(length as usize);
        file.take(u64::from(length)).read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    /// File bytes, replacing a damaged existing object atomically.
    ///
    /// `put` treats an existing path as proof that the content is filed. That
    /// is the right fast path for ordinary writes, but not for pull-through
    /// hydration: a present object whose bytes no longer hash to its name must
    /// be repaired, or the local verified-cache check can never succeed.
    pub fn put_verified(&self, bytes: &[u8]) -> Result<ContentId, VfsError> {
        let id = ContentId::from_bytes(bytes);
        let path = self.path_for(&id);
        if let Ok(existing) = fs::read(&path)
            && existing == bytes
        {
            return Ok(id);
        }
        let Some(parent) = path.parent() else {
            return Err(VfsError::InvalidPath(path.display().to_string()));
        };
        fs::create_dir_all(parent)?;
        let temporary = temporary_path(&path);
        fs::write(&temporary, bytes)?;
        fs::rename(temporary, &path)?;
        Ok(id)
    }

    /// The bytes a content id names.
    ///
    /// The shared store answers first and a legacy per-root directory second, so
    /// a root that has not been migrated still reads. The two are the same store
    /// of the same bytes, keyed by the same digest: which one answers is not a
    /// fact any caller needs to know.
    pub fn get(&self, id: &ContentId) -> Result<Vec<u8>, VfsError> {
        let Some(path) = self.object_path(id) else {
            return Err(VfsError::NotHydrated(id.to_string()));
        };
        if let Some(manifest) = read_manifest_at(&path)? {
            let mut out = Vec::with_capacity(usize::try_from(manifest.size).unwrap_or(0));
            let mut hasher = blake3::Hasher::new();
            for part in &manifest.chunks {
                let chunk_id = ContentId::parse(&part.id)?;
                let bytes = fs::read(self.chunk_path_for(&chunk_id))?;
                if bytes.len() as u64 != part.len || ContentId::from_bytes(&bytes) != chunk_id {
                    return Err(VfsError::InvalidContentId(chunk_id.to_string()));
                }
                hasher.update(&bytes);
                out.extend_from_slice(&bytes);
            }
            if out.len() as u64 != manifest.size
                || ContentId::parse(&format!("blake3:{}", hasher.finalize().to_hex()))? != *id
            {
                return Err(VfsError::InvalidContentId(id.to_string()));
            }
            return Ok(out);
        }
        match self.read(&path)? {
            Some(bytes) => Ok(bytes),
            None => Err(VfsError::NotHydrated(id.to_string())),
        }
    }

    /// How many bytes a content id names, from metadata alone. Sync
    /// budgeting needs sizes for a whole delta before reading any of it;
    /// answering by reading every object is the OOM this exists to avoid.
    pub fn size(&self, id: &ContentId) -> Option<u64> {
        let path = self.object_path(id)?;
        match read_manifest_at(&path) {
            Ok(Some(manifest)) => Some(manifest.size),
            Ok(None) => std::fs::metadata(&path).ok().map(|meta| meta.len()),
            Err(_) => None,
        }
    }

    /// Whether these bytes are already filed, without reading them back.
    ///
    /// Distinct from [`Self::get`] on purpose: deciding whether a write costs
    /// anything is a question about existence, and answering it by reading every
    /// object turns a bookkeeping check into the transfer it was meant to avoid.
    pub fn has(&self, id: &ContentId) -> bool {
        let Some(path) = self.object_path(id) else {
            return false;
        };
        match read_manifest_at(&path) {
            Ok(Some(manifest)) => manifest.chunks.iter().all(|part| {
                ContentId::parse(&part.id)
                    .map(|chunk| self.chunk_path_for(&chunk).is_file())
                    .unwrap_or(false)
            }),
            Ok(None) => true,
            Err(_) => false,
        }
    }

    /// The bytes at `path`, or `None` when nothing is there.
    fn read(&self, path: &Path) -> Result<Option<Vec<u8>>, VfsError> {
        match fs::read(path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(VfsError::Io(error)),
        }
    }

    /// Record that `root` has a namespace which may name this store's content.
    ///
    /// A root whose namespace lives here and is missing from this list is a root
    /// whose content `gc` would delete. The marker is named by the root's own
    /// path, so two processes opening one root agree on it, and written through a
    /// temporary file so a reader never sees half a path.
    pub fn register_root(&self, root: &Path) -> Result<(), VfsError> {
        let marker = self.root_marker(root);
        if marker.is_file() {
            return Ok(());
        }
        fs::create_dir_all(self.data.join(ROOTS))?;
        let temporary = temporary_path(&marker);
        fs::write(&temporary, root.to_string_lossy().as_bytes())?;
        fs::rename(temporary, &marker)?;
        Ok(())
    }

    /// Every root that has registered itself with this store.
    pub fn registered_roots(&self) -> Result<Vec<PathBuf>, VfsError> {
        let mut roots = Vec::new();
        for entry in fs::read_dir(self.data.join(ROOTS))? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            if let Ok(text) = fs::read_to_string(entry.path())
                && !text.is_empty()
            {
                roots.push(PathBuf::from(text));
            }
        }
        roots.sort();
        Ok(roots)
    }

    #[allow(dead_code)]
    pub fn forget_root(&self, root: &Path) -> Result<(), VfsError> {
        match fs::remove_file(self.root_marker(root)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(VfsError::Io(error)),
        }
    }

    fn root_marker(&self, root: &Path) -> PathBuf {
        let digest = blake3::hash(root.to_string_lossy().as_bytes()).to_hex();
        self.data.join(ROOTS).join(&digest[..16])
    }

    /// Delete every object no id in `reachable` names.
    ///
    /// The caller owns the scope of `reachable`. Content is shared, so collecting
    /// against one root's namespace would delete what every other root points at:
    /// the set has to cover the machine.
    #[allow(dead_code)]
    pub fn gc<'a>(
        &self,
        reachable: impl IntoIterator<Item = &'a ContentId>,
    ) -> Result<usize, VfsError> {
        let reachable: HashSet<&ContentId> = reachable.into_iter().collect();
        let mut removed = 0;
        for shard in fs::read_dir(self.objects())? {
            let shard = shard?;
            if !shard.file_type()?.is_dir() {
                continue;
            }
            for entry in fs::read_dir(shard.path())? {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().to_string();
                let Ok(id) = ContentId::parse(&format!("blake3:{name}")) else {
                    continue;
                };
                if !reachable.contains(&id) {
                    fs::remove_file(entry.path())?;
                    removed += 1;
                }
            }
            // An emptied shard goes with its last object; one that still holds
            // something is left alone.
            let _ = fs::remove_dir(shard.path());
        }
        Ok(removed)
    }

    /// Move a root's per-root objects into the shared store.
    ///
    /// Deliberately a command rather than something opening a store does: an open
    /// that rewrites gigabytes is a change nobody can attribute to anything.
    ///
    /// Interruptible and idempotent: each object is filed in the shared store and
    /// only then removed from the legacy directory, so a run that dies leaves the
    /// rest for the next one, and a run after a finished one has nothing to do.
    /// Nothing is deleted before its bytes are checked against the name they are
    /// filed under — moving a corrupt object would put bytes under a digest they
    /// do not have.
    pub fn migrate_legacy(&self) -> Result<LegacyMigration, VfsError> {
        let Some(legacy) = self.legacy.clone() else {
            return Ok(LegacyMigration::default());
        };
        if !legacy.is_dir() {
            return Ok(LegacyMigration::default());
        }
        let mut report = LegacyMigration::default();
        for shard in fs::read_dir(&legacy)? {
            let shard = shard?;
            if !shard.file_type()?.is_dir() {
                continue;
            }
            for entry in fs::read_dir(shard.path())? {
                let entry = entry?;
                if !entry.file_type()?.is_file() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_string();
                let Ok(id) = ContentId::parse(&format!("blake3:{name}")) else {
                    // Not an object: a temporary file from an interrupted write,
                    // or something another tool left here. It stays visible
                    // rather than being deleted on a guess.
                    report.left_behind += 1;
                    continue;
                };
                let bytes = fs::read(entry.path())?;
                if ContentId::from_bytes(&bytes) != id {
                    return Err(VfsError::InvalidContentId(id.to_string()));
                }
                if self.path_for(&id).exists() {
                    report.already_shared += 1;
                } else {
                    self.put(&bytes)?;
                    report.moved += 1;
                }
                fs::remove_file(entry.path())?;
            }
            let _ = fs::remove_dir(shard.path());
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The environment as a lookup, so the rule can be tested without touching
    /// the one this process shares with every other test.
    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let pairs: Vec<(String, OsString)> = pairs
            .iter()
            .map(|(name, value)| ((*name).to_string(), OsString::from(value)))
            .collect();
        move |name: &str| {
            pairs
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.clone())
        }
    }

    #[test]
    fn a_range_read_is_bounded_and_identity_changes_with_replacement() {
        let temp = tempfile::tempdir().unwrap();
        let store = ContentStore::open(temp.path(), None).unwrap();
        let bytes: Vec<u8> = (0..4096).map(|n| (n % 251) as u8).collect();
        let id = store.put(&bytes).unwrap();
        let before = store.object_identity(&id).unwrap();
        assert_eq!(store.read_range(&id, 100, 32).unwrap(), &bytes[100..132]);
        assert_eq!(store.read_range(&id, 4090, 32).unwrap(), &bytes[4090..]);

        let path = store.path_for(&id);
        std::fs::write(&path, &bytes[..2048]).unwrap();
        let after = store.object_identity(&id).unwrap();
        assert_ne!(before, after);
        assert_eq!(store.read_range(&id, 0, 16).unwrap(), &bytes[..16]);
    }

    #[test]
    fn put_verified_repairs_a_corrupt_existing_object() {
        let temp = tempfile::tempdir().unwrap();
        let store = ContentStore::open(temp.path(), None).unwrap();
        let bytes = b"content that must match its name";
        let id = store.put(bytes).unwrap();
        let path = store.path_for(&id);
        std::fs::write(&path, b"corrupt").unwrap();

        assert_eq!(store.put_verified(bytes).unwrap(), id);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }

    #[test]
    fn the_override_wins_and_the_data_home_is_the_fallback() {
        let dir = data_dir_from(env(&[(CAS_ENV, "/cas"), ("XDG_DATA_HOME", "/xdg")])).unwrap();
        assert_eq!(dir, PathBuf::from("/cas"), "the override is not a hint");

        let dir = data_dir_from(env(&[("XDG_DATA_HOME", "/xdg")])).unwrap();
        assert_eq!(dir, PathBuf::from("/xdg").join(APP_DIR));

        // An empty variable is not a directory, and neither is a missing one:
        // failing loudly beats writing content somewhere nobody chose.
        assert!(matches!(
            data_dir_from(env(&[(CAS_ENV, ""), ("XDG_DATA_HOME", "")])),
            Err(VfsError::NoDataDirectory)
        ));
    }
}
