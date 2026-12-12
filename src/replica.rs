//! Replicas: the other places a piece of content can be.
//!
//! Content is immutable and named by its own digest, which is what makes
//! replication both easy and safe: a copy is a copy, `put` is idempotent, there
//! is no order to agree on, and a source that is down is a source to skip rather
//! than a conflict to resolve. That is the whole difference between replicating
//! content and syncing ops — the log has an order and content does not.
//!
//! Three properties are load-bearing:
//!
//! - **Every byte is checked.** A replica that hands back the wrong block is
//!   worse than one that is down, because the byte is about to become a file.
//!   The digest is verified on read and a mismatch fails; it is never a
//!   substitute.
//! - **Reads race, writes mirror.** [`Replicas::fetch_any`] asks every source at
//!   once and takes the first verified answer, so four slow replicas add up to
//!   one fast one. [`Replicas::put_all`] writes everywhere it can and reports
//!   each outcome.
//! - **A source that fails says which one it was.** A backup that stopped
//!   working without saying so is the failure this module exists to prevent.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread,
};

use serde::{Deserialize, Serialize};

use crate::{ContentId, Hydration, ProviderReplica, Vfs, VfsError};

/// Whether a copy had to be written or was already there.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stored {
    Added,
    AlreadyPresent,
}

/// One bounded read, and whether it reached the end.
#[derive(Clone, Debug)]
pub struct FetchedRange {
    pub bytes: Vec<u8>,
    pub eof: bool,
}

/// One place content can live besides this machine's own store.
///
/// A disk, a RAID array, an R2 bucket and a Kubo node are all the same shape: a
/// name goes in, bytes come out, and the name is the digest of the bytes. `size`
/// is a hint for sources that can refuse an obviously wrong read before starting
/// it; a source that ignores it is still correct.
pub trait Replica: Send + Sync {
    fn name(&self) -> &str;

    /// The bytes, verified against `id` by the implementation.
    fn fetch(&self, id: &ContentId, size: u64) -> Result<Vec<u8>, VfsError>;

    /// A bounded read, for providers that serve ranges rather than whole objects.
    ///
    /// The default asks for the whole object and slices it: correct for a file
    /// that is already open, and wasteful for a bucket that can answer a range in
    /// one request. Sources that can do better override it — a range read is what
    /// keeps a 64 MiB object from costing 64 MiB to answer one 64 KiB question.
    fn fetch_range(
        &self,
        id: &ContentId,
        offset: u64,
        length: u32,
    ) -> Result<FetchedRange, VfsError> {
        let bytes = self.fetch(id, 0)?;
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(bytes.len());
        let end = start.saturating_add(length as usize).min(bytes.len());
        Ok(FetchedRange {
            eof: end >= bytes.len(),
            bytes: bytes[start..end].to_vec(),
        })
    }

    /// File the bytes under their own digest. Must be idempotent.
    fn put(&self, id: &ContentId, bytes: &[u8]) -> Result<Stored, VfsError>;

    /// File content already staged at `source` under its own digest.
    ///
    /// The default keeps the old whole-object contract for adapters that can
    /// only accept a slice. [`DiskReplica`] overrides it with a bounded stream
    /// copy so a large object never has to exist twice in memory.
    fn put_from_path(&self, id: &ContentId, source: &Path) -> Result<Stored, VfsError> {
        let bytes = fs::read(source)?;
        self.put(id, &bytes)
    }

    /// Whether writing here is allowed. A read-only replica is a peer's copy.
    fn writable(&self) -> bool {
        true
    }
}

/// What a source returned, and which one answered.
#[derive(Debug)]
pub struct Fetched {
    pub source: String,
    pub bytes: Vec<u8>,
}

/// What one replica said about one `put`.
#[derive(Debug, Serialize)]
pub struct Replicated {
    pub source: String,
    /// `added`, `already`, `read-only` or `failed`.
    pub outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// A set of replicas, read in parallel and written in full.
#[derive(Default, Clone)]
pub struct Replicas {
    sources: Vec<Arc<dyn Replica>>,
}

impl std::fmt::Debug for Replicas {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Replicas")
            .field(
                "sources",
                &self
                    .sources
                    .iter()
                    .map(|source| source.name().to_string())
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl Replicas {
    #[must_use]
    pub fn new(sources: Vec<Arc<dyn Replica>>) -> Self {
        Self { sources }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }

    pub fn names(&self) -> Vec<&str> {
        self.sources.iter().map(|source| source.name()).collect()
    }

    /// Every configured source, for a caller that must verify each destination
    /// individually instead of racing them.
    pub fn sources(&self) -> impl Iterator<Item = &Arc<dyn Replica>> {
        self.sources.iter()
    }

    /// One source by name, so a single replica can be served or asked about
    /// without going through the whole set.
    #[must_use]
    pub fn source(&self, name: &str) -> Option<Arc<dyn Replica>> {
        self.sources
            .iter()
            .find(|source| source.name() == name)
            .cloned()
    }

    /// Every source is asked at once and the first verified answer wins.
    ///
    /// Racing is the point: the replicas differ by orders of magnitude in latency
    /// (a RAID shelf, a bucket in another region, a node behind a tailnet) and
    /// asking them in turn makes every fetch cost the sum instead of the fastest.
    /// A source that fails is a `detail` on the way to the one that works, not
    /// the end of the attempt — and when nothing has it, every failure is named,
    /// because "not found" without the list is a shrug.
    pub fn fetch_any(&self, id: &ContentId, size: u64) -> Result<Fetched, VfsError> {
        if self.sources.is_empty() {
            return Err(VfsError::Config(
                "no replica is configured; nothing to fetch from".to_owned(),
            ));
        }
        let (sender, receiver) = mpsc::channel();
        for source in &self.sources {
            let sender = sender.clone();
            let source = Arc::clone(source);
            let id = id.clone();
            // Detached on purpose: the first answer ends the wait, and a source
            // that is still thinking should not hold up the caller.
            thread::spawn(move || {
                let outcome = source.fetch(&id, size);
                let _ = sender.send((source.name().to_owned(), outcome));
            });
        }
        drop(sender);

        let mut failures = Vec::new();
        for (name, outcome) in receiver {
            match outcome {
                Ok(bytes) => {
                    return Ok(Fetched {
                        source: name,
                        bytes,
                    });
                }
                Err(error) => failures.push(format!("{name}: {error}")),
            }
        }
        Err(VfsError::NotFound(format!(
            "{} from any replica ({})",
            id,
            failures.join("; ")
        )))
    }

    /// Write an existing local object from its path, so a provider that
    /// supports streaming/multipart upload never receives a whole-object Vec.
    pub fn put_all_from_path(&self, id: &ContentId, source: &Path) -> Vec<Replicated> {
        let mut outcomes = Vec::with_capacity(self.sources.len());
        for source_replica in &self.sources {
            let mut entry = Replicated {
                source: source_replica.name().to_owned(),
                outcome: "failed",
                detail: None,
            };
            if !source_replica.writable() {
                entry.outcome = "read-only";
            } else {
                match source_replica.put_from_path(id, source) {
                    Ok(Stored::Added) => entry.outcome = "added",
                    Ok(Stored::AlreadyPresent) => entry.outcome = "already",
                    Err(error) => entry.detail = Some(format!("{error}")),
                }
            }
            outcomes.push(entry);
        }
        outcomes
    }

    /// Write to every writable replica and report each one.
    pub fn put_all(&self, id: &ContentId, bytes: &[u8]) -> Vec<Replicated> {
        let mut outcomes = Vec::with_capacity(self.sources.len());
        for source in &self.sources {
            let mut entry = Replicated {
                source: source.name().to_owned(),
                outcome: "failed",
                detail: None,
            };
            if !source.writable() {
                entry.outcome = "read-only";
            } else {
                match source.put(id, bytes) {
                    Ok(Stored::Added) => entry.outcome = "added",
                    Ok(Stored::AlreadyPresent) => entry.outcome = "already",
                    Err(error) => entry.detail = Some(format!("{error}")),
                }
            }
            outcomes.push(entry);
        }
        outcomes
    }
}

/// A directory of objects, laid out the way the local store lays them out.
///
/// The layout is the same on purpose: a replica is a mirror, and a mirror that
/// sorts its files differently is a second format to debug at the worst moment.
/// An external disk, a RAID shelf, a network export and another machine's store
/// directory all take the same path.
pub struct DiskReplica {
    name: String,
    root: PathBuf,
    writable: bool,
}

impl DiskReplica {
    #[must_use]
    pub fn new(name: impl Into<String>, root: impl Into<PathBuf>) -> Self {
        Self {
            name: name.into(),
            root: root.into(),
            writable: true,
        }
    }

    /// A copy that is read from but never written to: a peer's store, or a
    /// snapshot of one taken before this machine existed.
    #[must_use]
    pub fn read_only(mut self) -> Self {
        self.writable = false;
        self
    }

    #[must_use]
    pub fn path_for(&self, id: &ContentId) -> PathBuf {
        let hex = id.hex();
        self.root.join(&hex[..2]).join(hex)
    }
}

impl Replica for DiskReplica {
    fn name(&self) -> &str {
        &self.name
    }

    fn fetch(&self, id: &ContentId, _size: u64) -> Result<Vec<u8>, VfsError> {
        let path = self.path_for(id);
        match fs::read(&path) {
            Ok(bytes) => {
                // The digest is the check, on every source. A mirror is the
                // likeliest place for a half-written file to be sitting.
                if ContentId::from_bytes(&bytes) != *id {
                    return Err(VfsError::InvalidContentId(format!(
                        "{} holds bytes that hash to something else",
                        path.display()
                    )));
                }
                Ok(bytes)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Err(VfsError::NotHydrated(id.to_string()))
            }
            Err(error) => Err(VfsError::Io(error)),
        }
    }

    /// A seek and a read, so answering one range costs one range.
    fn fetch_range(
        &self,
        id: &ContentId,
        offset: u64,
        length: u32,
    ) -> Result<FetchedRange, VfsError> {
        let path = self.path_for(id);
        let mut file = match fs::File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(VfsError::NotHydrated(id.to_string()));
            }
            Err(error) => return Err(VfsError::Io(error)),
        };
        let total = file.metadata()?.len();
        if offset > total {
            return Err(VfsError::InvalidPath(format!(
                "{} starts beyond the end of {}",
                offset,
                path.display()
            )));
        }
        let wanted = u64::from(length).min(total - offset);
        let mut bytes = vec![0u8; usize::try_from(wanted).unwrap_or(0)];
        if wanted > 0 {
            use std::io::{Read, Seek, SeekFrom};
            file.seek(SeekFrom::Start(offset))?;
            file.read_exact(&mut bytes)?;
        }
        Ok(FetchedRange {
            eof: offset + wanted >= total,
            bytes,
        })
    }

    fn put(&self, id: &ContentId, bytes: &[u8]) -> Result<Stored, VfsError> {
        if !self.writable {
            return Err(VfsError::ReadOnly);
        }
        let path = self.path_for(id);
        if path.is_file() {
            return Ok(Stored::AlreadyPresent);
        }
        let Some(parent) = path.parent() else {
            return Err(VfsError::InvalidPath(path.display().to_string()));
        };
        fs::create_dir_all(parent)?;
        // Written beside the destination and renamed over it, so a reader never
        // sees a partial object under a name that promises a digest.
        let temporary = parent.join(format!(
            ".{}.{}.{}",
            id.hex(),
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::write(&temporary, bytes)?;
        fs::rename(&temporary, &path)?;
        Ok(Stored::Added)
    }

    /// Stream a staged object into the replica's own temporary file, hashing as
    /// it goes, then atomically rename the verified bytes into place. The copy
    /// buffer is bounded; the source object is never read into one allocation.
    fn put_from_path(&self, id: &ContentId, source: &Path) -> Result<Stored, VfsError> {
        if !self.writable {
            return Err(VfsError::ReadOnly);
        }
        let path = self.path_for(id);
        if path.is_file() {
            return Ok(Stored::AlreadyPresent);
        }
        let Some(parent) = path.parent() else {
            return Err(VfsError::InvalidPath(path.display().to_string()));
        };
        fs::create_dir_all(parent)?;
        let temporary = parent.join(format!(
            ".{}.{}.{}",
            id.hex(),
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let result = (|| -> Result<Stored, VfsError> {
            let mut input = fs::File::open(source)?;
            let mut output = fs::File::create(&temporary)?;
            let mut hasher = blake3::Hasher::new();
            let mut buffer = [0u8; 64 * 1024];
            loop {
                use std::io::Read as _;
                let read = input.read(&mut buffer)?;
                if read == 0 {
                    break;
                }
                hasher.update(&buffer[..read]);
                use std::io::Write as _;
                output.write_all(&buffer[..read])?;
            }
            output.sync_all()?;
            let actual = format!("blake3:{}", hasher.finalize().to_hex());
            if actual != id.0 {
                return Err(VfsError::InvalidContentId(format!(
                    "{} holds bytes that hash to {actual}",
                    source.display()
                )));
            }
            fs::rename(&temporary, &path)?;
            Ok(Stored::Added)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }

    fn writable(&self) -> bool {
        self.writable
    }
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// A disk replica whose root is a mounted volume, not just a directory.
///
/// The mount identity (device + inode of the root) is captured at admission.
/// Every operation checks it before touching the tree. A lost mount therefore
/// fails closed instead of silently writing under an empty mountpoint on the
/// underlying local filesystem. This is a guard, not a journal: callers still
/// need a verified independent readback receipt before calling a copy durable.
#[cfg(unix)]
pub struct MountedDiskReplica {
    name: String,
    root: PathBuf,
    device: u64,
    inode: u64,
    writable: bool,
}

#[cfg(unix)]
impl MountedDiskReplica {
    pub fn new(name: impl Into<String>, root: impl Into<PathBuf>) -> Result<Self, VfsError> {
        let root = root.into();
        let meta = fs::metadata(&root)?;
        if !meta.is_dir() {
            return Err(VfsError::Config(format!(
                "mounted replica {} is not a directory",
                root.display()
            )));
        }
        use std::os::unix::fs::MetadataExt;
        Ok(Self {
            name: name.into(),
            root,
            device: meta.dev(),
            inode: meta.ino(),
            writable: true,
        })
    }

    #[must_use]
    pub fn read_only(mut self) -> Self {
        self.writable = false;
        self
    }

    fn check(&self) -> Result<(), VfsError> {
        let meta = fs::metadata(&self.root).map_err(|error| {
            VfsError::Config(format!(
                "mounted replica {} is unavailable: {error}",
                self.root.display()
            ))
        })?;
        use std::os::unix::fs::MetadataExt;
        if meta.dev() != self.device || meta.ino() != self.inode {
            return Err(VfsError::Config(format!(
                "mounted replica {} changed backing identity (expected dev/inode {}/{}, found {}/{})",
                self.root.display(),
                self.device,
                self.inode,
                meta.dev(),
                meta.ino()
            )));
        }
        Ok(())
    }

    #[must_use]
    pub fn path_for(&self, id: &ContentId) -> PathBuf {
        let hex = id.hex();
        self.root.join(&hex[..2]).join(hex)
    }

    /// Observed identity, for capability advertisement and receipts.
    #[must_use]
    pub fn backing_identity(&self) -> String {
        format!("{}:{}", self.device, self.inode)
    }

    /// Filesystem headroom at the mounted root, excluding reserved blocks.
    pub fn available_bytes(&self) -> Result<u64, VfsError> {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let c = CString::new(self.root.as_os_str().as_bytes())
            .map_err(|_| VfsError::Config("mount path contains NUL".into()))?;
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c.as_ptr(), &mut stat) } != 0 {
            return Err(VfsError::Io(std::io::Error::last_os_error()));
        }
        Ok((stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64))
    }

    /// Refuse a write before it starts when the volume has no headroom.
    pub fn require_headroom(&self, bytes: u64) -> Result<(), VfsError> {
        let available = self.available_bytes()?;
        if available < bytes {
            return Err(VfsError::StorageBackpressure {
                used: 0,
                requested: bytes,
                limit: available,
                low: 0,
                reserved: 0,
                detail: format!(
                    "mounted replica {} has {} bytes free",
                    self.root.display(),
                    available
                ),
            });
        }
        Ok(())
    }
}

#[cfg(unix)]
impl Replica for MountedDiskReplica {
    fn name(&self) -> &str {
        &self.name
    }

    fn fetch(&self, id: &ContentId, _size: u64) -> Result<Vec<u8>, VfsError> {
        self.check()?;
        let path = self.path_for(id);
        let bytes = fs::read(&path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                VfsError::NotHydrated(id.to_string())
            } else {
                VfsError::Io(error)
            }
        })?;
        self.check()?;
        if ContentId::from_bytes(&bytes) != *id {
            return Err(VfsError::InvalidContentId(format!(
                "{} holds bytes that hash to something else",
                path.display()
            )));
        }
        Ok(bytes)
    }

    fn put(&self, id: &ContentId, bytes: &[u8]) -> Result<Stored, VfsError> {
        if !self.writable {
            return Err(VfsError::ReadOnly);
        }
        self.check()?;
        self.require_headroom(bytes.len() as u64)?;
        let path = self.path_for(id);
        if path.is_file() {
            return Ok(Stored::AlreadyPresent);
        }
        let parent = path
            .parent()
            .ok_or_else(|| VfsError::InvalidPath(path.display().to_string()))?;
        fs::create_dir_all(parent)?;
        let temporary = parent.join(format!(
            ".{}.{}.{}",
            id.hex(),
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::write(&temporary, bytes)?;
        fs::rename(&temporary, &path)?;
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
        self.check()?;
        Ok(Stored::Added)
    }

    fn put_from_path(&self, id: &ContentId, source: &Path) -> Result<Stored, VfsError> {
        if !self.writable {
            return Err(VfsError::ReadOnly);
        }
        self.check()?;
        self.require_headroom(fs::metadata(source)?.len())?;
        let path = self.path_for(id);
        if path.is_file() {
            return Ok(Stored::AlreadyPresent);
        }
        let parent = path
            .parent()
            .ok_or_else(|| VfsError::InvalidPath(path.display().to_string()))?;
        fs::create_dir_all(parent)?;
        let temporary = parent.join(format!(
            ".{}.{}.{}",
            id.hex(),
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let result = (|| -> Result<Stored, VfsError> {
            let mut input = fs::File::open(source)?;
            let mut output = fs::File::create(&temporary)?;
            let mut hasher = blake3::Hasher::new();
            let mut buffer = [0u8; 64 * 1024];
            loop {
                use std::io::Read as _;
                let read = input.read(&mut buffer)?;
                if read == 0 {
                    break;
                }
                hasher.update(&buffer[..read]);
                use std::io::Write as _;
                output.write_all(&buffer[..read])?;
            }
            output.sync_all()?;
            let actual = format!("blake3:{}", hasher.finalize().to_hex());
            if actual != id.0 {
                return Err(VfsError::InvalidContentId(format!(
                    "{} holds bytes that hash to {actual}",
                    source.display()
                )));
            }
            fs::rename(&temporary, &path)?;
            if let Ok(dir) = fs::File::open(parent) {
                let _ = dir.sync_all();
            }
            Ok(Stored::Added)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        self.check()?;
        result
    }

    fn writable(&self) -> bool {
        self.writable
    }
}

/// One configured replica, as it is written down.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReplicaSpec {
    pub name: String,
    /// `disk`, `nas`, and `provider` today. `kubo` and `r2` are adapters that
    /// start a provider, and a kind this build has no adapter for is refused
    /// rather than ignored.
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    /// Where a `provider` replica listens, `host:port`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub read_only: bool,
    /// Stable node identity for a durable destination. Legacy configs without
    /// it are refused rather than guessed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backing_identity: Option<String>,
}

/// The replicas a root knows about. Device-local: a RAID path is not a fact that
/// travels with a namespace, and a bucket is reached with this machine's
/// credentials.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ReplicaConfig {
    #[serde(default)]
    pub replicas: Vec<ReplicaSpec>,
}

/// Where a root keeps its replica list.
#[must_use]
pub fn config_path(root: &Path) -> PathBuf {
    root.join(".fungos").join("replicas.json")
}

impl ReplicaConfig {
    pub fn load(root: &Path) -> Result<Self, VfsError> {
        let path = config_path(root);
        match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|error| VfsError::Config(format!("{}: {error}", path.display()))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(VfsError::Io(error)),
        }
    }

    pub fn save(&self, root: &Path) -> Result<(), VfsError> {
        let path = config_path(root);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|error| VfsError::Config(format!("{}: {error}", path.display())))?;
        fs::write(&path, bytes)?;
        Ok(())
    }

    /// Add or replace a replica by name, so `add` is idempotent.
    pub fn upsert(&mut self, spec: ReplicaSpec) {
        match self
            .replicas
            .iter_mut()
            .find(|existing| existing.name == spec.name)
        {
            Some(existing) => *existing = spec,
            None => self.replicas.push(spec),
        }
    }

    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.replicas.len();
        self.replicas.retain(|spec| spec.name != name);
        self.replicas.len() != before
    }

    #[must_use]
    pub fn spec(&self, name: &str) -> Option<&ReplicaSpec> {
        self.replicas.iter().find(|spec| spec.name == name)
    }

    fn durable_identity(spec: &ReplicaSpec) -> Result<(), VfsError> {
        if spec.node_id.as_deref().unwrap_or("").trim().is_empty()
            || spec.site.as_deref().unwrap_or("").trim().is_empty()
            || spec
                .failure_domain
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty()
        {
            return Err(VfsError::Config(format!(
                "replica {:?} has legacy/unknown durable identity; re-add it with --node-id, --site, and --failure-domain",
                spec.name
            )));
        }
        if spec.kind == "nas"
            && spec
                .backing_identity
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty()
        {
            return Err(VfsError::Config(format!(
                "mounted NAS replica {:?} needs --backing-identity",
                spec.name
            )));
        }
        Ok(())
    }

    /// Build the set, refusing a kind this build cannot reach.
    pub fn build(&self) -> Result<Replicas, VfsError> {
        let mut sources: Vec<Arc<dyn Replica>> = Vec::with_capacity(self.replicas.len());
        for spec in &self.replicas {
            let replica: Arc<dyn Replica> = match spec.kind.as_str() {
                "disk" => {
                    Self::durable_identity(spec)?;
                    let path = spec.path.clone().ok_or_else(|| {
                        VfsError::Config(format!(
                            "replica {:?} is a disk and needs a path",
                            spec.name
                        ))
                    })?;
                    let disk = DiskReplica::new(spec.name.clone(), path);
                    if spec.read_only {
                        Arc::new(disk.read_only())
                    } else {
                        Arc::new(disk)
                    }
                }
                "nas" | "mounted" => {
                    Self::durable_identity(spec)?;
                    let path = spec.path.clone().ok_or_else(|| {
                        VfsError::Config(format!(
                            "replica {:?} is a mounted NAS and needs a path",
                            spec.name
                        ))
                    })?;
                    let mounted = MountedDiskReplica::new(spec.name.clone(), path)?;
                    if let Some(expected) = spec.backing_identity.as_deref() {
                        if expected != mounted.backing_identity() {
                            return Err(VfsError::Config(format!(
                                "replica {:?} backing identity mismatch: expected {}, observed {}",
                                spec.name,
                                expected,
                                mounted.backing_identity()
                            )));
                        }
                    }
                    if spec.read_only {
                        Arc::new(mounted.read_only())
                    } else {
                        Arc::new(mounted)
                    }
                }
                "provider" => {
                    let endpoint = spec.endpoint.clone().ok_or_else(|| {
                        VfsError::Config(format!(
                            "replica {:?} is a provider and needs an endpoint",
                            spec.name
                        ))
                    })?;
                    // Introduced before it is trusted: a provider that is not
                    // answering is a configuration error now, not a backup that
                    // has been failing quietly.
                    Arc::new(ProviderReplica::connect(&endpoint)?)
                }
                other => {
                    return Err(VfsError::Config(format!(
                        "replica {:?} is kind {other:?}, which this build has no adapter for \
                         (disk and provider are built in)",
                        spec.name
                    )));
                }
            };
            sources.push(replica);
        }
        Ok(Replicas::new(sources))
    }
}

/// What a hydration did.
#[derive(Debug, Serialize)]
pub struct Hydrated {
    pub path: String,
    pub content_id: String,
    pub source: String,
    pub size: usize,
}

impl Vfs {
    /// Fill one placeholder from whichever replica answers first.
    pub fn hydrate_from_replicas(
        &mut self,
        path: &str,
        replicas: &Replicas,
    ) -> Result<Hydrated, VfsError> {
        let entry = self
            .file(path)?
            .ok_or_else(|| VfsError::NotFound(path.to_owned()))?;
        if entry.hydration == Hydration::Present {
            return Err(VfsError::Config(format!(
                "{path} is already present; nothing to hydrate"
            )));
        }
        let fetched = replicas.fetch_any(&entry.content_id, entry.size)?;
        self.hydrate(&entry.path, &fetched.bytes)?;
        Ok(Hydrated {
            path: entry.path,
            content_id: entry.content_id.to_string(),
            source: fetched.source,
            size: fetched.bytes.len(),
        })
    }

    /// Every placeholder under `prefix`, so a caller can hydrate a tree from the
    /// replicas without knowing which files are missing.
    pub fn placeholders(&self, prefix: &str) -> Result<Vec<(String, ContentId, u64)>, VfsError> {
        Ok(self
            .list(prefix)?
            .into_iter()
            .filter(|entry| entry.hydration == Hydration::Placeholder)
            .map(|entry| (entry.path, entry.content_id, entry.size))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::NodeRole;

    fn spec(name: &str, root: &Path, read_only: bool) -> ReplicaSpec {
        ReplicaSpec {
            name: name.to_owned(),
            kind: "disk".to_owned(),
            path: Some(root.to_path_buf()),
            endpoint: None,
            read_only,
            node_id: Some("test-node".into()),
            site: Some("test-site".into()),
            failure_domain: Some("test-domain".into()),
            backing_identity: None,
        }
    }

    /// A source that is down. Real ones fail this way, and the point is that a
    /// dead replica is a skip rather than the end of the attempt.
    struct Down(&'static str);

    impl Replica for Down {
        fn name(&self) -> &str {
            self.0
        }
        fn fetch(&self, id: &ContentId, _size: u64) -> Result<Vec<u8>, VfsError> {
            Err(VfsError::Transport(format!("{} cannot reach {id}", self.0)))
        }
        fn put(&self, _id: &ContentId, _bytes: &[u8]) -> Result<Stored, VfsError> {
            Err(VfsError::Transport(format!("{} is down", self.0)))
        }
    }

    /// A source that answers, but not soon enough to matter.
    struct Slow(Arc<DiskReplica>);

    impl Replica for Slow {
        fn name(&self) -> &str {
            "slow"
        }
        fn fetch(&self, id: &ContentId, size: u64) -> Result<Vec<u8>, VfsError> {
            thread::sleep(Duration::from_secs(2));
            self.0.fetch(id, size)
        }
        fn put(&self, id: &ContentId, bytes: &[u8]) -> Result<Stored, VfsError> {
            self.0.put(id, bytes)
        }
    }

    #[test]
    fn a_disk_replica_files_bytes_under_their_digest() {
        let temp = tempfile::tempdir().unwrap();
        let mirror = DiskReplica::new("raid", temp.path().join("mirror"));
        let bytes = b"a file worth keeping";
        let id = ContentId::from_bytes(bytes);

        assert_eq!(mirror.put(&id, bytes).unwrap(), Stored::Added);
        // The same layout as the local store: a mirror that sorts its objects
        // differently is a second format to debug at the worst moment.
        let expected = temp
            .path()
            .join("mirror")
            .join(&id.hex()[..2])
            .join(id.hex());
        assert_eq!(mirror.path_for(&id), expected);
        assert!(expected.is_file());

        // Idempotent, because a retried backup must not be a second copy.
        assert_eq!(mirror.put(&id, bytes).unwrap(), Stored::AlreadyPresent);
        assert_eq!(mirror.fetch(&id, bytes.len() as u64).unwrap(), bytes);
    }

    #[test]
    fn a_replica_holding_the_wrong_bytes_is_a_failure_not_a_substitute() {
        let temp = tempfile::tempdir().unwrap();
        let mirror = DiskReplica::new("raid", temp.path());
        let id = ContentId::from_bytes(b"what was asked for");
        let path = mirror.path_for(&id);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"something else entirely").unwrap();

        let error = mirror.fetch(&id, 0).unwrap_err();
        let message = format!("{error}");
        assert!(message.contains("hash to something else"), "{message}");
        assert!(message.contains(&id.hex()[..8]), "{message}");
    }

    #[test]
    fn writing_mirrors_and_reading_survives_one_copy_going_missing() {
        let temp = tempfile::tempdir().unwrap();
        let first = Arc::new(DiskReplica::new("raid", temp.path().join("raid")));
        let second = Arc::new(DiskReplica::new("nfs", temp.path().join("nfs")));
        let replicas = Replicas::new(vec![first.clone(), second.clone()]);
        let bytes = b"mirrored content";
        let id = ContentId::from_bytes(bytes);

        let outcomes = replicas.put_all(&id, bytes);
        assert_eq!(
            outcomes
                .iter()
                .map(|entry| entry.outcome)
                .collect::<Vec<_>>(),
            vec!["added", "added"]
        );
        assert_eq!(
            replicas
                .put_all(&id, bytes)
                .iter()
                .map(|entry| entry.outcome)
                .collect::<Vec<_>>(),
            vec!["already", "already"]
        );

        // One shelf loses it; the read still lands, and says where from.
        fs::remove_file(first.path_for(&id)).unwrap();
        let fetched = replicas.fetch_any(&id, bytes.len() as u64).unwrap();
        assert_eq!(fetched.source, "nfs");
        assert_eq!(fetched.bytes, bytes);
    }

    #[test]
    fn every_source_that_failed_is_named() {
        let temp = tempfile::tempdir().unwrap();
        let replicas = Replicas::new(vec![
            Arc::new(Down("bucket")) as Arc<dyn Replica>,
            Arc::new(DiskReplica::new("raid", temp.path().join("empty"))),
        ]);
        let id = ContentId::from_bytes(b"nobody has this");

        let error = replicas.fetch_any(&id, 0).unwrap_err();
        let message = format!("{error}");
        assert!(message.contains("bucket"), "{message}");
        assert!(message.contains("raid"), "{message}");
        assert!(message.contains("cannot reach"), "{message}");
    }

    #[test]
    fn the_answer_arrives_at_the_speed_of_the_fastest_source() {
        let temp = tempfile::tempdir().unwrap();
        let shelf = Arc::new(DiskReplica::new("shelf", temp.path().join("shelf")));
        let bytes = b"present on both, quick on one";
        let id = ContentId::from_bytes(bytes);
        shelf.put(&id, bytes).unwrap();
        // Two sources that both have it: one answers now, one after a two-second
        // pause. Racing is worth nothing unless the fast answer is the one used.
        let replicas = Replicas::new(vec![Arc::new(Slow(shelf.clone())), shelf]);

        let started = Instant::now();
        let fetched = replicas.fetch_any(&id, bytes.len() as u64).unwrap();
        assert!(
            started.elapsed() < Duration::from_millis(900),
            "waited {:?} for an answer that was already available",
            started.elapsed()
        );
        assert_eq!(fetched.source, "shelf");
        assert_eq!(fetched.bytes, bytes);
    }

    #[test]
    fn legacy_disk_identity_is_refused_instead_of_guessed() {
        let dir = tempfile::tempdir().unwrap();
        let config = ReplicaConfig {
            replicas: vec![ReplicaSpec {
                name: "legacy-shelf".into(),
                kind: "disk".into(),
                path: Some(dir.path().to_path_buf()),
                endpoint: None,
                read_only: false,
                node_id: None,
                site: None,
                failure_domain: None,
                backing_identity: None,
            }],
        };
        let error = config
            .build()
            .expect_err("legacy identity must fail closed");
        assert!(
            format!("{error}").contains("legacy/unknown durable identity"),
            "{error}"
        );
    }

    #[test]
    fn a_kind_without_an_adapter_is_refused_by_name() {
        let config = ReplicaConfig {
            replicas: vec![ReplicaSpec {
                name: "cold".to_owned(),
                kind: "r2".to_owned(),
                path: None,
                endpoint: None,
                read_only: false,
                node_id: None,
                site: None,
                failure_domain: None,
                backing_identity: None,
            }],
        };
        let error = config.build().expect_err("an unknown kind is refused");
        let message = format!("{error}");
        assert!(message.contains("cold"), "{message}");
        assert!(message.contains("r2"), "{message}");
    }

    #[test]
    fn the_replica_list_round_trips_and_add_replaces_by_name() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        assert!(ReplicaConfig::load(root).unwrap().replicas.is_empty());

        let mut config = ReplicaConfig::default();
        config.upsert(spec("raid", Path::new("/Volumes/RAID/fungos"), false));
        config.save(root).unwrap();
        let loaded = ReplicaConfig::load(root).unwrap();
        assert_eq!(loaded.replicas.len(), 1);
        assert_eq!(loaded.build().unwrap().names(), vec!["raid"]);

        // `add` is idempotent: the same name is the same replica, corrected.
        config.upsert(spec("raid", Path::new("/Volumes/RAID/other"), true));
        assert_eq!(config.replicas.len(), 1);
        assert_eq!(
            config.replicas[0].path.as_deref(),
            Some(Path::new("/Volumes/RAID/other"))
        );
        assert!(config.replicas[0].read_only);
        assert!(config.remove("raid"));
        assert!(!config.remove("raid"));
    }

    #[test]
    fn a_placeholder_is_filled_from_whichever_replica_has_it() {
        let temp = tempfile::tempdir().unwrap();
        let cas = temp.path().join("cas");
        let bytes = b"a file this node only knows the name of";
        let id = ContentId::from_bytes(bytes);
        let mut node =
            Vfs::open_with(temp.path().join("node"), NodeRole::Cache, Some(&cas)).unwrap();
        node.register_placeholder(
            "docs/handoff.md",
            id.clone(),
            bytes.len() as u64,
            "text/markdown",
        )
        .unwrap();
        assert_eq!(node.placeholders("docs").unwrap().len(), 1);

        let mirror = Arc::new(DiskReplica::new("shelf", temp.path().join("shelf")));
        mirror.put(&id, bytes).unwrap();
        let replicas = Replicas::new(vec![Arc::new(Down("bucket")) as Arc<dyn Replica>, mirror]);

        let hydrated = node
            .hydrate_from_replicas("docs/handoff.md", &replicas)
            .unwrap();
        assert_eq!(hydrated.source, "shelf");
        assert_eq!(hydrated.size, bytes.len());
        assert_eq!(node.get("docs/handoff.md").unwrap(), bytes);
        assert!(node.placeholders("docs").unwrap().is_empty());

        // Hydrating what is already present is a mistake worth naming rather than
        // a silent no-op that hides a caller working from a stale list.
        let again = node.hydrate_from_replicas("docs/handoff.md", &replicas);
        assert!(format!("{}", again.unwrap_err()).contains("already present"));
    }

    #[test]
    fn a_read_only_replica_is_never_written_to() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("peer");
        let config = ReplicaConfig {
            replicas: vec![spec("peer", &root, true)],
        };
        let replicas = config.build().unwrap();
        let bytes = b"their copy, not ours to change";
        let id = ContentId::from_bytes(bytes);

        let outcomes = replicas.put_all(&id, bytes);
        assert_eq!(outcomes[0].outcome, "read-only");
        assert!(!root.exists(), "nothing was written there");
    }
}

#[cfg(all(test, unix))]
mod mounted_tests {
    use super::*;
    use std::fs;

    #[test]
    fn mounted_replica_fails_closed_when_backing_identity_changes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("nas");
        fs::create_dir(&root).unwrap();
        let replica = MountedDiskReplica::new("nas", &root).unwrap();
        let bytes = b"durable bytes".to_vec();
        let id = ContentId::from_bytes(&bytes);
        assert_eq!(replica.put(&id, &bytes).unwrap(), Stored::Added);
        assert_eq!(replica.fetch(&id, bytes.len() as u64).unwrap(), bytes);
        let parked = dir.path().join("parked");
        fs::rename(&root, &parked).unwrap();
        fs::create_dir(&root).unwrap();
        assert!(replica.fetch(&id, bytes.len() as u64).is_err());
        let new = b"must not land under the lost mount".to_vec();
        let new_id = ContentId::from_bytes(&new);
        assert!(replica.put(&new_id, &new).is_err());
        assert!(!root.join(&new_id.hex()[..2]).join(new_id.hex()).exists());
    }
}
