//! Native filesystem adapter for a fungOS VFS workspace.
//!
//! macOS uses macFUSE; Linux uses FUSE3. The adapter is deliberately a thin
//! namespace projection: content identity, history, leases and eviction remain
//! owned by `fungos-vfs`. Reads hydrate placeholders through Unibus when a
//! client config is supplied; writes become new immutable content versions.

use std::{
    collections::HashMap,
    ffi::{CString, OsStr},
    fs::{self, File, OpenOptions},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, bail};
use clap::{Parser, ValueEnum};
#[cfg(feature = "mycelium")]
use fungos_vfs::MyceliumGrantAuthorizer;
use fungos_vfs::{
    AccessContext, ContentId, DenyAllAuthorizer, Expect, FileEntry, Hydrator, LocalOwnerAuthorizer,
    NodeRole, ObjectIdentity, Operation, Vfs, VfsAuthorizer, VfsError, normalize_path,
};
use fungos_vfs_unibus::UnibusHydrator;
use fuser::{
    AccessFlags, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation,
    INodeNo, MountOption, OpenFlags, RenameFlags, ReplyAttr, ReplyCreate, ReplyData,
    ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, Request,
    SessionACL, TimeOrNow, WriteFlags, mount,
};
use unibus::client::{Client, ClientConfig};

/// The root is the only inode number fixed by convention; every other inode is
/// derived from its namespace path.
const ROOT: u64 = 1;
const FIRST_DERIVED_INO: u64 = 2;

/// 64-bit FNV-1a with a salt, finished with a finalizer.
///
/// `DefaultHasher` is documented as unspecified across Rust releases, so it
/// cannot back an inode number: a toolchain upgrade would renumber the
/// filesystem. This is a fixed, self-contained hash instead.
fn hash_path(path: &str, salt: u64) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325 ^ salt;
    for byte in path.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash ^= hash >> 33;
    hash = hash.wrapping_mul(0xff51_afd7_ed55_8ccd);
    hash ^= hash >> 29;
    hash
}

/// Inode numbers are a hash of the namespace path, not a runtime counter.
///
/// A counter renumbers every inode on each restart. NFS clients — and the kernel
/// NFS server sitting in front of this mount — cache file handles built from
/// inode numbers, so after a remount every cached handle resolved to a different
/// file or to nothing: the client got `ESTALE` until it remounted. Hashing the
/// path keeps the inode for a given name stable across restarts, which is what
/// lets a handle that outlives a restart still name an inode at all.
///
/// The inode is only half of a handle. Stable inode numbers are also what make a
/// stale handle dangerous: after a reopen the same number can name different
/// content, so a handle is only accepted under the generation it was issued in
/// (see [`generation_attr`]).
fn inode_for_path(path: &str) -> u64 {
    const SPAN: u64 = u64::MAX - FIRST_DERIVED_INO;
    FIRST_DERIVED_INO + hash_path(path, 0) % SPAN
}

/// The generation reported to the kernel for every inode this mount serves.
///
/// Inodes are a hash of the path, which is what makes them stable across a
/// restart — and also what makes them unsafe on their own: after a reopen the
/// same inode number can name different content. The kernel copies this value
/// into `inode->i_generation` and the NFS server mixes it into file handles, so
/// a handle minted before the restart is refused with `ESTALE` before it can
/// resolve to the wrong file. It moves per mount, never per write: a write must
/// not invalidate the handles of clients that are already open.
fn generation_attr(generation: u64) -> Generation {
    Generation(generation)
}

#[derive(Clone, Copy, ValueEnum)]
enum RoleArg {
    Full,
    Cache,
}

impl From<RoleArg> for NodeRole {
    fn from(value: RoleArg) -> Self {
        match value {
            RoleArg::Full => NodeRole::Full,
            RoleArg::Cache => NodeRole::Cache,
        }
    }
}

#[derive(Parser)]
#[command(version, about = "Mount a fungOS VFS as a native filesystem")]
struct Cli {
    #[arg(long)]
    root: PathBuf,
    #[arg(long)]
    mount: PathBuf,
    #[arg(long, value_enum, default_value_t = RoleArg::Full)]
    role: RoleArg,
    /// Explicit shared content store. Naming it keeps a mount independent of
    /// HOME/XDG_DATA_HOME and makes the pull-through CAS the one that is used.
    #[arg(long)]
    cas: Option<PathBuf>,
    /// Logical namespace bound to this mount for authorization. Defaults to
    /// the VFS namespace (FUNGOS_VFS_NAMESPACE or the root name).
    #[arg(long)]
    namespace: Option<String>,
    /// Remote authorization principal. Supplying this selects a remote context;
    /// without a host authorizer the mount fails closed.
    #[arg(long)]
    principal: Option<String>,
    /// Remote authorization tenant, required with --principal.
    #[arg(long)]
    tenant: Option<String>,
    /// Authenticated workload acting for --principal. Required with a signed
    /// Mycelium grant.
    #[arg(long)]
    workload: Option<String>,
    /// Signed Mycelium grant document (grant + revocation tombstones).
    #[arg(long)]
    mycelium_grant: Option<PathBuf>,
    /// Trusted Mycelium access issuer public key, repeatable.
    #[arg(long = "mycelium-issuer")]
    mycelium_issuer: Vec<String>,
    /// Optional Unibus client config used to hydrate cache placeholders.
    #[arg(long)]
    unibus_config: Option<PathBuf>,
    /// Optional destination producer for content fetches.
    #[arg(long)]
    content_provider: Option<String>,
    /// Expose the mount to other local users.
    #[arg(long)]
    allow_other: bool,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("fungos-vfs-fuse: {error:#}");
        std::process::exit(1);
    }
}

fn run() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let mut vfs = match &cli.cas {
        Some(cas) => Vfs::open_with(&cli.root, cli.role.into(), Some(cas)),
        None => Vfs::open_with_role(&cli.root, cli.role.into()),
    }
    .with_context(|| format!("open VFS at {}", cli.root.display()))?;
    let namespace = cli
        .namespace
        .clone()
        .unwrap_or_else(|| vfs.namespace().to_string());
    vfs.set_namespace(namespace.clone());
    if cli.mycelium_grant.is_some() {
        if cli.principal.is_none() || cli.tenant.is_none() || cli.workload.is_none() {
            bail!("--mycelium-grant requires --principal, --tenant and --workload");
        }
        if cli.mycelium_issuer.is_empty() {
            bail!("--mycelium-grant requires at least one --mycelium-issuer");
        }
    }
    let (auth_context, authorizer): (AccessContext, Arc<dyn VfsAuthorizer + Send + Sync>) =
        match (cli.principal.as_deref(), cli.tenant.as_deref()) {
            (Some(principal), Some(tenant)) => {
                let mut context = AccessContext::remote(principal, tenant, namespace);
                if let Some(workload) = &cli.workload {
                    context = context.with_workload(workload);
                }
                let authorizer: Arc<dyn VfsAuthorizer + Send + Sync> =
                    if let Some(path) = &cli.mycelium_grant {
                        #[cfg(feature = "mycelium")]
                        {
                            Arc::new(
                                MyceliumGrantAuthorizer::new(path, cli.mycelium_issuer.clone())
                                    .map_err(anyhow::Error::msg)
                                    .context("build Mycelium grant authorizer")?,
                            )
                        }
                        #[cfg(not(feature = "mycelium"))]
                        {
                            bail!(
                                "this binary was built without the mycelium feature; \
                                 rebuild with --features fuse,mycelium"
                            );
                        }
                    } else {
                        // No host evaluator was supplied. A remote mount denies
                        // instead of falling back to a CID or a numeric UID.
                        Arc::new(DenyAllAuthorizer)
                    };
                (context, authorizer)
            }
            (None, None) => (
                AccessContext::local(namespace),
                // Explicit local-owner semantics: the process already owns the
                // store and mount. This is not a remote grant.
                Arc::new(LocalOwnerAuthorizer),
            ),
            _ => bail!("--principal and --tenant must be supplied together"),
        };
    // Claim this mount's generation before any handle is issued. Handles from a
    // previous mount carry a different one, so the kernel and NFS clients get
    // `ESTALE` and retry a lookup instead of silently reading another file.
    let generation = vfs
        .begin_generation()
        .context("claim a handle generation")?;
    eprintln!("fungos-vfs-fuse: handle generation {generation}");
    let hydrator = match &cli.unibus_config {
        Some(path) => {
            let config: ClientConfig =
                serde_json::from_slice(&std::fs::read(path).context("read Unibus client config")?)
                    .context("parse Unibus client config")?;
            let client = Arc::new(Client::connect(config).context("connect Unibus hub")?);
            Some(Arc::new(UnibusHydrator::new(
                client,
                cli.content_provider.clone(),
            )))
        }
        None => None,
    };
    if !cli.mount.is_dir() {
        bail!("mount point is not a directory: {}", cli.mount.display());
    }

    let hydrator: Option<Arc<dyn Hydrator + Send + Sync>> =
        hydrator.map(|hydrator| hydrator as Arc<dyn Hydrator + Send + Sync>);
    let fs = FungosFs::new_with_auth(vfs, hydrator, auth_context, authorizer);
    #[allow(unused_mut)]
    let mut options = vec![
        MountOption::RW,
        MountOption::FSName("fungos".into()),
        MountOption::DefaultPermissions,
    ];
    #[cfg(target_os = "macos")]
    options.push(MountOption::CUSTOM("volname=fungOS".into()));
    let mut config = fuser::Config::default();
    config.mount_options = options;
    config.acl = if cli.allow_other {
        SessionACL::All
    } else {
        SessionACL::Owner
    };
    mount(fs, &cli.mount, &config).with_context(|| format!("mount {}", cli.mount.display()))?;
    Ok(())
}

/// One open file's immutable pin.
///
/// A path is mutable metadata. An open descriptor is not: it names the
/// version/CID that was current when it was opened, so a rename, remote edit, or
/// atomic replace cannot silently turn one descriptor's reads into another
/// version's bytes.
#[derive(Clone, Debug, PartialEq)]
struct OpenHandle {
    generation: u64,
    ino: u64,
    path: String,
    content_id: Option<ContentId>,
    version: u64,
    writable: bool,
}

/// Directory results are bounded even if a peer advisory is missed.
const CHILD_CACHE_TTL: Duration = Duration::from_secs(30);

fn vfs_latest_change_id(vfs: &Vfs) -> i64 {
    vfs.latest_change_id().unwrap_or(0)
}

fn slice_range(bytes: &[u8], offset: u64, size: u32) -> Vec<u8> {
    let start = (offset as usize).min(bytes.len());
    let end = start.saturating_add(size as usize).min(bytes.len());
    bytes[start..end].to_vec()
}

struct State {
    vfs: Vfs,
    hydrator: Option<Arc<dyn Hydrator + Send + Sync>>,
    /// The store generation this mount issues handles and inode generations
    /// under. Captured once: it cannot move while this mount is serving.
    generation: u64,
    inodes: HashMap<String, u64>,
    paths: HashMap<u64, String>,
    dirs: HashMap<String, bool>,
    pending: HashMap<u64, Vec<u8>>,
    /// Per-open pins, not one mount-wide handle. A handle is removed on release.
    handles: HashMap<u64, OpenHandle>,
    next_handle: u64,
    /// Direct-child results keyed by prefix. They are invalidated from the
    /// durable VFS change feed, not rebuilt by a global namespace scan.
    children_cache: HashMap<String, (Instant, Vec<(String, bool)>)>,
    change_cursor: i64,
    change_checked: Instant,
    /// Digests already verified for an unchanged CAS object identity.
    verified_objects: HashMap<ContentId, ObjectIdentity>,
    /// Cross-process lock/slot directory shared by every mount on this CAS.
    hydration_lock_dir: PathBuf,
    hydration_slots: usize,
    /// Authorization context is checked before every cached/range/content read.
    auth_context: AccessContext,
    authorizer: Arc<dyn VfsAuthorizer + Send + Sync>,
}

impl State {
    #[cfg(test)]
    fn new(vfs: Vfs, hydrator: Option<Arc<dyn Hydrator + Send + Sync>>) -> Self {
        let context = AccessContext::local(vfs.namespace());
        Self::new_with_auth(vfs, hydrator, context, Arc::new(LocalOwnerAuthorizer))
    }

    fn new_with_auth(
        vfs: Vfs,
        hydrator: Option<Arc<dyn Hydrator + Send + Sync>>,
        auth_context: AccessContext,
        authorizer: Arc<dyn VfsAuthorizer + Send + Sync>,
    ) -> Self {
        let generation = vfs.generation();
        let change_cursor = vfs_latest_change_id(&vfs);
        let hydration_lock_dir = vfs.hydration_lock_dir();
        let mut state = Self {
            vfs,
            hydrator,
            generation,
            inodes: HashMap::from([(String::new(), ROOT)]),
            paths: HashMap::from([(ROOT, String::new())]),
            dirs: HashMap::from([(String::new(), true)]),
            pending: HashMap::new(),
            handles: HashMap::new(),
            next_handle: 1,
            children_cache: HashMap::new(),
            change_cursor,
            change_checked: Instant::now(),
            verified_objects: HashMap::new(),
            hydration_lock_dir,
            hydration_slots: std::env::var("FUNGOS_VFS_HYDRATION_SLOTS")
                .ok()
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap_or(4)
                .max(1),
            auth_context,
            authorizer,
        };
        state.seed_namespace();
        state
    }

    /// Register every path already in the namespace up front.
    ///
    /// Inodes are recomputed identically after a restart, but the reverse map
    /// (inode -> path, used by `getattr`, `open`, `readdir` and friends) cannot
    /// be inverted out of a hash. Seeding it means an inode number resolves to
    /// its path for the whole lifetime of this mount, including before the
    /// client has looked that path up. It does not make a handle from a previous
    /// mount valid: that is what the generation check is for.
    fn seed_namespace(&mut self) {
        for entry in self.vfs.list("").unwrap_or_default() {
            self.seed_path(&entry.path, false);
        }
        for directory in self.vfs.directories("").unwrap_or_default() {
            self.seed_path(&directory, true);
        }
    }

    fn seed_path(&mut self, path: &str, is_dir: bool) {
        let segments: Vec<&str> = path
            .split('/')
            .filter(|segment| !segment.is_empty())
            .collect();
        let mut current = String::new();
        for (index, segment) in segments.iter().enumerate() {
            current = join_path(&current, segment);
            let last = index + 1 == segments.len();
            self.ino_for(&current, is_dir || !last);
        }
    }

    fn ino_for(&mut self, path: &str, is_dir: bool) -> u64 {
        if let Some(ino) = self.inodes.get(path).copied() {
            if is_dir {
                self.dirs.entry(path.to_string()).or_insert(true);
            }
            return ino;
        }
        let mut ino = inode_for_path(path);
        // A collision would alias two paths onto one inode, so probe forward.
        // Deterministic for a given set of paths, and effectively never taken.
        while self
            .paths
            .get(&ino)
            .is_some_and(|existing| existing != path)
        {
            const SPAN: u64 = u64::MAX - FIRST_DERIVED_INO;
            ino = FIRST_DERIVED_INO + (ino - FIRST_DERIVED_INO + 1) % SPAN;
        }
        self.inodes.insert(path.to_string(), ino);
        self.paths.insert(ino, path.to_string());
        self.dirs.insert(path.to_string(), is_dir);
        ino
    }

    fn path_for(&self, ino: u64) -> Option<String> {
        self.paths.get(&ino).cloned()
    }

    /// Issue a per-open handle and pin the current version/CID.
    ///
    /// The handle number is not the inode and not the store generation. It is a
    /// distinct open-file token, so two descriptors can pin different versions
    /// of the same path without either being reinterpreted after a replace.
    fn open_handle(&mut self, ino: u64, writable: bool) -> Result<FileHandle, VfsError> {
        let path = self
            .paths
            .get(&ino)
            .cloned()
            .ok_or_else(|| VfsError::NotFound(format!("inode {ino}")))?;
        let entry = self.vfs.file(&path)?;
        let (content_id, version) = match &entry {
            Some(entry) => (Some(entry.content_id.clone()), entry.version),
            None if self.pending.contains_key(&ino) => (None, 0),
            None => return Err(VfsError::NotFound(path)),
        };
        let token = self.generation.wrapping_shl(32) ^ self.next_handle;
        self.next_handle = self.next_handle.wrapping_add(1).max(1);
        self.handles.insert(
            token,
            OpenHandle {
                generation: self.generation,
                ino,
                path,
                content_id,
                version,
                writable,
            },
        );
        Ok(FileHandle(token))
    }

    /// Resolve a live handle, refusing a handle from an earlier mount.
    fn accept(&self, handle: FileHandle) -> Result<&OpenHandle, Errno> {
        self.handles
            .get(&handle.0)
            .filter(|open| open.generation == self.generation)
            .ok_or(Errno::ESTALE)
    }

    fn release_handle(&mut self, handle: FileHandle) -> Option<OpenHandle> {
        self.handles
            .get(&handle.0)
            .filter(|open| open.generation == self.generation)
            .cloned()
            .and_then(|open| self.handles.remove(&handle.0).map(|_| open))
    }
    fn open_dir_handle(&mut self, ino: u64) -> Result<FileHandle, VfsError> {
        let path = self
            .paths
            .get(&ino)
            .cloned()
            .ok_or_else(|| VfsError::NotFound(format!("inode {ino}")))?;
        let token = self.generation.wrapping_shl(32) ^ self.next_handle;
        self.next_handle = self.next_handle.wrapping_add(1).max(1);
        self.handles.insert(
            token,
            OpenHandle {
                generation: self.generation,
                ino,
                path,
                content_id: None,
                version: 0,
                writable: false,
            },
        );
        Ok(FileHandle(token))
    }

    fn accept_for(&self, handle: FileHandle, ino: u64) -> Result<&OpenHandle, Errno> {
        self.accept(handle).and_then(|open| {
            if open.ino == ino {
                Ok(open)
            } else {
                Err(Errno::ESTALE)
            }
        })
    }

    fn invalidate_children(&mut self) {
        self.children_cache.clear();
    }

    fn is_dir(&self, ino: u64) -> bool {
        self.paths
            .get(&ino)
            .and_then(|path| self.dirs.get(path))
            .copied()
            .unwrap_or(false)
    }

    /// Forget a path and everything under it.
    ///
    /// Inodes are derived from the path, so a path that no longer exists must
    /// stop resolving: after an unlink or rename the old inode would otherwise
    /// keep answering `getattr` for content the namespace no longer has.
    fn forget(&mut self, path: &str) {
        let prefix = format!("{path}/");
        let stale: Vec<String> = self
            .inodes
            .keys()
            .filter(|candidate| candidate.as_str() == path || candidate.starts_with(&prefix))
            .cloned()
            .collect();
        for candidate in stale {
            if let Some(ino) = self.inodes.remove(&candidate) {
                self.paths.remove(&ino);
                self.pending.remove(&ino);
            }
            self.dirs.remove(&candidate);
        }
    }

    /// Move the source inode to the target name, as POSIX rename requires.
    /// Reusing the source inode gives the kernel's target dentry the inode whose
    /// bytes were just committed instead of the replaced inode's cached pages.
    fn move_inode(&mut self, from: &str, to: &str) -> u64 {
        let source = self.ino_for(from, false);
        self.forget(to);
        self.forget(from);
        self.inodes.insert(to.to_string(), source);
        self.paths.insert(source, to.to_string());
        self.dirs.remove(from);
        self.invalidate_children();
        source
    }

    fn entry(&self, path: &str) -> Option<FileEntry> {
        self.vfs.file(path).ok().flatten()
    }
    fn authorize_content(&self, content_id: &ContentId) -> Result<(), VfsError> {
        self.vfs
            .authorize_content(content_id, &self.auth_context, self.authorizer.as_ref())
    }

    fn authorize_path(&self, path: &str, operation: Operation) -> Result<(), VfsError> {
        self.vfs.authorize_path(
            path,
            operation,
            &self.auth_context,
            self.authorizer.as_ref(),
        )
    }

    /// A local CAS hit is only a hit after the bytes prove they are the CID.
    ///
    /// This is deliberately before the hydrator: an immutable local copy that
    /// matches its digest costs no network, while a missing or corrupt copy is a
    /// miss. A corrupt copy is not returned as a successful read.
    fn local_verified(&mut self, content_id: &ContentId) -> Result<Option<Vec<u8>>, VfsError> {
        self.authorize_content(content_id)?;
        let Some(identity) = self.vfs.content_identity(content_id) else {
            return Ok(None);
        };
        let bytes = match self.vfs.content(content_id) {
            Ok(bytes) => bytes,
            Err(VfsError::NotHydrated(_)) => return Ok(None),
            Err(error) => return Err(error),
        };
        if ContentId::from_bytes(&bytes) != *content_id {
            self.verified_objects.remove(content_id);
            return Ok(None);
        }
        self.verified_objects.insert(content_id.clone(), identity);
        Ok(Some(bytes))
    }

    /// A bounded read from a previously verified immutable object.
    ///
    /// The first access verifies the digest. Later reads only re-check the
    /// object's cheap file identity; a replacement, truncation or mtime change
    /// falls back to a full verification. This avoids hashing the whole CAD or
    /// video object for every page while keeping the digest authoritative.
    fn local_range(
        &mut self,
        content_id: &ContentId,
        offset: u64,
        size: u32,
    ) -> Result<Option<Vec<u8>>, VfsError> {
        self.authorize_content(content_id)?;
        let Some(identity) = self.vfs.content_identity(content_id) else {
            return Ok(None);
        };
        if self.verified_objects.get(content_id) != Some(&identity) {
            // Stream the hash instead of materialising a large object just to
            // prove it is still the same immutable CID.
            if !self.vfs.verify_content(content_id)? {
                self.verified_objects.remove(content_id);
                return Ok(None);
            }
            self.verified_objects.insert(content_id.clone(), identity);
        }
        let bytes = self.vfs.content_range(content_id, offset, size)?;
        Ok(Some(bytes))
    }

    /// Fetch and atomically publish a verified cold miss.
    ///
    /// `Vfs::hydrate` verifies the incoming bytes against the registered CID and
    /// writes them through the shared CAS. The read returns only the verified
    /// local copy, never unverified network bytes.
    fn hydrating_error(&self) -> VfsError {
        VfsError::NotHydrated("no local verified copy and no hydrator".into())
    }

    /// Admit and publish a cold object through the bounded native path.
    ///
    /// The mount mutex serialises in-process work; a CID-specific file lock and a
    /// fixed set of flock slots bound cross-process work. The hydrator writes a
    /// CID-specific staging file, resuming a prior prefix, and the VFS publishes
    /// only after the whole digest verifies.
    fn ensure_hydrated(
        &mut self,
        path: &str,
        content_id: &ContentId,
        size: u64,
    ) -> Result<ObjectIdentity, VfsError> {
        if let Some(identity) = self.vfs.content_identity(content_id)
            && self.verified_objects.get(content_id) == Some(&identity)
        {
            return Ok(identity);
        }
        // Admission happens before any network bytes. Dirty, pinned, leased and
        // last-durable content are protected by the VFS policy.
        self.vfs.ensure_storage_headroom(size)?;
        let _lock =
            acquire_hydration_lock(&self.hydration_lock_dir, content_id, self.hydration_slots)?;
        if let Some(identity) = self.vfs.content_identity(content_id) {
            if self.verified_objects.get(content_id) == Some(&identity)
                || self.vfs.verify_content(content_id)?
            {
                self.verified_objects.insert(content_id.clone(), identity);
                return Ok(identity);
            }
        }
        let Some(hydrator) = self.hydrator.clone() else {
            return Err(self.hydrating_error());
        };
        let staged = self.vfs.staging_path_for(content_id)?;
        if let Some(free) = available_bytes(staged.parent().unwrap_or_else(|| Path::new("."))) {
            let policy = self.vfs.storage_policy();
            let reserve = policy
                .reserved_staging_bytes
                .saturating_add(64 * 1024 * 1024);
            if free < size.saturating_add(reserve) {
                return Err(VfsError::StorageBackpressure {
                    used: self.vfs.held_bytes()?,
                    requested: size,
                    limit: free,
                    low: 0,
                    reserved: reserve,
                    detail: "staging filesystem has insufficient free space".into(),
                });
            }
        }
        if let Err(error) = hydrator.fetch_to_path(path, content_id, size, &staged) {
            // Keep the partial file: a later attempt resumes it. Do not publish.
            return Err(error);
        }
        self.vfs.hydrate_staged(path, &staged, content_id)?;
        let identity = self
            .vfs
            .content_identity(content_id)
            .ok_or_else(|| VfsError::NotHydrated(content_id.to_string()))?;
        self.verified_objects.insert(content_id.clone(), identity);
        Ok(identity)
    }

    fn content_for(
        &mut self,
        path: &str,
        content_id: &ContentId,
        size: u64,
    ) -> Result<Vec<u8>, VfsError> {
        if let Some(bytes) = self
            .pending
            .get(&self.inodes.get(path).copied().unwrap_or(0))
            .cloned()
        {
            return Ok(bytes);
        }
        if let Some(bytes) = self.local_verified(content_id)? {
            self.verified_objects.insert(
                content_id.clone(),
                self.vfs
                    .content_identity(content_id)
                    .ok_or_else(|| VfsError::NotHydrated(content_id.to_string()))?,
            );
            return Ok(bytes);
        }
        let Some(hydrator) = self.hydrator.clone() else {
            return Err(self.hydrating_error());
        };
        let bytes = hydrator.fetch(path, content_id, size)?;
        if ContentId::from_bytes(&bytes) != *content_id {
            return Err(VfsError::InvalidContentId(content_id.to_string()));
        }
        // Persist the verified bytes in the shared CAS and mark the namespace
        // present. This is the pull-through cache, once per CID, not per read.
        self.vfs.hydrate(path, &bytes)?;
        self.local_verified(content_id)?
            .ok_or_else(|| self.hydrating_error())
    }

    fn data(&mut self, ino: u64) -> Result<Vec<u8>, VfsError> {
        if let Some(bytes) = self.pending.get(&ino) {
            return Ok(bytes.clone());
        }
        let path = self
            .paths
            .get(&ino)
            .cloned()
            .ok_or_else(|| VfsError::NotFound(format!("inode {ino}")))?;
        let entry = self
            .vfs
            .file(&path)?
            .ok_or_else(|| VfsError::NotFound(path.clone()))?;
        self.content_for(&path, &entry.content_id, entry.size)
    }

    fn pinned_read(
        &mut self,
        handle: &OpenHandle,
        offset: u64,
        size: u32,
    ) -> Result<Vec<u8>, Errno> {
        if let Some(bytes) = self.pending.get(&handle.ino) {
            return Ok(slice_range(bytes, offset, size));
        }
        let Some(content_id) = handle.content_id.clone() else {
            return Err(Errno::EIO);
        };
        let entry = self.vfs.file(&handle.path).ok().flatten();
        let size_hint = entry
            .as_ref()
            .filter(|entry| entry.content_id == content_id)
            .map(|entry| entry.size)
            .unwrap_or(0);
        if let Some(bytes) = self
            .local_range(&content_id, offset, size)
            .map_err(|error| errno(&error))?
        {
            return Ok(bytes);
        }
        // Cold miss: stage and verify the whole object on disk, then return the
        // requested range from the published immutable object. Never return
        // unverified provider bytes.
        self.ensure_hydrated(&handle.path, &content_id, size_hint)
            .map_err(|error| errno(&error))?;
        let bytes = self
            .local_range(&content_id, offset, size)
            .map_err(|error| errno(&error))?
            .ok_or(Errno::EIO)?;
        Ok(bytes)
    }

    /// Invalidate only the directories named by the durable change cursor.
    ///
    /// The cursor is the VFS change feed, not a global epoch. Missing the feed is
    /// bounded by `CHILD_CACHE_TTL`; a busy or failed feed clears the cache
    /// rather than serving a stale directory forever.
    fn reconcile_children(&mut self) {
        if self.change_checked.elapsed() < CHILD_CACHE_TTL {
            return;
        }
        self.change_checked = Instant::now();
        let Ok(latest) = self.vfs.latest_change_id() else {
            self.children_cache.clear();
            return;
        };
        if latest == self.change_cursor {
            return;
        }
        let Ok(changes) = self.vfs.changes(self.change_cursor, "", "", 4096) else {
            self.children_cache.clear();
            return;
        };
        if changes.len() >= 4096 {
            // Do not replay an unbounded backlog on a metadata request. The
            // namespace is still authoritative; only the readdir cache is lost.
            self.children_cache.clear();
        } else {
            for change in changes {
                let parent = parent_path(&change.path).unwrap_or_default();
                self.children_cache.remove(&parent);
                self.children_cache.remove(&change.path);
            }
        }
        self.change_cursor = latest;
    }

    fn direct_children(&mut self, prefix: &str) -> Vec<(String, bool)> {
        self.reconcile_children();
        if let Some((at, children)) = self.children_cache.get(prefix)
            && at.elapsed() < CHILD_CACHE_TTL
        {
            return children.clone();
        }
        let entries = self.vfs.list(prefix).unwrap_or_default();
        let mut children = HashMap::<String, bool>::new();
        for entry in entries {
            let rest = if prefix.is_empty() {
                entry.path.as_str()
            } else {
                entry.path.strip_prefix(prefix).unwrap_or(&entry.path)
            };
            let rest = rest.trim_start_matches('/');
            if rest.is_empty() {
                continue;
            }
            if let Some((head, _)) = rest.split_once('/') {
                children.insert(head.to_string(), true);
            } else {
                children.insert(rest.to_string(), false);
            }
        }
        let mut children: Vec<_> = children.into_iter().collect();
        children.sort();
        self.children_cache
            .insert(prefix.to_string(), (Instant::now(), children.clone()));
        children
    }

    /// Bytes for one `read` request, bounded exactly as the kernel asked.
    ///
    /// The callback must be correct for partial reads, a size past EOF and a
    /// zero-length read; returning the whole file for one page is a different
    /// contract and hides truncation. A placeholder with no hydrator is an
    /// explicit EIO, never an empty successful read.
    #[cfg(test)]
    fn read_at(&mut self, ino: u64, offset: u64, size: u32) -> Result<Vec<u8>, Errno> {
        let bytes = self.data(ino).map_err(|error| errno(&error))?;
        let start = (offset as usize).min(bytes.len());
        let end = start.saturating_add(size as usize).min(bytes.len());
        Ok(bytes[start..end].to_vec())
    }

    /// POSIX rename over an existing file: keep the target path and its
    /// history, write the source bytes as a new target version, then remove the
    /// source. Native editors and `os.replace` use this for atomic-save-style
    /// updates; returning EEXIST here breaks every such save.
    fn replace_file(&mut self, from: &str, to: &str) -> Result<(), VfsError> {
        let source = self
            .vfs
            .file(from)?
            .ok_or_else(|| VfsError::NotFound(from.into()))?;
        let bytes = self.vfs.get(from)?;
        self.vfs.put(to, &bytes, &source.media_type, Expect::Any)?;
        self.vfs.remove(from)?;
        self.move_inode(from, to);
        Ok(())
    }

    /// Apply one write to the open handle after re-checking its authority.
    ///
    /// Authorization is not an open-time property. A writable descriptor can
    /// outlive the grant that opened it, so every write gets the same path
    /// decision a fresh open would get.
    fn write_at(&mut self, handle: &OpenHandle, offset: u64, data: &[u8]) -> Result<(), VfsError> {
        if !handle.writable {
            return Err(VfsError::AccessDenied {
                resource: handle.path.clone(),
                reason: "handle is not writable".into(),
            });
        }
        self.authorize_path(&handle.path, Operation::Write)?;
        let mut bytes = self
            .pending
            .remove(&handle.ino)
            .unwrap_or_else(|| self.data(handle.ino).unwrap_or_default());
        let start = offset as usize;
        if start > bytes.len() {
            bytes.resize(start, 0);
        }
        let end = start.saturating_add(data.len());
        if end > bytes.len() {
            bytes.resize(end, 0);
        }
        bytes[start..end].copy_from_slice(data);
        self.pending.insert(handle.ino, bytes);
        Ok(())
    }

    /// Commit the buffered version after re-checking authority.
    ///
    /// `flush` does not consume the buffer; `fsync` and `release` do. The
    /// decision is made before the buffer is removed, so a denied commit leaves
    /// the local bytes intact for the caller to recover.
    fn write_back(&mut self, ino: u64) -> Result<(), VfsError> {
        let path = self
            .paths
            .get(&ino)
            .cloned()
            .ok_or_else(|| VfsError::NotFound(format!("inode {ino}")))?;
        self.authorize_path(&path, Operation::Write)?;
        let Some(bytes) = self.pending.remove(&ino) else {
            return Ok(());
        };
        self.vfs
            .put(&path, &bytes, "application/octet-stream", Expect::Any)?;
        Ok(())
    }
}

struct FungosFs {
    state: Mutex<State>,
}

impl FungosFs {
    fn new_with_auth(
        vfs: Vfs,
        hydrator: Option<Arc<dyn Hydrator + Send + Sync>>,
        auth_context: AccessContext,
        authorizer: Arc<dyn VfsAuthorizer + Send + Sync>,
    ) -> Self {
        Self {
            state: Mutex::new(State::new_with_auth(
                vfs,
                hydrator,
                auth_context,
                authorizer,
            )),
        }
    }

    fn attr(ino: u64, size: u64, is_dir: bool, mtime_ms: i64) -> FileAttr {
        // A stable file mtime is not cosmetic: editors compare it between read
        // and write. Returning `now` on every getattr makes an unchanged file
        // look modified and makes Neovim prompt before a normal save.
        let mtime = UNIX_EPOCH + Duration::from_millis(mtime_ms.max(0) as u64);
        FileAttr {
            ino: INodeNo(ino),
            size: if is_dir { 4096 } else { size },
            blocks: size.div_ceil(512),
            atime: mtime,
            mtime,
            ctime: mtime,
            crtime: mtime,
            kind: if is_dir {
                FileType::Directory
            } else {
                FileType::RegularFile
            },
            perm: if is_dir { 0o755 } else { 0o644 },
            nlink: if is_dir { 2 } else { 1 },
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }
}

fn errno(error: &VfsError) -> Errno {
    match error {
        VfsError::NotFound(_) => Errno::ENOENT,
        VfsError::NotHydrated(_) | VfsError::Transport(_) => Errno::EIO,
        VfsError::ReadOnly => Errno::EROFS,
        VfsError::AccessDenied { .. } => Errno::EACCES,
        VfsError::InvalidPath(_) => Errno::EINVAL,
        VfsError::Config(_) => Errno::EINVAL,
        // No content store to resolve is the same class as missing
        // configuration: the mount cannot work until someone says where the
        // machine's content lives.
        VfsError::NoDataDirectory => Errno::EINVAL,
        VfsError::InvalidContentId(_) => Errno::EIO,
        VfsError::Conflict { .. } | VfsError::AlreadyExists(_) => Errno::EEXIST,
        // A fenced write means the caller wrote against a head that has moved;
        // re-reading and retrying is the only correct response, and EAGAIN says
        // so instead of pretending the file is gone or corrupt.
        VfsError::Fenced { .. } => Errno::EAGAIN,
        VfsError::NotEmpty(_) => Errno::ENOTEMPTY,
        VfsError::Leased { .. } => Errno::EBUSY,
        // Unsynced local work is holding the state that a snapshot would
        // replace. That is the same class as a lease: settle the work rather
        // than retry the mount operation, and say so instead of reporting the
        // file as gone or corrupt.
        VfsError::SnapshotRefused { .. } => Errno::EBUSY,
        VfsError::StorageBackpressure { .. } => Errno::ENOSPC,
        VfsError::RetirementRefused { .. } => Errno::EBUSY,
        // Unreadable store metadata is an I/O-class failure, not a policy one.
        VfsError::CorruptMeta { .. } => Errno::EIO,
        // The store has no higher generation to issue. Unrecoverable state,
        // not contention: EIO so a client does not retry an operation that can
        // never succeed.
        VfsError::GenerationExhausted => Errno::EIO,
        VfsError::Io(error) if error.kind() == std::io::ErrorKind::StorageFull => Errno::ENOSPC,
        VfsError::RoleMismatch { .. } | VfsError::Io(_) | VfsError::Sql(_) => Errno::EIO,
    }
}

fn ttl() -> Duration {
    Duration::from_secs(1)
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

impl Filesystem for FungosFs {
    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let Ok(mut state) = self.state.lock() else {
            reply.error(Errno::EIO);
            return;
        };
        let Some(parent_path) = state.path_for(parent.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let name = name.to_string_lossy();
        if name == "." || name == ".." {
            reply.error(Errno::ENOENT);
            return;
        }
        let path = join_path(&parent_path, &name);
        if let Err(error) = state.authorize_path(&path, Operation::Read) {
            reply.error(errno(&error));
            return;
        }
        if let Some(entry) = state.entry(&path) {
            let ino = state.ino_for(&path, false);
            reply.entry(
                &ttl(),
                &FungosFs::attr(ino, entry.size, false, entry.updated_at_ms),
                generation_attr(state.generation),
            );
            return;
        }
        // A freshly created file has no namespace entry until its first flush,
        // so consult the write buffer before declaring it missing.
        if let Some(ino) = state.inodes.get(&path).copied()
            && let Some(bytes) = state.pending.get(&ino)
        {
            reply.entry(
                &ttl(),
                &FungosFs::attr(ino, bytes.len() as u64, false, now_ms()),
                generation_attr(state.generation),
            );
            return;
        }
        // Directories are namespace entries in their own right, so ask the VFS
        // rather than inferring from children. Inferring made an empty
        // directory unresolvable; git needs a .vfskeep placeholder for the same
        // reason, and here we have real entries instead.
        if state.dirs.get(&path).copied().unwrap_or(false)
            || state.vfs.is_directory(&path).unwrap_or(false)
        {
            let ino = state.ino_for(&path, true);
            reply.entry(
                &ttl(),
                &FungosFs::attr(ino, 4096, true, 0),
                generation_attr(state.generation),
            );
        } else {
            reply.error(Errno::ENOENT);
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, fh: Option<FileHandle>, reply: ReplyAttr) {
        let Ok(state) = self.state.lock() else {
            reply.error(Errno::EIO);
            return;
        };
        if let Some(fh) = fh
            && let Err(error) = state.accept(fh)
        {
            reply.error(error);
            return;
        }
        let Some(path) = state.path_for(ino.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        if let Err(error) = state.authorize_path(&path, Operation::Read) {
            reply.error(errno(&error));
            return;
        }
        if state.is_dir(ino.0) {
            reply.attr(&ttl(), &FungosFs::attr(ino.0, 4096, true, 0));
            return;
        }
        let size = state
            .pending
            .get(&ino.0)
            .map(|bytes| bytes.len() as u64)
            .or_else(|| state.entry(&path).map(|entry| entry.size));
        match size {
            Some(size) => reply.attr(
                &ttl(),
                &FungosFs::attr(
                    ino.0,
                    size,
                    false,
                    state
                        .entry(&path)
                        .map(|entry| entry.updated_at_ms)
                        .unwrap_or_else(now_ms),
                ),
            ),
            None => reply.error(Errno::ENOENT),
        }
    }

    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        _mode: Option<u32>,
        _uid: Option<u32>,
        _gid: Option<u32>,
        size: Option<u64>,
        _atime: Option<TimeOrNow>,
        _mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        fh: Option<FileHandle>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<fuser::BsdFileFlags>,
        reply: ReplyAttr,
    ) {
        let Ok(mut state) = self.state.lock() else {
            reply.error(Errno::EIO);
            return;
        };
        if let Some(fh) = fh
            && let Err(error) = state.accept(fh)
        {
            reply.error(error);
            return;
        }
        if let Some(size) = size {
            let mut bytes = state.data(ino.0).unwrap_or_default();
            bytes.resize(size as usize, 0);
            state.pending.insert(ino.0, bytes);
        }
        let Some(path) = state.path_for(ino.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let size = state
            .pending
            .get(&ino.0)
            .map(|bytes| bytes.len() as u64)
            .or_else(|| state.entry(&path).map(|entry| entry.size))
            .unwrap_or(0);
        reply.attr(
            &ttl(),
            &FungosFs::attr(
                ino.0,
                size,
                false,
                state
                    .entry(&path)
                    .map(|entry| entry.updated_at_ms)
                    .unwrap_or_else(now_ms),
            ),
        );
    }

    fn open(&self, _req: &Request, ino: INodeNo, flags: OpenFlags, reply: ReplyOpen) {
        let Ok(mut state) = self.state.lock() else {
            reply.error(Errno::EIO);
            return;
        };
        let Some(path) = state.path_for(ino.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let operation = if flags.0 & libc::O_ACCMODE == libc::O_RDONLY {
            Operation::Read
        } else {
            Operation::Write
        };
        if let Err(error) = state.authorize_path(&path, operation) {
            reply.error(errno(&error));
            return;
        }
        if flags.0 & libc::O_ACCMODE != libc::O_RDONLY {
            if state.vfs.role() == NodeRole::Cache {
                reply.error(Errno::EROFS);
                return;
            }
            let bytes = state.data(ino.0).unwrap_or_default();
            state.pending.entry(ino.0).or_insert(bytes);
        }
        if state.entry(&path).is_none() && !state.pending.contains_key(&ino.0) {
            reply.error(Errno::ENOENT);
            return;
        }
        match state.open_handle(ino.0, flags.0 & libc::O_ACCMODE != libc::O_RDONLY) {
            Ok(handle) => reply.opened(handle, FopenFlags::empty()),
            Err(error) => reply.error(errno(&error)),
        }
    }

    /// Directories need an issued handle too, because the kernel passes it back
    /// to `readdir` and `releasedir` — which is where the generation check lands.
    fn opendir(&self, _req: &Request, ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        let Ok(mut state) = self.state.lock() else {
            reply.error(Errno::EIO);
            return;
        };
        match state.path_for(ino.0) {
            None => reply.error(Errno::ENOENT),
            Some(_) if !state.is_dir(ino.0) => reply.error(Errno::ENOTDIR),
            Some(_) => match state.open_dir_handle(ino.0) {
                Ok(handle) => reply.opened(handle, FopenFlags::empty()),
                Err(error) => reply.error(errno(&error)),
            },
        }
    }

    fn read(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        reply: ReplyData,
    ) {
        let Ok(mut state) = self.state.lock() else {
            reply.error(Errno::EIO);
            return;
        };
        let handle = match state.accept_for(fh, ino.0) {
            Ok(handle) => handle.clone(),
            Err(error) => {
                reply.error(error);
                return;
            }
        };
        match state.pinned_read(&handle, offset, size) {
            Ok(bytes) => reply.data(&bytes),
            Err(error) => reply.error(error),
        }
    }

    fn write(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        reply: ReplyWrite,
    ) {
        let Ok(mut state) = self.state.lock() else {
            reply.error(Errno::EIO);
            return;
        };
        let handle = match state.accept_for(fh, ino.0) {
            Ok(handle) => handle.clone(),
            Err(error) => {
                reply.error(error);
                return;
            }
        };
        if !handle.writable {
            reply.error(Errno::EACCES);
            return;
        }
        match state.write_at(&handle, offset, data) {
            Ok(()) => reply.written(data.len() as u32),
            Err(error) => reply.error(errno(&error)),
        }
    }

    fn flush(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _lock_owner: fuser::LockOwner,
        reply: ReplyEmpty,
    ) {
        let Ok(state) = self.state.lock() else {
            reply.error(Errno::EIO);
            return;
        };
        let handle = match state.accept(fh) {
            Ok(handle) => handle.clone(),
            Err(error) => {
                reply.error(error);
                return;
            }
        };
        if handle.writable
            && let Err(error) = state.authorize_path(&handle.path, Operation::Write)
        {
            reply.error(errno(&error));
            return;
        }
        reply.ok()
    }

    fn fsync(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        let Ok(mut state) = self.state.lock() else {
            reply.error(Errno::EIO);
            return;
        };
        let handle = match state.accept(fh) {
            Ok(handle) => handle.clone(),
            Err(error) => {
                reply.error(error);
                return;
            }
        };
        if !handle.writable {
            reply.error(Errno::EACCES);
            return;
        }
        match state.write_back(handle.ino) {
            Ok(()) => reply.ok(),
            Err(error) => reply.error(errno(&error)),
        }
    }

    fn release(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        let Ok(mut state) = self.state.lock() else {
            reply.error(Errno::EIO);
            return;
        };
        let handle = match state.accept_for(fh, ino.0) {
            Ok(handle) => handle.clone(),
            Err(error) => {
                reply.error(error);
                return;
            }
        };
        match state.write_back(handle.ino) {
            Ok(()) => {
                state.release_handle(fh);
                state.invalidate_children();
                reply.ok()
            }
            Err(error) => reply.error(errno(&error)),
        }
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let Ok(mut state) = self.state.lock() else {
            reply.error(Errno::EIO);
            return;
        };
        if let Err(error) = state.accept(fh) {
            reply.error(error);
            return;
        }
        let Some(path) = state.path_for(ino.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        if let Err(error) = state.authorize_path(&path, Operation::List) {
            reply.error(errno(&error));
            return;
        }
        let parent_ino = parent_path(&path)
            .map(|parent| state.ino_for(&parent, true))
            .unwrap_or(ROOT);
        let mut entries = vec![
            (".".to_string(), ino.0, FileType::Directory),
            ("..".to_string(), parent_ino, FileType::Directory),
        ];
        for (name, is_dir) in state.direct_children(&path) {
            let child_path = join_path(&path, &name);
            let child_ino = state.ino_for(&child_path, is_dir);
            entries.push((
                name,
                child_ino,
                if is_dir {
                    FileType::Directory
                } else {
                    FileType::RegularFile
                },
            ));
        }
        for (index, entry) in entries.into_iter().enumerate().skip(offset as usize) {
            if reply.add(INodeNo(entry.1), (index + 1) as u64, entry.2, &entry.0) {
                break;
            }
        }
        reply.ok();
    }

    fn create(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        _mode: u32,
        _umask: u32,
        _flags: i32,
        reply: ReplyCreate,
    ) {
        let Ok(mut state) = self.state.lock() else {
            reply.error(Errno::EIO);
            return;
        };
        let Some(parent_path) = state.path_for(parent.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let path = join_path(&parent_path, &name.to_string_lossy());
        if let Err(error) = state.authorize_path(&path, Operation::Write) {
            reply.error(errno(&error));
            return;
        }
        // Buffer the new file instead of writing an empty version now. `release`
        // flushes once, so a file that is created and written lands as a single
        // version instead of an empty v1 followed by the real v2.
        let ino = state.ino_for(&path, false);
        state.pending.insert(ino, Vec::new());
        let handle = match state.open_handle(ino, true) {
            Ok(handle) => handle,
            Err(error) => {
                reply.error(errno(&error));
                return;
            }
        };
        reply.created(
            &ttl(),
            &FungosFs::attr(ino, 0, false, now_ms()),
            generation_attr(state.generation),
            handle,
            FopenFlags::empty(),
        );
    }

    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let Ok(mut state) = self.state.lock() else {
            reply.error(Errno::EIO);
            return;
        };
        let Some(parent_path) = state.path_for(parent.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let path = join_path(&parent_path, &name.to_string_lossy());
        if let Err(error) = state.authorize_path(&path, Operation::Delete) {
            reply.error(errno(&error));
            return;
        }
        // A file that exists only in the write buffer — created but not yet
        // released — has no namespace entry to remove; dropping the buffer is the
        // whole deletion. Falling through to `remove` reported ENOENT for a file
        // the caller had just created and could read.
        let removed = match state.entry(&path) {
            Some(_) => state.vfs.remove(&path),
            None => Ok(()),
        };
        match removed {
            Ok(()) => {
                state.forget(&path);
                reply.ok();
            }
            Err(error) => reply.error(errno(&error)),
        }
    }

    fn mkdir(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        _mode: u32,
        _umask: u32,
        reply: ReplyEntry,
    ) {
        let Ok(mut state) = self.state.lock() else {
            reply.error(Errno::EIO);
            return;
        };
        let Some(parent_path) = state.path_for(parent.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let path = join_path(&parent_path, &name.to_string_lossy());
        if let Err(error) = state.authorize_path(&path, Operation::Write) {
            reply.error(errno(&error));
            return;
        }
        match state.vfs.mkdir(&path) {
            Ok(()) => {
                let ino = state.ino_for(&path, true);
                reply.entry(
                    &ttl(),
                    &FungosFs::attr(ino, 4096, true, 0),
                    generation_attr(state.generation),
                );
            }
            Err(error) => reply.error(errno(&error)),
        }
    }

    fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let Ok(mut state) = self.state.lock() else {
            reply.error(Errno::EIO);
            return;
        };
        let Some(parent_path) = state.path_for(parent.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let path = join_path(&parent_path, &name.to_string_lossy());
        if let Err(error) = state.authorize_path(&path, Operation::Delete) {
            reply.error(errno(&error));
            return;
        }
        match state.vfs.rmdir(&path) {
            Ok(()) => {
                state.forget(&path);
                reply.ok();
            }
            Err(error) => reply.error(errno(&error)),
        }
    }

    /// `mknod` is what the kernel uses when a filesystem is asked to create a
    /// file *without* opening it — which is exactly how the kernel NFS server
    /// creates files (`vfs_create`). Only a local `open(O_CREAT)` takes the
    /// atomic `create` path. Without this handler every `touch` through the
    /// export failed with EIO, because `ENOSYS` here reaches the client as a
    /// generic I/O error.
    fn mknod(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        _mode: u32,
        _umask: u32,
        _rdev: u32,
        reply: ReplyEntry,
    ) {
        let Ok(mut state) = self.state.lock() else {
            reply.error(Errno::EIO);
            return;
        };
        let Some(parent_path) = state.path_for(parent.0) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let path = join_path(&parent_path, &name.to_string_lossy());
        if let Err(error) = state.authorize_path(&path, Operation::Write) {
            reply.error(errno(&error));
            return;
        }
        if state.entry(&path).is_some() || state.vfs.is_directory(&path).unwrap_or(false) {
            reply.error(Errno::EEXIST);
            return;
        }
        // Commit an empty version here rather than buffering like `create` does.
        // `create` is always followed by an open, so `release` flushes the
        // buffer; `mknod` is a create with no open — which is how the kernel NFS
        // server creates files — so a buffered file would never be flushed and
        // would stay invisible in `readdir` while `lookup` still answered for it.
        // A write that follows lands as the next version.
        match state
            .vfs
            .put(&path, &[], "application/octet-stream", Expect::Any)
        {
            Ok(_) => {}
            Err(error) => {
                reply.error(errno(&error));
                return;
            }
        }
        let ino = state.ino_for(&path, false);
        reply.entry(
            &ttl(),
            &FungosFs::attr(ino, 0, false, now_ms()),
            generation_attr(state.generation),
        );
    }

    fn rename(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        _flags: RenameFlags,
        reply: ReplyEmpty,
    ) {
        let Ok(mut state) = self.state.lock() else {
            reply.error(Errno::EIO);
            return;
        };
        let (Some(parent_path), Some(new_parent_path)) =
            (state.path_for(parent.0), state.path_for(newparent.0))
        else {
            reply.error(Errno::ENOENT);
            return;
        };
        let from = join_path(&parent_path, &name.to_string_lossy());
        let to = join_path(&new_parent_path, &newname.to_string_lossy());
        if let Err(error) = state.authorize_path(&from, Operation::Delete) {
            reply.error(errno(&error));
            return;
        }
        if let Err(error) = state.authorize_path(&to, Operation::Write) {
            reply.error(errno(&error));
            return;
        }
        // `Vfs::rename` moves one namespace entry, so directories are not
        // renamable yet; say so instead of failing as if the source vanished.
        if state.vfs.is_directory(&from).unwrap_or(false) {
            reply.error(Errno::EOPNOTSUPP);
            return;
        }
        if state.entry(&from).is_none() {
            // The file exists only as a write buffer (created and not yet
            // released). Commit it at the new path so a rename cannot leave a
            // buffer that has no namespace entry left to flush it.
            let buffered = state
                .inodes
                .get(&from)
                .copied()
                .and_then(|ino| state.pending.remove(&ino));
            match buffered {
                Some(bytes) => {
                    match state
                        .vfs
                        .put(&to, &bytes, "application/octet-stream", Expect::Any)
                    {
                        Ok(_) => {
                            state.ino_for(&to, false);
                            state.forget(&from);
                            reply.ok();
                        }
                        Err(error) => reply.error(errno(&error)),
                    }
                }
                None => reply.error(Errno::ENOENT),
            }
            return;
        }
        if state.entry(&to).is_some() {
            match state.replace_file(&from, &to) {
                Ok(()) => reply.ok(),
                Err(error) => reply.error(errno(&error)),
            }
            return;
        }
        match state.vfs.rename(&from, &to) {
            Ok(_) => {
                state.move_inode(&from, &to);
                reply.ok();
            }
            Err(error) => reply.error(errno(&error)),
        }
    }

    fn access(&self, _req: &Request, _ino: INodeNo, _mask: AccessFlags, reply: ReplyEmpty) {
        reply.ok();
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        // The blobs live on the host filesystem under the VFS root, so that
        // filesystem is the real capacity constraint. Reporting zeros made
        // `df` and anything that checks free space before writing misbehave.
        let Ok(state) = self.state.lock() else {
            reply.error(Errno::EIO);
            return;
        };
        let root = state.vfs.root();
        let Ok(c_path) = CString::new(root.as_os_str().as_bytes()) else {
            reply.error(Errno::EINVAL);
            return;
        };
        // SAFETY: `c_path` is a valid NUL-terminated string and `st` is a
        // properly sized, zeroed statvfs that libc fills on success.
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statvfs(c_path.as_ptr(), &mut st) } != 0 {
            reply.error(Errno::EIO);
            return;
        }
        let block = st.f_frsize as u64;
        reply.statfs(
            st.f_blocks as u64,
            st.f_bfree as u64,
            st.f_bavail as u64,
            st.f_files as u64,
            st.f_ffree as u64,
            block as u32,
            st.f_namemax as u32,
            block as u32,
        );
    }
}

fn available_bytes(path: &Path) -> Option<u64> {
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut st) } != 0 {
        return None;
    }
    Some((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
}

struct HydrationLock {
    _cid: File,
    _slot: File,
}

fn lock_file(path: &Path) -> Result<File, VfsError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    Ok(OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(path)?)
}

fn flock(file: &File, operation: i32) -> Result<(), VfsError> {
    let rc = unsafe { libc::flock(std::os::unix::io::AsRawFd::as_raw_fd(file), operation) };
    if rc == 0 {
        Ok(())
    } else {
        Err(VfsError::Io(std::io::Error::last_os_error()))
    }
}

/// One CID lock (cross-process) plus one bounded global slot (cross-process).
fn acquire_hydration_lock(
    directory: &Path,
    content_id: &ContentId,
    slots: usize,
) -> Result<HydrationLock, VfsError> {
    fs::create_dir_all(directory)?;
    let cid_path = directory.join(format!("cid-{}.lock", content_id.hex()));
    let cid = lock_file(&cid_path)?;
    flock(&cid, libc::LOCK_EX)?;
    loop {
        for index in 0..slots.max(1) {
            let slot = lock_file(&directory.join(format!("slot-{index}.lock")))?;
            if flock(&slot, libc::LOCK_EX | libc::LOCK_NB).is_ok() {
                return Ok(HydrationLock {
                    _cid: cid,
                    _slot: slot,
                });
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn parent_path(path: &str) -> Option<String> {
    path.rsplit_once('/').map(|(parent, _)| parent.to_string())
}

fn join_path(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        normalize_path(name).unwrap_or_else(|_| name.to_string())
    } else {
        normalize_path(&format!("{parent}/{name}")).unwrap_or_else(|_| format!("{parent}/{name}"))
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    /// A state that has opened the store and claimed a generation, the way
    /// `run` does before it mounts.
    ///
    /// The content store is the test's own: the machine's default one is shared
    /// with real mounts, and a test must not file its fixtures there.
    fn mount(root: &Path) -> State {
        let mut vfs = Vfs::open_with(root, NodeRole::Full, Some(&root.join("cas"))).unwrap();
        vfs.begin_generation().unwrap();
        State::new(vfs, None)
    }

    #[test]
    fn joins_root_and_nested_paths() {
        assert_eq!(join_path("", "a"), "a");
        assert_eq!(join_path("docs", "a.txt"), "docs/a.txt");
    }

    #[test]
    fn inodes_are_derived_from_the_path() {
        // Same path, same inode, in any process: this is what stops NFS file
        // handles from going stale across a remount.
        assert_eq!(inode_for_path("docs/a.txt"), inode_for_path("docs/a.txt"));
        assert_ne!(inode_for_path("docs/a.txt"), inode_for_path("docs/b.txt"));
        // Reserved numbers stay reserved.
        for path in ["", "a", "b", "docs/a.txt", "ä"] {
            let ino = inode_for_path(path);
            assert!(ino > ROOT, "{path} mapped to {ino}");
        }
    }

    #[test]
    fn a_handle_from_before_a_reopen_is_rejected_after_it() {
        let temp = tempfile::tempdir().unwrap();
        let mut departs = mount(temp.path());
        let stale = departs.open_dir_handle(ROOT).unwrap();
        drop(departs);

        let restarted = mount(temp.path());
        assert_eq!(
            restarted.accept(stale),
            Err(Errno::ESTALE),
            "a handle minted before the restart was accepted after it"
        );
    }

    #[test]
    fn a_handle_from_after_a_reopen_is_accepted() {
        let temp = tempfile::tempdir().unwrap();
        drop(mount(temp.path()));

        let mut restarted = mount(temp.path());
        let handle = restarted.open_dir_handle(ROOT).unwrap();
        assert!(restarted.accept(handle).is_ok());
    }

    #[test]
    fn handles_from_different_generations_are_not_interchangeable() {
        let temp = tempfile::tempdir().unwrap();
        let mut first = mount(temp.path());
        let mut second = mount(temp.path());

        let first_handle = first.open_dir_handle(ROOT).unwrap();
        let second_handle = second.open_dir_handle(ROOT).unwrap();
        assert_eq!(first.accept(second_handle), Err(Errno::ESTALE));
        assert_eq!(second.accept(first_handle), Err(Errno::ESTALE));
    }

    #[test]
    fn the_kernel_generation_moves_with_the_store() {
        let temp = tempfile::tempdir().unwrap();
        let first = mount(temp.path());
        let second = mount(temp.path());

        assert_ne!(first.generation, second.generation);
        assert_eq!(generation_attr(first.generation).0, first.generation);
    }

    #[derive(Clone)]
    struct TestAuthorizer {
        allow: std::sync::Arc<std::sync::atomic::AtomicBool>,
        tenant: String,
    }

    impl TestAuthorizer {
        fn allowing(tenant: &str) -> Self {
            Self {
                allow: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
                tenant: tenant.to_string(),
            }
        }
    }

    impl VfsAuthorizer for TestAuthorizer {
        fn authorize_path(
            &self,
            request: &fungos_vfs::PathAccessRequest<'_>,
        ) -> fungos_vfs::AccessDecision {
            if self.allow.load(std::sync::atomic::Ordering::SeqCst)
                && request.context.tenant.as_deref() == Some(self.tenant.as_str())
            {
                fungos_vfs::AccessDecision::allow("reader", "test")
            } else {
                fungos_vfs::AccessDecision::deny("test authority denied")
            }
        }

        fn authorize_content(
            &self,
            request: &fungos_vfs::ContentAccessRequest<'_>,
        ) -> fungos_vfs::AccessDecision {
            if self.allow.load(std::sync::atomic::Ordering::SeqCst)
                && request.context.tenant.as_deref() == Some(self.tenant.as_str())
            {
                fungos_vfs::AccessDecision::allow("reader", "test")
            } else {
                fungos_vfs::AccessDecision::deny("test authority denied")
            }
        }

        fn authorize_snapshot(
            &self,
            _request: &fungos_vfs::SnapshotAccessRequest<'_>,
        ) -> fungos_vfs::AccessDecision {
            fungos_vfs::AccessDecision::deny("snapshot not used by this test")
        }
    }

    fn state_with_auth(
        bytes: &[u8],
        tenant: &str,
        authorizer: TestAuthorizer,
    ) -> (tempfile::TempDir, State, u64, AccessContext) {
        let temp = tempfile::tempdir().unwrap();
        let mut vfs =
            Vfs::open_with(temp.path(), NodeRole::Full, Some(&temp.path().join("cas"))).unwrap();
        vfs.put("doc.md", bytes, "text/markdown", Expect::Any)
            .unwrap();
        vfs.begin_generation().unwrap();
        let context = AccessContext::remote("alice", tenant, vfs.namespace());
        let state = State::new_with_auth(vfs, None, context.clone(), Arc::new(authorizer));
        let ino = state.inodes.get("doc.md").copied().unwrap();
        (temp, state, ino, context)
    }

    fn state_with_file(bytes: &[u8]) -> (tempfile::TempDir, State, u64) {
        let temp = tempfile::tempdir().unwrap();
        let mut vfs =
            Vfs::open_with(temp.path(), NodeRole::Full, Some(&temp.path().join("cas"))).unwrap();
        vfs.put("doc.md", bytes, "text/markdown", Expect::Any)
            .unwrap();
        vfs.begin_generation().unwrap();
        let mut state = State::new(vfs, None);
        let ino = state.ino_for("doc.md", false);
        (temp, state, ino)
    }

    #[test]
    fn atomic_replace_keeps_the_target_addressable_for_an_immediate_reopen() {
        let temp = tempfile::tempdir().unwrap();
        let mut vfs =
            Vfs::open_with(temp.path(), NodeRole::Full, Some(&temp.path().join("cas"))).unwrap();
        vfs.put("target.md", b"old", "text/markdown", Expect::Any)
            .unwrap();
        vfs.put("target.md.tmp", b"new", "text/markdown", Expect::Any)
            .unwrap();
        vfs.begin_generation().unwrap();
        let mut state = State::new(vfs, None);
        let target_ino = state.ino_for("target.md", false);
        let source_ino = state.ino_for("target.md.tmp", false);

        state.replace_file("target.md.tmp", "target.md").unwrap();

        assert_eq!(
            state.entry("target.md").unwrap().content_id,
            ContentId::from_bytes(b"new")
        );
        assert_ne!(source_ino, target_ino);
        assert_eq!(state.ino_for("target.md", false), source_ino);
        assert!(state.paths.contains_key(&source_ino));
        assert_eq!(state.data(source_ino).unwrap(), b"new");
        assert!(!state.paths.contains_key(&target_ino));
    }

    #[test]
    fn replacing_an_existing_target_keeps_its_path_and_advances_its_version() {
        let temp = tempfile::tempdir().unwrap();
        let mut vfs =
            Vfs::open_with(temp.path(), NodeRole::Full, Some(&temp.path().join("cas"))).unwrap();
        vfs.put("target.md", b"old", "text/markdown", Expect::Any)
            .unwrap();
        vfs.put("source.md", b"new", "text/markdown", Expect::Any)
            .unwrap();
        vfs.begin_generation().unwrap();
        let mut state = State::new(vfs, None);
        state.replace_file("source.md", "target.md").unwrap();
        assert_eq!(state.vfs.get("target.md").unwrap(), b"new");
        assert!(state.vfs.file("source.md").unwrap().is_none());
        assert_eq!(state.vfs.file("target.md").unwrap().unwrap().version, 2);
    }

    #[test]
    fn unchanged_file_has_a_stable_mtime() {
        let (_temp, state, ino) = state_with_file(b"stable");
        let entry = state.entry("doc.md").unwrap();
        let first = FungosFs::attr(ino, entry.size, false, entry.updated_at_ms);
        let second = FungosFs::attr(ino, entry.size, false, entry.updated_at_ms);
        assert_eq!(first.mtime, second.mtime);
        assert_eq!(
            first.mtime,
            UNIX_EPOCH + Duration::from_millis(entry.updated_at_ms as u64)
        );
    }

    #[test]
    fn an_open_handle_keeps_the_version_it_opened() {
        let (_temp, mut state, ino) = state_with_file(b"old");
        let handle = state.open_handle(ino, false).unwrap();
        let pinned = state.accept(handle).unwrap().clone();
        assert_eq!(pinned.version, 1);
        state
            .vfs
            .put("doc.md", b"new", "text/markdown", Expect::Any)
            .unwrap();

        assert_eq!(state.pinned_read(&pinned, 0, 3).unwrap(), b"old");
        assert_eq!(state.data(ino).unwrap(), b"new");
    }

    #[test]
    fn a_verified_identity_reads_ranges_without_trusting_a_later_corruption() {
        let (temp, mut state, ino) = state_with_file(b"abcdefghij");
        let entry = state.vfs.file("doc.md").unwrap().unwrap();
        assert_eq!(
            state.local_range(&entry.content_id, 2, 4).unwrap(),
            Some(b"cdef".to_vec())
        );

        let hex = entry.content_id.hex();
        let blob = temp
            .path()
            .join("cas")
            .join("objects")
            .join(&hex[..2])
            .join(hex);
        std::fs::write(&blob, b"corrupt!!!").unwrap();
        assert!(
            state
                .local_range(&entry.content_id, 0, 4)
                .unwrap()
                .is_none()
        );
        assert!(state.open_handle(ino, false).is_ok());
    }

    #[test]
    fn a_missing_or_corrupt_local_object_is_not_a_verified_hit() {
        let (temp, mut state, ino) = state_with_file(b"verified");
        let entry = state.vfs.file("doc.md").unwrap().unwrap();
        let hex = entry.content_id.hex();
        let blob = temp
            .path()
            .join("cas")
            .join("objects")
            .join(&hex[..2])
            .join(hex);
        std::fs::remove_file(&blob).unwrap();

        assert!(state.local_verified(&entry.content_id).unwrap().is_none());
        let handle = state.open_handle(ino, false).unwrap();
        let pinned = state.accept(handle).unwrap().clone();
        assert!(state.pinned_read(&pinned, 0, 1).is_err());
    }

    #[test]
    fn readdir_cache_is_invalidated_from_the_change_cursor() {
        let temp = tempfile::tempdir().unwrap();
        let mut vfs =
            Vfs::open_with(temp.path(), NodeRole::Full, Some(&temp.path().join("cas"))).unwrap();
        vfs.put("dir/a", b"a", "text/plain", Expect::Any).unwrap();
        vfs.begin_generation().unwrap();
        let mut state = State::new(vfs, None);

        assert_eq!(state.direct_children("dir"), vec![("a".to_string(), false)]);
        state
            .vfs
            .put("dir/b", b"b", "text/plain", Expect::Any)
            .unwrap();
        state.change_checked = Instant::now() - CHILD_CACHE_TTL - Duration::from_secs(1);
        assert_eq!(
            state.direct_children("dir"),
            vec![("a".to_string(), false), ("b".to_string(), false)]
        );
    }

    #[test]
    fn cached_open_handle_is_denied_immediately_after_revocation() {
        let auth = TestAuthorizer::allowing("tenant-a");
        let (_temp, mut state, ino, _context) =
            state_with_auth(b"cached bytes", "tenant-a", auth.clone());
        let handle = state.open_handle(ino, false).unwrap();
        let pinned = state.accept(handle).unwrap().clone();
        assert_eq!(state.pinned_read(&pinned, 0, 6).unwrap(), b"cached");
        auth.allow.store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(state.pinned_read(&pinned, 0, 6), Err(Errno::EACCES));
        assert!(
            state
                .local_verified(&ContentId::from_bytes(b"cached bytes"))
                .is_err()
        );
    }

    #[test]
    fn writable_handle_is_reauthorized_on_write_and_commit() {
        let auth = TestAuthorizer::allowing("tenant-a");
        let (_temp, mut state, ino, _context) =
            state_with_auth(b"before", "tenant-a", auth.clone());
        let fh = state.open_handle(ino, true).unwrap();
        let handle = state.accept(fh).unwrap().clone();
        auth.allow.store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(matches!(
            state.write_at(&handle, 0, b"evil"),
            Err(VfsError::AccessDenied { .. })
        ));
        assert!(
            !state.pending.contains_key(&ino),
            "denied write left a buffer"
        );

        auth.allow.store(true, std::sync::atomic::Ordering::SeqCst);
        state.write_at(&handle, 0, b"after").unwrap();
        auth.allow.store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(matches!(
            state.write_back(ino),
            Err(VfsError::AccessDenied { .. })
        ));
        assert!(
            state.pending.contains_key(&ino),
            "denied commit lost the edit"
        );
        assert_eq!(
            state.vfs.get("doc.md").unwrap(),
            b"before",
            "denied commit changed the stored bytes"
        );
    }

    #[test]
    fn guessed_cid_and_tenant_mismatch_are_denied_before_cache() {
        let auth = TestAuthorizer::allowing("tenant-a");
        let (_temp, state, _ino, _context) =
            state_with_auth(b"named bytes", "tenant-a", auth.clone());
        let guessed = ContentId::from_bytes(b"not named in this namespace");
        assert!(matches!(
            state.authorize_content(&guessed),
            Err(VfsError::AccessDenied { .. })
        ));

        let mismatch = TestAuthorizer::allowing("tenant-a");
        let (_temp2, state2, _ino2, _context2) =
            state_with_auth(b"tenant bytes", "tenant-b", mismatch);
        assert!(matches!(
            state2.authorize_content(&ContentId::from_bytes(b"tenant bytes")),
            Err(VfsError::AccessDenied { .. })
        ));
    }

    #[test]
    fn offline_or_missing_authority_is_fail_closed() {
        let temp = tempfile::tempdir().unwrap();
        let mut vfs =
            Vfs::open_with(temp.path(), NodeRole::Full, Some(&temp.path().join("cas"))).unwrap();
        vfs.put("doc.md", b"offline bytes", "text/markdown", Expect::Any)
            .unwrap();
        vfs.begin_generation().unwrap();
        let context = AccessContext::remote("alice", "tenant-a", vfs.namespace());
        let mut state = State::new_with_auth(vfs, None, context, Arc::new(DenyAllAuthorizer));
        let ino = state.inodes.get("doc.md").copied().unwrap();
        let handle = state.open_handle(ino, false).unwrap();
        let pinned = state.accept(handle).unwrap().clone();
        assert_eq!(state.pinned_read(&pinned, 0, 1), Err(Errno::EACCES));
    }

    #[test]
    fn read_returns_the_exact_partial_range_and_eof() {
        let (_temp, mut state, ino) = state_with_file(b"0123456789");
        assert_eq!(state.read_at(ino, 0, 10).unwrap(), b"0123456789");
        assert_eq!(state.read_at(ino, 3, 4).unwrap(), b"3456");
        assert_eq!(state.read_at(ino, 9, 10).unwrap(), b"9");
        assert_eq!(state.read_at(ino, 10, 10).unwrap(), b"");
        assert_eq!(state.read_at(ino, 99, 10).unwrap(), b"");
        assert_eq!(state.read_at(ino, 2, 0).unwrap(), b"");
    }

    #[test]
    fn an_uncached_authorized_placeholder_is_eio_not_empty() {
        let temp = tempfile::tempdir().unwrap();
        let mut vfs =
            Vfs::open_with(temp.path(), NodeRole::Full, Some(&temp.path().join("cas"))).unwrap();
        let content = b"uncached but authorized";
        vfs.register_placeholder(
            "cached/doc.md",
            ContentId::from_bytes(content),
            content.len() as u64,
            "text/markdown",
        )
        .unwrap();
        vfs.begin_generation().unwrap();
        let mut state = State::new(vfs, None);
        let ino = state.ino_for("cached/doc.md", false);
        assert_eq!(state.read_at(ino, 0, 8), Err(Errno::EIO));
    }

    #[test]
    fn storage_backpressure_maps_to_enospc() {
        let error = VfsError::StorageBackpressure {
            used: 10,
            requested: 2,
            limit: 8,
            low: 4,
            reserved: 2,
            detail: "test".into(),
        };
        assert_eq!(errno(&error), Errno::ENOSPC);
    }

    struct FakeHydrator {
        bytes: Vec<u8>,
        calls: std::sync::atomic::AtomicUsize,
        fail_first: std::sync::atomic::AtomicBool,
    }

    impl Hydrator for FakeHydrator {
        fn fetch(
            &self,
            _path: &str,
            _content_id: &ContentId,
            _size: u64,
        ) -> Result<Vec<u8>, VfsError> {
            panic!("FUSE cold read must use fetch_to_path, not fetch")
        }

        fn fetch_to_path(
            &self,
            _path: &str,
            _content_id: &ContentId,
            _size: u64,
            destination: &Path,
        ) -> Result<(), VfsError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .open(destination)?;
            use std::io::{Seek, SeekFrom, Write};
            let mut have = file.metadata()?.len() as usize;
            if have > self.bytes.len() {
                file.set_len(0)?;
                have = 0;
            }
            if self
                .fail_first
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                let end = (have + self.bytes.len() / 2).min(self.bytes.len());
                file.seek(SeekFrom::Start(have as u64))?;
                file.write_all(&self.bytes[have..end])?;
                file.sync_all()?;
                return Err(VfsError::Transport(
                    "interrupted after partial staging".into(),
                ));
            }
            file.seek(SeekFrom::Start(have as u64))?;
            file.write_all(&self.bytes[have..])?;
            file.sync_all()?;
            Ok(())
        }
    }

    #[test]
    fn cold_read_stages_on_disk_resumes_and_serves_only_verified_ranges() {
        let temp = tempfile::tempdir().unwrap();
        let bytes: Vec<u8> = (0..2 * 1024 * 1024).map(|n| (n % 251) as u8).collect();
        let id = ContentId::from_bytes(&bytes);
        let mut vfs =
            Vfs::open_with(temp.path(), NodeRole::Full, Some(&temp.path().join("cas"))).unwrap();
        vfs.register_placeholder(
            "large.bin",
            id.clone(),
            bytes.len() as u64,
            "application/octet-stream",
        )
        .unwrap();
        vfs.begin_generation().unwrap();
        let hydrator = Arc::new(FakeHydrator {
            bytes: bytes.clone(),
            calls: std::sync::atomic::AtomicUsize::new(0),
            fail_first: std::sync::atomic::AtomicBool::new(true),
        });
        let mut state = State::new(vfs, Some(hydrator.clone()));
        let ino = state.ino_for("large.bin", false);
        let fh = state.open_handle(ino, false).unwrap();
        let handle = state.accept(fh).unwrap().clone();
        assert_eq!(state.pinned_read(&handle, 0, 64), Err(Errno::EIO));
        assert_eq!(hydrator.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            state.vfs.file("large.bin").unwrap().unwrap().hydration,
            fungos_vfs::Hydration::Placeholder
        );

        assert_eq!(
            state.pinned_read(&handle, 100, 64).unwrap(),
            bytes[100..164]
        );
        assert_eq!(hydrator.calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(
            state.vfs.file("large.bin").unwrap().unwrap().hydration,
            fungos_vfs::Hydration::Present
        );
        assert_eq!(state.vfs.get("large.bin").unwrap(), bytes);
    }

    #[test]
    fn pressure_is_refused_before_a_cold_network_fetch() {
        let temp = tempfile::tempdir().unwrap();
        let bytes = vec![9u8; 4096];
        let id = ContentId::from_bytes(&bytes);
        let mut vfs =
            Vfs::open_with(temp.path(), NodeRole::Full, Some(&temp.path().join("cas"))).unwrap();
        vfs.register_placeholder(
            "big.bin",
            id.clone(),
            bytes.len() as u64,
            "application/octet-stream",
        )
        .unwrap();
        vfs.begin_generation().unwrap();
        let mut policy = vfs.storage_policy();
        policy.max_cache_bytes = 10;
        policy.high_watermark_bytes = 10;
        policy.low_watermark_bytes = 0;
        policy.reserved_dirty_bytes = 0;
        policy.reserved_staging_bytes = 0;
        policy.keep_recent_ms = 0;
        vfs.set_storage_policy(policy);
        let hydrator = Arc::new(FakeHydrator {
            bytes: bytes.clone(),
            calls: std::sync::atomic::AtomicUsize::new(0),
            fail_first: std::sync::atomic::AtomicBool::new(false),
        });
        let mut state = State::new(vfs, Some(hydrator.clone()));
        let ino = state.ino_for("big.bin", false);
        let fh = state.open_handle(ino, false).unwrap();
        let handle = state.accept(fh).unwrap().clone();
        assert_eq!(state.pinned_read(&handle, 0, 8), Err(Errno::ENOSPC));
        assert_eq!(hydrator.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(
            state.vfs.file("big.bin").unwrap().unwrap().hydration,
            fungos_vfs::Hydration::Placeholder
        );
    }

    #[test]
    fn corrupt_staged_bytes_are_not_published() {
        let temp = tempfile::tempdir().unwrap();
        let bytes = vec![3u8; 4096];
        let wrong = vec![4u8; 4096];
        let id = ContentId::from_bytes(&bytes);
        let mut vfs =
            Vfs::open_with(temp.path(), NodeRole::Full, Some(&temp.path().join("cas"))).unwrap();
        vfs.register_placeholder(
            "bad.bin",
            id.clone(),
            bytes.len() as u64,
            "application/octet-stream",
        )
        .unwrap();
        vfs.begin_generation().unwrap();
        let hydrator = Arc::new(FakeHydrator {
            bytes: wrong,
            calls: std::sync::atomic::AtomicUsize::new(0),
            fail_first: std::sync::atomic::AtomicBool::new(false),
        });
        let mut state = State::new(vfs, Some(hydrator));
        let ino = state.ino_for("bad.bin", false);
        let fh = state.open_handle(ino, false).unwrap();
        let handle = state.accept(fh).unwrap().clone();
        assert_eq!(state.pinned_read(&handle, 0, 8), Err(Errno::EIO));
        assert_eq!(
            state.vfs.file("bad.bin").unwrap().unwrap().hydration,
            fungos_vfs::Hydration::Placeholder
        );
        assert!(!state.vfs.verify_content(&id).unwrap());
    }

    #[test]
    fn hydration_slots_bound_concurrent_holders() {
        let temp = tempfile::tempdir().unwrap();
        let first =
            acquire_hydration_lock(temp.path(), &ContentId::from_bytes(b"first"), 1).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let dir = temp.path().to_path_buf();
        let waiter = std::thread::spawn(move || {
            let _second =
                acquire_hydration_lock(&dir, &ContentId::from_bytes(b"second"), 1).unwrap();
            tx.send(()).unwrap();
        });
        assert!(rx.recv_timeout(Duration::from_millis(100)).is_err());
        drop(first);
        assert!(rx.recv_timeout(Duration::from_secs(2)).is_ok());
        waiter.join().unwrap();
    }

    #[test]
    fn a_real_full_disk_error_maps_to_enospc() {
        let error = VfsError::Io(std::io::Error::new(std::io::ErrorKind::StorageFull, "full"));
        assert_eq!(errno(&error), Errno::ENOSPC);
    }
}
