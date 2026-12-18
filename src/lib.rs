//! fungOS local-first VFS.
//!
//! A root is a SQLite namespace plus version history over a content-addressed
//! store that every root on the machine shares. A node can be a full replica or a
//! pull-through cache. Distributed transport is deliberately outside this crate.

mod anchor;
pub mod authz;
mod bus;
mod carry;
mod chunk;
mod cid;
mod comments;
mod content;
mod crdt;
mod doc;
pub mod docx;
mod hydrate;
#[cfg(feature = "mycelium")]
pub mod mycelium_authz;
mod path;
mod pi;
mod piece;
mod placement;
mod policy;
mod project;
mod projector;
mod provider;
mod quic;
mod replica;
mod session;
mod storage_policy;
mod store;
mod stream;
mod sync;
mod text;
mod transfer;
mod vfs;
mod worktree;

pub use anchor::{Anchor, Comment, CommentBook, CommentOp, Resolution, Stamp, Thread};
pub use authz::{
    AccessContext, AccessDecision, AccessTrust, ContentAccessRequest, DenyAllAuthorizer,
    LocalOwnerAuthorizer, Operation, PathAccessRequest, SnapshotAccessRequest, VfsAuthorizer,
};
pub use bus::{
    CONTENT_AVAILABLE_KIND, CONTENT_DATA_KIND, CONTENT_ERROR_KIND, CONTENT_FETCH_KIND,
    ContentAvailable, ContentData, ContentError, ContentFetch, MAX_CONTENT_BYTES, MAX_RANGE_BYTES,
};
pub use carry::{CARRY_REF, Carried, ensure_commit as ensure_carried_commit};
pub use cid::{CODEC_DAG_CBOR, CODEC_RAW, cid_bytes, cid_string, content_id_to_cid};
pub use comments::{CommentFile, comments_key as doc_comments_key};
pub use content::{ContentDigest, ContentId, DigestAlgorithm, sha256_hex};
pub use crdt::{Applied, Block, BlockId, Doc, Op, match_blocks, split_blocks};
pub use doc::{
    DocFile, Reconciled, load as load_doc, ops_key as doc_ops_key, snapshot_key as doc_snapshot_key,
};
pub use docx::{Docx, ImportReport as DocxImportReport, ReadReport as DocxReadReport};
pub use hydrate::Hydrator;
#[cfg(feature = "mycelium")]
pub use mycelium_authz::MyceliumGrantAuthorizer;
pub use path::normalize_path;
pub use pi::{ImportReport, import as import_pi, import_incremental as import_pi_incremental};
pub use piece::{
    FetchPolicy, Have, Manifest, PIECE_SIZE, Piece, PieceError, PieceSource, VerifiedRanges,
    empty_have, fetch, fetch_multi,
};
pub use placement::{
    GatewayServiceRecord, SelectedGateway, StorageProfile, UploadDestination, UploadJournal,
    UploadJournalEntry, UploadState, durable_storage_domains, select_gateway,
};
pub use policy::{PathClass, PathPolicy};
pub use project::{ProjectReport, WorktreeRef, attach as attach_project, list as list_projects};
pub use projector::{Projection, ProjectionReport, Synced, Transcript, to_markdown, to_operator};
pub use provider::{
    MAX_PROVIDER_FRAME, PROVIDER_VERSION, ProviderReplica, ProviderReply, ProviderRequest,
    ProviderServer,
};
pub use quic::{SyncServer, pull_over_quic, pull_over_quic_with};
pub use replica::{
    DiskReplica, Fetched, FetchedRange, Hydrated, MountedDiskReplica, Replica, ReplicaConfig,
    ReplicaSpec, Replicas, Replicated, Stored, config_path as replica_config_path,
};
pub use session::{
    Role, Session, SessionSummary, ToolCall, Turn, Usage, blob_key as session_blob_key,
    record_key as session_record_key,
};
pub use storage_policy::{
    PinPolicy, Placement, PlacementMode, PlacementPolicy, ReadbackReceipt, ScrubObject,
    ScrubReport, StorageCapability, StorageHealth, StorageKind, UnpinRequest, authorize_unpin,
    has_independent_receipts, plan_placements, plan_scrub,
};
pub use store::ObjectIdentity;
pub use stream::{MAX_FRAME, PullClient, Resume, STREAM_VERSION, SnapshotHeader, StreamRequest};
pub use sync::{
    ApplyOutcome, CompactionReport, ContentBlob, Divergence, MESSAGE_VERSION, SessionId, Snapshot,
    SnapshotEntry, SnapshotKind, SnapshotStaging, SyncBatch, SyncCursor, SyncRequest, SyncResponse,
    TransferReport, pull_over_ssh, request_pull,
};
pub use text::{CharId, Text, TextApplied, TextOp};
pub use transfer::{
    ExportReport, GitPointer, IngestReport, SourceMode, export_dir, ingest_dir,
    ingest_dir_with_policy,
};
pub use vfs::{
    AgeBucket, CacheEntry, CasStats, Change, DEFAULT_GC_GRACE_MS, Expect, FileEntry, GcCandidate,
    GcOptions, GcReport, Hlc, Hydration, LEGACY_STATE_DIR, Lease, LodPolicy, NodeRole,
    ReachabilityProof, ReadbackReport, ReplicaReceipt, RetirementReadiness, RootAccounting,
    STATE_DIR, SizeBucket, StorageMigration, SyncOp, SyncOpKind, Version, Vfs, VfsError, Writer,
    migrate_storage, migrate_storage_with_cas,
};
pub use worktree::{
    ChangePage, CheckoutOptions, CheckoutReport, DEFAULT_LEASE_MS, MaterializeReport, PruneEntry,
    PruneReport, RecordOptions, RecordReport, WorktreeChange, WorktreeState,
    changes as worktree_changes, checkout, materialize, namespace_for, prune, record, worktrees,
};
