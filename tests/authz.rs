//! Regression tests for the content/snapshot authorization boundary.
//!
//! These tests use the public seam only. They do not mint grants or start a
//! second ACL: `TestAuthorizer` is a test double for the decision a canonical
//! authority (9vcg/5b24) will eventually supply.

use std::sync::atomic::{AtomicBool, Ordering};

use fungos_vfs::{
    AccessContext, AccessDecision, ContentAccessRequest, ContentBlob, Expect, NodeRole, Operation,
    PathAccessRequest, SnapshotAccessRequest, SyncCursor, SyncRequest, Vfs, VfsAuthorizer,
    VfsError,
};

struct TestAuthorizer {
    allow_content: AtomicBool,
    allow_snapshot: AtomicBool,
    allowed_path: Option<String>,
    required_tenant: Option<String>,
    allow_list: AtomicBool,
    allow_read: AtomicBool,
    allow_write: AtomicBool,
    allow_delete: AtomicBool,
}

impl TestAuthorizer {
    fn allow_all() -> Self {
        Self {
            allow_content: AtomicBool::new(true),
            allow_snapshot: AtomicBool::new(true),
            allowed_path: None,
            required_tenant: None,
            allow_list: AtomicBool::new(true),
            allow_read: AtomicBool::new(true),
            allow_write: AtomicBool::new(true),
            allow_delete: AtomicBool::new(true),
        }
    }

    fn deny_all() -> Self {
        Self {
            allow_content: AtomicBool::new(false),
            allow_snapshot: AtomicBool::new(false),
            allowed_path: None,
            required_tenant: None,
            allow_list: AtomicBool::new(false),
            allow_read: AtomicBool::new(false),
            allow_write: AtomicBool::new(false),
            allow_delete: AtomicBool::new(false),
        }
    }

    fn only_path(path: &str) -> Self {
        Self {
            allowed_path: Some(path.to_string()),
            ..Self::allow_all()
        }
    }

    fn set_content(&self, allowed: bool) {
        self.allow_content.store(allowed, Ordering::SeqCst);
    }

    fn set_snapshot(&self, allowed: bool) {
        self.allow_snapshot.store(allowed, Ordering::SeqCst);
    }

    fn set_operation(&self, operation: Operation, allowed: bool) {
        let flag = match operation {
            Operation::List => &self.allow_list,
            Operation::Read => &self.allow_read,
            Operation::Write => &self.allow_write,
            Operation::Delete => &self.allow_delete,
        };
        flag.store(allowed, Ordering::SeqCst);
    }
}

impl VfsAuthorizer for TestAuthorizer {
    fn authorize_path(&self, request: &PathAccessRequest<'_>) -> AccessDecision {
        let allowed = match request.operation {
            Operation::List => self.allow_list.load(Ordering::SeqCst),
            Operation::Read => self.allow_read.load(Ordering::SeqCst),
            Operation::Write => self.allow_write.load(Ordering::SeqCst),
            Operation::Delete => self.allow_delete.load(Ordering::SeqCst),
        };
        if !allowed {
            return AccessDecision::deny(format!(
                "{} grant is revoked",
                request.operation.as_str()
            ));
        }
        if let Some(path) = &self.allowed_path
            && request.path != path
        {
            return AccessDecision::deny("the caller can read no path naming this content id");
        }
        if let Some(tenant) = &self.required_tenant
            && request.context.tenant.as_deref() != Some(tenant.as_str())
        {
            return AccessDecision::deny("path tenant does not match the resource tenant");
        }
        AccessDecision::allow("viewer", "test-grant")
    }

    fn authorize_content(&self, request: &ContentAccessRequest<'_>) -> AccessDecision {
        if !self.allow_content.load(Ordering::SeqCst) {
            return AccessDecision::deny("content grant revoked");
        }
        if let Some(path) = &self.allowed_path
            && !request.paths.iter().any(|candidate| candidate == path)
        {
            return AccessDecision::deny("the caller can read no path naming this content id");
        }
        if let Some(tenant) = &self.required_tenant
            && request.context.tenant.as_deref() != Some(tenant.as_str())
        {
            return AccessDecision::deny("content tenant does not match the resource tenant");
        }
        AccessDecision::allow("viewer", "test-grant")
    }

    fn authorize_snapshot(&self, request: &SnapshotAccessRequest<'_>) -> AccessDecision {
        if !self.allow_snapshot.load(Ordering::SeqCst) {
            return AccessDecision::deny("snapshot grant revoked");
        }
        if let Some(tenant) = &self.required_tenant
            && request.context.tenant.as_deref() != Some(tenant.as_str())
        {
            return AccessDecision::deny("snapshot tenant does not match the resource tenant");
        }
        AccessDecision::allow("editor", "test-grant")
    }
}

fn store(root: &std::path::Path, cas: &std::path::Path, role: NodeRole) -> Vfs {
    Vfs::open_with(root, role, Some(cas)).unwrap()
}

fn blobs_for(
    vfs: &Vfs,
    context: &AccessContext,
    authorizer: &dyn VfsAuthorizer,
) -> Vec<ContentBlob> {
    let snapshot = vfs.snapshot().unwrap();
    snapshot
        .entries
        .iter()
        .filter_map(|entry| entry.content_id.as_ref())
        .map(|id| {
            let bytes = vfs.content_authorized(id, context, authorizer).unwrap();
            ContentBlob::from_bytes(id, &bytes)
        })
        .collect()
}

#[test]
fn a_guessed_content_id_with_no_naming_path_is_denied() {
    let temp = tempfile::tempdir().unwrap();
    let cas = temp.path().join("cas");
    let mut a = store(&temp.path().join("a"), &cas, NodeRole::Full);
    let entry = a
        .put("secret.txt", b"guessed bytes", "text/plain", Expect::Any)
        .unwrap();

    // The same machine-wide CAS, a different namespace. The bytes are present,
    // but no path in this root names them.
    let b = store(&temp.path().join("b"), &cas, NodeRole::Full);
    assert!(
        b.paths_naming_content(&entry.content_id)
            .unwrap()
            .is_empty()
    );

    let authorizer = TestAuthorizer::allow_all();
    let context = AccessContext::remote("muse", "tenant-b", "b");
    let error = b
        .content_authorized(&entry.content_id, &context, &authorizer)
        .unwrap_err();
    assert!(
        matches!(error, VfsError::AccessDenied { .. }),
        "knowing a CID is not a grant: {error:?}"
    );
}

#[test]
fn a_path_grant_allows_only_content_named_by_that_path() {
    let temp = tempfile::tempdir().unwrap();
    let cas = temp.path().join("cas");
    let mut vfs = store(&temp.path().join("root"), &cas, NodeRole::Full);
    let wanted = vfs
        .put("docs/wanted.txt", b"wanted", "text/plain", Expect::Any)
        .unwrap();
    let other = vfs
        .put("docs/other.txt", b"other", "text/plain", Expect::Any)
        .unwrap();

    let context = AccessContext::remote("muse", "tenant-a", vfs.namespace());
    let only_wanted = TestAuthorizer::only_path("docs/wanted.txt");
    assert_eq!(
        vfs.content_authorized(&wanted.content_id, &context, &only_wanted)
            .unwrap(),
        b"wanted"
    );
    let error = vfs
        .content_authorized(&other.content_id, &context, &only_wanted)
        .unwrap_err();
    assert!(matches!(error, VfsError::AccessDenied { .. }), "{error:?}");
}

#[test]
fn revocation_denies_the_old_content_id_immediately() {
    let temp = tempfile::tempdir().unwrap();
    let cas = temp.path().join("cas");
    let mut vfs = store(&temp.path().join("root"), &cas, NodeRole::Full);
    let old = vfs
        .put("docs/live.txt", b"version one", "text/plain", Expect::Any)
        .unwrap();
    // Move the path to a new head. The old id remains in history, which is
    // exactly the state in which a stale CID must not become a capability.
    vfs.put("docs/live.txt", b"version two", "text/plain", Expect::Any)
        .unwrap();

    let context = AccessContext::remote("muse", "tenant-a", vfs.namespace());
    let authorizer = TestAuthorizer::allow_all();
    assert_eq!(
        vfs.content_authorized(&old.content_id, &context, &authorizer)
            .unwrap(),
        b"version one"
    );

    authorizer.set_content(false);
    let error = vfs
        .content_authorized(&old.content_id, &context, &authorizer)
        .unwrap_err();
    assert!(
        matches!(error, VfsError::AccessDenied { .. }),
        "revocation must not be bypassed by an old CID: {error:?}"
    );
}

#[test]
fn a_denied_read_preserves_content_and_replica_receipts() {
    let temp = tempfile::tempdir().unwrap();
    let cas = temp.path().join("cas");
    let mut vfs = store(&temp.path().join("root"), &cas, NodeRole::Full);
    let entry = vfs
        .put("artifacts/a.txt", b"durable", "text/plain", Expect::Any)
        .unwrap();
    vfs.record_replica_receipt(&entry.content_id, "shelf", 7)
        .unwrap();

    let context = AccessContext::remote("muse", "tenant-a", vfs.namespace());
    let reader = TestAuthorizer::allow_all();
    let denied = TestAuthorizer::deny_all();
    let error = vfs
        .content_authorized(&entry.content_id, &context, &denied)
        .unwrap_err();
    assert!(matches!(error, VfsError::AccessDenied { .. }), "{error:?}");

    // Authorization is not an eviction primitive. A denial must not delete the
    // bytes or the durability evidence that says a replica holds them.
    assert_eq!(
        vfs.content_authorized(&entry.content_id, &context, &reader)
            .unwrap(),
        b"durable"
    );
    let receipts = vfs.replica_receipts(&entry.content_id).unwrap();
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].destination, "shelf");
}

#[test]
fn a_sync_sender_does_not_pack_content_after_revocation() {
    let temp = tempfile::tempdir().unwrap();
    let cas = temp.path().join("cas");
    let mut source = store(&temp.path().join("source"), &cas, NodeRole::Full);
    source
        .put("notes/a.md", b"a", "text/markdown", Expect::Any)
        .unwrap();

    let context = AccessContext::remote("muse", "tenant-a", source.namespace());
    let authorizer = TestAuthorizer::allow_all();
    authorizer.set_content(false);
    let request = SyncRequest::state(SyncCursor::new(), 100);
    let error = source
        .serve_sync_authorized(&request, &context, &authorizer)
        .unwrap_err();
    assert!(
        matches!(error, VfsError::AccessDenied { .. }),
        "a sync answer must not pack content the peer cannot read: {error:?}"
    );
}

#[test]
fn a_cross_tenant_snapshot_is_refused_before_the_namespace_changes() {
    let temp = tempfile::tempdir().unwrap();
    let cas = temp.path().join("cas");
    let mut source = store(&temp.path().join("source"), &cas, NodeRole::Full);
    source
        .put("notes/secret.md", b"secret", "text/markdown", Expect::Any)
        .unwrap();
    source
        .put("notes/public.md", b"public", "text/markdown", Expect::Any)
        .unwrap();
    let snapshot = source.snapshot().unwrap();
    let context = AccessContext::local("source");
    let reader = TestAuthorizer::allow_all();
    let content = blobs_for(&source, &context, &reader);

    let mut target = store(&temp.path().join("target"), &cas, NodeRole::Full);
    target
        .put("notes/local.md", b"local", "text/markdown", Expect::Any)
        .unwrap();
    let before = target.list("").unwrap();

    let tenant_b = AccessContext::remote("muse", "tenant-b", target.namespace());
    let tenant_a_only = TestAuthorizer {
        required_tenant: Some("tenant-a".to_string()),
        ..TestAuthorizer::allow_all()
    };
    let error = target
        .apply_snapshot_authorized(&snapshot, &content, &tenant_b, &tenant_a_only)
        .unwrap_err();
    assert!(
        matches!(error, VfsError::AccessDenied { .. }),
        "a snapshot may not cross a tenant boundary: {error:?}"
    );
    assert_eq!(
        target.list("").unwrap().len(),
        before.len(),
        "a denied snapshot must not change the namespace"
    );
    assert!(target.file("notes/secret.md").unwrap().is_none());
}

#[test]
fn a_snapshot_replay_after_revocation_is_denied() {
    let temp = tempfile::tempdir().unwrap();
    let cas = temp.path().join("cas");
    let mut source = store(&temp.path().join("source"), &cas, NodeRole::Full);
    source
        .put("notes/a.md", b"a", "text/markdown", Expect::Any)
        .unwrap();
    let snapshot = source.snapshot().unwrap();
    let source_context = AccessContext::local("source");
    let reader = TestAuthorizer::allow_all();
    let content = blobs_for(&source, &source_context, &reader);

    let mut target = store(&temp.path().join("target"), &cas, NodeRole::Full);
    let context = AccessContext::remote("muse", "tenant-a", target.namespace());
    let authorizer = TestAuthorizer::allow_all();
    target
        .apply_snapshot_authorized(&snapshot, &content, &context, &authorizer)
        .unwrap();
    assert_eq!(target.get("notes/a.md").unwrap(), b"a");

    authorizer.set_snapshot(false);
    let error = target
        .apply_snapshot_authorized(&snapshot, &content, &context, &authorizer)
        .unwrap_err();
    assert!(
        matches!(error, VfsError::AccessDenied { .. }),
        "a replay is a new decision, not a cached success: {error:?}"
    );
    assert_eq!(
        target.get("notes/a.md").unwrap(),
        b"a",
        "the denied replay leaves the already-authorized state intact"
    );
}

#[test]
fn metadata_only_delta_requires_list_permission() {
    let temp = tempfile::tempdir().unwrap();
    let cas = temp.path().join("cas");
    let mut source = store(&temp.path().join("source"), &cas, NodeRole::Full);
    source
        .put("notes/private.md", b"private", "text/markdown", Expect::Any)
        .unwrap();

    let context = AccessContext::remote("muse", "tenant-a", source.namespace());
    let authorizer = TestAuthorizer::allow_all();
    authorizer.set_operation(Operation::List, false);
    let mut request = SyncRequest::new(SyncCursor::new(), 100);
    request.content = false;
    let error = source
        .serve_sync_authorized(&request, &context, &authorizer)
        .unwrap_err();
    assert!(
        matches!(error, VfsError::AccessDenied { .. }),
        "a metadata-only delta must not expose paths without list permission: {error:?}"
    );
}

#[test]
fn delta_apply_requires_write_permission() {
    let temp = tempfile::tempdir().unwrap();
    let cas = temp.path().join("cas");
    let mut source = store(&temp.path().join("source"), &cas, NodeRole::Full);
    source
        .put("notes/secret.md", b"secret", "text/markdown", Expect::Any)
        .unwrap();
    let source_context = AccessContext::remote("muse", "tenant-a", source.namespace());
    let reader = TestAuthorizer::allow_all();
    let mut request = SyncRequest::new(SyncCursor::new(), 100);
    request.content = false;
    let response = source
        .serve_sync_authorized(&request, &source_context, &reader)
        .unwrap();

    let mut target = store(&temp.path().join("target"), &cas, NodeRole::Full);
    let target_context = AccessContext::remote("muse", "tenant-a", target.namespace());
    let writer = TestAuthorizer::allow_all();
    writer.set_operation(Operation::Write, false);
    let error = target
        .apply_sync_authorized(&response, true, &target_context, &writer)
        .unwrap_err();
    assert!(
        matches!(error, VfsError::AccessDenied { .. }),
        "normalization is not authorization; an unauthorized delta write must be refused: {error:?}"
    );
    assert!(target.file("notes/secret.md").unwrap().is_none());
}

#[test]
fn a_stale_write_grant_is_refused_on_the_next_apply() {
    let temp = tempfile::tempdir().unwrap();
    let cas = temp.path().join("cas");
    let mut source = store(&temp.path().join("source"), &cas, NodeRole::Full);
    source
        .put("notes/a.md", b"a", "text/markdown", Expect::Any)
        .unwrap();
    let source_context = AccessContext::remote("muse", "tenant-a", source.namespace());
    let reader = TestAuthorizer::allow_all();
    let mut request = SyncRequest::new(SyncCursor::new(), 100);
    request.content = false;
    let response = source
        .serve_sync_authorized(&request, &source_context, &reader)
        .unwrap();

    let mut target = store(&temp.path().join("target"), &cas, NodeRole::Full);
    let target_context = AccessContext::remote("muse", "tenant-a", target.namespace());
    let writer = TestAuthorizer::allow_all();
    target
        .apply_sync_authorized(&response, true, &target_context, &writer)
        .unwrap();
    assert!(target.file("notes/a.md").unwrap().is_some());

    writer.set_operation(Operation::Write, false);
    let error = target
        .apply_sync_authorized(&response, true, &target_context, &writer)
        .unwrap_err();
    assert!(
        matches!(error, VfsError::AccessDenied { .. }),
        "a prior apply is not a cached grant: {error:?}"
    );
}

#[test]
fn identical_cid_across_tenants_is_not_a_grant() {
    let temp = tempfile::tempdir().unwrap();
    let cas = temp.path().join("cas");
    let mut a = store(&temp.path().join("tenant-a"), &cas, NodeRole::Full);
    let mut b = store(&temp.path().join("tenant-b"), &cas, NodeRole::Full);
    let first = a
        .put("notes/same.md", b"same bytes", "text/markdown", Expect::Any)
        .unwrap();
    let second = b
        .put("notes/same.md", b"same bytes", "text/markdown", Expect::Any)
        .unwrap();
    assert_eq!(
        first.content_id, second.content_id,
        "the test is only meaningful when the bytes are identical"
    );

    let authorizer = TestAuthorizer {
        required_tenant: Some("tenant-a".to_string()),
        ..TestAuthorizer::allow_all()
    };
    let tenant_a = AccessContext::remote("muse", "tenant-a", a.namespace());
    let tenant_b = AccessContext::remote("muse", "tenant-b", b.namespace());
    assert!(
        a.content_authorized(&first.content_id, &tenant_a, &authorizer)
            .is_ok()
    );
    let error = b
        .content_authorized(&second.content_id, &tenant_b, &authorizer)
        .unwrap_err();
    assert!(
        matches!(error, VfsError::AccessDenied { .. }),
        "the same CID in another tenant's namespace is not the same grant: {error:?}"
    );
}

#[test]
fn namespace_binding_and_receiver_identity_are_required() {
    let temp = tempfile::tempdir().unwrap();
    let cas = temp.path().join("cas");
    let mut vfs = store(&temp.path().join("root"), &cas, NodeRole::Full);
    let entry = vfs
        .put("notes/a.md", b"a", "text/markdown", Expect::Any)
        .unwrap();
    let authorizer = TestAuthorizer::allow_all();

    let wrong_namespace = AccessContext::remote("muse", "tenant-a", "other-namespace");
    let error = vfs
        .content_authorized(&entry.content_id, &wrong_namespace, &authorizer)
        .unwrap_err();
    assert!(
        matches!(error, VfsError::AccessDenied { .. }),
        "a context bound to another namespace must not read this store: {error:?}"
    );

    let no_identity = AccessContext::remote("", "tenant-a", vfs.namespace());
    let error = vfs
        .content_authorized(&entry.content_id, &no_identity, &authorizer)
        .unwrap_err();
    assert!(
        matches!(error, VfsError::AccessDenied { .. }),
        "a remote decision without a receiver identity is not a grant: {error:?}"
    );
}

#[test]
fn snapshot_write_and_delete_paths_are_checked_individually() {
    let temp = tempfile::tempdir().unwrap();
    let cas = temp.path().join("cas");
    let mut source = store(&temp.path().join("source"), &cas, NodeRole::Full);
    source
        .put("notes/new.md", b"new", "text/markdown", Expect::Any)
        .unwrap();
    let snapshot = source.snapshot().unwrap();
    let source_context = AccessContext::local("source");
    let reader = TestAuthorizer::allow_all();
    let content = blobs_for(&source, &source_context, &reader);

    let mut target = store(&temp.path().join("target"), &cas, NodeRole::Full);
    target
        .put("notes/old.md", b"old", "text/markdown", Expect::Any)
        .unwrap();
    let target_context = AccessContext::remote("muse", "tenant-a", target.namespace());
    let no_write = TestAuthorizer::allow_all();
    no_write.set_operation(Operation::Write, false);
    let error = target
        .apply_snapshot_authorized(&snapshot, &content, &target_context, &no_write)
        .unwrap_err();
    assert!(matches!(error, VfsError::AccessDenied { .. }), "{error:?}");

    let no_delete = TestAuthorizer::allow_all();
    no_delete.set_operation(Operation::Delete, false);
    let error = target
        .apply_snapshot_authorized(&snapshot, &content, &target_context, &no_delete)
        .unwrap_err();
    assert!(
        matches!(error, VfsError::AccessDenied { .. }),
        "a snapshot must not delete a path without delete permission: {error:?}"
    );
    assert!(target.file("notes/old.md").unwrap().is_some());
}
