//! Regression tests for the content/snapshot authorization boundary.
//!
//! These tests use the public seam only. They do not mint grants or start a
//! second ACL: `TestAuthorizer` is a test double for the decision a canonical
//! authority (9vcg/5b24) will eventually supply.

use std::sync::atomic::{AtomicBool, Ordering};

use fungos_vfs::{
    AccessContext, AccessDecision, ContentAccessRequest, ContentBlob, Expect, NodeRole,
    SnapshotAccessRequest, SyncCursor, SyncRequest, Vfs, VfsAuthorizer, VfsError,
};

struct TestAuthorizer {
    allow_content: AtomicBool,
    allow_snapshot: AtomicBool,
    allowed_path: Option<String>,
    required_tenant: Option<String>,
}

impl TestAuthorizer {
    fn allow_all() -> Self {
        Self {
            allow_content: AtomicBool::new(true),
            allow_snapshot: AtomicBool::new(true),
            allowed_path: None,
            required_tenant: None,
        }
    }

    fn deny_all() -> Self {
        Self {
            allow_content: AtomicBool::new(false),
            allow_snapshot: AtomicBool::new(false),
            allowed_path: None,
            required_tenant: None,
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
}

impl VfsAuthorizer for TestAuthorizer {
    fn authorize_content(&self, request: &ContentAccessRequest<'_>) -> AccessDecision {
        if !self.allow_content.load(Ordering::SeqCst) {
            return AccessDecision::deny("content grant revoked");
        }
        if let Some(path) = &self.allowed_path
            && !request.paths.iter().any(|candidate| candidate == path)
        {
            return AccessDecision::deny("the caller can read no path naming this content id");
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

    let context = AccessContext::remote("muse", "tenant-a", "a");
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

    let context = AccessContext::remote("muse", "tenant-a", "a");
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

    let context = AccessContext::remote("muse", "tenant-a", "a");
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

    let context = AccessContext::remote("muse", "tenant-a", "a");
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

    let tenant_b = AccessContext::remote("muse", "tenant-b", "b");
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
    let context = AccessContext::remote("muse", "tenant-a", "a");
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
