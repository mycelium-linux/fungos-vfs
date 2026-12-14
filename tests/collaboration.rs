//! Collaborative Alpha acceptance matrix.
//!
//! This is the storage-enforcement half of the matrix: two devices for one
//! principal, a teammate, a viewer, an unauthorized third principal, offline
//! catch-up, revocation, replay and rollback. The decisions below stand in for
//! the canonical 5b24/9vcg evaluator; this crate still does not mint a grant or
//! keep an ACL.

use std::sync::atomic::{AtomicBool, Ordering};

use fungos_vfs::{
    AccessContext, AccessDecision, ContentAccessRequest, Expect, NodeRole, Operation,
    PathAccessRequest, SnapshotAccessRequest, SyncCursor, SyncRequest, Vfs, VfsAuthorizer,
    VfsError,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Viewer,
    Editor,
    None,
}

struct RoleAuthorizer {
    principal: &'static str,
    role: Role,
    revoked: AtomicBool,
    prefix: &'static str,
}

impl RoleAuthorizer {
    fn new(principal: &'static str, role: Role) -> Self {
        Self {
            principal,
            role,
            revoked: AtomicBool::new(false),
            prefix: "shared/",
        }
    }

    fn revoke(&self) {
        self.revoked.store(true, Ordering::SeqCst);
    }

    fn check(&self, principal: &str, path: &str, operation: Operation) -> AccessDecision {
        if self.revoked.load(Ordering::SeqCst) {
            return AccessDecision::deny("grant revoked");
        }
        if principal != self.principal {
            return AccessDecision::deny("principal does not match grant");
        }
        if !path.starts_with(self.prefix) {
            return AccessDecision::deny("path is outside the shared prefix");
        }
        let allowed = matches!(
            (self.role, operation),
            (Role::Viewer, Operation::List | Operation::Read) | (Role::Editor, _)
        );
        if allowed {
            AccessDecision::allow(
                match self.role {
                    Role::Viewer => "viewer",
                    Role::Editor => "editor",
                    Role::None => "none",
                },
                "test-grant",
            )
        } else {
            AccessDecision::deny("role cannot perform this operation")
        }
    }
}

impl VfsAuthorizer for RoleAuthorizer {
    fn authorize_path(&self, request: &PathAccessRequest<'_>) -> AccessDecision {
        self.check(&request.context.principal, request.path, request.operation)
    }

    fn authorize_content(&self, request: &ContentAccessRequest<'_>) -> AccessDecision {
        if request.paths.is_empty() {
            return AccessDecision::deny("no path names this content id");
        }
        let mut last = AccessDecision::deny("no path is outside the shared prefix");
        for path in request.paths {
            last = self.check(&request.context.principal, path, Operation::Read);
            if last.allowed {
                return last;
            }
        }
        last
    }

    fn authorize_snapshot(&self, request: &SnapshotAccessRequest<'_>) -> AccessDecision {
        self.check(&request.context.principal, self.prefix, Operation::Write)
    }
}

fn store(root: &std::path::Path, role: NodeRole) -> Vfs {
    Vfs::open_with(root, role, Some(&root.join("cas"))).unwrap()
}

fn content(vfs: &Vfs, paths: &[&str]) -> Vec<fungos_vfs::ContentBlob> {
    let context = AccessContext::local(vfs.namespace());
    let owner = RoleAuthorizer::new("local", Role::Editor);
    vfs.snapshot()
        .unwrap()
        .entries
        .iter()
        .filter(|entry| paths.iter().any(|path| *path == entry.path))
        .filter_map(|entry| entry.content_id.as_ref())
        .map(|id| {
            let bytes = vfs.content_authorized(id, &context, &owner).unwrap();
            fungos_vfs::ContentBlob::from_bytes(id, &bytes)
        })
        .collect()
}

fn sync_once(source: &mut Vfs, target: &mut Vfs, reader: &RoleAuthorizer, writer: &RoleAuthorizer) {
    let source_context = AccessContext::remote(reader.principal, "fleet-a", source.namespace());
    let target_context = AccessContext::remote(writer.principal, "fleet-a", target.namespace());
    let request = SyncRequest::new(target.sync_cursor().unwrap(), 100);
    let response = source
        .serve_sync_authorized(&request, &source_context, reader)
        .unwrap();
    target
        .apply_sync_authorized(&response, true, &target_context, writer)
        .unwrap();
}

#[test]
fn collaborative_alpha_matrix() {
    let temp = tempfile::tempdir().unwrap();
    let mut device_a = store(&temp.path().join("device-a"), NodeRole::Full);
    let mut device_b = store(&temp.path().join("device-b"), NodeRole::Full);

    // Same principal, two devices. Device A creates the scoped resource.
    let v1 = device_a
        .put("shared/plan.md", b"alpha v1", "text/markdown", Expect::Any)
        .unwrap();
    let owner = RoleAuthorizer::new("person:avery", Role::Editor);
    let snapshot = device_a.snapshot().unwrap();
    let blobs = content(&device_a, &["shared/plan.md"]);
    let b_context = AccessContext::remote("person:avery", "fleet-a", device_b.namespace());
    device_b
        .apply_snapshot_authorized(&snapshot, &blobs, &b_context, &owner)
        .unwrap();
    assert_eq!(device_b.get("shared/plan.md").unwrap(), b"alpha v1");

    // Device B goes offline while A edits. Catch-up is a delta, not a re-send.
    let v2 = device_a
        .put("shared/plan.md", b"alpha v2", "text/markdown", Expect::Any)
        .unwrap();
    assert_ne!(v1.content_id, v2.content_id);
    sync_once(&mut device_a, &mut device_b, &owner, &owner);
    assert_eq!(device_b.get("shared/plan.md").unwrap(), b"alpha v2");

    // Teammate editor can read and converge a second edit.
    let teammate = RoleAuthorizer::new("person:sam", Role::Editor);
    let teammate_context = AccessContext::remote("person:sam", "fleet-a", device_b.namespace());
    assert_eq!(
        device_b
            .content_authorized(&v2.content_id, &teammate_context, &teammate)
            .unwrap(),
        b"alpha v2"
    );
    device_b
        .put(
            "shared/plan.md",
            b"alpha v3 teammate",
            "text/markdown",
            Expect::Any,
        )
        .unwrap();
    let a_context = AccessContext::remote("person:sam", "fleet-a", device_a.namespace());
    let request = SyncRequest::new(device_a.sync_cursor().unwrap(), 100);
    let response = device_b
        .serve_sync_authorized(&request, &teammate_context, &teammate)
        .unwrap();
    device_a
        .apply_sync_authorized(&response, true, &a_context, &teammate)
        .unwrap();
    assert_eq!(
        device_a.get("shared/plan.md").unwrap(),
        b"alpha v3 teammate"
    );

    // Viewer can read the shared path, but cannot write metadata or bytes.
    let viewer = RoleAuthorizer::new("person:viewer", Role::Viewer);
    let viewer_context = AccessContext::remote("person:viewer", "fleet-a", device_b.namespace());
    assert_eq!(
        device_b
            .content_authorized(&v2.content_id, &viewer_context, &viewer)
            .unwrap(),
        b"alpha v2"
    );
    let before = device_b.get("shared/plan.md").unwrap();
    let request = SyncRequest::new(SyncCursor::new(), 100);
    let response = device_a
        .serve_sync_authorized(
            &request,
            &AccessContext::remote("person:viewer", "fleet-a", device_a.namespace()),
            &viewer,
        )
        .unwrap();
    let error = device_b
        .apply_sync_authorized(&response, true, &viewer_context, &viewer)
        .unwrap_err();
    assert!(matches!(error, VfsError::AccessDenied { .. }), "{error:?}");
    assert_eq!(
        device_b.get("shared/plan.md").unwrap(),
        before,
        "viewer write changed state"
    );

    // Unauthorized third principal is denied even though it can name the path.
    let stranger = RoleAuthorizer::new("person:mallory", Role::None);
    let stranger_context = AccessContext::remote("person:mallory", "fleet-a", device_b.namespace());
    let error = device_b
        .content_authorized(&v2.content_id, &stranger_context, &stranger)
        .unwrap_err();
    assert!(matches!(error, VfsError::AccessDenied { .. }), "{error:?}");
    let error = device_b
        .apply_sync_authorized(&response, true, &stranger_context, &stranger)
        .unwrap_err();
    assert!(matches!(error, VfsError::AccessDenied { .. }), "{error:?}");

    // Revoke the teammate. Future reads and a replayed snapshot are denied,
    // while the already-authorized namespace remains intact.
    teammate.revoke();
    let error = device_b
        .content_authorized(&v2.content_id, &teammate_context, &teammate)
        .unwrap_err();
    assert!(matches!(error, VfsError::AccessDenied { .. }), "{error:?}");
    let replay = device_a.snapshot().unwrap();
    let error = device_b
        .apply_snapshot_authorized(&replay, &blobs, &teammate_context, &teammate)
        .unwrap_err();
    assert!(matches!(error, VfsError::AccessDenied { .. }), "{error:?}");
    assert_eq!(
        device_b.get("shared/plan.md").unwrap(),
        b"alpha v3 teammate",
        "a denied replay must not roll back the target"
    );

    // Owner rollback on a fresh device: restore the earlier snapshot without
    // erasing the newer version from history.
    let mut device_c = store(&temp.path().join("device-c"), NodeRole::Full);
    let current = device_a.snapshot().unwrap();
    let current_blobs = content(&device_a, &["shared/plan.md"]);
    let c_context = AccessContext::remote("person:avery", "fleet-a", device_c.namespace());
    device_c
        .apply_snapshot_authorized(&current, &current_blobs, &c_context, &owner)
        .unwrap();
    assert_eq!(
        device_c.get("shared/plan.md").unwrap(),
        b"alpha v3 teammate"
    );
    device_c
        .apply_snapshot_authorized(&snapshot, &blobs, &c_context, &owner)
        .unwrap();
    assert_eq!(device_c.get("shared/plan.md").unwrap(), b"alpha v1");
    let history = device_c.history("shared/plan.md").unwrap();
    assert!(
        history
            .iter()
            .any(|version| version.content_id == v1.content_id),
        "rollback must retain the earlier version"
    );
    assert!(
        history
            .iter()
            .any(|version| version.content_id != v1.content_id),
        "rollback must not erase the newer version"
    );
}
