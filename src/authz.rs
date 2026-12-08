//! Authorization seam for content and snapshot access.
//!
//! This module deliberately does **not** issue identity, grants or ACL entries.
//! Mycelium owns fleet/tenant identity and signed resource grants; Loam/Unibus
//! own host/session admission; fungos-vfs owns storage and sync. The VFS can
//! enforce an already-authorized decision, but it must not become a second
//! authority.
//!
//! A CID is a storage address, not a capability. [`VfsAuthorizer`] is asked
//! about the paths that actually name a content id, so a guessed CID with no
//! readable path is denied. A snapshot is asked about as a whole, so a peer
//! cannot replace a namespace across a tenant boundary.

use crate::{ContentId, SyncCursor, VfsError};

/// Where the access decision came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessTrust {
    /// A local process that already has the store open. This is the storage
    /// primitive's own trust boundary, not a network grant.
    Local,
    /// A caller arriving through a host/session/carrier boundary. It must be
    /// authorized by a decision from the canonical authority.
    Remote,
}

/// One resource operation. Metadata-only sync answers are `List`; a content
/// read is `Read`; a delta or snapshot entry that creates/replaces is `Write`;
/// a removal is `Delete`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    List,
    Read,
    Write,
    Delete,
}

impl Operation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::List => "list",
            Self::Read => "read",
            Self::Write => "write",
            Self::Delete => "delete",
        }
    }
}

/// The caller context passed to the authorizer.
///
/// `tenant` is opaque here on purpose: 9vcg/mycelium owns fleet/tenant identity,
/// and qfsm must consume that context rather than infer it from a site label,
/// hostname or path. `namespace` names the VFS namespace being read or replaced
/// (for example the Desktop id).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessContext {
    pub principal: String,
    /// The workload or service acting for the principal, when the host has
    /// authenticated one. It is not a numeric UID/GID and it is not inferred
    /// from the transport.
    pub workload: Option<String>,
    pub tenant: Option<String>,
    pub namespace: String,
    pub trust: AccessTrust,
}

impl AccessContext {
    /// A local storage operation. The local process already has the CAS on
    /// disk; this is not a substitute for a remote resource grant.
    pub fn local(namespace: impl Into<String>) -> Self {
        Self {
            principal: "local".to_string(),
            workload: None,
            tenant: None,
            namespace: namespace.into(),
            trust: AccessTrust::Local,
        }
    }

    /// A caller at a host/session boundary. `tenant` is the canonical
    /// fleet/tenant context supplied by the authority boundary, not a site
    /// label.
    pub fn remote(
        principal: impl Into<String>,
        tenant: impl Into<String>,
        namespace: impl Into<String>,
    ) -> Self {
        Self {
            principal: principal.into(),
            workload: None,
            tenant: Some(tenant.into()),
            namespace: namespace.into(),
            trust: AccessTrust::Remote,
        }
    }

    /// Bind the authenticated workload to a remote context.
    #[must_use]
    pub fn with_workload(mut self, workload: impl Into<String>) -> Self {
        self.workload = Some(workload.into());
        self
    }

    pub fn is_local(&self) -> bool {
        self.trust == AccessTrust::Local
    }

    /// A remote decision needs a verified receiver identity, a tenant context
    /// supplied by the authority boundary, and the namespace this store is
    /// bound to. An empty field is a missing proof, not an anonymous grant.
    pub fn validate(&self) -> Result<(), VfsError> {
        if self.principal.trim().is_empty() {
            return Err(denied("vfs:unknown", "receiver identity is missing"));
        }
        if self.namespace.trim().is_empty() {
            return Err(denied("vfs:unknown", "namespace binding is missing"));
        }
        if self.trust == AccessTrust::Remote
            && self.tenant.as_deref().unwrap_or("").trim().is_empty()
        {
            return Err(denied(
                "vfs:unknown",
                "tenant context is missing for a remote request",
            ));
        }
        Ok(())
    }
}

/// The result of an authorization decision.
///
/// This mirrors the inc-1 grant evaluation shape (`allowed`, `role`, `source`,
/// `reason`) without defining a second grant store. A future 5b24 evaluator can
/// produce it directly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessDecision {
    pub allowed: bool,
    pub effective_role: Option<String>,
    pub source: Option<String>,
    pub reason: String,
}

impl AccessDecision {
    pub fn allow(role: impl Into<String>, source: impl Into<String>) -> Self {
        Self {
            allowed: true,
            effective_role: Some(role.into()),
            source: Some(source.into()),
            reason: "allowed".to_string(),
        }
    }

    pub fn deny(reason: impl Into<String>) -> Self {
        Self {
            allowed: false,
            effective_role: None,
            source: None,
            reason: reason.into(),
        }
    }
}

/// One path operation request. This is the gate for metadata-only deltas,
/// delta applies, and snapshot entry writes/deletes.
#[derive(Clone, Debug)]
pub struct PathAccessRequest<'a> {
    pub operation: Operation,
    pub path: &'a str,
    pub context: &'a AccessContext,
}

/// One content-id read request.
///
/// `paths` is every live or historical path in this namespace that names the
/// content id. The authorizer decides whether the caller may read at least one
/// of them. The VFS does not choose a path or infer a grant.
#[derive(Clone, Debug)]
pub struct ContentAccessRequest<'a> {
    pub content_id: &'a ContentId,
    pub paths: &'a [String],
    pub context: &'a AccessContext,
}

/// One snapshot replacement request.
///
/// A snapshot replaces a whole namespace, so the decision is about the
/// namespace/tenant boundary and the transfer identity, not about one path.
#[derive(Clone, Debug)]
pub struct SnapshotAccessRequest<'a> {
    pub context: &'a AccessContext,
    pub session: &'a str,
    pub watermark: &'a SyncCursor,
    pub entries: u64,
}

/// The authorization boundary.
///
/// Implementations live at the host/authority boundary. The storage crate only
/// asks; it never mints a principal, grant, role or revocation.
pub trait VfsAuthorizer {
    /// A path-scoped operation. The default is fail-closed so an implementation
    /// that only knows about CIDs cannot accidentally authorize a delta write.
    fn authorize_path(&self, _request: &PathAccessRequest<'_>) -> AccessDecision {
        AccessDecision::deny("path authorization is not implemented by this authorizer")
    }

    fn authorize_content(&self, request: &ContentAccessRequest<'_>) -> AccessDecision;
    fn authorize_snapshot(&self, request: &SnapshotAccessRequest<'_>) -> AccessDecision;
}

/// A fail-closed authorizer for a boundary that has no authority decision yet.
#[derive(Clone, Copy, Debug, Default)]
pub struct DenyAllAuthorizer;

impl VfsAuthorizer for DenyAllAuthorizer {
    fn authorize_path(&self, _request: &PathAccessRequest<'_>) -> AccessDecision {
        AccessDecision::deny("no path authorization was supplied")
    }

    fn authorize_content(&self, _request: &ContentAccessRequest<'_>) -> AccessDecision {
        AccessDecision::deny("no content authorization was supplied")
    }

    fn authorize_snapshot(&self, _request: &SnapshotAccessRequest<'_>) -> AccessDecision {
        AccessDecision::deny("no snapshot authorization was supplied")
    }
}

/// The local storage primitive's owner policy.
///
/// This is intentionally not a resource ACL. It says only that a process which
/// already has the local store open may read it. A remote request must be
/// authorized by the canonical grant evaluator, not by this type.
#[derive(Clone, Copy, Debug, Default)]
pub struct LocalOwnerAuthorizer;

impl VfsAuthorizer for LocalOwnerAuthorizer {
    fn authorize_path(&self, request: &PathAccessRequest<'_>) -> AccessDecision {
        if request.context.is_local() {
            AccessDecision::allow("owner", "local-store")
        } else {
            AccessDecision::deny("the local owner authorizer cannot grant remote path access")
        }
    }

    fn authorize_content(&self, request: &ContentAccessRequest<'_>) -> AccessDecision {
        if request.context.is_local() {
            AccessDecision::allow("owner", "local-store")
        } else {
            AccessDecision::deny("the local owner authorizer cannot grant remote content access")
        }
    }

    fn authorize_snapshot(&self, request: &SnapshotAccessRequest<'_>) -> AccessDecision {
        if request.context.is_local() {
            AccessDecision::allow("owner", "local-store")
        } else {
            AccessDecision::deny("the local owner authorizer cannot grant remote snapshot access")
        }
    }
}

pub(crate) fn denied(resource: impl Into<String>, reason: impl Into<String>) -> VfsError {
    VfsError::AccessDenied {
        resource: resource.into(),
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context(trust: AccessTrust) -> AccessContext {
        AccessContext {
            principal: "p".into(),
            workload: Some("w".into()),
            tenant: Some("t".into()),
            namespace: "fpl".into(),
            trust,
        }
    }

    #[test]
    fn local_owner_denies_a_remote_context() {
        let request = ContentAccessRequest {
            content_id: &ContentId::from_bytes(b"x"),
            paths: &["a.txt".to_string()],
            context: &context(AccessTrust::Remote),
        };
        assert!(!LocalOwnerAuthorizer.authorize_content(&request).allowed);
    }

    #[test]
    fn local_owner_allows_a_local_context() {
        let request = ContentAccessRequest {
            content_id: &ContentId::from_bytes(b"x"),
            paths: &["a.txt".to_string()],
            context: &context(AccessTrust::Local),
        };
        assert!(LocalOwnerAuthorizer.authorize_content(&request).allowed);
    }

    #[test]
    fn deny_all_is_fail_closed_for_both_boundaries() {
        let content = ContentAccessRequest {
            content_id: &ContentId::from_bytes(b"x"),
            paths: &["a.txt".to_string()],
            context: &context(AccessTrust::Local),
        };
        let cursor = SyncCursor::new();
        let snapshot = SnapshotAccessRequest {
            context: &context(AccessTrust::Local),
            session: "s",
            watermark: &cursor,
            entries: 1,
        };
        assert!(!DenyAllAuthorizer.authorize_content(&content).allowed);
        assert!(!DenyAllAuthorizer.authorize_snapshot(&snapshot).allowed);
    }
}
