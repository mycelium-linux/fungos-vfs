//! Projection of canonical Mycelium signed access records into the VFS seam.
//!
//! This is deliberately a *consumer*: it reads one signed grant plus its
//! revocation tombstones, verifies the signatures against host-configured
//! issuers, and asks the canonical [`mycelium_peer_protocol::AccessStatement`]
//! resource evaluator. It does not mint identities, allocate UIDs/GIDs, or keep
//! a second grant store.

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use mycelium_peer_protocol::{AccessRecord, AccessStatement, identity::fleet_from_scope};
use serde::Deserialize;

use crate::{
    AccessContext, AccessDecision, AccessTrust, ContentAccessRequest, Operation, PathAccessRequest,
    SnapshotAccessRequest, VfsAuthorizer,
};

const MAX_GRANT_BYTES: u64 = 65_536;
const MAX_REVOCATIONS: usize = 64;

#[derive(Debug, Deserialize)]
struct GrantDocument {
    grant: AccessRecord,
    #[serde(default)]
    revocations: Vec<AccessRecord>,
}

/// A fail-closed VFS authorizer over one signed Mycelium grant document.
///
/// The document is re-read for every request. A revocation or expiry therefore
/// takes effect on the next read, including an already-open handle. Missing or
/// malformed authority is denial, not a cached allow.
#[derive(Clone, Debug)]
pub struct MyceliumGrantAuthorizer {
    path: PathBuf,
    issuers: BTreeSet<String>,
}

impl MyceliumGrantAuthorizer {
    pub fn new(
        path: impl Into<PathBuf>,
        issuers: impl IntoIterator<Item = String>,
    ) -> Result<Self, String> {
        let issuers: BTreeSet<String> = issuers
            .into_iter()
            .filter(|issuer| !issuer.trim().is_empty())
            .collect();
        if issuers.is_empty() {
            return Err("at least one trusted Mycelium access issuer is required".into());
        }
        Ok(Self {
            path: path.into(),
            issuers,
        })
    }

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0)
    }

    fn load(&self, context: &AccessContext) -> Result<GrantDocument, String> {
        if context.trust != AccessTrust::Remote {
            return Err("the Mycelium grant authorizer only handles remote contexts".into());
        }
        let workload = context
            .workload
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .ok_or("authenticated workload is missing")?;
        let tenant = context
            .tenant
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .ok_or("authenticated fleet/tenant is missing")?;
        let bytes = fs::read(&self.path)
            .map_err(|error| format!("read Mycelium grant {}: {error}", self.path.display()))?;
        if bytes.len() as u64 > MAX_GRANT_BYTES {
            return Err("Mycelium grant document is too large".into());
        }
        let document: GrantDocument = serde_json::from_slice(&bytes)
            .map_err(|error| format!("decode Mycelium grant: {error}"))?;
        document
            .grant
            .verify()
            .map_err(|error| format!("invalid Mycelium grant signature: {error}"))?;
        if !self.issuers.contains(&document.grant.signer) {
            return Err("Mycelium grant signer is not a configured issuer".into());
        }
        if document.revocations.len() > MAX_REVOCATIONS {
            return Err("too many Mycelium revocation records".into());
        }
        let now = Self::now();
        for revocation in &document.revocations {
            revocation
                .verify()
                .map_err(|error| format!("invalid Mycelium revocation signature: {error}"))?;
            if !self.issuers.contains(&revocation.signer) {
                return Err("Mycelium revocation signer is not a configured issuer".into());
            }
            if let AccessStatement::Revoke { revoked_at, .. } = &revocation.statement
                && *revoked_at <= now
                && revocation.statement.revokes(&document.grant.statement)
            {
                return Err("Mycelium grant is revoked".into());
            }
        }
        let AccessStatement::Grant {
            principal,
            roles,
            scopes,
            not_before,
            not_after,
            ..
        } = &document.grant.statement
        else {
            return Err("Mycelium document does not contain a grant".into());
        };
        if context.principal != *principal {
            return Err("Mycelium grant principal does not match the mount principal".into());
        }
        if !roles.iter().any(|role| role == workload) {
            return Err("authenticated workload is not in the signed grant roles".into());
        }
        if now < *not_before || now >= *not_after {
            return Err("Mycelium grant is stale or not yet valid".into());
        }
        let mut fleets = BTreeSet::new();
        for scope in scopes {
            match fleet_from_scope(scope) {
                Ok(Some(fleet)) => {
                    fleets.insert(fleet.to_string());
                }
                Ok(None) => {}
                Err(error) => return Err(format!("invalid Mycelium fleet scope: {error}")),
            }
        }
        if fleets.len() != 1 {
            return Err("Mycelium grant must carry exactly one fleet scope".into());
        }
        let fleet = fleets.into_iter().next().expect("one fleet");
        if tenant != fleet && tenant != format!("fleet:{fleet}") {
            return Err("mount tenant does not match the signed Mycelium fleet".into());
        }
        Ok(document)
    }

    fn resource(namespace: &str, path: &str) -> Result<String, String> {
        let namespace = namespace.trim_matches('/');
        if namespace.is_empty() {
            return Err("VFS namespace is empty".into());
        }
        let path = path.trim_matches('/');
        if path.is_empty() {
            return Ok(format!("vfs:desktop/{namespace}"));
        }
        if path
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
        {
            return Err("VFS path is not canonical".into());
        }
        Ok(format!("vfs:desktop/{namespace}/{path}"))
    }

    fn decide(
        &self,
        context: &AccessContext,
        operation: Operation,
        resource: &str,
    ) -> AccessDecision {
        let document = match self.load(context) {
            Ok(document) => document,
            Err(reason) => return AccessDecision::deny(reason),
        };
        let decision = document
            .grant
            .statement
            .resource_decision(resource, Self::now());
        if !decision.allowed {
            return AccessDecision::deny(decision.reason);
        }
        let role = decision.role.unwrap_or_default();
        if !role_allows(&role, operation) {
            return AccessDecision::deny(format!(
                "Mycelium role {role:?} does not allow {}",
                operation.as_str()
            ));
        }
        AccessDecision {
            allowed: true,
            effective_role: Some(role),
            source: decision.source.or(Some(document.grant.signer)),
            reason: "mycelium-resource-grant".into(),
        }
    }
}

fn role_allows(role: &str, operation: Operation) -> bool {
    match role {
        // Canonical resource-grant roles are intentionally small. Unknown
        // roles deny rather than silently becoming a write capability.
        "viewer" => matches!(operation, Operation::List | Operation::Read),
        "editor" | "owner" => true,
        _ => false,
    }
}

impl VfsAuthorizer for MyceliumGrantAuthorizer {
    fn authorize_path(&self, request: &PathAccessRequest<'_>) -> AccessDecision {
        match Self::resource(&request.context.namespace, request.path) {
            Ok(resource) => self.decide(request.context, request.operation, &resource),
            Err(reason) => AccessDecision::deny(reason),
        }
    }

    fn authorize_content(&self, request: &ContentAccessRequest<'_>) -> AccessDecision {
        if request.paths.is_empty() {
            return AccessDecision::deny("no path names the requested content id");
        }
        let mut last = AccessDecision::deny("no readable path names the requested content id");
        for path in request.paths {
            match Self::resource(&request.context.namespace, path) {
                Ok(resource) => {
                    last = self.decide(request.context, Operation::Read, &resource);
                    if last.allowed {
                        return last;
                    }
                }
                Err(reason) => last = AccessDecision::deny(reason),
            }
        }
        last
    }

    fn authorize_snapshot(&self, request: &SnapshotAccessRequest<'_>) -> AccessDecision {
        match Self::resource(&request.context.namespace, "") {
            Ok(resource) => self.decide(request.context, Operation::Write, &resource),
            Err(reason) => AccessDecision::deny(reason),
        }
    }
}

/// Whether `path` is a file this process can read, for host-side diagnostics.
#[must_use]
pub fn grant_path_is_readable(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|metadata| metadata.is_file())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use mycelium_peer_protocol::{AccessStatement, UnixId};
    use std::collections::BTreeMap;
    use tempfile::TempDir;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7; 32])
    }

    fn issuer() -> String {
        key()
            .verifying_key()
            .as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn statement(principal: &str, fleet: &str, not_after: u64) -> AccessStatement {
        AccessStatement::Grant {
            grant_id: "vfs-grant".into(),
            principal: principal.into(),
            serial: 1,
            roles: vec!["jupyter".into(), "operator".into()],
            scopes: vec![format!("fleet:{fleet}")],
            unix_users: vec!["avery".into()],
            unix_ids: BTreeMap::from([(
                "avery".into(),
                UnixId {
                    uid: 4001,
                    gid: 4001,
                },
            )]),
            ssh_public_keys: vec![],
            oidc_audiences: vec![],
            oidc_ssh_key_exchange: false,
            resource_roles: BTreeMap::from([
                ("vfs:desktop/fpl".into(), "viewer".into()),
                ("vfs:desktop/fpl/notes/".into(), "viewer".into()),
                ("vfs:desktop/fpl/work/".into(), "editor".into()),
            ]),
            not_before: 1,
            not_after,
        }
    }

    fn document(statement: AccessStatement, revocations: Vec<AccessRecord>) -> Vec<u8> {
        let grant = AccessRecord::sign(&key(), statement).unwrap();
        serde_json::to_vec(&serde_json::json!({
            "grant": grant,
            "revocations": revocations,
        }))
        .unwrap()
    }

    fn write_document(
        statement: AccessStatement,
        revocations: Vec<AccessRecord>,
    ) -> (TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("grant.json");
        fs::write(&path, document(statement, revocations)).unwrap();
        (dir, path)
    }

    fn context() -> AccessContext {
        AccessContext::remote("oidc:https://sso.fpl.dev#alice", "fleet:fpl", "fpl")
            .with_workload("jupyter")
    }

    fn path_request<'a>(
        context: &'a AccessContext,
        path: &'a str,
        operation: Operation,
    ) -> PathAccessRequest<'a> {
        PathAccessRequest {
            operation,
            path,
            context,
        }
    }

    #[test]
    fn signed_resource_grant_allows_only_the_scoped_path_and_operation() {
        let (_dir, path) = write_document(
            statement("oidc:https://sso.fpl.dev#alice", "fpl", 4_000_000_000),
            vec![],
        );
        let authorizer = MyceliumGrantAuthorizer::new(&path, [issuer()]).unwrap();
        let context = context();
        assert!(
            authorizer
                .authorize_path(&path_request(&context, "notes/a.txt", Operation::Read))
                .allowed
        );
        assert!(
            authorizer
                .authorize_path(&path_request(&context, "work/a.txt", Operation::Read))
                .allowed
        );
        assert!(
            authorizer
                .authorize_path(&path_request(&context, "work/a.txt", Operation::Write))
                .allowed
        );
        assert!(
            !authorizer
                .authorize_path(&path_request(&context, "other/a.txt", Operation::Read))
                .allowed
        );
    }

    #[test]
    fn revocation_and_expiry_take_effect_on_the_next_request() {
        let (_dir, path) = write_document(
            statement("oidc:https://sso.fpl.dev#alice", "fpl", 4_000_000_000),
            vec![],
        );
        let authorizer = MyceliumGrantAuthorizer::new(&path, [issuer()]).unwrap();
        let context = context();
        assert!(
            authorizer
                .authorize_path(&path_request(&context, "notes/a.txt", Operation::Read))
                .allowed
        );
        let revocation = AccessRecord::sign(
            &key(),
            AccessStatement::Revoke {
                revocation_id: "revoke-1".into(),
                grant_id: Some("vfs-grant".into()),
                principal: None,
                serial: None,
                revoked_at: 1,
                reason: "test".into(),
            },
        )
        .unwrap();
        fs::write(
            &path,
            document(
                statement("oidc:https://sso.fpl.dev#alice", "fpl", 4_000_000_000),
                vec![revocation],
            ),
        )
        .unwrap();
        let denied =
            authorizer.authorize_path(&path_request(&context, "notes/a.txt", Operation::Read));
        assert!(!denied.allowed);
        assert!(denied.reason.contains("revoked"), "{}", denied.reason);

        let (_expired_dir, expired_path) = write_document(
            statement("oidc:https://sso.fpl.dev#alice", "fpl", 1),
            vec![],
        );
        let expired = MyceliumGrantAuthorizer::new(&expired_path, [issuer()]).unwrap();
        assert!(
            !expired
                .authorize_path(&path_request(&context, "notes/a.txt", Operation::Read))
                .allowed
        );
    }

    #[test]
    fn principal_fleet_workload_and_issuer_are_all_required() {
        let (_dir, path) = write_document(
            statement("oidc:https://sso.fpl.dev#alice", "fpl", 4_000_000_000),
            vec![],
        );
        let authorizer = MyceliumGrantAuthorizer::new(&path, [issuer()]).unwrap();
        let wrong_principal =
            AccessContext::remote("oidc:https://sso.fpl.dev#bob", "fleet:fpl", "fpl")
                .with_workload("jupyter");
        assert!(
            !authorizer
                .authorize_path(&path_request(
                    &wrong_principal,
                    "notes/a.txt",
                    Operation::Read
                ))
                .allowed
        );
        let wrong_fleet =
            AccessContext::remote("oidc:https://sso.fpl.dev#alice", "fleet:home", "fpl")
                .with_workload("jupyter");
        assert!(
            !authorizer
                .authorize_path(&path_request(&wrong_fleet, "notes/a.txt", Operation::Read))
                .allowed
        );
        let wrong_workload =
            AccessContext::remote("oidc:https://sso.fpl.dev#alice", "fleet:fpl", "fpl")
                .with_workload("other");
        assert!(
            !authorizer
                .authorize_path(&path_request(
                    &wrong_workload,
                    "notes/a.txt",
                    Operation::Read
                ))
                .allowed
        );
        let local = AccessContext::local("fpl");
        assert!(
            !authorizer
                .authorize_path(&path_request(&local, "notes/a.txt", Operation::Read))
                .allowed
        );
        let unknown_issuer = MyceliumGrantAuthorizer::new(&path, ["00".repeat(32)]).unwrap();
        assert!(
            !unknown_issuer
                .authorize_path(&path_request(&context(), "notes/a.txt", Operation::Read))
                .allowed
        );
    }

    #[test]
    fn content_is_authorized_by_its_naming_paths_not_by_a_cid_or_unix_id() {
        let (_dir, path) = write_document(
            statement("oidc:https://sso.fpl.dev#alice", "fpl", 4_000_000_000),
            vec![],
        );
        let authorizer = MyceliumGrantAuthorizer::new(&path, [issuer()]).unwrap();
        let context = context();
        let cid = crate::ContentId::from_bytes(b"bytes");
        let allowed = authorizer.authorize_content(&ContentAccessRequest {
            content_id: &cid,
            paths: &["notes/a.txt".into()],
            context: &context,
        });
        assert!(allowed.allowed);
        let denied = authorizer.authorize_content(&ContentAccessRequest {
            content_id: &cid,
            paths: &["other/a.txt".into()],
            context: &context,
        });
        assert!(!denied.allowed);
        let no_paths = authorizer.authorize_content(&ContentAccessRequest {
            content_id: &cid,
            paths: &[],
            context: &context,
        });
        assert!(!no_paths.allowed);
    }

    #[test]
    fn missing_or_malformed_authority_is_offline_denial() {
        let (_dir, path) = write_document(
            statement("oidc:https://sso.fpl.dev#alice", "fpl", 4_000_000_000),
            vec![],
        );
        let authorizer = MyceliumGrantAuthorizer::new(&path, [issuer()]).unwrap();
        fs::remove_file(&path).unwrap();
        let context = context();
        assert!(
            !authorizer
                .authorize_path(&path_request(&context, "notes/a.txt", Operation::Read))
                .allowed
        );
    }

    #[test]
    fn same_signed_unix_id_in_another_fleet_is_not_cross_fleet_identity() {
        let (_dir, path) = write_document(
            statement("oidc:https://sso.fpl.dev#alice", "fpl", 4_000_000_000),
            vec![],
        );
        let mut home = statement("oidc:https://sso.fpl.dev#bob", "home", 4_000_000_000);
        if let AccessStatement::Grant {
            scopes,
            resource_roles,
            unix_ids,
            ..
        } = &mut home
        {
            *scopes = vec!["fleet:home".into()];
            resource_roles.clear();
            resource_roles.insert("vfs:desktop/home/".into(), "viewer".into());
            // Deliberately the same signed UID/GID as the fpl grant.
            assert_eq!(unix_ids["avery"].uid, 4001);
        }
        let (_home_dir, home_path) = write_document(home, vec![]);
        let fpl = MyceliumGrantAuthorizer::new(&path, [issuer()]).unwrap();
        let home = MyceliumGrantAuthorizer::new(&home_path, [issuer()]).unwrap();
        let alice = context();
        let bob = AccessContext::remote("oidc:https://sso.fpl.dev#bob", "fleet:home", "home")
            .with_workload("jupyter");
        assert!(
            fpl.authorize_path(&path_request(&alice, "notes/a.txt", Operation::Read))
                .allowed
        );
        assert!(
            home.authorize_path(&path_request(&bob, "notes/a.txt", Operation::Read))
                .allowed
        );
        assert!(
            !fpl.authorize_path(&path_request(&bob, "notes/a.txt", Operation::Read))
                .allowed
        );
        assert!(
            !home
                .authorize_path(&path_request(&alice, "notes/a.txt", Operation::Read))
                .allowed
        );
    }

    #[test]
    fn a_team_scope_without_a_resource_selector_does_not_grant_vfs_access() {
        let mut grant = statement("oidc:https://sso.fpl.dev#alice", "fpl", 4_000_000_000);
        if let AccessStatement::Grant {
            scopes,
            resource_roles,
            ..
        } = &mut grant
        {
            scopes.push("team:operators".into());
            resource_roles.clear();
        }
        let (_dir, path) = write_document(grant, vec![]);
        let authorizer = MyceliumGrantAuthorizer::new(&path, [issuer()]).unwrap();
        assert!(
            !authorizer
                .authorize_path(&path_request(&context(), "notes/a.txt", Operation::Read))
                .allowed
        );
    }

    #[test]
    fn snapshot_write_requires_editor_scope() {
        let (_dir, path) = write_document(
            statement("oidc:https://sso.fpl.dev#alice", "fpl", 4_000_000_000),
            vec![],
        );
        let authorizer = MyceliumGrantAuthorizer::new(&path, [issuer()]).unwrap();
        let context = context();
        let session = crate::SyncCursor::default();
        assert!(
            !authorizer
                .authorize_snapshot(&SnapshotAccessRequest {
                    context: &context,
                    session: "s",
                    watermark: &session,
                    entries: 1,
                })
                .allowed
        );
    }
}
