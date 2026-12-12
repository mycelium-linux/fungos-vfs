//! Durable storage capability and placement policy.
//!
//! This is policy, not a second registry and not a second CAS. It consumes
//! capability observations produced by the existing node/service lease
//! machinery and the existing replica configuration. A filesystem RAID array,
//! or several arrays on one node, is one failure domain. A mounted NAS is only
//! independent when its observed backing identity and failure domain differ.
//!
//! R2 is one optional provider. NAS-only and mixed NAS/R2 policies are both
//! first class; no policy silently promotes an object-store destination.

use serde::{Deserialize, Serialize};

use crate::{ContentId, StorageProfile};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageKind {
    /// Physical or software RAID, or a plain local filesystem. One node/site
    /// is one failure domain regardless of how many arrays it exports.
    Raid,
    /// A mounted NAS volume with an observed backing identity.
    Nas,
    /// A directly attached single disk. Also one node/site failure domain.
    LocalDisk,
    /// R2 or another object-store provider. Optional.
    ObjectStore,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageHealth {
    Healthy,
    Degraded,
    Full,
    Offline,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageCapability {
    pub node_id: String,
    pub site: String,
    /// The observed backing/failure domain. Never inferred from a mount path
    /// alone.
    pub failure_domain: String,
    pub kind: StorageKind,
    pub profile: StorageProfile,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub reserved_bytes: u64,
    pub health: StorageHealth,
    /// For a mount: filesystem/backing identity observed at admission. A path
    /// that loses its mount must fail closed rather than write underneath it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mounted_identity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_scrub_ms: Option<i64>,
}

impl StorageCapability {
    #[must_use]
    pub fn headroom(&self) -> u64 {
        self.free_bytes.saturating_sub(self.reserved_bytes)
    }

    #[must_use]
    pub fn usable(&self, bytes: u64) -> bool {
        matches!(
            self.health,
            StorageHealth::Healthy | StorageHealth::Degraded
        ) && self.profile.counts_for_durability()
            && self.headroom() >= bytes
    }

    /// RAID and local disks collapse to node/site. A mounted NAS is independent
    /// only by its observed failure domain and backing identity.
    #[must_use]
    pub fn independence_key(&self) -> String {
        match self.kind {
            StorageKind::Raid | StorageKind::LocalDisk => format!("{}:{}", self.site, self.node_id),
            StorageKind::Nas => format!(
                "nas:{}:{}",
                self.failure_domain,
                self.mounted_identity.as_deref().unwrap_or("unknown")
            ),
            StorageKind::ObjectStore => format!("object:{}:{}", self.failure_domain, self.node_id),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlacementMode {
    NasOnly,
    /// NAS first, but an object store may be used when explicitly allowed.
    MixedNasObject,
    /// Existing durable replicas, with R2 optional.
    ExistingDurable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlacementPolicy {
    pub mode: PlacementMode,
    pub allow_object_store: bool,
    pub min_replicas: usize,
    pub min_failure_domains: usize,
}

impl Default for PlacementPolicy {
    fn default() -> Self {
        Self {
            mode: PlacementMode::NasOnly,
            allow_object_store: false,
            min_replicas: 1,
            min_failure_domains: 1,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Placement {
    pub node_id: String,
    pub site: String,
    pub failure_domain: String,
    pub independence_key: String,
    pub kind: StorageKind,
    pub profile: StorageProfile,
}

/// Select durable destinations. Object-store destinations are eligible only
/// when the policy explicitly allows them. The result never contains two
/// placements with the same independence key.
pub fn plan_placements(
    capabilities: &[StorageCapability],
    bytes: u64,
    policy: &PlacementPolicy,
) -> Result<Vec<Placement>, String> {
    if policy.min_replicas == 0 || policy.min_failure_domains == 0 {
        return Err("placement requires at least one replica and one failure domain".into());
    }
    let mut candidates: Vec<&StorageCapability> = capabilities
        .iter()
        .filter(|cap| cap.usable(bytes))
        .filter(|cap| match policy.mode {
            PlacementMode::NasOnly => cap.kind == StorageKind::Nas,
            PlacementMode::MixedNasObject => {
                cap.kind == StorageKind::Nas
                    || (policy.allow_object_store && cap.kind == StorageKind::ObjectStore)
            }
            PlacementMode::ExistingDurable => {
                cap.kind != StorageKind::ObjectStore || policy.allow_object_store
            }
        })
        .collect();
    candidates.sort_by_key(|cap| {
        let class = match cap.kind {
            StorageKind::Nas => 0,
            StorageKind::Raid | StorageKind::LocalDisk => 1,
            StorageKind::ObjectStore => 2,
        };
        (
            class,
            std::cmp::Reverse(cap.headroom()),
            cap.node_id.clone(),
        )
    });
    let mut chosen = Vec::new();
    let mut domains = std::collections::BTreeSet::new();
    for cap in candidates {
        let key = cap.independence_key();
        if !domains.insert(key.clone()) {
            continue;
        }
        chosen.push(Placement {
            node_id: cap.node_id.clone(),
            site: cap.site.clone(),
            failure_domain: cap.failure_domain.clone(),
            independence_key: key,
            kind: cap.kind,
            profile: cap.profile,
        });
        if chosen.len() >= policy.min_replicas && domains.len() >= policy.min_failure_domains {
            break;
        }
    }
    if chosen.len() < policy.min_replicas {
        return Err(format!(
            "insufficient durable destinations: need {}, found {}",
            policy.min_replicas,
            chosen.len()
        ));
    }
    if domains.len() < policy.min_failure_domains {
        return Err(format!(
            "insufficient independent failure domains: need {}, found {}",
            policy.min_failure_domains,
            domains.len()
        ));
    }
    Ok(chosen)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinPolicy {
    pub content_id: ContentId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub min_independent_receipts: usize,
    pub allow_object_store: bool,
    pub authorized_actor: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadbackReceipt {
    pub content_id: ContentId,
    pub destination: String,
    pub storage_domain: String,
    pub verified: bool,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backing_identity: Option<String>,
}

impl ReadbackReceipt {
    /// A receipt is independent only when it verifies exact bytes and its
    /// storage domain is not the local domain.
    #[must_use]
    pub fn independent_of(&self, local_domain: &str) -> bool {
        self.verified
            && !self.storage_domain.trim().is_empty()
            && self.storage_domain != local_domain
            && self.bytes > 0
    }
}

pub fn has_independent_receipts(
    pin: &PinPolicy,
    receipts: &[ReadbackReceipt],
    local_domain: &str,
) -> bool {
    receipts
        .iter()
        .filter(|r| r.content_id == pin.content_id && r.independent_of(local_domain))
        .count()
        >= pin.min_independent_receipts
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScrubReport {
    pub checked: usize,
    pub verified: usize,
    pub missing: Vec<String>,
    pub corrupt: Vec<String>,
    pub repaired: usize,
    pub unrepaired: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScrubObject {
    pub content_id: ContentId,
    pub destination: String,
    pub present: bool,
    pub digest_matches: bool,
}

/// Scrub is deliberately a plan: the caller performs the existing replica
/// `fetch`/`put` operations and records receipts. This never invents a second
/// repair store.
#[must_use]
pub fn plan_scrub(objects: &[ScrubObject]) -> ScrubReport {
    let mut report = ScrubReport {
        checked: objects.len(),
        verified: 0,
        missing: Vec::new(),
        corrupt: Vec::new(),
        repaired: 0,
        unrepaired: Vec::new(),
    };
    for object in objects {
        if !object.present {
            report.missing.push(object.destination.clone());
            continue;
        }
        if !object.digest_matches {
            report.corrupt.push(object.destination.clone());
            continue;
        }
        report.verified += 1;
    }
    report
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnpinRequest {
    pub content_id: ContentId,
    pub path: Option<String>,
    pub actor: String,
    pub reason: String,
    pub authorized: bool,
}

#[must_use]
pub fn authorize_unpin(request: &UnpinRequest, allowed_actors: &[String]) -> Result<(), String> {
    if !request.authorized {
        return Err("unpin requires explicit authorization".into());
    }
    if request.actor.trim().is_empty() || !allowed_actors.iter().any(|a| a == &request.actor) {
        return Err("unpin actor is not authorized".into());
    }
    if request.reason.trim().is_empty() {
        return Err("unpin requires an audit reason".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cap(
        kind: StorageKind,
        node: &str,
        site: &str,
        domain: &str,
        free: u64,
    ) -> StorageCapability {
        StorageCapability {
            node_id: node.into(),
            site: site.into(),
            failure_domain: domain.into(),
            kind,
            profile: StorageProfile::Durable,
            total_bytes: 1000,
            free_bytes: free,
            reserved_bytes: 100,
            health: StorageHealth::Healthy,
            mounted_identity: Some(format!("fs:{domain}")),
            last_scrub_ms: None,
        }
    }

    #[test]
    fn raid_arrays_on_one_node_are_one_failure_domain() {
        let caps = [
            cap(StorageKind::Raid, "node-a", "site-a", "md0", 500),
            cap(StorageKind::Raid, "node-a", "site-a", "md1", 500),
            cap(StorageKind::Nas, "nas-b", "site-b", "nas-b", 500),
        ];
        let plan = plan_placements(
            &caps,
            100,
            &PlacementPolicy {
                mode: PlacementMode::ExistingDurable,
                allow_object_store: false,
                min_replicas: 2,
                min_failure_domains: 2,
            },
        )
        .unwrap();
        assert_eq!(plan.len(), 2);
        assert_eq!(plan[0].kind, StorageKind::Nas);
        assert_ne!(plan[0].independence_key, plan[1].independence_key);
        assert!(plan.iter().filter(|p| p.kind == StorageKind::Raid).count() <= 1);
    }

    #[test]
    fn nas_only_excludes_object_store_and_honors_headroom() {
        let caps = [
            cap(StorageKind::Nas, "nas", "site", "nas-1", 500),
            cap(StorageKind::ObjectStore, "r2", "wnam", "r2", 500),
            cap(StorageKind::Nas, "small", "site2", "nas-2", 50),
        ];
        let plan = plan_placements(&caps, 100, &PlacementPolicy::default()).unwrap();
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].kind, StorageKind::Nas);
        assert!(
            plan_placements(
                &caps,
                100,
                &PlacementPolicy {
                    mode: PlacementMode::NasOnly,
                    allow_object_store: true,
                    min_replicas: 2,
                    min_failure_domains: 2
                }
            )
            .is_err()
        );
    }

    #[test]
    fn mixed_policy_uses_r2_only_when_explicitly_allowed() {
        let caps = [
            cap(StorageKind::Nas, "nas", "site", "nas-1", 500),
            cap(StorageKind::ObjectStore, "r2", "wnam", "r2", 500),
        ];
        let policy = PlacementPolicy {
            mode: PlacementMode::MixedNasObject,
            allow_object_store: false,
            min_replicas: 2,
            min_failure_domains: 2,
        };
        assert!(plan_placements(&caps, 100, &policy).is_err());
        let policy = PlacementPolicy {
            allow_object_store: true,
            ..policy
        };
        let plan = plan_placements(&caps, 100, &policy).unwrap();
        assert_eq!(
            plan.iter().map(|p| p.kind).collect::<Vec<_>>(),
            vec![StorageKind::Nas, StorageKind::ObjectStore]
        );
    }

    #[test]
    fn independent_receipt_requires_verified_nonlocal_domain() {
        let cid = ContentId("blake3:abc".into());
        let pin = PinPolicy {
            content_id: cid.clone(),
            path: Some("x".into()),
            min_independent_receipts: 1,
            allow_object_store: false,
            authorized_actor: "owner".into(),
        };
        let local = ReadbackReceipt {
            content_id: cid.clone(),
            destination: "local".into(),
            storage_domain: "local".into(),
            verified: true,
            bytes: 3,
            backing_identity: None,
        };
        assert!(!has_independent_receipts(&pin, &[local], "local"));
        let remote = ReadbackReceipt {
            content_id: cid.clone(),
            destination: "nas".into(),
            storage_domain: "nas-site".into(),
            verified: true,
            bytes: 3,
            backing_identity: Some("fs".into()),
        };
        assert!(has_independent_receipts(&pin, &[remote], "local"));
    }

    #[test]
    fn scrub_and_unpin_are_fail_closed() {
        let cid = ContentId("blake3:abc".into());
        let report = plan_scrub(&[
            ScrubObject {
                content_id: cid.clone(),
                destination: "ok".into(),
                present: true,
                digest_matches: true,
            },
            ScrubObject {
                content_id: cid.clone(),
                destination: "missing".into(),
                present: false,
                digest_matches: false,
            },
            ScrubObject {
                content_id: cid,
                destination: "corrupt".into(),
                present: true,
                digest_matches: false,
            },
        ]);
        assert_eq!(report.verified, 1);
        assert_eq!(report.missing, vec!["missing"]);
        assert_eq!(report.corrupt, vec!["corrupt"]);
        let request = UnpinRequest {
            content_id: ContentId("blake3:abc".into()),
            path: None,
            actor: "owner".into(),
            reason: "retired".into(),
            authorized: false,
        };
        assert!(authorize_unpin(&request, &["owner".into()]).is_err());
        let request = UnpinRequest {
            authorized: true,
            ..request
        };
        assert!(authorize_unpin(&request, &["owner".into()]).is_ok());
        assert!(authorize_unpin(&request, &["other".into()]).is_err());
    }
}
