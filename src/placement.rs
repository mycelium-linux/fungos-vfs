//! Placement metadata for durable stores and transient hydration gateways.
//!
//! A gateway is capacity, not a replica. It may hold hot content and serve
//! bounded reads, but its lifetime is a lease and its copy must never be counted
//! toward durability. The only durable profiles here are explicitly marked
//! `StorageProfile::Durable`; everything transient is excluded from receipt
//! quorum.

use serde::{Deserialize, Serialize};

use crate::{ContentId, VfsError};

/// What a placement record contributes to durability.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageProfile {
    /// A durable store/replica. May count toward an independent receipt quorum.
    Durable,
    /// An ephemeral cloud hydration/upload gateway. Never a durability vote.
    TransientGateway,
}

impl StorageProfile {
    #[must_use]
    pub fn counts_for_durability(self) -> bool {
        matches!(self, Self::Durable)
    }
}

/// A discovery record for a same-tenant gateway or durable fallback.
///
/// `credential_ref` is a Geode reference, never a secret. A thin compute client
/// receives the endpoint and reference; it does not receive an object-store
/// access key.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GatewayServiceRecord {
    pub endpoint: String,
    pub zone: String,
    pub profile: StorageProfile,
    /// Exact tenants allowed to use this endpoint. No wildcard is inferred.
    pub tenants: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<String>,
    pub expires_at_ms: i64,
    pub capacity_bytes: u64,
    pub used_bytes: u64,
}

impl GatewayServiceRecord {
    #[must_use]
    pub fn authorized_for(&self, tenant: &str, now_ms: i64) -> bool {
        self.expires_at_ms > now_ms && self.tenants.iter().any(|allowed| allowed == tenant)
    }

    #[must_use]
    pub fn has_room(&self, bytes: u64) -> bool {
        self.used_bytes.saturating_add(bytes) <= self.capacity_bytes
    }

    #[must_use]
    pub fn is_transient(&self) -> bool {
        self.profile == StorageProfile::TransientGateway
    }
}

/// The endpoint a thin client should use, and why it is allowed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectedGateway {
    pub endpoint: String,
    pub zone: String,
    pub profile: StorageProfile,
    pub credential_ref: Option<String>,
}

/// Select an authorized gateway, preferring the client's zone.
///
/// Ordering is deliberate: same-zone transient gateway, any-zone transient
/// gateway, then an authorized durable fallback. A transient record is never
/// returned as a durable selection. Expired, unauthorized, and over-capacity
/// records are skipped.
pub fn select_gateway(
    records: &[GatewayServiceRecord],
    tenant: &str,
    zone: &str,
    requested_bytes: u64,
    now_ms: i64,
) -> Option<SelectedGateway> {
    let eligible = |record: &GatewayServiceRecord| {
        record.authorized_for(tenant, now_ms) && record.has_room(requested_bytes)
    };
    let mut same_zone_gateway = None;
    let mut any_zone_gateway = None;
    let mut durable = None;
    for record in records.iter().filter(|record| eligible(record)) {
        let selected = SelectedGateway {
            endpoint: record.endpoint.clone(),
            zone: record.zone.clone(),
            profile: record.profile,
            credential_ref: record.credential_ref.clone(),
        };
        if record.is_transient() {
            if record.zone == zone && same_zone_gateway.is_none() {
                same_zone_gateway = Some(selected);
            } else if any_zone_gateway.is_none() {
                any_zone_gateway = Some(selected);
            }
        } else if durable.is_none() {
            durable = Some(selected);
        }
    }
    same_zone_gateway.or(any_zone_gateway).or(durable)
}

/// Durable domains only. Transient gateways are deliberately absent.
#[must_use]
pub fn durable_storage_domains(records: &[GatewayServiceRecord]) -> Vec<String> {
    let mut domains: Vec<String> = records
        .iter()
        .filter(|record| record.profile.counts_for_durability())
        .map(|record| record.zone.clone())
        .collect();
    domains.sort();
    domains.dedup();
    domains
}

/// How an upload destination is classified.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UploadDestination {
    TransientGateway,
    IndependentObjectStore,
}

/// Lifecycle of one upload/readback journal entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum UploadState {
    Staged,
    Uploaded,
    ReadbackVerified,
    Failed,
}

/// One upload journal entry. `durable` is derived from an independent object
/// store readback, never from a local write or a transient gateway ACK.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UploadJournalEntry {
    pub content_id: ContentId,
    pub destination: String,
    pub destination_kind: UploadDestination,
    pub state: UploadState,
    pub staged_bytes: u64,
    pub readback_content_id: Option<ContentId>,
    pub readback_domain: Option<String>,
}

impl UploadJournalEntry {
    #[must_use]
    pub fn durable(&self) -> bool {
        self.destination_kind == UploadDestination::IndependentObjectStore
            && self.state == UploadState::ReadbackVerified
            && self.readback_content_id.as_ref() == Some(&self.content_id)
            && self
                .readback_domain
                .as_deref()
                .is_some_and(|domain| !domain.trim().is_empty())
    }
}

/// A small append-only journal used by a gateway/client to distinguish staging,
/// upload, and independent readback proof. A local-only upload leaves the entry
/// `Uploaded` and therefore not durable.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct UploadJournal {
    entries: Vec<UploadJournalEntry>,
}

impl UploadJournal {
    pub fn stage(
        &mut self,
        content_id: ContentId,
        destination: impl Into<String>,
        destination_kind: UploadDestination,
        staged_bytes: u64,
    ) {
        self.entries.push(UploadJournalEntry {
            content_id,
            destination: destination.into(),
            destination_kind,
            state: UploadState::Staged,
            staged_bytes,
            readback_content_id: None,
            readback_domain: None,
        });
    }

    pub fn uploaded(&mut self, content_id: &ContentId) -> Result<(), VfsError> {
        let entry = self
            .entries
            .iter_mut()
            .rev()
            .find(|entry| &entry.content_id == content_id && entry.state == UploadState::Staged)
            .ok_or_else(|| VfsError::NotFound(content_id.to_string()))?;
        entry.state = UploadState::Uploaded;
        Ok(())
    }

    pub fn readback_verified(
        &mut self,
        content_id: &ContentId,
        observed: &ContentId,
        domain: impl Into<String>,
    ) -> Result<(), VfsError> {
        let entry = self
            .entries
            .iter_mut()
            .rev()
            .find(|entry| &entry.content_id == content_id && entry.state == UploadState::Uploaded)
            .ok_or_else(|| VfsError::NotFound(content_id.to_string()))?;
        if observed != content_id {
            entry.state = UploadState::Failed;
            return Err(VfsError::InvalidContentId(observed.to_string()));
        }
        entry.readback_content_id = Some(observed.clone());
        entry.readback_domain = Some(domain.into());
        entry.state = UploadState::ReadbackVerified;
        Ok(())
    }

    #[must_use]
    pub fn durable(&self, content_id: &ContentId) -> bool {
        self.entries
            .iter()
            .any(|entry| &entry.content_id == content_id && entry.durable())
    }

    #[must_use]
    pub fn entries(&self) -> &[UploadJournalEntry] {
        &self.entries
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(
        endpoint: &str,
        zone: &str,
        profile: StorageProfile,
        tenants: &[&str],
        capacity: u64,
    ) -> GatewayServiceRecord {
        GatewayServiceRecord {
            endpoint: endpoint.into(),
            zone: zone.into(),
            profile,
            tenants: tenants.iter().map(|tenant| (*tenant).into()).collect(),
            credential_ref: Some(format!("geode://vfs/{endpoint}")),
            expires_at_ms: 2_000,
            capacity_bytes: capacity,
            used_bytes: 0,
        }
    }

    #[test]
    fn thin_client_prefers_authorized_same_zone_gateway_then_falls_back() {
        let records = vec![
            record(
                "gw-b",
                "zone-b",
                StorageProfile::TransientGateway,
                &["fleet:fpl"],
                100,
            ),
            record(
                "gw-a",
                "zone-a",
                StorageProfile::TransientGateway,
                &["fleet:fpl"],
                100,
            ),
            record(
                "durable",
                "zone-a",
                StorageProfile::Durable,
                &["fleet:fpl"],
                100,
            ),
        ];
        let selected = select_gateway(&records, "fleet:fpl", "zone-a", 50, 1_000).unwrap();
        assert_eq!(selected.endpoint, "gw-a");
        assert_eq!(selected.profile, StorageProfile::TransientGateway);
        assert!(selected.credential_ref.unwrap().starts_with("geode://"));
        assert!(select_gateway(&records, "personal:avery", "zone-a", 50, 1_000).is_none());
        // Two thin clients in the same authorized zone make the same choice.
        assert_eq!(
            select_gateway(&records, "fleet:fpl", "zone-a", 50, 1_000)
                .unwrap()
                .endpoint,
            "gw-a"
        );
        assert_eq!(
            select_gateway(&records, "fleet:fpl", "zone-a", 50, 1_000)
                .unwrap()
                .endpoint,
            "gw-a"
        );
        // Gateway loss/replacement: an authorized same-zone replacement wins.
        let replacement = record(
            "gw-a2",
            "zone-a",
            StorageProfile::TransientGateway,
            &["fleet:fpl"],
            100,
        );
        assert_eq!(
            select_gateway(
                &[records[2].clone(), replacement],
                "fleet:fpl",
                "zone-a",
                50,
                1_000
            )
            .unwrap()
            .endpoint,
            "gw-a2"
        );
        // If no transient gateway remains, the authorized durable endpoint is
        // usable and is not counted as a transient gateway.
        let durable_only = vec![records[2].clone()];
        assert_eq!(
            select_gateway(&durable_only, "fleet:fpl", "zone-a", 50, 1_000)
                .unwrap()
                .profile,
            StorageProfile::Durable
        );
    }

    #[test]
    fn expired_or_over_capacity_gateways_do_not_vote_or_serve() {
        let mut records = vec![record(
            "gw-a",
            "zone-a",
            StorageProfile::TransientGateway,
            &["fleet:fpl"],
            100,
        )];
        records[0].expires_at_ms = 999;
        records[0].used_bytes = 90;
        assert!(select_gateway(&records, "fleet:fpl", "zone-a", 20, 1_000).is_none());
        records[0].expires_at_ms = 2_000;
        records[0].used_bytes = 0;
        assert_eq!(
            select_gateway(&records, "fleet:fpl", "zone-a", 20, 1_000)
                .unwrap()
                .endpoint,
            "gw-a"
        );
        assert!(
            durable_storage_domains(&records).is_empty(),
            "transient gateways never count durable"
        );
        let durable = record(
            "durable",
            "zone-a",
            StorageProfile::Durable,
            &["fleet:fpl"],
            100,
        );
        assert_eq!(
            durable_storage_domains(&[durable]),
            vec!["zone-a".to_string()]
        );
    }

    #[test]
    fn upload_journal_distinguishes_local_ack_from_independent_readback() {
        let id = ContentId::from_bytes(b"payload");
        let mut journal = UploadJournal::default();
        journal.stage(
            id.clone(),
            "gateway-a",
            UploadDestination::TransientGateway,
            7,
        );
        journal.uploaded(&id).unwrap();
        journal.readback_verified(&id, &id, "gateway-zone").unwrap();
        assert!(!journal.durable(&id), "transient gateway is not durable");

        let mut object = UploadJournal::default();
        object.stage(
            id.clone(),
            "r2:backup",
            UploadDestination::IndependentObjectStore,
            7,
        );
        object.uploaded(&id).unwrap();
        object.readback_verified(&id, &id, "r2-zone-b").unwrap();
        assert!(object.durable(&id));
    }

    #[test]
    fn a_corrupt_readback_is_failed_not_durable() {
        let id = ContentId::from_bytes(b"payload");
        let wrong = ContentId::from_bytes(b"other");
        let mut journal = UploadJournal::default();
        journal.stage(
            id.clone(),
            "r2:backup",
            UploadDestination::IndependentObjectStore,
            7,
        );
        journal.uploaded(&id).unwrap();
        assert!(journal.readback_verified(&id, &wrong, "r2-zone-b").is_err());
        assert!(!journal.durable(&id));
        assert_eq!(journal.entries()[0].state, UploadState::Failed);
    }
}
