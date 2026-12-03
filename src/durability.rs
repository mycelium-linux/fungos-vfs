//! Read-only VFS durability metadata.
//!
//! The verdict is computed here, next to the state it describes, so every
//! caller gets the same answer. A probe is a read-only `unibus.content`
//! availability question; this module only defines the seam. The transport
//! lives with the binary that owns the Unibus client.
//!
//! Rules version: [`VERDICT_RULES_VERSION`]. Changing the order or meaning of a
//! verdict is a version change, not an implementation detail.

use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

use crate::{ContentId, Hydration, NodeRole, Vfs, VfsError};

pub const VERDICT_RULES_VERSION: &str = "v1";
pub const PROBE_METHOD: &str = "unibus.content.available.v1";
pub const DURABILITY_CONFIG_FILE: &str = "durability.json";
pub const DEFAULT_PROBE_TIMEOUT_MS: u64 = 1_500;

/// One replica state in the response.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplicaState {
    Present,
    Placeholder,
    Absent,
    /// The node did not answer, or its answer could not be established.
    #[default]
    Unknown,
}

/// A read-only probe callback: one node, one content id, one answer.
pub type ProbeFn<'a> = dyn FnMut(&DurabilityNode, &ContentId) -> ProbeAnswer + 'a;

/// One node's answer about one content id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProbeAnswer {
    Present {
        pinned: bool,
    },
    Placeholder {
        pinned: bool,
    },
    Absent,
    /// The node failed, timed out, or answered something unusable. The string
    /// is a short human-readable reason for `verdict_reason`.
    Unknown(String),
}

/// One replica in a durability object.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Replica {
    pub node: String,
    pub role: String,
    pub state: ReplicaState,
    pub last_seen_ms: Option<i64>,
    /// Carried for the verdict, not exposed on the wire in v1.
    #[serde(skip)]
    pub pinned: bool,
    /// Whether this is the node serving the read.
    #[serde(skip)]
    pub local: bool,
}

/// A live lease. Expired leases are never returned.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LeaseView {
    pub owner: String,
    pub expires_at_ms: i64,
}

/// The durability object returned for one path.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Durability {
    pub path: String,
    pub content_id: String,
    pub hydration: String,
    pub pinned: bool,
    pub lease: Option<LeaseView>,
    pub serving_node: String,
    pub serving_role: String,
    pub replicas: Vec<Replica>,
    pub gc_reachable: bool,
    pub verdict: Verdict,
    pub verdict_reason: String,
    pub checked_at_ms: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Durable,
    Degraded,
    AtRisk,
    Unknown,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Durable => "durable",
            Self::Degraded => "degraded",
            Self::AtRisk => "at-risk",
            Self::Unknown => "unknown",
        }
    }
}

/// One node from the deployment's durability config.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DurabilityNode {
    pub name: String,
    /// `full` or `cache`. Defaults to `full`: a deployment that lists a node
    /// should have to say explicitly that it is only a cache.
    #[serde(default = "default_role")]
    pub role: String,
    /// The node whose VFS is being read. At most one is local; if none is
    /// marked, `serving_node` (or the host name) identifies it.
    #[serde(default)]
    pub local: bool,
    /// Unibus producer id to target. Defaults to `name`.
    #[serde(default)]
    pub destination: Option<String>,
}

fn default_role() -> String {
    "full".to_string()
}

impl DurabilityNode {
    pub fn full(&self) -> bool {
        !self.role.eq_ignore_ascii_case("cache")
    }

    pub fn probe_id(&self) -> &str {
        self.destination.as_deref().unwrap_or(&self.name)
    }
}

/// Deployment config for durability reads.
///
/// This is deliberately device-local (`<root>/.fungos/durability.json`), like
/// the replica list: which nodes a machine should ask is a deployment fact, not
/// something to discover at probe time. A node missing from this list is not
/// silently dropped; it is not part of the deployment.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DurabilityConfig {
    /// The local node's name in reports. Defaults to the VFS writer origin.
    #[serde(default)]
    pub serving_node: Option<String>,
    /// Every node the deployment knows, including the local one when it has a
    /// stable name.
    #[serde(default)]
    pub nodes: Vec<DurabilityNode>,
    #[serde(default = "default_timeout_ms")]
    pub probe_timeout_ms: u64,
    /// Unibus client config used by the full-probe command. Relative paths are
    /// resolved against the durability config file.
    #[serde(default)]
    pub unibus_config: Option<PathBuf>,
    /// Reserved for deployments that can prove a GC window. v1 does not invent
    /// a window; it uses the same reachable set that GC uses.
    #[serde(default)]
    pub gc_window_ms: Option<u64>,
}

fn default_timeout_ms() -> u64 {
    DEFAULT_PROBE_TIMEOUT_MS
}

impl Default for DurabilityConfig {
    fn default() -> Self {
        Self {
            serving_node: None,
            nodes: Vec::new(),
            probe_timeout_ms: DEFAULT_PROBE_TIMEOUT_MS,
            unibus_config: None,
            gc_window_ms: None,
        }
    }
}

impl DurabilityConfig {
    /// Load `<root>/.fungos/durability.json`, or the additive default (one
    /// local node, no remote nodes) when it does not exist.
    pub fn load(root: &Path) -> Result<Self, VfsError> {
        let path = config_path(root);
        if !path.exists() {
            return Ok(Self::default());
        }
        Self::from_path(&path)
    }

    pub fn from_path(path: &Path) -> Result<Self, VfsError> {
        let text = fs::read_to_string(path).map_err(VfsError::Io)?;
        let mut config: Self = serde_json::from_str(&text)
            .map_err(|error| VfsError::Config(format!("{}: {error}", path.display())))?;
        for node in &mut config.nodes {
            node.name = node.name.trim().to_string();
            node.role = node.role.trim().to_ascii_lowercase();
            if node.name.is_empty() {
                return Err(VfsError::Config(format!(
                    "{}: a durability node needs a name",
                    path.display()
                )));
            }
            if node.role != "full" && node.role != "cache" {
                return Err(VfsError::Config(format!(
                    "{}: node {} has role {:?}; expected full or cache",
                    path.display(),
                    node.name,
                    node.role
                )));
            }
        }
        if config.probe_timeout_ms == 0 || config.probe_timeout_ms > 60_000 {
            return Err(VfsError::Config(format!(
                "{}: probe_timeout_ms must be 1..=60000",
                path.display()
            )));
        }
        if let Some(unibus) = &config.unibus_config
            && unibus.is_relative()
        {
            config.unibus_config =
                Some(path.parent().unwrap_or_else(|| Path::new(".")).join(unibus));
        }
        Ok(config)
    }

    /// The config as it applies to this VFS: exactly one local node, and its
    /// role is the role the VFS was actually opened with.
    fn with_local(&self, vfs: &Vfs) -> (Self, String) {
        let mut config = self.clone();
        let serving = config
            .serving_node
            .clone()
            .filter(|name| !name.trim().is_empty())
            .unwrap_or_else(|| vfs.writer().origin.clone());
        let local_index = config
            .nodes
            .iter()
            .position(|node| node.local)
            .or_else(|| config.nodes.iter().position(|node| node.name == serving));
        match local_index {
            Some(index) => {
                config.nodes[index].local = true;
                config.nodes[index].name = serving.clone();
                config.nodes[index].role = vfs.role().to_string();
            }
            None => config.nodes.insert(
                0,
                DurabilityNode {
                    name: serving.clone(),
                    role: vfs.role().to_string(),
                    local: true,
                    destination: None,
                },
            ),
        }
        (config, serving)
    }
}

pub fn config_path(root: &Path) -> PathBuf {
    root.join(".fungos").join(DURABILITY_CONFIG_FILE)
}

/// Compute durability for one path.
///
/// `probe` is `None` for a local-only read. Each remote node then reports
/// `unknown`, because this node did not establish its state. That is the
/// intended answer: absence is never inferred from silence.
pub fn for_path(
    vfs: &Vfs,
    path: &str,
    config: &DurabilityConfig,
    mut probe: Option<&mut ProbeFn<'_>>,
) -> Result<Durability, VfsError> {
    let (config, serving_node) = config.with_local(vfs);
    let entry = vfs
        .file(path)?
        .ok_or_else(|| VfsError::NotFound(path.to_string()))?;
    let local_role = vfs.role();
    let started = now_ms();
    let mut last_probe = started;
    let mut unknown_reason: Option<String> = None;
    let mut replicas = Vec::with_capacity(config.nodes.len());

    for node in &config.nodes {
        let role = if node.local {
            local_role
        } else {
            parse_role(&node.role)
        };
        let role_name = role.to_string();
        let (state, last_seen_ms, pinned) = if node.local {
            let state = match entry.hydration {
                Hydration::Present => ReplicaState::Present,
                Hydration::Placeholder => ReplicaState::Placeholder,
            };
            (state, Some(started), entry.pinned)
        } else if let Some(probe) = probe.as_deref_mut() {
            let probed_at = now_ms();
            last_probe = last_probe.max(probed_at);
            match probe(node, &entry.content_id) {
                ProbeAnswer::Present { pinned } => (ReplicaState::Present, Some(probed_at), pinned),
                ProbeAnswer::Placeholder { pinned } => {
                    (ReplicaState::Placeholder, Some(probed_at), pinned)
                }
                ProbeAnswer::Absent => (ReplicaState::Absent, Some(probed_at), false),
                ProbeAnswer::Unknown(reason) => {
                    if node.full() {
                        unknown_reason.get_or_insert_with(|| {
                            format!("{} unreachable during probe: {reason}", node.name)
                        });
                    }
                    (ReplicaState::Unknown, None, false)
                }
            }
        } else {
            if node.full() {
                unknown_reason.get_or_insert_with(|| {
                    format!(
                        "replica probe skipped; {} state cannot be established",
                        node.name
                    )
                });
            }
            (ReplicaState::Unknown, None, false)
        };

        // Full nodes are always listed. A cache node is listed only when it
        // holds the content or a placeholder: a cache that never saw the bytes
        // is not a replica, and listing every cache would drown the answer.
        if !node.full()
            && role == NodeRole::Cache
            && state != ReplicaState::Present
            && state != ReplicaState::Placeholder
        {
            continue;
        }
        replicas.push(Replica {
            node: node.name.clone(),
            role: role_name,
            state,
            last_seen_ms,
            pinned,
            local: node.local,
        });
    }

    let gc_reachable = vfs.is_gc_reachable(&entry.content_id)?;
    let lease = vfs.active_lease(path)?.map(|lease| LeaseView {
        owner: lease.owner,
        expires_at_ms: lease.expires_at_ms,
    });
    let (verdict, verdict_reason) = verdict(
        &replicas,
        entry.hydration,
        entry.pinned,
        gc_reachable,
        &unknown_reason,
    );

    Ok(Durability {
        path: entry.path.clone(),
        content_id: entry.content_id.to_string(),
        hydration: entry.hydration.to_string(),
        pinned: entry.pinned,
        lease,
        serving_node,
        serving_role: local_role.to_string(),
        replicas,
        gc_reachable,
        verdict,
        verdict_reason,
        checked_at_ms: last_probe,
    })
}

fn parse_role(role: &str) -> NodeRole {
    if role.eq_ignore_ascii_case("cache") {
        NodeRole::Cache
    } else {
        NodeRole::Full
    }
}

fn verdict(
    replicas: &[Replica],
    hydration: Hydration,
    pinned: bool,
    gc_reachable: bool,
    unknown_reason: &Option<String>,
) -> (Verdict, String) {
    let full: Vec<&Replica> = replicas.iter().filter(|node| node.role == "full").collect();
    let present_full: Vec<&Replica> = full
        .iter()
        .copied()
        .filter(|node| node.state == ReplicaState::Present)
        .collect();
    let present_cache = replicas
        .iter()
        .any(|node| node.role == "cache" && node.state == ReplicaState::Present);

    // Unknown wins. A partial answer must not be presented as a count: two
    // present nodes and one silent node is not "durable", it is "two present,
    // one unknown".
    if let Some(reason) = unknown_reason {
        return (Verdict::Unknown, reason.clone());
    }

    if present_full.len() >= 2 {
        return (
            Verdict::Durable,
            format!("present on {} full nodes", present_full.len()),
        );
    }
    if present_full.len() == 1 && present_full[0].pinned {
        return (
            Verdict::Durable,
            format!(
                "present on 1 full node and pinned on {}",
                present_full[0].node
            ),
        );
    }
    if present_full.len() == 1 {
        // The local GC can only lose bytes this node holds. A local
        // placeholder with a remote full-node copy is degraded, not at-risk:
        // there is a provider that can hydrate it.
        if present_full[0].local && hydration == Hydration::Present && !pinned && !gc_reachable {
            return (
                Verdict::AtRisk,
                "present on 1 full node, unpinned, and not GC-reachable".to_string(),
            );
        }
        if hydration == Hydration::Placeholder {
            return (
                Verdict::Degraded,
                format!(
                    "placeholder locally; present on 1 full node ({})",
                    present_full[0].node
                ),
            );
        }
        return (
            Verdict::Degraded,
            format!(
                "present on 1 full node ({}) and not pinned",
                present_full[0].node
            ),
        );
    }
    if present_cache {
        return (Verdict::AtRisk, "present only on a cache node".to_string());
    }
    (
        Verdict::AtRisk,
        "no full node holds the content".to_string(),
    )
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Expect, NodeRole, Vfs};

    fn workspace() -> (tempfile::TempDir, Vfs) {
        let temp = tempfile::tempdir().unwrap();
        let cas = temp.path().join("cas");
        let vfs = Vfs::open_with(temp.path().join("root"), NodeRole::Full, Some(&cas)).unwrap();
        (temp, vfs)
    }

    fn node(name: &str, role: &str, local: bool) -> DurabilityNode {
        DurabilityNode {
            name: name.to_string(),
            role: role.to_string(),
            local,
            destination: None,
        }
    }

    fn config(nodes: Vec<DurabilityNode>) -> DurabilityConfig {
        DurabilityConfig {
            serving_node: Some("studio".to_string()),
            nodes,
            ..DurabilityConfig::default()
        }
    }

    #[test]
    fn two_present_full_nodes_are_durable() {
        let (_temp, mut vfs) = workspace();
        let entry = vfs
            .put("artifacts/a.txt", b"hello", "text/plain", Expect::Any)
            .unwrap();
        let config = config(vec![
            node("studio", "full", true),
            node("agora", "full", false),
        ]);
        let mut probe = |node: &DurabilityNode, id: &ContentId| {
            assert_eq!(id, &entry.content_id);
            if node.name == "agora" {
                ProbeAnswer::Present { pinned: false }
            } else {
                unreachable!("the local node is not probed")
            }
        };
        let value = for_path(&vfs, "artifacts/a.txt", &config, Some(&mut probe)).unwrap();
        assert_eq!(value.verdict, Verdict::Durable);
        assert_eq!(value.verdict_reason, "present on 2 full nodes");
        assert_eq!(value.replicas.len(), 2);
        assert_eq!(value.serving_node, "studio");
        assert_eq!(value.serving_role, "full");
        assert!(value.gc_reachable);
        assert!(value.lease.is_none());
    }

    #[test]
    fn one_present_full_node_and_a_pin_is_durable() {
        let (_temp, mut vfs) = workspace();
        vfs.put("a.txt", b"hello", "text/plain", Expect::Any)
            .unwrap();
        vfs.set_pinned("a.txt", true).unwrap();
        let config = config(vec![node("studio", "full", true)]);
        let value = for_path(&vfs, "a.txt", &config, None).unwrap();
        assert_eq!(value.verdict, Verdict::Durable);
        assert!(value.verdict_reason.contains("pinned"));
    }

    #[test]
    fn one_present_full_node_without_a_pin_is_degraded() {
        let (_temp, mut vfs) = workspace();
        vfs.put("a.txt", b"hello", "text/plain", Expect::Any)
            .unwrap();
        let config = config(vec![node("studio", "full", true)]);
        let value = for_path(&vfs, "a.txt", &config, None).unwrap();
        assert_eq!(value.verdict, Verdict::Degraded);
        assert!(value.verdict_reason.contains("1 full node"));
    }

    #[test]
    fn a_placeholder_with_a_remote_present_full_node_is_degraded() {
        let (_temp, mut vfs) = workspace();
        let content_id = ContentId::from_bytes(b"hello");
        vfs.register_placeholder("a.txt", content_id, 5, "text/plain")
            .unwrap();
        let config = config(vec![
            node("studio", "full", true),
            node("agora", "full", false),
        ]);
        let mut probe = |_: &DurabilityNode, _: &ContentId| ProbeAnswer::Present { pinned: false };
        let value = for_path(&vfs, "a.txt", &config, Some(&mut probe)).unwrap();
        assert_eq!(value.hydration, "placeholder");
        assert_eq!(value.verdict, Verdict::Degraded);
        assert!(value.verdict_reason.contains("placeholder"));
    }

    #[test]
    fn a_silent_full_node_makes_the_answer_unknown() {
        let (_temp, mut vfs) = workspace();
        vfs.put("a.txt", b"hello", "text/plain", Expect::Any)
            .unwrap();
        let config = config(vec![
            node("studio", "full", true),
            node("agora", "full", false),
        ]);
        let mut probe = |_: &DurabilityNode, _: &ContentId| ProbeAnswer::Unknown("timeout".into());
        let value = for_path(&vfs, "a.txt", &config, Some(&mut probe)).unwrap();
        assert_eq!(value.verdict, Verdict::Unknown);
        assert!(value.verdict_reason.contains("agora"));
        assert!(value.verdict_reason.contains("timeout"));
        assert_eq!(
            value
                .replicas
                .iter()
                .find(|r| r.node == "agora")
                .unwrap()
                .state,
            ReplicaState::Unknown
        );
    }

    #[test]
    fn a_skipped_probe_does_not_invent_absence() {
        let (_temp, mut vfs) = workspace();
        vfs.put("a.txt", b"hello", "text/plain", Expect::Any)
            .unwrap();
        let config = config(vec![
            node("studio", "full", true),
            node("agora", "full", false),
        ]);
        let value = for_path(&vfs, "a.txt", &config, None).unwrap();
        assert_eq!(value.verdict, Verdict::Unknown);
        assert!(value.verdict_reason.contains("probe skipped"));
        assert_eq!(
            value
                .replicas
                .iter()
                .find(|r| r.node == "agora")
                .unwrap()
                .state,
            ReplicaState::Unknown
        );
    }

    #[test]
    fn an_unknown_cache_node_does_not_make_the_answer_unknown() {
        let (_temp, mut vfs) = workspace();
        vfs.put("a.txt", b"hello", "text/plain", Expect::Any)
            .unwrap();
        let config = config(vec![
            node("studio", "full", true),
            node("laptop", "cache", false),
        ]);
        let mut probe = |node: &DurabilityNode, _: &ContentId| {
            assert_eq!(node.name, "laptop");
            ProbeAnswer::Unknown("timeout".into())
        };
        let value = for_path(&vfs, "a.txt", &config, Some(&mut probe)).unwrap();
        assert_eq!(value.verdict, Verdict::Degraded);
        assert!(
            value
                .replicas
                .iter()
                .all(|replica| replica.node != "laptop"),
            "an unknown cache with no content is not listed"
        );
    }

    #[test]
    fn a_cache_only_copy_is_at_risk() {
        let temp = tempfile::tempdir().unwrap();
        let cas = temp.path().join("cas");
        let mut vfs =
            Vfs::open_with(temp.path().join("cache"), NodeRole::Cache, Some(&cas)).unwrap();
        vfs.put("a.txt", b"hello", "text/plain", Expect::Any)
            .unwrap_err();
        // A cache cannot author a write. Register a placeholder and then a
        // present copy through the normal hydration path so the state is real.
        vfs.register_placeholder("a.txt", ContentId::from_bytes(b"hello"), 5, "text/plain")
            .unwrap();
        vfs.hydrate("a.txt", b"hello").unwrap();
        let config = config(vec![node("laptop", "cache", true)]);
        let value = for_path(&vfs, "a.txt", &config, None).unwrap();
        assert_eq!(value.verdict, Verdict::AtRisk);
        assert_eq!(value.replicas.len(), 1);
        assert_eq!(value.replicas[0].role, "cache");
    }

    #[test]
    fn a_live_lease_is_reported_and_an_expired_one_is_not() {
        let (_temp, mut vfs) = workspace();
        vfs.put("a.txt", b"hello", "text/plain", Expect::Any)
            .unwrap();
        let config = config(vec![node("studio", "full", true)]);
        vfs.lease("a.txt", "reader", 60_000).unwrap();
        let value = for_path(&vfs, "a.txt", &config, None).unwrap();
        let lease = value.lease.expect("live lease");
        assert_eq!(lease.owner, "reader");
        assert!(lease.expires_at_ms > now_ms());
    }

    #[test]
    fn config_parses_roles_and_resolves_a_relative_unibus_path() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("durability.json");
        fs::write(
            &path,
            r#"{
              "serving_node": "studio",
              "unibus_config": "unibus.json",
              "nodes": [
                {"name": "studio", "role": "full", "local": true},
                {"name": "laptop", "role": "cache"}
              ]
            }"#,
        )
        .unwrap();
        let config = DurabilityConfig::from_path(&path).unwrap();
        assert_eq!(config.serving_node.as_deref(), Some("studio"));
        assert_eq!(config.nodes[0].role, "full");
        assert_eq!(config.nodes[1].role, "cache");
        assert_eq!(config.unibus_config, Some(temp.path().join("unibus.json")));
    }

    #[test]
    fn config_rejects_an_unknown_role() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("durability.json");
        fs::write(&path, r#"{"nodes":[{"name":"x","role":"primary"}]}"#).unwrap();
        assert!(matches!(
            DurabilityConfig::from_path(&path),
            Err(VfsError::Config(_))
        ));
    }
}
