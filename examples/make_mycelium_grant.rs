//! Test fixture: write one signed Mycelium grant document.
//!
//! This is deliberately an example, not a production issuer. It uses a fixed
//! test key so the FUSE authorization canary can mount a signed grant without a
//! live Mycelium daemon. The grant and revocation still go through the canonical
//! `mycelium-peer-protocol` signing and verification path.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use mycelium_peer_protocol::{AccessRecord, AccessStatement, UnixId};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let path = args
        .next()
        .ok_or("usage: make_mycelium_grant <path> [--revoke]")?;
    let revoke = args.any(|arg| arg == "--revoke");
    let key = SigningKey::from_bytes(&[7; 32]);
    let issuer: String = key
        .verifying_key()
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let statement = AccessStatement::Grant {
        grant_id: "fuse-canary".into(),
        principal: "oidc:https://sso.fpl.dev#alice".into(),
        serial: 1,
        roles: vec!["jupyter".into()],
        scopes: vec!["fleet:fpl".into()],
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
            ("vfs:desktop/fpl/".into(), "viewer".into()),
            ("vfs:desktop/fpl/work/".into(), "editor".into()),
        ]),
        not_before: 1,
        not_after: now + 3600,
    };
    let grant = AccessRecord::sign(&key, statement)?;
    let revocations = if revoke {
        vec![AccessRecord::sign(
            &key,
            AccessStatement::Revoke {
                revocation_id: "fuse-canary-revoked".into(),
                grant_id: Some("fuse-canary".into()),
                principal: None,
                serial: None,
                revoked_at: 1,
                reason: "canary".into(),
            },
        )?]
    } else {
        vec![]
    };
    std::fs::write(
        &path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "grant": grant,
            "revocations": revocations,
        }))?,
    )?;
    println!("{issuer}");
    Ok(())
}
