//! Bounded proof: authorized readback of cache content through the real VFS API.
//!
//! The prior failure was `fungos-vfs get --role cache <path>`: `get` is
//! namespace-path based, and the cache is stored separately keyed by content id.
//! The correct seam is `Vfs::content` + `authorize_content`:
//!   * cache-only content has bytes but no namespace path -> authorization
//!     fails closed ("not named by any path");
//!   * registering a placeholder names the content id in the namespace;
//!   * `content_authorized` then enforces the authorizer and reads the bytes.
//!
//! Usage: cache_readback <root> <cas> <content-id> [output-file]
use fungos_vfs::{
    AccessContext, ContentId, DenyAllAuthorizer, LocalOwnerAuthorizer, NodeRole, Vfs,
};
use serde_json::json;

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let root = args.next().expect("root");
    let cas = args.next().expect("cas");
    let cid = ContentId::parse(&args.next().expect("content-id"))?;
    let output = args.next();

    let mut vfs = Vfs::open_with(&root, NodeRole::Full, Some(std::path::Path::new(&cas)))?;
    let entry = vfs
        .cache_entries()?
        .into_iter()
        .find(|entry| entry.content_id == cid)
        .ok_or_else(|| anyhow::anyhow!("content id is not a cache entry"))?;

    // 1. Bytes are readable by id, independent of any path.
    let direct = vfs.content(&cid)?;

    // 2. Before a namespace path names it, authorization fails closed.
    let namespace = std::path::Path::new(&root)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "root".to_string());
    let ctx = AccessContext::local(namespace);
    let before = vfs.authorize_content(&cid, &ctx, &LocalOwnerAuthorizer);
    let before_denied = before.is_err();

    // 3. Name the content id with a unique placeholder, then authorize.
    if vfs.paths_naming_content(&cid)?.is_empty() {
        let hex = cid.to_string().split(':').nth(1).unwrap_or("object").to_string();
        vfs.register_placeholder(
            &format!("cache/readback/{hex}"),
            cid.clone(),
            entry.size,
            "application/octet-stream",
        )?;
    }
    let deny = vfs.authorize_content(&cid, &ctx, &DenyAllAuthorizer).is_err();
    let authorized = vfs.content_authorized(&cid, &ctx, &LocalOwnerAuthorizer)?;
    if let Some(output) = &output {
        std::fs::write(output, &authorized)?;
    }

    println!(
        "{}",
        json!({
            "content_id": cid.to_string(),
            "cache_path_label": entry.path,
            "size": entry.size,
            "direct_bytes": direct.len(),
            "authorized_bytes": authorized.len(),
            "bytes_equal": direct == authorized,
            "authorize_before_path_denied": before_denied,
            "deny_all_denied": deny,
            "authorized": true,
            "output": output,
        })
    );
    Ok(())
}
