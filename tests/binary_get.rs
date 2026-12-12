//! `get` is a byte path. A carried Git bundle is binary; decoding it as UTF-8
//! turns every invalid byte into U+FFFD and leaves a bundle that verifies by
//! header but cannot be index-packed.

use std::{fs, process::Command};

#[test]
fn cli_get_returns_exact_binary_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("vfs");
    let cas = dir.path().join("cas");
    let input = dir.path().join("carried.bundle");
    let bytes = [
        0x23, 0x20, b'v', b'2', b' ', b'g', b'i', b't', b' ', b'b', b'u', b'n', b'd', b'l', b'e',
        b'\n', 0x00, 0xff, 0xef, 0xbf, 0xbd, 0x50, 0x41, 0x43, 0x4b,
    ];
    fs::write(&input, bytes).unwrap();

    let binary = env!("CARGO_BIN_EXE_fungos-vfs");
    let put = Command::new(binary)
        .arg("--root")
        .arg(&root)
        .arg("--cas")
        .arg(&cas)
        .arg("put")
        .arg(&input)
        .arg("git/project/worktrees/worker/carried.bundle")
        .arg("--media-type")
        .arg("application/vnd.git.bundle")
        .output()
        .unwrap();
    assert!(put.status.success(), "put failed: {:?}", put);

    let get = Command::new(binary)
        .arg("--root")
        .arg(&root)
        .arg("--cas")
        .arg(&cas)
        .arg("get")
        .arg("git/project/worktrees/worker/carried.bundle")
        .output()
        .unwrap();
    assert!(get.status.success(), "get failed: {:?}", get);
    assert_eq!(get.stdout, bytes, "get must return the exact content bytes");
}
