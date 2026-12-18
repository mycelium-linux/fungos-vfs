use serde::{Deserialize, Serialize};
use sha2::{Digest as ShaDigest, Sha256};

use crate::VfsError;

/// A whole-content identity. Provider locators such as IPFS CIDs are not the
/// primary key; they live outside the VFS namespace.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ContentId(pub String);

impl ContentId {
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self(format!("blake3:{}", blake3::hash(bytes).to_hex()))
    }

    pub fn parse(value: &str) -> Result<Self, VfsError> {
        let Some(hex) = value.strip_prefix("blake3:") else {
            return Err(VfsError::InvalidContentId(value.into()));
        };
        if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(VfsError::InvalidContentId(value.into()));
        }
        Ok(Self(format!("blake3:{}", hex.to_ascii_lowercase())))
    }

    pub fn hex(&self) -> &str {
        self.0.strip_prefix("blake3:").unwrap_or(&self.0)
    }
}

impl std::fmt::Display for ContentId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A content digest supplied by a caller, in any algorithm the VFS indexes.
///
/// The canonical namespace key is still [`ContentId`] (BLAKE3). SHA-256 is a
/// verified lookup index over those blobs, never a second identity: resolving a
/// SHA-256 yields the same BLAKE3 content id the namespace already names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DigestAlgorithm {
    Blake3,
    Sha256,
}

impl DigestAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blake3 => "blake3",
            Self::Sha256 => "sha256",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentDigest {
    pub algorithm: DigestAlgorithm,
    pub hex: String,
}

impl ContentDigest {
    pub fn parse(value: &str) -> Result<Self, VfsError> {
        let trimmed = value.trim();
        let lower = trimmed.to_ascii_lowercase();
        let (algorithm, hex) = if lower.starts_with("blake3:") {
            (DigestAlgorithm::Blake3, &trimmed[7..])
        } else if lower.starts_with("sha256:") {
            (DigestAlgorithm::Sha256, &trimmed[7..])
        } else if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
            // A bare 64-hex digest is how workers usually report SHA-256.
            (DigestAlgorithm::Sha256, trimmed)
        } else {
            return Err(VfsError::InvalidContentId(value.into()));
        };
        if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(VfsError::InvalidContentId(value.into()));
        }
        Ok(Self {
            algorithm,
            hex: hex.to_ascii_lowercase(),
        })
    }

    pub fn canonical(&self) -> String {
        format!("{}:{}", self.algorithm.as_str(), self.hex)
    }

    pub fn content_id(&self) -> Option<ContentId> {
        (self.algorithm == DigestAlgorithm::Blake3)
            .then(|| ContentId(format!("blake3:{}", self.hex)))
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
