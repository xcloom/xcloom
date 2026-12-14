//! Canonical SHA-256 hex digest helpers shared across XCLoom workspace crates.

use sha2::{Digest, Sha256};

/// Return the lowercase 64-character hex SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

#[cfg(test)]
#[path = "hash_tests.rs"]
mod tests;
