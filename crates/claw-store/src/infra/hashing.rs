// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use sha2::{Digest, Sha256};

pub fn hash_bytes_sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}
