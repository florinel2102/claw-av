// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::error::{ClawError, Result};
use sha2::{Digest, Sha256};
use std::{fs::File, io::BufReader, io::Read, path::Path};

pub fn hash_file_sha256(path: &Path) -> Result<String> {
    let file = File::open(path).map_err(|source| ClawError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    let mut reader = BufReader::with_capacity(1024 * 64, file);
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 1024 * 64];

    loop {
        let n = reader.read(&mut buffer).map_err(|source| ClawError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }

    Ok(format!("{:x}", hasher.finalize()))
}

pub fn hash_bytes_sha256(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}
