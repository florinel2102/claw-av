// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    error::{ClawError, Result},
    infra::key_store::MasterKey,
};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use std::path::Path;

pub(super) const CONTAINER_MAGIC: &[u8; 6] = b"CLAWQ1";
pub(super) const NONCE_SIZE: usize = 12;
pub(super) const SHA256_HEX_LEN: usize = 64;
pub(super) const ARTIFACT_ID_LEN_SIZE: usize = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ContainerHeader {
    pub artifact_id: String,
    pub original_size: u64,
    pub original_sha256: String,
}

pub(super) fn build_aad(header: &ContainerHeader) -> Vec<u8> {
    format!(
        "{}:{}:{}:{}",
        std::str::from_utf8(CONTAINER_MAGIC).unwrap_or("CLAWQ1"),
        header.artifact_id,
        header.original_size,
        header.original_sha256.to_ascii_lowercase()
    )
    .into_bytes()
}

pub(super) fn validate_sha256_hex(path: &Path, value: &str) -> Result<()> {
    if value.len() == SHA256_HEX_LEN && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Ok(());
    }

    Err(ClawError::QuarantineFormat {
        path: path.to_path_buf(),
        message: format!("invalid SHA-256 value '{value}' in quarantine container"),
    })
}

pub(super) fn validate_artifact_id(path: &Path, artifact_id: &str) -> Result<()> {
    if artifact_id.is_empty() {
        return Err(ClawError::QuarantineFormat {
            path: path.to_path_buf(),
            message: String::from("artifact id cannot be empty in quarantine container"),
        });
    }

    Ok(())
}

pub(super) fn build_cipher(key: &MasterKey, path: &Path) -> Result<ChaCha20Poly1305> {
    ChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| ClawError::QuarantineFormat {
        path: path.to_path_buf(),
        message: String::from("invalid quarantine encryption key length"),
    })
}
