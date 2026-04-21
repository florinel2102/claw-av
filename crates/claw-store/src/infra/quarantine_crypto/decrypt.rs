// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    error::{ClawError, Result},
    infra::{hashing, key_store::MasterKey},
};
use chacha20poly1305::{Nonce, aead::Aead};
use std::{fs, path::Path};

use super::shared::{
    ARTIFACT_ID_LEN_SIZE, CONTAINER_MAGIC, ContainerHeader, NONCE_SIZE, SHA256_HEX_LEN, build_aad,
    build_cipher, validate_artifact_id, validate_sha256_hex,
};

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
    path: &'a Path,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8], path: &'a Path) -> Self {
        Self { data, pos: 0, path }
    }

    fn read_exact(&mut self, len: usize, message: &str) -> Result<&'a [u8]> {
        let end = self.pos.saturating_add(len);
        if end > self.data.len() {
            return Err(ClawError::QuarantineFormat {
                path: self.path.to_path_buf(),
                message: message.to_owned(),
            });
        }

        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u16_be(&mut self, message: &str) -> Result<u16> {
        let bytes = self.read_exact(ARTIFACT_ID_LEN_SIZE, message)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn read_u64_be(&mut self, message: &str) -> Result<u64> {
        let bytes = self.read_exact(std::mem::size_of::<u64>(), message)?;
        let mut value = [0u8; std::mem::size_of::<u64>()];
        value.copy_from_slice(bytes);
        Ok(u64::from_be_bytes(value))
    }

    fn remaining(&self) -> &'a [u8] {
        &self.data[self.pos..]
    }
}

/// Decrypts a stored container and writes the original artifact bytes to disk.
pub(crate) fn decrypt_container_to_path(
    container_path: &Path,
    destination: &Path,
    expected_artifact_id: &str,
    expected_sha256: &str,
    key: &MasterKey,
) -> Result<()> {
    let plaintext = decrypt_container(
        container_path,
        expected_artifact_id,
        expected_sha256,
        key,
        true,
    )?;
    fs::write(destination, plaintext).map_err(|source| ClawError::Io {
        path: destination.to_path_buf(),
        source,
    })
}

/// Parses the lightweight header without touching the encrypted payload.
pub(crate) fn read_container_header(path: &Path) -> Result<ContainerHeader> {
    let bytes = fs::read(path).map_err(|source| ClawError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let (header, _, _) = parse_container(&bytes, path)?;
    Ok(header)
}

/// Verifies that the container header and payload still match the database entry.
pub(crate) fn verify_container(
    container_path: &Path,
    expected_artifact_id: &str,
    expected_sha256: &str,
    key: &MasterKey,
) -> Result<()> {
    let _ = decrypt_container(
        container_path,
        expected_artifact_id,
        expected_sha256,
        key,
        true,
    )?;
    Ok(())
}

fn decrypt_container(
    container_path: &Path,
    expected_artifact_id: &str,
    expected_sha256: &str,
    key: &MasterKey,
    verify_sha256: bool,
) -> Result<Vec<u8>> {
    let bytes = fs::read(container_path).map_err(|source| ClawError::Io {
        path: container_path.to_path_buf(),
        source,
    })?;
    let (header, nonce_bytes, ciphertext) = parse_container(&bytes, container_path)?;

    if header.artifact_id != expected_artifact_id {
        return Err(ClawError::QuarantineIntegrity {
            artifact_id: expected_artifact_id.to_owned(),
            message: format!(
                "stored container artifact id mismatch (expected {}, got {})",
                expected_artifact_id, header.artifact_id
            ),
        });
    }

    if !header.original_sha256.eq_ignore_ascii_case(expected_sha256) {
        return Err(ClawError::QuarantineIntegrity {
            artifact_id: expected_artifact_id.to_owned(),
            message: format!(
                "stored container SHA-256 mismatch (expected {}, got {})",
                expected_sha256, header.original_sha256
            ),
        });
    }

    let cipher = build_cipher(key, container_path)?;
    let aad = build_aad(&header);
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            chacha20poly1305::aead::Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| ClawError::QuarantineIntegrity {
            artifact_id: expected_artifact_id.to_owned(),
            message: String::from("stored artifact failed authenticated decryption"),
        })?;

    if plaintext.len() as u64 != header.original_size {
        return Err(ClawError::QuarantineIntegrity {
            artifact_id: expected_artifact_id.to_owned(),
            message: format!(
                "stored artifact size mismatch (expected {}, got {})",
                header.original_size,
                plaintext.len()
            ),
        });
    }

    if verify_sha256 {
        let actual_sha256 = hashing::hash_bytes_sha256(&plaintext);
        if !actual_sha256.eq_ignore_ascii_case(expected_sha256) {
            return Err(ClawError::QuarantineIntegrity {
                artifact_id: expected_artifact_id.to_owned(),
                message: format!(
                    "stored artifact SHA-256 mismatch (expected {}, got {})",
                    expected_sha256, actual_sha256
                ),
            });
        }
    }

    Ok(plaintext)
}

fn parse_container<'a>(
    bytes: &'a [u8],
    path: &'a Path,
) -> Result<(ContainerHeader, [u8; NONCE_SIZE], &'a [u8])> {
    let minimum_len =
        CONTAINER_MAGIC.len() + NONCE_SIZE + std::mem::size_of::<u64>() + SHA256_HEX_LEN + 2;

    if bytes.len() < minimum_len {
        return Err(ClawError::QuarantineFormat {
            path: path.to_path_buf(),
            message: String::from("container is too small"),
        });
    }

    let mut cursor = Cursor::new(bytes, path);
    let magic = cursor.read_exact(CONTAINER_MAGIC.len(), "container is missing magic bytes")?;

    if magic != CONTAINER_MAGIC {
        return Err(ClawError::QuarantineFormat {
            path: path.to_path_buf(),
            message: String::from("invalid quarantine container magic"),
        });
    }

    let mut nonce = [0u8; NONCE_SIZE];
    nonce.copy_from_slice(cursor.read_exact(NONCE_SIZE, "container is missing nonce bytes")?);
    let original_size = cursor.read_u64_be("container is missing original size field")?;

    let original_sha256 = std::str::from_utf8(
        cursor.read_exact(SHA256_HEX_LEN, "container is missing SHA-256 field")?,
    )
    .map_err(|_| ClawError::QuarantineFormat {
        path: path.to_path_buf(),
        message: String::from("container SHA-256 field is not valid UTF-8"),
    })?
    .to_owned();
    validate_sha256_hex(path, &original_sha256)?;

    let artifact_id_len =
        cursor.read_u16_be("container is missing artifact id length field")? as usize;

    let artifact_id = std::str::from_utf8(
        cursor.read_exact(artifact_id_len, "container is missing artifact id field")?,
    )
    .map_err(|_| ClawError::QuarantineFormat {
        path: path.to_path_buf(),
        message: String::from("container artifact id is not valid UTF-8"),
    })?
    .to_owned();
    validate_artifact_id(path, &artifact_id)?;

    let ciphertext = cursor.remaining();
    if ciphertext.is_empty() {
        return Err(ClawError::QuarantineFormat {
            path: path.to_path_buf(),
            message: String::from("container is missing encrypted payload bytes"),
        });
    }

    let header = ContainerHeader {
        artifact_id,
        original_size,
        original_sha256,
    };
    Ok((header, nonce, ciphertext))
}
