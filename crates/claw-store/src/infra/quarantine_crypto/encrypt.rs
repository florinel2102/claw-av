// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    error::{ClawError, Result},
    infra::key_store::MasterKey,
};
use chacha20poly1305::{Nonce, aead::Aead};
use rand::{RngCore, rngs::OsRng};
use std::{fs, path::Path};

use super::shared::{
    ARTIFACT_ID_LEN_SIZE, CONTAINER_MAGIC, ContainerHeader, NONCE_SIZE, SHA256_HEX_LEN, build_aad,
    build_cipher, validate_artifact_id, validate_sha256_hex,
};

struct HeaderWriter {
    data: Vec<u8>,
}

impl HeaderWriter {
    fn with_capacity(artifact_id_len: usize) -> Self {
        let capacity = CONTAINER_MAGIC.len()
            + NONCE_SIZE
            + std::mem::size_of::<u64>()
            + SHA256_HEX_LEN
            + ARTIFACT_ID_LEN_SIZE
            + artifact_id_len;
        Self {
            data: Vec::with_capacity(capacity),
        }
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        self.data.extend_from_slice(bytes);
    }

    fn write_u16_be(&mut self, value: u16) {
        self.data.extend_from_slice(&value.to_be_bytes());
    }

    fn write_u64_be(&mut self, value: u64) {
        self.data.extend_from_slice(&value.to_be_bytes());
    }

    fn finish(self) -> Vec<u8> {
        self.data
    }
}

impl ContainerHeader {
    fn encode(&self, nonce: [u8; NONCE_SIZE], path: &Path) -> Result<Vec<u8>> {
        validate_sha256_hex(path, &self.original_sha256)?;
        validate_artifact_id(path, &self.artifact_id)?;

        let artifact_id_bytes = self.artifact_id.as_bytes();
        let artifact_id_len =
            u16::try_from(artifact_id_bytes.len()).map_err(|_| ClawError::QuarantineFormat {
                path: path.to_path_buf(),
                message: String::from("artifact id is too large for quarantine container header"),
            })?;

        let mut writer = HeaderWriter::with_capacity(artifact_id_bytes.len());
        writer.write_bytes(CONTAINER_MAGIC);
        writer.write_bytes(&nonce);
        writer.write_u64_be(self.original_size);
        writer.write_bytes(self.original_sha256.as_bytes());
        writer.write_u16_be(artifact_id_len);
        writer.write_bytes(artifact_id_bytes);
        Ok(writer.finish())
    }
}

/// Encrypts a source artifact into a versioned quarantine container.
pub(crate) fn encrypt_file_to_container(
    source_path: &Path,
    destination: &Path,
    artifact_id: &str,
    original_sha256: &str,
    key: &MasterKey,
) -> Result<()> {
    validate_sha256_hex(source_path, original_sha256)?;
    validate_artifact_id(destination, artifact_id)?;

    let plaintext = fs::read(source_path).map_err(|source| ClawError::Io {
        path: source_path.to_path_buf(),
        source,
    })?;
    let original_size = plaintext.len() as u64;

    let mut nonce_bytes = [0u8; NONCE_SIZE];
    OsRng.fill_bytes(&mut nonce_bytes);

    let cipher = build_cipher(key, destination)?;
    let header = ContainerHeader {
        artifact_id: artifact_id.to_owned(),
        original_size,
        original_sha256: original_sha256.to_owned(),
    };
    let aad = build_aad(&header);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            chacha20poly1305::aead::Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| ClawError::QuarantineIntegrity {
            artifact_id: artifact_id.to_owned(),
            message: String::from("failed to encrypt quarantined artifact"),
        })?;

    let header_bytes = header.encode(nonce_bytes, destination)?;

    let mut container = Vec::with_capacity(header_bytes.len() + ciphertext.len());
    //let container = [header_bytes.as_slice(), &ciphertext].concat();

    container.extend_from_slice(&header_bytes);
    container.extend_from_slice(&ciphertext);

    fs::write(destination, container).map_err(|source| ClawError::Io {
        path: destination.to_path_buf(),
        source,
    })
}
