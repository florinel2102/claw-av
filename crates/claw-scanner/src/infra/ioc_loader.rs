// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    error::{ClawError, Result},
    infra::{
        filesystem,
        signature_database::{Sha256SignatureRecord, SignatureDatabase, SignatureSource},
    },
};
use std::{fs, path::Path};

#[derive(Debug, Clone)]
pub struct IocDatabase(SignatureDatabase);

impl IocDatabase {
    pub fn from_signature_database(database: SignatureDatabase) -> Self {
        Self(database)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let normalized_path = filesystem::normalize_file_path(path)?;
        let contents = fs::read_to_string(&normalized_path).map_err(|source| ClawError::Io {
            path: normalized_path.clone(),
            source,
        })?;
        let mut sha256_records = Vec::new();

        for (index, line) in contents.lines().enumerate() {
            let Some(normalized_hash) = normalize_ioc_line(line) else {
                continue;
            };

            if !is_valid_sha256(&normalized_hash) {
                return Err(ClawError::InvalidIocEntry {
                    path: normalized_path,
                    line: index + 1,
                    value: normalized_hash,
                });
            }

            sha256_records.push(Sha256SignatureRecord::new(
                normalized_path.display().to_string(),
                normalized_hash,
                index + 1,
            ));
        }

        Ok(Self(SignatureDatabase::from_sha256_records(
            SignatureSource::new(normalized_path.display().to_string()),
            sha256_records,
        )))
    }

    pub fn contains_sha256(&self, hash: &str) -> bool {
        self.0.contains_sha256(hash)
    }

    pub fn find_sha256(&self, hash: &str) -> Option<&Sha256SignatureRecord> {
        self.0.find_sha256(hash)
    }

    pub fn source_path(&self) -> &str {
        self.0.source_path()
    }

    pub fn sha256_signatures(&self) -> &[Sha256SignatureRecord] {
        self.0.sha256_signatures()
    }

    pub fn as_signature_database(&self) -> &SignatureDatabase {
        &self.0
    }

    pub fn into_signature_database(self) -> SignatureDatabase {
        self.0
    }
}

fn normalize_ioc_line(line: &str) -> Option<String> {
    let candidate = line.split('#').next().unwrap_or_default().trim();

    if candidate.is_empty() {
        None
    } else {
        Some(candidate.to_ascii_lowercase())
    }
}

fn is_valid_sha256(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
}
