// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureSource {
    path: String,
}

impl SignatureSource {
    pub fn new(path: impl Into<String>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &str {
        &self.path
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sha256SignatureRecord {
    source_path: String,
    sha256: String,
    source_line: usize,
}

impl Sha256SignatureRecord {
    pub fn new(
        source_path: impl Into<String>,
        sha256: impl Into<String>,
        source_line: usize,
    ) -> Self {
        Self {
            source_path: source_path.into(),
            sha256: sha256.into(),
            source_line,
        }
    }

    pub fn source_path(&self) -> &str {
        &self.source_path
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    pub fn source_line(&self) -> usize {
        self.source_line
    }
}

#[derive(Debug, Clone)]
pub struct SignatureDatabase {
    source: SignatureSource,
    sha256_records: Vec<Sha256SignatureRecord>,
    sha256_index: HashMap<String, usize>,
}

impl SignatureDatabase {
    pub fn from_sha256_records(
        source: SignatureSource,
        sha256_records: Vec<Sha256SignatureRecord>,
    ) -> Self {
        let mut deduplicated_records = Vec::new();
        let mut sha256_index = HashMap::new();

        for record in sha256_records {
            if sha256_index.contains_key(record.sha256()) {
                continue;
            }

            let record_index = deduplicated_records.len();
            sha256_index.insert(record.sha256().to_owned(), record_index);
            deduplicated_records.push(record);
        }

        Self {
            source,
            sha256_records: deduplicated_records,
            sha256_index,
        }
    }

    pub fn contains_sha256(&self, hash: &str) -> bool {
        self.find_sha256(hash).is_some()
    }

    pub fn find_sha256(&self, hash: &str) -> Option<&Sha256SignatureRecord> {
        let normalized_hash = hash.to_ascii_lowercase();
        let record_index = self.sha256_index.get(&normalized_hash)?;

        self.sha256_records.get(*record_index)
    }

    pub fn source_path(&self) -> &str {
        self.source.path()
    }

    pub fn sha256_signatures(&self) -> &[Sha256SignatureRecord] {
        &self.sha256_records
    }
}
