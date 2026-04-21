// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveKind {
    Zip,
}

impl ArchiveKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Zip => "ZIP archive",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArchiveMetadata {
    pub kind: ArchiveKind,
    pub entry_count: usize,
    pub encrypted_entry_count: usize,
}

impl ArchiveMetadata {
    pub const fn new(kind: ArchiveKind, entry_count: usize, encrypted_entry_count: usize) -> Self {
        Self {
            kind,
            entry_count,
            encrypted_entry_count,
        }
    }
}
