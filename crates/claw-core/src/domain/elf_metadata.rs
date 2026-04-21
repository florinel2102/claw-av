// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::{ElfSegment, ElfSource};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ElfMetadata {
    pub source: ElfSource,
    pub class: String,
    pub endianness: String,
    pub architecture: String,
    pub file_type: String,
    pub entry_point: u64,
    pub interpreter: Option<String>,
    pub has_section_headers: bool,
    pub section_count: usize,
    pub segments: Vec<ElfSegment>,
    pub needed_libraries: Vec<String>,
}
