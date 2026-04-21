// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::{PeImport, PeResource, PeSection, PeSource, PeVersionInfo};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeMetadata {
    pub source: PeSource,
    pub format: String,
    pub architecture: String,
    pub timestamp: u32,
    pub entry_point: u32,
    pub has_resources: bool,
    pub resources: Vec<PeResource>,
    pub overlay_offset: Option<u32>,
    pub overlay_size: u32,
    pub version_info: Option<PeVersionInfo>,
    pub sections: Vec<PeSection>,
    pub imports: Vec<PeImport>,
}
