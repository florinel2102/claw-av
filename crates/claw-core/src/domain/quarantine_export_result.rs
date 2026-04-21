// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuarantineExportResult {
    pub artifact_id: String,
    pub export_directory: PathBuf,
    pub artifact_path: PathBuf,
    pub manifest_path: PathBuf,
}
