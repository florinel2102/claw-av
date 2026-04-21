// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::{Finding, UtcTimestamp, Verdict};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuarantineEntry {
    pub artifact_id: String,
    pub status: QuarantineEntryStatus,
    pub original_path: PathBuf,
    pub original_name: String,
    pub original_extension: Option<String>,
    pub original_size: u64,
    pub quarantined_path: PathBuf,
    pub sha256: String,
    pub stored_at: UtcTimestamp,
    pub restored_at: Option<UtcTimestamp>,
    pub deleted_at: Option<UtcTimestamp>,
    pub total_score: u32,
    pub verdict: Verdict,
    pub detector_snapshot: QuarantineDetectorSnapshot,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_rescan: Option<QuarantineRescanSnapshot>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineEntryStatus {
    Active,
    Restored,
    Deleted,
}

impl fmt::Display for QuarantineEntryStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Active => write!(f, "active"),
            Self::Restored => write!(f, "restored"),
            Self::Deleted => write!(f, "deleted"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuarantineDetectorSnapshot {
    pub finding_count: usize,
    pub detector_ids: Vec<String>,
    pub finding_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuarantineRescanSnapshot {
    pub rescanned_at: UtcTimestamp,
    pub verdict: Verdict,
    pub total_score: u32,
    pub detector_ids: Vec<String>,
    pub finding_ids: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineAuditAction {
    Restored,
    Exported,
    Deleted,
    Rescanned,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuarantineAuditEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor_id: Option<u64>,
    pub artifact_id: String,
    pub action: QuarantineAuditAction,
    pub observed_at: UtcTimestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}
