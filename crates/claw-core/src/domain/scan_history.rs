// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::{ScanIssueKind, UtcTimestamp, Verdict};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanHistoryIndex {
    pub version: u32,
    pub scan_count: u64,
    pub unique_hash_count: u64,
    pub last_scan_id: Option<String>,
    pub last_scanned_at: Option<UtcTimestamp>,
}

impl Default for ScanHistoryIndex {
    fn default() -> Self {
        Self {
            version: 1,
            scan_count: 0,
            unique_hash_count: 0,
            last_scan_id: None,
            last_scanned_at: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanHistoryEvent {
    pub scan_id: String,
    pub scanned_at: UtcTimestamp,
    pub target_path: PathBuf,
    pub recursive: bool,
    pub report_type: ScanHistoryReportType,
    pub files: Vec<ScanHistoryFileRecord>,
    pub issues: Vec<ScanHistoryIssueRecord>,
    pub summary: ScanHistorySummary,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanHistoryReportType {
    SingleFile,
    Directory,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ScanHistorySummary {
    pub total_files: usize,
    pub files_with_findings: usize,
    pub batch_findings: usize,
    pub total_score: u64,
    pub highest_score: u32,
    pub skipped: usize,
    pub errors: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanHistoryFileRecord {
    pub sha256: String,
    pub path: PathBuf,
    pub size: u64,
    pub verdict: Verdict,
    pub total_score: u32,
    pub detector_ids: Vec<String>,
    pub finding_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanHistoryIssueRecord {
    pub path: PathBuf,
    pub kind: ScanIssueKind,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanHistoryHashEntry {
    pub sha256: String,
    pub first_seen: UtcTimestamp,
    pub last_seen: UtcTimestamp,
    pub observation_count: u64,
    pub latest_verdict: Verdict,
    pub latest_score: u32,
    pub latest_size: u64,
    pub latest_detector_ids: Vec<String>,
    pub latest_finding_ids: Vec<String>,
    pub last_scan_id: String,
    pub path_history: Vec<ScanHistoryPathRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScanHistoryPathRecord {
    pub path: PathBuf,
    pub is_virtual: bool,
    pub first_seen: UtcTimestamp,
    pub last_seen: UtcTimestamp,
    pub observations: u64,
}
