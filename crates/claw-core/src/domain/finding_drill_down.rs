// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::{
    EngineConfidence, Finding, ScanHistoryFileRecord, ScanHistoryReportType, UtcTimestamp,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FindingDrillDown {
    pub scan_id: String,
    pub scanned_at: UtcTimestamp,
    pub target_path: PathBuf,
    pub report_type: ScanHistoryReportType,
    pub file: ScanHistoryFileRecord,
    pub finding: Finding,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub engine_confidence: Vec<EngineConfidence>,
}
