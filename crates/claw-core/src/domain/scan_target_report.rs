// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::{BatchScanReport, ScanReport};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "report_type", content = "report", rename_all = "snake_case")]
pub enum ScanTargetReport {
    SingleFile(ScanReport),
    Directory(BatchScanReport),
}
