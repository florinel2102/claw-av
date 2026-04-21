// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::{DetectionFamily, UtcTimestamp};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DashboardSummary {
    pub generated_at: UtcTimestamp,
    pub window_days: usize,
    pub today: DashboardTodaySummary,
    pub findings_by_family: Vec<DashboardFamilySummary>,
    pub verdict_trend: Vec<DashboardVerdictTrendPoint>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct DashboardTodaySummary {
    pub scan_count: u64,
    pub file_count: u64,
    pub files_with_findings: u64,
    pub finding_count: u64,
    pub total_score: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_scan_at: Option<UtcTimestamp>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DashboardFamilySummary {
    pub family: DetectionFamily,
    pub finding_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DashboardVerdictTrendPoint {
    pub date: String,
    pub clean: u64,
    pub low_risk: u64,
    pub suspicious: u64,
    pub malicious: u64,
}
