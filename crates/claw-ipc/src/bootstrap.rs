// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::event::{IpcJobSummary, IpcRuntimeHealth};
use claw_core::domain::{DashboardSummary, ScanHistoryIndex, UtcTimestamp};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IpcBootstrapCapability {
    FirstRunSetup,
    PolicySettings,
    RuntimeHealth,
    DashboardSummary,
    HistorySearch,
    FindingDrillDown,
    QuarantineReview,
    EventStream,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct IpcQuarantineCounts {
    pub active: usize,
    pub restored: usize,
    pub deleted: usize,
    pub total: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpcBootstrapState {
    pub captured_at: UtcTimestamp,
    pub capabilities: Vec<IpcBootstrapCapability>,
    pub runtime_health: IpcRuntimeHealth,
    pub dashboard_summary: DashboardSummary,
    pub history_index: ScanHistoryIndex,
    pub recent_jobs: Vec<IpcJobSummary>,
    pub quarantine_counts: IpcQuarantineCounts,
}

pub fn bootstrap_capabilities() -> Vec<IpcBootstrapCapability> {
    vec![
        IpcBootstrapCapability::FirstRunSetup,
        IpcBootstrapCapability::PolicySettings,
        IpcBootstrapCapability::RuntimeHealth,
        IpcBootstrapCapability::DashboardSummary,
        IpcBootstrapCapability::HistorySearch,
        IpcBootstrapCapability::FindingDrillDown,
        IpcBootstrapCapability::QuarantineReview,
        IpcBootstrapCapability::EventStream,
    ]
}
