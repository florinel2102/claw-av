// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::UtcTimestamp;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SandboxEventKind {
    ApiCall,
    Syscall,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxTraceEvent {
    pub timestamp_ms: u128,
    pub kind: SandboxEventKind,
    pub target: String,
    pub arguments: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxStopReason {
    Completed,
    BudgetTimeout,
    BudgetStepLimit,
    BudgetMemoryLimit,
    EventLimitReached,
    EngineError,
}

impl Default for SandboxStopReason {
    fn default() -> Self {
        Self::Completed
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxTrace {
    pub events: Vec<SandboxTraceEvent>,
    pub event_limit: usize,
    pub dropped_event_count: usize,
    pub stop_reason: SandboxStopReason,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxTraceRecord {
    pub scan_id: String,
    pub sha256: String,
    pub recorded_at: UtcTimestamp,
    pub trace: SandboxTrace,
}
