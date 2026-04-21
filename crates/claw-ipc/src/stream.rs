// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::event::{IpcJobLifecycleEvent, IpcRuntimeHealth};
use claw_core::domain::{SandboxEventKind, SandboxStopReason};
use claw_core::{ClawError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, path::PathBuf};

fn default_protocol_version() -> u16 {
    crate::IPC_PROTOCOL_VERSION
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcStreamEvent {
    JobLifecycle { event: IpcJobLifecycleEvent },
    ScanProgress { progress: IpcScanProgress },
    RuntimeHealth { health: IpcRuntimeHealth },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IpcStreamEnvelope {
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u16,
    pub sequence_id: u64,
    pub event: IpcStreamEvent,
}

impl IpcStreamEnvelope {
    pub fn to_json_line(&self) -> Result<String> {
        let mut line = serde_json::to_string(self).map_err(ClawError::Json)?;
        line.push('\n');
        Ok(line)
    }

    pub fn from_json_line(line: &str) -> Result<Self> {
        serde_json::from_str(line.trim_end()).map_err(ClawError::Json)
    }

    pub fn extract_sequence_id(line: &str) -> u64 {
        serde_json::from_str::<Value>(line)
            .ok()
            .and_then(|value| value.get("sequence_id").and_then(Value::as_u64))
            .unwrap_or(0)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IpcScanProgressPhase {
    Started,
    Running,
    Completed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpcScanProgress {
    pub target_path: PathBuf,
    pub recursive: bool,
    pub phase: IpcScanProgressPhase,
    pub processed_entries: usize,
    pub discovered_files: usize,
    pub scanned_files: usize,
    pub issues: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpcSandboxTraceEvent {
    pub timestamp_ms: String,
    pub kind: SandboxEventKind,
    pub target: String,
    pub arguments: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IpcSandboxStopReason {
    Completed,
    BudgetTimeout,
    BudgetStepLimit,
    BudgetMemoryLimit,
    EventLimitReached,
    EngineError,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpcSandboxTrace {
    pub events: Vec<IpcSandboxTraceEvent>,
    pub event_limit: usize,
    pub dropped_event_count: usize,
    pub stop_reason: IpcSandboxStopReason,
    pub elapsed_ms: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpcSandboxTraceRecord {
    pub scan_id: String,
    pub sha256: String,
    pub recorded_at: claw_core::domain::UtcTimestamp,
    pub trace: IpcSandboxTrace,
}

pub fn sandbox_stop_reason_to_ipc(value: SandboxStopReason) -> IpcSandboxStopReason {
    match value {
        SandboxStopReason::Completed => IpcSandboxStopReason::Completed,
        SandboxStopReason::BudgetTimeout => IpcSandboxStopReason::BudgetTimeout,
        SandboxStopReason::BudgetStepLimit => IpcSandboxStopReason::BudgetStepLimit,
        SandboxStopReason::BudgetMemoryLimit => IpcSandboxStopReason::BudgetMemoryLimit,
        SandboxStopReason::EventLimitReached => IpcSandboxStopReason::EventLimitReached,
        SandboxStopReason::EngineError => IpcSandboxStopReason::EngineError,
    }
}

pub fn sandbox_stop_reason_from_ipc(value: IpcSandboxStopReason) -> SandboxStopReason {
    match value {
        IpcSandboxStopReason::Completed => SandboxStopReason::Completed,
        IpcSandboxStopReason::BudgetTimeout => SandboxStopReason::BudgetTimeout,
        IpcSandboxStopReason::BudgetStepLimit => SandboxStopReason::BudgetStepLimit,
        IpcSandboxStopReason::BudgetMemoryLimit => SandboxStopReason::BudgetMemoryLimit,
        IpcSandboxStopReason::EventLimitReached => SandboxStopReason::EventLimitReached,
        IpcSandboxStopReason::EngineError => SandboxStopReason::EngineError,
    }
}

pub fn sandbox_timestamp_to_ipc(value: u128) -> String {
    value.to_string()
}

pub fn sandbox_timestamp_from_ipc(value: String) -> u128 {
    value.parse().unwrap_or_default()
}

pub fn sandbox_trace_event_to_ipc(
    value: claw_core::domain::SandboxTraceEvent,
) -> IpcSandboxTraceEvent {
    IpcSandboxTraceEvent {
        timestamp_ms: sandbox_timestamp_to_ipc(value.timestamp_ms),
        kind: value.kind,
        target: value.target,
        arguments: value.arguments,
    }
}

pub fn sandbox_trace_event_from_ipc(
    value: IpcSandboxTraceEvent,
) -> claw_core::domain::SandboxTraceEvent {
    claw_core::domain::SandboxTraceEvent {
        timestamp_ms: sandbox_timestamp_from_ipc(value.timestamp_ms),
        kind: value.kind,
        target: value.target,
        arguments: value.arguments,
    }
}

pub fn sandbox_trace_to_ipc(value: claw_core::domain::SandboxTrace) -> IpcSandboxTrace {
    IpcSandboxTrace {
        events: value
            .events
            .into_iter()
            .map(sandbox_trace_event_to_ipc)
            .collect(),
        event_limit: value.event_limit,
        dropped_event_count: value.dropped_event_count,
        stop_reason: sandbox_stop_reason_to_ipc(value.stop_reason),
        elapsed_ms: sandbox_timestamp_to_ipc(value.elapsed_ms),
    }
}

pub fn sandbox_trace_from_ipc(value: IpcSandboxTrace) -> claw_core::domain::SandboxTrace {
    claw_core::domain::SandboxTrace {
        events: value
            .events
            .into_iter()
            .map(sandbox_trace_event_from_ipc)
            .collect(),
        event_limit: value.event_limit,
        dropped_event_count: value.dropped_event_count,
        stop_reason: sandbox_stop_reason_from_ipc(value.stop_reason),
        elapsed_ms: sandbox_timestamp_from_ipc(value.elapsed_ms),
    }
}

pub fn sandbox_trace_record_to_ipc(
    value: claw_core::domain::SandboxTraceRecord,
) -> IpcSandboxTraceRecord {
    IpcSandboxTraceRecord {
        scan_id: value.scan_id,
        sha256: value.sha256,
        recorded_at: value.recorded_at,
        trace: sandbox_trace_to_ipc(value.trace),
    }
}

pub fn sandbox_trace_record_from_ipc(
    value: IpcSandboxTraceRecord,
) -> claw_core::domain::SandboxTraceRecord {
    claw_core::domain::SandboxTraceRecord {
        scan_id: value.scan_id,
        sha256: value.sha256,
        recorded_at: value.recorded_at,
        trace: sandbox_trace_from_ipc(value.trace),
    }
}

pub fn sandbox_traces_to_ipc(
    traces: Vec<claw_core::domain::SandboxTraceRecord>,
) -> Vec<IpcSandboxTraceRecord> {
    traces
        .into_iter()
        .map(sandbox_trace_record_to_ipc)
        .collect()
}

pub fn sandbox_traces_from_ipc(
    traces: Vec<IpcSandboxTraceRecord>,
) -> Vec<claw_core::domain::SandboxTraceRecord> {
    traces
        .into_iter()
        .map(sandbox_trace_record_from_ipc)
        .collect()
}
