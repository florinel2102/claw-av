// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::{
    DashboardSummary, FindingDrillDown, QuarantineAuditEntry, QuarantineEntry,
    QuarantineExportResult, RulesValidationReport, ScanHistoryEvent, ScanHistoryHashEntry,
    ScanHistoryIndex, ScanTargetReport,
};
use crate::stream::IpcSandboxTraceRecord;
use crate::{
    bootstrap::IpcBootstrapState,
    command::{IpcJobSource, IpcJobStatus, IpcPolicySettings, IpcScanRequest},
};
use claw_core::api::AppConfig;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpcJobExecutionRecord {
    pub job_id: u64,
    pub status: IpcJobStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpcSignatureImportResult {
    pub source_path: String,
    pub imported_sha256_count: usize,
    pub replaced_sha256_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpcJobSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor_id: Option<u64>,
    pub job_id: u64,
    pub status: IpcJobStatus,
    pub request: IpcScanRequest,
    pub source: IpcJobSource,
    pub submitted_at: claw_core::domain::UtcTimestamp,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IpcJobEventKind {
    Submitted,
    Deduplicated,
    QueueFull,
    Cancelled,
    Started,
    ActionsDispatched,
    Finished,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpcJobLifecycleEvent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor_id: Option<u64>,
    pub kind: IpcJobEventKind,
    pub observed_at: claw_core::domain::UtcTimestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<IpcJobSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<IpcScanRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IpcYaraRuntimeState {
    Disabled,
    Loaded,
    Stale,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpcYaraRuntimeStatus {
    pub enabled: bool,
    pub rules_path: PathBuf,
    pub state: IpcYaraRuntimeState,
    pub compile_attempts: u64,
    pub files_tracked: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpcRuntimeHealth {
    pub pending_jobs: usize,
    pub max_queue_depth: usize,
    pub remaining_capacity: usize,
    pub yara_status: IpcYaraRuntimeStatus,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IpcYaraEngineCacheState {
    Loaded,
    Stale,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpcYaraEngineCacheStatus {
    pub rules_path: PathBuf,
    pub state: IpcYaraEngineCacheState,
    pub compile_attempts: u64,
    pub files_tracked: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "result_type", content = "result", rename_all = "snake_case")]
pub enum IpcJobResult {
    Target(ScanTargetReport),
    File(claw_core::domain::ScanReport),
    Directory(claw_core::domain::BatchScanReport),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcEvent {
    Submitted {
        job_id: u64,
    },
    QueueFull {
        max_depth: usize,
    },
    Cancelled {
        record: Option<IpcJobExecutionRecord>,
    },
    TickComplete {
        record: Option<IpcJobExecutionRecord>,
    },
    RunComplete {
        records: Vec<IpcJobExecutionRecord>,
    },
    FinishedDrained {
        records: Vec<IpcJobExecutionRecord>,
    },
    PendingLen {
        pending: usize,
    },
    Capacity {
        pending: usize,
        max_depth: usize,
        remaining: usize,
    },
    PendingJobs {
        jobs: Vec<IpcJobSummary>,
    },
    RecentJobs {
        jobs: Vec<IpcJobSummary>,
    },
    RecentEvents {
        events: Vec<IpcJobLifecycleEvent>,
    },
    ConfigReloaded {
        max_queue_depth: usize,
        recent_jobs_limit: usize,
        yara_status: IpcYaraRuntimeStatus,
    },
    AppConfigLoaded {
        path: Option<PathBuf>,
        config: AppConfig,
    },
    AppConfigSaved {
        path: PathBuf,
    },
    PolicySettingsLoaded {
        path: Option<PathBuf>,
        settings: IpcPolicySettings,
    },
    PolicySettingsSaved {
        path: PathBuf,
    },
    Status {
        job_id: u64,
        status: Option<IpcJobStatus>,
    },
    Result {
        job_id: u64,
        result: Option<IpcJobResult>,
    },
    Failure {
        job_id: u64,
        message: Option<String>,
    },
    YaraStatus {
        status: IpcYaraRuntimeStatus,
    },
    SubscriptionReady {
        subscription_id: u64,
    },
    RuntimeHealth {
        health: IpcRuntimeHealth,
    },
    BootstrapState {
        state: IpcBootstrapState,
    },
    ShutdownRequested,
    SignatureDatabaseImported {
        result: IpcSignatureImportResult,
    },
    RulesValidated {
        report: RulesValidationReport,
    },
    YaraEngineCacheInspected {
        status: Option<IpcYaraEngineCacheStatus>,
    },
    YaraEngineCacheRefreshed {
        status: Option<IpcYaraEngineCacheStatus>,
    },
    DashboardSummary {
        summary: DashboardSummary,
    },
    HistorySearchResults {
        events: Vec<ScanHistoryEvent>,
    },
    FindingDrillDown {
        drill_down: FindingDrillDown,
    },
    HistoryIndex {
        index: ScanHistoryIndex,
    },
    HistoryEvent {
        scan_id: String,
        event: Option<ScanHistoryEvent>,
    },
    HistoryHashEntry {
        sha256: String,
        entry: Option<ScanHistoryHashEntry>,
    },
    SandboxTracesForScan {
        scan_id: String,
        traces: Vec<IpcSandboxTraceRecord>,
    },
    SandboxTracesForHash {
        sha256: String,
        traces: Vec<IpcSandboxTraceRecord>,
    },
    QuarantineEntries {
        entries: Vec<QuarantineEntry>,
    },
    QuarantineAuditEntries {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        artifact_id: Option<String>,
        entries: Vec<QuarantineAuditEntry>,
    },
    QuarantineLoaded {
        artifact_id: String,
        entry: Option<QuarantineEntry>,
    },
    QuarantineRestored {
        artifact_id: String,
        path: PathBuf,
    },
    QuarantineExported {
        artifact_id: String,
        result: QuarantineExportResult,
    },
    QuarantineDeleted {
        artifact_id: String,
        entry: QuarantineEntry,
    },
    QuarantineRescanned {
        artifact_id: String,
        report: ScanTargetReport,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcEventKind {
    Completed { event: IpcEvent },
    Failed { message: String },
}
