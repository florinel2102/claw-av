// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::QuarantineEntryStatus;
use claw_core::{
    api::AppConfig,
    domain::{ScanHistorySearchQuery, Verdict},
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

fn default_events_limit() -> usize {
    20
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcCommand {
    Submit {
        request: IpcScanRequest,
        source: IpcJobSource,
        config: AppConfig,
        ioc_path: Option<PathBuf>,
    },
    Cancel {
        job_id: u64,
    },
    Tick,
    RunUntilIdle,
    DrainFinished,
    QueryPendingLen,
    QueryCapacity,
    ListPending,
    ListRecent {
        #[serde(default)]
        limit: Option<usize>,
        #[serde(default)]
        before_id: Option<u64>,
    },
    ListEvents {
        #[serde(default = "default_events_limit")]
        limit: usize,
        #[serde(default)]
        before_id: Option<u64>,
    },
    ReloadConfig {
        config: AppConfig,
    },
    LoadAppConfig {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<PathBuf>,
    },
    SaveAppConfig {
        path: PathBuf,
        config: AppConfig,
    },
    LoadPolicySettings {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<PathBuf>,
    },
    SavePolicySettings {
        path: PathBuf,
        settings: IpcPolicySettings,
    },
    QueryStatus {
        job_id: u64,
    },
    QueryResult {
        job_id: u64,
    },
    QueryFailure {
        job_id: u64,
    },
    QueryYaraStatus,
    SubscribeEvents,
    QueryRuntimeHealth,
    LoadBootstrapState,
    Shutdown,
    ImportSignatureDatabase {
        path: PathBuf,
    },
    ValidateRules,
    InspectYaraEngineCache,
    RefreshYaraEngineCache,
    LoadHistoryIndex,
    LoadDashboardSummary {
        #[serde(default)]
        window_days: Option<usize>,
    },
    SearchHistory {
        query: ScanHistorySearchQuery,
    },
    LoadHistoryEvent {
        scan_id: String,
    },
    LoadHistoryHashEntry {
        sha256: String,
    },
    LoadFindingDrillDown {
        scan_id: String,
        file_path: PathBuf,
        finding_id: String,
    },
    ListSandboxTracesForScan {
        scan_id: String,
        #[serde(default)]
        limit: Option<usize>,
    },
    ListSandboxTracesForHash {
        sha256: String,
        #[serde(default = "default_events_limit")]
        limit: usize,
    },
    ListQuarantineEntries {
        #[serde(default)]
        limit: Option<usize>,
        #[serde(default)]
        status: Option<QuarantineEntryStatus>,
    },
    ListQuarantineAuditEntries {
        #[serde(default)]
        artifact_id: Option<String>,
        #[serde(default)]
        limit: Option<usize>,
    },
    LoadQuarantineEntry {
        artifact_id: String,
    },
    RestoreQuarantineEntry {
        artifact_id: String,
        output: Option<PathBuf>,
    },
    ExportQuarantineEntry {
        artifact_id: String,
        output: Option<PathBuf>,
    },
    DeleteQuarantineEntry {
        artifact_id: String,
    },
    RescanQuarantineEntry {
        artifact_id: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "request_type", rename_all = "snake_case")]
pub enum IpcScanRequest {
    Target { path: PathBuf, recursive: bool },
    File { path: PathBuf },
    Directory { path: PathBuf, recursive: bool },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IpcJobStatus {
    Queued,
    Running,
    Finished,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IpcJobSource {
    Cli,
    Watcher,
    DaemonApi,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpcPolicySettings {
    pub allowlist_hashes: Vec<String>,
    pub allowlist_paths: Vec<PathBuf>,
    pub dry_run: bool,
    pub quarantine_min_verdict: Verdict,
    pub alert_min_verdict: Verdict,
}

impl Default for IpcPolicySettings {
    fn default() -> Self {
        Self {
            allowlist_hashes: Vec::new(),
            allowlist_paths: Vec::new(),
            dry_run: false,
            quarantine_min_verdict: Verdict::Suspicious,
            alert_min_verdict: Verdict::Suspicious,
        }
    }
}
