// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::{
    daemon_loop::{DaemonCommandEnvelope, DaemonCommandId, DaemonEventEnvelope, DaemonEventKind},
    queue::{JobEventKind, JobExecutionRecord, JobLifecycleEvent},
    service::{RecentEventEntry, RecentJobEntry, WorkerCommand, WorkerEvent},
    submission::ScanJobSubmission,
    yara_runtime::{YaraRuntimeState, YaraRuntimeStatus},
};
use claw_app::api::PolicySettings;
use claw_scanner::api::{
    YaraEngineCacheState as ScannerYaraEngineCacheState,
    YaraEngineCacheStatus as ScannerYaraEngineCacheStatus,
};
use claw_scanner::{
    ClawError,
    runtime::{JobId, JobResult, JobSource, JobStatus, JobSummary, ScanRequestOwned},
};

pub use claw_ipc::{
    DashboardFamilySummary, DashboardSummary, DashboardTodaySummary, DashboardVerdictTrendPoint,
    FindingDrillDown, IPC_PROTOCOL_VERSION, IpcBootstrapCapability, IpcBootstrapState, IpcCommand,
    IpcCommandEnvelope, IpcEvent, IpcEventEnvelope, IpcEventKind, IpcJobEventKind,
    IpcJobExecutionRecord, IpcJobLifecycleEvent, IpcJobResult, IpcJobSource, IpcJobStatus,
    IpcJobSummary, IpcPolicySettings, IpcQuarantineCounts, IpcRuntimeHealth, IpcSandboxStopReason,
    IpcSandboxTrace, IpcSandboxTraceEvent, IpcSandboxTraceRecord, IpcScanProgress,
    IpcScanProgressPhase, IpcScanRequest, IpcSignatureImportResult, IpcStreamEnvelope,
    IpcStreamEvent, IpcYaraEngineCacheState, IpcYaraEngineCacheStatus, IpcYaraRuntimeState,
    IpcYaraRuntimeStatus, QuarantineAuditEntry, QuarantineEntry, QuarantineEntryStatus,
    QuarantineExportResult, RulesValidationReport, ScanHistoryEvent, ScanHistoryHashEntry,
    ScanHistoryIndex, ScanHistorySearchQuery, ScanTargetReport,
};

fn scan_request_to_ipc(value: ScanRequestOwned) -> IpcScanRequest {
    match value {
        ScanRequestOwned::Target { path, recursive } => IpcScanRequest::Target { path, recursive },
        ScanRequestOwned::File { path } => IpcScanRequest::File { path },
        ScanRequestOwned::Directory { path, recursive } => {
            IpcScanRequest::Directory { path, recursive }
        }
    }
}

fn scan_request_from_ipc(value: IpcScanRequest) -> ScanRequestOwned {
    match value {
        IpcScanRequest::Target { path, recursive } => ScanRequestOwned::Target { path, recursive },
        IpcScanRequest::File { path } => ScanRequestOwned::File { path },
        IpcScanRequest::Directory { path, recursive } => {
            ScanRequestOwned::Directory { path, recursive }
        }
    }
}

fn job_source_to_ipc(value: JobSource) -> IpcJobSource {
    match value {
        JobSource::Cli => IpcJobSource::Cli,
        JobSource::Watcher => IpcJobSource::Watcher,
        JobSource::DaemonApi => IpcJobSource::DaemonApi,
    }
}

fn job_source_from_ipc(value: IpcJobSource) -> JobSource {
    match value {
        IpcJobSource::Cli => JobSource::Cli,
        IpcJobSource::Watcher => JobSource::Watcher,
        IpcJobSource::DaemonApi => JobSource::DaemonApi,
    }
}

fn job_status_to_ipc(value: JobStatus) -> IpcJobStatus {
    match value {
        JobStatus::Queued => IpcJobStatus::Queued,
        JobStatus::Running => IpcJobStatus::Running,
        JobStatus::Finished => IpcJobStatus::Finished,
        JobStatus::Failed => IpcJobStatus::Failed,
        JobStatus::Cancelled => IpcJobStatus::Cancelled,
    }
}

fn job_status_from_ipc(value: IpcJobStatus) -> JobStatus {
    match value {
        IpcJobStatus::Queued => JobStatus::Queued,
        IpcJobStatus::Running => JobStatus::Running,
        IpcJobStatus::Finished => JobStatus::Finished,
        IpcJobStatus::Failed => JobStatus::Failed,
        IpcJobStatus::Cancelled => JobStatus::Cancelled,
    }
}

fn job_event_kind_to_ipc(value: JobEventKind) -> IpcJobEventKind {
    match value {
        JobEventKind::Submitted => IpcJobEventKind::Submitted,
        JobEventKind::Deduplicated => IpcJobEventKind::Deduplicated,
        JobEventKind::QueueFull => IpcJobEventKind::QueueFull,
        JobEventKind::Cancelled => IpcJobEventKind::Cancelled,
        JobEventKind::Started => IpcJobEventKind::Started,
        JobEventKind::ActionsDispatched => IpcJobEventKind::ActionsDispatched,
        JobEventKind::Finished => IpcJobEventKind::Finished,
        JobEventKind::Failed => IpcJobEventKind::Failed,
    }
}

fn job_event_kind_from_ipc(value: IpcJobEventKind) -> JobEventKind {
    match value {
        IpcJobEventKind::Submitted => JobEventKind::Submitted,
        IpcJobEventKind::Deduplicated => JobEventKind::Deduplicated,
        IpcJobEventKind::QueueFull => JobEventKind::QueueFull,
        IpcJobEventKind::Cancelled => JobEventKind::Cancelled,
        IpcJobEventKind::Started => JobEventKind::Started,
        IpcJobEventKind::ActionsDispatched => JobEventKind::ActionsDispatched,
        IpcJobEventKind::Finished => JobEventKind::Finished,
        IpcJobEventKind::Failed => JobEventKind::Failed,
    }
}

fn yara_state_to_ipc(value: YaraRuntimeState) -> IpcYaraRuntimeState {
    match value {
        YaraRuntimeState::Disabled => IpcYaraRuntimeState::Disabled,
        YaraRuntimeState::Loaded => IpcYaraRuntimeState::Loaded,
        YaraRuntimeState::Stale => IpcYaraRuntimeState::Stale,
        YaraRuntimeState::Failed => IpcYaraRuntimeState::Failed,
    }
}

fn yara_state_from_ipc(value: IpcYaraRuntimeState) -> YaraRuntimeState {
    match value {
        IpcYaraRuntimeState::Disabled => YaraRuntimeState::Disabled,
        IpcYaraRuntimeState::Loaded => YaraRuntimeState::Loaded,
        IpcYaraRuntimeState::Stale => YaraRuntimeState::Stale,
        IpcYaraRuntimeState::Failed => YaraRuntimeState::Failed,
    }
}

pub(super) fn yara_status_to_ipc(value: YaraRuntimeStatus) -> IpcYaraRuntimeStatus {
    IpcYaraRuntimeStatus {
        enabled: value.enabled,
        rules_path: value.rules_path,
        state: yara_state_to_ipc(value.state),
        compile_attempts: value.compile_attempts,
        files_tracked: value.files_tracked,
        last_error: value.last_error,
    }
}

fn yara_status_from_ipc(value: IpcYaraRuntimeStatus) -> YaraRuntimeStatus {
    YaraRuntimeStatus {
        enabled: value.enabled,
        rules_path: value.rules_path,
        state: yara_state_from_ipc(value.state),
        compile_attempts: value.compile_attempts,
        files_tracked: value.files_tracked,
        last_error: value.last_error,
    }
}

fn yara_engine_cache_state_to_ipc(value: ScannerYaraEngineCacheState) -> IpcYaraEngineCacheState {
    match value {
        ScannerYaraEngineCacheState::Loaded => IpcYaraEngineCacheState::Loaded,
        ScannerYaraEngineCacheState::Stale => IpcYaraEngineCacheState::Stale,
        ScannerYaraEngineCacheState::Failed => IpcYaraEngineCacheState::Failed,
    }
}

fn yara_engine_cache_state_from_ipc(value: IpcYaraEngineCacheState) -> ScannerYaraEngineCacheState {
    match value {
        IpcYaraEngineCacheState::Loaded => ScannerYaraEngineCacheState::Loaded,
        IpcYaraEngineCacheState::Stale => ScannerYaraEngineCacheState::Stale,
        IpcYaraEngineCacheState::Failed => ScannerYaraEngineCacheState::Failed,
    }
}

fn yara_engine_cache_status_to_ipc(
    value: ScannerYaraEngineCacheStatus,
) -> IpcYaraEngineCacheStatus {
    IpcYaraEngineCacheStatus {
        rules_path: value.rules_path,
        state: yara_engine_cache_state_to_ipc(value.state),
        compile_attempts: value.compile_attempts,
        files_tracked: value.files_tracked,
        last_error: value.last_error,
    }
}

fn yara_engine_cache_status_from_ipc(
    value: IpcYaraEngineCacheStatus,
) -> ScannerYaraEngineCacheStatus {
    ScannerYaraEngineCacheStatus {
        rules_path: value.rules_path,
        state: yara_engine_cache_state_from_ipc(value.state),
        compile_attempts: value.compile_attempts,
        files_tracked: value.files_tracked,
        last_error: value.last_error,
    }
}

fn signature_import_result_to_ipc(
    value: claw_app::api::SignatureImportResult,
) -> IpcSignatureImportResult {
    IpcSignatureImportResult {
        source_path: value.source_path,
        imported_sha256_count: value.imported_sha256_count,
        replaced_sha256_count: value.replaced_sha256_count,
    }
}

fn signature_import_result_from_ipc(
    value: IpcSignatureImportResult,
) -> claw_app::api::SignatureImportResult {
    claw_app::api::SignatureImportResult {
        source_path: value.source_path,
        imported_sha256_count: value.imported_sha256_count,
        replaced_sha256_count: value.replaced_sha256_count,
    }
}

fn policy_settings_to_ipc(value: PolicySettings) -> IpcPolicySettings {
    IpcPolicySettings {
        allowlist_hashes: value.allowlist_hashes,
        allowlist_paths: value.allowlist_paths,
        dry_run: value.dry_run,
        quarantine_min_verdict: value.quarantine_min_verdict,
        alert_min_verdict: value.alert_min_verdict,
    }
}

fn policy_settings_from_ipc(value: IpcPolicySettings) -> PolicySettings {
    PolicySettings {
        allowlist_hashes: value.allowlist_hashes,
        allowlist_paths: value.allowlist_paths,
        dry_run: value.dry_run,
        quarantine_min_verdict: value.quarantine_min_verdict,
        alert_min_verdict: value.alert_min_verdict,
    }
}

fn job_result_to_ipc(value: JobResult) -> IpcJobResult {
    match value {
        JobResult::Target(report) => IpcJobResult::Target(report),
        JobResult::File(report) => IpcJobResult::File(report),
        JobResult::Directory(report) => IpcJobResult::Directory(report),
    }
}

fn job_result_from_ipc(value: IpcJobResult) -> JobResult {
    match value {
        IpcJobResult::Target(report) => JobResult::Target(report),
        IpcJobResult::File(report) => JobResult::File(report),
        IpcJobResult::Directory(report) => JobResult::Directory(report),
    }
}

fn summary_to_ipc(value: JobSummary) -> IpcJobSummary {
    IpcJobSummary {
        cursor_id: None,
        job_id: value.job_id.0,
        status: job_status_to_ipc(value.status),
        request: scan_request_to_ipc(value.request),
        source: job_source_to_ipc(value.source),
        submitted_at: value.submitted_at,
    }
}

fn summary_from_ipc(value: IpcJobSummary) -> JobSummary {
    JobSummary {
        job_id: JobId(value.job_id),
        status: job_status_from_ipc(value.status),
        request: scan_request_from_ipc(value.request),
        source: job_source_from_ipc(value.source),
        submitted_at: value.submitted_at,
    }
}

fn recent_job_entry_to_ipc(value: RecentJobEntry) -> IpcJobSummary {
    IpcJobSummary {
        cursor_id: value.cursor_id,
        job_id: value.summary.job_id.0,
        status: job_status_to_ipc(value.summary.status),
        request: scan_request_to_ipc(value.summary.request),
        source: job_source_to_ipc(value.summary.source),
        submitted_at: value.summary.submitted_at,
    }
}

impl From<RecentJobEntry> for IpcJobSummary {
    fn from(value: RecentJobEntry) -> Self {
        recent_job_entry_to_ipc(value)
    }
}

fn recent_event_entry_to_ipc(value: RecentEventEntry) -> IpcJobLifecycleEvent {
    IpcJobLifecycleEvent {
        cursor_id: value.cursor_id,
        kind: job_event_kind_to_ipc(value.event.kind),
        observed_at: value.event.observed_at,
        job_id: value.event.job_id.map(|job_id| job_id.0),
        source: value.event.source.map(job_source_to_ipc),
        request: value.event.request.map(scan_request_to_ipc),
        detail: value.event.detail,
    }
}

fn lifecycle_event_from_ipc(value: IpcJobLifecycleEvent) -> JobLifecycleEvent {
    JobLifecycleEvent {
        kind: job_event_kind_from_ipc(value.kind),
        observed_at: value.observed_at,
        job_id: value.job_id.map(JobId),
        source: value.source.map(job_source_from_ipc),
        request: value.request.map(scan_request_from_ipc),
        detail: value.detail,
    }
}

fn recent_event_entry_from_ipc(value: IpcJobLifecycleEvent) -> RecentEventEntry {
    RecentEventEntry {
        cursor_id: value.cursor_id,
        event: lifecycle_event_from_ipc(value),
    }
}

fn pending_jobs_to_ipc(jobs: Vec<JobSummary>) -> Vec<IpcJobSummary> {
    jobs.into_iter().map(summary_to_ipc).collect()
}

fn recent_jobs_to_ipc(jobs: Vec<RecentJobEntry>) -> Vec<IpcJobSummary> {
    jobs.into_iter().map(recent_job_entry_to_ipc).collect()
}

fn recent_events_to_ipc(events: Vec<RecentEventEntry>) -> Vec<IpcJobLifecycleEvent> {
    events.into_iter().map(recent_event_entry_to_ipc).collect()
}

impl From<WorkerCommand> for IpcCommand {
    fn from(value: WorkerCommand) -> Self {
        match value {
            WorkerCommand::Submit { submission } => Self::Submit {
                request: scan_request_to_ipc(submission.request),
                source: job_source_to_ipc(submission.source),
                config: submission.config,
                ioc_path: submission.ioc_path,
            },
            WorkerCommand::Cancel { job_id } => Self::Cancel { job_id: job_id.0 },
            WorkerCommand::Tick => Self::Tick,
            WorkerCommand::RunUntilIdle => Self::RunUntilIdle,
            WorkerCommand::DrainFinished => Self::DrainFinished,
            WorkerCommand::QueryPendingLen => Self::QueryPendingLen,
            WorkerCommand::QueryCapacity => Self::QueryCapacity,
            WorkerCommand::ListPending => Self::ListPending,
            WorkerCommand::ListRecent { limit, before_id } => Self::ListRecent { limit, before_id },
            WorkerCommand::ListEvents { limit, before_id } => Self::ListEvents { limit, before_id },
            WorkerCommand::ReloadConfig { config } => Self::ReloadConfig { config },
            WorkerCommand::LoadAppConfig { path } => Self::LoadAppConfig { path },
            WorkerCommand::SaveAppConfig { path, config } => Self::SaveAppConfig { path, config },
            WorkerCommand::LoadPolicySettings { path } => Self::LoadPolicySettings { path },
            WorkerCommand::SavePolicySettings { path, settings } => Self::SavePolicySettings {
                path,
                settings: policy_settings_to_ipc(settings),
            },
            WorkerCommand::QueryStatus { job_id } => Self::QueryStatus { job_id: job_id.0 },
            WorkerCommand::QueryResult { job_id } => Self::QueryResult { job_id: job_id.0 },
            WorkerCommand::QueryFailure { job_id } => Self::QueryFailure { job_id: job_id.0 },
            WorkerCommand::QueryYaraStatus => Self::QueryYaraStatus,
            WorkerCommand::QueryRuntimeHealth => Self::QueryRuntimeHealth,
            WorkerCommand::LoadBootstrapState => Self::LoadBootstrapState,
            WorkerCommand::Shutdown => Self::Shutdown,
            WorkerCommand::SubscribeEvents => Self::SubscribeEvents,
            WorkerCommand::ImportSignatureDatabase { path } => {
                Self::ImportSignatureDatabase { path }
            }
            WorkerCommand::ValidateRules => Self::ValidateRules,
            WorkerCommand::InspectYaraEngineCache => Self::InspectYaraEngineCache,
            WorkerCommand::RefreshYaraEngineCache => Self::RefreshYaraEngineCache,
            WorkerCommand::LoadHistoryIndex => Self::LoadHistoryIndex,
            WorkerCommand::LoadDashboardSummary { window_days } => {
                Self::LoadDashboardSummary { window_days }
            }
            WorkerCommand::SearchHistory { query } => Self::SearchHistory { query },
            WorkerCommand::LoadHistoryEvent { scan_id } => Self::LoadHistoryEvent { scan_id },
            WorkerCommand::LoadHistoryHashEntry { sha256 } => Self::LoadHistoryHashEntry { sha256 },
            WorkerCommand::LoadFindingDrillDown {
                scan_id,
                file_path,
                finding_id,
            } => Self::LoadFindingDrillDown {
                scan_id,
                file_path,
                finding_id,
            },
            WorkerCommand::ListSandboxTracesForScan { scan_id, limit } => {
                Self::ListSandboxTracesForScan { scan_id, limit }
            }
            WorkerCommand::ListSandboxTracesForHash { sha256, limit } => {
                Self::ListSandboxTracesForHash { sha256, limit }
            }
            WorkerCommand::ListQuarantineEntries { limit, status } => {
                Self::ListQuarantineEntries { limit, status }
            }
            WorkerCommand::ListQuarantineAuditEntries { artifact_id, limit } => {
                Self::ListQuarantineAuditEntries { artifact_id, limit }
            }
            WorkerCommand::LoadQuarantineEntry { artifact_id } => {
                Self::LoadQuarantineEntry { artifact_id }
            }
            WorkerCommand::RestoreQuarantineEntry {
                artifact_id,
                output,
            } => Self::RestoreQuarantineEntry {
                artifact_id,
                output,
            },
            WorkerCommand::ExportQuarantineEntry {
                artifact_id,
                output,
            } => Self::ExportQuarantineEntry {
                artifact_id,
                output,
            },
            WorkerCommand::DeleteQuarantineEntry { artifact_id } => {
                Self::DeleteQuarantineEntry { artifact_id }
            }
            WorkerCommand::RescanQuarantineEntry { artifact_id } => {
                Self::RescanQuarantineEntry { artifact_id }
            }
        }
    }
}

impl From<IpcCommand> for WorkerCommand {
    fn from(value: IpcCommand) -> Self {
        match value {
            IpcCommand::Submit {
                request,
                source,
                config,
                ioc_path,
            } => Self::Submit {
                submission: ScanJobSubmission {
                    request: scan_request_from_ipc(request),
                    source: job_source_from_ipc(source),
                    config,
                    ioc_path,
                },
            },
            IpcCommand::Cancel { job_id } => Self::Cancel {
                job_id: JobId(job_id),
            },
            IpcCommand::Tick => Self::Tick,
            IpcCommand::RunUntilIdle => Self::RunUntilIdle,
            IpcCommand::DrainFinished => Self::DrainFinished,
            IpcCommand::QueryPendingLen => Self::QueryPendingLen,
            IpcCommand::QueryCapacity => Self::QueryCapacity,
            IpcCommand::ListPending => Self::ListPending,
            IpcCommand::ListRecent { limit, before_id } => Self::ListRecent { limit, before_id },
            IpcCommand::ListEvents { limit, before_id } => Self::ListEvents { limit, before_id },
            IpcCommand::ReloadConfig { config } => Self::ReloadConfig { config },
            IpcCommand::LoadAppConfig { path } => Self::LoadAppConfig { path },
            IpcCommand::SaveAppConfig { path, config } => Self::SaveAppConfig { path, config },
            IpcCommand::LoadPolicySettings { path } => Self::LoadPolicySettings { path },
            IpcCommand::SavePolicySettings { path, settings } => Self::SavePolicySettings {
                path,
                settings: policy_settings_from_ipc(settings),
            },
            IpcCommand::QueryStatus { job_id } => Self::QueryStatus {
                job_id: JobId(job_id),
            },
            IpcCommand::QueryResult { job_id } => Self::QueryResult {
                job_id: JobId(job_id),
            },
            IpcCommand::QueryFailure { job_id } => Self::QueryFailure {
                job_id: JobId(job_id),
            },
            IpcCommand::QueryYaraStatus => Self::QueryYaraStatus,
            IpcCommand::SubscribeEvents => Self::SubscribeEvents,
            IpcCommand::QueryRuntimeHealth => Self::QueryRuntimeHealth,
            IpcCommand::LoadBootstrapState => Self::LoadBootstrapState,
            IpcCommand::Shutdown => Self::Shutdown,
            IpcCommand::ImportSignatureDatabase { path } => Self::ImportSignatureDatabase { path },
            IpcCommand::ValidateRules => Self::ValidateRules,
            IpcCommand::InspectYaraEngineCache => Self::InspectYaraEngineCache,
            IpcCommand::RefreshYaraEngineCache => Self::RefreshYaraEngineCache,
            IpcCommand::LoadHistoryIndex => Self::LoadHistoryIndex,
            IpcCommand::LoadDashboardSummary { window_days } => {
                Self::LoadDashboardSummary { window_days }
            }
            IpcCommand::SearchHistory { query } => Self::SearchHistory { query },
            IpcCommand::LoadHistoryEvent { scan_id } => Self::LoadHistoryEvent { scan_id },
            IpcCommand::LoadHistoryHashEntry { sha256 } => Self::LoadHistoryHashEntry { sha256 },
            IpcCommand::LoadFindingDrillDown {
                scan_id,
                file_path,
                finding_id,
            } => Self::LoadFindingDrillDown {
                scan_id,
                file_path,
                finding_id,
            },
            IpcCommand::ListSandboxTracesForScan { scan_id, limit } => {
                Self::ListSandboxTracesForScan { scan_id, limit }
            }
            IpcCommand::ListSandboxTracesForHash { sha256, limit } => {
                Self::ListSandboxTracesForHash { sha256, limit }
            }
            IpcCommand::ListQuarantineEntries { limit, status } => {
                Self::ListQuarantineEntries { limit, status }
            }
            IpcCommand::ListQuarantineAuditEntries { artifact_id, limit } => {
                Self::ListQuarantineAuditEntries { artifact_id, limit }
            }
            IpcCommand::LoadQuarantineEntry { artifact_id } => {
                Self::LoadQuarantineEntry { artifact_id }
            }
            IpcCommand::RestoreQuarantineEntry {
                artifact_id,
                output,
            } => Self::RestoreQuarantineEntry {
                artifact_id,
                output,
            },
            IpcCommand::ExportQuarantineEntry {
                artifact_id,
                output,
            } => Self::ExportQuarantineEntry {
                artifact_id,
                output,
            },
            IpcCommand::DeleteQuarantineEntry { artifact_id } => {
                Self::DeleteQuarantineEntry { artifact_id }
            }
            IpcCommand::RescanQuarantineEntry { artifact_id } => {
                Self::RescanQuarantineEntry { artifact_id }
            }
        }
    }
}

impl From<DaemonCommandEnvelope> for IpcCommandEnvelope {
    fn from(value: DaemonCommandEnvelope) -> Self {
        Self {
            protocol_version: IPC_PROTOCOL_VERSION,
            id: value.id.0,
            command: value.command.into(),
        }
    }
}

impl From<IpcCommandEnvelope> for DaemonCommandEnvelope {
    fn from(value: IpcCommandEnvelope) -> Self {
        Self {
            id: DaemonCommandId(value.id),
            command: value.command.into(),
        }
    }
}

impl TryFrom<DaemonEventEnvelope> for IpcEventEnvelope {
    type Error = ClawError;

    fn try_from(value: DaemonEventEnvelope) -> Result<Self, Self::Error> {
        Ok(Self {
            protocol_version: IPC_PROTOCOL_VERSION,
            command_id: value.command_id.0,
            kind: match value.kind {
                DaemonEventKind::Completed { event } => IpcEventKind::Completed {
                    event: event.into(),
                },
                DaemonEventKind::Failed { message } => IpcEventKind::Failed { message },
            },
        })
    }
}

impl From<IpcEventEnvelope> for DaemonEventEnvelope {
    fn from(value: IpcEventEnvelope) -> Self {
        Self {
            command_id: DaemonCommandId(value.command_id),
            kind: match value.kind {
                IpcEventKind::Completed { event } => DaemonEventKind::Completed {
                    event: event.into(),
                },
                IpcEventKind::Failed { message } => DaemonEventKind::Failed { message },
            },
        }
    }
}

impl From<WorkerEvent> for IpcEvent {
    fn from(value: WorkerEvent) -> Self {
        match value {
            WorkerEvent::Submitted { job_id } => Self::Submitted { job_id: job_id.0 },
            WorkerEvent::QueueFull { max_depth } => Self::QueueFull { max_depth },
            WorkerEvent::Cancelled { record } => Self::Cancelled {
                record: record.map(|record| IpcJobExecutionRecord {
                    job_id: record.job_id.0,
                    status: job_status_to_ipc(record.status),
                }),
            },
            WorkerEvent::TickComplete { record } => Self::TickComplete {
                record: record.map(|record| IpcJobExecutionRecord {
                    job_id: record.job_id.0,
                    status: job_status_to_ipc(record.status),
                }),
            },
            WorkerEvent::RunComplete { records } => Self::RunComplete {
                records: records
                    .into_iter()
                    .map(|record| IpcJobExecutionRecord {
                        job_id: record.job_id.0,
                        status: job_status_to_ipc(record.status),
                    })
                    .collect(),
            },
            WorkerEvent::FinishedDrained { records } => Self::FinishedDrained {
                records: records
                    .into_iter()
                    .map(|record| IpcJobExecutionRecord {
                        job_id: record.job_id.0,
                        status: job_status_to_ipc(record.status),
                    })
                    .collect(),
            },
            WorkerEvent::PendingLen { pending } => Self::PendingLen { pending },
            WorkerEvent::Capacity {
                pending,
                max_depth,
                remaining,
            } => Self::Capacity {
                pending,
                max_depth,
                remaining,
            },
            WorkerEvent::PendingJobs { jobs } => Self::PendingJobs {
                jobs: pending_jobs_to_ipc(jobs),
            },
            WorkerEvent::RecentJobs { jobs } => Self::RecentJobs {
                jobs: recent_jobs_to_ipc(jobs),
            },
            WorkerEvent::RecentEvents { events } => Self::RecentEvents {
                events: recent_events_to_ipc(events),
            },
            WorkerEvent::ConfigReloaded {
                max_queue_depth,
                recent_jobs_limit,
                yara_status,
            } => Self::ConfigReloaded {
                max_queue_depth,
                recent_jobs_limit,
                yara_status: yara_status_to_ipc(yara_status),
            },
            WorkerEvent::AppConfigLoaded { path, config } => Self::AppConfigLoaded { path, config },
            WorkerEvent::AppConfigSaved { path } => Self::AppConfigSaved { path },
            WorkerEvent::PolicySettingsLoaded { path, settings } => Self::PolicySettingsLoaded {
                path,
                settings: policy_settings_to_ipc(settings),
            },
            WorkerEvent::PolicySettingsSaved { path } => Self::PolicySettingsSaved { path },
            WorkerEvent::Status { job_id, status } => Self::Status {
                job_id: job_id.0,
                status: status.map(job_status_to_ipc),
            },
            WorkerEvent::Result { job_id, result } => Self::Result {
                job_id: job_id.0,
                result: result.map(|result| job_result_to_ipc(result)),
            },
            WorkerEvent::Failure { job_id, message } => Self::Failure {
                job_id: job_id.0,
                message,
            },
            WorkerEvent::YaraStatus { status } => Self::YaraStatus {
                status: yara_status_to_ipc(status),
            },
            WorkerEvent::RuntimeHealth { health } => Self::RuntimeHealth { health },
            WorkerEvent::BootstrapState { state } => Self::BootstrapState { state },
            WorkerEvent::ShutdownRequested => Self::ShutdownRequested,
            WorkerEvent::SubscriptionReady { subscription_id } => {
                Self::SubscriptionReady { subscription_id }
            }
            WorkerEvent::SignatureDatabaseImported { result } => Self::SignatureDatabaseImported {
                result: signature_import_result_to_ipc(result),
            },
            WorkerEvent::RulesValidated { report } => Self::RulesValidated { report },
            WorkerEvent::YaraEngineCacheInspected { status } => Self::YaraEngineCacheInspected {
                status: status.map(yara_engine_cache_status_to_ipc),
            },
            WorkerEvent::YaraEngineCacheRefreshed { status } => Self::YaraEngineCacheRefreshed {
                status: status.map(yara_engine_cache_status_to_ipc),
            },
            WorkerEvent::DashboardSummary { summary } => Self::DashboardSummary { summary },
            WorkerEvent::HistorySearchResults { events } => Self::HistorySearchResults { events },
            WorkerEvent::FindingDrillDown { drill_down } => Self::FindingDrillDown { drill_down },
            WorkerEvent::HistoryIndex { index } => Self::HistoryIndex { index },
            WorkerEvent::HistoryEvent { scan_id, event } => Self::HistoryEvent { scan_id, event },
            WorkerEvent::HistoryHashEntry { sha256, entry } => {
                Self::HistoryHashEntry { sha256, entry }
            }
            WorkerEvent::SandboxTracesForScan { scan_id, traces } => Self::SandboxTracesForScan {
                scan_id,
                traces: claw_ipc::sandbox_traces_to_ipc(traces),
            },
            WorkerEvent::SandboxTracesForHash { sha256, traces } => Self::SandboxTracesForHash {
                sha256,
                traces: claw_ipc::sandbox_traces_to_ipc(traces),
            },
            WorkerEvent::QuarantineEntries { entries } => Self::QuarantineEntries { entries },
            WorkerEvent::QuarantineAuditEntries {
                artifact_id,
                entries,
            } => Self::QuarantineAuditEntries {
                artifact_id,
                entries,
            },
            WorkerEvent::QuarantineLoaded { artifact_id, entry } => {
                Self::QuarantineLoaded { artifact_id, entry }
            }
            WorkerEvent::QuarantineRestored { artifact_id, path } => {
                Self::QuarantineRestored { artifact_id, path }
            }
            WorkerEvent::QuarantineExported {
                artifact_id,
                result,
            } => Self::QuarantineExported {
                artifact_id,
                result,
            },
            WorkerEvent::QuarantineDeleted { artifact_id, entry } => {
                Self::QuarantineDeleted { artifact_id, entry }
            }
            WorkerEvent::QuarantineRescanned {
                artifact_id,
                report,
            } => Self::QuarantineRescanned {
                artifact_id,
                report,
            },
        }
    }
}

impl From<IpcEvent> for WorkerEvent {
    fn from(value: IpcEvent) -> Self {
        match value {
            IpcEvent::Submitted { job_id } => Self::Submitted {
                job_id: JobId(job_id),
            },
            IpcEvent::QueueFull { max_depth } => Self::QueueFull { max_depth },
            IpcEvent::Cancelled { record } => Self::Cancelled {
                record: record.map(|record| JobExecutionRecord {
                    job_id: JobId(record.job_id),
                    status: job_status_from_ipc(record.status),
                }),
            },
            IpcEvent::TickComplete { record } => Self::TickComplete {
                record: record.map(|record| JobExecutionRecord {
                    job_id: JobId(record.job_id),
                    status: job_status_from_ipc(record.status),
                }),
            },
            IpcEvent::RunComplete { records } => Self::RunComplete {
                records: records
                    .into_iter()
                    .map(|record| JobExecutionRecord {
                        job_id: JobId(record.job_id),
                        status: job_status_from_ipc(record.status),
                    })
                    .collect(),
            },
            IpcEvent::FinishedDrained { records } => Self::FinishedDrained {
                records: records
                    .into_iter()
                    .map(|record| JobExecutionRecord {
                        job_id: JobId(record.job_id),
                        status: job_status_from_ipc(record.status),
                    })
                    .collect(),
            },
            IpcEvent::PendingLen { pending } => Self::PendingLen { pending },
            IpcEvent::Capacity {
                pending,
                max_depth,
                remaining,
            } => Self::Capacity {
                pending,
                max_depth,
                remaining,
            },
            IpcEvent::PendingJobs { jobs } => Self::PendingJobs {
                jobs: jobs.into_iter().map(summary_from_ipc).collect(),
            },
            IpcEvent::RecentJobs { jobs } => Self::RecentJobs {
                jobs: jobs
                    .into_iter()
                    .map(|job| RecentJobEntry {
                        cursor_id: job.cursor_id,
                        summary: summary_from_ipc(job),
                    })
                    .collect(),
            },
            IpcEvent::RecentEvents { events } => Self::RecentEvents {
                events: events
                    .into_iter()
                    .map(|event| recent_event_entry_from_ipc(event))
                    .collect(),
            },
            IpcEvent::ConfigReloaded {
                max_queue_depth,
                recent_jobs_limit,
                yara_status,
            } => Self::ConfigReloaded {
                max_queue_depth,
                recent_jobs_limit,
                yara_status: yara_status_from_ipc(yara_status),
            },
            IpcEvent::AppConfigLoaded { path, config } => Self::AppConfigLoaded { path, config },
            IpcEvent::AppConfigSaved { path } => Self::AppConfigSaved { path },
            IpcEvent::PolicySettingsLoaded { path, settings } => Self::PolicySettingsLoaded {
                path,
                settings: policy_settings_from_ipc(settings),
            },
            IpcEvent::PolicySettingsSaved { path } => Self::PolicySettingsSaved { path },
            IpcEvent::Status { job_id, status } => Self::Status {
                job_id: JobId(job_id),
                status: status.map(job_status_from_ipc),
            },
            IpcEvent::Result { job_id, result } => Self::Result {
                job_id: JobId(job_id),
                result: result.map(job_result_from_ipc),
            },
            IpcEvent::Failure { job_id, message } => Self::Failure {
                job_id: JobId(job_id),
                message,
            },
            IpcEvent::YaraStatus { status } => Self::YaraStatus {
                status: yara_status_from_ipc(status),
            },
            IpcEvent::RuntimeHealth { health } => Self::RuntimeHealth { health },
            IpcEvent::BootstrapState { state } => Self::BootstrapState { state },
            IpcEvent::ShutdownRequested => Self::ShutdownRequested,
            IpcEvent::SubscriptionReady { subscription_id } => {
                Self::SubscriptionReady { subscription_id }
            }
            IpcEvent::SignatureDatabaseImported { result } => Self::SignatureDatabaseImported {
                result: signature_import_result_from_ipc(result),
            },
            IpcEvent::RulesValidated { report } => Self::RulesValidated { report },
            IpcEvent::YaraEngineCacheInspected { status } => Self::YaraEngineCacheInspected {
                status: status.map(yara_engine_cache_status_from_ipc),
            },
            IpcEvent::YaraEngineCacheRefreshed { status } => Self::YaraEngineCacheRefreshed {
                status: status.map(yara_engine_cache_status_from_ipc),
            },
            IpcEvent::DashboardSummary { summary } => Self::DashboardSummary { summary },
            IpcEvent::HistorySearchResults { events } => Self::HistorySearchResults { events },
            IpcEvent::FindingDrillDown { drill_down } => Self::FindingDrillDown { drill_down },
            IpcEvent::HistoryIndex { index } => Self::HistoryIndex { index },
            IpcEvent::HistoryEvent { scan_id, event } => Self::HistoryEvent { scan_id, event },
            IpcEvent::HistoryHashEntry { sha256, entry } => {
                Self::HistoryHashEntry { sha256, entry }
            }
            IpcEvent::SandboxTracesForScan { scan_id, traces } => Self::SandboxTracesForScan {
                scan_id,
                traces: claw_ipc::sandbox_traces_from_ipc(traces),
            },
            IpcEvent::SandboxTracesForHash { sha256, traces } => Self::SandboxTracesForHash {
                sha256,
                traces: claw_ipc::sandbox_traces_from_ipc(traces),
            },
            IpcEvent::QuarantineEntries { entries } => Self::QuarantineEntries { entries },
            IpcEvent::QuarantineAuditEntries {
                artifact_id,
                entries,
            } => Self::QuarantineAuditEntries {
                artifact_id,
                entries,
            },
            IpcEvent::QuarantineLoaded { artifact_id, entry } => {
                Self::QuarantineLoaded { artifact_id, entry }
            }
            IpcEvent::QuarantineRestored { artifact_id, path } => {
                Self::QuarantineRestored { artifact_id, path }
            }
            IpcEvent::QuarantineExported {
                artifact_id,
                result,
            } => Self::QuarantineExported {
                artifact_id,
                result,
            },
            IpcEvent::QuarantineDeleted { artifact_id, entry } => {
                Self::QuarantineDeleted { artifact_id, entry }
            }
            IpcEvent::QuarantineRescanned {
                artifact_id,
                report,
            } => Self::QuarantineRescanned {
                artifact_id,
                report,
            },
        }
    }
}
