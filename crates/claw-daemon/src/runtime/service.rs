// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::{
    queue::{JobExecutionRecord, JobLifecycleEvent},
    submission::ScanJobSubmission,
    worker::ScanWorker,
    yara_runtime::{YaraRuntime, YaraRuntimeStatus},
};
use claw_app::api::{
    AppConfig, DashboardSummary, DirectoryScanProgress, DirectoryScanProgressPhase,
    FindingDrillDown, IocDatabase, JobId, JobResult, JobStatus, JobSummary, PolicySettings,
    QuarantineAuditEntry, QuarantineEntry, QuarantineEntryStatus, QuarantineExportResult,
    RulesValidationReport, SandboxTraceRecord, ScanHistoryEvent, ScanHistoryHashEntry,
    ScanHistoryIndex, ScanHistorySearchQuery, ScanTargetReport, SignatureImportResult,
    load_app_config, load_dashboard_summary_with_window, load_finding_drill_down,
    load_policy_settings, policy_settings_from_config, save_app_config, save_policy_settings,
    search_history_events,
};
use claw_ipc::{
    IpcBootstrapState, IpcRuntimeHealth, IpcScanProgress, IpcStreamEnvelope, IpcStreamEvent,
};
use claw_scanner::Result;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::broadcast;

mod mappings;
mod persistence;

#[derive(Debug, Clone)]
pub enum WorkerCommand {
    Submit {
        submission: ScanJobSubmission,
    },
    Cancel {
        job_id: JobId,
    },
    Tick,
    RunUntilIdle,
    DrainFinished,
    QueryPendingLen,
    QueryCapacity,
    ListPending,
    ListRecent {
        limit: Option<usize>,
        before_id: Option<u64>,
    },
    ListEvents {
        limit: usize,
        before_id: Option<u64>,
    },
    ReloadConfig {
        config: AppConfig,
    },
    LoadAppConfig {
        path: Option<PathBuf>,
    },
    SaveAppConfig {
        path: PathBuf,
        config: AppConfig,
    },
    LoadPolicySettings {
        path: Option<PathBuf>,
    },
    SavePolicySettings {
        path: PathBuf,
        settings: PolicySettings,
    },
    QueryStatus {
        job_id: JobId,
    },
    QueryResult {
        job_id: JobId,
    },
    QueryFailure {
        job_id: JobId,
    },
    QueryYaraStatus,
    QueryRuntimeHealth,
    LoadBootstrapState,
    Shutdown,
    SubscribeEvents,
    ImportSignatureDatabase {
        path: PathBuf,
    },
    ValidateRules,
    InspectYaraEngineCache,
    RefreshYaraEngineCache,
    LoadHistoryIndex,
    LoadDashboardSummary {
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
        limit: Option<usize>,
    },
    ListSandboxTracesForHash {
        sha256: String,
        limit: usize,
    },
    ListQuarantineEntries {
        limit: Option<usize>,
        status: Option<QuarantineEntryStatus>,
    },
    ListQuarantineAuditEntries {
        artifact_id: Option<String>,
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

#[derive(Debug, Clone)]
pub enum WorkerEvent {
    Submitted {
        job_id: JobId,
    },
    QueueFull {
        max_depth: usize,
    },
    Cancelled {
        record: Option<JobExecutionRecord>,
    },
    TickComplete {
        record: Option<JobExecutionRecord>,
    },
    RunComplete {
        records: Vec<JobExecutionRecord>,
    },
    FinishedDrained {
        records: Vec<JobExecutionRecord>,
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
        jobs: Vec<JobSummary>,
    },
    RecentJobs {
        jobs: Vec<RecentJobEntry>,
    },
    RecentEvents {
        events: Vec<RecentEventEntry>,
    },
    ConfigReloaded {
        max_queue_depth: usize,
        recent_jobs_limit: usize,
        yara_status: YaraRuntimeStatus,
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
        settings: PolicySettings,
    },
    PolicySettingsSaved {
        path: PathBuf,
    },
    Status {
        job_id: JobId,
        status: Option<JobStatus>,
    },
    Result {
        job_id: JobId,
        result: Option<JobResult>,
    },
    Failure {
        job_id: JobId,
        message: Option<String>,
    },
    YaraStatus {
        status: YaraRuntimeStatus,
    },
    RuntimeHealth {
        health: IpcRuntimeHealth,
    },
    BootstrapState {
        state: IpcBootstrapState,
    },
    ShutdownRequested,
    SubscriptionReady {
        subscription_id: u64,
    },
    SignatureDatabaseImported {
        result: SignatureImportResult,
    },
    RulesValidated {
        report: RulesValidationReport,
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
    YaraEngineCacheInspected {
        status: Option<claw_scanner::api::YaraEngineCacheStatus>,
    },
    YaraEngineCacheRefreshed {
        status: Option<claw_scanner::api::YaraEngineCacheStatus>,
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
        traces: Vec<SandboxTraceRecord>,
    },
    SandboxTracesForHash {
        sha256: String,
        traces: Vec<SandboxTraceRecord>,
    },
    QuarantineEntries {
        entries: Vec<QuarantineEntry>,
    },
    QuarantineAuditEntries {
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecentJobEntry {
    pub cursor_id: Option<u64>,
    pub summary: JobSummary,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecentEventEntry {
    pub cursor_id: Option<u64>,
    pub event: JobLifecycleEvent,
}

#[derive(Debug)]
pub struct ScanWorkerService {
    worker: ScanWorker,
    yara_runtime: YaraRuntime,
    config: AppConfig,
    daemon_session_id: String,
    event_tx: Option<broadcast::Sender<IpcStreamEnvelope>>,
    next_stream_sequence_id: AtomicU64,
    job_submitted_at: BTreeMap<JobId, claw_scanner::domain::UtcTimestamp>,
    persisted_event_count: usize,
}

impl ScanWorkerService {
    pub fn new(config: AppConfig, ioc_database: Option<IocDatabase>) -> Self {
        let mut yara_runtime = YaraRuntime::new(config.clone());
        yara_runtime.refresh();

        let worker = ScanWorker::new(config.clone(), ioc_database);
        let persisted_event_count = worker.event_count();
        let daemon_session_id = format!(
            "{}:{}",
            std::process::id(),
            claw_scanner::domain::UtcTimestamp::now().as_str()
        );

        let service = Self {
            worker,
            yara_runtime,
            config,
            daemon_session_id,
            event_tx: None,
            next_stream_sequence_id: AtomicU64::new(0),
            job_submitted_at: BTreeMap::new(),
            persisted_event_count,
        };
        service.normalize_in_flight_jobs_from_previous_sessions();
        service
    }

    pub fn new_with_event_sink(
        config: AppConfig,
        ioc_database: Option<IocDatabase>,
        event_tx: broadcast::Sender<IpcStreamEnvelope>,
    ) -> Self {
        let mut service = Self::new(config, ioc_database);
        service.worker.set_event_sink(event_tx.clone());
        service.event_tx = Some(event_tx);
        service
    }

    pub fn handle(&mut self, command: WorkerCommand) -> Result<WorkerEvent> {
        let mut synced_with_store = false;
        let event = match command {
            WorkerCommand::Submit { submission } => match self.worker.submit(submission) {
                Ok(super::queue::EnqueueOutcome::Enqueued(job_id))
                | Ok(super::queue::EnqueueOutcome::Deduplicated(job_id)) => {
                    WorkerEvent::Submitted { job_id }
                }
                Err(super::queue::EnqueueError::QueueFull { max_depth }) => {
                    WorkerEvent::QueueFull { max_depth }
                }
            },
            WorkerCommand::Cancel { job_id } => WorkerEvent::Cancelled {
                record: self.worker.cancel(job_id),
            },
            WorkerCommand::Tick => {
                let event_tx = self.event_tx.clone();
                let next_stream_sequence_id = &self.next_stream_sequence_id;
                let mut progress = move |progress: DirectoryScanProgress| {
                    emit_scan_progress_event(event_tx.as_ref(), next_stream_sequence_id, progress);
                };
                WorkerEvent::TickComplete {
                    record: self.worker.tick_with_progress(&mut progress)?,
                }
            }
            WorkerCommand::RunUntilIdle => {
                let event_tx = self.event_tx.clone();
                let next_stream_sequence_id = &self.next_stream_sequence_id;
                let mut progress = move |progress: DirectoryScanProgress| {
                    emit_scan_progress_event(event_tx.as_ref(), next_stream_sequence_id, progress);
                };
                WorkerEvent::RunComplete {
                    records: self.worker.run_until_idle_with_progress(&mut progress)?,
                }
            }
            WorkerCommand::DrainFinished => WorkerEvent::FinishedDrained {
                records: self.worker.drain_finished(),
            },
            WorkerCommand::QueryPendingLen => WorkerEvent::PendingLen {
                pending: self.worker.pending_len(),
            },
            WorkerCommand::QueryCapacity => WorkerEvent::Capacity {
                pending: self.worker.pending_len(),
                max_depth: self.worker.max_queue_depth(),
                remaining: self.worker.remaining_capacity(),
            },
            WorkerCommand::ListPending => WorkerEvent::PendingJobs {
                jobs: self.worker.pending_jobs(),
            },
            WorkerCommand::ListRecent { limit, before_id } => {
                self.persist_new_events()?;
                synced_with_store = true;
                WorkerEvent::RecentJobs {
                    jobs: self.load_recent_jobs(limit, before_id),
                }
            }
            WorkerCommand::ListEvents { limit, before_id } => {
                self.persist_new_events()?;
                synced_with_store = true;
                WorkerEvent::RecentEvents {
                    events: self.load_recent_events(limit, before_id),
                }
            }
            WorkerCommand::ReloadConfig { config } => {
                self.worker.apply_runtime_config(&config);
                self.yara_runtime.apply_config(config.clone());
                self.yara_runtime.refresh();
                self.config = config;
                WorkerEvent::ConfigReloaded {
                    max_queue_depth: self.worker.max_queue_depth(),
                    recent_jobs_limit: self.worker.recent_jobs_limit(),
                    yara_status: self.yara_runtime.status(),
                }
            }
            WorkerCommand::LoadAppConfig { path } => {
                let config = match path.as_ref() {
                    Some(path) => load_app_config(Some(path))?,
                    None => self.config.clone(),
                };
                WorkerEvent::AppConfigLoaded { path, config }
            }
            WorkerCommand::SaveAppConfig { path, config } => {
                save_app_config(&path, &config)?;
                WorkerEvent::AppConfigSaved { path }
            }
            WorkerCommand::LoadPolicySettings { path } => {
                let settings = match path.as_ref() {
                    Some(path) => load_policy_settings(Some(path))?,
                    None => policy_settings_from_config(&self.config),
                };
                WorkerEvent::PolicySettingsLoaded { path, settings }
            }
            WorkerCommand::SavePolicySettings { path, settings } => {
                save_policy_settings(&path, &settings)?;
                WorkerEvent::PolicySettingsSaved { path }
            }
            WorkerCommand::QueryStatus { job_id } => WorkerEvent::Status {
                job_id,
                status: self.worker.status(job_id),
            },
            WorkerCommand::QueryResult { job_id } => WorkerEvent::Result {
                job_id,
                result: self.worker.result(job_id).cloned(),
            },
            WorkerCommand::QueryFailure { job_id } => WorkerEvent::Failure {
                job_id,
                message: self.worker.failure(job_id).map(str::to_owned),
            },
            WorkerCommand::QueryYaraStatus => {
                self.yara_runtime.refresh();
                WorkerEvent::YaraStatus {
                    status: self.yara_runtime.status(),
                }
            }
            WorkerCommand::QueryRuntimeHealth => WorkerEvent::RuntimeHealth {
                health: self.runtime_health(),
            },
            WorkerCommand::LoadBootstrapState => {
                synced_with_store = true;
                WorkerEvent::BootstrapState {
                    state: self.load_bootstrap_state()?,
                }
            }
            WorkerCommand::Shutdown => WorkerEvent::ShutdownRequested,
            WorkerCommand::SubscribeEvents => WorkerEvent::SubscriptionReady { subscription_id: 0 },
            WorkerCommand::ImportSignatureDatabase { path } => {
                WorkerEvent::SignatureDatabaseImported {
                    result: claw_app::api::import_signature_database(&path, &self.config)?,
                }
            }
            WorkerCommand::ValidateRules => WorkerEvent::RulesValidated {
                report: claw_app::api::validate_rules(&self.config)?,
            },
            WorkerCommand::InspectYaraEngineCache => WorkerEvent::YaraEngineCacheInspected {
                status: claw_app::api::inspect_yara_engine_cache(&self.config)?,
            },
            WorkerCommand::RefreshYaraEngineCache => WorkerEvent::YaraEngineCacheRefreshed {
                status: claw_app::api::refresh_yara_engine_cache(&self.config)?,
            },
            WorkerCommand::LoadHistoryIndex => WorkerEvent::HistoryIndex {
                index: claw_app::api::load_history_index(&self.config)?,
            },
            WorkerCommand::LoadDashboardSummary { window_days } => WorkerEvent::DashboardSummary {
                summary: load_dashboard_summary_with_window(
                    window_days.unwrap_or(7),
                    &self.config,
                )?,
            },
            WorkerCommand::SearchHistory { query } => WorkerEvent::HistorySearchResults {
                events: search_history_events(&query, &self.config)?,
            },
            WorkerCommand::LoadHistoryEvent { scan_id } => WorkerEvent::HistoryEvent {
                event: claw_app::api::load_history_event(&scan_id, &self.config)?,
                scan_id,
            },
            WorkerCommand::LoadHistoryHashEntry { sha256 } => WorkerEvent::HistoryHashEntry {
                entry: claw_app::api::load_history_hash_entry(&sha256, &self.config)?,
                sha256,
            },
            WorkerCommand::LoadFindingDrillDown {
                scan_id,
                file_path,
                finding_id,
            } => WorkerEvent::FindingDrillDown {
                drill_down: load_finding_drill_down(&scan_id, &file_path, &finding_id, &self.config)?
                    .ok_or_else(|| claw_scanner::ClawError::Database {
                        path: self.config.history.path.clone(),
                        message: format!(
                            "finding drill-down not found for scan_id={scan_id}, file_path={}, finding_id={finding_id}",
                            file_path.display()
                        ),
                    })?,
            },
            WorkerCommand::ListSandboxTracesForScan { scan_id, limit } => {
                WorkerEvent::SandboxTracesForScan {
                    traces: claw_app::api::list_sandbox_traces_for_scan_with_limit(
                        &scan_id,
                        limit,
                        &self.config,
                    )?,
                    scan_id,
                }
            }
            WorkerCommand::ListSandboxTracesForHash { sha256, limit } => {
                WorkerEvent::SandboxTracesForHash {
                    traces: claw_app::api::list_sandbox_traces_for_hash(
                        &sha256,
                        limit,
                        &self.config,
                    )?,
                    sha256,
                }
            }
            WorkerCommand::ListQuarantineEntries { limit, status } => {
                WorkerEvent::QuarantineEntries {
                    entries: claw_app::api::list_quarantine_entries_with_filter(
                        status,
                        limit,
                        &self.config,
                    )?,
                }
            }
            WorkerCommand::ListQuarantineAuditEntries { artifact_id, limit } => {
                WorkerEvent::QuarantineAuditEntries {
                    artifact_id: artifact_id.clone(),
                    entries: claw_app::api::list_quarantine_audit_entries(
                        artifact_id.as_deref(),
                        limit,
                        &self.config,
                    )?,
                }
            }
            WorkerCommand::LoadQuarantineEntry { artifact_id } => WorkerEvent::QuarantineLoaded {
                entry: Some(claw_app::api::load_quarantine_entry(
                    &artifact_id,
                    &self.config,
                )?),
                artifact_id,
            },
            WorkerCommand::RestoreQuarantineEntry {
                artifact_id,
                output,
            } => WorkerEvent::QuarantineRestored {
                path: claw_app::api::restore_quarantine_entry(
                    &artifact_id,
                    output.as_deref(),
                    &self.config,
                )?,
                artifact_id,
            },
            WorkerCommand::ExportQuarantineEntry {
                artifact_id,
                output,
            } => WorkerEvent::QuarantineExported {
                result: claw_app::api::export_quarantine_entry(
                    &artifact_id,
                    output.as_deref(),
                    &self.config,
                )?,
                artifact_id,
            },
            WorkerCommand::DeleteQuarantineEntry { artifact_id } => {
                WorkerEvent::QuarantineDeleted {
                    entry: claw_app::api::delete_quarantine_entry(&artifact_id, &self.config)?,
                    artifact_id,
                }
            }
            WorkerCommand::RescanQuarantineEntry { artifact_id } => {
                WorkerEvent::QuarantineRescanned {
                    report: claw_app::api::rescan_quarantine_entry(&artifact_id, &self.config)?,
                    artifact_id,
                }
            }
        };

        if !synced_with_store {
            self.persist_new_events()?;
        }

        Ok(event)
    }

    fn runtime_health(&self) -> IpcRuntimeHealth {
        IpcRuntimeHealth {
            pending_jobs: self.worker.pending_len(),
            max_queue_depth: self.worker.max_queue_depth(),
            remaining_capacity: self.worker.remaining_capacity(),
            yara_status: crate::runtime::ipc::yara_status_to_ipc(self.yara_runtime.status()),
        }
    }
}

fn emit_scan_progress_event(
    event_tx: Option<&broadcast::Sender<IpcStreamEnvelope>>,
    sequence_id: &AtomicU64,
    progress: DirectoryScanProgress,
) {
    emit_stream_event(
        event_tx,
        sequence_id,
        IpcStreamEvent::ScanProgress {
            progress: scan_progress_to_ipc(progress),
        },
    );
}

fn emit_stream_event(
    event_tx: Option<&broadcast::Sender<IpcStreamEnvelope>>,
    sequence_id: &AtomicU64,
    event: IpcStreamEvent,
) {
    let Some(event_tx) = event_tx else {
        return;
    };

    let sequence_id = sequence_id.fetch_add(1, Ordering::Relaxed) + 1;
    let envelope = IpcStreamEnvelope {
        protocol_version: claw_ipc::IPC_PROTOCOL_VERSION,
        sequence_id,
        event,
    };
    let _ = event_tx.send(envelope);
}

fn scan_progress_to_ipc(progress: DirectoryScanProgress) -> IpcScanProgress {
    IpcScanProgress {
        target_path: progress.target_path,
        recursive: progress.recursive,
        phase: match progress.phase {
            DirectoryScanProgressPhase::Started => claw_ipc::IpcScanProgressPhase::Started,
            DirectoryScanProgressPhase::Running => claw_ipc::IpcScanProgressPhase::Running,
            DirectoryScanProgressPhase::Completed => claw_ipc::IpcScanProgressPhase::Completed,
        },
        processed_entries: progress.processed_entries,
        discovered_files: progress.discovered_files,
        scanned_files: progress.scanned_files,
        issues: progress.issues,
        current_path: progress.current_path,
    }
}
