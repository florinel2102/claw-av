// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    app::{history_service, quarantine_service},
    sqlite::repos::{
        daemon_event_repo::SqliteDaemonEventRepository, daemon_job_repo::SqliteDaemonJobRepository,
        signature_repo::SqliteSignatureRepository,
    },
};
use std::path::{Path, PathBuf};

pub use crate::sqlite::repos::daemon_event_repo::{
    NewStoredDaemonEvent, StoredDaemonEvent, StoredDaemonEventKind, StoredDaemonEventSource,
};
pub use crate::sqlite::repos::daemon_job_repo::{
    NewStoredDaemonJob, StoredDaemonJob, StoredDaemonJobSource, StoredDaemonJobStatus,
};
pub use crate::sqlite::repos::signature_repo::StoredSha256Signature;
pub use claw_core::api::AppConfig;
pub use claw_core::domain::{
    DashboardFamilySummary, DashboardSummary, DashboardTodaySummary, DashboardVerdictTrendPoint,
    FindingDrillDown, QuarantineAuditAction, QuarantineAuditEntry, QuarantineEntry,
    QuarantineExportResult, QuarantineRescanSnapshot, SandboxTraceRecord, ScanHistoryEvent,
    ScanHistoryHashEntry, ScanHistoryIndex, ScanHistorySearchQuery, ScanTargetReport,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct QuarantineCounts {
    pub active: usize,
    pub restored: usize,
    pub deleted: usize,
    pub total: usize,
}

pub fn attach_history_comparison(
    report: &mut ScanTargetReport,
    config: &AppConfig,
) -> crate::Result<()> {
    history_service::attach_history_comparison_with_config(report, config)
}

pub fn record_scan_target_report(
    report: &ScanTargetReport,
    target_path: &Path,
    recursive: bool,
    config: &AppConfig,
) -> crate::Result<()> {
    history_service::record_scan_target_report_with_config(report, target_path, recursive, config)
}

pub fn list_sandbox_traces_for_scan(
    scan_id: &str,
    config: &AppConfig,
) -> crate::Result<Vec<SandboxTraceRecord>> {
    list_sandbox_traces_for_scan_with_limit(scan_id, None, config)
}

pub fn list_sandbox_traces_for_scan_with_limit(
    scan_id: &str,
    limit: Option<usize>,
    config: &AppConfig,
) -> crate::Result<Vec<SandboxTraceRecord>> {
    let repository = crate::sqlite::repos::history_repo::SqliteHistoryRepository::open(config)?;
    repository.list_sandbox_traces_for_scan_with_limit(scan_id, limit)
}

pub fn list_sandbox_traces_for_hash(
    sha256: &str,
    limit: usize,
    config: &AppConfig,
) -> crate::Result<Vec<SandboxTraceRecord>> {
    let repository = crate::sqlite::repos::history_repo::SqliteHistoryRepository::open(config)?;
    repository.list_sandbox_traces_for_hash(sha256, limit)
}

pub fn load_history_index(config: &AppConfig) -> crate::Result<ScanHistoryIndex> {
    let repository = crate::sqlite::repos::history_repo::SqliteHistoryRepository::open(config)?;
    repository.load_index()
}

pub fn search_history_events(
    query: &ScanHistorySearchQuery,
    config: &AppConfig,
) -> crate::Result<Vec<ScanHistoryEvent>> {
    let repository = crate::sqlite::repos::history_repo::SqliteHistoryRepository::open(config)?;
    repository.search_history_events(query)
}

pub fn load_dashboard_summary(config: &AppConfig) -> crate::Result<DashboardSummary> {
    load_dashboard_summary_with_window(7, config)
}

pub fn load_dashboard_summary_with_window(
    window_days: usize,
    config: &AppConfig,
) -> crate::Result<DashboardSummary> {
    let repository = crate::sqlite::repos::history_repo::SqliteHistoryRepository::open(config)?;
    repository.load_dashboard_summary(window_days)
}

pub fn load_history_event(
    scan_id: &str,
    config: &AppConfig,
) -> crate::Result<Option<ScanHistoryEvent>> {
    let repository = crate::sqlite::repos::history_repo::SqliteHistoryRepository::open(config)?;
    repository.load_scan_event(scan_id)
}

pub fn load_history_hash_entry(
    sha256: &str,
    config: &AppConfig,
) -> crate::Result<Option<ScanHistoryHashEntry>> {
    let repository = crate::sqlite::repos::history_repo::SqliteHistoryRepository::open(config)?;
    repository.load_hash_entry(sha256)
}

pub fn load_finding_drill_down(
    scan_id: &str,
    file_path: &Path,
    finding_id: &str,
    config: &AppConfig,
) -> crate::Result<Option<FindingDrillDown>> {
    let repository = crate::sqlite::repos::history_repo::SqliteHistoryRepository::open(config)?;
    repository.load_finding_drill_down(scan_id, file_path, finding_id)
}

pub fn quarantine_scan_target_report(
    report: &ScanTargetReport,
    config: &AppConfig,
) -> crate::Result<Vec<QuarantineEntry>> {
    quarantine_service::quarantine_scan_target_report_with_config(report, config)
}

pub fn list_quarantine_entries(config: &AppConfig) -> crate::Result<Vec<QuarantineEntry>> {
    quarantine_service::list_quarantine_entries_with_config(config)
}

pub fn list_quarantine_entries_with_filter(
    status: Option<crate::domain::QuarantineEntryStatus>,
    limit: Option<usize>,
    config: &AppConfig,
) -> crate::Result<Vec<QuarantineEntry>> {
    quarantine_service::list_quarantine_entries_with_filter_with_config(status, limit, config)
}

pub fn list_quarantine_audit_entries(
    artifact_id: Option<&str>,
    limit: Option<usize>,
    config: &AppConfig,
) -> crate::Result<Vec<QuarantineAuditEntry>> {
    quarantine_service::list_quarantine_audit_entries_with_config(artifact_id, limit, config)
}

pub fn load_quarantine_counts(config: &AppConfig) -> crate::Result<QuarantineCounts> {
    quarantine_service::load_quarantine_counts_with_config(config)
}

pub fn restore_quarantine_entry(
    artifact_id: &str,
    output: Option<&Path>,
    config: &AppConfig,
) -> crate::Result<PathBuf> {
    quarantine_service::restore_quarantine_entry_with_config(artifact_id, output, config)
}

pub fn export_quarantine_entry(
    artifact_id: &str,
    output: Option<&Path>,
    config: &AppConfig,
) -> crate::Result<QuarantineExportResult> {
    quarantine_service::export_quarantine_entry_with_config(artifact_id, output, config)
}

pub fn delete_quarantine_entry(
    artifact_id: &str,
    config: &AppConfig,
) -> crate::Result<QuarantineEntry> {
    quarantine_service::delete_quarantine_entry_with_config(artifact_id, config)
}

pub fn load_quarantine_entry(
    artifact_id: &str,
    config: &AppConfig,
) -> crate::Result<QuarantineEntry> {
    quarantine_service::load_quarantine_entry_with_config(artifact_id, config)
}

pub fn update_quarantine_last_rescan(
    artifact_id: &str,
    last_rescan: QuarantineRescanSnapshot,
    config: &AppConfig,
) -> crate::Result<QuarantineEntry> {
    quarantine_service::update_quarantine_last_rescan_with_config(artifact_id, last_rescan, config)
}

pub fn with_quarantine_entry_artifact<T, F>(
    artifact_id: &str,
    config: &AppConfig,
    work: F,
) -> crate::Result<T>
where
    F: FnOnce(&Path) -> crate::Result<T>,
{
    quarantine_service::with_quarantine_entry_artifact_with_config(artifact_id, config, work)
}

pub fn replace_sha256_signatures(
    source_path: &str,
    records: &[StoredSha256Signature],
    config: &AppConfig,
) -> crate::Result<()> {
    let mut repository = SqliteSignatureRepository::open(config)?;
    repository.replace_sha256_signatures(source_path, records)
}

pub fn load_sha256_signatures(
    source_path: &str,
    config: &AppConfig,
) -> crate::Result<Vec<StoredSha256Signature>> {
    let repository = SqliteSignatureRepository::open(config)?;
    repository.load_sha256_signatures(source_path)
}

pub fn load_all_sha256_signatures(config: &AppConfig) -> crate::Result<Vec<StoredSha256Signature>> {
    let repository = SqliteSignatureRepository::open(config)?;
    repository.load_all_sha256_signatures()
}

pub fn append_daemon_event(event: &NewStoredDaemonEvent, config: &AppConfig) -> crate::Result<()> {
    let repository = SqliteDaemonEventRepository::open(config)?;
    repository.append_event(event)
}

pub fn list_recent_daemon_events(
    limit: usize,
    config: &AppConfig,
) -> crate::Result<Vec<StoredDaemonEvent>> {
    list_recent_daemon_events_window(limit, None, config)
}

pub fn list_recent_daemon_events_window(
    limit: usize,
    before_id: Option<u64>,
    config: &AppConfig,
) -> crate::Result<Vec<StoredDaemonEvent>> {
    let repository = SqliteDaemonEventRepository::open(config)?;
    repository.list_recent_events(limit, before_id)
}

pub fn upsert_daemon_job(job: &NewStoredDaemonJob, config: &AppConfig) -> crate::Result<()> {
    let repository = SqliteDaemonJobRepository::open(config)?;
    repository.upsert_job(job)
}

pub fn list_recent_daemon_jobs(
    limit: usize,
    config: &AppConfig,
) -> crate::Result<Vec<StoredDaemonJob>> {
    list_recent_daemon_jobs_window(limit, None, config)
}

pub fn list_recent_daemon_jobs_window(
    limit: usize,
    before_id: Option<u64>,
    config: &AppConfig,
) -> crate::Result<Vec<StoredDaemonJob>> {
    let repository = SqliteDaemonJobRepository::open(config)?;
    repository.list_recent_jobs(limit, before_id)
}

pub fn mark_stale_daemon_jobs_as_failed(
    current_session_id: &str,
    detail: &str,
    config: &AppConfig,
) -> crate::Result<usize> {
    let repository = SqliteDaemonJobRepository::open(config)?;
    repository.mark_stale_jobs_as_failed(current_session_id, detail)
}
