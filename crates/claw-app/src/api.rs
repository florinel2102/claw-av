// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    ClawError,
    app::{action_dispatcher, history_service, quarantine_service, signature_service},
};
use std::{
    io,
    path::{Path, PathBuf},
};
use tracing::warn;

pub use claw_core::domain::{
    DashboardFamilySummary, DashboardSummary, DashboardTodaySummary, DashboardVerdictTrendPoint,
    FindingDrillDown,
};
pub use claw_scanner::api::{
    AppConfig, IocDatabase, ScanProfile, Sha256SignatureRecord, SignatureDatabase, SignatureSource,
    YaraEngineCacheState, YaraEngineCacheStatus, apply_scan_profile, load_app_config,
    load_ioc_database,
};
pub use claw_scanner::domain::{
    QuarantineAuditAction, QuarantineAuditEntry, QuarantineEntry, QuarantineEntryStatus,
    QuarantineExportResult, RulesValidationReport, SandboxTraceRecord, ScanHistoryEvent,
    ScanHistoryHashEntry, ScanHistoryIndex, ScanHistorySearchQuery, ScanTargetReport,
};
pub use claw_scanner::runtime::{
    JobId, JobResult, JobSource, JobStatus, JobSummary, ScanRequestOwned,
};
pub use claw_scanner::{DirectoryScanProgress, DirectoryScanProgressPhase};
pub use signature_service::SignatureImportResult;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySettings {
    pub allowlist_hashes: Vec<String>,
    pub allowlist_paths: Vec<PathBuf>,
    pub dry_run: bool,
    pub quarantine_min_verdict: claw_scanner::domain::Verdict,
    pub alert_min_verdict: claw_scanner::domain::Verdict,
}

impl Default for PolicySettings {
    fn default() -> Self {
        Self {
            allowlist_hashes: Vec::new(),
            allowlist_paths: Vec::new(),
            dry_run: false,
            quarantine_min_verdict: claw_scanner::domain::Verdict::Suspicious,
            alert_min_verdict: claw_scanner::domain::Verdict::Suspicious,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostScanActionsSummary {
    pub dry_run: bool,
    pub planned_actions: usize,
    pub planned_quarantine_actions: usize,
    pub planned_alert_actions: usize,
    pub quarantined_entries: usize,
    pub alerts_emitted: usize,
    pub dispatch_error: Option<String>,
}

impl PostScanActionsSummary {
    pub fn should_emit_daemon_event(&self) -> bool {
        self.planned_actions > 0 || self.dispatch_error.is_some()
    }

    pub fn daemon_event_detail(&self) -> String {
        let mut detail = format!(
            "dry_run={} planned_actions={} planned_quarantine_actions={} planned_alert_actions={} quarantined_entries={} alerts_emitted={}",
            self.dry_run,
            self.planned_actions,
            self.planned_quarantine_actions,
            self.planned_alert_actions,
            self.quarantined_entries,
            self.alerts_emitted
        );
        if let Some(error) = &self.dispatch_error {
            detail.push_str(" dispatch_error=");
            detail.push_str(error);
        }
        detail
    }
}

#[derive(Debug, Clone)]
pub struct ScanRequestOutcome {
    pub result: JobResult,
    pub post_scan_actions: Option<PostScanActionsSummary>,
}

pub fn scan_target(
    path: &Path,
    recursive: bool,
    ioc_database: Option<&IocDatabase>,
    config: &AppConfig,
) -> crate::Result<ScanTargetReport> {
    let effective_ioc_database = active_signature_database_for_scan(ioc_database, config);
    let ioc_database = ioc_database.or(effective_ioc_database.as_ref());
    let mut report = claw_scanner::api::scan_target(path, recursive, ioc_database, config)?;
    if let Err(error) = history_service::attach_history_comparison_with_config(&mut report, config)
    {
        warn!(
            target = %path.display(),
            recursive,
            error = %error,
            "failed to attach scan history comparison"
        );
    }
    if let Err(error) =
        history_service::record_scan_target_report_with_config(&report, path, recursive, config)
    {
        warn!(
            target = %path.display(),
            recursive,
            error = %error,
            "failed to record scan history"
        );
    }
    Ok(report)
}

pub fn save_app_config(path: &Path, config: &AppConfig) -> crate::Result<()> {
    claw_core::api::save_app_config(path, config)
}

pub fn load_policy_settings(path: Option<&Path>) -> crate::Result<PolicySettings> {
    let config = claw_core::api::load_app_config(path)?;
    Ok(policy_settings_from_config(&config))
}

pub fn save_policy_settings(path: &Path, settings: &PolicySettings) -> crate::Result<()> {
    let mut config = match path.exists() {
        true => claw_core::api::load_app_config(Some(path))?,
        false => AppConfig::default(),
    };
    apply_policy_settings(&mut config, settings);
    claw_core::api::save_app_config(path, &config)
}

pub fn policy_settings_from_config(config: &AppConfig) -> PolicySettings {
    PolicySettings {
        allowlist_hashes: config.policy.allowlist_hashes.clone(),
        allowlist_paths: config.policy.allowlist_paths.clone(),
        dry_run: config.actions.dry_run,
        quarantine_min_verdict: config.actions.quarantine_min_verdict,
        alert_min_verdict: config.actions.alert_min_verdict,
    }
}

pub fn apply_policy_settings(config: &mut AppConfig, settings: &PolicySettings) {
    config.policy.allowlist_hashes = settings.allowlist_hashes.clone();
    config.policy.allowlist_paths = settings.allowlist_paths.clone();
    config.actions.dry_run = settings.dry_run;
    config.actions.quarantine_min_verdict = settings.quarantine_min_verdict;
    config.actions.alert_min_verdict = settings.alert_min_verdict;
}

pub fn scan_target_with_progress<F>(
    path: &Path,
    recursive: bool,
    ioc_database: Option<&IocDatabase>,
    config: &AppConfig,
    progress: &mut F,
) -> crate::Result<ScanTargetReport>
where
    F: FnMut(DirectoryScanProgress),
{
    let effective_ioc_database = active_signature_database_for_scan(ioc_database, config);
    let ioc_database = ioc_database.or(effective_ioc_database.as_ref());
    let mut report = claw_scanner::api::scan_target_with_progress(
        path,
        recursive,
        ioc_database,
        config,
        progress,
    )?;
    if let Err(error) = history_service::attach_history_comparison_with_config(&mut report, config)
    {
        warn!(
            target = %path.display(),
            recursive,
            error = %error,
            "failed to attach scan history comparison"
        );
    }
    if let Err(error) =
        history_service::record_scan_target_report_with_config(&report, path, recursive, config)
    {
        warn!(
            target = %path.display(),
            recursive,
            error = %error,
            "failed to record scan history"
        );
    }
    Ok(report)
}

pub fn scan_request(
    request: &ScanRequestOwned,
    ioc_database: Option<&IocDatabase>,
    config: &AppConfig,
) -> crate::Result<JobResult> {
    scan_request_with_actions(request, ioc_database, config).map(|outcome| outcome.result)
}

pub fn scan_request_with_actions(
    request: &ScanRequestOwned,
    ioc_database: Option<&IocDatabase>,
    config: &AppConfig,
) -> crate::Result<ScanRequestOutcome> {
    match request {
        ScanRequestOwned::Target { path, recursive } => {
            let report = scan_target(path, *recursive, ioc_database, config)?;
            let post_scan_actions = dispatch_post_scan_actions(request, &report, config);
            Ok(ScanRequestOutcome {
                result: JobResult::Target(report),
                post_scan_actions,
            })
        }
        ScanRequestOwned::File { path } => {
            let report = scan_target(path, false, ioc_database, config)?;
            let post_scan_actions = dispatch_post_scan_actions(request, &report, config);
            match report {
                ScanTargetReport::SingleFile(file_report) => Ok(ScanRequestOutcome {
                    result: JobResult::File(file_report),
                    post_scan_actions,
                }),
                ScanTargetReport::Directory(_) => Err(ClawError::Io {
                    path: path.clone(),
                    source: io::Error::other(
                        "scan target resolved to a directory for file request",
                    ),
                }),
            }
        }
        ScanRequestOwned::Directory { path, recursive } => {
            let report = scan_target(path, *recursive, ioc_database, config)?;
            let post_scan_actions = dispatch_post_scan_actions(request, &report, config);
            match report {
                ScanTargetReport::Directory(batch_report) => Ok(ScanRequestOutcome {
                    result: JobResult::Directory(batch_report),
                    post_scan_actions,
                }),
                ScanTargetReport::SingleFile(_) => Err(ClawError::Io {
                    path: path.clone(),
                    source: io::Error::other(
                        "scan target resolved to a single file for directory request",
                    ),
                }),
            }
        }
    }
}

pub fn scan_request_with_actions_with_progress<F>(
    request: &ScanRequestOwned,
    ioc_database: Option<&IocDatabase>,
    config: &AppConfig,
    progress: &mut F,
) -> crate::Result<ScanRequestOutcome>
where
    F: FnMut(DirectoryScanProgress),
{
    match request {
        ScanRequestOwned::Target { path, recursive } => {
            let report =
                scan_target_with_progress(path, *recursive, ioc_database, config, progress)?;
            let post_scan_actions = dispatch_post_scan_actions(request, &report, config);
            Ok(ScanRequestOutcome {
                result: JobResult::Target(report),
                post_scan_actions,
            })
        }
        ScanRequestOwned::File { path } => {
            let report = scan_target_with_progress(path, false, ioc_database, config, progress)?;
            let post_scan_actions = dispatch_post_scan_actions(request, &report, config);
            match report {
                ScanTargetReport::SingleFile(file_report) => Ok(ScanRequestOutcome {
                    result: JobResult::File(file_report),
                    post_scan_actions,
                }),
                ScanTargetReport::Directory(_) => Err(ClawError::Io {
                    path: path.clone(),
                    source: io::Error::other(
                        "scan target resolved to a directory for file request",
                    ),
                }),
            }
        }
        ScanRequestOwned::Directory { path, recursive } => {
            let report =
                scan_target_with_progress(path, *recursive, ioc_database, config, progress)?;
            let post_scan_actions = dispatch_post_scan_actions(request, &report, config);
            match report {
                ScanTargetReport::Directory(batch_report) => Ok(ScanRequestOutcome {
                    result: JobResult::Directory(batch_report),
                    post_scan_actions,
                }),
                ScanTargetReport::SingleFile(_) => Err(ClawError::Io {
                    path: path.clone(),
                    source: io::Error::other(
                        "scan target resolved to a single file for directory request",
                    ),
                }),
            }
        }
    }
}

fn dispatch_post_scan_actions(
    request: &ScanRequestOwned,
    report: &ScanTargetReport,
    config: &AppConfig,
) -> Option<PostScanActionsSummary> {
    match action_dispatcher::dispatch_scan_target_report(report, config) {
        Ok((plan, outcome)) => {
            let summary = summarize_post_scan_actions(&plan, &outcome, config.actions.dry_run);
            summary.should_emit_daemon_event().then_some(summary)
        }
        Err(error) => {
            warn!(
                request = ?request,
                dry_run = config.actions.dry_run,
                error = %error,
                "failed to dispatch post-scan actions"
            );
            Some(PostScanActionsSummary {
                dry_run: config.actions.dry_run,
                planned_actions: 0,
                planned_quarantine_actions: 0,
                planned_alert_actions: 0,
                quarantined_entries: 0,
                alerts_emitted: 0,
                dispatch_error: Some(error.to_string()),
            })
        }
    }
}

fn summarize_post_scan_actions(
    plan: &action_dispatcher::ActionPlan,
    outcome: &action_dispatcher::ActionDispatchOutcome,
    dry_run: bool,
) -> PostScanActionsSummary {
    let planned_quarantine_actions = plan
        .actions
        .iter()
        .filter(|action| action.kind == action_dispatcher::PlannedActionKind::Quarantine)
        .count();
    let planned_alert_actions = plan
        .actions
        .iter()
        .filter(|action| action.kind == action_dispatcher::PlannedActionKind::Alert)
        .count();

    PostScanActionsSummary {
        dry_run,
        planned_actions: plan.actions.len(),
        planned_quarantine_actions,
        planned_alert_actions,
        quarantined_entries: outcome.quarantined_entries.len(),
        alerts_emitted: outcome.alerts_emitted,
        dispatch_error: None,
    }
}

pub fn scan_target_without_history(
    path: &Path,
    recursive: bool,
    ioc_database: Option<&IocDatabase>,
    config: &AppConfig,
) -> crate::Result<ScanTargetReport> {
    let effective_ioc_database = active_signature_database_for_scan(ioc_database, config);
    claw_scanner::api::scan_target(
        path,
        recursive,
        ioc_database.or(effective_ioc_database.as_ref()),
        config,
    )
}

pub fn import_signature_database(
    path: &Path,
    config: &AppConfig,
) -> crate::Result<SignatureImportResult> {
    signature_service::import_signature_database_with_config(path, config)
}

pub fn load_signature_database(path: &Path, config: &AppConfig) -> crate::Result<IocDatabase> {
    signature_service::load_signature_database_with_config(path, config)
}

pub fn resolve_signature_database(path: &Path, config: &AppConfig) -> crate::Result<IocDatabase> {
    signature_service::resolve_signature_database_with_config(path, config)
}

pub fn validate_rules(config: &AppConfig) -> crate::Result<RulesValidationReport> {
    claw_scanner::api::validate_rules(config)
}

pub fn inspect_yara_engine_cache(
    config: &AppConfig,
) -> crate::Result<Option<YaraEngineCacheStatus>> {
    claw_scanner::api::inspect_yara_engine_cache(config)
}

pub fn refresh_yara_engine_cache(
    config: &AppConfig,
) -> crate::Result<Option<YaraEngineCacheStatus>> {
    claw_scanner::api::refresh_yara_engine_cache(config)
}

fn active_signature_database_for_scan(
    ioc_database: Option<&IocDatabase>,
    config: &AppConfig,
) -> Option<IocDatabase> {
    if ioc_database.is_some() {
        return None;
    }

    match signature_service::load_active_signature_database_with_config(config) {
        Ok(database) => database,
        Err(error) => {
            warn!(
                error = %error,
                "failed to load active signature database; continuing scan without stored signatures"
            );
            None
        }
    }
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
    status: Option<claw_core::domain::QuarantineEntryStatus>,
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

pub fn load_quarantine_counts(
    config: &AppConfig,
) -> crate::Result<claw_store::api::QuarantineCounts> {
    claw_store::api::load_quarantine_counts(config)
}

pub fn load_quarantine_entry(
    artifact_id: &str,
    config: &AppConfig,
) -> crate::Result<QuarantineEntry> {
    claw_store::api::load_quarantine_entry(artifact_id, config)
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

pub fn rescan_quarantine_entry(
    artifact_id: &str,
    config: &AppConfig,
) -> crate::Result<ScanTargetReport> {
    quarantine_service::rescan_quarantine_entry_with_config(artifact_id, config)
}

pub fn list_sandbox_traces_for_scan(
    scan_id: &str,
    config: &AppConfig,
) -> crate::Result<Vec<SandboxTraceRecord>> {
    claw_store::api::list_sandbox_traces_for_scan(scan_id, config)
}

pub fn list_sandbox_traces_for_scan_with_limit(
    scan_id: &str,
    limit: Option<usize>,
    config: &AppConfig,
) -> crate::Result<Vec<SandboxTraceRecord>> {
    claw_store::api::list_sandbox_traces_for_scan_with_limit(scan_id, limit, config)
}

pub fn list_sandbox_traces_for_hash(
    sha256: &str,
    limit: usize,
    config: &AppConfig,
) -> crate::Result<Vec<SandboxTraceRecord>> {
    claw_store::api::list_sandbox_traces_for_hash(sha256, limit, config)
}

pub fn load_history_index(config: &AppConfig) -> crate::Result<ScanHistoryIndex> {
    claw_store::api::load_history_index(config)
}

pub fn search_history_events(
    query: &ScanHistorySearchQuery,
    config: &AppConfig,
) -> crate::Result<Vec<ScanHistoryEvent>> {
    claw_store::api::search_history_events(query, config)
}

pub fn load_dashboard_summary(config: &AppConfig) -> crate::Result<DashboardSummary> {
    claw_store::api::load_dashboard_summary(config)
}

pub fn load_dashboard_summary_with_window(
    window_days: usize,
    config: &AppConfig,
) -> crate::Result<DashboardSummary> {
    claw_store::api::load_dashboard_summary_with_window(window_days, config)
}

pub fn load_history_event(
    scan_id: &str,
    config: &AppConfig,
) -> crate::Result<Option<ScanHistoryEvent>> {
    claw_store::api::load_history_event(scan_id, config)
}

pub fn load_history_hash_entry(
    sha256: &str,
    config: &AppConfig,
) -> crate::Result<Option<ScanHistoryHashEntry>> {
    claw_store::api::load_history_hash_entry(sha256, config)
}

pub fn load_finding_drill_down(
    scan_id: &str,
    file_path: &Path,
    finding_id: &str,
    config: &AppConfig,
) -> crate::Result<Option<FindingDrillDown>> {
    claw_store::api::load_finding_drill_down(scan_id, file_path, finding_id, config)
}
