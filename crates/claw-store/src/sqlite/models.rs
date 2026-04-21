// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::domain::{
    Finding, QuarantineAuditAction, QuarantineAuditEntry, QuarantineDetectorSnapshot,
    QuarantineEntry, QuarantineEntryStatus, QuarantineRescanSnapshot, SandboxStopReason,
    SandboxTrace, SandboxTraceEvent, SandboxTraceRecord, ScanHistoryEvent, ScanHistoryFileRecord,
    ScanHistoryHashEntry, ScanHistoryIssueRecord, ScanHistoryPathRecord, ScanHistoryReportType,
    ScanHistorySummary, ScanIssueKind, Severity, UtcTimestamp, Verdict,
};
use chrono::{SecondsFormat, TimeZone, Utc};
use std::{convert::TryFrom, error::Error, fmt, path::PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliteModelError {
    context: String,
}

impl SqliteModelError {
    pub(crate) fn new(context: impl Into<String>) -> Self {
        Self {
            context: context.into(),
        }
    }
}

impl fmt::Display for SqliteModelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.context)
    }
}

impl Error for SqliteModelError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbSchemaMigrationRow {
    pub version: i64,
    pub applied_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbScanRow {
    pub scan_id: String,
    pub scanned_at_ms: i64,
    pub target_path: String,
    pub recursive: bool,
    pub report_type: String,
    pub total_files: i64,
    pub files_with_findings: i64,
    pub batch_findings: i64,
    pub total_score: i64,
    pub highest_score: i64,
    pub skipped: i64,
    pub errors: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbScanFileRow {
    pub id: i64,
    pub scan_id: String,
    pub sha256: String,
    pub path: String,
    pub size_bytes: i64,
    pub verdict: String,
    pub total_score: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbScanFindingRow {
    pub id: i64,
    pub scan_file_id: i64,
    pub finding_order: i64,
    pub finding_id: String,
    pub title: String,
    pub severity: String,
    pub detector: String,
    pub reason: String,
    pub score: i64,
    pub evidence_json: String,
    pub attribution_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbScanIssueRow {
    pub id: i64,
    pub scan_id: String,
    pub path: String,
    pub kind: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbArtifactRow {
    pub sha256: String,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
    pub observation_count: i64,
    pub latest_verdict: String,
    pub latest_score: i64,
    pub latest_size_bytes: i64,
    pub last_scan_id: String,
    pub latest_detector_ids_json: String,
    pub latest_finding_ids_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbArtifactPathRow {
    pub sha256: String,
    pub path: String,
    pub is_virtual: bool,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
    pub observations: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbQuarantineEntryRow {
    pub artifact_id: String,
    pub status: String,
    pub original_path: String,
    pub original_name: String,
    pub original_extension: Option<String>,
    pub original_size_bytes: i64,
    pub quarantined_path: String,
    pub sha256: String,
    pub stored_at_ms: i64,
    pub restored_at_ms: Option<i64>,
    pub deleted_at_ms: Option<i64>,
    pub total_score: i64,
    pub verdict: String,
    pub detector_snapshot_json: String,
    pub last_rescan_json: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbQuarantineFindingRow {
    pub id: i64,
    pub artifact_id: String,
    pub finding_order: i64,
    pub finding_id: String,
    pub title: String,
    pub severity: String,
    pub detector: String,
    pub reason: String,
    pub score: i64,
    pub evidence_json: String,
    pub attribution_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbQuarantineAuditRow {
    pub id: i64,
    pub artifact_id: String,
    pub action: String,
    pub observed_at_ms: i64,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbScanRecord {
    pub scan: DbScanRow,
    pub files: Vec<DbScanFileRecord>,
    pub issues: Vec<DbScanIssueRow>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbScanFileRecord {
    pub file: DbScanFileRow,
    pub findings: Vec<DbScanFindingRow>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbArtifactRecord {
    pub artifact: DbArtifactRow,
    pub paths: Vec<DbArtifactPathRow>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbSandboxTraceRow {
    pub id: i64,
    pub scan_id: String,
    pub scan_file_id: i64,
    pub sha256: String,
    pub recorded_at_ms: i64,
    pub stop_reason: String,
    pub elapsed_ms: i64,
    pub event_limit: i64,
    pub dropped_event_count: i64,
    pub events_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbQuarantineRecord {
    pub entry: DbQuarantineEntryRow,
    pub findings: Vec<DbQuarantineFindingRow>,
}

impl TryFrom<DbQuarantineAuditRow> for QuarantineAuditEntry {
    type Error = SqliteModelError;

    fn try_from(value: DbQuarantineAuditRow) -> Result<Self, Self::Error> {
        Ok(Self {
            cursor_id: Some(u64_from_i64(value.id, "quarantine_audit.id")?),
            artifact_id: value.artifact_id,
            action: quarantine_audit_action_from_sql(&value.action)?,
            observed_at: timestamp_from_millis(value.observed_at_ms)?,
            detail: value.detail,
        })
    }
}

impl TryFrom<DbScanFindingRow> for Finding {
    type Error = SqliteModelError;

    fn try_from(value: DbScanFindingRow) -> Result<Self, Self::Error> {
        Ok(Finding {
            id: value.finding_id,
            title: value.title,
            severity: severity_from_sql(&value.severity)?,
            detector: value.detector,
            reason: value.reason,
            attribution: serde_json::from_str(&value.attribution_json).map_err(|error| {
                SqliteModelError::new(format!("invalid scan finding attribution JSON: {error}"))
            })?,
            semantic_role: None,
            evidence: serde_json::from_str(&value.evidence_json).map_err(|error| {
                SqliteModelError::new(format!("invalid scan finding evidence JSON: {error}"))
            })?,
            score: u32_from_i64(value.score, "scan_finding.score")?,
        })
    }
}

impl TryFrom<DbQuarantineFindingRow> for Finding {
    type Error = SqliteModelError;

    fn try_from(value: DbQuarantineFindingRow) -> Result<Self, Self::Error> {
        Ok(Finding {
            id: value.finding_id,
            title: value.title,
            severity: severity_from_sql(&value.severity)?,
            detector: value.detector,
            reason: value.reason,
            attribution: serde_json::from_str(&value.attribution_json).map_err(|error| {
                SqliteModelError::new(format!(
                    "invalid quarantine finding attribution JSON: {error}"
                ))
            })?,
            semantic_role: None,
            evidence: serde_json::from_str(&value.evidence_json).map_err(|error| {
                SqliteModelError::new(format!("invalid quarantine finding evidence JSON: {error}"))
            })?,
            score: u32_from_i64(value.score, "quarantine_finding.score")?,
        })
    }
}

impl TryFrom<DbScanIssueRow> for ScanHistoryIssueRecord {
    type Error = SqliteModelError;

    fn try_from(value: DbScanIssueRow) -> Result<Self, Self::Error> {
        Ok(Self {
            path: PathBuf::from(value.path),
            kind: scan_issue_kind_from_sql(&value.kind)?,
            message: value.message,
        })
    }
}

impl DbScanFileRecord {
    pub fn try_into_domain(self) -> Result<ScanHistoryFileRecord, SqliteModelError> {
        let findings: Result<Vec<_>, _> =
            self.findings.into_iter().map(Finding::try_from).collect();
        let findings = findings?;
        let mut detector_ids: Vec<String> = findings
            .iter()
            .map(|finding| finding.detector.clone())
            .collect();
        detector_ids.sort();
        detector_ids.dedup();

        let mut finding_ids: Vec<String> =
            findings.iter().map(|finding| finding.id.clone()).collect();
        finding_ids.sort();
        finding_ids.dedup();

        Ok(ScanHistoryFileRecord {
            sha256: self.file.sha256,
            path: PathBuf::from(self.file.path),
            size: u64_from_i64(self.file.size_bytes, "scan_file.size_bytes")?,
            verdict: verdict_from_sql(&self.file.verdict)?,
            total_score: u32_from_i64(self.file.total_score, "scan_file.total_score")?,
            detector_ids,
            finding_ids,
        })
    }
}

impl DbScanRecord {
    pub fn try_into_domain(self) -> Result<ScanHistoryEvent, SqliteModelError> {
        let report_type = scan_report_type_from_sql(&self.scan.report_type)?;
        let files: Result<Vec<_>, _> = self
            .files
            .into_iter()
            .map(DbScanFileRecord::try_into_domain)
            .collect();
        let issues: Result<Vec<_>, _> = self
            .issues
            .into_iter()
            .map(ScanHistoryIssueRecord::try_from)
            .collect();

        Ok(ScanHistoryEvent {
            scan_id: self.scan.scan_id,
            scanned_at: timestamp_from_millis(self.scan.scanned_at_ms)?,
            target_path: PathBuf::from(self.scan.target_path),
            recursive: self.scan.recursive,
            report_type,
            files: files?,
            issues: issues?,
            summary: ScanHistorySummary {
                total_files: usize_from_i64(self.scan.total_files, "scans.total_files")?,
                files_with_findings: usize_from_i64(
                    self.scan.files_with_findings,
                    "scans.files_with_findings",
                )?,
                batch_findings: usize_from_i64(self.scan.batch_findings, "scans.batch_findings")?,
                total_score: u64_from_i64(self.scan.total_score, "scans.total_score")?,
                highest_score: u32_from_i64(self.scan.highest_score, "scans.highest_score")?,
                skipped: usize_from_i64(self.scan.skipped, "scans.skipped")?,
                errors: usize_from_i64(self.scan.errors, "scans.errors")?,
            },
        })
    }
}

impl TryFrom<DbArtifactPathRow> for ScanHistoryPathRecord {
    type Error = SqliteModelError;

    fn try_from(value: DbArtifactPathRow) -> Result<Self, Self::Error> {
        Ok(Self {
            path: PathBuf::from(value.path),
            is_virtual: value.is_virtual,
            first_seen: timestamp_from_millis(value.first_seen_ms)?,
            last_seen: timestamp_from_millis(value.last_seen_ms)?,
            observations: u64_from_i64(value.observations, "artifact_paths.observations")?,
        })
    }
}

impl DbArtifactRecord {
    pub fn try_into_domain(self) -> Result<ScanHistoryHashEntry, SqliteModelError> {
        Ok(ScanHistoryHashEntry {
            sha256: self.artifact.sha256,
            first_seen: timestamp_from_millis(self.artifact.first_seen_ms)?,
            last_seen: timestamp_from_millis(self.artifact.last_seen_ms)?,
            observation_count: u64_from_i64(
                self.artifact.observation_count,
                "artifacts.observation_count",
            )?,
            latest_verdict: verdict_from_sql(&self.artifact.latest_verdict)?,
            latest_score: u32_from_i64(self.artifact.latest_score, "artifacts.latest_score")?,
            latest_size: u64_from_i64(
                self.artifact.latest_size_bytes,
                "artifacts.latest_size_bytes",
            )?,
            latest_detector_ids: string_vec_from_json(
                &self.artifact.latest_detector_ids_json,
                "artifacts.latest_detector_ids_json",
            )?,
            latest_finding_ids: string_vec_from_json(
                &self.artifact.latest_finding_ids_json,
                "artifacts.latest_finding_ids_json",
            )?,
            last_scan_id: self.artifact.last_scan_id,
            path_history: self
                .paths
                .into_iter()
                .map(ScanHistoryPathRecord::try_from)
                .collect::<Result<Vec<_>, _>>()?,
        })
    }
}

impl TryFrom<DbSandboxTraceRow> for SandboxTraceRecord {
    type Error = SqliteModelError;

    fn try_from(value: DbSandboxTraceRow) -> Result<Self, Self::Error> {
        let events: Vec<SandboxTraceEvent> =
            serde_json::from_str(&value.events_json).map_err(|error| {
                SqliteModelError::new(format!("invalid sandbox trace events JSON: {error}"))
            })?;

        Ok(Self {
            scan_id: value.scan_id,
            sha256: value.sha256,
            recorded_at: timestamp_from_millis(value.recorded_at_ms)?,
            trace: SandboxTrace {
                events,
                event_limit: usize_from_i64(value.event_limit, "sandbox_traces.event_limit")?,
                dropped_event_count: usize_from_i64(
                    value.dropped_event_count,
                    "sandbox_traces.dropped_event_count",
                )?,
                stop_reason: sandbox_stop_reason_from_sql(&value.stop_reason)?,
                elapsed_ms: u128_from_i64(value.elapsed_ms, "sandbox_traces.elapsed_ms")?,
            },
        })
    }
}

impl DbQuarantineRecord {
    pub fn try_into_domain(self) -> Result<QuarantineEntry, SqliteModelError> {
        let findings: Result<Vec<_>, _> =
            self.findings.into_iter().map(Finding::try_from).collect();

        Ok(QuarantineEntry {
            artifact_id: self.entry.artifact_id,
            status: quarantine_status_from_sql(&self.entry.status)?,
            original_path: PathBuf::from(self.entry.original_path),
            original_name: self.entry.original_name,
            original_extension: self.entry.original_extension,
            original_size: u64_from_i64(
                self.entry.original_size_bytes,
                "quarantine_entries.original_size_bytes",
            )?,
            quarantined_path: PathBuf::from(self.entry.quarantined_path),
            sha256: self.entry.sha256,
            stored_at: timestamp_from_millis(self.entry.stored_at_ms)?,
            restored_at: self
                .entry
                .restored_at_ms
                .map(timestamp_from_millis)
                .transpose()?,
            deleted_at: self
                .entry
                .deleted_at_ms
                .map(timestamp_from_millis)
                .transpose()?,
            total_score: u32_from_i64(self.entry.total_score, "quarantine_entries.total_score")?,
            verdict: verdict_from_sql(&self.entry.verdict)?,
            detector_snapshot: serde_json::from_str::<QuarantineDetectorSnapshot>(
                &self.entry.detector_snapshot_json,
            )
            .map_err(|error| {
                SqliteModelError::new(format!(
                    "invalid quarantine detector snapshot JSON: {error}"
                ))
            })?,
            last_rescan: self
                .entry
                .last_rescan_json
                .as_deref()
                .map(serde_json::from_str::<QuarantineRescanSnapshot>)
                .transpose()
                .map_err(|error| {
                    SqliteModelError::new(format!("invalid quarantine last_rescan JSON: {error}"))
                })?,
            findings: findings?,
        })
    }
}

pub fn timestamp_to_millis(value: &UtcTimestamp) -> Result<i64, SqliteModelError> {
    Ok(value
        .parse()
        .map_err(|error| {
            SqliteModelError::new(format!(
                "invalid UTC timestamp '{}': {error}",
                value.as_str()
            ))
        })?
        .timestamp_millis())
}

pub fn verdict_to_sql(value: Verdict) -> &'static str {
    match value {
        Verdict::Clean => "clean",
        Verdict::LowRisk => "low_risk",
        Verdict::Suspicious => "suspicious",
        Verdict::Malicious => "malicious",
    }
}

pub fn severity_to_sql(value: Severity) -> &'static str {
    match value {
        Severity::Info => "info",
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

pub fn scan_issue_kind_to_sql(value: ScanIssueKind) -> &'static str {
    match value {
        ScanIssueKind::Error => "error",
        ScanIssueKind::Skipped => "skipped",
    }
}

pub fn scan_report_type_to_sql(value: ScanHistoryReportType) -> &'static str {
    match value {
        ScanHistoryReportType::SingleFile => "single_file",
        ScanHistoryReportType::Directory => "directory",
    }
}

pub fn quarantine_status_to_sql(value: QuarantineEntryStatus) -> &'static str {
    match value {
        QuarantineEntryStatus::Active => "active",
        QuarantineEntryStatus::Restored => "restored",
        QuarantineEntryStatus::Deleted => "deleted",
    }
}

pub fn quarantine_audit_action_to_sql(value: QuarantineAuditAction) -> &'static str {
    match value {
        QuarantineAuditAction::Restored => "restored",
        QuarantineAuditAction::Exported => "exported",
        QuarantineAuditAction::Deleted => "deleted",
        QuarantineAuditAction::Rescanned => "rescanned",
    }
}

pub fn sandbox_stop_reason_to_sql(value: SandboxStopReason) -> &'static str {
    match value {
        SandboxStopReason::Completed => "completed",
        SandboxStopReason::BudgetTimeout => "budget_timeout",
        SandboxStopReason::BudgetStepLimit => "budget_step_limit",
        SandboxStopReason::BudgetMemoryLimit => "budget_memory_limit",
        SandboxStopReason::EventLimitReached => "event_limit_reached",
        SandboxStopReason::EngineError => "engine_error",
    }
}

pub(crate) fn timestamp_from_millis(value: i64) -> Result<UtcTimestamp, SqliteModelError> {
    let datetime = Utc
        .timestamp_millis_opt(value)
        .single()
        .ok_or_else(|| SqliteModelError::new(format!("invalid epoch millis value: {value}")))?;

    let rfc3339 = datetime.to_rfc3339_opts(SecondsFormat::Millis, true);

    UtcTimestamp::from_rfc3339(rfc3339)
        .map_err(|error| SqliteModelError::new(format!("failed to format timestamp: {error}")))
}

fn verdict_from_sql(value: &str) -> Result<Verdict, SqliteModelError> {
    match value {
        "clean" => Ok(Verdict::Clean),
        "low_risk" => Ok(Verdict::LowRisk),
        "suspicious" => Ok(Verdict::Suspicious),
        "malicious" => Ok(Verdict::Malicious),
        _ => Err(SqliteModelError::new(format!(
            "invalid verdict value '{value}'"
        ))),
    }
}

fn severity_from_sql(value: &str) -> Result<Severity, SqliteModelError> {
    match value {
        "info" => Ok(Severity::Info),
        "low" => Ok(Severity::Low),
        "medium" => Ok(Severity::Medium),
        "high" => Ok(Severity::High),
        "critical" => Ok(Severity::Critical),
        _ => Err(SqliteModelError::new(format!(
            "invalid severity value '{value}'"
        ))),
    }
}

fn scan_issue_kind_from_sql(value: &str) -> Result<ScanIssueKind, SqliteModelError> {
    match value {
        "error" => Ok(ScanIssueKind::Error),
        "skipped" => Ok(ScanIssueKind::Skipped),
        _ => Err(SqliteModelError::new(format!(
            "invalid scan issue kind '{value}'"
        ))),
    }
}

fn scan_report_type_from_sql(value: &str) -> Result<ScanHistoryReportType, SqliteModelError> {
    match value {
        "single_file" => Ok(ScanHistoryReportType::SingleFile),
        "directory" => Ok(ScanHistoryReportType::Directory),
        _ => Err(SqliteModelError::new(format!(
            "invalid scan report type '{value}'"
        ))),
    }
}

fn quarantine_status_from_sql(value: &str) -> Result<QuarantineEntryStatus, SqliteModelError> {
    match value {
        "active" => Ok(QuarantineEntryStatus::Active),
        "restored" => Ok(QuarantineEntryStatus::Restored),
        "deleted" => Ok(QuarantineEntryStatus::Deleted),
        _ => Err(SqliteModelError::new(format!(
            "invalid quarantine status '{value}'"
        ))),
    }
}

fn quarantine_audit_action_from_sql(
    value: &str,
) -> Result<QuarantineAuditAction, SqliteModelError> {
    match value {
        "restored" => Ok(QuarantineAuditAction::Restored),
        "exported" => Ok(QuarantineAuditAction::Exported),
        "deleted" => Ok(QuarantineAuditAction::Deleted),
        "rescanned" => Ok(QuarantineAuditAction::Rescanned),
        _ => Err(SqliteModelError::new(format!(
            "invalid quarantine audit action '{value}'"
        ))),
    }
}

fn sandbox_stop_reason_from_sql(value: &str) -> Result<SandboxStopReason, SqliteModelError> {
    match value {
        "completed" => Ok(SandboxStopReason::Completed),
        "budget_timeout" => Ok(SandboxStopReason::BudgetTimeout),
        "budget_step_limit" => Ok(SandboxStopReason::BudgetStepLimit),
        "budget_memory_limit" => Ok(SandboxStopReason::BudgetMemoryLimit),
        "event_limit_reached" => Ok(SandboxStopReason::EventLimitReached),
        "engine_error" => Ok(SandboxStopReason::EngineError),
        _ => Err(SqliteModelError::new(format!(
            "invalid sandbox stop reason '{value}'"
        ))),
    }
}

fn string_vec_from_json(value: &str, context: &str) -> Result<Vec<String>, SqliteModelError> {
    serde_json::from_str(value)
        .map_err(|error| SqliteModelError::new(format!("invalid JSON in {context}: {error}")))
}

fn u32_from_i64(value: i64, context: &str) -> Result<u32, SqliteModelError> {
    u32::try_from(value).map_err(|_| {
        SqliteModelError::new(format!("value out of range for u32 in {context}: {value}"))
    })
}

fn u64_from_i64(value: i64, context: &str) -> Result<u64, SqliteModelError> {
    u64::try_from(value).map_err(|_| {
        SqliteModelError::new(format!("value out of range for u64 in {context}: {value}"))
    })
}

fn u128_from_i64(value: i64, context: &str) -> Result<u128, SqliteModelError> {
    u128::try_from(value).map_err(|_| {
        SqliteModelError::new(format!("value out of range for u128 in {context}: {value}"))
    })
}

fn usize_from_i64(value: i64, context: &str) -> Result<usize, SqliteModelError> {
    usize::try_from(value).map_err(|_| {
        SqliteModelError::new(format!(
            "value out of range for usize in {context}: {value}"
        ))
    })
}
