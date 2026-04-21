// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::{
    MAX_PATH_HISTORY, SqliteHistoryRepository,
    shared::{
        bool_to_i64, db_error, history_summary, load_artifact_inner, model_to_db_error,
        unique_detector_ids, unique_finding_ids, update_path_history,
    },
};
use crate::{
    ClawError, Result,
    domain::{
        ScanHistoryHashEntry, ScanHistoryReportType, ScanHistorySummary, ScanIssue, ScanReport,
        ScanTargetReport,
    },
    sqlite::models::{
        sandbox_stop_reason_to_sql, scan_issue_kind_to_sql, scan_report_type_to_sql,
        severity_to_sql, timestamp_from_millis, timestamp_to_millis, verdict_to_sql,
    },
};
use rand::{Rng, distributions::Alphanumeric, thread_rng};
use rusqlite::{Transaction, params};
use std::path::Path;

struct PersistedScanEvent {
    scan_id: String,
    scanned_at_ms: i64,
    target_path: String,
    recursive: bool,
    report_type: &'static str,
    total_files: i64,
    files_with_findings: i64,
    batch_findings: i64,
    total_score: i64,
    highest_score: i64,
    skipped: i64,
    errors: i64,
}

impl SqliteHistoryRepository {
    /// Persists a completed scan report and updates aggregate artifact history atomically.
    ///
    /// Flow:
    /// 1. Open a transaction for the whole history write.
    /// 2. Build a flattened scan event snapshot with summary metadata.
    /// 3. Insert the parent scan row in `scans`.
    /// 4. Persist child rows in `scan_files`, `scan_findings` and `scan_issues`.
    /// 5. Upsert per-hash aggregates in `artifacts` and `artifact_paths`.
    /// 6. Commit only after the event rows and aggregate rows are consistent.
    pub fn record_scan_target_report(
        &mut self,
        report: &ScanTargetReport,
        target_path: &Path,
        recursive: bool,
    ) -> Result<()> {
        let db_path = self.db_path.clone();
        let transaction = self
            .connection
            .transaction()
            .map_err(|error| db_error(error, &db_path))?;

        // Step 1-2: derive the parent scan event snapshot before inserting child rows.
        let event = build_scan_event(report, target_path, recursive, &transaction, &db_path)?;

        // Step 3: insert the parent scan row that anchors the rest of the persisted event.
        transaction
            .execute(
                "INSERT INTO scans (
                    scan_id, scanned_at_ms, target_path, recursive, report_type,
                    total_files, files_with_findings, batch_findings, total_score,
                    highest_score, skipped, errors
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    event.scan_id,
                    event.scanned_at_ms,
                    event.target_path,
                    bool_to_i64(event.recursive),
                    event.report_type,
                    event.total_files,
                    event.files_with_findings,
                    event.batch_findings,
                    event.total_score,
                    event.highest_score,
                    event.skipped,
                    event.errors,
                ],
            )
            .map_err(|error| db_error(error, &db_path))?;

        // Step 4: persist the detailed event shape.
        persist_files_and_findings(
            &transaction,
            &event.scan_id,
            event.scanned_at_ms,
            report,
            &db_path,
        )?;
        persist_issues(&transaction, &event.scan_id, report, &db_path)?;

        // Step 5: refresh the latest aggregate view for each observed hash.
        upsert_artifacts(
            &transaction,
            &event.scan_id,
            event.scanned_at_ms,
            report,
            &db_path,
        )?;

        // Step 6: commit only once event rows and aggregate rows were both written successfully.
        transaction
            .commit()
            .map_err(|error| db_error(error, &db_path))?;
        Ok(())
    }
}

fn build_scan_event(
    report: &ScanTargetReport,
    target_path: &Path,
    recursive: bool,
    _transaction: &Transaction<'_>,
    db_path: &Path,
) -> Result<PersistedScanEvent> {
    // The persisted event stores a flattened summary so reads stay cheap.
    let scan_id = allocate_scan_id();
    let scanned_at = crate::domain::UtcTimestamp::now();
    let scanned_at_ms =
        timestamp_to_millis(&scanned_at).map_err(|error| model_to_db_error(error, db_path))?;

    let summary = match report {
        ScanTargetReport::SingleFile(file_report) => ScanHistorySummary {
            total_files: 1,
            files_with_findings: usize::from(!file_report.findings.is_empty()),
            batch_findings: 0,
            total_score: u64::from(file_report.total_score),
            highest_score: file_report.total_score,
            skipped: 0,
            errors: 0,
        },
        ScanTargetReport::Directory(batch_report) => history_summary(batch_report),
    };

    Ok(PersistedScanEvent {
        scan_id,
        scanned_at_ms,
        target_path: target_path.to_string_lossy().into_owned(),
        recursive,
        report_type: scan_report_type_to_sql(match report {
            ScanTargetReport::SingleFile(_) => ScanHistoryReportType::SingleFile,
            ScanTargetReport::Directory(_) => ScanHistoryReportType::Directory,
        }),
        total_files: i64::try_from(summary.total_files).unwrap_or(i64::MAX),
        files_with_findings: i64::try_from(summary.files_with_findings).unwrap_or(i64::MAX),
        batch_findings: i64::try_from(summary.batch_findings).unwrap_or(i64::MAX),
        total_score: i64::try_from(summary.total_score).unwrap_or(i64::MAX),
        highest_score: i64::from(summary.highest_score),
        skipped: i64::try_from(summary.skipped).unwrap_or(i64::MAX),
        errors: i64::try_from(summary.errors).unwrap_or(i64::MAX),
    })
}

fn persist_files_and_findings(
    transaction: &Transaction<'_>,
    scan_id: &str,
    scanned_at_ms: i64,
    report: &ScanTargetReport,
    db_path: &Path,
) -> Result<()> {
    // Single-file and directory reports share the same row model once expanded to file reports.
    let file_reports: Vec<&ScanReport> = match report {
        ScanTargetReport::SingleFile(file_report) => vec![file_report],
        ScanTargetReport::Directory(batch_report) => batch_report.files.iter().collect(),
    };

    for file_report in file_reports {
        transaction
            .execute(
                "INSERT INTO scan_files (scan_id, sha256, path, size_bytes, verdict, total_score)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    scan_id,
                    file_report.sha256,
                    file_report.file.path.to_string_lossy().into_owned(),
                    i64::try_from(file_report.file.size).unwrap_or(i64::MAX),
                    verdict_to_sql(file_report.verdict),
                    i64::from(file_report.total_score),
                ],
            )
            .map_err(|error| db_error(error, db_path))?;

        let scan_file_id = transaction.last_insert_rowid();
        for (index, finding) in file_report.findings.iter().enumerate() {
            let evidence_json =
                serde_json::to_string(&finding.evidence).map_err(ClawError::Json)?;
            let attribution_json =
                serde_json::to_string(&finding.attribution).map_err(ClawError::Json)?;
            transaction
                .execute(
                    "INSERT INTO scan_findings (
                        scan_file_id, finding_order, finding_id, title, severity,
                        detector, reason, score, evidence_json, attribution_json
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    params![
                        scan_file_id,
                        i64::try_from(index).unwrap_or(i64::MAX),
                        finding.id,
                        finding.title,
                        severity_to_sql(finding.severity),
                        finding.detector,
                        finding.reason,
                        i64::from(finding.score),
                        evidence_json,
                        attribution_json,
                    ],
                )
                .map_err(|error| db_error(error, db_path))?;
        }

        if let Some(trace) = &file_report.sandbox_trace {
            let events_json = serde_json::to_string(&trace.events).map_err(ClawError::Json)?;
            transaction
                .execute(
                    "INSERT INTO sandbox_traces (
                        scan_id, scan_file_id, sha256, recorded_at_ms, stop_reason,
                        elapsed_ms, event_limit, dropped_event_count, events_json
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    params![
                        scan_id,
                        scan_file_id,
                        file_report.sha256,
                        scanned_at_ms,
                        sandbox_stop_reason_to_sql(trace.stop_reason),
                        i64::try_from(trace.elapsed_ms).unwrap_or(i64::MAX),
                        i64::try_from(trace.event_limit).unwrap_or(i64::MAX),
                        i64::try_from(trace.dropped_event_count).unwrap_or(i64::MAX),
                        events_json,
                    ],
                )
                .map_err(|error| db_error(error, db_path))?;
        }
    }

    Ok(())
}

fn persist_issues(
    transaction: &Transaction<'_>,
    scan_id: &str,
    report: &ScanTargetReport,
    db_path: &Path,
) -> Result<()> {
    // Only directory scans emit separate skipped/error issue records today.
    let issues: &[ScanIssue] = match report {
        ScanTargetReport::SingleFile(_) => &[],
        ScanTargetReport::Directory(batch_report) => &batch_report.issues,
    };

    for issue in issues {
        transaction
            .execute(
                "INSERT INTO scan_issues (scan_id, path, kind, message)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    scan_id,
                    issue.path.to_string_lossy().into_owned(),
                    scan_issue_kind_to_sql(issue.kind),
                    issue.message,
                ],
            )
            .map_err(|error| db_error(error, db_path))?;
    }

    Ok(())
}

fn upsert_artifacts(
    transaction: &Transaction<'_>,
    scan_id: &str,
    scanned_at_ms: i64,
    report: &ScanTargetReport,
    db_path: &Path,
) -> Result<()> {
    // Artifact aggregates are updated after the scan event rows so foreign keys remain valid.
    let file_reports: Vec<&ScanReport> = match report {
        ScanTargetReport::SingleFile(file_report) => vec![file_report],
        ScanTargetReport::Directory(batch_report) => batch_report.files.iter().collect(),
    };

    for file_report in file_reports {
        let mut entry = match load_artifact_inner(transaction, &file_report.sha256, db_path)? {
            Some(existing) => existing,
            None => new_hash_entry(file_report, scan_id, scanned_at_ms, db_path)?,
        };

        update_hash_entry(&mut entry, file_report, scan_id, scanned_at_ms, db_path)?;
        save_hash_entry(transaction, &entry, db_path)?;
    }

    Ok(())
}

fn save_hash_entry(
    transaction: &Transaction<'_>,
    entry: &ScanHistoryHashEntry,
    db_path: &Path,
) -> Result<()> {
    // Path history is rewritten as a snapshot; the bounded size keeps this predictable.
    let first_seen_ms = timestamp_to_millis(&entry.first_seen)
        .map_err(|error| model_to_db_error(error, db_path))?;
    let last_seen_ms =
        timestamp_to_millis(&entry.last_seen).map_err(|error| model_to_db_error(error, db_path))?;
    let latest_detector_ids_json =
        serde_json::to_string(&entry.latest_detector_ids).map_err(ClawError::Json)?;
    let latest_finding_ids_json =
        serde_json::to_string(&entry.latest_finding_ids).map_err(ClawError::Json)?;

    transaction
        .execute(
            "INSERT INTO artifacts (
                sha256, first_seen_ms, last_seen_ms, observation_count, latest_verdict,
                latest_score, latest_size_bytes, last_scan_id,
                latest_detector_ids_json, latest_finding_ids_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
            ON CONFLICT(sha256) DO UPDATE SET
                first_seen_ms = excluded.first_seen_ms,
                last_seen_ms = excluded.last_seen_ms,
                observation_count = excluded.observation_count,
                latest_verdict = excluded.latest_verdict,
                latest_score = excluded.latest_score,
                latest_size_bytes = excluded.latest_size_bytes,
                last_scan_id = excluded.last_scan_id,
                latest_detector_ids_json = excluded.latest_detector_ids_json,
                latest_finding_ids_json = excluded.latest_finding_ids_json",
            params![
                entry.sha256,
                first_seen_ms,
                last_seen_ms,
                i64::try_from(entry.observation_count).unwrap_or(i64::MAX),
                verdict_to_sql(entry.latest_verdict),
                i64::from(entry.latest_score),
                i64::try_from(entry.latest_size).unwrap_or(i64::MAX),
                entry.last_scan_id,
                latest_detector_ids_json,
                latest_finding_ids_json,
            ],
        )
        .map_err(|error| db_error(error, db_path))?;

    transaction
        .execute(
            "DELETE FROM artifact_paths WHERE sha256 = ?1",
            params![entry.sha256],
        )
        .map_err(|error| db_error(error, db_path))?;

    for path_record in &entry.path_history {
        let first_seen_ms = timestamp_to_millis(&path_record.first_seen)
            .map_err(|error| model_to_db_error(error, db_path))?;
        let last_seen_ms = timestamp_to_millis(&path_record.last_seen)
            .map_err(|error| model_to_db_error(error, db_path))?;
        transaction
            .execute(
                "INSERT INTO artifact_paths (
                    sha256, path, is_virtual, first_seen_ms, last_seen_ms, observations
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    entry.sha256,
                    path_record.path.to_string_lossy().into_owned(),
                    super::shared::bool_to_i64(path_record.is_virtual),
                    first_seen_ms,
                    last_seen_ms,
                    i64::try_from(path_record.observations).unwrap_or(i64::MAX),
                ],
            )
            .map_err(|error| db_error(error, db_path))?;
    }

    Ok(())
}

fn new_hash_entry(
    report: &ScanReport,
    scan_id: &str,
    scanned_at_ms: i64,
    db_path: &Path,
) -> Result<ScanHistoryHashEntry> {
    // New aggregates start empty and are populated by the common update path below.
    let scanned_at =
        timestamp_from_millis(scanned_at_ms).map_err(|error| model_to_db_error(error, db_path))?;
    Ok(ScanHistoryHashEntry {
        sha256: report.sha256.clone(),
        first_seen: scanned_at.clone(),
        last_seen: scanned_at,
        observation_count: 0,
        latest_verdict: report.verdict,
        latest_score: report.total_score,
        latest_size: report.file.size,
        latest_detector_ids: Vec::new(),
        latest_finding_ids: Vec::new(),
        last_scan_id: scan_id.to_owned(),
        path_history: Vec::new(),
    })
}

fn update_hash_entry(
    entry: &mut ScanHistoryHashEntry,
    report: &ScanReport,
    scan_id: &str,
    scanned_at_ms: i64,
    db_path: &Path,
) -> Result<()> {
    // The latest_* fields always reflect the newest observation for this hash.
    let scanned_at =
        timestamp_from_millis(scanned_at_ms).map_err(|error| model_to_db_error(error, db_path))?;
    entry.last_seen = scanned_at.clone();
    entry.observation_count = entry.observation_count.saturating_add(1);
    entry.latest_verdict = report.verdict;
    entry.latest_score = report.total_score;
    entry.latest_size = report.file.size;
    entry.latest_detector_ids = unique_detector_ids(&report.findings);
    entry.latest_finding_ids = unique_finding_ids(&report.findings);
    entry.last_scan_id = scan_id.to_owned();
    update_path_history(
        &mut entry.path_history,
        &report.file.path,
        scanned_at,
        MAX_PATH_HISTORY,
    );
    Ok(())
}

fn allocate_scan_id() -> String {
    // Timestamp + short random suffix avoids an extra uniqueness read.
    let scanned_at_ms = chrono::Utc::now().timestamp_millis();
    let random_suffix: String = thread_rng()
        .sample_iter(&Alphanumeric)
        .take(4)
        .map(char::from)
        .collect();
    format!("scan-{scanned_at_ms}-{random_suffix}")
}
