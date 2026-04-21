// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    ClawError, Result,
    domain::{
        BatchScanReport, Finding, ScanHistoryHashEntry, ScanHistoryPathRecord, ScanHistorySummary,
    },
    sqlite::models::{DbArtifactPathRow, DbArtifactRecord, DbArtifactRow},
};
use claw_formats::archive;
use rusqlite::{Connection, OptionalExtension, Params, Row, Statement, Transaction, params};
use std::path::Path;

pub(super) trait ArtifactQueryConnection {
    fn query_row<T, P, F>(&self, sql: &str, params: P, f: F) -> rusqlite::Result<T>
    where
        P: Params,
        F: Fn(&Row<'_>) -> rusqlite::Result<T>;

    fn prepare<'conn>(&'conn self, sql: &str) -> rusqlite::Result<Statement<'conn>>;
}

// This local trait keeps artifact loading reusable for both Connection and Transaction.
impl ArtifactQueryConnection for Connection {
    fn query_row<T, P, F>(&self, sql: &str, params: P, f: F) -> rusqlite::Result<T>
    where
        P: Params,
        F: Fn(&Row<'_>) -> rusqlite::Result<T>,
    {
        Connection::query_row(self, sql, params, f)
    }

    fn prepare<'conn>(&'conn self, sql: &str) -> rusqlite::Result<Statement<'conn>> {
        Connection::prepare(self, sql)
    }
}

impl ArtifactQueryConnection for Transaction<'_> {
    fn query_row<T, P, F>(&self, sql: &str, params: P, f: F) -> rusqlite::Result<T>
    where
        P: Params,
        F: Fn(&Row<'_>) -> rusqlite::Result<T>,
    {
        Connection::query_row(&**self, sql, params, f)
    }

    fn prepare<'conn>(&'conn self, sql: &str) -> rusqlite::Result<Statement<'conn>> {
        Connection::prepare(&**self, sql)
    }
}

// Loads one artifact row plus its bounded path history and maps it back into the domain model.
pub(super) fn load_artifact_inner<C>(
    conn: &C,
    sha256: &str,
    db_path: &Path,
) -> Result<Option<ScanHistoryHashEntry>>
where
    C: ArtifactQueryConnection,
{
    let artifact = conn
        .query_row(
            "SELECT sha256, first_seen_ms, last_seen_ms, observation_count, latest_verdict,
                    latest_score, latest_size_bytes, last_scan_id,
                    latest_detector_ids_json, latest_finding_ids_json
             FROM artifacts
             WHERE sha256 = ?1",
            params![sha256],
            |row| {
                Ok(DbArtifactRow {
                    sha256: row.get("sha256")?,
                    first_seen_ms: row.get("first_seen_ms")?,
                    last_seen_ms: row.get("last_seen_ms")?,
                    observation_count: row.get("observation_count")?,
                    latest_verdict: row.get("latest_verdict")?,
                    latest_score: row.get("latest_score")?,
                    latest_size_bytes: row.get("latest_size_bytes")?,
                    last_scan_id: row.get("last_scan_id")?,
                    latest_detector_ids_json: row.get("latest_detector_ids_json")?,
                    latest_finding_ids_json: row.get("latest_finding_ids_json")?,
                })
            },
        )
        .optional()
        .map_err(|error| db_error(error, db_path))?;

    let Some(artifact) = artifact else {
        return Ok(None);
    };

    let mut statement = conn
        .prepare(
            "SELECT sha256, path, is_virtual, first_seen_ms, last_seen_ms, observations
             FROM artifact_paths
             WHERE sha256 = ?1
             ORDER BY path ASC",
        )
        .map_err(|error| db_error(error, db_path))?;

    let rows = statement
        .query_map(params![sha256], |row| {
            Ok(DbArtifactPathRow {
                sha256: row.get("sha256")?,
                path: row.get("path")?,
                is_virtual: row.get::<_, i64>("is_virtual")? != 0,
                first_seen_ms: row.get("first_seen_ms")?,
                last_seen_ms: row.get("last_seen_ms")?,
                observations: row.get("observations")?,
            })
        })
        .map_err(|error| db_error(error, db_path))?;

    let mut paths = Vec::new();
    for row in rows {
        paths.push(row.map_err(|error| db_error(error, db_path))?);
    }

    DbArtifactRecord { artifact, paths }
        .try_into_domain()
        .map(Some)
        .map_err(|error| model_to_db_error(error, db_path))
}

// Reuses the scanner's batch summary shape when persisting directory history.
pub(super) fn history_summary(report: &BatchScanReport) -> ScanHistorySummary {
    ScanHistorySummary {
        total_files: report.summary.total_files,
        files_with_findings: report.summary.files_with_findings,
        batch_findings: report.summary.batch_findings,
        total_score: report.summary.total_score,
        highest_score: report.summary.highest_score,
        skipped: report.summary.skipped,
        errors: report.summary.errors,
    }
}

// Updates an existing path observation or inserts a new one while keeping history bounded.
pub(super) fn update_path_history(
    path_history: &mut Vec<ScanHistoryPathRecord>,
    path: &Path,
    scanned_at: crate::domain::UtcTimestamp,
    max_path_history: usize,
) {
    if let Some(path_record) = path_history.iter_mut().find(|record| record.path == path) {
        path_record.last_seen = scanned_at;
        path_record.observations = path_record.observations.saturating_add(1);
        return;
    }

    path_history.push(ScanHistoryPathRecord {
        path: path.to_path_buf(),
        is_virtual: archive::is_nested_path(path),
        first_seen: scanned_at.clone(),
        last_seen: scanned_at,
        observations: 1,
    });
    trim_path_history(path_history, max_path_history);
}

// Detector and finding ids are persisted deduplicated to keep snapshots compact.
pub(super) fn unique_detector_ids(findings: &[Finding]) -> Vec<String> {
    unique_ids(findings, |finding| finding.detector.as_str())
}

pub(super) fn unique_finding_ids(findings: &[Finding]) -> Vec<String> {
    unique_ids(findings, |finding| finding.id.as_str())
}

pub(super) fn bool_to_i64(value: bool) -> i64 {
    if value { 1 } else { 0 }
}

// Normalizes SQLite failures into the store's typed database error.
pub(super) fn db_error(error: rusqlite::Error, db_path: &Path) -> ClawError {
    ClawError::Database {
        path: db_path.to_path_buf(),
        message: error.to_string(),
    }
}

pub(super) fn model_to_db_error(error: impl std::fmt::Display, db_path: &Path) -> ClawError {
    ClawError::Database {
        path: db_path.to_path_buf(),
        message: error.to_string(),
    }
}

fn unique_ids<F>(findings: &[Finding], key: F) -> Vec<String>
where
    F: Fn(&Finding) -> &str,
{
    let mut ids: Vec<String> = findings
        .iter()
        .map(|finding| key(finding).to_owned())
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

fn trim_path_history(path_history: &mut Vec<ScanHistoryPathRecord>, max_path_history: usize) {
    // Keep the most recent observations, then sort by path for deterministic storage.
    if path_history.len() <= max_path_history {
        return;
    }

    path_history.sort_by(|left, right| {
        right
            .last_seen
            .cmp(&left.last_seen)
            .then_with(|| left.path.cmp(&right.path))
    });
    path_history.truncate(max_path_history);
    path_history.sort_by(|left, right| left.path.cmp(&right.path));
}
