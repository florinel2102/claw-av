// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    ClawError,
    sqlite::models::{DbQuarantineEntryRow, DbQuarantineFindingRow},
};
use rusqlite::Row;
use std::path::Path;

// Centralizes row mapping so read paths stay short and column names stay consistent.
pub(super) fn map_quarantine_entry_row(row: &Row<'_>) -> rusqlite::Result<DbQuarantineEntryRow> {
    Ok(DbQuarantineEntryRow {
        artifact_id: row.get("artifact_id")?,
        status: row.get("status")?,
        original_path: row.get("original_path")?,
        original_name: row.get("original_name")?,
        original_extension: row.get("original_extension")?,
        original_size_bytes: row.get("original_size_bytes")?,
        quarantined_path: row.get("quarantined_path")?,
        sha256: row.get("sha256")?,
        stored_at_ms: row.get("stored_at_ms")?,
        restored_at_ms: row.get("restored_at_ms")?,
        deleted_at_ms: row.get("deleted_at_ms")?,
        total_score: row.get("total_score")?,
        verdict: row.get("verdict")?,
        detector_snapshot_json: row.get("detector_snapshot_json")?,
        last_rescan_json: row.get("last_rescan_json")?,
    })
}

pub(super) fn map_quarantine_finding_row(
    row: &Row<'_>,
) -> rusqlite::Result<DbQuarantineFindingRow> {
    Ok(DbQuarantineFindingRow {
        id: row.get("id")?,
        artifact_id: row.get("artifact_id")?,
        finding_order: row.get("finding_order")?,
        finding_id: row.get("finding_id")?,
        title: row.get("title")?,
        severity: row.get("severity")?,
        detector: row.get("detector")?,
        reason: row.get("reason")?,
        score: row.get("score")?,
        evidence_json: row.get("evidence_json")?,
        attribution_json: row.get("attribution_json")?,
    })
}

pub(super) fn map_quarantine_audit_row(
    row: &Row<'_>,
) -> rusqlite::Result<crate::sqlite::models::DbQuarantineAuditRow> {
    Ok(crate::sqlite::models::DbQuarantineAuditRow {
        id: row.get("id")?,
        artifact_id: row.get("artifact_id")?,
        action: row.get("action")?,
        observed_at_ms: row.get("observed_at_ms")?,
        detail: row.get("detail")?,
    })
}

// Normalizes SQLite failures into the store's typed database error.
pub(super) fn database_error(error: rusqlite::Error, db_path: &Path) -> ClawError {
    ClawError::Database {
        path: db_path.to_path_buf(),
        message: error.to_string(),
    }
}

pub(super) fn model_error(error: impl std::fmt::Display, db_path: &Path) -> ClawError {
    ClawError::Database {
        path: db_path.to_path_buf(),
        message: error.to_string(),
    }
}
