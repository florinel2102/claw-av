// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::{
    SqliteQuarantineRepository,
    shared::{database_error, model_error},
};
use crate::{
    ClawError, Result,
    domain::{QuarantineAuditAction, QuarantineEntry, QuarantineRescanSnapshot, UtcTimestamp},
    sqlite::models::{
        quarantine_audit_action_to_sql, quarantine_status_to_sql, severity_to_sql,
        timestamp_to_millis, verdict_to_sql,
    },
};
use rusqlite::params;

impl SqliteQuarantineRepository {
    /// Persists one quarantine entry together with its findings in a single transaction.
    pub fn insert_entry(&mut self, entry: &QuarantineEntry) -> Result<()> {
        let db_path = self.db_path.clone();
        let transaction = self
            .connection
            .transaction()
            .map_err(|error| database_error(error, &db_path))?;

        let detector_snapshot_json =
            serde_json::to_string(&entry.detector_snapshot).map_err(ClawError::Json)?;
        let last_rescan_json = entry
            .last_rescan
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(ClawError::Json)?;

        transaction
            .execute(
                "INSERT INTO quarantine_entries (
                    artifact_id, status, original_path, original_name, original_extension,
                    original_size_bytes, quarantined_path, sha256, stored_at_ms,
                    restored_at_ms, deleted_at_ms, total_score, verdict,
                    detector_snapshot_json, last_rescan_json
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                params![
                    entry.artifact_id,
                    quarantine_status_to_sql(entry.status),
                    entry.original_path.to_string_lossy().into_owned(),
                    entry.original_name,
                    entry.original_extension,
                    i64::try_from(entry.original_size).unwrap_or(i64::MAX),
                    entry.quarantined_path.to_string_lossy().into_owned(),
                    entry.sha256,
                    timestamp_to_millis(&entry.stored_at)
                        .map_err(|error| model_error(error, &db_path))?,
                    entry
                        .restored_at
                        .as_ref()
                        .map(timestamp_to_millis)
                        .transpose()
                        .map_err(|error| model_error(error, &db_path))?,
                    entry
                        .deleted_at
                        .as_ref()
                        .map(timestamp_to_millis)
                        .transpose()
                        .map_err(|error| model_error(error, &db_path))?,
                    i64::from(entry.total_score),
                    verdict_to_sql(entry.verdict),
                    detector_snapshot_json,
                    last_rescan_json,
                ],
            )
            .map_err(|error| database_error(error, &db_path))?;

        for (index, finding) in entry.findings.iter().enumerate() {
            let evidence_json =
                serde_json::to_string(&finding.evidence).map_err(ClawError::Json)?;
            let attribution_json =
                serde_json::to_string(&finding.attribution).map_err(ClawError::Json)?;
            transaction
                .execute(
                    "INSERT INTO quarantine_findings (
                        artifact_id, finding_order, finding_id, title, severity,
                        detector, reason, score, evidence_json, attribution_json
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    params![
                        entry.artifact_id,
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
                .map_err(|error| database_error(error, &db_path))?;
        }

        transaction
            .commit()
            .map_err(|error| database_error(error, &db_path))?;
        Ok(())
    }

    /// Marks an entry as restored and returns the updated snapshot.
    pub fn mark_restored(
        &mut self,
        artifact_id: &str,
        restored_at: &UtcTimestamp,
        detail: Option<&str>,
    ) -> Result<QuarantineEntry> {
        let db_path = self.db_path.clone();
        let transaction = self
            .connection
            .transaction()
            .map_err(|error| database_error(error, &db_path))?;
        transaction
            .execute(
                "UPDATE quarantine_entries
                 SET status = ?2, restored_at_ms = ?3
                 WHERE artifact_id = ?1",
                params![
                    artifact_id,
                    quarantine_status_to_sql(crate::domain::QuarantineEntryStatus::Restored),
                    timestamp_to_millis(restored_at)
                        .map_err(|error| model_error(error, &db_path))?,
                ],
            )
            .map_err(|error| database_error(error, &db_path))?;
        append_audit_entry_transaction(
            &transaction,
            artifact_id,
            QuarantineAuditAction::Restored,
            restored_at,
            detail.as_deref(),
        )
        .map_err(|error| database_error(error, &db_path))?;
        transaction
            .commit()
            .map_err(|error| database_error(error, &db_path))?;

        self.load_entry_required(artifact_id)
    }

    /// Marks an entry as deleted and returns the updated tombstone metadata.
    pub fn mark_deleted(
        &mut self,
        artifact_id: &str,
        deleted_at: &UtcTimestamp,
        detail: Option<&str>,
    ) -> Result<QuarantineEntry> {
        let db_path = self.db_path.clone();
        let transaction = self
            .connection
            .transaction()
            .map_err(|error| database_error(error, &db_path))?;
        transaction
            .execute(
                "UPDATE quarantine_entries
                 SET status = ?2, deleted_at_ms = ?3
                 WHERE artifact_id = ?1",
                params![
                    artifact_id,
                    quarantine_status_to_sql(crate::domain::QuarantineEntryStatus::Deleted),
                    timestamp_to_millis(deleted_at)
                        .map_err(|error| model_error(error, &db_path))?,
                ],
            )
            .map_err(|error| database_error(error, &db_path))?;
        append_audit_entry_transaction(
            &transaction,
            artifact_id,
            QuarantineAuditAction::Deleted,
            deleted_at,
            detail.as_deref(),
        )
        .map_err(|error| database_error(error, &db_path))?;
        transaction
            .commit()
            .map_err(|error| database_error(error, &db_path))?;

        self.load_entry_required(artifact_id)
    }

    /// Stores the latest rescan snapshot without mutating the original findings snapshot.
    pub fn update_last_rescan(
        &mut self,
        artifact_id: &str,
        last_rescan: &QuarantineRescanSnapshot,
    ) -> Result<QuarantineEntry> {
        let observed_at = last_rescan.rescanned_at.clone();
        let detail = Some(format!(
            "verdict={} total_score={}",
            last_rescan.verdict, last_rescan.total_score
        ));
        let db_path = self.db_path.clone();
        let transaction = self
            .connection
            .transaction()
            .map_err(|error| database_error(error, &db_path))?;
        transaction
            .execute(
                "UPDATE quarantine_entries
                 SET last_rescan_json = ?2
                 WHERE artifact_id = ?1",
                params![
                    artifact_id,
                    serde_json::to_string(last_rescan).map_err(ClawError::Json)?,
                ],
            )
            .map_err(|error| database_error(error, &db_path))?;
        append_audit_entry_transaction(
            &transaction,
            artifact_id,
            QuarantineAuditAction::Rescanned,
            &observed_at,
            detail.as_deref(),
        )
        .map_err(|error| database_error(error, &db_path))?;
        transaction
            .commit()
            .map_err(|error| database_error(error, &db_path))?;

        self.load_entry_required(artifact_id)
    }

    pub fn append_audit_entry(
        &self,
        artifact_id: &str,
        action: QuarantineAuditAction,
        observed_at: &UtcTimestamp,
        detail: Option<&str>,
    ) -> Result<()> {
        let db_path = self.db_path.clone();
        let transaction = self
            .connection
            .unchecked_transaction()
            .map_err(|error| database_error(error, &db_path))?;
        append_audit_entry_transaction(&transaction, artifact_id, action, observed_at, detail)
            .map_err(|error| database_error(error, &db_path))?;
        transaction
            .commit()
            .map_err(|error| database_error(error, &db_path))?;
        Ok(())
    }
}

fn append_audit_entry_transaction(
    transaction: &rusqlite::Transaction<'_>,
    artifact_id: &str,
    action: QuarantineAuditAction,
    observed_at: &UtcTimestamp,
    detail: Option<&str>,
) -> rusqlite::Result<usize> {
    transaction.execute(
        "INSERT INTO quarantine_audit_log (
            artifact_id, action, observed_at_ms, detail
         ) VALUES (?1, ?2, ?3, ?4)",
        params![
            artifact_id,
            quarantine_audit_action_to_sql(action),
            timestamp_to_millis(observed_at)
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?,
            detail,
        ],
    )
}
