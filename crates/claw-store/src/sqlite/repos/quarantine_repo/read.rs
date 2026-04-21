// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::{
    SqliteQuarantineRepository,
    shared::{map_quarantine_audit_row, map_quarantine_entry_row, map_quarantine_finding_row},
};
use crate::{
    ClawError, Result,
    api::QuarantineCounts,
    domain::{QuarantineAuditEntry, QuarantineEntry, QuarantineEntryStatus},
    sqlite::models::{DbQuarantineFindingRow, DbQuarantineRecord},
};
use rusqlite::{OptionalExtension, params};
use std::convert::TryFrom;

impl SqliteQuarantineRepository {
    /// Lists quarantine entries ordered by newest first.
    ///
    /// Flow:
    /// 1. Load parent rows from `quarantine_entries`.
    /// 2. For each parent row, load ordered findings from `quarantine_findings`.
    /// 3. Map the full row graph back into domain `QuarantineEntry` values.
    pub fn list_entries(&self) -> Result<Vec<QuarantineEntry>> {
        self.list_entries_with_filter(None, None)
    }

    pub fn list_entries_with_filter(
        &self,
        status: Option<QuarantineEntryStatus>,
        limit: Option<usize>,
    ) -> Result<Vec<QuarantineEntry>> {
        let mut sql = String::from(
            "SELECT artifact_id, status, original_path, original_name, original_extension,
                    original_size_bytes, quarantined_path, sha256, stored_at_ms,
                    restored_at_ms, deleted_at_ms, total_score, verdict,
                    detector_snapshot_json, last_rescan_json
             FROM quarantine_entries",
        );
        if status.is_some() {
            sql.push_str(" WHERE status = ?1");
        }
        sql.push_str(" ORDER BY stored_at_ms DESC, artifact_id ASC");
        if limit.is_some() {
            sql.push_str(" LIMIT ?");
        }

        let mut statement = self
            .connection
            .prepare(&sql)
            .map_err(|error| self.database_error(error))?;

        let rows = match (status, limit) {
            (Some(status), Some(limit)) => statement
                .query_map(
                    params![
                        crate::sqlite::models::quarantine_status_to_sql(status),
                        i64::try_from(limit).unwrap_or(i64::MAX)
                    ],
                    map_quarantine_entry_row,
                )
                .map_err(|error| self.database_error(error))?,
            (Some(status), None) => statement
                .query_map(
                    params![crate::sqlite::models::quarantine_status_to_sql(status)],
                    map_quarantine_entry_row,
                )
                .map_err(|error| self.database_error(error))?,
            (None, Some(limit)) => statement
                .query_map(
                    params![i64::try_from(limit).unwrap_or(i64::MAX)],
                    map_quarantine_entry_row,
                )
                .map_err(|error| self.database_error(error))?,
            (None, None) => statement
                .query_map([], map_quarantine_entry_row)
                .map_err(|error| self.database_error(error))?,
        };

        let mut entries = Vec::new();

        for row in rows {
            let entry = row.map_err(|error| self.database_error(error))?;
            let findings = self.load_findings(&entry.artifact_id)?;
            entries.push(
                DbQuarantineRecord { entry, findings }
                    .try_into_domain()
                    .map_err(|error| self.model_error(error))?,
            );
        }

        Ok(entries)
    }

    /// Loads aggregated quarantine counts for the UI bootstrap snapshot.
    pub fn load_counts(&self) -> Result<QuarantineCounts> {
        let active = self.count_entries_with_status(QuarantineEntryStatus::Active)?;
        let restored = self.count_entries_with_status(QuarantineEntryStatus::Restored)?;
        let deleted = self.count_entries_with_status(QuarantineEntryStatus::Deleted)?;
        let total = self.count_all_entries()?;

        Ok(QuarantineCounts {
            active,
            restored,
            deleted,
            total,
        })
    }

    /// Loads one quarantine entry with its ordered findings.
    pub fn load_entry(&self, artifact_id: &str) -> Result<Option<QuarantineEntry>> {
        let entry = self
            .connection
            .query_row(
                "SELECT artifact_id, status, original_path, original_name, original_extension,
                        original_size_bytes, quarantined_path, sha256, stored_at_ms,
                        restored_at_ms, deleted_at_ms, total_score, verdict,
                        detector_snapshot_json, last_rescan_json
                 FROM quarantine_entries
                 WHERE artifact_id = ?1",
                params![artifact_id],
                map_quarantine_entry_row,
            )
            .optional()
            .map_err(|error| self.database_error(error))?;

        let Some(entry) = entry else {
            return Ok(None);
        };

        let findings = self.load_findings(&entry.artifact_id)?;
        DbQuarantineRecord { entry, findings }
            .try_into_domain()
            .map(Some)
            .map_err(|error| self.model_error(error))
    }

    fn load_findings(&self, artifact_id: &str) -> Result<Vec<DbQuarantineFindingRow>> {
        let mut statement = self
            .connection
            .prepare(
                "SELECT id, artifact_id, finding_order, finding_id, title, severity,
                        detector, reason, score, evidence_json, attribution_json
                 FROM quarantine_findings
                 WHERE artifact_id = ?1
                 ORDER BY finding_order ASC, id ASC",
            )
            .map_err(|error| self.database_error(error))?;

        let rows = statement
            .query_map(params![artifact_id], map_quarantine_finding_row)
            .map_err(|error| self.database_error(error))?;

        let mut findings = Vec::new();
        for row in rows {
            findings.push(row.map_err(|error| self.database_error(error))?);
        }

        Ok(findings)
    }

    fn count_entries_with_status(&self, status: QuarantineEntryStatus) -> Result<usize> {
        let count: i64 = self
            .connection
            .query_row(
                "SELECT COUNT(*) AS count
                 FROM quarantine_entries
                 WHERE status = ?1",
                params![crate::sqlite::models::quarantine_status_to_sql(status)],
                |row| row.get("count"),
            )
            .map_err(|error| self.database_error(error))?;

        Ok(usize::try_from(count).unwrap_or_default())
    }

    fn count_all_entries(&self) -> Result<usize> {
        let count: i64 = self
            .connection
            .query_row(
                "SELECT COUNT(*) AS count
                 FROM quarantine_entries",
                [],
                |row| row.get("count"),
            )
            .map_err(|error| self.database_error(error))?;

        Ok(usize::try_from(count).unwrap_or_default())
    }

    /// Loads quarantine audit entries ordered by newest first.
    pub fn list_audit_entries(
        &self,
        artifact_id: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Vec<QuarantineAuditEntry>> {
        let mut sql = String::from(
            "SELECT id, artifact_id, action, observed_at_ms, detail
             FROM quarantine_audit_log",
        );
        if artifact_id.is_some() {
            sql.push_str(" WHERE artifact_id = ?1");
        }
        sql.push_str(" ORDER BY observed_at_ms DESC, id DESC");
        if limit.is_some() {
            sql.push_str(" LIMIT ?");
        }

        let mut statement = self
            .connection
            .prepare(&sql)
            .map_err(|error| self.database_error(error))?;

        let rows = match (artifact_id, limit) {
            (Some(artifact_id), Some(limit)) => statement
                .query_map(
                    params![artifact_id, i64::try_from(limit).unwrap_or(i64::MAX)],
                    map_quarantine_audit_row,
                )
                .map_err(|error| self.database_error(error))?,
            (Some(artifact_id), None) => statement
                .query_map(params![artifact_id], map_quarantine_audit_row)
                .map_err(|error| self.database_error(error))?,
            (None, Some(limit)) => statement
                .query_map(
                    params![i64::try_from(limit).unwrap_or(i64::MAX)],
                    map_quarantine_audit_row,
                )
                .map_err(|error| self.database_error(error))?,
            (None, None) => statement
                .query_map([], map_quarantine_audit_row)
                .map_err(|error| self.database_error(error))?,
        };

        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|error| self.database_error(error))?
            .into_iter()
            .map(|row| row.try_into().map_err(|error| self.model_error(error)))
            .collect()
    }

    pub(super) fn load_entry_required(&self, artifact_id: &str) -> Result<QuarantineEntry> {
        self.load_entry(artifact_id)?
            .ok_or_else(|| ClawError::QuarantineEntryNotFound(artifact_id.to_owned()))
    }
}
