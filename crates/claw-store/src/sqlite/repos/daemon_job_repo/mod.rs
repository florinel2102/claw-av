// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    ClawError, Result,
    api::AppConfig,
    sqlite::{
        connection::{open_store_connection, store_db_path},
        models::{timestamp_from_millis, timestamp_to_millis},
    },
};
use rusqlite::{Connection, params};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoredDaemonJobStatus {
    Queued,
    Running,
    Finished,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoredDaemonJobSource {
    Cli,
    Watcher,
    DaemonApi,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewStoredDaemonJob {
    pub session_id: String,
    pub job_id: u64,
    pub status: StoredDaemonJobStatus,
    pub source: Option<StoredDaemonJobSource>,
    pub request_json: Option<String>,
    pub submitted_at: crate::domain::UtcTimestamp,
    pub updated_at: crate::domain::UtcTimestamp,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredDaemonJob {
    pub id: i64,
    pub session_id: String,
    pub job_id: u64,
    pub status: StoredDaemonJobStatus,
    pub source: Option<StoredDaemonJobSource>,
    pub request_json: Option<String>,
    pub submitted_at: crate::domain::UtcTimestamp,
    pub updated_at: crate::domain::UtcTimestamp,
    pub detail: Option<String>,
}

pub struct SqliteDaemonJobRepository {
    connection: Connection,
    db_path: PathBuf,
    max_records: usize,
}

impl SqliteDaemonJobRepository {
    pub fn open(config: &AppConfig) -> Result<Self> {
        let db_path = store_db_path(config)?;
        let connection = open_store_connection(config)?;
        Ok(Self {
            connection,
            db_path,
            max_records: config.daemon.recent_jobs_limit,
        })
    }

    pub fn upsert_job(&self, job: &NewStoredDaemonJob) -> Result<()> {
        let transaction = self
            .connection
            .unchecked_transaction()
            .map_err(|error| self.database_error(error))?;

        transaction
            .execute(
                "INSERT INTO daemon_jobs (
                    session_id, job_id, status, source, request_json,
                    submitted_at_ms, updated_at_ms, detail
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                ON CONFLICT(session_id, job_id) DO UPDATE SET
                    status = excluded.status,
                    source = COALESCE(excluded.source, daemon_jobs.source),
                    request_json = COALESCE(excluded.request_json, daemon_jobs.request_json),
                    updated_at_ms = excluded.updated_at_ms,
                    detail = COALESCE(excluded.detail, daemon_jobs.detail)",
                params![
                    &job.session_id,
                    i64::try_from(job.job_id).unwrap_or(i64::MAX),
                    status_to_sql(job.status),
                    job.source.map(source_to_sql),
                    job.request_json.as_deref(),
                    timestamp_to_millis(&job.submitted_at)
                        .map_err(|error| self.model_error(error))?,
                    timestamp_to_millis(&job.updated_at).map_err(|error| self.model_error(error))?,
                    job.detail.as_deref(),
                ],
            )
            .map_err(|error| self.database_error(error))?;

        prune_old_jobs(&transaction, self.max_records)
            .map_err(|error| self.database_error(error))?;

        transaction
            .commit()
            .map_err(|error| self.database_error(error))?;
        Ok(())
    }

    pub fn list_recent_jobs(
        &self,
        limit: usize,
        before_id: Option<u64>,
    ) -> Result<Vec<StoredDaemonJob>> {
        if limit == 0 {
            return Ok(Vec::new());
        }

        let mut statement = self
            .connection
            .prepare(
                "SELECT id, session_id, job_id, status, source, request_json,
                        submitted_at_ms, updated_at_ms, detail
                 FROM daemon_jobs
                 WHERE (?2 IS NULL OR id < ?2)
                 ORDER BY updated_at_ms DESC, id DESC
                 LIMIT ?1",
            )
            .map_err(|error| self.database_error(error))?;

        let before_id = before_id.map(|value| i64::try_from(value).unwrap_or(i64::MAX));
        let mut rows = statement
            .query_map(
                params![i64::try_from(limit).unwrap_or(i64::MAX), before_id],
                |row| {
                    Ok(StoredDaemonJob {
                        id: row.get("id")?,
                        session_id: row.get("session_id")?,
                        job_id: u64::try_from(row.get::<_, i64>("job_id")?)
                            .map_err(to_conversion_error)?,
                        status: status_from_sql(&row.get::<_, String>("status")?)
                            .map_err(to_conversion_error)?,
                        source: row
                            .get::<_, Option<String>>("source")?
                            .map(|source| source_from_sql(&source).map_err(to_conversion_error))
                            .transpose()?,
                        request_json: row.get("request_json")?,
                        submitted_at: timestamp_from_millis(row.get("submitted_at_ms")?)
                            .map_err(to_conversion_error)?,
                        updated_at: timestamp_from_millis(row.get("updated_at_ms")?)
                            .map_err(to_conversion_error)?,
                        detail: row.get("detail")?,
                    })
                },
            )
            .map_err(|error| self.database_error(error))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|error| self.database_error(error))?;

        // Keep the same CLI ordering semantics as the in-memory queue: oldest -> newest.
        rows.reverse();
        Ok(rows)
    }

    pub fn mark_stale_jobs_as_failed(
        &self,
        current_session_id: &str,
        detail: &str,
    ) -> Result<usize> {
        let updated_at_ms = timestamp_to_millis(&crate::domain::UtcTimestamp::now())
            .map_err(|error| self.model_error(error))?;

        self.connection
            .execute(
                "UPDATE daemon_jobs
                 SET status = 'failed', updated_at_ms = ?1, detail = ?2
                 WHERE session_id != ?3
                   AND status IN ('queued', 'running')",
                params![updated_at_ms, detail, current_session_id],
            )
            .map_err(|error| self.database_error(error))
    }

    fn database_error(&self, error: rusqlite::Error) -> ClawError {
        ClawError::Database {
            path: self.db_path.clone(),
            message: error.to_string(),
        }
    }

    fn model_error(&self, error: impl std::fmt::Display) -> ClawError {
        ClawError::Database {
            path: self.db_path.clone(),
            message: error.to_string(),
        }
    }
}

fn prune_old_jobs(
    transaction: &rusqlite::Transaction<'_>,
    max_records: usize,
) -> rusqlite::Result<()> {
    transaction.execute(
        "DELETE FROM daemon_jobs
         WHERE id IN (
            SELECT id
            FROM daemon_jobs
            ORDER BY updated_at_ms DESC, id DESC
            LIMIT -1 OFFSET ?1
         )",
        params![i64::try_from(max_records).unwrap_or(i64::MAX)],
    )?;

    Ok(())
}

fn to_conversion_error(error: impl std::fmt::Display) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        0,
        rusqlite::types::Type::Text,
        Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            error.to_string(),
        )),
    )
}

fn status_to_sql(value: StoredDaemonJobStatus) -> &'static str {
    match value {
        StoredDaemonJobStatus::Queued => "queued",
        StoredDaemonJobStatus::Running => "running",
        StoredDaemonJobStatus::Finished => "finished",
        StoredDaemonJobStatus::Failed => "failed",
        StoredDaemonJobStatus::Cancelled => "cancelled",
    }
}

fn status_from_sql(value: &str) -> std::result::Result<StoredDaemonJobStatus, String> {
    match value {
        "queued" => Ok(StoredDaemonJobStatus::Queued),
        "running" => Ok(StoredDaemonJobStatus::Running),
        "finished" => Ok(StoredDaemonJobStatus::Finished),
        "failed" => Ok(StoredDaemonJobStatus::Failed),
        "cancelled" => Ok(StoredDaemonJobStatus::Cancelled),
        _ => Err(format!("invalid daemon job status '{value}'")),
    }
}

fn source_to_sql(value: StoredDaemonJobSource) -> &'static str {
    match value {
        StoredDaemonJobSource::Cli => "cli",
        StoredDaemonJobSource::Watcher => "watcher",
        StoredDaemonJobSource::DaemonApi => "daemon_api",
    }
}

fn source_from_sql(value: &str) -> std::result::Result<StoredDaemonJobSource, String> {
    match value {
        "cli" => Ok(StoredDaemonJobSource::Cli),
        "watcher" => Ok(StoredDaemonJobSource::Watcher),
        "daemon_api" => Ok(StoredDaemonJobSource::DaemonApi),
        _ => Err(format!("invalid daemon job source '{value}'")),
    }
}
