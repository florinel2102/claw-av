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
pub enum StoredDaemonEventKind {
    Submitted,
    Deduplicated,
    QueueFull,
    Cancelled,
    Started,
    ActionsDispatched,
    Finished,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoredDaemonEventSource {
    Cli,
    Watcher,
    DaemonApi,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewStoredDaemonEvent {
    pub kind: StoredDaemonEventKind,
    pub observed_at: crate::domain::UtcTimestamp,
    pub job_id: Option<u64>,
    pub source: Option<StoredDaemonEventSource>,
    pub request_json: Option<String>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredDaemonEvent {
    pub id: i64,
    pub kind: StoredDaemonEventKind,
    pub observed_at: crate::domain::UtcTimestamp,
    pub job_id: Option<u64>,
    pub source: Option<StoredDaemonEventSource>,
    pub request_json: Option<String>,
    pub detail: Option<String>,
}

pub struct SqliteDaemonEventRepository {
    connection: Connection,
    db_path: PathBuf,
    max_records: usize,
    prune_interval: usize,
}

impl SqliteDaemonEventRepository {
    pub fn open(config: &AppConfig) -> Result<Self> {
        let db_path = store_db_path(config)?;
        let connection = open_store_connection(config)?;
        Ok(Self {
            connection,
            db_path,
            max_records: config.daemon.daemon_events_max_records.max(1),
            prune_interval: config.daemon.daemon_events_prune_interval.max(1),
        })
    }

    pub fn append_event(&self, event: &NewStoredDaemonEvent) -> Result<()> {
        let transaction = self
            .connection
            .unchecked_transaction()
            .map_err(|error| self.database_error(error))?;

        transaction
            .execute(
                "INSERT INTO daemon_events (
                    kind, observed_at_ms, job_id, source, request_json, detail
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    kind_to_sql(event.kind),
                    timestamp_to_millis(&event.observed_at)
                        .map_err(|error| self.model_error(error))?,
                    event
                        .job_id
                        .map(|job_id| i64::try_from(job_id).unwrap_or(i64::MAX)),
                    event.source.map(source_to_sql),
                    event.request_json.as_deref(),
                    event.detail.as_deref(),
                ],
            )
            .map_err(|error| self.database_error(error))?;

        let inserted_id: i64 = transaction.last_insert_rowid();
        if should_prune_after_insert(inserted_id, self.prune_interval) {
            prune_old_events(&transaction, self.max_records)
                .map_err(|error| self.database_error(error))?;
        }

        transaction
            .commit()
            .map_err(|error| self.database_error(error))?;

        Ok(())
    }

    pub fn list_recent_events(
        &self,
        limit: usize,
        before_id: Option<u64>,
    ) -> Result<Vec<StoredDaemonEvent>> {
        if limit == 0 {
            return Ok(Vec::new());
        }

        let mut statement = self
            .connection
            .prepare(
                "SELECT id, kind, observed_at_ms, job_id, source, request_json, detail
                 FROM daemon_events
                 WHERE (?2 IS NULL OR id < ?2)
                 ORDER BY observed_at_ms DESC, id DESC
                 LIMIT ?1",
            )
            .map_err(|error| self.database_error(error))?;

        let before_id = before_id.map(|value| i64::try_from(value).unwrap_or(i64::MAX));
        statement
            .query_map(
                params![i64::try_from(limit).unwrap_or(i64::MAX), before_id],
                |row| {
                    Ok(StoredDaemonEvent {
                        id: row.get("id")?,
                        kind: kind_from_sql(&row.get::<_, String>("kind")?)
                            .map_err(to_conversion_error)?,
                        observed_at: timestamp_from_millis(row.get("observed_at_ms")?)
                            .map_err(to_conversion_error)?,
                        job_id: row
                            .get::<_, Option<i64>>("job_id")?
                            .map(|job_id| u64::try_from(job_id).map_err(to_conversion_error))
                            .transpose()?,
                        source: row
                            .get::<_, Option<String>>("source")?
                            .map(|source| source_from_sql(&source).map_err(to_conversion_error))
                            .transpose()?,
                        request_json: row.get("request_json")?,
                        detail: row.get("detail")?,
                    })
                },
            )
            .map_err(|error| self.database_error(error))?
            .collect::<std::result::Result<Vec<_>, _>>()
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

fn should_prune_after_insert(inserted_id: i64, prune_interval: usize) -> bool {
    i64::try_from(prune_interval)
        .ok()
        .is_some_and(|interval| interval > 0 && inserted_id % interval == 0)
}

fn prune_old_events(
    transaction: &rusqlite::Transaction<'_>,
    max_records: usize,
) -> rusqlite::Result<()> {
    transaction.execute(
        "DELETE FROM daemon_events
         WHERE id IN (
            SELECT id
            FROM daemon_events
            ORDER BY observed_at_ms DESC, id DESC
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

fn kind_to_sql(value: StoredDaemonEventKind) -> &'static str {
    match value {
        StoredDaemonEventKind::Submitted => "submitted",
        StoredDaemonEventKind::Deduplicated => "deduplicated",
        StoredDaemonEventKind::QueueFull => "queue_full",
        StoredDaemonEventKind::Cancelled => "cancelled",
        StoredDaemonEventKind::Started => "started",
        StoredDaemonEventKind::ActionsDispatched => "actions_dispatched",
        StoredDaemonEventKind::Finished => "finished",
        StoredDaemonEventKind::Failed => "failed",
    }
}

fn kind_from_sql(value: &str) -> std::result::Result<StoredDaemonEventKind, String> {
    match value {
        "submitted" => Ok(StoredDaemonEventKind::Submitted),
        "deduplicated" => Ok(StoredDaemonEventKind::Deduplicated),
        "queue_full" => Ok(StoredDaemonEventKind::QueueFull),
        "cancelled" => Ok(StoredDaemonEventKind::Cancelled),
        "started" => Ok(StoredDaemonEventKind::Started),
        "actions_dispatched" => Ok(StoredDaemonEventKind::ActionsDispatched),
        "finished" => Ok(StoredDaemonEventKind::Finished),
        "failed" => Ok(StoredDaemonEventKind::Failed),
        _ => Err(format!("invalid daemon event kind '{value}'")),
    }
}

fn source_to_sql(value: StoredDaemonEventSource) -> &'static str {
    match value {
        StoredDaemonEventSource::Cli => "cli",
        StoredDaemonEventSource::Watcher => "watcher",
        StoredDaemonEventSource::DaemonApi => "daemon_api",
    }
}

fn source_from_sql(value: &str) -> std::result::Result<StoredDaemonEventSource, String> {
    match value {
        "cli" => Ok(StoredDaemonEventSource::Cli),
        "watcher" => Ok(StoredDaemonEventSource::Watcher),
        "daemon_api" => Ok(StoredDaemonEventSource::DaemonApi),
        _ => Err(format!("invalid daemon event source '{value}'")),
    }
}
