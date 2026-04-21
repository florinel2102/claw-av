// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    ClawError, Result,
    api::AppConfig,
    sqlite::connection::{open_store_connection, store_db_path},
};
use rusqlite::{Connection, params};
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSha256Signature {
    pub source_path: String,
    pub sha256: String,
    pub source_line: usize,
}

pub struct SqliteSignatureRepository {
    connection: Connection,
    db_path: PathBuf,
}

impl SqliteSignatureRepository {
    pub fn open(config: &AppConfig) -> Result<Self> {
        let db_path = store_db_path(config)?;
        let connection = open_store_connection(config)?;
        Ok(Self {
            connection,
            db_path,
        })
    }

    pub fn replace_sha256_signatures(
        &mut self,
        source_path: &str,
        records: &[StoredSha256Signature],
    ) -> Result<()> {
        let db_path = self.db_path.clone();
        let transaction = self
            .connection
            .transaction()
            .map_err(|error| database_error(&db_path, error))?;

        transaction
            .execute(
                "DELETE FROM signature_sha256_entries WHERE source_path = ?1",
                params![source_path],
            )
            .map_err(|error| database_error(&db_path, error))?;

        let mut statement = transaction
            .prepare(
                "INSERT INTO signature_sha256_entries (source_path, sha256, source_line)
                 VALUES (?1, ?2, ?3)",
            )
            .map_err(|error| database_error(&db_path, error))?;

        for record in records {
            statement
                .execute(params![
                    &record.source_path,
                    &record.sha256,
                    i64::try_from(record.source_line).unwrap_or(i64::MAX),
                ])
                .map_err(|error| database_error(&db_path, error))?;
        }

        drop(statement);
        transaction
            .commit()
            .map_err(|error| database_error(&db_path, error))
    }

    pub fn load_sha256_signatures(&self, source_path: &str) -> Result<Vec<StoredSha256Signature>> {
        let mut statement = self
            .connection
            .prepare(
                "SELECT source_path, sha256, source_line
                 FROM signature_sha256_entries
                 WHERE source_path = ?1
                 ORDER BY source_line ASC, sha256 ASC",
            )
            .map_err(|error| self.database_error(error))?;

        statement
            .query_map(params![source_path], |row| {
                Ok(StoredSha256Signature {
                    source_path: row.get("source_path")?,
                    sha256: row.get("sha256")?,
                    source_line: usize::try_from(row.get::<_, i64>("source_line")?).unwrap_or(0),
                })
            })
            .map_err(|error| self.database_error(error))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|error| self.database_error(error))
    }

    pub fn load_all_sha256_signatures(&self) -> Result<Vec<StoredSha256Signature>> {
        let mut statement = self
            .connection
            .prepare(
                "SELECT source_path, sha256, source_line
                 FROM signature_sha256_entries
                 ORDER BY source_path ASC, source_line ASC, sha256 ASC",
            )
            .map_err(|error| self.database_error(error))?;

        statement
            .query_map([], |row| {
                Ok(StoredSha256Signature {
                    source_path: row.get("source_path")?,
                    sha256: row.get("sha256")?,
                    source_line: usize::try_from(row.get::<_, i64>("source_line")?).unwrap_or(0),
                })
            })
            .map_err(|error| self.database_error(error))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|error| self.database_error(error))
    }

    fn database_error(&self, error: rusqlite::Error) -> ClawError {
        database_error(&self.db_path, error)
    }
}

fn database_error(db_path: &std::path::Path, error: rusqlite::Error) -> ClawError {
    ClawError::Database {
        path: db_path.to_path_buf(),
        message: error.to_string(),
    }
}
