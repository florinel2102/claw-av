// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    ClawError, Result,
    api::AppConfig,
    sqlite::connection::{open_store_connection, store_db_path},
};
use rusqlite::Connection;
use std::path::PathBuf;

mod read;
mod shared;
mod write;

const MAX_PATH_HISTORY: usize = 64;

pub struct SqliteHistoryRepository {
    connection: Connection,
    db_path: PathBuf,
}

impl SqliteHistoryRepository {
    /// Opens the shared store database and returns the history repository facade.
    pub fn open(config: &AppConfig) -> Result<Self> {
        let db_path = store_db_path(config)?;
        let connection = open_store_connection(config)?;
        Ok(Self {
            connection,
            db_path,
        })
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
