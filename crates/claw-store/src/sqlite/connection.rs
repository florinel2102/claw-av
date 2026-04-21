// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{ClawError, Result, api::AppConfig, sqlite::migrations};
use rusqlite::{Connection, ffi, params};
use std::{
    env, fs,
    path::{Path, PathBuf},
    time::Duration,
};
use tracing::warn;

const DEFAULT_STORE_DB_NAME: &str = "store.db";

//Entry point
pub fn open_store_connection(config: &AppConfig) -> Result<Connection> {
    let db_path = store_db_path(config)?;
    open_connection_at(&db_path)
}

//Get history storage path
fn history_storage_path(config: &AppConfig) -> Result<PathBuf> {
    if let Some(path) = env::var_os("CLAW_HISTORY_DIR") {
        return Ok(PathBuf::from(path));
    }

    let current_dir = env::current_dir().map_err(|source| ClawError::Io {
        path: PathBuf::from("."),
        source,
    })?;

    Ok(current_dir.join(&config.history.path))
}

//Get quarantine storage path
fn quarantine_storage_path(config: &AppConfig) -> Result<PathBuf> {
    if let Some(path) = env::var_os("CLAW_QUARANTINE_DIR") {
        return Ok(PathBuf::from(path));
    }

    let current_dir = env::current_dir().map_err(|source| ClawError::Io {
        path: PathBuf::from("."),
        source,
    })?;

    Ok(current_dir.join(&config.quarantine.path))
}

//Get store db path
pub fn store_db_path(config: &AppConfig) -> Result<PathBuf> {
    if let Some(path) = env::var_os("CLAW_STORE_DIR") {
        return Ok(PathBuf::from(path).join(DEFAULT_STORE_DB_NAME));
    }

    let history_root = history_storage_path(config)?;
    let quarantine_root = quarantine_storage_path(config)?;
    let default_config = AppConfig::default();

    let history_is_custom = env::var_os("CLAW_HISTORY_DIR").is_some()
        || config.history.path != default_config.history.path;

    let quarantine_is_custom = env::var_os("CLAW_QUARANTINE_DIR").is_some()
        || config.quarantine.path != default_config.quarantine.path;

    let storage_root = match (history_is_custom, quarantine_is_custom) {
        (true, false) => history_root,
        (false, true) => quarantine_root,
        _ => common_storage_root(&history_root, &quarantine_root)
            .filter(|path| path.parent().is_some())
            .unwrap_or(history_root),
    };

    Ok(storage_root.join(DEFAULT_STORE_DB_NAME))
}

//
fn common_storage_root(left: &Path, right: &Path) -> Option<PathBuf> {
    left.ancestors()
        .find(|candidate| right.starts_with(candidate))
        .map(Path::to_path_buf)
}

//Open conncetion
fn open_connection_at(db_path: &Path) -> Result<Connection> {
    ensure_parent_directory(db_path)?;
    let had_existing_database = db_path.exists();

    match initialize_connection(db_path, had_existing_database) {
        Ok(connection) => Ok(connection),
        Err(error) if had_existing_database && is_corrupt_database_error(&error) => {
            let archive_dir = archive_corrupt_database(db_path)?; //store the .db .wal .shm files for future debugging
            warn!(
                path = %db_path.display(),
                archive_dir = %archive_dir.display(),
                error = %error,
                "detected corrupt SQLite store database and archived it before recreating"
            );

            //Init a new one
            initialize_connection(db_path, false).map_err(|recovery_error| ClawError::Database {
                path: db_path.to_path_buf(),
                message: format!(
                    "archived corrupt database to {} but failed to recreate store database: {}",
                    archive_dir.display(),
                    recovery_error
                ),
            })
        }
        Err(error) => Err(get_db_error(db_path, error)),
    }
}

fn ensure_parent_directory(path: &Path) -> Result<()> {
    let Some(parent) = path.parent() else {
        return Ok(());
    };

    fs::create_dir_all(parent).map_err(|source| ClawError::Io {
        path: parent.to_path_buf(),
        source,
    })?;
    crate::validate_secure_directory(parent)?;
    Ok(())
}

fn configure_connection_inner(connection: &Connection) -> std::result::Result<(), rusqlite::Error> {
    connection.busy_timeout(Duration::from_secs(5))?;

    //Check foreign keys
    //Use wall - allow still just 1 writer but doesn't lock reading
    //Use Normal safety
    connection.execute_batch(
        r#"
            PRAGMA foreign_keys = ON;
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            "#,
    )?;

    Ok(())
}

fn get_db_error(db_path: &Path, error: rusqlite::Error) -> ClawError {
    ClawError::Database {
        path: db_path.to_path_buf(),
        message: error.to_string(),
    }
}

fn initialize_connection(
    db_path: &Path,
    validate_existing_database: bool,
) -> std::result::Result<Connection, rusqlite::Error> {
    let connection = Connection::open(db_path)?;
    configure_connection_inner(&connection)?;

    if validate_existing_database {
        quick_check_database(&connection)?;
    }

    apply_migrations_inner(&connection)?;
    Ok(connection)
}

//Lightweight check
fn quick_check_database(connection: &Connection) -> std::result::Result<(), rusqlite::Error> {
    let status: String =
        connection.query_row("PRAGMA quick_check(1)", params![], |row| row.get(0))?;

    if status == "ok" {
        return Ok(());
    }

    Err(rusqlite::Error::SqliteFailure(
        ffi::Error::new(ffi::SQLITE_CORRUPT),
        Some(format!("quick_check failed: {status}")),
    ))
}

fn is_corrupt_database_error(error: &rusqlite::Error) -> bool {
    if let rusqlite::Error::SqliteFailure(sqlite_error, _) = error {
        matches!(
            sqlite_error.code,
            ffi::ErrorCode::DatabaseCorrupt | ffi::ErrorCode::NotADatabase
        )
    } else {
        false
    }
}

fn archive_corrupt_database(db_path: &Path) -> Result<PathBuf> {
    let Some(parent) = db_path.parent() else {
        return Err(ClawError::PathNotFound(db_path.to_path_buf()));
    };

    //Make a archieve_dir and move all .db .wal .shm files to it

    let archive_dir = parent.join(format!(
        "{}.corrupt-{}-{}",
        db_path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(DEFAULT_STORE_DB_NAME),
        chrono::Utc::now().timestamp_millis(),
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&archive_dir).map_err(|source| ClawError::Io {
        path: archive_dir.clone(),
        source,
    })?;

    let mut moved_paths = Vec::new();
    for source_path in database_related_paths(db_path) {
        if !source_path.exists() {
            continue;
        }

        let target_path = archive_dir.join(
            source_path
                .file_name()
                .ok_or_else(|| ClawError::PathNotFound(source_path.clone()))?,
        );
        if let Err(source) = fs::rename(&source_path, &target_path) {
            rollback_archived_database_paths(&moved_paths)?;
            let _ = fs::remove_dir(&archive_dir);

            return Err(ClawError::Io {
                path: source_path,
                source,
            });
        }

        moved_paths.push((source_path, target_path));
    }

    Ok(archive_dir)
}

fn rollback_archived_database_paths(moved_paths: &[(PathBuf, PathBuf)]) -> Result<()> {
    //Use stack approach (e.g: a .wal can depend on .db)
    for (source_path, target_path) in moved_paths.iter().rev() {
        fs::rename(target_path, source_path).map_err(|source| ClawError::Io {
            path: source_path.clone(),
            source,
        })?;
    }

    Ok(())
}

fn database_related_paths(db_path: &Path) -> [PathBuf; 3] {
    let wal_path = db_path.with_file_name(format!(
        "{}-wal",
        db_path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(DEFAULT_STORE_DB_NAME)
    ));

    let shm_path = db_path.with_file_name(format!(
        "{}-shm",
        db_path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(DEFAULT_STORE_DB_NAME)
    ));

    [db_path.to_path_buf(), wal_path, shm_path]
}

fn apply_migrations_inner(connection: &Connection) -> std::result::Result<(), rusqlite::Error> {
    connection.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at_ms INTEGER NOT NULL
            )",
        [],
    )?;

    let applied_version: i64 = connection.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
        [],
        |row| row.get(0),
    )?;

    for (version, sql) in migrations::ordered_migrations() {
        if applied_version >= version {
            continue;
        }

        let transaction = connection.unchecked_transaction()?;
        transaction.execute_batch(sql)?;
        transaction.execute(
            "INSERT OR REPLACE INTO schema_migrations (version, applied_at_ms) VALUES (?1, ?2)",
            params![version, chrono::Utc::now().timestamp_millis()],
        )?;
        transaction.commit()?;
    }

    // v4 originally created daemon events; newer builds extend v4 with daemon jobs
    // while keeping the same schema version for compatibility.
    connection.execute_batch(migrations::daemon_jobs_backfill_sql())?;

    Ok(())
}
