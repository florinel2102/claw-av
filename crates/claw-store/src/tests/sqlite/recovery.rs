// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    api::AppConfig,
    sqlite::{
        connection::{open_store_connection, store_db_path},
        migrations::INITIAL_SCHEMA_VERSION,
    },
};
use std::fs;
use tempfile::tempdir;

#[test]
fn recovers_from_non_sqlite_store_database_by_archiving_and_recreating_it() {
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();

    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");

    let db_path = store_db_path(&config).expect("store db path");
    fs::create_dir_all(
        db_path
            .parent()
            .expect("store db should have a parent directory"),
    )
    .expect("create store db parent directory");

    fs::write(&db_path, b"not a sqlite database").expect("write invalid sqlite bytes");

    let connection = open_store_connection(&config).expect("open recovered store connection");

    let quick_check: String = connection
        .query_row("PRAGMA quick_check(1)", [], |row| row.get(0))
        .expect("run quick_check");

    assert_eq!(quick_check, "ok");
    assert_eq!(
        connection
            .query_row(
                "SELECT COUNT(*) FROM schema_migrations WHERE version = ?1",
                [INITIAL_SCHEMA_VERSION],
                |row| row.get::<_, i64>(0),
            )
            .expect("count applied schema migrations"),
        1
    );

    let archived_entries = fs::read_dir(
        db_path
            .parent()
            .expect("store db should have a parent directory"),
    )
    .expect("read store db parent directory")
    .filter_map(|entry| entry.ok())
    .filter(|entry| {
        entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false)
            && entry
                .file_name()
                .to_string_lossy()
                .starts_with("store.db.corrupt-")
    })
    .collect::<Vec<_>>();

    assert_eq!(archived_entries.len(), 1);
    assert_eq!(
        fs::read(archived_entries[0].path().join("store.db")).expect("read archived corrupt db"),
        b"not a sqlite database"
    );
}
