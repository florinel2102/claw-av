// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    api::AppConfig,
    sqlite::{
        connection::open_store_connection,
        migrations::{INITIAL_SCHEMA_VERSION, LATEST_SCHEMA_VERSION, initial_schema_sql},
    },
};
use tempfile::tempdir;

#[test]
fn exposes_initial_sqlite_schema() {
    let sql = initial_schema_sql();

    assert_eq!(INITIAL_SCHEMA_VERSION, 1);
    assert_eq!(LATEST_SCHEMA_VERSION, 6);
    assert!(sql.contains("CREATE TABLE scans"));
    assert!(sql.contains("CREATE TABLE artifacts"));
    assert!(sql.contains("CREATE TABLE quarantine_entries"));
}

#[test]
fn applies_latest_sqlite_schema_migrations() {
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");

    let connection = open_store_connection(&config).expect("open store connection");
    let applied_version: i64 = connection
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |row| row.get(0),
        )
        .expect("query schema version");
    let signature_table_count: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'signature_sha256_entries'",
            [],
            |row| row.get(0),
        )
        .expect("query signature table");
    let daemon_events_table_count: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'daemon_events'",
            [],
            |row| row.get(0),
        )
        .expect("query daemon events table");
    let daemon_jobs_table_count: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'daemon_jobs'",
            [],
            |row| row.get(0),
        )
        .expect("query daemon jobs table");
    let sandbox_traces_table_count: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'sandbox_traces'",
            [],
            |row| row.get(0),
        )
        .expect("query sandbox traces table");
    let quarantine_audit_table_count: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'quarantine_audit_log'",
            [],
            |row| row.get(0),
        )
        .expect("query quarantine audit table");

    assert_eq!(applied_version, LATEST_SCHEMA_VERSION);
    assert_eq!(signature_table_count, 1);
    assert_eq!(daemon_events_table_count, 1);
    assert_eq!(daemon_jobs_table_count, 1);
    assert_eq!(sandbox_traces_table_count, 1);
    assert_eq!(quarantine_audit_table_count, 1);
}
