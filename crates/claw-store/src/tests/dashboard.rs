// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{api, sqlite::repos::history_repo::SqliteHistoryRepository};
use chrono::{Duration, Utc};
use rusqlite::params;

#[test]
fn loads_dashboard_summary_from_history_data() {
    let temp_dir = tempfile::tempdir().expect("create temp dir");
    let history_root = temp_dir.path().join("history");
    let quarantine_root = temp_dir.path().join("quarantine");

    let mut config = api::AppConfig::default();
    config.history.path = history_root;
    config.quarantine.path = quarantine_root;

    let connection =
        crate::sqlite::connection::open_store_connection(&config).expect("open store connection");

    let now = Utc::now();
    let today_ms = now.timestamp_millis();
    let yesterday_ms = (now - Duration::days(1)).timestamp_millis();
    let generic_attribution = r#"{"engine":"heuristic","scope":"payload"}"#;
    let script_attribution = r#"{"engine":"heuristic","scope":"payload","family":"script"}"#;
    let pe_attribution =
        r#"{"engine":"heuristic","scope":"payload","family":"portable_executable"}"#;
    let archive_attribution = r#"{"engine":"heuristic","scope":"payload","family":"archive"}"#;

    connection
        .execute(
            "INSERT INTO scans (
                scan_id, scanned_at_ms, target_path, recursive, report_type,
                total_files, files_with_findings, batch_findings, total_score,
                highest_score, skipped, errors
            ) VALUES (?1, ?2, ?3, 0, 'single_file', 1, 1, 0, ?4, ?5, 0, 0)",
            params!["scan-today-1", today_ms, "/tmp/today-1.bin", 20, 20],
        )
        .expect("insert today scan 1");
    connection
        .execute(
            "INSERT INTO scans (
                scan_id, scanned_at_ms, target_path, recursive, report_type,
                total_files, files_with_findings, batch_findings, total_score,
                highest_score, skipped, errors
            ) VALUES (?1, ?2, ?3, 0, 'single_file', 1, 1, 0, ?4, ?5, 0, 0)",
            params!["scan-today-2", today_ms, "/tmp/today-2.bin", 15, 15],
        )
        .expect("insert today scan 2");
    connection
        .execute(
            "INSERT INTO scans (
                scan_id, scanned_at_ms, target_path, recursive, report_type,
                total_files, files_with_findings, batch_findings, total_score,
                highest_score, skipped, errors
            ) VALUES (?1, ?2, ?3, 0, 'single_file', 1, 1, 0, ?4, ?5, 0, 0)",
            params!["scan-yesterday", yesterday_ms, "/tmp/yesterday.bin", 30, 30],
        )
        .expect("insert yesterday scan");

    connection
        .execute(
            "INSERT INTO scan_files (
                id, scan_id, sha256, path, size_bytes, verdict, total_score
            ) VALUES (?1, ?2, ?3, ?4, 10, ?5, ?6)",
            params![
                1,
                "scan-today-1",
                "sha256-a",
                "/tmp/today-1.bin",
                "suspicious",
                20
            ],
        )
        .expect("insert today file 1");
    connection
        .execute(
            "INSERT INTO scan_files (
                id, scan_id, sha256, path, size_bytes, verdict, total_score
            ) VALUES (?1, ?2, ?3, ?4, 10, ?5, ?6)",
            params![
                2,
                "scan-today-2",
                "sha256-b",
                "/tmp/today-2.bin",
                "clean",
                15
            ],
        )
        .expect("insert today file 2");
    connection
        .execute(
            "INSERT INTO scan_files (
                id, scan_id, sha256, path, size_bytes, verdict, total_score
            ) VALUES (?1, ?2, ?3, ?4, 10, ?5, ?6)",
            params![
                3,
                "scan-yesterday",
                "sha256-c",
                "/tmp/yesterday.bin",
                "low_risk",
                30
            ],
        )
        .expect("insert yesterday file");

    connection
        .execute(
            "INSERT INTO scan_findings (
                id, scan_file_id, finding_order, finding_id, title, severity,
                detector, reason, score, evidence_json, attribution_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, '[]', ?10)",
            params![
                1,
                1,
                0,
                "finding-script",
                "script finding",
                "medium",
                "tests.fixture",
                "script reason",
                12,
                script_attribution,
            ],
        )
        .expect("insert script finding");
    connection
        .execute(
            "INSERT INTO scan_findings (
                id, scan_file_id, finding_order, finding_id, title, severity,
                detector, reason, score, evidence_json, attribution_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, '[]', ?10)",
            params![
                2,
                1,
                1,
                "finding-generic",
                "generic finding",
                "low",
                "tests.fixture",
                "generic reason",
                8,
                generic_attribution,
            ],
        )
        .expect("insert generic finding");
    connection
        .execute(
            "INSERT INTO scan_findings (
                id, scan_file_id, finding_order, finding_id, title, severity,
                detector, reason, score, evidence_json, attribution_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, '[]', ?10)",
            params![
                3,
                2,
                0,
                "finding-pe",
                "pe finding",
                "high",
                "tests.fixture",
                "pe reason",
                15,
                pe_attribution,
            ],
        )
        .expect("insert pe finding");
    connection
        .execute(
            "INSERT INTO scan_findings (
                id, scan_file_id, finding_order, finding_id, title, severity,
                detector, reason, score, evidence_json, attribution_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, '[]', ?10)",
            params![
                4,
                3,
                0,
                "finding-archive",
                "archive finding",
                "medium",
                "tests.fixture",
                "archive reason",
                30,
                archive_attribution,
            ],
        )
        .expect("insert archive finding");

    let repository =
        SqliteHistoryRepository::open(&config).expect("open SQLite history repository");
    let summary = repository
        .load_dashboard_summary(7)
        .expect("load dashboard summary");

    assert_eq!(summary.window_days, 7);
    assert_eq!(summary.today.scan_count, 2);
    assert_eq!(summary.today.file_count, 2);
    assert_eq!(summary.today.files_with_findings, 2);
    assert_eq!(summary.today.finding_count, 3);
    assert_eq!(summary.today.total_score, 35);
    assert!(summary.today.latest_scan_at.is_some());

    assert_eq!(summary.findings_by_family.len(), 4);
    assert_eq!(summary.findings_by_family[0].finding_count, 1);
    assert_eq!(summary.findings_by_family[1].finding_count, 1);
    assert_eq!(summary.findings_by_family[2].finding_count, 1);
    assert_eq!(summary.findings_by_family[3].finding_count, 1);

    assert_eq!(summary.verdict_trend.len(), 7);
    let today = &summary.verdict_trend[6];
    assert_eq!(
        today.date,
        Utc::now().date_naive().format("%Y-%m-%d").to_string()
    );
    assert_eq!(today.clean, 1);
    assert_eq!(today.low_risk, 0);
    assert_eq!(today.suspicious, 1);
    assert_eq!(today.malicious, 0);

    let yesterday = &summary.verdict_trend[5];
    assert_eq!(
        yesterday.date,
        (Utc::now().date_naive() - chrono::Days::new(1))
            .format("%Y-%m-%d")
            .to_string()
    );
    assert_eq!(yesterday.low_risk, 1);
}
