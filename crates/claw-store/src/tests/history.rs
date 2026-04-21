// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::{
    api,
    domain::{
        FileContext, Finding, SandboxEventKind, SandboxStopReason, SandboxTrace, SandboxTraceEvent,
        ScanHistoryEvent, ScanHistoryHashEntry, ScanHistoryIndex, ScanHistorySearchQuery,
        ScanReport, ScanTargetReport, Severity, UtcTimestamp, Verdict,
    },
    sqlite::repos::history_repo::SqliteHistoryRepository,
    tests::fixture_support::seed_history_fixture,
};
use chrono::{DateTime, SecondsFormat, Utc};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use tempfile::tempdir;

#[test]
fn records_single_file_scan_history_and_hash_aggregate() {
    let temp_dir = tempdir().expect("temporary directory");
    let history_root = temp_dir.path().join("history");
    let mut config = api::AppConfig::default();
    config.history.path = history_root.clone();
    let report = synthetic_report("/tmp/threshold.bin", 20);

    api::record_scan_target_report(
        &ScanTargetReport::SingleFile(report.clone()),
        &report.file.path,
        false,
        &config,
    )
    .expect("record scan history");

    let repository =
        SqliteHistoryRepository::open(&config).expect("open SQLite history repository");
    let index: ScanHistoryIndex = repository.load_index().expect("history index");
    assert_eq!(index.version, 1);
    assert_eq!(index.scan_count, 1);
    assert_eq!(index.unique_hash_count, 1);
    let scan_id = index.last_scan_id.expect("scan id");

    let event: ScanHistoryEvent = repository
        .load_scan_event(&scan_id)
        .expect("load scan history event")
        .expect("scan history event");
    assert_eq!(event.files.len(), 1);
    assert_eq!(event.files[0].sha256, report.sha256);
    assert_eq!(event.files[0].path, report.file.path);
    assert_eq!(event.summary.total_files, 1);
    assert_eq!(event.summary.files_with_findings, 1);
    assert_eq!(event.summary.total_score, 20);

    let hash_entry: ScanHistoryHashEntry = repository
        .load_hash_entry("threshold")
        .expect("load hash history entry")
        .expect("hash history entry");
    assert_eq!(hash_entry.sha256, "threshold");
    assert_eq!(hash_entry.first_seen, hash_entry.last_seen);
    assert_eq!(hash_entry.observation_count, 1);
    assert_eq!(hash_entry.latest_verdict, Verdict::LowRisk);
    assert_eq!(hash_entry.latest_score, 20);
    assert_eq!(hash_entry.path_history.len(), 1);
    assert_eq!(hash_entry.path_history[0].path, report.file.path);
    assert!(!hash_entry.path_history[0].is_virtual);
}

#[test]
fn deduplicates_hash_history_and_tracks_path_observations() {
    let temp_dir = tempdir().expect("temporary directory");
    let history_root = temp_dir.path().join("history");
    let mut config = api::AppConfig::default();
    config.history.path = history_root.clone();
    let report_one = synthetic_report("/tmp/a.bin", 20);
    let report_two = synthetic_report("/tmp/archive.zip::b.bin", 30);

    api::record_scan_target_report(
        &ScanTargetReport::SingleFile(report_one.clone()),
        &report_one.file.path,
        false,
        &config,
    )
    .expect("record first scan history");
    api::record_scan_target_report(
        &ScanTargetReport::SingleFile(report_two.clone()),
        &report_two.file.path,
        false,
        &config,
    )
    .expect("record second scan history");

    let repository =
        SqliteHistoryRepository::open(&config).expect("open SQLite history repository");
    let index: ScanHistoryIndex = repository.load_index().expect("history index");
    assert_eq!(index.scan_count, 2);
    assert_eq!(index.unique_hash_count, 1);

    let hash_entry: ScanHistoryHashEntry = repository
        .load_hash_entry("threshold")
        .expect("load hash history entry")
        .expect("hash history entry");
    assert_eq!(hash_entry.observation_count, 2);
    assert!(hash_entry.last_seen >= hash_entry.first_seen);
    assert_eq!(hash_entry.latest_score, 30);
    assert_eq!(hash_entry.latest_verdict, Verdict::LowRisk);
    assert_eq!(hash_entry.path_history.len(), 2);
    assert!(
        hash_entry
            .path_history
            .iter()
            .any(|entry| entry.path == report_one.file.path)
    );
    assert!(
        hash_entry
            .path_history
            .iter()
            .any(|entry| entry.path == report_two.file.path)
    );
    assert!(
        hash_entry
            .path_history
            .iter()
            .any(|entry| entry.path == report_two.file.path && entry.is_virtual)
    );
}

#[test]
fn persists_and_queries_sandbox_traces_by_scan_and_hash() {
    let temp_dir = tempdir().expect("temporary directory");
    let history_root = temp_dir.path().join("history");
    let mut config = api::AppConfig::default();
    config.history.path = history_root;

    let mut report = synthetic_report("/tmp/sandboxed.bin", 70);
    report.sha256 = String::from("sandbox-sha");
    report.sandbox_trace = Some(SandboxTrace {
        events: vec![SandboxTraceEvent {
            timestamp_ms: 12,
            kind: SandboxEventKind::ApiCall,
            target: String::from("CreateProcessW"),
            arguments: BTreeMap::from([(String::from("command"), String::from("[redacted]"))]),
        }],
        event_limit: 16,
        dropped_event_count: 0,
        stop_reason: SandboxStopReason::Completed,
        elapsed_ms: 24,
    });

    api::record_scan_target_report(
        &ScanTargetReport::SingleFile(report.clone()),
        &report.file.path,
        false,
        &config,
    )
    .expect("record scan history");

    let repository =
        SqliteHistoryRepository::open(&config).expect("open SQLite history repository");
    let index: ScanHistoryIndex = repository.load_index().expect("history index");
    let scan_id = index.last_scan_id.expect("scan id");

    let by_scan =
        api::list_sandbox_traces_for_scan(&scan_id, &config).expect("list sandbox traces by scan");
    assert_eq!(by_scan.len(), 1);
    assert_eq!(by_scan[0].scan_id, scan_id);
    assert_eq!(by_scan[0].sha256, "sandbox-sha");
    assert_eq!(by_scan[0].trace.events.len(), 1);
    assert_eq!(by_scan[0].trace.stop_reason, SandboxStopReason::Completed);

    let by_hash = api::list_sandbox_traces_for_hash("sandbox-sha", 10, &config)
        .expect("list sandbox traces by hash");
    assert_eq!(by_hash.len(), 1);
    assert_eq!(by_hash[0], by_scan[0]);
}

#[test]
fn compares_current_scan_with_previous_hash_observation() {
    let temp_dir = tempdir().expect("temporary directory");
    let history_root = temp_dir.path().join("history");
    let mut config = api::AppConfig::default();
    config.history.path = history_root;

    let baseline_report =
        synthetic_report_with_findings("/tmp/original.bin", "same-hash", &[("old_finding", 20)]);
    api::record_scan_target_report(
        &ScanTargetReport::SingleFile(baseline_report.clone()),
        &baseline_report.file.path,
        false,
        &config,
    )
    .expect("record baseline scan history");

    let mut current_report = ScanTargetReport::SingleFile(synthetic_report_with_findings(
        "/tmp/archive.zip::same.bin",
        "same-hash",
        &[("new_finding", 40)],
    ));
    api::attach_history_comparison(&mut current_report, &config)
        .expect("attach history comparison");

    let ScanTargetReport::SingleFile(current_report) = current_report else {
        panic!("expected single-file report");
    };
    let comparison = current_report
        .comparison
        .expect("history comparison should be attached");

    assert_eq!(comparison.previous_verdict, Verdict::LowRisk);
    assert_eq!(comparison.previous_score, 20);
    assert!(comparison.previous_last_seen.parse().is_ok());
    assert_eq!(comparison.score_delta, 20);
    assert!(comparison.verdict_changed);
    assert_eq!(comparison.new_findings, vec![String::from("new_finding")]);
    assert_eq!(
        comparison.resolved_findings,
        vec![String::from("old_finding")]
    );
    assert!(comparison.new_path_observation);
}

#[test]
fn fixture_driven_history_reports_track_hashes_and_paths() {
    let temp_dir = tempdir().expect("temporary directory");
    let history_root = temp_dir.path().join("history");
    let quarantine_root = temp_dir.path().join("quarantine");
    let mut config = api::AppConfig::default();
    config.history.path = history_root;
    config.quarantine.path = quarantine_root;
    seed_history_fixture(&config);

    let repository =
        SqliteHistoryRepository::open(&config).expect("open SQLite history repository");
    let index: ScanHistoryIndex = repository.load_index().expect("history index");
    assert_eq!(index.scan_count, 3);
    assert_eq!(index.unique_hash_count, 2);

    let hash_entry = repository
        .load_hash_entry("threshold")
        .expect("load hash history entry")
        .expect("hash history entry");
    assert_eq!(hash_entry.observation_count, 2);
    assert_eq!(hash_entry.latest_score, 30);
    assert!(
        hash_entry
            .path_history
            .iter()
            .any(|entry| !entry.is_virtual)
    );
    assert!(hash_entry.path_history.iter().any(|entry| entry.is_virtual));
}

#[test]
fn fixture_driven_history_comparison_detects_new_and_resolved_findings() {
    let temp_dir = tempdir().expect("temporary directory");
    let history_root = temp_dir.path().join("history");
    let quarantine_root = temp_dir.path().join("quarantine");
    let mut config = api::AppConfig::default();
    config.history.path = history_root;
    config.quarantine.path = quarantine_root;
    seed_history_fixture(&config);

    let mut current_report = ScanTargetReport::SingleFile(synthetic_report_with_findings(
        "/tmp/archive.zip::same.bin",
        "same-hash",
        &[("new_finding", 40)],
    ));
    api::attach_history_comparison(&mut current_report, &config)
        .expect("attach fixture history comparison");

    let ScanTargetReport::SingleFile(current_report) = current_report else {
        panic!("expected single-file report");
    };
    let comparison = current_report
        .comparison
        .expect("history comparison should be attached");

    assert_eq!(comparison.previous_score, 20);
    assert_eq!(comparison.score_delta, 20);
    assert_eq!(comparison.new_findings, vec![String::from("new_finding")]);
    assert_eq!(
        comparison.resolved_findings,
        vec![String::from("old_finding")]
    );
    assert!(comparison.new_path_observation);
}

#[test]
fn searches_history_by_path_hash_verdict_and_date_range() {
    let temp_dir = tempdir().expect("temporary directory");
    let history_root = temp_dir.path().join("history");
    let quarantine_root = temp_dir.path().join("quarantine");
    let mut config = api::AppConfig::default();
    config.history.path = history_root;
    config.quarantine.path = quarantine_root;
    seed_history_fixture(&config);

    let repository =
        SqliteHistoryRepository::open(&config).expect("open SQLite history repository");

    let by_path = repository
        .search_history_events(&ScanHistorySearchQuery {
            path: Some(PathBuf::from("/tmp/archive.zip::b.bin")),
            limit: 20,
            ..Default::default()
        })
        .expect("search by path");
    assert_eq!(by_path.len(), 1);
    assert_eq!(by_path[0].scan_id, "scan-threshold-2");

    let by_hash = repository
        .search_history_events(&ScanHistorySearchQuery {
            sha256: Some(String::from("threshold")),
            limit: 20,
            ..Default::default()
        })
        .expect("search by hash");
    assert_eq!(
        by_hash
            .iter()
            .map(|event| event.scan_id.as_str())
            .collect::<Vec<_>>(),
        vec!["scan-threshold-2", "scan-threshold-1"]
    );

    let by_verdict = repository
        .search_history_events(&ScanHistorySearchQuery {
            verdict: Some(Verdict::LowRisk),
            limit: 20,
            ..Default::default()
        })
        .expect("search by verdict");
    assert_eq!(by_verdict.len(), 3);

    let by_range = repository
        .search_history_events(&ScanHistorySearchQuery {
            scanned_from: Some(timestamp_from_millis(1_700_000_000_500)),
            scanned_to: Some(timestamp_from_millis(1_700_000_001_500)),
            limit: 20,
            ..Default::default()
        })
        .expect("search by date range");
    assert_eq!(by_range.len(), 1);
    assert_eq!(by_range[0].scan_id, "scan-threshold-2");
}

fn synthetic_report(path: &str, score: u32) -> ScanReport {
    synthetic_report_with_findings(path, "threshold", &[("synthetic_finding", score)])
}

fn timestamp_from_millis(value: i64) -> UtcTimestamp {
    UtcTimestamp::from_rfc3339(
        DateTime::<Utc>::from_timestamp_millis(value)
            .expect("valid timestamp millis")
            .to_rfc3339_opts(SecondsFormat::Millis, true),
    )
    .expect("valid timestamp")
}

fn synthetic_report_with_findings(
    path: &str,
    sha256: &str,
    findings: &[(&str, u32)],
) -> ScanReport {
    let file_name = Path::new(path)
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("synthetic.bin");
    let findings = findings
        .iter()
        .map(|(id, score)| {
            Finding::new(
                *id,
                format!("{id} title"),
                Severity::Medium,
                "tests.history",
                format!("{id} reason"),
                *score,
            )
        })
        .collect();

    ScanReport::from_parts(
        FileContext {
            name: file_name.to_owned(),
            path: PathBuf::from(path),
            extension: Some(String::from("bin")),
            size: 1,
        },
        sha256.to_owned(),
        findings,
    )
}
