// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::support::{
    common::{canonical_path, fixture_path, quarantine_env_lock, workspace_root},
    pe_samples::minimal_pe_with_imports_sample,
};
use crate::{
    api,
    domain::{QuarantineEntryStatus, Verdict},
};
use claw_scanner::runtime::{JobResult, ScanRequestOwned};
use std::fs;
use tempfile::tempdir;

fn test_config() -> api::AppConfig {
    let mut config = api::AppConfig::default();
    config.rules.path = workspace_root().join("rules");
    config
}

#[test]
fn dry_run_action_dispatcher_does_not_quarantine_actionable_results() {
    let _guard = quarantine_env_lock().lock().expect("quarantine env lock");
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("injector.exe");
    fs::write(
        &sample_path,
        minimal_pe_with_imports_sample(&["WriteProcessMemory", "CreateRemoteThread"]),
    )
    .expect("write pe sample");

    let mut config = test_config();
    config.actions.dry_run = true;
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");

    let result = api::scan_request(
        &ScanRequestOwned::File {
            path: sample_path.clone(),
        },
        None,
        &config,
    )
    .expect("scan request should succeed");

    match result {
        JobResult::File(report) => assert_eq!(report.verdict, Verdict::Suspicious),
        other => panic!("expected file result, got {other:?}"),
    }

    let entries = api::list_quarantine_entries(&config).expect("list quarantine entries");
    assert!(entries.is_empty());
}

#[test]
fn non_dry_run_action_dispatcher_quarantines_actionable_results() {
    let _guard = quarantine_env_lock().lock().expect("quarantine env lock");
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("injector.exe");
    fs::write(
        &sample_path,
        minimal_pe_with_imports_sample(&["WriteProcessMemory", "CreateRemoteThread"]),
    )
    .expect("write pe sample");

    let mut config = test_config();
    config.actions.dry_run = false;
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");

    let result = api::scan_request(
        &ScanRequestOwned::File {
            path: sample_path.clone(),
        },
        None,
        &config,
    )
    .expect("scan request should succeed");

    match result {
        JobResult::File(report) => assert_eq!(report.verdict, Verdict::Suspicious),
        other => panic!("expected file result, got {other:?}"),
    }

    let entries = api::list_quarantine_entries(&config).expect("list quarantine entries");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].status, QuarantineEntryStatus::Active);
    assert_eq!(entries[0].verdict, Verdict::Suspicious);
    assert_eq!(entries[0].original_path, canonical_path(&sample_path));
    assert!(entries[0].quarantined_path.is_file());
}

#[test]
fn non_dry_run_action_dispatcher_skips_clean_results() {
    let _guard = quarantine_env_lock().lock().expect("quarantine env lock");
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = fixture_path("safe/hello.txt");

    let mut config = test_config();
    config.actions.dry_run = false;
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");

    let result = api::scan_request(
        &ScanRequestOwned::File {
            path: sample_path.clone(),
        },
        None,
        &config,
    )
    .expect("scan request should succeed");

    match result {
        JobResult::File(report) => assert_eq!(report.verdict, Verdict::Clean),
        other => panic!("expected file result, got {other:?}"),
    }

    let entries = api::list_quarantine_entries(&config).expect("list quarantine entries");
    assert!(entries.is_empty());
}

#[test]
fn non_dry_run_action_dispatcher_respects_quarantine_threshold() {
    let _guard = quarantine_env_lock().lock().expect("quarantine env lock");
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("injector.exe");
    fs::write(
        &sample_path,
        minimal_pe_with_imports_sample(&["WriteProcessMemory", "CreateRemoteThread"]),
    )
    .expect("write pe sample");

    let mut config = test_config();
    config.actions.dry_run = false;
    config.actions.quarantine_min_verdict = Verdict::Malicious;
    config.actions.alert_min_verdict = Verdict::Suspicious;
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");

    let result = api::scan_request(
        &ScanRequestOwned::File {
            path: sample_path.clone(),
        },
        None,
        &config,
    )
    .expect("scan request should succeed");

    match result {
        JobResult::File(report) => assert_eq!(report.verdict, Verdict::Suspicious),
        other => panic!("expected file result, got {other:?}"),
    }

    let entries = api::list_quarantine_entries(&config).expect("list quarantine entries");
    assert!(entries.is_empty());
}

#[test]
fn non_dry_run_action_dispatcher_quarantines_at_malicious_threshold() {
    let _guard = quarantine_env_lock().lock().expect("quarantine env lock");
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = fixture_path("safe/abc.bin");
    let ioc_path = fixture_path("iocs/known_bad_sha256.txt");
    let ioc_database = api::load_ioc_database(&ioc_path).expect("load IOC database");

    let mut config = test_config();
    config.actions.dry_run = false;
    config.actions.quarantine_min_verdict = Verdict::Malicious;
    config.actions.alert_min_verdict = Verdict::Malicious;
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");

    let result = api::scan_request(
        &ScanRequestOwned::File {
            path: sample_path.clone(),
        },
        Some(&ioc_database),
        &config,
    )
    .expect("scan request should succeed");

    match result {
        JobResult::File(report) => assert_eq!(report.verdict, Verdict::Malicious),
        other => panic!("expected file result, got {other:?}"),
    }

    let entries = api::list_quarantine_entries(&config).expect("list quarantine entries");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].status, QuarantineEntryStatus::Active);
    assert_eq!(entries[0].verdict, Verdict::Malicious);
}

#[test]
fn non_dry_run_action_dispatcher_uses_weighted_primary_verdict_when_enabled() {
    let _guard = quarantine_env_lock().lock().expect("quarantine env lock");
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = fixture_path("safe/abc.bin");
    let ioc_path = fixture_path("iocs/known_bad_sha256.txt");
    let ioc_database = api::load_ioc_database(&ioc_path).expect("load IOC database");

    let mut config = test_config();
    config.actions.dry_run = false;
    config.actions.quarantine_min_verdict = Verdict::Malicious;
    config.actions.alert_min_verdict = Verdict::Malicious;
    config.decision.use_weighted_as_primary = true;
    config.decision.engine_weights.signature = 0.5;
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");

    let result = api::scan_request(
        &ScanRequestOwned::File {
            path: sample_path.clone(),
        },
        Some(&ioc_database),
        &config,
    )
    .expect("scan request should succeed");

    match result {
        JobResult::File(report) => {
            assert_eq!(report.verdict, Verdict::LowRisk);
            assert_eq!(report.total_score, 35);
            let weighted = report
                .weighted_decision
                .as_ref()
                .expect("weighted decision should be present");
            assert_eq!(weighted.weighted_verdict, Verdict::LowRisk);
            assert_eq!(weighted.weighted_score, 35);
        }
        other => panic!("expected file result, got {other:?}"),
    }

    let entries = api::list_quarantine_entries(&config).expect("list quarantine entries");
    assert!(entries.is_empty());
}

#[test]
fn scan_request_with_actions_returns_summary_for_actionable_results() {
    let _guard = quarantine_env_lock().lock().expect("quarantine env lock");
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("injector.exe");
    fs::write(
        &sample_path,
        minimal_pe_with_imports_sample(&["WriteProcessMemory", "CreateRemoteThread"]),
    )
    .expect("write pe sample");

    let mut config = test_config();
    config.actions.dry_run = true;
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");

    let outcome = api::scan_request_with_actions(
        &ScanRequestOwned::File {
            path: sample_path.clone(),
        },
        None,
        &config,
    )
    .expect("scan request should succeed");

    match outcome.result {
        JobResult::File(report) => assert_eq!(report.verdict, Verdict::Suspicious),
        other => panic!("expected file result, got {other:?}"),
    }

    let summary = outcome
        .post_scan_actions
        .expect("actionable scan should expose action summary");
    assert!(summary.dry_run);
    assert_eq!(summary.planned_actions, 2);
    assert_eq!(summary.planned_quarantine_actions, 1);
    assert_eq!(summary.planned_alert_actions, 1);
    assert_eq!(summary.quarantined_entries, 0);
    assert_eq!(summary.alerts_emitted, 0);
    assert!(summary.dispatch_error.is_none());
}

#[test]
fn scan_request_with_actions_omits_summary_for_clean_results() {
    let _guard = quarantine_env_lock().lock().expect("quarantine env lock");
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = fixture_path("safe/hello.txt");

    let mut config = test_config();
    config.actions.dry_run = false;
    config.history.path = temp_dir.path().join("history");
    config.quarantine.path = temp_dir.path().join("quarantine");

    let outcome = api::scan_request_with_actions(
        &ScanRequestOwned::File {
            path: sample_path.clone(),
        },
        None,
        &config,
    )
    .expect("scan request should succeed");

    match outcome.result {
        JobResult::File(report) => assert_eq!(report.verdict, Verdict::Clean),
        other => panic!("expected file result, got {other:?}"),
    }
    assert!(outcome.post_scan_actions.is_none());
}
