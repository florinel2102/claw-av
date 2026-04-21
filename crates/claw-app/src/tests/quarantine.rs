// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::support::{
    common::{canonical_path, fixture_path, quarantine_env_lock, workspace_root},
    pe_samples::minimal_pe_with_imports_sample,
    zip_builder::{TestZipEntry, build_test_zip_archive},
};
use crate::{
    api,
    app::quarantine_service,
    domain::{QuarantineAuditAction, QuarantineEntryStatus, ScanTargetReport, Verdict},
    error::ClawError,
};
use std::{env, fs};
use tempfile::tempdir;

fn test_config() -> api::AppConfig {
    let mut config = api::AppConfig::default();
    config.rules.path = workspace_root().join("rules");
    config
}

#[test]
fn quarantines_suspicious_scan_reports_and_lists_entries() {
    let _guard = quarantine_env_lock().lock().expect("quarantine env lock");
    let temp_dir = tempdir().expect("temporary directory");
    let quarantine_root = temp_dir.path().join("quarantine");
    let sample_path = temp_dir.path().join("injector.exe");

    fs::write(
        &sample_path,
        minimal_pe_with_imports_sample(&["WriteProcessMemory", "CreateRemoteThread"]),
    )
    .expect("write pe sample");

    unsafe {
        env::set_var("CLAW_QUARANTINE_DIR", &quarantine_root);
    }
    let report = api::scan_target_without_history(&sample_path, false, None, &test_config())
        .expect("scan report");
    let stored_entries =
        quarantine_service::quarantine_scan_target_report(&report).expect("quarantine entries");
    let listed_entries =
        quarantine_service::list_quarantine_entries().expect("listed quarantine entries");
    unsafe {
        env::remove_var("CLAW_QUARANTINE_DIR");
    }

    assert_eq!(stored_entries.len(), 1);
    assert_eq!(listed_entries.len(), 1);
    assert_eq!(stored_entries[0], listed_entries[0]);
    assert_eq!(stored_entries[0].status, QuarantineEntryStatus::Active);
    assert!(stored_entries[0].quarantined_path.is_file());
    assert!(quarantine_root.join("store.db").is_file());
    assert_eq!(
        stored_entries[0].original_path,
        canonical_path(&sample_path)
    );
    assert_eq!(stored_entries[0].original_name, "injector.exe");
    assert_eq!(stored_entries[0].original_extension.as_deref(), Some("exe"));
    assert_eq!(
        stored_entries[0].original_size,
        fs::metadata(&sample_path).expect("sample metadata").len()
    );
    assert!(
        stored_entries[0]
            .detector_snapshot
            .detector_ids
            .iter()
            .any(|detector| detector == "pe.suspicious_imports")
    );
    assert_eq!(stored_entries[0].verdict, Verdict::Suspicious);
}

#[test]
fn restores_quarantined_artifact_to_alternate_path() {
    let _guard = quarantine_env_lock().lock().expect("quarantine env lock");
    let temp_dir = tempdir().expect("temporary directory");
    let quarantine_root = temp_dir.path().join("quarantine");
    let restore_root = temp_dir.path().join("restore");
    let sample_path = temp_dir.path().join("injector.exe");

    fs::write(
        &sample_path,
        minimal_pe_with_imports_sample(&["WriteProcessMemory", "CreateRemoteThread"]),
    )
    .expect("write pe sample");
    fs::create_dir(&restore_root).expect("create restore directory");

    unsafe {
        env::set_var("CLAW_QUARANTINE_DIR", &quarantine_root);
    }
    let report = api::scan_target_without_history(&sample_path, false, None, &test_config())
        .expect("scan report");
    let stored_entries =
        quarantine_service::quarantine_scan_target_report(&report).expect("quarantine entries");
    let restored_path = quarantine_service::restore_quarantine_entry(
        &stored_entries[0].artifact_id,
        Some(&restore_root),
    )
    .expect("restore result");
    let audit_entries = quarantine_service::list_quarantine_audit_entries_with_config(
        Some(&stored_entries[0].artifact_id),
        None,
        &test_config(),
    )
    .expect("audit entries");
    let listed_entries =
        quarantine_service::list_quarantine_entries().expect("listed quarantine entries");
    unsafe {
        env::remove_var("CLAW_QUARANTINE_DIR");
    }

    assert!(restored_path.is_file());
    assert_eq!(restored_path, restore_root.join("injector.exe"));
    assert_eq!(
        fs::read(&restored_path).expect("restored bytes"),
        fs::read(&sample_path).expect("source bytes")
    );
    assert_eq!(listed_entries.len(), 1);
    assert_eq!(listed_entries[0].status, QuarantineEntryStatus::Restored);
    assert!(listed_entries[0].restored_at.is_some());
    assert_eq!(audit_entries.len(), 1);
    assert_eq!(audit_entries[0].action, QuarantineAuditAction::Restored);
    assert!(
        audit_entries[0]
            .detail
            .as_deref()
            .unwrap_or_default()
            .contains("restored_path=")
    );
}

#[test]
fn exports_quarantined_artifact_with_manifest_snapshot() {
    let _guard = quarantine_env_lock().lock().expect("quarantine env lock");
    let temp_dir = tempdir().expect("temporary directory");
    let quarantine_root = temp_dir.path().join("quarantine");
    let export_root = temp_dir.path().join("exports");
    let sample_path = temp_dir.path().join("injector.exe");

    fs::write(
        &sample_path,
        minimal_pe_with_imports_sample(&["WriteProcessMemory", "CreateRemoteThread"]),
    )
    .expect("write pe sample");

    unsafe {
        env::set_var("CLAW_QUARANTINE_DIR", &quarantine_root);
    }
    let report = api::scan_target_without_history(&sample_path, false, None, &test_config())
        .expect("scan report");
    let stored_entries =
        quarantine_service::quarantine_scan_target_report(&report).expect("quarantine entries");
    let export_result = quarantine_service::export_quarantine_entry(
        &stored_entries[0].artifact_id,
        Some(&export_root),
    )
    .expect("export result");
    let audit_entries = quarantine_service::list_quarantine_audit_entries_with_config(
        Some(&stored_entries[0].artifact_id),
        None,
        &test_config(),
    )
    .expect("audit entries");
    let manifest_bytes = fs::read(&export_result.manifest_path).expect("manifest bytes");
    let exported_entry: crate::domain::QuarantineEntry =
        serde_json::from_slice(&manifest_bytes).expect("manifest entry");
    let listed_entries =
        quarantine_service::list_quarantine_entries().expect("listed quarantine entries");
    unsafe {
        env::remove_var("CLAW_QUARANTINE_DIR");
    }

    assert_eq!(
        export_result.export_directory,
        export_root.join(&stored_entries[0].artifact_id)
    );
    assert!(export_result.artifact_path.is_file());
    assert!(export_result.manifest_path.is_file());
    assert_eq!(
        fs::read(&export_result.artifact_path).expect("exported bytes"),
        fs::read(&sample_path).expect("source bytes")
    );
    assert_eq!(exported_entry, stored_entries[0]);
    assert_eq!(listed_entries[0].status, QuarantineEntryStatus::Active);
    assert!(listed_entries[0].quarantined_path.is_file());
    assert_eq!(audit_entries.len(), 1);
    assert_eq!(audit_entries[0].action, QuarantineAuditAction::Exported);
    assert!(
        audit_entries[0]
            .detail
            .as_deref()
            .unwrap_or_default()
            .contains("export_directory=")
    );
}

#[test]
fn refuses_to_overwrite_existing_export_artifacts() {
    let _guard = quarantine_env_lock().lock().expect("quarantine env lock");
    let temp_dir = tempdir().expect("temporary directory");
    let quarantine_root = temp_dir.path().join("quarantine");
    let export_root = temp_dir.path().join("exports");
    let sample_path = temp_dir.path().join("injector.exe");

    fs::write(
        &sample_path,
        minimal_pe_with_imports_sample(&["WriteProcessMemory", "CreateRemoteThread"]),
    )
    .expect("write pe sample");

    unsafe {
        env::set_var("CLAW_QUARANTINE_DIR", &quarantine_root);
    }
    let report = api::scan_target_without_history(&sample_path, false, None, &test_config())
        .expect("scan report");
    let stored_entries =
        quarantine_service::quarantine_scan_target_report(&report).expect("quarantine entries");
    let first_export = quarantine_service::export_quarantine_entry(
        &stored_entries[0].artifact_id,
        Some(&export_root),
    )
    .expect("first export result");
    let error = quarantine_service::export_quarantine_entry(
        &stored_entries[0].artifact_id,
        Some(&export_root),
    )
    .expect_err("second export should refuse overwriting existing files");
    unsafe {
        env::remove_var("CLAW_QUARANTINE_DIR");
    }

    match error {
        ClawError::Io { path, source } => {
            assert_eq!(source.kind(), std::io::ErrorKind::AlreadyExists);
            assert_eq!(path, first_export.artifact_path);
        }
        other => panic!("expected already exists io error, got {other}"),
    }
}

#[test]
fn deletes_quarantined_artifact_and_marks_entry_deleted() {
    let _guard = quarantine_env_lock().lock().expect("quarantine env lock");
    let temp_dir = tempdir().expect("temporary directory");
    let quarantine_root = temp_dir.path().join("quarantine");
    let sample_path = temp_dir.path().join("injector.exe");

    fs::write(
        &sample_path,
        minimal_pe_with_imports_sample(&["WriteProcessMemory", "CreateRemoteThread"]),
    )
    .expect("write pe sample");

    unsafe {
        env::set_var("CLAW_QUARANTINE_DIR", &quarantine_root);
    }
    let report = api::scan_target_without_history(&sample_path, false, None, &test_config())
        .expect("scan report");
    let stored_entries =
        quarantine_service::quarantine_scan_target_report(&report).expect("quarantine entries");
    let deleted_entry = quarantine_service::delete_quarantine_entry(&stored_entries[0].artifact_id)
        .expect("delete quarantine entry");
    let audit_entries = quarantine_service::list_quarantine_audit_entries_with_config(
        Some(&stored_entries[0].artifact_id),
        None,
        &test_config(),
    )
    .expect("audit entries");
    let listed_entries =
        quarantine_service::list_quarantine_entries().expect("listed quarantine entries");
    let restore_error =
        quarantine_service::restore_quarantine_entry(&stored_entries[0].artifact_id, None)
            .expect_err("deleted entries should not restore");
    unsafe {
        env::remove_var("CLAW_QUARANTINE_DIR");
    }

    assert_eq!(deleted_entry.status, QuarantineEntryStatus::Deleted);
    assert!(deleted_entry.deleted_at.is_some());
    assert!(!deleted_entry.quarantined_path.exists());
    assert_eq!(listed_entries.len(), 1);
    assert_eq!(listed_entries[0].status, QuarantineEntryStatus::Deleted);
    assert_eq!(listed_entries[0].artifact_id, stored_entries[0].artifact_id);
    assert_eq!(audit_entries.len(), 1);
    assert_eq!(audit_entries[0].action, QuarantineAuditAction::Deleted);
    match restore_error {
        ClawError::QuarantineEntryDeleted(artifact_id) => {
            assert_eq!(artifact_id, stored_entries[0].artifact_id);
        }
        other => panic!("expected deleted entry error, got {other}"),
    }
}

#[test]
fn refuses_to_export_deleted_quarantine_entries() {
    let _guard = quarantine_env_lock().lock().expect("quarantine env lock");
    let temp_dir = tempdir().expect("temporary directory");
    let quarantine_root = temp_dir.path().join("quarantine");
    let export_root = temp_dir.path().join("exports");
    let sample_path = temp_dir.path().join("injector.exe");

    fs::write(
        &sample_path,
        minimal_pe_with_imports_sample(&["WriteProcessMemory", "CreateRemoteThread"]),
    )
    .expect("write pe sample");

    unsafe {
        env::set_var("CLAW_QUARANTINE_DIR", &quarantine_root);
    }
    let report = api::scan_target_without_history(&sample_path, false, None, &test_config())
        .expect("scan report");
    let stored_entries =
        quarantine_service::quarantine_scan_target_report(&report).expect("quarantine entries");
    quarantine_service::delete_quarantine_entry(&stored_entries[0].artifact_id)
        .expect("delete quarantine entry");
    let error = quarantine_service::export_quarantine_entry(
        &stored_entries[0].artifact_id,
        Some(&export_root),
    )
    .expect_err("deleted entries should not export");
    unsafe {
        env::remove_var("CLAW_QUARANTINE_DIR");
    }

    match error {
        ClawError::QuarantineEntryDeleted(artifact_id) => {
            assert_eq!(artifact_id, stored_entries[0].artifact_id);
        }
        other => panic!("expected deleted entry error, got {other}"),
    }
}

#[test]
fn skips_quarantine_for_virtual_archive_entries() {
    let _guard = quarantine_env_lock().lock().expect("quarantine env lock");
    let temp_dir = tempdir().expect("temporary directory");
    let quarantine_root = temp_dir.path().join("quarantine");
    let archive_path = temp_dir.path().join("payloads.zip");
    let script_bytes =
        fs::read(fixture_path("suspicious/encoded_command.ps1")).expect("powershell fixture bytes");
    let mut config = test_config();
    config.yara.enabled = false;

    fs::write(
        &archive_path,
        build_test_zip_archive(&[TestZipEntry::stored("payload.ps1", &script_bytes)]),
    )
    .expect("write zip archive");

    unsafe {
        env::set_var("CLAW_QUARANTINE_DIR", &quarantine_root);
    }
    let report = api::scan_target_without_history(&archive_path, false, None, &config)
        .expect("archive scan report");
    let stored_entries =
        quarantine_service::quarantine_scan_target_report(&report).expect("quarantine entries");
    let listed_entries =
        quarantine_service::list_quarantine_entries().expect("listed quarantine entries");
    unsafe {
        env::remove_var("CLAW_QUARANTINE_DIR");
    }

    assert!(stored_entries.is_empty());
    assert!(listed_entries.is_empty());
}

#[test]
fn fails_integrity_checks_for_tampered_quarantine_artifacts() {
    let _guard = quarantine_env_lock().lock().expect("quarantine env lock");
    let temp_dir = tempdir().expect("temporary directory");
    let quarantine_root = temp_dir.path().join("quarantine");
    let sample_path = temp_dir.path().join("injector.exe");

    fs::write(
        &sample_path,
        minimal_pe_with_imports_sample(&["WriteProcessMemory", "CreateRemoteThread"]),
    )
    .expect("write pe sample");

    unsafe {
        env::set_var("CLAW_QUARANTINE_DIR", &quarantine_root);
    }
    let report = api::scan_target_without_history(&sample_path, false, None, &test_config())
        .expect("scan report");
    let stored_entries =
        quarantine_service::quarantine_scan_target_report(&report).expect("quarantine entries");
    fs::write(&stored_entries[0].quarantined_path, b"tampered").expect("tamper quarantine file");
    let error = quarantine_service::list_quarantine_entries().expect_err("integrity failure");
    unsafe {
        env::remove_var("CLAW_QUARANTINE_DIR");
    }

    match error {
        ClawError::QuarantineIntegrity { artifact_id, .. } => {
            assert_eq!(artifact_id, stored_entries[0].artifact_id);
        }
        other => panic!("expected integrity error, got {other}"),
    }
}

#[test]
fn rescans_quarantined_artifacts_against_current_engine_without_history_side_effects() {
    let _guard = quarantine_env_lock().lock().expect("quarantine env lock");
    let temp_dir = tempdir().expect("temporary directory");
    let quarantine_root = temp_dir.path().join("quarantine");
    let history_root = temp_dir.path().join("history");
    let sample_path = temp_dir.path().join("injector.exe");
    let mut initial_config = test_config();
    initial_config.quarantine.path = quarantine_root.clone();
    initial_config.history.path = history_root.clone();

    fs::write(
        &sample_path,
        minimal_pe_with_imports_sample(&["WriteProcessMemory", "CreateRemoteThread"]),
    )
    .expect("write pe sample");

    let initial_report =
        api::scan_target_without_history(&sample_path, false, None, &initial_config)
            .expect("initial scan report");
    let stored_entries = quarantine_service::quarantine_scan_target_report_with_config(
        &initial_report,
        &initial_config,
    )
    .expect("quarantine entries");

    let mut rescan_config = initial_config.clone();
    rescan_config.detectors.pe.suspicious_imports.clear();
    let rescanned_report = quarantine_service::rescan_quarantine_entry_with_config(
        &stored_entries[0].artifact_id,
        &rescan_config,
    )
    .expect("rescanned quarantine entry");
    let audit_entries = quarantine_service::list_quarantine_audit_entries_with_config(
        Some(&stored_entries[0].artifact_id),
        None,
        &rescan_config,
    )
    .expect("audit entries");
    let listed_entries = quarantine_service::list_quarantine_entries_with_config(&rescan_config)
        .expect("list entries");

    let ScanTargetReport::SingleFile(report) = rescanned_report else {
        panic!("expected single-file rescan report");
    };
    let comparison = report
        .comparison
        .expect("rescan should attach quarantine comparison");

    assert_eq!(report.file.path, canonical_path(&sample_path));
    assert_eq!(report.file.name, "injector.exe");
    assert_eq!(report.verdict, Verdict::Clean);
    assert_eq!(report.total_score, 0);
    assert_eq!(comparison.previous_verdict, Verdict::Suspicious);
    assert_eq!(comparison.previous_score, 40);
    assert_eq!(comparison.score_delta, -40);
    assert!(comparison.verdict_changed);
    assert!(!comparison.new_path_observation);
    assert!(comparison.new_findings.is_empty());
    assert!(
        comparison
            .resolved_findings
            .iter()
            .any(|finding| finding == "pe_suspicious_import_writeprocessmemory")
    );
    assert!(
        comparison
            .resolved_findings
            .iter()
            .any(|finding| finding == "pe_suspicious_import_createremotethread")
    );
    assert_eq!(listed_entries.len(), 1);
    assert_eq!(listed_entries[0].artifact_id, stored_entries[0].artifact_id);
    let last_rescan = listed_entries[0]
        .last_rescan
        .clone()
        .expect("last rescan snapshot");
    let mut expected_finding_ids: Vec<String> = report
        .findings
        .iter()
        .map(|finding| finding.id.clone())
        .collect();
    expected_finding_ids.sort();
    expected_finding_ids.dedup();
    let mut expected_detector_ids: Vec<String> = report
        .findings
        .iter()
        .map(|finding| finding.detector.clone())
        .collect();
    expected_detector_ids.sort();
    expected_detector_ids.dedup();
    assert_eq!(last_rescan.verdict, Verdict::Clean);
    assert_eq!(last_rescan.total_score, 0);
    assert_eq!(last_rescan.finding_ids, expected_finding_ids);
    assert_eq!(last_rescan.detector_ids, expected_detector_ids);
    assert_eq!(audit_entries.len(), 1);
    assert_eq!(audit_entries[0].action, QuarantineAuditAction::Rescanned);
    assert!(
        audit_entries[0]
            .detail
            .as_deref()
            .unwrap_or_default()
            .contains("verdict=CLEAN")
    );
    assert!(!history_root.exists());
}

#[test]
fn refuses_to_rescan_deleted_quarantine_entries() {
    let _guard = quarantine_env_lock().lock().expect("quarantine env lock");
    let temp_dir = tempdir().expect("temporary directory");
    let quarantine_root = temp_dir.path().join("quarantine");
    let sample_path = temp_dir.path().join("injector.exe");
    let mut config = test_config();
    config.quarantine.path = quarantine_root;

    fs::write(
        &sample_path,
        minimal_pe_with_imports_sample(&["WriteProcessMemory", "CreateRemoteThread"]),
    )
    .expect("write pe sample");

    let report =
        api::scan_target_without_history(&sample_path, false, None, &config).expect("scan report");
    let stored_entries =
        quarantine_service::quarantine_scan_target_report_with_config(&report, &config)
            .expect("quarantine entries");
    quarantine_service::delete_quarantine_entry_with_config(
        &stored_entries[0].artifact_id,
        &config,
    )
    .expect("delete quarantine entry");

    let error = quarantine_service::rescan_quarantine_entry_with_config(
        &stored_entries[0].artifact_id,
        &config,
    )
    .expect_err("deleted quarantine entry should not rescan");

    match error {
        ClawError::QuarantineEntryDeleted(artifact_id) => {
            assert_eq!(artifact_id, stored_entries[0].artifact_id);
        }
        other => panic!("expected deleted entry error, got {other}"),
    }
}
