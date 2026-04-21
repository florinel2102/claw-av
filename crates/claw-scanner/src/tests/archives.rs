// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::support::{
    common::{canonical_path, expect_directory_report, fixture_path},
    zip_builder::{TestZipEntry, archive_nested_path, build_test_zip_archive},
};
use crate::{
    app::{
        config::AppConfig,
        scan_service::{scan_directory_with_iocs_and_config, scan_target_with_iocs_and_config},
    },
    domain::{FindingSemanticRole, ScanIssueKind, Verdict},
    infra::hashing::hash_file_sha256,
};
use std::fs;
use tempfile::tempdir;

#[test]
fn scans_zip_targets_and_reports_nested_paths() {
    let temp_dir = tempdir().expect("temporary directory");
    let archive_path = temp_dir.path().join("payloads.zip");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::copy(fixture_path("archives/stored_payload.zip"), &archive_path).expect("copy zip archive");

    let report = scan_target_with_iocs_and_config(&archive_path, false, None, &config)
        .expect("archive scan report");
    let batch = expect_directory_report(report);
    let nested_path = archive_nested_path(&canonical_path(&archive_path), "payload.ps1");

    assert_eq!(batch.root_path, canonical_path(&archive_path));
    assert_eq!(batch.summary.total_files, 1);
    assert_eq!(batch.summary.suspicious, 1);
    assert_eq!(batch.summary.skipped, 0);
    assert_eq!(batch.summary.errors, 0);
    assert_eq!(batch.files.len(), 1);
    assert_eq!(batch.files[0].file.path, nested_path);
    assert_eq!(batch.files[0].verdict, Verdict::Suspicious);
    assert!(
        batch.files[0]
            .findings
            .iter()
            .any(|finding| finding.id == "script_powershell_encoded_command")
    );
}

#[test]
fn expands_zip_entries_during_directory_scans() {
    let temp_dir = tempdir().expect("temporary directory");
    let archive_path = temp_dir.path().join("payloads.zip");
    let root_file = temp_dir.path().join("root.txt");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(&root_file, b"root").expect("write root file");
    fs::copy(fixture_path("archives/stored_payload.zip"), &archive_path).expect("copy zip archive");

    let batch = scan_directory_with_iocs_and_config(temp_dir.path(), false, None, &config)
        .expect("directory report");
    let nested_path = archive_nested_path(&canonical_path(&archive_path), "payload.ps1");

    assert_eq!(batch.root_path, canonical_path(temp_dir.path()));
    assert_eq!(batch.summary.total_files, 2);
    assert_eq!(batch.summary.clean, 1);
    assert_eq!(batch.summary.suspicious, 1);
    assert_eq!(batch.summary.skipped, 0);
    assert_eq!(batch.summary.errors, 0);
    assert_eq!(batch.files.len(), 2);
    assert!(
        batch
            .files
            .iter()
            .any(|report| report.file.path == canonical_path(&root_file))
    );
    assert!(
        batch
            .files
            .iter()
            .any(|report| report.file.path == nested_path)
    );
}

#[test]
fn skips_password_protected_zip_entries_with_clear_reason() {
    let temp_dir = tempdir().expect("temporary directory");
    let archive_path = temp_dir.path().join("protected.zip");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::copy(
        fixture_path("archives/protected_payload.zip"),
        &archive_path,
    )
    .expect("copy protected zip archive");

    let report = scan_target_with_iocs_and_config(&archive_path, false, None, &config)
        .expect("archive scan report");
    let batch = expect_directory_report(report);

    assert!(batch.files.is_empty());
    assert_eq!(batch.summary.total_files, 0);
    assert_eq!(batch.summary.skipped, 1);
    assert_eq!(batch.summary.errors, 0);
    assert_eq!(batch.summary.batch_findings, 1);
    assert_eq!(batch.summary.total_score, 0);
    assert_eq!(batch.summary.highest_score, 0);
    assert_eq!(batch.issues.len(), 1);
    assert_eq!(batch.issues[0].kind, ScanIssueKind::Skipped);
    assert_eq!(
        batch.issues[0].path,
        archive_nested_path(&canonical_path(&archive_path), "locked.ps1")
    );
    assert!(batch.issues[0].message.contains("password-protected"));
    assert!(
        batch
            .findings
            .iter()
            .any(|finding| finding.id == "archive_encrypted_entries")
    );
    assert!(
        batch
            .findings
            .iter()
            .any(|finding| finding.detector == "archive.encrypted_entries")
    );
    let finding = batch
        .findings
        .iter()
        .find(|finding| finding.id == "archive_encrypted_entries")
        .expect("archive encrypted entries finding");
    assert_eq!(finding.score, 0);
}

#[test]
fn skips_nested_archives_when_recursion_depth_limit_is_reached() {
    let temp_dir = tempdir().expect("temporary directory");
    let archive_path = temp_dir.path().join("outer.zip");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::copy(fixture_path("archives/nested_outer.zip"), &archive_path)
        .expect("copy nested zip archive");

    let report = scan_target_with_iocs_and_config(&archive_path, false, None, &config)
        .expect("archive scan report");
    let batch = expect_directory_report(report);
    let level1_path = archive_nested_path(&canonical_path(&archive_path), "level1.zip");

    assert!(batch.files.is_empty());
    assert_eq!(batch.summary.total_files, 0);
    assert_eq!(batch.summary.skipped, 1);
    assert_eq!(batch.summary.errors, 0);
    assert!(batch.summary.batch_findings >= 1);
    assert_eq!(batch.summary.total_score, 0);
    assert_eq!(batch.summary.highest_score, 0);
    assert_eq!(batch.issues.len(), 1);
    assert_eq!(batch.issues[0].kind, ScanIssueKind::Skipped);
    assert_eq!(
        batch.issues[0].path,
        archive_nested_path(&level1_path, "level2.zip")
    );
    assert!(batch.issues[0].message.contains("recursion depth limit"));
    assert!(
        batch
            .findings
            .iter()
            .any(|finding| finding.id == "archive_nested_archives")
    );
    let finding = batch
        .findings
        .iter()
        .find(|finding| finding.id == "archive_nested_archives")
        .expect("archive nested archives finding");
    assert_eq!(finding.score, 0);
}

#[test]
fn skips_zip_entries_that_exceed_total_unpacked_size_limit() {
    let temp_dir = tempdir().expect("temporary directory");
    let archive_path = temp_dir.path().join("oversized.zip");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(
        &archive_path,
        build_test_zip_archive(&[
            TestZipEntry::stored("huge.bin", b"x").with_uncompressed_size(64 * 1024 * 1024 + 1)
        ]),
    )
    .expect("write oversized zip archive");

    let report = scan_target_with_iocs_and_config(&archive_path, false, None, &config)
        .expect("archive scan report");
    let batch = expect_directory_report(report);

    assert!(batch.files.is_empty());
    assert_eq!(batch.summary.total_files, 0);
    assert_eq!(batch.summary.skipped, 1);
    assert_eq!(batch.summary.errors, 0);
    assert_eq!(batch.summary.batch_findings, 1);
    assert_eq!(batch.summary.total_score, 0);
    assert_eq!(batch.summary.highest_score, 0);
    assert_eq!(batch.issues.len(), 1);
    assert_eq!(batch.issues[0].kind, ScanIssueKind::Skipped);
    assert_eq!(
        batch.issues[0].path,
        archive_nested_path(&canonical_path(&archive_path), "huge.bin")
    );
    assert!(
        batch.issues[0]
            .message
            .contains("unpacked size limit exceeded")
    );
    assert!(
        batch
            .findings
            .iter()
            .any(|finding| finding.id == "archive_oversized_content")
    );
    let finding = batch
        .findings
        .iter()
        .find(|finding| finding.id == "archive_oversized_content")
        .expect("archive oversized content finding");
    assert_eq!(finding.score, 0);
}

#[test]
fn skips_zip_entries_with_path_traversal_segments() {
    let temp_dir = tempdir().expect("temporary directory");
    let archive_path = temp_dir.path().join("traversal.zip");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(
        &archive_path,
        build_test_zip_archive(&[TestZipEntry::stored("../payload.ps1", b"payload")]),
    )
    .expect("write traversal zip archive");

    let report = scan_target_with_iocs_and_config(&archive_path, false, None, &config)
        .expect("archive scan report");
    let batch = expect_directory_report(report);

    assert!(batch.files.is_empty());
    assert_eq!(batch.summary.total_files, 0);
    assert_eq!(batch.summary.skipped, 1);
    assert_eq!(batch.summary.errors, 0);
    assert_eq!(batch.summary.batch_findings, 1);
    assert_eq!(batch.summary.total_score, 20);
    assert_eq!(batch.summary.highest_score, 20);
    assert_eq!(batch.issues.len(), 1);
    assert_eq!(batch.issues[0].kind, ScanIssueKind::Skipped);
    assert_eq!(
        batch.issues[0].path,
        archive_nested_path(&canonical_path(&archive_path), "../payload.ps1")
    );
    assert!(batch.issues[0].message.contains("path traversal"));
    assert!(
        batch
            .findings
            .iter()
            .any(|finding| finding.id == "archive_suspicious_entry_paths")
    );
    let finding = batch
        .findings
        .iter()
        .find(|finding| finding.id == "archive_suspicious_entry_paths")
        .expect("archive suspicious entry paths finding");
    assert_eq!(
        finding.semantic_role,
        Some(FindingSemanticRole::SecuritySignal)
    );
    assert_eq!(finding.score, 20);
}

#[test]
fn skips_archives_that_exceed_the_entry_count_limit() {
    let temp_dir = tempdir().expect("temporary directory");
    let archive_path = temp_dir.path().join("too-many-entries.zip");
    let mut config = AppConfig::default();
    config.yara.enabled = false;
    let entry_names: Vec<String> = (0..513).map(|index| format!("entry-{index}.txt")).collect();
    let entries: Vec<TestZipEntry<'_>> = entry_names
        .iter()
        .map(|name| TestZipEntry::stored(name.as_str(), b"x"))
        .collect();

    fs::write(&archive_path, build_test_zip_archive(&entries)).expect("write large zip archive");

    let report = scan_target_with_iocs_and_config(&archive_path, false, None, &config)
        .expect("archive scan report");
    let batch = expect_directory_report(report);

    assert!(batch.files.is_empty());
    assert_eq!(batch.summary.total_files, 0);
    assert_eq!(batch.summary.skipped, 1);
    assert_eq!(batch.summary.errors, 0);
    assert_eq!(batch.summary.batch_findings, 1);
    assert_eq!(batch.summary.total_score, 0);
    assert_eq!(batch.summary.highest_score, 0);
    assert_eq!(batch.issues.len(), 1);
    assert_eq!(batch.issues[0].kind, ScanIssueKind::Skipped);
    assert_eq!(batch.issues[0].path, canonical_path(&archive_path));
    assert!(batch.issues[0].message.contains("exceeds the scan limit"));
    assert!(
        batch
            .findings
            .iter()
            .any(|finding| finding.id == "archive_high_entry_count")
    );
    assert!(
        batch
            .findings
            .iter()
            .any(|finding| finding.detector == "archive.high_entry_count")
    );
    let finding = batch
        .findings
        .iter()
        .find(|finding| finding.id == "archive_high_entry_count")
        .expect("archive high entry count finding");
    assert_eq!(
        finding.semantic_role,
        Some(FindingSemanticRole::AnalysisObstacle)
    );
    assert_eq!(finding.score, 0);
}

#[test]
fn skips_archive_expansion_for_allowlisted_archive_hashes() {
    let temp_dir = tempdir().expect("temporary directory");
    let archive_path = temp_dir.path().join("payloads.zip");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::copy(fixture_path("archives/stored_payload.zip"), &archive_path).expect("copy zip archive");
    config.policy.allowlist_hashes = vec![hash_file_sha256(&archive_path).expect("archive hash")];

    let report = scan_target_with_iocs_and_config(&archive_path, false, None, &config)
        .expect("archive scan report");
    let batch = expect_directory_report(report);

    assert_eq!(batch.summary.total_files, 1);
    assert_eq!(batch.summary.clean, 1);
    assert_eq!(batch.summary.suspicious, 0);
    assert_eq!(batch.summary.skipped, 0);
    assert_eq!(batch.summary.batch_findings, 0);
    assert_eq!(batch.files.len(), 1);
    assert_eq!(batch.files[0].file.path, canonical_path(&archive_path));
    assert!(batch.files[0].findings.is_empty());
    assert_eq!(batch.files[0].verdict, Verdict::Clean);
}

#[test]
fn skips_archive_expansion_for_allowlisted_archive_paths() {
    let temp_dir = tempdir().expect("temporary directory");
    let archive_path = temp_dir.path().join("payloads.zip");
    let mut config = AppConfig::default();
    config.yara.enabled = false;
    config.policy.allowlist_paths = vec![archive_path.clone()];

    fs::copy(fixture_path("archives/stored_payload.zip"), &archive_path).expect("copy zip archive");

    let report = scan_target_with_iocs_and_config(&archive_path, false, None, &config)
        .expect("archive scan report");
    let batch = expect_directory_report(report);

    assert_eq!(batch.summary.total_files, 1);
    assert_eq!(batch.summary.clean, 1);
    assert_eq!(batch.summary.suspicious, 0);
    assert_eq!(batch.summary.skipped, 0);
    assert_eq!(batch.summary.batch_findings, 0);
    assert_eq!(batch.files.len(), 1);
    assert_eq!(batch.files[0].file.path, canonical_path(&archive_path));
    assert!(batch.files[0].findings.is_empty());
    assert_eq!(batch.files[0].verdict, Verdict::Clean);
}

#[test]
fn skips_virtual_archive_entries_for_allowlisted_paths() {
    let temp_dir = tempdir().expect("temporary directory");
    let archive_path = temp_dir.path().join("payloads.zip");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::copy(fixture_path("archives/stored_payload.zip"), &archive_path).expect("copy zip archive");
    config.policy.allowlist_paths = vec![archive_nested_path(
        &canonical_path(&archive_path),
        "payload.ps1",
    )];

    let report = scan_target_with_iocs_and_config(&archive_path, false, None, &config)
        .expect("archive scan report");
    let batch = expect_directory_report(report);

    assert_eq!(batch.summary.total_files, 1);
    assert_eq!(batch.summary.clean, 1);
    assert_eq!(batch.summary.suspicious, 0);
    assert_eq!(batch.summary.skipped, 0);
    assert_eq!(batch.summary.batch_findings, 0);
    assert_eq!(batch.files.len(), 1);
    assert_eq!(
        batch.files[0].file.path,
        archive_nested_path(&canonical_path(&archive_path), "payload.ps1")
    );
    assert!(batch.files[0].findings.is_empty());
    assert_eq!(batch.files[0].verdict, Verdict::Clean);
}

#[test]
fn scans_deflated_zip_entries() {
    let temp_dir = tempdir().expect("temporary directory");
    let archive_path = temp_dir.path().join("payloads-deflated.zip");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::copy(fixture_path("archives/deflated_payload.zip"), &archive_path)
        .expect("copy deflated zip archive");

    let report = scan_target_with_iocs_and_config(&archive_path, false, None, &config)
        .expect("archive scan report");
    let batch = expect_directory_report(report);

    assert_eq!(batch.summary.total_files, 1);
    assert_eq!(batch.summary.suspicious, 1);
    assert_eq!(batch.summary.skipped, 0);
    assert_eq!(batch.summary.errors, 0);
    assert_eq!(batch.files.len(), 1);
    assert_eq!(
        batch.files[0].file.path,
        archive_nested_path(&canonical_path(&archive_path), "payload.ps1")
    );
    assert_eq!(batch.files[0].verdict, Verdict::Suspicious);
    assert!(
        batch.files[0]
            .findings
            .iter()
            .any(|finding| finding.id == "script_powershell_encoded_command")
    );
}
