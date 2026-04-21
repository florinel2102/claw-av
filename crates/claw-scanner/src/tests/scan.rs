// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::support::common::{canonical_path, expect_directory_report, fixture_path};
use crate::{
    ClawError,
    app::scan_service::{scan_directory, scan_file, scan_target},
    domain::{FileContext, Finding, ScanReport, Severity, Verdict},
    infra::hashing::hash_file_sha256,
};
use std::{fs, path::PathBuf};
use tempfile::tempdir;

#[test]
fn hashes_known_contents() {
    let sample_path = fixture_path("safe/abc.bin");

    let digest = hash_file_sha256(&sample_path).expect("sha-256 digest");

    assert_eq!(
        digest,
        "edeaaff3f1774ad2888673770c6d64097e391bc362d7d6fb34982ddf0efd18cb"
    );
}

#[test]
fn scans_file_and_builds_report() {
    let sample_path = fixture_path("safe/hello.txt");

    let report = scan_file(&sample_path).expect("scan report");

    assert_eq!(report.file.name, "hello.txt");
    assert_eq!(report.file.extension.as_deref(), Some("txt"));
    assert_eq!(report.file.size, 11);
    assert_eq!(report.findings.len(), 0);
    assert_eq!(report.total_score, 0);
    assert_eq!(report.verdict.to_string(), "CLEAN");
    assert_eq!(report.file.path, canonical_path(&sample_path));
}

#[test]
fn rejects_missing_files() {
    let temp_dir = tempdir().expect("temporary directory");
    let missing_path = temp_dir.path().join("missing.bin");

    let error = scan_file(&missing_path).expect_err("missing file should fail");

    assert!(matches!(error, ClawError::PathNotFound(path) if path == missing_path));
}

#[test]
fn maps_low_severity_to_low_risk_verdict() {
    let report = ScanReport::from_parts(
        FileContext {
            name: String::from("sample.bin"),
            path: PathBuf::from("/tmp/sample.bin"),
            extension: Some(String::from("bin")),
            size: 128,
        },
        String::from("deadbeef"),
        vec![Finding::new(
            "low_signal",
            "Low signal",
            Severity::Low,
            "tests.low_signal",
            "This detector contributes a low-risk signal.",
            20,
        )],
    );

    assert_eq!(report.total_score, 20);
    assert_eq!(report.verdict, Verdict::LowRisk);
    assert_eq!(report.verdict.to_string(), "LOW RISK");
}

#[test]
fn scans_directory_non_recursively() {
    let temp_dir = tempdir().expect("temporary directory");
    let nested_dir = temp_dir.path().join("nested");
    let root_file = temp_dir.path().join("root.txt");
    let nested_file = nested_dir.join("nested.txt");

    fs::create_dir(&nested_dir).expect("create nested directory");
    fs::write(&root_file, b"root").expect("write root file");
    fs::write(&nested_file, b"nested").expect("write nested file");

    let batch = scan_directory(temp_dir.path(), false).expect("directory report");

    assert_eq!(batch.summary.total_files, 1);
    assert_eq!(batch.summary.skipped, 0);
    assert_eq!(batch.summary.clean, 1);
    assert_eq!(batch.summary.low_risk, 0);
    assert_eq!(batch.summary.suspicious, 0);
    assert_eq!(batch.summary.malicious, 0);
    assert_eq!(batch.summary.errors, 0);
    assert_eq!(batch.files.len(), 1);
    assert_eq!(batch.files[0].file.path, canonical_path(&root_file));
}

#[test]
fn scans_directory_recursively() {
    let temp_dir = tempdir().expect("temporary directory");
    let nested_dir = temp_dir.path().join("nested");
    let root_file = temp_dir.path().join("root.txt");
    let nested_file = nested_dir.join("nested.txt");

    fs::create_dir(&nested_dir).expect("create nested directory");
    fs::write(&root_file, b"root").expect("write root file");
    fs::write(&nested_file, b"nested").expect("write nested file");

    let report = scan_target(temp_dir.path(), true).expect("directory report");
    let batch = expect_directory_report(report);
    let root_path = canonical_path(&root_file);
    let nested_path = canonical_path(&nested_file);

    assert_eq!(batch.summary.total_files, 2);
    assert_eq!(batch.summary.skipped, 0);
    assert_eq!(batch.summary.clean, 2);
    assert_eq!(batch.summary.errors, 0);
    assert_eq!(batch.files.len(), 2);
    assert!(
        batch
            .files
            .iter()
            .any(|report| report.file.path == root_path)
    );
    assert!(
        batch
            .files
            .iter()
            .any(|report| report.file.path == nested_path)
    );
}

#[test]
fn keeps_single_file_report_semantics_stable_between_scan_entrypoints() {
    let sample_path = fixture_path("safe/hello.txt");

    let direct_report = scan_file(&sample_path).expect("scan_file report");
    let target_report = scan_target(&sample_path, false).expect("scan_target report");

    match target_report {
        crate::domain::ScanTargetReport::SingleFile(report) => {
            assert_eq!(report, direct_report);
        }
        crate::domain::ScanTargetReport::Directory(_) => {
            panic!("file target should not produce a directory report")
        }
    }
}

#[test]
fn keeps_directory_report_semantics_stable_between_scan_entrypoints() {
    let temp_dir = tempdir().expect("temporary directory");
    let nested_dir = temp_dir.path().join("nested");
    let root_file = temp_dir.path().join("root.txt");
    let nested_file = nested_dir.join("nested.txt");

    fs::create_dir(&nested_dir).expect("create nested directory");
    fs::write(&root_file, b"root").expect("write root file");
    fs::write(&nested_file, b"nested").expect("write nested file");

    let direct_report = scan_directory(temp_dir.path(), true).expect("scan_directory report");
    let target_report = scan_target(temp_dir.path(), true).expect("scan_target report");

    match target_report {
        crate::domain::ScanTargetReport::Directory(report) => {
            assert_eq!(report, direct_report);
        }
        crate::domain::ScanTargetReport::SingleFile(_) => {
            panic!("directory target should not produce a single-file report")
        }
    }
}

#[cfg(feature = "sandbox")]
#[test]
fn keeps_report_semantics_stable_when_sandbox_feature_is_enabled() {
    let sample_path = fixture_path("safe/hello.txt");

    let first_report = scan_file(&sample_path).expect("baseline report");
    let second_report = scan_file(&sample_path).expect("sandbox-enabled report");

    assert_eq!(second_report.verdict, first_report.verdict);
    assert_eq!(second_report.total_score, first_report.total_score);
    assert_eq!(second_report.findings, first_report.findings);
}
