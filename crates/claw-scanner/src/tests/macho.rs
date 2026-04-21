// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::support::macho_samples::{
    fat_macho_sample, macho_object_sample_with_inconsistent_layout,
    macho_object_sample_with_rwx_segment, macho_sample_with_non_executable_entry_segment,
    macho_sample_with_packer_like_layout, macho_sample_with_rwx_segment,
    macho_sample_with_suspicious_dylib, minimal_macho_arm64_sample, minimal_macho_x86_64_sample,
    truncated_macho_x86_64_sample,
};
use crate::{
    app::{
        config::AppConfig,
        scan_service::{scan_file, scan_file_with_iocs_and_config},
    },
    domain::{Severity, Verdict},
};
use std::fs;
use tempfile::tempdir;

#[test]
fn detects_thin_macho_x86_64_files_and_parses_basic_headers() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("sample_x86_64");

    fs::write(&sample_path, minimal_macho_x86_64_sample()).expect("write macho sample");

    let report = scan_file(&sample_path).expect("scan report");
    let macho_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "macho_headers_parsed")
        .expect("Mach-O finding");

    assert_eq!(macho_finding.detector, "macho.headers");
    assert_eq!(macho_finding.severity, Severity::Info);
    assert_eq!(macho_finding.score, 0);
    assert!(macho_finding.reason.contains("thin Mach-O"));
    assert!(macho_finding.reason.contains("x86_64"));
    assert!(macho_finding.reason.contains("64-bit"));
    assert!(macho_finding.reason.contains("execute"));
    assert!(macho_finding.reason.contains("__TEXT R-X"));
    assert_eq!(report.total_score, 0);
    assert_eq!(report.verdict, Verdict::Clean);
}

#[test]
fn macho_metadata_matches_formats_parser_output() {
    let bytes = minimal_macho_x86_64_sample();
    let expected =
        claw_formats::macho::parse_macho_metadata_bytes(&bytes).expect("formats metadata");
    let actual = crate::infra::macho::parse_macho_metadata_bytes(&bytes).expect("scanner metadata");

    assert_eq!(actual, expected);
}

#[test]
fn detects_thin_macho_arm64_files_and_parses_basic_headers() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("sample_arm64");

    fs::write(&sample_path, minimal_macho_arm64_sample()).expect("write macho sample");

    let report = scan_file(&sample_path).expect("scan report");
    let macho_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "macho_headers_parsed")
        .expect("Mach-O finding");

    assert_eq!(macho_finding.detector, "macho.headers");
    assert_eq!(macho_finding.severity, Severity::Info);
    assert!(macho_finding.reason.contains("arm64"));
    assert!(macho_finding.reason.contains("64-bit"));
    assert_eq!(report.total_score, 0);
    assert_eq!(report.verdict, Verdict::Clean);
}

#[test]
fn detects_universal_macho_files_and_parses_slice_metadata() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("sample_universal");

    fs::write(&sample_path, fat_macho_sample()).expect("write fat macho sample");

    let report = scan_file(&sample_path).expect("scan report");
    let macho_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "macho_headers_parsed")
        .expect("Mach-O finding");

    assert_eq!(macho_finding.detector, "macho.headers");
    assert_eq!(macho_finding.severity, Severity::Info);
    assert!(macho_finding.reason.contains("universal Mach-O"));
    assert!(macho_finding.reason.contains("2 slice(s)"));
    assert!(macho_finding.reason.contains("x86_64"));
    assert!(macho_finding.reason.contains("arm64"));
    assert_eq!(report.total_score, 0);
    assert_eq!(report.verdict, Verdict::Clean);
}

#[test]
fn reports_tolerant_macho_parse_source_for_truncated_files() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("truncated_macho");

    fs::write(&sample_path, truncated_macho_x86_64_sample()).expect("write truncated macho");

    let report = scan_file(&sample_path).expect("scan report");
    let source_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "macho_tolerant_parse_source")
        .expect("parse source finding");
    let headers_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "macho_headers_parsed")
        .expect("headers finding");

    assert_eq!(source_finding.detector, "macho.parse_source");
    assert_eq!(source_finding.severity, Severity::Low);
    assert_eq!(source_finding.score, 0);
    assert!(
        source_finding
            .evidence
            .iter()
            .flat_map(|evidence| evidence.details.iter())
            .any(|detail| detail.key == "macho_source" && detail.value == "tolerant")
    );
    assert!(headers_finding.reason.contains("x86_64"));
    assert_eq!(report.total_score, 0);
    assert_eq!(report.verdict, Verdict::Clean);
}

#[test]
fn detects_rwx_macho_segments() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("rwx_macho");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(&sample_path, macho_sample_with_rwx_segment()).expect("write macho sample");

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");
    let rwx_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "macho_rwx_segments")
        .expect("rwx finding");

    assert_eq!(rwx_finding.detector, "macho.rwx_segments");
    assert_eq!(rwx_finding.severity, Severity::High);
    assert_eq!(rwx_finding.score, 35);
    assert!(rwx_finding.reason.contains("x86_64::__PAYLOAD"));
    assert!(rwx_finding.reason.contains("RWX"));
    assert_eq!(report.total_score, 35);
    assert_eq!(report.verdict, Verdict::LowRisk);
}

#[test]
fn does_not_flag_macho_object_files_as_executable_layouts() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("object_macho");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(&sample_path, macho_object_sample_with_rwx_segment()).expect("write macho sample");

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");
    let headers_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "macho_headers_parsed")
        .expect("headers finding");

    assert_eq!(headers_finding.detector, "macho.headers");
    assert!(
        report
            .findings
            .iter()
            .all(|finding| finding.id != "macho_object_layout_inconsistency")
    );
    assert!(
        report
            .findings
            .iter()
            .all(|finding| finding.id != "macho_rwx_segments")
    );
    assert!(
        report
            .findings
            .iter()
            .all(|finding| finding.id != "macho_suspicious_entry_point_location")
    );
    assert_eq!(report.total_score, 0);
    assert_eq!(report.verdict, Verdict::Clean);
}

#[test]
fn flags_inconsistent_macho_object_layouts() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("inconsistent_object_macho");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(&sample_path, macho_object_sample_with_inconsistent_layout())
        .expect("write macho sample");

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");
    let layout_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "macho_object_layout_inconsistency")
        .expect("object layout finding");

    assert_eq!(layout_finding.detector, "macho.object_layout_inconsistency");
    assert_eq!(layout_finding.severity, Severity::Medium);
    assert_eq!(layout_finding.score, 25);
    assert!(layout_finding.reason.contains("LC_MAIN"));
    assert!(layout_finding.reason.contains("__PAGEZERO"));
    assert!(layout_finding.reason.contains("named segment"));
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.id == "macho_rwx_segments")
    );
    assert_eq!(report.total_score, 60);
    assert_eq!(report.verdict, Verdict::Suspicious);
}

#[test]
fn detects_suspicious_macho_entry_point_locations() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("entry_macho");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(
        &sample_path,
        macho_sample_with_non_executable_entry_segment(),
    )
    .expect("write macho sample");

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");
    let entry_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "macho_suspicious_entry_point_location")
        .expect("entry finding");

    assert_eq!(entry_finding.detector, "macho.entry_point_location");
    assert_eq!(entry_finding.severity, Severity::Medium);
    assert_eq!(entry_finding.score, 25);
    assert!(entry_finding.reason.contains("x86_64"));
    assert!(entry_finding.reason.contains("__TEXT"));
    assert!(entry_finding.reason.contains("non-executable segment"));
    assert!(entry_finding.reason.contains("writable segment"));
    assert_eq!(report.total_score, 25);
    assert_eq!(report.verdict, Verdict::LowRisk);
}

#[test]
fn detects_unusual_macho_dylibs() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("dylib_macho");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(&sample_path, macho_sample_with_suspicious_dylib()).expect("write macho sample");

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");
    let dylib_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "macho_unusual_dylibs")
        .expect("dylib finding");

    assert_eq!(dylib_finding.detector, "macho.unusual_dylibs");
    assert_eq!(dylib_finding.severity, Severity::Low);
    assert_eq!(dylib_finding.score, 20);
    assert!(dylib_finding.reason.contains("/tmp/libinjector.dylib"));
    assert!(dylib_finding.reason.contains("libsubstrate.dylib"));
    assert_eq!(report.total_score, 20);
    assert_eq!(report.verdict, Verdict::LowRisk);
}

#[test]
fn detects_packer_like_macho_layouts() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("packer_like_macho");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(&sample_path, macho_sample_with_packer_like_layout()).expect("write macho sample");

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");
    let layout_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "macho_packer_like_layout")
        .expect("layout finding");

    assert_eq!(layout_finding.detector, "macho.packer_like_layout");
    assert_eq!(layout_finding.severity, Severity::Medium);
    assert_eq!(layout_finding.score, 25);
    assert!(layout_finding.reason.contains("x86_64"));
    assert!(layout_finding.reason.contains("__PAYLOAD"));
    assert_eq!(report.total_score, 25);
    assert_eq!(report.verdict, Verdict::LowRisk);
}
