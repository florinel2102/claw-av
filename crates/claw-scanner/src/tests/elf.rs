// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::support::elf_samples::{
    elf_sample_with_non_executable_entry_segment, elf_sample_with_packer_like_layout,
    elf_sample_with_rwx_load_segment, elf_sample_with_suspicious_needed_library,
    elf_sample_with_unusual_interpreter, elf_sample_without_section_headers, minimal_elf32_sample,
    minimal_elf64_sample, truncated_elf64_sample,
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
fn detects_elf64_files_and_parses_basic_headers() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("sample64.elf");

    fs::write(&sample_path, minimal_elf64_sample()).expect("write elf sample");

    let report = scan_file(&sample_path).expect("scan report");
    let elf_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "elf_headers_parsed")
        .expect("ELF finding");

    assert_eq!(elf_finding.detector, "elf.headers");
    assert_eq!(elf_finding.severity, Severity::Info);
    assert_eq!(elf_finding.score, 0);
    assert!(elf_finding.reason.contains("ELF64"));
    assert!(elf_finding.reason.contains("little-endian"));
    assert!(elf_finding.reason.contains("x86_64"));
    assert!(elf_finding.reason.contains("LOAD R-X"));
    assert_eq!(report.total_score, 0);
    assert_eq!(report.verdict, Verdict::Clean);
}

#[test]
fn elf_metadata_matches_formats_parser_output() {
    let bytes = minimal_elf64_sample();
    let expected = claw_formats::elf::parse_elf_metadata_bytes(&bytes).expect("formats metadata");
    let actual = crate::infra::elf::parse_elf_metadata_bytes(&bytes).expect("scanner metadata");

    assert_eq!(actual, expected);
}

#[test]
fn detects_elf32_files_and_parses_basic_headers() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("sample32.elf");

    fs::write(&sample_path, minimal_elf32_sample()).expect("write elf sample");

    let report = scan_file(&sample_path).expect("scan report");
    let elf_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "elf_headers_parsed")
        .expect("ELF finding");

    assert_eq!(elf_finding.detector, "elf.headers");
    assert_eq!(elf_finding.severity, Severity::Info);
    assert!(elf_finding.reason.contains("ELF32"));
    assert!(elf_finding.reason.contains("x86"));
    assert_eq!(report.total_score, 0);
    assert_eq!(report.verdict, Verdict::Clean);
}

#[test]
fn reports_tolerant_elf_parse_source_for_truncated_files() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("truncated.elf");

    fs::write(&sample_path, truncated_elf64_sample()).expect("write truncated elf sample");

    let report = scan_file(&sample_path).expect("scan report");
    let source_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "elf_tolerant_parse_source")
        .expect("parse source finding");
    let headers_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "elf_headers_parsed")
        .expect("headers finding");

    assert_eq!(source_finding.detector, "elf.parse_source");
    assert_eq!(source_finding.severity, Severity::Low);
    assert_eq!(source_finding.score, 0);
    assert!(
        source_finding
            .evidence
            .iter()
            .flat_map(|evidence| evidence.details.iter())
            .any(|detail| detail.key == "elf_source" && detail.value == "tolerant")
    );
    assert!(headers_finding.reason.contains("ELF64"));
    assert!(headers_finding.reason.contains("x86_64"));
    assert_eq!(report.total_score, 0);
    assert_eq!(report.verdict, Verdict::Clean);
}

#[test]
fn detects_rwx_elf_segments() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("rwx.elf");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(&sample_path, elf_sample_with_rwx_load_segment()).expect("write elf sample");

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");
    let rwx_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "elf_rwx_segments")
        .expect("rwx finding");

    assert_eq!(rwx_finding.detector, "elf.rwx_segments");
    assert_eq!(rwx_finding.severity, Severity::High);
    assert_eq!(rwx_finding.score, 35);
    assert!(rwx_finding.reason.contains("LOAD @ 0x402000"));
    assert!(rwx_finding.reason.contains("RWX"));
    assert_eq!(report.total_score, 35);
    assert_eq!(report.verdict, Verdict::LowRisk);
}

#[test]
fn detects_suspicious_elf_entry_point_locations() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("data_entry.elf");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(&sample_path, elf_sample_with_non_executable_entry_segment())
        .expect("write elf sample");

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");
    let entry_point_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "elf_suspicious_entry_point_location")
        .expect("entry point finding");

    assert_eq!(entry_point_finding.detector, "elf.entry_point_location");
    assert_eq!(entry_point_finding.severity, Severity::Medium);
    assert_eq!(entry_point_finding.score, 25);
    assert!(entry_point_finding.reason.contains("LOAD @ 0x401000"));
    assert!(
        entry_point_finding
            .reason
            .contains("non-executable segment")
    );
    assert!(entry_point_finding.reason.contains("writable segment"));
    assert_eq!(report.total_score, 25);
    assert_eq!(report.verdict, Verdict::LowRisk);
}

#[test]
fn detects_unusual_elf_interpreters() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("interp.elf");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(&sample_path, elf_sample_with_unusual_interpreter()).expect("write elf sample");

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");
    let interpreter_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "elf_unusual_interpreter")
        .expect("interpreter finding");

    assert_eq!(interpreter_finding.detector, "elf.interpreter_unusual");
    assert_eq!(interpreter_finding.severity, Severity::Low);
    assert_eq!(interpreter_finding.score, 20);
    assert!(
        interpreter_finding
            .reason
            .contains("/tmp/ld-linux-x86-64.so.2")
    );
    assert!(
        interpreter_finding
            .reason
            .contains("transient or user-controlled directory")
    );
    assert_eq!(report.total_score, 20);
    assert_eq!(report.verdict, Verdict::LowRisk);
}

#[test]
fn detects_missing_elf_section_headers() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("sectionless.elf");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(&sample_path, elf_sample_without_section_headers()).expect("write elf sample");

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");
    let missing_sections_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "elf_missing_section_headers")
        .expect("missing sections finding");

    assert_eq!(
        missing_sections_finding.detector,
        "elf.missing_section_headers"
    );
    assert_eq!(missing_sections_finding.severity, Severity::Low);
    assert_eq!(missing_sections_finding.score, 15);
    assert!(
        missing_sections_finding
            .reason
            .contains("no section header table")
    );
    assert_eq!(report.total_score, 15);
    assert_eq!(report.verdict, Verdict::Clean);
}

#[test]
fn detects_suspicious_elf_needed_libraries() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("needed.elf");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(&sample_path, elf_sample_with_suspicious_needed_library()).expect("write elf sample");

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");
    let needed_library_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "elf_suspicious_needed_libraries")
        .expect("needed libraries finding");

    assert_eq!(
        needed_library_finding.detector,
        "elf.suspicious_needed_libraries"
    );
    assert_eq!(needed_library_finding.severity, Severity::Low);
    assert_eq!(needed_library_finding.score, 20);
    assert!(needed_library_finding.reason.contains("libprocesshider.so"));
    assert!(needed_library_finding.reason.contains("process hiding"));
    assert_eq!(report.total_score, 20);
    assert_eq!(report.verdict, Verdict::LowRisk);
}

#[test]
fn detects_packer_like_elf_layouts() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("packed.elf");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(&sample_path, elf_sample_with_packer_like_layout()).expect("write elf sample");

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");
    let packer_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "elf_packer_like_layout")
        .expect("packer finding");

    assert_eq!(packer_finding.detector, "elf.packer_like_layout");
    assert_eq!(packer_finding.severity, Severity::Medium);
    assert_eq!(packer_finding.score, 25);
    assert!(packer_finding.reason.contains("two LOAD segments"));
    assert!(packer_finding.reason.contains("0x401000"));
    assert!(packer_finding.reason.contains("0x402000"));
    assert_eq!(report.total_score, 40);
    assert_eq!(report.verdict, Verdict::Suspicious);
}
