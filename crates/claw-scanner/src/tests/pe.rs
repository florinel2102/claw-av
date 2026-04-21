// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::support::pe_samples::{
    TestVersionInfoSpec, current_unix_timestamp, malformed_pe_sample, minimal_pe_sample,
    minimal_pe_with_imports_sample, minimal_pe_with_ordinal_imports_sample,
    pe_sample_with_compile_timestamp, pe_sample_with_data_entry_point,
    pe_sample_with_executable_resource_section, pe_sample_with_high_entropy_text_section,
    pe_sample_with_non_version_resource, pe_sample_with_overlay, pe_sample_with_rwx_loader_section,
    pe_sample_with_section_names, pe_sample_with_unusual_section_layout,
    pe_sample_with_version_info,
};
use crate::{
    app::{
        config::AppConfig,
        scan_service::{scan_file, scan_file_with_iocs_and_config},
    },
    domain::{Finding, Severity, Verdict},
};
use std::fs;
use tempfile::tempdir;

#[test]
fn detects_pe_files_and_parses_basic_headers() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("sample.exe");

    fs::write(&sample_path, minimal_pe_sample()).expect("write pe sample");

    let report = scan_file(&sample_path).expect("scan report");
    let pe_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "pe_headers_parsed")
        .expect("PE finding");

    assert_eq!(pe_finding.detector, "pe.headers");
    assert_eq!(pe_finding.severity, Severity::Info);
    assert_eq!(pe_finding.score, 0);
    assert!(pe_finding.reason.contains("PE32+"));
    assert!(pe_finding.reason.contains("x86_64"));
    assert!(pe_finding.reason.contains(".text"));
    assert!(pe_finding.reason.contains(".rdata"));
    assert!(pe_finding.reason.contains("Imports (0): none"));
    assert_eq!(report.total_score, 0);
    assert_eq!(report.verdict, Verdict::Clean);
}

#[test]
fn pe_metadata_matches_formats_parser_output() {
    let bytes = minimal_pe_sample();
    let expected = claw_formats::pe::parse_pe_metadata_bytes(&bytes).expect("formats metadata");
    let actual = crate::infra::pe::parse_pe_metadata_bytes(&bytes).expect("scanner metadata");

    assert_eq!(actual, expected);
}

#[test]
fn reports_mixed_pe_parse_source() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("sample.exe");

    fs::write(&sample_path, minimal_pe_sample()).expect("write pe sample");

    let report = scan_file(&sample_path).expect("scan report");
    let source_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "pe_mixed_parse_source")
        .expect("parse source finding");

    assert_eq!(source_finding.detector, "pe.parse_source");
    assert_eq!(source_finding.severity, Severity::Info);
    assert_eq!(source_finding.score, 0);
    assert!(source_finding.reason.contains("strict parser"));
    assert!(
        source_finding
            .evidence
            .iter()
            .flat_map(|evidence| evidence.details.iter())
            .any(|detail| detail.key == "pe_source" && detail.value == "mixed")
    );
}

#[test]
fn detects_suspicious_pe_imports() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("suspicious.exe");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(
        &sample_path,
        minimal_pe_with_imports_sample(&["LoadLibraryA", "VirtualAlloc"]),
    )
    .expect("write pe sample");

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");
    let suspicious_imports: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|finding| finding.detector == "pe.suspicious_imports")
        .collect();
    let pe_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "pe_headers_parsed")
        .expect("PE finding");

    assert_eq!(pe_finding.score, 0);
    assert!(pe_finding.reason.contains("Imports (2):"));
    assert!(pe_finding.reason.contains("KERNEL32.dll!LoadLibraryA"));
    assert!(pe_finding.reason.contains("KERNEL32.dll!VirtualAlloc"));
    assert_eq!(suspicious_imports.len(), 2);
    assert!(
        suspicious_imports
            .iter()
            .any(|finding| finding.reason.contains("LoadLibraryA"))
    );
    assert!(
        suspicious_imports
            .iter()
            .any(|finding| finding.reason.contains("VirtualAlloc"))
    );
    assert_eq!(report.total_score, 40);
    assert_eq!(report.verdict, Verdict::Suspicious);
}

#[test]
fn detects_process_injection_pe_imports() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("injector.exe");

    fs::write(
        &sample_path,
        minimal_pe_with_imports_sample(&["WriteProcessMemory", "CreateRemoteThread"]),
    )
    .expect("write pe sample");

    let report = scan_file(&sample_path).expect("scan report");
    let suspicious_imports: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|finding| finding.detector == "pe.suspicious_imports")
        .collect();

    assert_eq!(suspicious_imports.len(), 2);
    assert!(
        suspicious_imports
            .iter()
            .any(|finding| finding.reason.contains("WriteProcessMemory"))
    );
    assert!(
        suspicious_imports
            .iter()
            .any(|finding| finding.reason.contains("CreateRemoteThread"))
    );
    assert_eq!(report.total_score, 40);
    assert_eq!(report.verdict, Verdict::Suspicious);
}

#[test]
fn detects_abnormal_pe_section_names() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("packed.exe");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(
        &sample_path,
        pe_sample_with_section_names(&["UPX0", "UPX1"]),
    )
    .expect("write pe sample");

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");
    let section_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "pe_abnormal_section_names")
        .expect("abnormal section finding");

    assert_eq!(section_finding.detector, "pe.abnormal_sections");
    assert_eq!(section_finding.severity, Severity::Low);
    assert_eq!(section_finding.score, 25);
    assert!(section_finding.reason.contains("UPX0"));
    assert!(section_finding.reason.contains("UPX1"));
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.id == "pe_suspicious_entry_point_location")
    );
    assert_eq!(report.total_score, 50);
    assert_eq!(report.verdict, Verdict::Suspicious);
}

#[test]
fn detects_high_entropy_pe_sections() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("packed_entropy.exe");

    fs::write(&sample_path, pe_sample_with_high_entropy_text_section()).expect("write pe sample");

    let report = scan_file(&sample_path).expect("scan report");
    let entropy_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "pe_high_entropy_sections")
        .expect("high entropy finding");

    assert_eq!(entropy_finding.detector, "pe.high_entropy_sections");
    assert_eq!(entropy_finding.severity, Severity::Medium);
    assert_eq!(entropy_finding.score, 30);
    assert!(entropy_finding.reason.contains(".text"));
    assert_eq!(report.total_score, 30);
    assert_eq!(report.verdict, Verdict::LowRisk);
}

#[test]
fn detects_malformed_pe_headers() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("malformed.exe");

    fs::write(&sample_path, malformed_pe_sample()).expect("write pe sample");

    let report = scan_file(&sample_path).expect("scan report");
    let malformed_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "pe_malformed_headers")
        .expect("malformed header finding");

    assert_eq!(malformed_finding.detector, "pe.malformed_headers");
    assert_eq!(malformed_finding.severity, Severity::High);
    assert_eq!(malformed_finding.score, 40);
    assert!(malformed_finding.reason.contains("entry point"));
    assert_eq!(report.total_score, 40);
    assert_eq!(report.verdict, Verdict::Suspicious);
}

#[test]
fn detects_pe_overlay_data() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("overlay.exe");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(&sample_path, pe_sample_with_overlay()).expect("write pe sample");

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");
    let overlay_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "pe_overlay_data")
        .expect("overlay finding");

    assert_eq!(overlay_finding.detector, "pe.overlay_data");
    assert_eq!(overlay_finding.severity, Severity::Low);
    assert_eq!(overlay_finding.score, 20);
    assert!(overlay_finding.reason.contains("288 bytes"));
    assert!(
        overlay_finding
            .evidence
            .iter()
            .flat_map(|evidence| evidence.details.iter())
            .any(|detail| detail.key == "overlay_size_bytes" && detail.value == "288")
    );
    assert_eq!(report.total_score, 20);
    assert_eq!(report.verdict, Verdict::LowRisk);
}

#[test]
fn detects_suspicious_pe_section_permissions() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("resource_exec.exe");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(&sample_path, pe_sample_with_executable_resource_section()).expect("write pe sample");

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");
    let permissions_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "pe_suspicious_section_permissions")
        .expect("permissions finding");

    assert_eq!(permissions_finding.detector, "pe.section_permissions");
    assert_eq!(permissions_finding.severity, Severity::Medium);
    assert_eq!(permissions_finding.score, 25);
    assert!(permissions_finding.reason.contains(".rsrc"));
    assert!(
        permissions_finding
            .reason
            .contains("data-oriented section is executable")
    );
    assert_eq!(report.total_score, 25);
    assert_eq!(report.verdict, Verdict::LowRisk);
}

#[test]
fn detects_rwx_pe_sections() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("rwx.exe");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(&sample_path, pe_sample_with_rwx_loader_section()).expect("write pe sample");

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");
    let rwx_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "pe_rwx_sections")
        .expect("rwx finding");

    assert_eq!(rwx_finding.detector, "pe.rwx_sections");
    assert_eq!(rwx_finding.severity, Severity::High);
    assert_eq!(rwx_finding.score, 35);
    assert!(rwx_finding.reason.contains(".loader"));
    assert!(rwx_finding.reason.contains("RWX"));
    assert_eq!(report.total_score, 35);
    assert_eq!(report.verdict, Verdict::LowRisk);
}

#[test]
fn detects_suspicious_pe_entry_point_locations() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("data_entry.exe");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(&sample_path, pe_sample_with_data_entry_point()).expect("write pe sample");

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");
    let entry_point_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "pe_suspicious_entry_point_location")
        .expect("entry point finding");

    assert_eq!(entry_point_finding.detector, "pe.entry_point_location");
    assert_eq!(entry_point_finding.severity, Severity::Medium);
    assert_eq!(entry_point_finding.score, 25);
    assert!(entry_point_finding.reason.contains(".data"));
    assert!(
        entry_point_finding
            .reason
            .contains("non-executable section")
    );
    assert_eq!(report.total_score, 25);
    assert_eq!(report.verdict, Verdict::LowRisk);
}

#[test]
fn detects_zero_pe_compile_timestamps() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("zero_timestamp.exe");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(&sample_path, pe_sample_with_compile_timestamp(0)).expect("write pe sample");

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");
    let timestamp_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "pe_suspicious_compile_timestamp")
        .expect("timestamp finding");

    assert_eq!(timestamp_finding.detector, "pe.compile_timestamps");
    assert_eq!(timestamp_finding.severity, Severity::Low);
    assert_eq!(timestamp_finding.score, 20);
    assert!(timestamp_finding.reason.contains("0x00000000"));
    assert!(timestamp_finding.reason.contains("placeholder"));
    assert_eq!(report.total_score, 20);
    assert_eq!(report.verdict, Verdict::LowRisk);
}

#[test]
fn detects_future_pe_compile_timestamps() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("future_timestamp.exe");
    let mut config = AppConfig::default();
    config.yara.enabled = false;
    let future_timestamp =
        u32::try_from(current_unix_timestamp().saturating_add(90 * 24 * 60 * 60))
            .expect("future timestamp fits in u32");

    fs::write(
        &sample_path,
        pe_sample_with_compile_timestamp(future_timestamp),
    )
    .expect("write pe sample");

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");
    let timestamp_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "pe_suspicious_compile_timestamp")
        .expect("timestamp finding");

    assert_eq!(timestamp_finding.detector, "pe.compile_timestamps");
    assert_eq!(timestamp_finding.severity, Severity::Low);
    assert_eq!(timestamp_finding.score, 20);
    assert!(timestamp_finding.reason.contains("more than 30 days ahead"));
    assert_eq!(report.total_score, 20);
    assert_eq!(report.verdict, Verdict::LowRisk);
}

#[test]
fn parses_pe_version_info_and_surfaces_it_in_headers() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("versioned.exe");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(
        &sample_path,
        pe_sample_with_version_info(&TestVersionInfoSpec::valid()),
    )
    .expect("write pe sample");

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");
    let pe_headers = report
        .findings
        .iter()
        .find(|finding| finding.id == "pe_headers_parsed")
        .expect("pe headers finding");

    assert!(
        pe_headers
            .reason
            .contains("Version info: FileVersion 1.2.3.4")
    );
    assert!(pe_headers.reason.contains("ProductName Claw Test App"));
    assert!(
        pe_headers
            .evidence
            .iter()
            .flat_map(|evidence| evidence.details.iter())
            .any(|detail| detail.key == "has_version_info" && detail.value == "true")
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|finding| finding.id == "pe_missing_version_info")
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|finding| finding.id == "pe_suspicious_version_info")
    );
    assert_eq!(report.total_score, 0);
    assert_eq!(report.verdict, Verdict::Clean);
}

#[test]
fn detects_missing_pe_version_info_when_resources_exist() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("resource_only.exe");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(&sample_path, pe_sample_with_non_version_resource()).expect("write pe sample");

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");
    let version_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "pe_missing_version_info")
        .expect("missing version info finding");

    assert_eq!(version_finding.detector, "pe.version_info_quality");
    assert_eq!(version_finding.severity, Severity::Low);
    assert_eq!(version_finding.score, 15);
    assert!(version_finding.reason.contains("contains resources"));
    assert_eq!(report.total_score, 15);
    assert_eq!(report.verdict, Verdict::Clean);
}

#[test]
fn parses_pe_resources_and_surfaces_resource_inventory_in_headers() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("manifest.exe");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(&sample_path, pe_sample_with_non_version_resource()).expect("write pe sample");

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");
    let pe_headers = report
        .findings
        .iter()
        .find(|finding| finding.id == "pe_headers_parsed")
        .expect("pe headers finding");

    assert!(pe_headers.reason.contains("Resources (1): MANIFEST"));
    assert!(
        pe_headers
            .evidence
            .iter()
            .flat_map(|evidence| evidence.details.iter())
            .any(|detail| detail.key == "resource_count" && detail.value == "1")
    );
    assert!(
        pe_headers
            .evidence
            .iter()
            .flat_map(|evidence| evidence.details.iter())
            .any(|detail| detail.key == "resource_types" && detail.value == "MANIFEST")
    );
}

#[test]
fn detects_suspicious_pe_version_info_values() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("suspicious_version.exe");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(
        &sample_path,
        pe_sample_with_version_info(&TestVersionInfoSpec::suspicious()),
    )
    .expect("write pe sample");

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");
    let version_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "pe_suspicious_version_info")
        .expect("suspicious version info finding");

    assert_eq!(version_finding.detector, "pe.version_info_quality");
    assert_eq!(version_finding.severity, Severity::Low);
    assert_eq!(version_finding.score, 20);
    assert!(
        version_finding
            .reason
            .contains("CompanyName uses a placeholder-like value")
    );
    assert!(version_finding.reason.contains("FileVersion is 0.0.0.0"));
    assert_eq!(report.total_score, 20);
    assert_eq!(report.verdict, Verdict::LowRisk);
}

#[test]
fn detects_unusual_pe_section_layouts() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("layout.exe");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(&sample_path, pe_sample_with_unusual_section_layout()).expect("write pe sample");

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");
    let layout_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "pe_unusual_section_layouts")
        .expect("layout finding");

    assert_eq!(layout_finding.detector, "pe.unusual_layouts");
    assert_eq!(layout_finding.severity, Severity::Low);
    assert_eq!(layout_finding.score, 20);
    assert!(layout_finding.reason.contains(".rdata raw offset"));
    assert_eq!(report.total_score, 20);
    assert_eq!(report.verdict, Verdict::LowRisk);
}

#[test]
fn detects_pe_import_by_ordinal_usage() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("ordinals.exe");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(
        &sample_path,
        minimal_pe_with_ordinal_imports_sample(&[12, 123]),
    )
    .expect("write pe sample");

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");
    let ordinal_finding = report
        .findings
        .iter()
        .find(|finding| finding.id == "pe_import_by_ordinal")
        .expect("ordinal finding");

    assert_eq!(ordinal_finding.detector, "pe.import_by_ordinal");
    assert_eq!(ordinal_finding.severity, Severity::Low);
    assert_eq!(ordinal_finding.score, 20);
    assert!(ordinal_finding.reason.contains("KERNEL32.dll!ordinal:12"));
    assert!(ordinal_finding.reason.contains("KERNEL32.dll!ordinal:123"));
    assert_eq!(report.total_score, 20);
    assert_eq!(report.verdict, Verdict::LowRisk);
}
