// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::{
    app::{config::AppConfig, scan_service::scan_file_with_iocs_and_config},
    domain::Finding,
};
use std::fs;
use tempfile::tempdir;

#[test]
fn routes_cross_labeled_portable_executables_to_pe_family_only() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("payload.ps1");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(&sample_path, minimal_pe_sample()).expect("write sample");

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");

    assert!(has_finding(&report.findings, |finding| finding.id
        == "pe_headers_parsed"));
    assert!(!has_finding(&report.findings, |finding| {
        finding.detector == "script.file_type"
    }));
    assert!(!has_finding(&report.findings, |finding| {
        finding.detector == "script.powershell"
    }));
}

#[test]
fn routes_script_targets_to_script_family_without_native_binary_detectors() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("payload.ps1");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(
        &sample_path,
        "powershell -EncodedCommand QQBBAEEA\nWrite-Host 'hello'\n",
    )
    .expect("write sample");

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");

    assert!(has_finding(&report.findings, |finding| {
        finding.detector == "script.file_type"
    }));
    assert!(has_finding(&report.findings, |finding| {
        finding.detector == "script.powershell"
    }));
    assert!(!has_finding(&report.findings, |finding| {
        finding.id == "pe_headers_parsed"
    }));
    assert!(!has_finding(&report.findings, |finding| {
        finding.id == "elf_headers_parsed"
    }));
    assert!(!has_finding(&report.findings, |finding| {
        finding.id == "macho_headers_parsed"
    }));
}

fn has_finding(findings: &[Finding], predicate: impl Fn(&Finding) -> bool) -> bool {
    findings.iter().any(predicate)
}
