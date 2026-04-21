// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::*;

#[test]
fn detects_wsh_automation_and_download_execute_patterns_in_vbscript() {
    let sample_path = fixture_path("scripts/vbscript/wsh_downloader_chain.vbs");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");

    assert!(report.findings.iter().any(|finding| {
        finding.id == "script_vbscript_wsh_automation" && finding.reason.contains("WScript.Shell")
    }));
    assert!(report.findings.iter().any(|finding| {
        finding.id == "script_vbscript_download_execute"
            && finding.reason.contains("MSXML2.XMLHTTP")
            && finding.reason.contains("ADODB.Stream")
            && finding.reason.contains("Run()")
    }));
    assert_eq!(report.total_score, 50);
    assert_eq!(report.verdict, Verdict::Suspicious);
}

#[test]
fn does_not_flag_simple_vbscript_as_suspicious_vbscript() {
    let sample_path = fixture_path("scripts/vbscript/benign_hello.vbs");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");

    assert!(
        !report
            .findings
            .iter()
            .any(|finding| finding.detector == "script.vbscript")
    );
}
