// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::*;

#[test]
fn detects_wsh_automation_and_download_execute_patterns_in_javascript() {
    let sample_path = fixture_path("scripts/javascript/wsh_downloader_chain.js");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");

    assert!(report.findings.iter().any(|finding| {
        finding.id == "script_javascript_wsh_automation" && finding.reason.contains("WScript.Shell")
    }));
    assert!(report.findings.iter().any(|finding| {
        finding.id == "script_javascript_download_execute"
            && finding.reason.contains("MSXML2.XMLHTTP")
            && finding.reason.contains("ADODB.Stream")
            && finding.reason.contains("Run()")
    }));
    let download_execute = report
        .findings
        .iter()
        .find(|finding| finding.id == "script_javascript_download_execute")
        .expect("javascript download and execute finding");
    let details = download_execute
        .evidence
        .iter()
        .flat_map(|evidence| evidence.details.iter())
        .map(|detail| (detail.key.as_str(), detail.value.as_str()))
        .collect::<Vec<_>>();
    assert!(details.contains(&("script_type", "JavaScript script")));
    assert!(details.contains(&("analysis_mode", "ast")));
    assert!(details.contains(&("signal_categories", "download, write, execution")));
    assert_eq!(report.total_score, 50);
    assert_eq!(report.verdict, Verdict::Suspicious);
}

#[test]
fn does_not_flag_simple_browser_style_javascript_as_suspicious_javascript() {
    let sample_path = fixture_path("scripts/javascript/benign_browser.js");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");

    assert!(
        !report
            .findings
            .iter()
            .any(|finding| finding.detector == "script.javascript")
    );
}

#[test]
fn detects_obfuscated_wsh_strings_via_shared_script_analysis() {
    let sample_path = fixture_path("scripts/javascript/wsh_obfuscated_chain.js");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");

    assert!(report.findings.iter().any(|finding| {
        finding.id == "script_javascript_wsh_automation" && finding.reason.contains("WScript.Shell")
    }));
    assert!(report.findings.iter().any(|finding| {
        finding.id == "script_javascript_download_execute"
            && finding.reason.contains("MSXML2.XMLHTTP")
            && finding.reason.contains("ADODB.Stream")
            && finding.reason.contains("Run()")
    }));
    assert_eq!(report.total_score, 50);
    assert_eq!(report.verdict, Verdict::Suspicious);
}
