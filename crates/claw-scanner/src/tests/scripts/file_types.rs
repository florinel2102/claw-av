// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::*;

#[test]
fn detects_supported_script_file_types() {
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.yara.enabled = false;
    let cases = [
        ("sample.ps1", "Write-Host 'hello'", "PowerShell script"),
        ("sample.js", "console.log('hello');", "JavaScript script"),
        ("sample.vbs", "WScript.Echo \"hello\"", "VBScript file"),
        ("sample.bat", "@echo off\necho hello\n", "Batch script"),
        ("sample.cmd", "@echo off\necho hello\n", "Command script"),
        ("sample.sh", "#!/bin/sh\necho hello\n", "Shell script"),
    ];

    for (file_name, content, expected_label) in cases {
        let sample_path = temp_dir.path().join(file_name);
        fs::write(&sample_path, content).expect("write script sample");

        let report =
            scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");
        let script_finding = report
            .findings
            .iter()
            .find(|finding| finding.detector == "script.file_type")
            .expect("script type finding");

        assert_eq!(script_finding.severity, Severity::Info);
        assert_eq!(script_finding.score, 0);
        assert!(script_finding.title.contains(expected_label));
        assert!(script_finding.reason.contains(expected_label));
        assert_eq!(report.total_score, 0);
        assert_eq!(report.verdict, Verdict::Clean);
    }
}
