// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::*;

#[test]
fn detects_obfuscation_markers_in_non_powershell_script_families() {
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.yara.enabled = false;
    let base64_blob = "QUJDZGVmQUJDZGVmQUJDZGVmQUJDZGVmQUJDZGVmQUJDZGVmQUJDZGVmQUJDZGVmQUJDZGVmQUJDZGVmQUJDZGVmQUJDZGVmQUJDZGVmQUJDZGVmQUJDZGVmQUJDZGVm";
    let cases = [
        (
            "loader.js",
            format!(
                "var payload=\"{base64_blob}\";var stage=String.fromCharCode(101,118,97,108);eval(atob(payload));"
            ),
            "String.fromCharCode usage",
        ),
        (
            "loader.vbs",
            format!(
                "payload=\"{base64_blob}\":cmd=Chr(87)&Chr(83)&Chr(99)&Chr(114)&Chr(105)&Chr(112)&Chr(116):ExecuteGlobal cmd"
            ),
            "Chr() string assembly",
        ),
        (
            "loader.cmd",
            format!(
                "@echo off\r\nset \"payload={base64_blob}\"\r\nset \"chunk=%payload:~0,64%%payload:~64,64%\"\r\ncmd /v:on /c echo ^%chunk^%^%chunk^%^%chunk^%\r\n"
            ),
            "variable slicing",
        ),
        (
            "loader.sh",
            format!("payload=\"{base64_blob}\"\nprintf '%s' \"$payload\" | base64 -d | sh\n"),
            "base64 decode pipeline",
        ),
    ];

    for (file_name, content, expected_marker) in cases {
        let sample_path = temp_dir.path().join(file_name);
        fs::write(&sample_path, content).expect("write script sample");

        let report =
            scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");
        let obfuscation_finding = report
            .findings
            .iter()
            .find(|finding| finding.detector == "script.obfuscation")
            .expect("script obfuscation finding");

        assert_eq!(obfuscation_finding.id, "script_obfuscation_markers");
        assert_eq!(obfuscation_finding.severity, Severity::Medium);
        assert!(obfuscation_finding.reason.contains("long Base64 blob"));
        assert!(obfuscation_finding.reason.contains(expected_marker));
        assert_eq!(report.total_score, 20);
        assert_eq!(report.verdict, Verdict::LowRisk);
    }
}

#[test]
fn does_not_flag_simple_non_powershell_scripts_as_obfuscated() {
    let temp_dir = tempdir().expect("temporary directory");
    let mut config = AppConfig::default();
    config.yara.enabled = false;
    let cases = [
        ("hello.js", "console.log('hello');\n"),
        ("hello.vbs", "WScript.Echo \"hello\"\n"),
        ("hello.cmd", "@echo off\r\necho hello\r\n"),
        ("hello.sh", "#!/bin/sh\necho hello\n"),
    ];

    for (file_name, content) in cases {
        let sample_path = temp_dir.path().join(file_name);
        fs::write(&sample_path, content).expect("write script sample");

        let report =
            scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");

        assert!(
            !report
                .findings
                .iter()
                .any(|finding| finding.detector == "script.obfuscation")
        );
    }
}
