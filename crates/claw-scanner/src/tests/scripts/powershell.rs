// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::*;

#[test]
fn detects_encoded_powershell_invocations_and_base64_blobs() {
    let sample_path = fixture_path("suspicious/encoded_command.ps1");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");

    assert!(report.findings.iter().any(|finding| {
        finding.id == "script_powershell_encoded_command"
            && finding.reason.contains("-encodedcommand")
    }));
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.id == "script_powershell_base64_blob")
    );
    assert_eq!(report.total_score, 45);
    assert_eq!(report.verdict, Verdict::Suspicious);
}

#[test]
fn detects_download_cradles_and_lolbins_in_powershell_scripts() {
    let sample_path = fixture_path("suspicious/download_cradle.ps1");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");

    assert!(report.findings.iter().any(|finding| {
        finding.id == "script_powershell_download_execute"
            && finding.reason.contains("DownloadString")
            && finding.reason.contains("IEX")
            && finding.reason.contains("download, execution")
    }));
    assert!(report.findings.iter().any(|finding| {
        finding.id == "script_powershell_lolbins" && finding.reason.contains("certutil")
    }));
    assert_eq!(report.total_score, 50);
    assert_eq!(report.verdict, Verdict::Suspicious);
}

#[test]
fn detects_obfuscation_markers_in_powershell_scripts() {
    let sample_path = fixture_path("suspicious/obfuscated_loader.ps1");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");

    assert!(report.findings.iter().any(|finding| {
        finding.id == "script_powershell_obfuscation"
            && finding.reason.contains("FromBase64String usage")
            && finding.reason.contains("-join string assembly")
    }));
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.id == "script_powershell_base64_blob")
    );
    assert_eq!(report.total_score, 35);
    assert_eq!(report.verdict, Verdict::LowRisk);
}

#[test]
fn decodes_utf16le_powershell_scripts() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("utf16_loader.ps1");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    fs::write(
        &sample_path,
        utf16le_with_bom(
            r#"Start-Process "powershell.exe" -ArgumentList "-EncodedCommand QQBBAEEA""#,
        ),
    )
    .expect("write utf16 script sample");

    let report = scan_file_with_iocs_and_config(&sample_path, None, &config).expect("scan report");

    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.id == "script_powershell_encoded_command")
    );
}
