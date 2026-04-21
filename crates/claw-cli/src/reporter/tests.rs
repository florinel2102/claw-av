// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::{
    ReportVerbosity, render_json, render_quarantine_summary, render_rules_validation,
    render_signature_import_result, render_terminal,
};
use claw_app::api::SignatureImportResult;
use claw_app::domain::{
    BatchScanReport, DetectionFamily, EngineDecisionWeights, Evidence, FileContext, Finding,
    FindingAttribution, FindingSemanticRole, QuarantineDetectorSnapshot, QuarantineEntry,
    QuarantineEntryStatus, RulesValidationIssue, RulesValidationLevel, RulesValidationReport,
    ScanComparison, ScanIssue, ScanReport, ScanTargetReport, Severity, UtcTimestamp, Verdict,
    VerdictThresholds,
};
use std::path::{Path, PathBuf};

#[test]
fn renders_batch_terminal_with_risk_focused_summary() {
    let batch = BatchScanReport::from_parts_with_findings(
        PathBuf::from("/tmp"),
        true,
        vec![
            synthetic_report("/tmp/clean.bin", 0),
            synthetic_report("/tmp/low.bin", 20),
            synthetic_report("/tmp/mal.bin", 70),
        ],
        vec![synthetic_batch_finding(15)],
        vec![
            ScanIssue::skipped(Path::new("/tmp/too-large.bin"), "synthetic skipped"),
            ScanIssue::error(Path::new("/tmp/skipped.bin"), "synthetic error"),
        ],
    );

    let output = render_terminal(&ScanTargetReport::Directory(batch), ReportVerbosity::Normal);

    assert!(output.contains("Overview"));
    assert!(output.contains("Processed entries:   5"));
    assert!(output.contains("Files with findings: 2"));
    assert!(output.contains("Batch findings:      1"));
    assert!(output.contains("Aggregate score:     105"));
    assert!(output.contains("Highest score:       70"));
    assert!(output.contains("Container Security Findings"));
    assert!(output.contains("Analysis Obstacles"));
    assert!(output.contains("Coverage Notes"));
    assert!(output.contains("Other Container Findings"));
    assert!(output.contains("Synthetic archive finding"));
    assert!(output.contains("Top Risky Files"));
    assert!(output.contains("/tmp/mal.bin"));
    assert!(output.contains("/tmp/low.bin"));
    assert!(!output.contains("/tmp/clean.bin"));
    assert!(output.contains("Skipped:             1"));
    assert!(output.contains("Errors:              1"));
    assert!(output.contains("Scan Issues"));
    assert!(output.contains("[SKIPPED] /tmp/too-large.bin: synthetic skipped"));
    assert!(output.contains("[ERROR] /tmp/skipped.bin: synthetic error"));
}

#[test]
fn renders_single_file_terminal_in_quiet_mode() {
    let output = render_terminal(
        &ScanTargetReport::SingleFile(synthetic_report("/tmp/mal.bin", 70)),
        ReportVerbosity::Quiet,
    );

    assert_eq!(output, "/tmp/mal.bin: MALICIOUS (score 70, findings 1)");
}

#[test]
fn renders_nested_archive_paths_in_terminal_output() {
    let batch = BatchScanReport::from_parts_with_findings(
        PathBuf::from("/tmp/archive.zip"),
        false,
        vec![synthetic_report("/tmp/archive.zip::payload.bin", 20)],
        vec![synthetic_batch_finding(15)],
        vec![ScanIssue::skipped(
            Path::new("/tmp/archive.zip::locked.bin"),
            "encrypted entry",
        )],
    );

    let normal_output = render_terminal(
        &ScanTargetReport::Directory(batch.clone()),
        ReportVerbosity::Normal,
    );
    let quiet_output = render_terminal(
        &ScanTargetReport::SingleFile(synthetic_report("/tmp/archive.zip::payload.bin", 20)),
        ReportVerbosity::Quiet,
    );

    assert!(normal_output.contains("/tmp/archive.zip::payload.bin"));
    assert!(normal_output.contains("[SKIPPED] /tmp/archive.zip::locked.bin: encrypted entry"));
    assert_eq!(
        quiet_output,
        "/tmp/archive.zip::payload.bin: LOW RISK (score 20, findings 1)"
    );
}

#[test]
fn renders_archive_batch_findings_by_semantic_role() {
    let batch = BatchScanReport::from_parts_with_findings(
        PathBuf::from("/tmp/archive.zip"),
        false,
        vec![synthetic_report("/tmp/archive.zip::payload.bin", 20)],
        vec![
            Finding::new(
                "archive_suspicious_entry_paths",
                "Archive contains suspicious entry paths",
                Severity::Medium,
                "archive.layout",
                "synthetic",
                20,
            )
            .with_attribution(FindingAttribution::heuristic_container(Some(
                DetectionFamily::Archive,
            )))
            .with_semantic_role(FindingSemanticRole::SecuritySignal),
            Finding::new(
                "archive_high_entry_count",
                "Archive contains many entries",
                Severity::Low,
                "archive.high_entry_count",
                "synthetic",
                0,
            )
            .with_attribution(FindingAttribution::heuristic_container(Some(
                DetectionFamily::Archive,
            )))
            .with_semantic_role(FindingSemanticRole::AnalysisObstacle),
            Finding::new(
                "archive_encrypted_entries",
                "Archive contains encrypted entries",
                Severity::Low,
                "archive.encrypted_entries",
                "synthetic",
                0,
            )
            .with_attribution(FindingAttribution::heuristic_container(Some(
                DetectionFamily::Archive,
            )))
            .with_semantic_role(FindingSemanticRole::CoverageNote),
        ],
        Vec::new(),
    );

    let output = render_terminal(&ScanTargetReport::Directory(batch), ReportVerbosity::Normal);

    assert!(output.contains("Container Security Findings"));
    assert!(output.contains("[MEDIUM | +20] Archive contains suspicious entry paths"));
    assert!(output.contains("Role:     security_signal"));
    assert!(output.contains("Analysis Obstacles"));
    assert!(output.contains("[LOW | +0] Archive contains many entries"));
    assert!(output.contains("Role:     analysis_obstacle"));
    assert!(output.contains("Coverage Notes"));
    assert!(output.contains("[LOW | +0] Archive contains encrypted entries"));
    assert!(output.contains("Role:     coverage_note"));
}

#[test]
fn renders_single_file_terminal_with_evidence_details_in_verbose_mode() {
    let report = ScanReport::from_parts(
        FileContext {
            name: String::from("sample.ps1"),
            path: PathBuf::from("/tmp/sample.ps1"),
            extension: Some(String::from("ps1")),
            size: 42,
        },
        String::from("terminal-evidence"),
        vec![Finding::new(
            "script_powershell_encoded_command",
            "Encoded PowerShell invocation",
            Severity::High,
            "script.powershell",
            "The script references a nested PowerShell invocation with the -encodedcommand switch, which is commonly used to hide second-stage commands.",
            30,
        )
        .with_attribution(FindingAttribution::heuristic(Some(DetectionFamily::Script)))
        .with_evidence(vec![
            Evidence::heuristic("Nested PowerShell invocation uses an encoded command switch")
                .with_detail("switch", "-encodedcommand")
                .with_detail("invoker", "powershell"),
        ])],
    );

    let output = render_terminal(
        &ScanTargetReport::SingleFile(report),
        ReportVerbosity::Verbose,
    );

    assert!(output.contains(
        "Evidence: HEURISTIC | Nested PowerShell invocation uses an encoded command switch"
    ));
    assert!(output.contains("Engine:   HEURISTIC"));
    assert!(output.contains("Scope:    PAYLOAD"));
    assert!(output.contains("Family:   SCRIPT"));
    assert!(output.contains("switch: -encodedcommand"));
    assert!(output.contains("invoker: powershell"));
}

#[test]
fn renders_engine_confidence_in_single_file_terminal_output() {
    let report = ScanReport::from_parts(
        FileContext {
            name: String::from("packed.exe"),
            path: PathBuf::from("/tmp/packed.exe"),
            extension: Some(String::from("exe")),
            size: 42,
        },
        String::from("terminal-confidence"),
        vec![
            Finding::new(
                "pe_abnormal_section_names",
                "Abnormal PE section names",
                Severity::Low,
                "pe.abnormal_sections",
                "synthetic",
                25,
            )
            .with_attribution(FindingAttribution::heuristic(Some(
                DetectionFamily::PortableExecutable,
            ))),
            Finding::new(
                "pe_suspicious_entry_point_location",
                "Suspicious PE entry point location",
                Severity::Medium,
                "pe.entry_point_location",
                "synthetic",
                25,
            )
            .with_attribution(FindingAttribution::heuristic(Some(
                DetectionFamily::PortableExecutable,
            ))),
        ],
    );

    let output = render_terminal(
        &ScanTargetReport::SingleFile(report),
        ReportVerbosity::Verbose,
    );

    assert!(output.contains("Engine Confidence"));
    assert!(output.contains("[HEURISTIC | PORTABLE_EXECUTABLE | MEDIUM]"));
    assert!(output.contains("PACKER-LIKE LAYOUT"));
    assert!(output.contains("pe_abnormal_section_names"));
}

#[test]
fn renders_engine_contributions_in_single_file_terminal_output() {
    let report = ScanReport::from_parts(
        FileContext {
            name: String::from("mixed.bin"),
            path: PathBuf::from("/tmp/mixed.bin"),
            extension: Some(String::from("bin")),
            size: 42,
        },
        String::from("terminal-engine-contributions"),
        vec![
            Finding::new(
                "heuristic_signal",
                "Heuristic signal",
                Severity::Medium,
                "heuristic.detector",
                "synthetic",
                20,
            )
            .with_attribution(FindingAttribution::heuristic(None)),
            Finding::new(
                "signature_match",
                "Signature match",
                Severity::Critical,
                "signature.detector",
                "synthetic",
                70,
            )
            .with_attribution(FindingAttribution::signature()),
            Finding::new(
                "yara_match",
                "YARA match",
                Severity::Low,
                "yara.detector",
                "synthetic",
                10,
            )
            .with_attribution(FindingAttribution::yara()),
        ],
    );

    let output = render_terminal(
        &ScanTargetReport::SingleFile(report),
        ReportVerbosity::Verbose,
    );

    assert!(output.contains("Engine Contributions"));
    assert!(output.contains("[SIGNATURE] findings=1 total_score=70 max_score=70"));
    assert!(output.contains("[HEURISTIC] findings=1 total_score=20 max_score=20"));
    assert!(output.contains("[YARA] findings=1 total_score=10 max_score=10"));
}

#[test]
fn renders_weighted_decision_in_single_file_terminal_output() {
    let report = ScanReport::from_parts_with_decision_weights(
        FileContext {
            name: String::from("weighted.bin"),
            path: PathBuf::from("/tmp/weighted.bin"),
            extension: Some(String::from("bin")),
            size: 42,
        },
        String::from("terminal-weighted-decision"),
        vec![
            Finding::new(
                "heuristic_signal",
                "Heuristic signal",
                Severity::Medium,
                "heuristic.detector",
                "synthetic",
                40,
            )
            .with_attribution(FindingAttribution::heuristic(None)),
            Finding::new(
                "signature_signal",
                "Signature signal",
                Severity::Critical,
                "signature.detector",
                "synthetic",
                30,
            )
            .with_attribution(FindingAttribution::signature()),
        ],
        &VerdictThresholds::default(),
        &EngineDecisionWeights {
            heuristic: 0.5,
            signature: 1.5,
            yara: 1.0,
        },
    );

    let output = render_terminal(
        &ScanTargetReport::SingleFile(report),
        ReportVerbosity::Verbose,
    );

    assert!(output.contains("Weighted:  SUSPICIOUS (score 65) [advisory]"));
}

#[test]
fn renders_weighted_primary_decision_label_when_applied() {
    let report = ScanReport::from_parts_with_decision_policy(
        FileContext {
            name: String::from("weighted-primary.bin"),
            path: PathBuf::from("/tmp/weighted-primary.bin"),
            extension: Some(String::from("bin")),
            size: 42,
        },
        String::from("terminal-weighted-primary"),
        vec![
            Finding::new(
                "heuristic_signal",
                "Heuristic signal",
                Severity::Medium,
                "heuristic.detector",
                "synthetic",
                40,
            )
            .with_attribution(FindingAttribution::heuristic(None)),
            Finding::new(
                "signature_signal",
                "Signature signal",
                Severity::Critical,
                "signature.detector",
                "synthetic",
                30,
            )
            .with_attribution(FindingAttribution::signature()),
        ],
        &VerdictThresholds::default(),
        &EngineDecisionWeights {
            heuristic: 0.5,
            signature: 1.5,
            yara: 1.0,
        },
        true,
    );

    let output = render_terminal(
        &ScanTargetReport::SingleFile(report),
        ReportVerbosity::Verbose,
    );

    assert!(output.contains("Weighted:  SUSPICIOUS (score 65) [primary]"));
}

#[test]
fn renders_script_stager_engine_confidence_in_single_file_terminal_output() {
    let report = ScanReport::from_parts(
        FileContext {
            name: String::from("stage.ps1"),
            path: PathBuf::from("/tmp/stage.ps1"),
            extension: Some(String::from("ps1")),
            size: 42,
        },
        String::from("terminal-script-confidence"),
        vec![
            Finding::new(
                "script_powershell_download_execute",
                "Download and execute",
                Severity::High,
                "script.powershell",
                "synthetic",
                30,
            )
            .with_attribution(FindingAttribution::heuristic(Some(DetectionFamily::Script))),
            Finding::new(
                "script_powershell_encoded_command",
                "Encoded command",
                Severity::Medium,
                "script.powershell",
                "synthetic",
                20,
            )
            .with_attribution(FindingAttribution::heuristic(Some(DetectionFamily::Script))),
        ],
    );

    let output = render_terminal(
        &ScanTargetReport::SingleFile(report),
        ReportVerbosity::Verbose,
    );

    assert!(output.contains("Engine Confidence"));
    assert!(output.contains("[HEURISTIC | SCRIPT | MEDIUM]"));
    assert!(output.contains("SCRIPT STAGER"));
    assert!(output.contains("script_powershell_download_execute"));
}

#[test]
fn renders_yara_namespace_summary_in_single_file_terminal_output() {
    let report = ScanReport::from_parts(
        FileContext {
            name: String::from("loader.bin"),
            path: PathBuf::from("/tmp/loader.bin"),
            extension: Some(String::from("bin")),
            size: 42,
        },
        String::from("terminal-yara-namespace"),
        vec![
            Finding::new(
                "yara_generic_loader",
                "YARA match: generic::Loader",
                Severity::Medium,
                "yara.matches",
                "synthetic",
                25,
            )
            .with_attribution(FindingAttribution::yara())
            .with_evidence(vec![
                Evidence::yara("Matched a YARA rule")
                    .with_detail("namespace", "generic")
                    .with_detail("rule_name", "Loader")
                    .with_detail("scan_inputs", "file_bytes"),
            ]),
            Finding::new(
                "yara_generic_script",
                "YARA match: generic::Script",
                Severity::Low,
                "yara.matches",
                "synthetic",
                18,
            )
            .with_attribution(FindingAttribution::yara())
            .with_evidence(vec![
                Evidence::yara("Matched a YARA rule")
                    .with_detail("namespace", "generic")
                    .with_detail("rule_name", "Script")
                    .with_detail("scan_inputs", "decoded_script_text"),
            ]),
        ],
    );

    let output = render_terminal(
        &ScanTargetReport::SingleFile(report),
        ReportVerbosity::Verbose,
    );

    assert!(output.contains("YARA Namespaces"));
    assert!(output.contains("[2 matches | max +25] generic"));
    assert!(output.contains("Rules:   Loader, Script"));
    assert!(output.contains("Inputs:  decoded_script_text, file_bytes"));
}

#[test]
fn renders_single_file_terminal_with_history_comparison() {
    let mut report = synthetic_report("/tmp/archive.zip::sample.bin", 40);
    report.comparison = Some(ScanComparison {
        previous_score: 20,
        previous_verdict: Verdict::LowRisk,
        previous_last_seen: UtcTimestamp::from_rfc3339("2025-11-14T12:00:00.000Z")
            .expect("valid timestamp"),
        score_delta: 20,
        verdict_changed: true,
        new_findings: vec![String::from("script_new_finding")],
        resolved_findings: vec![String::from("script_old_finding")],
        new_path_observation: true,
    });

    let output = render_terminal(
        &ScanTargetReport::SingleFile(report),
        ReportVerbosity::Normal,
    );

    assert!(output.contains("History"));
    assert!(output.contains("Seen before: yes"));
    assert!(output.contains("Previous:    LOW RISK (score 20)"));
    assert!(output.contains("Score delta: +20"));
    assert!(output.contains("Verdict changed: yes"));
    assert!(output.contains("New path:    yes"));
    assert!(output.contains("New findings: script_new_finding"));
    assert!(output.contains("Resolved:     script_old_finding"));
}

#[test]
fn renders_batch_terminal_in_verbose_mode() {
    let batch = BatchScanReport::from_parts(
        PathBuf::from("/tmp"),
        true,
        vec![
            synthetic_report("/tmp/clean.bin", 0),
            synthetic_report("/tmp/low.bin", 20),
            synthetic_report("/tmp/mal.bin", 70),
        ],
        Vec::new(),
    );

    let output = render_terminal(
        &ScanTargetReport::Directory(batch),
        ReportVerbosity::Verbose,
    );

    assert!(output.contains("All Scanned Files"));
    assert!(output.contains("/tmp/clean.bin"));
    assert!(output.contains("/tmp/low.bin"));
    assert!(output.contains("/tmp/mal.bin"));
}

#[test]
fn serializes_evidence_in_json_reports() {
    let report = ScanReport::from_parts(
        FileContext {
            name: String::from("sample.ps1"),
            path: PathBuf::from("/tmp/sample.ps1"),
            extension: Some(String::from("ps1")),
            size: 42,
        },
        String::from("terminal-evidence"),
        vec![Finding::new(
            "script_powershell_encoded_command",
            "Encoded PowerShell invocation",
            Severity::High,
            "script.powershell",
            "The script references a nested PowerShell invocation with the -encodedcommand switch, which is commonly used to hide second-stage commands.",
            30,
        )
        .with_attribution(FindingAttribution::heuristic(Some(DetectionFamily::Script)))
        .with_evidence(vec![
            Evidence::heuristic("Nested PowerShell invocation uses an encoded command switch")
                .with_detail("switch", "-encodedcommand"),
        ])],
    );

    let rendered = render_json(&ScanTargetReport::SingleFile(report)).expect("json output");

    assert!(rendered.contains("\"evidence\""));
    assert!(rendered.contains("\"attribution\""));
    assert!(rendered.contains("\"engine\": \"heuristic\""));
    assert!(rendered.contains("\"scope\": \"payload\""));
    assert!(rendered.contains("\"family\": \"script\""));
    assert!(rendered.contains("\"kind\": \"heuristic\""));
    assert!(rendered.contains("\"key\": \"switch\""));
    assert!(rendered.contains("\"value\": \"-encodedcommand\""));
}

#[test]
fn serializes_engine_confidence_in_json_reports() {
    let report = ScanReport::from_parts(
        FileContext {
            name: String::from("packed.exe"),
            path: PathBuf::from("/tmp/packed.exe"),
            extension: Some(String::from("exe")),
            size: 42,
        },
        String::from("terminal-confidence"),
        vec![
            Finding::new(
                "pe_abnormal_section_names",
                "Abnormal PE section names",
                Severity::Low,
                "pe.abnormal_sections",
                "synthetic",
                25,
            )
            .with_attribution(FindingAttribution::heuristic(Some(
                DetectionFamily::PortableExecutable,
            ))),
            Finding::new(
                "pe_suspicious_entry_point_location",
                "Suspicious PE entry point location",
                Severity::Medium,
                "pe.entry_point_location",
                "synthetic",
                25,
            )
            .with_attribution(FindingAttribution::heuristic(Some(
                DetectionFamily::PortableExecutable,
            ))),
        ],
    );

    let rendered = render_json(&ScanTargetReport::SingleFile(report)).expect("json output");

    assert!(rendered.contains("\"engine_confidence\""));
    assert!(rendered.contains("\"topic\": \"packer_like_layout\""));
    assert!(rendered.contains("\"confidence\": \"medium\""));
}

#[test]
fn serializes_engine_contributions_in_json_reports() {
    let report = ScanReport::from_parts(
        FileContext {
            name: String::from("mixed.bin"),
            path: PathBuf::from("/tmp/mixed.bin"),
            extension: Some(String::from("bin")),
            size: 42,
        },
        String::from("terminal-engine-contributions"),
        vec![
            Finding::new(
                "heuristic_signal",
                "Heuristic signal",
                Severity::Medium,
                "heuristic.detector",
                "synthetic",
                20,
            )
            .with_attribution(FindingAttribution::heuristic(None)),
            Finding::new(
                "signature_match",
                "Signature match",
                Severity::Critical,
                "signature.detector",
                "synthetic",
                70,
            )
            .with_attribution(FindingAttribution::signature()),
        ],
    );

    let rendered = render_json(&ScanTargetReport::SingleFile(report)).expect("json output");

    assert!(rendered.contains("\"engine_contributions\""));
    assert!(rendered.contains("\"engine\": \"signature\""));
    assert!(rendered.contains("\"total_score\": 70"));
}

#[test]
fn serializes_weighted_decision_in_json_reports() {
    let report = ScanReport::from_parts_with_decision_weights(
        FileContext {
            name: String::from("weighted.bin"),
            path: PathBuf::from("/tmp/weighted.bin"),
            extension: Some(String::from("bin")),
            size: 42,
        },
        String::from("terminal-weighted-decision"),
        vec![
            Finding::new(
                "heuristic_signal",
                "Heuristic signal",
                Severity::Medium,
                "heuristic.detector",
                "synthetic",
                40,
            )
            .with_attribution(FindingAttribution::heuristic(None)),
            Finding::new(
                "signature_signal",
                "Signature signal",
                Severity::Critical,
                "signature.detector",
                "synthetic",
                30,
            )
            .with_attribution(FindingAttribution::signature()),
        ],
        &VerdictThresholds::default(),
        &EngineDecisionWeights {
            heuristic: 0.5,
            signature: 1.5,
            yara: 1.0,
        },
    );

    let rendered = render_json(&ScanTargetReport::SingleFile(report)).expect("json output");

    assert!(rendered.contains("\"weighted_decision\""));
    assert!(rendered.contains("\"weighted_score\": 65"));
    assert!(rendered.contains("\"weighted_verdict\": \"suspicious\""));
}

#[test]
fn serializes_script_stager_engine_confidence_in_json_reports() {
    let report = ScanReport::from_parts(
        FileContext {
            name: String::from("stage.ps1"),
            path: PathBuf::from("/tmp/stage.ps1"),
            extension: Some(String::from("ps1")),
            size: 42,
        },
        String::from("terminal-script-confidence"),
        vec![
            Finding::new(
                "script_powershell_download_execute",
                "Download and execute",
                Severity::High,
                "script.powershell",
                "synthetic",
                30,
            )
            .with_attribution(FindingAttribution::heuristic(Some(DetectionFamily::Script))),
            Finding::new(
                "script_obfuscation_markers",
                "Obfuscation markers",
                Severity::Medium,
                "script.obfuscation",
                "synthetic",
                20,
            )
            .with_attribution(FindingAttribution::heuristic(Some(DetectionFamily::Script))),
        ],
    );

    let rendered = render_json(&ScanTargetReport::SingleFile(report)).expect("json output");

    assert!(rendered.contains("\"engine_confidence\""));
    assert!(rendered.contains("\"topic\": \"script_stager\""));
    assert!(rendered.contains("\"confidence\": \"medium\""));
}

#[test]
fn serializes_yara_namespace_summary_in_json_reports() {
    let report = ScanReport::from_parts(
        FileContext {
            name: String::from("loader.bin"),
            path: PathBuf::from("/tmp/loader.bin"),
            extension: Some(String::from("bin")),
            size: 42,
        },
        String::from("terminal-yara-namespace"),
        vec![
            Finding::new(
                "yara_generic_loader",
                "YARA match: generic::Loader",
                Severity::Medium,
                "yara.matches",
                "synthetic",
                25,
            )
            .with_attribution(FindingAttribution::yara())
            .with_evidence(vec![
                Evidence::yara("Matched a YARA rule")
                    .with_detail("namespace", "generic")
                    .with_detail("rule_name", "Loader")
                    .with_detail("scan_inputs", "file_bytes"),
            ]),
        ],
    );

    let rendered = render_json(&ScanTargetReport::SingleFile(report)).expect("json output");

    assert!(rendered.contains("\"yara_namespaces\""));
    assert!(rendered.contains("\"namespace\": \"generic\""));
    assert!(rendered.contains("\"match_count\": 1"));
}

#[test]
fn renders_rules_validation_with_issues() {
    let report = RulesValidationReport {
        root_path: String::from("rules"),
        files_checked: 3,
        rules_found: 4,
        namespaces: vec![String::from("default")],
        issues: vec![
            RulesValidationIssue {
                level: RulesValidationLevel::Warning,
                path: String::from("rules/a.yar"),
                message: String::from("duplicate tag"),
            },
            RulesValidationIssue {
                level: RulesValidationLevel::Error,
                path: String::from("rules/b.yar"),
                message: String::from("syntax error"),
            },
        ],
    };

    let output = render_rules_validation(&report);

    assert!(output.contains("Status:      INVALID"));
    assert!(output.contains("Warnings:    1"));
    assert!(output.contains("Errors:      1"));
    assert!(output.contains("[WARNING] rules/a.yar"));
    assert!(output.contains("[ERROR] rules/b.yar"));
}

#[test]
fn renders_quarantine_summary_with_entries() {
    let output = render_quarantine_summary(&[synthetic_quarantine_entry()]);

    assert!(output.contains("Quarantine"));
    assert!(output.contains("Stored: 1"));
    assert!(output.contains("artifact-1"));
    assert!(output.contains("score 70"));
    assert!(output.contains("/tmp/sample.bin"));
    assert!(output.contains("/tmp/.claw/quarantine/sample.bin"));
}

#[test]
fn renders_signature_import_result() {
    let output = render_signature_import_result(&SignatureImportResult {
        source_path: String::from("/tmp/iocs.txt"),
        imported_sha256_count: 2,
        replaced_sha256_count: 1,
    });

    assert!(output.contains("Claw Signatures Import"));
    assert!(output.contains("Source: /tmp/iocs.txt"));
    assert!(output.contains("Imported SHA-256: 2"));
    assert!(output.contains("Replaced existing SHA-256: 1"));
}

fn synthetic_report(path: &str, score: u32) -> ScanReport {
    let severity = match score {
        0..=19 => Severity::Low,
        20..=39 => Severity::Medium,
        40..=69 => Severity::High,
        _ => Severity::Critical,
    };
    let findings = if score == 0 {
        Vec::new()
    } else {
        vec![Finding::new(
            format!("synthetic-{score}"),
            format!("Synthetic finding {score}"),
            severity,
            "tests.synthetic",
            "Synthetic finding used for terminal rendering assertions.",
            score,
        )]
    };

    ScanReport::from_parts(
        FileContext {
            name: Path::new(path)
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or(path)
                .to_owned(),
            path: PathBuf::from(path),
            extension: Path::new(path)
                .extension()
                .and_then(|value| value.to_str())
                .map(ToOwned::to_owned),
            size: 128,
        },
        format!("sha256-{score}"),
        findings,
    )
}

fn synthetic_batch_finding(score: u32) -> Finding {
    Finding::new(
        format!("batch-{score}"),
        "Synthetic archive finding",
        Severity::Medium,
        "tests.synthetic.batch",
        "Synthetic batch-level finding used for terminal rendering assertions.",
        score,
    )
    .with_attribution(FindingAttribution::heuristic_container(Some(
        DetectionFamily::Archive,
    )))
}

fn synthetic_quarantine_entry() -> QuarantineEntry {
    QuarantineEntry {
        artifact_id: String::from("artifact-1"),
        status: QuarantineEntryStatus::Active,
        original_path: PathBuf::from("/tmp/sample.bin"),
        original_name: String::from("sample.bin"),
        original_extension: Some(String::from("bin")),
        original_size: 128,
        quarantined_path: PathBuf::from("/tmp/.claw/quarantine/sample.bin"),
        sha256: String::from("deadbeef"),
        stored_at: UtcTimestamp::from_rfc3339("2025-11-14T12:00:00.000Z").expect("valid timestamp"),
        restored_at: None,
        deleted_at: None,
        total_score: 70,
        verdict: Verdict::Malicious,
        detector_snapshot: QuarantineDetectorSnapshot {
            finding_count: 1,
            detector_ids: vec![String::from("tests.synthetic")],
            finding_ids: vec![String::from("synthetic-70")],
        },
        last_rescan: None,
        findings: vec![Finding::new(
            "synthetic-70",
            "Synthetic finding 70",
            Severity::Critical,
            "tests.synthetic",
            "Synthetic finding used for quarantine rendering assertions.",
            70,
        )],
    }
}

#[test]
fn renders_batch_terminal_with_container_scope_for_archive_findings() {
    let batch = BatchScanReport::from_parts_with_findings(
        PathBuf::from("/tmp/archive.zip"),
        false,
        vec![synthetic_report("/tmp/archive.zip::payload.bin", 20)],
        vec![synthetic_batch_finding(15)],
        Vec::new(),
    );

    let output = render_terminal(&ScanTargetReport::Directory(batch), ReportVerbosity::Normal);

    assert!(output.contains("Engine:   HEURISTIC"));
    assert!(output.contains("Scope:    CONTAINER"));
    assert!(output.contains("Family:   ARCHIVE"));
}
