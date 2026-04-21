// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::support::common::{
    fixture_path, report_with_score, synthetic_batch_finding, synthetic_report,
};
use crate::{
    app::config::AppConfig,
    domain::{
        BatchScanReport, ConfidenceLevel, DetectionEngine, DetectionFamily, EngineConfidenceTopic,
        EngineDecisionWeights, FileContext, Finding, FindingAttribution, FindingSemanticRole,
        ScanIssue, ScanReport, ScanTargetReport, Severity, Verdict, VerdictThresholds,
    },
};
use std::path::{Path, PathBuf};

#[test]
fn batch_summary_tracks_aggregate_metrics() {
    let batch = BatchScanReport::from_parts(
        PathBuf::from("/tmp"),
        true,
        vec![
            synthetic_report("/tmp/clean.bin", 0),
            synthetic_report("/tmp/low.bin", 20),
            synthetic_report("/tmp/mal.bin", 70),
        ],
        vec![ScanIssue::error(
            Path::new("/tmp/skipped.bin"),
            "synthetic error",
        )],
    );

    assert_eq!(batch.summary.total_files, 3);
    assert_eq!(batch.summary.processed_entries, 4);
    assert_eq!(batch.summary.files_with_findings, 2);
    assert_eq!(batch.summary.total_score, 90);
    assert_eq!(batch.summary.highest_score, 70);
    assert_eq!(batch.summary.skipped, 0);
    assert_eq!(batch.summary.errors, 1);
}

#[test]
fn batch_summary_tracks_batch_level_findings() {
    let batch = BatchScanReport::from_parts_with_findings(
        PathBuf::from("/tmp/archive.zip"),
        false,
        vec![synthetic_report("/tmp/archive.zip::payload.bin", 20)],
        vec![synthetic_batch_finding(15)],
        vec![ScanIssue::skipped(
            Path::new("/tmp/archive.zip::locked.bin"),
            "synthetic skipped",
        )],
    );

    assert_eq!(batch.summary.total_files, 1);
    assert_eq!(batch.summary.processed_entries, 2);
    assert_eq!(batch.summary.files_with_findings, 1);
    assert_eq!(batch.summary.batch_findings, 1);
    assert_eq!(batch.summary.total_score, 35);
    assert_eq!(batch.summary.highest_score, 20);
    assert_eq!(batch.summary.skipped, 1);
    assert_eq!(batch.summary.errors, 0);
}

#[test]
fn batch_summary_splits_payload_security_obstacle_and_coverage_findings() {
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

    assert_eq!(batch.summary.payload_findings, 1);
    assert_eq!(batch.summary.container_security_findings, 1);
    assert_eq!(batch.summary.analysis_obstacles, 1);
    assert_eq!(batch.summary.coverage_notes, 1);
    assert_eq!(batch.summary.batch_findings, 3);
    assert_eq!(batch.summary.total_score, 40);

    let rendered =
        serde_json::to_string_pretty(&ScanTargetReport::Directory(batch)).expect("json output");
    assert!(rendered.contains("\"payload_findings\": 1"));
    assert!(rendered.contains("\"container_security_findings\": 1"));
    assert!(rendered.contains("\"analysis_obstacles\": 1"));
    assert!(rendered.contains("\"coverage_notes\": 1"));
}

#[test]
fn serializes_evidence_in_json_reports() {
    let sample_path = fixture_path("suspicious/encoded_command.ps1");
    let mut config = AppConfig::default();
    config.yara.enabled = false;

    let report =
        crate::app::scan_service::scan_file_with_iocs_and_config(&sample_path, None, &config)
            .expect("scan report");
    let rendered =
        serde_json::to_string_pretty(&ScanTargetReport::SingleFile(report)).expect("json output");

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
fn serializes_finding_semantic_role_in_json_reports() {
    let report = ScanReport::from_parts_with_thresholds(
        FileContext {
            name: String::from("archive.zip"),
            path: PathBuf::from("/tmp/archive.zip"),
            extension: Some(String::from("zip")),
            size: 1,
        },
        String::from("archive"),
        vec![
            Finding::new(
                "archive_high_entry_count",
                "Archive contains many entries",
                Severity::Low,
                "archive.high_entry_count",
                "synthetic",
                10,
            )
            .with_attribution(FindingAttribution::heuristic_container(Some(
                DetectionFamily::Archive,
            )))
            .with_semantic_role(FindingSemanticRole::AnalysisObstacle),
        ],
        &VerdictThresholds::default(),
    );

    let rendered =
        serde_json::to_string_pretty(&ScanTargetReport::SingleFile(report)).expect("json output");

    assert!(rendered.contains("\"semantic_role\": \"analysis_obstacle\""));
}

#[test]
fn serializes_engine_confidence_in_json_reports() {
    let report = ScanReport::from_parts_with_thresholds(
        FileContext {
            name: String::from("packed.exe"),
            path: PathBuf::from("/tmp/packed.exe"),
            extension: Some(String::from("exe")),
            size: 1,
        },
        String::from("packed"),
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
        &VerdictThresholds::default(),
    );

    let rendered =
        serde_json::to_string_pretty(&ScanTargetReport::SingleFile(report)).expect("json output");

    assert!(rendered.contains("\"engine_confidence\""));
    assert!(rendered.contains("\"topic\": \"packer_like_layout\""));
    assert!(rendered.contains("\"confidence\": \"medium\""));
}

#[test]
fn serializes_engine_contributions_in_json_reports() {
    let report = ScanReport::from_parts_with_thresholds(
        FileContext {
            name: String::from("mixed.bin"),
            path: PathBuf::from("/tmp/mixed.bin"),
            extension: Some(String::from("bin")),
            size: 1,
        },
        String::from("mixed"),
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
        &VerdictThresholds::default(),
    );

    let rendered =
        serde_json::to_string_pretty(&ScanTargetReport::SingleFile(report)).expect("json output");

    assert!(rendered.contains("\"engine_contributions\""));
    assert!(rendered.contains("\"engine\": \"signature\""));
    assert!(rendered.contains("\"finding_count\": 1"));
    assert!(rendered.contains("\"total_score\": 70"));
    assert!(rendered.contains("\"max_score\": 70"));
}

#[test]
fn serializes_weighted_decision_in_json_reports() {
    let report = ScanReport::from_parts_with_decision_weights(
        FileContext {
            name: String::from("weighted.bin"),
            path: PathBuf::from("/tmp/weighted.bin"),
            extension: Some(String::from("bin")),
            size: 1,
        },
        String::from("weighted"),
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

    let rendered =
        serde_json::to_string_pretty(&ScanTargetReport::SingleFile(report)).expect("json output");

    assert!(rendered.contains("\"weighted_decision\""));
    assert!(rendered.contains("\"weighted_score\": 65"));
    assert!(rendered.contains("\"weighted_verdict\": \"suspicious\""));
}

#[test]
fn serializes_script_stager_engine_confidence_in_json_reports() {
    let report = ScanReport::from_parts_with_thresholds(
        FileContext {
            name: String::from("stage.ps1"),
            path: PathBuf::from("/tmp/stage.ps1"),
            extension: Some(String::from("ps1")),
            size: 1,
        },
        String::from("stage"),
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
                "script_powershell_obfuscation",
                "Obfuscation markers",
                Severity::Medium,
                "script.powershell",
                "synthetic",
                20,
            )
            .with_attribution(FindingAttribution::heuristic(Some(DetectionFamily::Script))),
        ],
        &VerdictThresholds::default(),
    );

    let rendered =
        serde_json::to_string_pretty(&ScanTargetReport::SingleFile(report)).expect("json output");

    assert!(rendered.contains("\"engine_confidence\""));
    assert!(rendered.contains("\"topic\": \"script_stager\""));
    assert!(rendered.contains("\"confidence\": \"medium\""));
}

#[test]
fn serializes_script_exfiltration_engine_confidence_in_json_reports() {
    let report = ScanReport::from_parts_with_thresholds(
        FileContext {
            name: String::from("stealer.js"),
            path: PathBuf::from("/tmp/stealer.js"),
            extension: Some(String::from("js")),
            size: 1,
        },
        String::from("stealer"),
        vec![
            Finding::new(
                "script_nodejs_sensitive_data_exfiltration",
                "Node.js sensitive data collection and exfiltration",
                Severity::High,
                "script.nodejs",
                "synthetic",
                30,
            )
            .with_attribution(FindingAttribution::heuristic(Some(DetectionFamily::Script))),
        ],
        &VerdictThresholds::default(),
    );

    let rendered =
        serde_json::to_string_pretty(&ScanTargetReport::SingleFile(report)).expect("json output");

    assert!(rendered.contains("\"engine_confidence\""));
    assert!(rendered.contains("\"topic\": \"script_exfiltration\""));
    assert!(rendered.contains("\"confidence\": \"medium\""));
}

#[test]
fn serializes_suspicious_loader_engine_confidence_in_json_reports() {
    let report = ScanReport::from_parts_with_thresholds(
        FileContext {
            name: String::from("loader.ps1"),
            path: PathBuf::from("/tmp/loader.ps1"),
            extension: Some(String::from("ps1")),
            size: 1,
        },
        String::from("loader"),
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
                "script_powershell_obfuscation",
                "Obfuscation markers",
                Severity::Medium,
                "script.powershell",
                "synthetic",
                20,
            )
            .with_attribution(FindingAttribution::heuristic(Some(DetectionFamily::Script))),
        ],
        &VerdictThresholds::default(),
    );

    let rendered =
        serde_json::to_string_pretty(&ScanTargetReport::SingleFile(report)).expect("json output");

    assert!(rendered.contains("\"engine_confidence\""));
    assert!(rendered.contains("\"topic\": \"suspicious_loader_behavior\""));
    assert!(rendered.contains("\"confidence\": \"medium\""));
}

#[test]
fn serializes_archive_obstacle_engine_confidence_in_json_reports() {
    let report = ScanReport::from_parts_with_thresholds(
        FileContext {
            name: String::from("archive.zip"),
            path: PathBuf::from("/tmp/archive.zip"),
            extension: Some(String::from("zip")),
            size: 1,
        },
        String::from("archive"),
        vec![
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
        ],
        &VerdictThresholds::default(),
    );

    let rendered =
        serde_json::to_string_pretty(&ScanTargetReport::SingleFile(report)).expect("json output");

    assert!(rendered.contains("\"engine_confidence\""));
    assert!(rendered.contains("\"topic\": \"archive_analysis_obstacle\""));
    assert!(rendered.contains("\"confidence\": \"medium\""));
}

#[test]
fn serializes_yara_namespace_summaries_in_json_reports() {
    let report = ScanReport::from_parts_with_thresholds(
        FileContext {
            name: String::from("loader.bin"),
            path: PathBuf::from("/tmp/loader.bin"),
            extension: Some(String::from("bin")),
            size: 1,
        },
        String::from("loader"),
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
                crate::domain::Evidence::yara("Matched a YARA rule")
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
                crate::domain::Evidence::yara("Matched a YARA rule")
                    .with_detail("namespace", "generic")
                    .with_detail("rule_name", "Script")
                    .with_detail("scan_inputs", "decoded_script_text"),
            ]),
        ],
        &VerdictThresholds::default(),
    );

    let rendered =
        serde_json::to_string_pretty(&ScanTargetReport::SingleFile(report)).expect("json output");

    assert!(rendered.contains("\"yara_namespaces\""));
    assert!(rendered.contains("\"namespace\": \"generic\""));
    assert!(rendered.contains("\"match_count\": 2"));
    assert!(rendered.contains("\"rule_names\""));
    assert!(rendered.contains("\"scan_inputs\""));
}

#[test]
fn derives_yara_namespace_summary_without_changing_total_score() {
    let report = ScanReport::from_parts_with_thresholds(
        FileContext {
            name: String::from("loader.bin"),
            path: PathBuf::from("/tmp/loader.bin"),
            extension: Some(String::from("bin")),
            size: 1,
        },
        String::from("loader"),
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
                crate::domain::Evidence::yara("Matched a YARA rule")
                    .with_detail("namespace", "generic")
                    .with_detail("rule_name", "Loader")
                    .with_detail("scan_inputs", "file_bytes"),
            ]),
            Finding::new(
                "yara_scripts_decoded",
                "YARA match: scripts::DecodedScript",
                Severity::Low,
                "yara.matches",
                "synthetic",
                18,
            )
            .with_attribution(FindingAttribution::yara())
            .with_evidence(vec![
                crate::domain::Evidence::yara("Matched a YARA rule")
                    .with_detail("namespace", "scripts")
                    .with_detail("rule_name", "DecodedScript")
                    .with_detail("scan_inputs", "decoded_script_text"),
            ]),
        ],
        &VerdictThresholds::default(),
    );

    assert_eq!(report.total_score, 43);
    assert_eq!(report.yara_namespaces.len(), 2);
    assert_eq!(report.yara_namespaces[0].namespace, "generic");
    assert_eq!(report.yara_namespaces[0].match_count, 1);
    assert_eq!(report.yara_namespaces[0].max_score, 25);
    assert_eq!(
        report.yara_namespaces[0].rule_names,
        vec![String::from("Loader")]
    );
    assert_eq!(
        report.yara_namespaces[1].scan_inputs,
        vec![String::from("decoded_script_text")]
    );
}

#[test]
fn derives_packer_engine_confidence_without_changing_total_score() {
    let report = ScanReport::from_parts_with_thresholds(
        FileContext {
            name: String::from("packed.exe"),
            path: PathBuf::from("/tmp/packed.exe"),
            extension: Some(String::from("exe")),
            size: 1,
        },
        String::from("packed"),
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
        &VerdictThresholds::default(),
    );

    assert_eq!(report.total_score, 50);
    assert_eq!(report.engine_confidence.len(), 1);
    let confidence = &report.engine_confidence[0];
    assert_eq!(confidence.confidence, ConfidenceLevel::Medium);
    assert!(confidence.reason.contains("packer-like PE layout"));
    assert!(
        confidence
            .matched_findings
            .contains(&String::from("pe_abnormal_section_names"))
    );
}

#[test]
fn derives_engine_contributions_without_changing_total_score() {
    let report = ScanReport::from_parts_with_thresholds(
        FileContext {
            name: String::from("mixed.bin"),
            path: PathBuf::from("/tmp/mixed.bin"),
            extension: Some(String::from("bin")),
            size: 1,
        },
        String::from("mixed"),
        vec![
            Finding::new(
                "heuristic_signal_a",
                "Heuristic signal A",
                Severity::Medium,
                "heuristic.detector",
                "synthetic",
                15,
            )
            .with_attribution(FindingAttribution::heuristic(None)),
            Finding::new(
                "heuristic_signal_b",
                "Heuristic signal B",
                Severity::Low,
                "heuristic.detector",
                "synthetic",
                5,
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
        &VerdictThresholds::default(),
    );

    assert_eq!(report.total_score, 100);
    assert_eq!(report.engine_contributions.len(), 3);

    let signature = report
        .engine_contributions
        .iter()
        .find(|entry| entry.engine == DetectionEngine::Signature)
        .expect("signature contribution");
    assert_eq!(signature.finding_count, 1);
    assert_eq!(signature.total_score, 70);
    assert_eq!(signature.max_score, 70);

    let heuristic = report
        .engine_contributions
        .iter()
        .find(|entry| entry.engine == DetectionEngine::Heuristic)
        .expect("heuristic contribution");
    assert_eq!(heuristic.finding_count, 2);
    assert_eq!(heuristic.total_score, 20);
    assert_eq!(heuristic.max_score, 15);

    let yara = report
        .engine_contributions
        .iter()
        .find(|entry| entry.engine == DetectionEngine::Yara)
        .expect("yara contribution");
    assert_eq!(yara.finding_count, 1);
    assert_eq!(yara.total_score, 10);
    assert_eq!(yara.max_score, 10);
}

#[test]
fn derives_weighted_decision_without_changing_primary_score_or_verdict() {
    let report = ScanReport::from_parts_with_decision_weights(
        FileContext {
            name: String::from("weighted.bin"),
            path: PathBuf::from("/tmp/weighted.bin"),
            extension: Some(String::from("bin")),
            size: 1,
        },
        String::from("weighted"),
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

    assert_eq!(report.total_score, 70);
    assert_eq!(report.verdict, Verdict::Malicious);
    let weighted = report
        .weighted_decision
        .as_ref()
        .expect("weighted advisory decision");
    assert_eq!(weighted.weighted_score, 65);
    assert_eq!(weighted.weighted_verdict, Verdict::Suspicious);
}

#[test]
fn derives_weighted_decision_as_primary_when_enabled() {
    let report = ScanReport::from_parts_with_decision_policy(
        FileContext {
            name: String::from("weighted-primary.bin"),
            path: PathBuf::from("/tmp/weighted-primary.bin"),
            extension: Some(String::from("bin")),
            size: 1,
        },
        String::from("weighted-primary"),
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

    assert_eq!(report.total_score, 65);
    assert_eq!(report.verdict, Verdict::Suspicious);
    let weighted = report
        .weighted_decision
        .as_ref()
        .expect("weighted decision should remain visible");
    assert_eq!(weighted.weighted_score, 65);
    assert_eq!(weighted.weighted_verdict, Verdict::Suspicious);
}

#[test]
fn derives_script_stager_engine_confidence_without_changing_total_score() {
    let report = ScanReport::from_parts_with_thresholds(
        FileContext {
            name: String::from("stage.ps1"),
            path: PathBuf::from("/tmp/stage.ps1"),
            extension: Some(String::from("ps1")),
            size: 1,
        },
        String::from("stage"),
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
        &VerdictThresholds::default(),
    );

    assert_eq!(report.total_score, 50);
    let confidence = report
        .engine_confidence
        .iter()
        .find(|confidence| confidence.topic == EngineConfidenceTopic::ScriptStager)
        .expect("script stager confidence");
    assert_eq!(confidence.confidence, ConfidenceLevel::Medium);
    assert_eq!(confidence.family, DetectionFamily::Script);
    assert!(confidence.reason.contains("staged script execution chain"));
    assert!(
        confidence
            .matched_findings
            .contains(&String::from("script_powershell_download_execute"))
    );
}

#[test]
fn derives_script_downloader_engine_confidence_without_changing_total_score() {
    let report = ScanReport::from_parts_with_thresholds(
        FileContext {
            name: String::from("loader.js"),
            path: PathBuf::from("/tmp/loader.js"),
            extension: Some(String::from("js")),
            size: 1,
        },
        String::from("loader"),
        vec![
            Finding::new(
                "script_javascript_download_execute",
                "Download and execute",
                Severity::High,
                "script.javascript",
                "synthetic",
                30,
            )
            .with_attribution(FindingAttribution::heuristic(Some(DetectionFamily::Script))),
            Finding::new(
                "script_javascript_wsh_automation",
                "WSH automation",
                Severity::Medium,
                "script.javascript",
                "synthetic",
                20,
            )
            .with_attribution(FindingAttribution::heuristic(Some(DetectionFamily::Script))),
        ],
        &VerdictThresholds::default(),
    );

    assert_eq!(report.total_score, 50);
    let confidence = report
        .engine_confidence
        .iter()
        .find(|confidence| confidence.topic == EngineConfidenceTopic::ScriptDownloaderChain)
        .expect("script downloader confidence");
    assert_eq!(confidence.confidence, ConfidenceLevel::Medium);
    assert_eq!(confidence.family, DetectionFamily::Script);
    assert!(confidence.reason.contains("script downloader chain"));
    assert!(
        confidence
            .matched_findings
            .contains(&String::from("script_javascript_download_execute"))
    );
    assert!(
        report
            .engine_confidence
            .iter()
            .all(|confidence| confidence.topic != EngineConfidenceTopic::ScriptStager)
    );
}

#[test]
fn derives_script_exfiltration_engine_confidence_without_changing_total_score() {
    let report = ScanReport::from_parts_with_thresholds(
        FileContext {
            name: String::from("stealer.js"),
            path: PathBuf::from("/tmp/stealer.js"),
            extension: Some(String::from("js")),
            size: 1,
        },
        String::from("stealer"),
        vec![
            Finding::new(
                "script_nodejs_sensitive_data_exfiltration",
                "Node.js sensitive data collection and exfiltration",
                Severity::High,
                "script.nodejs",
                "synthetic",
                30,
            )
            .with_attribution(FindingAttribution::heuristic(Some(DetectionFamily::Script))),
        ],
        &VerdictThresholds::default(),
    );

    assert_eq!(report.total_score, 30);
    let confidence = report
        .engine_confidence
        .iter()
        .find(|confidence| confidence.topic == EngineConfidenceTopic::ScriptExfiltration)
        .expect("script exfiltration confidence");
    assert_eq!(confidence.confidence, ConfidenceLevel::Medium);
    assert_eq!(confidence.family, DetectionFamily::Script);
    assert!(
        confidence
            .reason
            .contains("script-based data exfiltration behavior")
    );
    assert!(
        confidence
            .matched_findings
            .contains(&String::from("script_nodejs_sensitive_data_exfiltration"))
    );
}

#[test]
fn derives_suspicious_loader_engine_confidence_without_changing_total_score() {
    let report = ScanReport::from_parts_with_thresholds(
        FileContext {
            name: String::from("loader.ps1"),
            path: PathBuf::from("/tmp/loader.ps1"),
            extension: Some(String::from("ps1")),
            size: 1,
        },
        String::from("loader"),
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
                "script_powershell_obfuscation",
                "Obfuscation markers",
                Severity::Medium,
                "script.powershell",
                "synthetic",
                20,
            )
            .with_attribution(FindingAttribution::heuristic(Some(DetectionFamily::Script))),
        ],
        &VerdictThresholds::default(),
    );

    assert_eq!(report.total_score, 50);
    let confidence = report
        .engine_confidence
        .iter()
        .find(|confidence| confidence.topic == EngineConfidenceTopic::SuspiciousLoaderBehavior)
        .expect("suspicious loader confidence");
    assert_eq!(confidence.confidence, ConfidenceLevel::Medium);
    assert_eq!(confidence.family, DetectionFamily::Script);
    assert!(
        confidence
            .reason
            .contains("suspicious script loader behavior")
    );
    assert!(
        confidence
            .matched_findings
            .contains(&String::from("script_powershell_download_execute"))
    );
    assert!(
        confidence
            .matched_findings
            .contains(&String::from("script_powershell_obfuscation"))
    );
}

#[test]
fn derives_archive_analysis_obstacle_engine_confidence_without_changing_total_score() {
    let report = ScanReport::from_parts_with_thresholds(
        FileContext {
            name: String::from("archive.zip"),
            path: PathBuf::from("/tmp/archive.zip"),
            extension: Some(String::from("zip")),
            size: 1,
        },
        String::from("archive"),
        vec![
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
                "archive_nested_archives",
                "Archive contains nested archives",
                Severity::Low,
                "archive.layout",
                "synthetic",
                0,
            )
            .with_attribution(FindingAttribution::heuristic_container(Some(
                DetectionFamily::Archive,
            )))
            .with_semantic_role(FindingSemanticRole::AnalysisObstacle),
        ],
        &VerdictThresholds::default(),
    );

    assert_eq!(report.total_score, 0);
    assert_eq!(report.verdict, Verdict::Clean);
    let confidence = report
        .engine_confidence
        .iter()
        .find(|confidence| confidence.topic == EngineConfidenceTopic::ArchiveAnalysisObstacle)
        .expect("archive analysis obstacle confidence");
    assert_eq!(confidence.confidence, ConfidenceLevel::High);
    assert_eq!(confidence.family, DetectionFamily::Archive);
    assert!(confidence.reason.contains("analysis obstacles"));
    assert!(confidence.reason.contains("not direct malware evidence"));
    assert!(
        confidence
            .matched_findings
            .contains(&String::from("archive_high_entry_count"))
    );
}

#[test]
fn derives_archive_coverage_gap_engine_confidence_without_changing_total_score() {
    let report = ScanReport::from_parts_with_thresholds(
        FileContext {
            name: String::from("archive.zip"),
            path: PathBuf::from("/tmp/archive.zip"),
            extension: Some(String::from("zip")),
            size: 1,
        },
        String::from("archive"),
        vec![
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
        &VerdictThresholds::default(),
    );

    assert_eq!(report.total_score, 0);
    assert_eq!(report.verdict, Verdict::Clean);
    let confidence = report
        .engine_confidence
        .iter()
        .find(|confidence| confidence.topic == EngineConfidenceTopic::ArchiveCoverageGap)
        .expect("archive coverage gap confidence");
    assert_eq!(confidence.confidence, ConfidenceLevel::Medium);
    assert_eq!(confidence.family, DetectionFamily::Archive);
    assert!(confidence.reason.contains("reduced inspection coverage"));
    assert!(confidence.reason.contains("not direct malware evidence"));
    assert!(
        confidence
            .matched_findings
            .contains(&String::from("archive_encrypted_entries"))
    );
}

#[test]
fn maps_score_thresholds_to_expected_verdicts() {
    assert_eq!(report_with_score(0).verdict, Verdict::Clean);
    assert_eq!(report_with_score(19).verdict, Verdict::Clean);
    assert_eq!(report_with_score(20).verdict, Verdict::LowRisk);
    assert_eq!(report_with_score(39).verdict, Verdict::LowRisk);
    assert_eq!(report_with_score(40).verdict, Verdict::Suspicious);
    assert_eq!(report_with_score(69).verdict, Verdict::Suspicious);
    assert_eq!(report_with_score(70).verdict, Verdict::Malicious);
}

#[test]
fn maps_custom_score_thresholds_to_expected_verdicts() {
    let thresholds = VerdictThresholds {
        clean_max: 5,
        low_risk_max: 10,
        suspicious_max: 15,
    };
    let findings = vec![Finding::new(
        "custom_threshold_test",
        "Custom threshold test",
        Severity::Medium,
        "tests.thresholds",
        "Synthetic finding used to validate custom thresholds.",
        11,
    )];

    let report = ScanReport::from_parts_with_thresholds(
        FileContext {
            name: String::from("threshold.bin"),
            path: PathBuf::from("/tmp/threshold.bin"),
            extension: Some(String::from("bin")),
            size: 1,
        },
        String::from("threshold"),
        findings,
        &thresholds,
    );

    assert_eq!(report.verdict, Verdict::Suspicious);
}
