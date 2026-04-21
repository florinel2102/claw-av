// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::support::common::{canonical_path, fixture_path, workspace_root};
use crate::{
    ClawError,
    api::load_app_config,
    app::{
        config::AppConfig,
        scan_profile::{ScanProfile, apply_scan_profile},
        scan_service::{
            scan_directory_with_iocs_and_config, scan_file_with_iocs,
            scan_file_with_iocs_and_config,
        },
    },
    domain::{
        DetectionEngine, EngineDecisionWeights, EvidenceKind, FindingScope, ScanIssueKind,
        Severity, Verdict, VerdictThresholds,
    },
    infra::ioc_loader::IocDatabase,
};
use std::{
    fs,
    path::{Path, PathBuf},
};
use tempfile::tempdir;

#[test]
fn matches_sha256_against_ioc_database() {
    let sample_path = fixture_path("safe/abc.bin");
    let ioc_path = fixture_path("iocs/known_bad_sha256.txt");

    let ioc_database = IocDatabase::load(&ioc_path).expect("IOC database");
    let report = scan_file_with_iocs(&sample_path, Some(&ioc_database)).expect("scan report");

    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].id, "ioc_sha256_match");
    assert_eq!(report.findings[0].detector, "ioc.sha256_match");
    assert_eq!(
        report.findings[0].attribution.engine,
        DetectionEngine::Signature
    );
    assert_eq!(report.findings[0].attribution.scope, FindingScope::Payload);
    assert_eq!(report.findings[0].attribution.family, None);
    assert_eq!(report.findings[0].severity, Severity::Critical);
    assert_eq!(report.findings[0].score, 70);
    assert_eq!(report.findings[0].evidence.len(), 1);
    assert_eq!(report.findings[0].evidence[0].kind, EvidenceKind::Signature);
    assert!(
        report.findings[0].evidence[0]
            .details
            .iter()
            .any(|detail| detail.key == "algorithm" && detail.value == "sha256")
    );
    assert_eq!(report.total_score, 70);
    assert_eq!(report.verdict, Verdict::Malicious);
}

#[test]
fn rejects_invalid_ioc_entries() {
    let ioc_path = fixture_path("iocs/invalid_ioc.txt");

    let error = IocDatabase::load(&ioc_path).expect_err("invalid IOC file should fail");

    assert!(matches!(error, ClawError::InvalidIocEntry { line: 1, .. }));
}

#[test]
fn loads_sha256_signature_records_from_ioc_database() {
    let ioc_path = fixture_path("iocs/known_bad_sha256.txt");

    let ioc_database = IocDatabase::load(&ioc_path).expect("IOC database");
    let record = ioc_database
        .find_sha256("edeaaff3f1774ad2888673770c6d64097e391bc362d7d6fb34982ddf0efd18cb")
        .expect("matching sha256 record");

    assert_eq!(ioc_database.sha256_signatures().len(), 1);
    assert_eq!(
        record.sha256(),
        "edeaaff3f1774ad2888673770c6d64097e391bc362d7d6fb34982ddf0efd18cb"
    );
    assert_eq!(record.source_line(), 2);
    assert!(ioc_database.source_path().ends_with("known_bad_sha256.txt"));
}

#[test]
fn deduplicates_sha256_signatures_while_preserving_first_source_line() {
    let temp_dir = tempdir().expect("temporary directory");
    let ioc_path = temp_dir.path().join("duplicate_iocs.txt");

    fs::write(
        &ioc_path,
        "\
# comment
EDEAAFF3F1774AD2888673770C6D64097E391BC362D7D6FB34982DDF0EFD18CB
edeaaff3f1774ad2888673770c6d64097e391bc362d7d6fb34982ddf0efd18cb
",
    )
    .expect("write IOC fixture");

    let ioc_database = IocDatabase::load(&ioc_path).expect("IOC database");
    let record = ioc_database
        .find_sha256("edeaaff3f1774ad2888673770c6d64097e391bc362d7d6fb34982ddf0efd18cb")
        .expect("matching sha256 record");

    assert_eq!(ioc_database.sha256_signatures().len(), 1);
    assert_eq!(record.source_line(), 2);
}

#[test]
fn builds_ioc_database_from_signature_database() {
    let database = crate::infra::signature_database::SignatureDatabase::from_sha256_records(
        crate::infra::signature_database::SignatureSource::new("/tmp/stored_signatures.txt"),
        vec![
            crate::infra::signature_database::Sha256SignatureRecord::new(
                "/tmp/stored_signatures.txt",
                "edeaaff3f1774ad2888673770c6d64097e391bc362d7d6fb34982ddf0efd18cb",
                2,
            ),
            crate::infra::signature_database::Sha256SignatureRecord::new(
                "/tmp/stored_signatures.txt",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                5,
            ),
        ],
    );

    let ioc_database = IocDatabase::from_signature_database(database);

    assert!(
        ioc_database
            .contains_sha256("edeaaff3f1774ad2888673770c6d64097e391bc362d7d6fb34982ddf0efd18cb")
    );
    assert_eq!(ioc_database.sha256_signatures().len(), 2);
    assert_eq!(ioc_database.source_path(), "/tmp/stored_signatures.txt");
    assert_eq!(
        ioc_database
            .find_sha256("edeaaff3f1774ad2888673770c6d64097e391bc362d7d6fb34982ddf0efd18cb")
            .expect("matching sha256 record")
            .source_path(),
        "/tmp/stored_signatures.txt"
    );
}

#[test]
fn uses_expected_default_archive_scan_limits() {
    let config = AppConfig::default();

    assert_eq!(config.scan.archive_recursion_depth, 1);
    assert_eq!(config.scan.archive_entry_limit, 512);
    assert_eq!(config.scan.archive_total_unpacked_mb, 64);
    assert_eq!(config.scan.archive_total_unpacked_bytes(), 64 * 1024 * 1024);
    assert!(!config.sandbox.enabled);
    assert_eq!(config.sandbox.budget.max_duration_ms, 1_500);
    assert_eq!(config.sandbox.budget.max_steps, 250_000);
    assert_eq!(config.sandbox.budget.max_memory_bytes, 128 * 1024 * 1024);
    assert_eq!(config.sandbox.escalation.min_verdict, Verdict::Suspicious);
    assert_eq!(config.sandbox.escalation.max_samples_per_scan, 8);
    assert!(config.sandbox.escalation.families.is_empty());
    assert_eq!(config.sandbox.decision.max_score_delta, 20);
    assert!(!config.actions.dry_run);
    assert_eq!(config.actions.quarantine_min_verdict, Verdict::Suspicious);
    assert_eq!(config.actions.alert_min_verdict, Verdict::Suspicious);
    assert_eq!(
        config.decision.engine_weights,
        EngineDecisionWeights::default()
    );
    assert!(!config.decision.use_weighted_as_primary);
}

#[test]
fn loads_toml_config_and_overrides_detector_settings() {
    let temp_dir = tempdir().expect("temporary directory");
    let config_path = temp_dir.path().join("claw.toml");

    fs::write(
        &config_path,
        r#"
[scoring]
clean_max = 10
low_risk_max = 20
suspicious_max = 30

[scan]
profile = "strict"
max_file_size_mb = 2
archive_recursion_depth = 3
archive_entry_limit = 1024
archive_total_unpacked_mb = 128

[sandbox]
enabled = true

[sandbox.budget]
max_duration_ms = 2000
max_steps = 500000
max_memory_bytes = 268435456

[sandbox.escalation]
min_verdict = "malicious"
max_samples_per_scan = 2
families = ["script", "portable_executable"]

[sandbox.decision]
max_score_delta = 15

[decision]
use_weighted_as_primary = true

[decision.engine_weights]
heuristic = 0.8
signature = 1.5
yara = 1.2

[policy]
allowlist_hashes = ["ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789"]
allowlist_paths = ["samples/known-good.bin", "payloads.zip::safe/payload.ps1"]

[actions]
dry_run = true
quarantine_min_verdict = "malicious"
alert_min_verdict = "low_risk"

[quarantine]
path = "custom-quarantine"

[rules]
path = "custom-rules"

[yara]
enabled = false

[detectors.pe]
high_entropy_threshold = 6.8
min_entropy_section_size = 128

[[detectors.pe.suspicious_imports]]
name = "LoadLibrary"
reason = "custom import policy"
score = 33
severity = "high"

[detectors.flags]
enabled = ["script.nodejs"]
disabled = ["archive.high_entry_count"]

[detectors.profile_overrides.strict]
disabled = ["script.nodejs"]

[detectors.profile_overrides.paranoid]
enabled = ["script.nodejs"]
"#,
    )
    .expect("write config");

    let config = load_app_config(Some(&config_path)).expect("config");

    assert_eq!(
        config.scoring,
        VerdictThresholds {
            clean_max: 10,
            low_risk_max: 20,
            suspicious_max: 30,
        }
    );
    assert_eq!(config.scan.profile, Some(ScanProfile::Strict));
    assert_eq!(config.scan.max_file_size_mb, Some(2));
    assert_eq!(config.scan.archive_recursion_depth, 3);
    assert_eq!(config.scan.archive_entry_limit, 1024);
    assert_eq!(config.scan.archive_total_unpacked_mb, 128);
    assert!(config.sandbox.enabled);
    assert_eq!(config.sandbox.budget.max_duration_ms, 2_000);
    assert_eq!(config.sandbox.budget.max_steps, 500_000);
    assert_eq!(config.sandbox.budget.max_memory_bytes, 256 * 1024 * 1024);
    assert_eq!(config.sandbox.escalation.min_verdict, Verdict::Malicious);
    assert_eq!(config.sandbox.escalation.max_samples_per_scan, 2);
    assert_eq!(config.sandbox.escalation.families.len(), 2);
    assert_eq!(config.sandbox.decision.max_score_delta, 15);
    assert_eq!(
        config.decision.engine_weights,
        EngineDecisionWeights {
            heuristic: 0.8,
            signature: 1.5,
            yara: 1.2,
        }
    );
    assert!(config.decision.use_weighted_as_primary);
    assert_eq!(
        config.policy.allowlist_hashes,
        vec![String::from(
            "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789"
        )]
    );
    assert_eq!(
        config.policy.allowlist_paths,
        vec![
            PathBuf::from("samples/known-good.bin"),
            PathBuf::from("payloads.zip::safe/payload.ps1"),
        ]
    );
    assert!(config.actions.dry_run);
    assert_eq!(config.actions.quarantine_min_verdict, Verdict::Malicious);
    assert_eq!(config.actions.alert_min_verdict, Verdict::LowRisk);
    assert_eq!(config.quarantine.path, Path::new("custom-quarantine"));
    assert_eq!(config.rules.path, Path::new("custom-rules"));
    assert!(!config.yara.enabled);
    assert_eq!(config.detectors.pe.high_entropy_threshold, 6.8);
    assert_eq!(config.detectors.pe.min_entropy_section_size, 128);
    assert_eq!(config.detectors.pe.suspicious_imports.len(), 1);
    assert_eq!(config.detectors.pe.suspicious_imports[0].score, 33);
    assert_eq!(
        config.detectors.flags.enabled,
        vec![String::from("script.nodejs")]
    );
    assert_eq!(
        config.detectors.flags.disabled,
        vec![String::from("archive.high_entry_count")]
    );
    assert_eq!(
        config.detectors.profile_overrides.strict.disabled,
        vec![String::from("script.nodejs")]
    );
    assert_eq!(
        config.detectors.profile_overrides.paranoid.enabled,
        vec![String::from("script.nodejs")]
    );
}

#[test]
fn rejects_invalid_config_file() {
    let temp_dir = tempdir().expect("temporary directory");
    let config_path = temp_dir.path().join("claw.toml");

    fs::write(&config_path, "[detectors.pe\ninvalid = true\n").expect("write config");

    let error = load_app_config(Some(&config_path)).expect_err("invalid config");

    assert!(matches!(error, ClawError::ConfigParse { .. }));
}

#[test]
fn rejects_negative_decision_engine_weights() {
    let temp_dir = tempdir().expect("temporary directory");
    let config_path = temp_dir.path().join("claw.toml");

    fs::write(
        &config_path,
        r#"
[decision.engine_weights]
signature = -0.5
"#,
    )
    .expect("write config");

    let error = load_app_config(Some(&config_path))
        .expect_err("negative decision engine weight should fail");

    match error {
        ClawError::ConfigParse { message, .. } => {
            assert!(message.contains("decision.engine_weights.signature"));
            assert!(message.contains("non-negative"));
        }
        other => panic!("expected config parse error, got {other:?}"),
    }
}

#[test]
fn rejects_files_larger_than_configured_limit() {
    let temp_dir = tempdir().expect("temporary directory");
    let sample_path = temp_dir.path().join("oversized.bin");
    let mut config = AppConfig::default();
    config.scan.max_file_size_mb = Some(1);
    config.yara.enabled = false;

    fs::write(&sample_path, vec![0u8; 1_048_577]).expect("write sample");

    let error = scan_file_with_iocs_and_config(&sample_path, None, &config)
        .expect_err("oversized file should fail");

    assert!(matches!(
        error,
        ClawError::FileTooLarge {
            size: 1_048_577,
            max_size_mb: 1,
            ..
        }
    ));
}

#[test]
fn reports_oversized_files_as_directory_scan_issues() {
    let temp_dir = tempdir().expect("temporary directory");
    let small_path = temp_dir.path().join("small.bin");
    let large_path = temp_dir.path().join("large.bin");
    let mut config = AppConfig::default();
    config.scan.max_file_size_mb = Some(1);
    config.yara.enabled = false;

    fs::write(&small_path, b"1234").expect("write small file");
    fs::write(&large_path, vec![0u8; 1_048_577]).expect("write large file");

    let batch = scan_directory_with_iocs_and_config(temp_dir.path(), false, None, &config)
        .expect("directory report");

    assert_eq!(batch.summary.total_files, 1);
    assert_eq!(batch.summary.skipped, 1);
    assert_eq!(batch.summary.errors, 0);
    assert_eq!(batch.files.len(), 1);
    assert_eq!(batch.issues.len(), 1);
    assert_eq!(batch.files[0].file.path, canonical_path(&small_path));
    assert!(batch.issues[0].path.ends_with("large.bin"));
    assert_eq!(batch.issues[0].kind, ScanIssueKind::Skipped);
    assert!(
        batch.issues[0]
            .message
            .contains("file exceeds configured max size")
    );
    assert!(batch.issues[0].message.contains("1 MB"));
}

#[test]
fn allowlist_hashes_override_ioc_matches() {
    let sample_path = fixture_path("safe/abc.bin");
    let ioc_path = fixture_path("iocs/known_bad_sha256.txt");
    let mut config = AppConfig::default();
    config.rules.path = workspace_root().join("rules");
    config.policy.allowlist_hashes = vec![String::from(
        "EDEAAFF3F1774AD2888673770C6D64097E391BC362D7D6FB34982DDF0EFD18CB",
    )];

    let ioc_database = IocDatabase::load(&ioc_path).expect("IOC database");
    let report = scan_file_with_iocs_and_config(&sample_path, Some(&ioc_database), &config)
        .expect("scan report");

    assert_eq!(
        report.sha256,
        "edeaaff3f1774ad2888673770c6d64097e391bc362d7d6fb34982ddf0efd18cb"
    );
    assert!(report.findings.is_empty());
    assert_eq!(report.total_score, 0);
    assert_eq!(report.verdict, Verdict::Clean);
}

#[test]
fn allowlist_paths_override_ioc_matches() {
    let sample_path = fixture_path("safe/abc.bin");
    let ioc_path = fixture_path("iocs/known_bad_sha256.txt");
    let mut config = AppConfig::default();
    config.rules.path = workspace_root().join("rules");
    config.policy.allowlist_paths = vec![sample_path.clone()];

    let ioc_database = IocDatabase::load(&ioc_path).expect("IOC database");
    let report = scan_file_with_iocs_and_config(&sample_path, Some(&ioc_database), &config)
        .expect("scan report");

    assert_eq!(
        report.sha256,
        "edeaaff3f1774ad2888673770c6d64097e391bc362d7d6fb34982ddf0efd18cb"
    );
    assert!(report.findings.is_empty());
    assert_eq!(report.total_score, 0);
    assert_eq!(report.verdict, Verdict::Clean);
}

#[test]
fn applies_strict_scan_profile_overrides() {
    let mut config = AppConfig::default();
    config.yara.enabled = false;
    config.detectors.pe.high_entropy_threshold = 7.4;
    config.detectors.pe.min_entropy_section_size = 320;
    config.scan.archive_recursion_depth = 9;
    config.scan.archive_entry_limit = 99;
    config.scan.archive_total_unpacked_mb = 1;

    apply_scan_profile(&mut config, ScanProfile::Strict);

    assert_eq!(config.scan.profile, Some(ScanProfile::Strict));
    assert!(config.yara.enabled);
    assert_eq!(config.scan.archive_recursion_depth, 2);
    assert_eq!(config.scan.archive_entry_limit, 1024);
    assert_eq!(config.scan.archive_total_unpacked_mb, 128);
    assert_eq!(config.detectors.pe.high_entropy_threshold, 7.0);
    assert_eq!(config.detectors.pe.min_entropy_section_size, 192);
}

#[test]
fn applies_paranoid_scan_profile_overrides() {
    let mut config = AppConfig::default();

    apply_scan_profile(&mut config, ScanProfile::Paranoid);

    assert_eq!(config.scan.profile, Some(ScanProfile::Paranoid));
    assert!(config.yara.enabled);
    assert_eq!(config.scan.archive_recursion_depth, 3);
    assert_eq!(config.scan.archive_entry_limit, 2048);
    assert_eq!(config.scan.archive_total_unpacked_mb, 256);
    assert_eq!(config.detectors.pe.high_entropy_threshold, 6.8);
    assert_eq!(config.detectors.pe.min_entropy_section_size, 128);
}

#[test]
fn applies_balanced_scan_profile_defaults() {
    let mut config = AppConfig::default();
    config.detectors.pe.high_entropy_threshold = 6.5;
    config.detectors.pe.min_entropy_section_size = 64;
    config.scan.archive_recursion_depth = 8;
    config.scan.archive_entry_limit = 4096;
    config.scan.archive_total_unpacked_mb = 512;
    config.yara.enabled = false;

    apply_scan_profile(&mut config, ScanProfile::Balanced);

    assert_eq!(config.scan.profile, Some(ScanProfile::Balanced));
    assert!(config.yara.enabled);
    assert_eq!(config.scan.archive_recursion_depth, 1);
    assert_eq!(config.scan.archive_entry_limit, 512);
    assert_eq!(config.scan.archive_total_unpacked_mb, 64);
    assert_eq!(config.detectors.pe.high_entropy_threshold, 7.2);
    assert_eq!(config.detectors.pe.min_entropy_section_size, 256);
}
