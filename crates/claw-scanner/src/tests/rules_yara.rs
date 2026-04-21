// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use super::support::common::utf16le_with_bom;
use super::support::common::{fixture_path, workspace_root};
use crate::infra::yara::compile_engine;
use crate::{
    api::inspect_yara_engine_cache,
    app::{config::AppConfig, rules_service::validate_rules_with_config},
    domain::{DetectionEngine, EvidenceKind, FindingScope, RulesValidationLevel},
};
use std::fs;
use tempfile::tempdir;

#[test]
fn validates_rules_directory_and_example_structure() {
    let mut config = AppConfig::default();
    config.rules.path = workspace_root().join("rules");

    let report = validate_rules_with_config(&config).expect("rules validation");

    assert!(!report.has_errors());
    assert!(report.files_checked >= 4);
    assert!(
        report
            .namespaces
            .iter()
            .any(|namespace| namespace == "generic")
    );
    assert!(
        report
            .namespaces
            .iter()
            .any(|namespace| namespace == "packers")
    );
    assert!(
        report
            .namespaces
            .iter()
            .any(|namespace| namespace == "suspicious")
    );
    assert!(
        report
            .namespaces
            .iter()
            .any(|namespace| namespace == "iocs")
    );
}

#[test]
fn reports_invalid_rule_files() {
    let temp_dir = tempdir().expect("temporary directory");
    let rules_root = temp_dir.path().join("rules");
    let generic_dir = rules_root.join("generic");
    fs::create_dir_all(&generic_dir).expect("create rules directory");
    fs::write(
        generic_dir.join("broken.yar"),
        r#"
rule BrokenRule
{
    strings:
        $a = "abc"
}
"#,
    )
    .expect("write invalid rule");

    let mut config = AppConfig::default();
    config.rules.path = rules_root;

    let report = validate_rules_with_config(&config).expect("rules validation");

    assert!(report.has_errors());
    assert!(report.issues.iter().any(|issue| {
        issue.level == RulesValidationLevel::Error
            && issue.path.ends_with("broken.yar")
            && !issue.message.is_empty()
    }));
}

#[test]
fn reports_duplicate_rule_names_in_the_same_namespace() {
    let temp_dir = tempdir().expect("temporary directory");
    let rules_root = temp_dir.path().join("rules");
    let generic_dir = rules_root.join("generic");
    fs::create_dir_all(&generic_dir).expect("create rules directory");
    fs::write(
        generic_dir.join("one.yar"),
        r#"
rule DuplicateRule
{
    condition:
        true
}
"#,
    )
    .expect("write first rule");
    fs::write(
        generic_dir.join("two.yar"),
        r#"
rule DuplicateRule
{
    condition:
        false
}
"#,
    )
    .expect("write second rule");

    let mut config = AppConfig::default();
    config.rules.path = rules_root;

    let report = validate_rules_with_config(&config).expect("rules validation");

    assert!(report.has_errors());
    assert!(report.issues.iter().any(|issue| {
        issue.level == RulesValidationLevel::Error
            && (issue.message.contains("duplicate")
                || issue.message.contains("DuplicateRule")
                || issue.message.contains("duplicate declaration"))
    }));
}

#[test]
fn compiles_rules_into_a_yara_engine() {
    let engine = compile_engine(&workspace_root().join("rules")).expect("compile yara engine");
    let sample_path = fixture_path("suspicious/dynamic_loader.bin");

    let matches = engine.scan_file(&sample_path).expect("scan with yara");

    assert!(matches.iter().any(|matched| {
        matched.namespace == "generic"
            && matched.rule_name == "Generic_LoadLibrary_DynamicPayload"
            && matched.score == 25
    }));
}

#[test]
fn adds_yara_matches_to_findings() {
    let sample_path = fixture_path("suspicious/dynamic_loader.bin");

    let mut config = AppConfig::default();
    config.rules.path = workspace_root().join("rules");
    let report =
        crate::app::scan_service::scan_file_with_iocs_and_config(&sample_path, None, &config)
            .expect("scan report");

    let yara_finding = report
        .findings
        .iter()
        .find(|finding| finding.detector == "yara.matches")
        .expect("yara finding");

    assert!(
        yara_finding
            .title
            .contains("Generic_LoadLibrary_DynamicPayload")
    );
    assert_eq!(yara_finding.score, 25);
    assert_eq!(yara_finding.attribution.engine, DetectionEngine::Yara);
    assert_eq!(yara_finding.attribution.scope, FindingScope::Payload);
    assert_eq!(yara_finding.attribution.family, None);
    assert!(
        yara_finding
            .reason
            .contains("Matched YARA rule generic::Generic_LoadLibrary_DynamicPayload")
    );
    assert_eq!(yara_finding.evidence.len(), 1);
    assert_eq!(yara_finding.evidence[0].kind, EvidenceKind::Yara);
    assert!(
        yara_finding.evidence[0]
            .details
            .iter()
            .any(|detail| detail.key == "namespace" && detail.value == "generic")
    );
}

#[test]
fn adds_yara_matches_for_decoded_script_content() {
    let temp_dir = tempdir().expect("temporary directory");
    let rules_root = temp_dir.path().join("rules");
    let scripts_dir = rules_root.join("scripts");
    let sample_path = temp_dir.path().join("decoded_utf16.ps1");
    fs::create_dir_all(&scripts_dir).expect("create rules directory");
    fs::write(
        scripts_dir.join("decoded_script_text.yar"),
        r#"
rule Suspicious_Decoded_Script_Text
{
    meta:
        severity = "low"
        score = 18
        description = "Matches on decoded PowerShell text"
    strings:
        $iex = "Invoke-Expression"
    condition:
        $iex
}
"#,
    )
    .expect("write script yara rule");
    fs::write(
        &sample_path,
        utf16le_with_bom(r#"Invoke-Expression "Write-Host 'hello'"#),
    )
    .expect("write utf16 script sample");

    let mut config = AppConfig::default();
    config.rules.path = rules_root;

    let report =
        crate::app::scan_service::scan_file_with_iocs_and_config(&sample_path, None, &config)
            .expect("scan report");
    let yara_finding = report
        .findings
        .iter()
        .find(|finding| finding.title.contains("Suspicious_Decoded_Script_Text"))
        .expect("decoded script yara finding");

    assert_eq!(yara_finding.detector, "yara.matches");
    assert_eq!(yara_finding.score, 18);
    assert_eq!(yara_finding.attribution.engine, DetectionEngine::Yara);
    assert_eq!(yara_finding.attribution.scope, FindingScope::Payload);
    assert_eq!(yara_finding.attribution.family, None);
    assert!(
        yara_finding
            .reason
            .contains("against decoded script content")
    );
    assert!(
        yara_finding.evidence[0]
            .details
            .iter()
            .any(|detail| detail.key == "scan_inputs" && detail.value == "decoded_script_text")
    );
}

#[test]
fn caches_compiled_yara_engine_without_recompiling_unchanged_rules() {
    let mut config = AppConfig::default();
    config.rules.path = workspace_root().join("rules");

    let first = crate::infra::yara::load_engine(&config).expect("initial yara load");
    assert!(first.is_some());
    let first_status = inspect_yara_engine_cache(&config)
        .expect("inspect yara cache")
        .expect("cached yara status");

    let second = crate::infra::yara::load_engine(&config).expect("cached yara load");
    assert!(second.is_some());
    let second_status = inspect_yara_engine_cache(&config)
        .expect("inspect cached yara status")
        .expect("cached yara status");

    assert_eq!(first_status.state, crate::api::YaraEngineCacheState::Loaded);
    assert_eq!(first_status.compile_attempts, 1);
    assert_eq!(
        second_status.state,
        crate::api::YaraEngineCacheState::Loaded
    );
    assert_eq!(second_status.compile_attempts, 1);
    assert!(second_status.files_tracked >= 1);
    assert_eq!(second_status.last_error, None);
}

#[test]
fn tracks_cached_yara_compile_failures_until_rules_change() {
    let temp_dir = tempdir().expect("temporary directory");
    let rules_root = temp_dir.path().join("rules");
    let generic_dir = rules_root.join("generic");
    fs::create_dir_all(&generic_dir).expect("create rules directory");
    fs::write(
        generic_dir.join("broken.yar"),
        r#"
rule BrokenRule
{
    strings:
        $a = "abc"
}
"#,
    )
    .expect("write invalid rule");

    let mut config = AppConfig::default();
    config.rules.path = rules_root.clone();

    let first_error =
        crate::infra::yara::load_engine(&config).expect_err("invalid rules should fail");
    let first_status = inspect_yara_engine_cache(&config)
        .expect("inspect failed yara cache")
        .expect("failed cache status");

    let second_error =
        crate::infra::yara::load_engine(&config).expect_err("cached invalid rules should fail");
    let second_status = inspect_yara_engine_cache(&config)
        .expect("inspect cached failure")
        .expect("failed cache status");

    assert!(first_error.to_string().contains("rule validation failed"));
    assert!(second_error.to_string().contains("rule validation failed"));
    assert_eq!(first_status.state, crate::api::YaraEngineCacheState::Failed);
    assert_eq!(first_status.compile_attempts, 1);
    assert_eq!(
        second_status.state,
        crate::api::YaraEngineCacheState::Failed
    );
    assert_eq!(second_status.compile_attempts, 1);
    assert!(second_status.last_error.as_deref().is_some());

    fs::write(
        generic_dir.join("broken.yar"),
        r#"
rule FixedRule
{
    condition:
        true
}
"#,
    )
    .expect("write valid rule");

    let loaded = crate::infra::yara::load_engine(&config).expect("fixed rules should load");
    assert!(loaded.is_some());
    let recovered_status = inspect_yara_engine_cache(&config)
        .expect("inspect recovered cache")
        .expect("recovered cache status");

    assert_eq!(
        recovered_status.state,
        crate::api::YaraEngineCacheState::Loaded
    );
    assert_eq!(recovered_status.compile_attempts, 2);
    assert_eq!(recovered_status.last_error, None);
}

#[test]
fn keeps_last_known_good_yara_engine_when_reload_fails() {
    let temp_dir = tempdir().expect("temporary directory");
    let rules_root = temp_dir.path().join("rules");
    let generic_dir = rules_root.join("generic");
    fs::create_dir_all(&generic_dir).expect("create rules directory");
    let rule_path = generic_dir.join("ok.yar");

    fs::write(
        &rule_path,
        r#"
rule GoodRule
{
    condition:
        true
}
"#,
    )
    .expect("write valid rule");

    let mut config = AppConfig::default();
    config.rules.path = rules_root;

    let first = crate::infra::yara::load_engine(&config).expect("initial valid rules should load");
    assert!(first.is_some());

    fs::write(
        &rule_path,
        r#"
rule BrokenRule
{
    strings:
        $a = "abc"
}
"#,
    )
    .expect("write invalid rule");

    let second = crate::infra::yara::load_engine(&config)
        .expect("invalid reload should keep last good engine");
    assert!(second.is_some());

    let status = inspect_yara_engine_cache(&config)
        .expect("inspect stale cache")
        .expect("stale cache status");

    assert_eq!(status.state, crate::api::YaraEngineCacheState::Stale);
    assert_eq!(status.compile_attempts, 2);
    assert!(status.last_error.as_deref().is_some());
}
