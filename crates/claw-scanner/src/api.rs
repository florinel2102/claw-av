// Copyright 2026 Florin Pricopie
// SPDX-License-Identifier: Apache-2.0
use crate::app::{rules_service, scan_service};
use std::path::Path;

pub use crate::infra::ioc_loader::IocDatabase;
pub use crate::infra::signature_database::{
    Sha256SignatureRecord, SignatureDatabase, SignatureSource,
};
pub use crate::infra::yara::{YaraEngineCacheState, YaraEngineCacheStatus};
pub use claw_core::api::{AppConfig, ScanProfile, apply_scan_profile};
pub use claw_core::domain::{RulesValidationReport, ScanReport, ScanTargetReport, ScriptKind};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptAnalysisSummary {
    pub script_kind: ScriptKind,
    pub analysis_mode: Option<&'static str>,
    pub string_literal_count: usize,
    pub derived_literal_count: usize,
    pub decoded_segment_count: usize,
    pub module_specifier_count: usize,
    pub deobfuscation_marker_count: usize,
}

pub fn load_app_config(path: Option<&Path>) -> crate::Result<AppConfig> {
    claw_core::api::load_app_config(path)
}

pub fn load_ioc_database(path: &Path) -> crate::Result<IocDatabase> {
    IocDatabase::load(path)
}

pub fn scan_target(
    path: &Path,
    recursive: bool,
    ioc_database: Option<&IocDatabase>,
    config: &AppConfig,
) -> crate::Result<ScanTargetReport> {
    scan_service::scan_target_with_iocs_and_config(path, recursive, ioc_database, config)
}

pub fn scan_target_with_progress<F>(
    path: &Path,
    recursive: bool,
    ioc_database: Option<&IocDatabase>,
    config: &AppConfig,
    progress: &mut F,
) -> crate::Result<ScanTargetReport>
where
    F: FnMut(scan_service::DirectoryScanProgress),
{
    scan_service::scan_target_with_iocs_and_config_progress(
        path,
        recursive,
        ioc_database,
        config,
        progress,
    )
}

pub fn scan_file(
    path: &Path,
    ioc_database: Option<&IocDatabase>,
    config: &AppConfig,
) -> crate::Result<ScanReport> {
    scan_service::scan_file_with_iocs_and_config(path, ioc_database, config)
}

pub fn scan_file_with_progress<F>(
    path: &Path,
    ioc_database: Option<&IocDatabase>,
    config: &AppConfig,
    progress: &mut F,
) -> crate::Result<ScanReport>
where
    F: FnMut(scan_service::DirectoryScanProgress),
{
    scan_service::scan_file_with_iocs_and_config_progress(path, ioc_database, config, progress)
}

pub fn validate_rules(config: &AppConfig) -> crate::Result<RulesValidationReport> {
    rules_service::validate_rules_with_config(config)
}

pub fn inspect_yara_engine_cache(
    config: &AppConfig,
) -> crate::Result<Option<YaraEngineCacheStatus>> {
    crate::infra::yara::inspect_engine_cache(config)
}

pub fn refresh_yara_engine_cache(
    config: &AppConfig,
) -> crate::Result<Option<YaraEngineCacheStatus>> {
    crate::infra::yara::refresh_engine_cache(config)
}

pub fn inspect_script_analysis(
    script_kind: ScriptKind,
    script_text: &str,
) -> ScriptAnalysisSummary {
    let analysis =
        crate::detectors::script::analysis::analyze_script_text(script_kind, script_text);
    let javascript = analysis.javascript.as_ref();

    ScriptAnalysisSummary {
        script_kind,
        analysis_mode: javascript.map(|javascript| javascript.analysis_mode.label()),
        string_literal_count: analysis.string_literals.len(),
        derived_literal_count: javascript.map_or(0, |javascript| javascript.derived_literals.len()),
        decoded_segment_count: javascript.map_or(0, |javascript| javascript.decoded_literals.len()),
        module_specifier_count: javascript
            .map_or(0, |javascript| javascript.module_specifiers.len()),
        deobfuscation_marker_count: javascript
            .map_or(0, |javascript| javascript.deobfuscation_markers.len()),
    }
}
